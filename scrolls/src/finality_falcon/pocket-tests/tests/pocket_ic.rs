use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, OnceLock},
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
        bitcoin_finality_message, cardano_finality_message, dogecoin_finality_message,
        litecoin_finality_message, verify_falcon_finality,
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
use pocket_ic::{
    PocketIc, PocketIcBuilder, Time,
    common::rest::{
        BlobCompression, CanisterHttpMethod, CanisterHttpReply, CanisterHttpRequest,
        CanisterHttpResponse, MockCanisterHttpResponse,
    },
    query_candid_as, update_candid_as,
};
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

const TWO_HOURS_SECS: u64 = 2 * 60 * 60;

#[derive(serde::Deserialize)]
struct PowChainFixture {
    headers: Vec<String>,
    block_height: u64,
    block_hash_internal: String,
    tx_hex: String,
    tx_index: u32,
    merkle_branch_internal: Vec<String>,
}

#[derive(serde::Deserialize)]
struct PowMainnetFixtures {
    bitcoin: PowChainFixture,
    litecoin: PowChainFixture,
    dogecoin: PowChainFixture,
}

fn pow_mainnet_fixtures() -> PowMainnetFixtures {
    serde_json::from_str(include_str!(
        "../../../finality_pow/testdata/mainnet_fixtures.json"
    ))
    .expect("valid mainnet_fixtures.json")
}

impl PowChainFixture {
    fn header_bytes(&self) -> Vec<Vec<u8>> {
        self.headers.iter().map(|h| from_hex(h)).collect()
    }

    fn header_time(&self, idx: usize) -> u64 {
        let raw = from_hex(&self.headers[idx]);
        u64::from(u32::from_le_bytes(raw[68..72].try_into().unwrap()))
    }

    fn tx(&self) -> Transaction {
        deserialize_hex(&self.tx_hex).expect("valid mainnet tx")
    }

    fn proof(&self) -> PowFinalityProof {
        PowFinalityProof {
            tx: from_hex(&self.tx_hex),
            block_hash: from_hex(&self.block_hash_internal),
            merkle_branch: self
                .merkle_branch_internal
                .iter()
                .map(|h| from_hex(h))
                .collect(),
            tx_index: self.tx_index,
        }
    }
}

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
    block_hash: Vec<u8>,
    merkle_branch: Vec<Vec<u8>>,
    tx_index: u32,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
struct PowFinalityCert {
    block_height: u64,
    signature: Vec<u8>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct SubmitHeadersResult {
    accepted: u32,
    tip_height: u64,
    tip_hash: Vec<u8>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct TipInfo {
    height: u64,
    hash: Vec<u8>,
    time: u32,
    chainwork: Vec<u8>,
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
    Dogecoin,
    Cardano,
    Ethereum,
}

impl FinalityCanister {
    const ALL: [Self; 5] = [
        Self::Bitcoin,
        Self::Litecoin,
        Self::Dogecoin,
        Self::Cardano,
        Self::Ethereum,
    ];

    fn pkg_name(self) -> &'static str {
        match self {
            Self::Bitcoin => "finality_bitcoin",
            Self::Litecoin => "finality_litecoin",
            Self::Dogecoin => "finality_dogecoin",
            Self::Cardano => "finality_cardano",
            Self::Ethereum => "scrolls_ethereum",
        }
    }

    fn env_var(self) -> &'static str {
        match self {
            Self::Bitcoin => "FINALITY_BITCOIN_WASM",
            Self::Litecoin => "FINALITY_LITECOIN_WASM",
            Self::Dogecoin => "FINALITY_DOGECOIN_WASM",
            Self::Cardano => "FINALITY_CARDANO_WASM",
            Self::Ethereum => "SCROLLS_ETHEREUM_WASM",
        }
    }

    fn wasm(self) -> &'static [u8] {
        static BTC: OnceLock<Vec<u8>> = OnceLock::new();
        static LTC: OnceLock<Vec<u8>> = OnceLock::new();
        static DOGE: OnceLock<Vec<u8>> = OnceLock::new();
        static ADA: OnceLock<Vec<u8>> = OnceLock::new();
        static ETH: OnceLock<Vec<u8>> = OnceLock::new();
        let slot = match self {
            Self::Bitcoin => &BTC,
            Self::Litecoin => &LTC,
            Self::Dogecoin => &DOGE,
            Self::Cardano => &ADA,
            Self::Ethereum => &ETH,
        };
        slot.get_or_init(|| load_or_build_wasm(self.env_var(), self.pkg_name()))
    }

    fn init_arg(self, vetkd_key_name: &str) -> Vec<u8> {
        match self {
            Self::Bitcoin | Self::Litecoin | Self::Dogecoin | Self::Cardano => {
                encode_one(Some(InitArgs {
                    vetkd_key_name: Some(vetkd_key_name.to_string()),
                }))
                .expect("encode InitArgs")
            }
            Self::Ethereum => {
                encode_one(eth_fixture::deploy_config(Some(vetkd_key_name.to_string())))
                    .expect("encode EthDeployConfig")
            }
        }
    }

    fn upgrade_arg(self) -> Vec<u8> {
        match self {
            Self::Bitcoin | Self::Litecoin | Self::Dogecoin | Self::Cardano => {
                encode_one(None::<InitArgs>).expect("encode empty InitArgs")
            }
            Self::Ethereum => {
                encode_one(None::<EthDeployConfig>).expect("encode empty EthDeployConfig")
            }
        }
    }
}

/// An HTTP outcall a canister made, as `(method, url)`.
type Outcall = (CanisterHttpMethod, String);

/// Changes one verification pin of a `scrolls_ethereum` deploy config.
type PinChange = fn(&mut EthDeployConfig);

/// The cycles-forwarder payload: attached cycles, callee, method, then the candid argument.
fn forward_payload(callee: Principal, method: &str, candid_arg: &[u8], cycles: u128) -> Vec<u8> {
    let callee_bytes = callee.as_slice();
    let method_bytes = method.as_bytes();
    let mut raw =
        Vec::with_capacity(16 + 1 + callee_bytes.len() + 1 + method_bytes.len() + candid_arg.len());
    raw.extend_from_slice(&cycles.to_le_bytes());
    raw.push(u8::try_from(callee_bytes.len()).expect("principal fits in u8"));
    raw.extend_from_slice(callee_bytes);
    raw.push(u8::try_from(method_bytes.len()).expect("method fits in u8"));
    raw.extend_from_slice(method_bytes);
    raw.extend_from_slice(candid_arg);
    raw
}

/// Splits a cycles-forwarder reply into the decoded candid reply and the refunded cycles.
fn decode_forward_reply<R>(method: &str, reply: &[u8]) -> (R, u128)
where
    R: CandidType + for<'de> Deserialize<'de>,
{
    assert!(
        reply.len() >= 16,
        "forward({method}) reply too short ({} bytes)",
        reply.len()
    );
    let refunded = u128::from_le_bytes(reply[..16].try_into().unwrap());
    let decoded: R =
        decode_one(&reply[16..]).unwrap_or_else(|e| panic!("decode forward({method}) reply: {e}"));
    (decoded, refunded)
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
    static CACHE: OnceLock<Mutex<BTreeMap<String, Vec<u8>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = cache.lock().expect("cardano test wasm cache lock");
    if let Some(wasm) = guard.get(genesis_vk_hex) {
        return wasm.clone();
    }

    if let Ok(raw) = std::env::var("FINALITY_CARDANO_TEST_WASM") {
        let candidate = PathBuf::from(&raw);
        let path = if candidate.is_absolute() || candidate.exists() {
            candidate
        } else {
            repo_root().join(candidate)
        };
        let wasm = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("failed to read FINALITY_CARDANO_TEST_WASM={raw}: {e}"));
        guard.insert(genesis_vk_hex.to_string(), wasm.clone());
        return wasm;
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
    let wasm = std::fs::read(&wasm_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", wasm_path.display()));
    guard.insert(genesis_vk_hex.to_string(), wasm.clone());
    wasm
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

fn noop_canister_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| wat::parse_str("(module)").expect("empty WAT compiles"))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn from_hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex fixture")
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
            FinalityCanister::Bitcoin
            | FinalityCanister::Litecoin
            | FinalityCanister::Dogecoin
            | FinalityCanister::Cardano => {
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

    fn pow_tip(&self, id: Principal) -> TipInfo {
        let (tip,): (TipInfo,) = query_candid_as(&self.pic, id, Principal::anonymous(), "tip", ())
            .expect("tip query succeeds");
        tip
    }

    fn pow_submit_headers(
        &self,
        id: Principal,
        sender: Principal,
        headers: Vec<Vec<u8>>,
    ) -> Result<SubmitHeadersResult, String> {
        let (res,): (Result<SubmitHeadersResult, String>,) =
            update_candid_as(&self.pic, id, sender, "submit_headers", (headers,))
                .expect("submit_headers update is not rejected");
        res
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
        let raw = forward_payload(callee, method, &candid_arg, cycles);
        let reply = self
            .pic
            .update_call(self.forwarder_id, self.stranger, "forward", raw)
            .unwrap_or_else(|e| panic!("forward({method}) rejected: {e:?}"));
        decode_forward_reply(method, &reply)
    }

    /// Like [`Self::forward_with_cycles`], but answers every HTTP outcall the call makes with
    /// `answer` until it completes. Returns the decoded reply, the refunded cycles, and the
    /// outcalls in the order they were made.
    fn forward_with_cycles_answering_http<R>(
        &self,
        callee: Principal,
        method: &str,
        candid_arg: Vec<u8>,
        cycles: u128,
        mut answer: impl FnMut(&CanisterHttpRequest) -> CanisterHttpResponse,
    ) -> (R, u128, Vec<CanisterHttpRequest>)
    where
        R: CandidType + for<'de> Deserialize<'de>,
    {
        let raw = forward_payload(callee, method, &candid_arg, cycles);
        let message_id = self
            .pic
            .submit_call(self.forwarder_id, self.stranger, "forward", raw)
            .unwrap_or_else(|e| panic!("forward({method}) submit rejected: {e:?}"));
        let mut outcalls = Vec::new();
        for _ in 0..64 {
            self.pic.tick();
            for request in self.pic.get_canister_http() {
                let response = answer(&request);
                self.pic
                    .mock_canister_http_response(MockCanisterHttpResponse {
                        subnet_id: request.subnet_id,
                        request_id: request.request_id,
                        response,
                        additional_responses: vec![],
                    });
                outcalls.push(request);
            }
        }
        let reply = self
            .pic
            .await_call(message_id)
            .unwrap_or_else(|e| panic!("forward({method}) rejected: {e:?}"));
        let (decoded, refunded) = decode_forward_reply(method, &reply);
        (decoded, refunded, outcalls)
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

    /// `certify_final` with `proofs = None`, serving the beacon finality update and the
    /// `eth_getProof` response from `proofs` to the canister's HTTP outcalls. Returns the result,
    /// the refunded cycles, and the outcalls made, as `(method, url)`.
    fn certify_ethereum_fetching(
        &self,
        id: Principal,
        eth_tx_id: [u8; 32],
        proofs: &EthCertifyProofs,
        cycles: u128,
    ) -> (Result<Vec<u8>, String>, u128, Vec<Outcall>) {
        let arg = encode_args((eth_tx_id.to_vec(), None::<EthCertifyProofs>))
            .expect("encode eth certify_final args");
        let get_proof = eth_fixture::get_proof_response(proofs);
        let (res, refunded, outcalls) =
            self.forward_with_cycles_answering_http(id, "certify_final", arg, cycles, |request| {
                let body = match (&request.http_method, request.url.as_str()) {
                    (CanisterHttpMethod::GET, url)
                        if url.ends_with("/light_client/finality_update") =>
                    {
                        proofs.finality.clone()
                    }
                    (CanisterHttpMethod::POST, "https://execution.example") => get_proof.clone(),
                    (method, url) => panic!("unexpected outcall {method:?} {url}"),
                };
                CanisterHttpResponse::CanisterHttpReply(CanisterHttpReply {
                    status: 200,
                    headers: vec![],
                    body,
                })
            });
        let outcalls = outcalls
            .into_iter()
            .map(|request| (request.http_method, request.url))
            .collect();
        (res, refunded, outcalls)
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
        certify_proofs_signed_by(
            fin_slot,
            eth_tx_id,
            beam_block,
            finalized_block_number,
            COMMITTEE_SK,
        )
    }

    /// Like [`certify_proofs`] but signs the sync aggregate with `committee_sk`. Any key other
    /// than [`COMMITTEE_SK`] yields a structurally well-formed finality update that fails only at
    /// the BLS pairing, i.e. a forged proof the light client rejects.
    pub fn certify_proofs_signed_by(
        fin_slot: u64,
        eth_tx_id: &[u8; 32],
        beam_block: u64,
        finalized_block_number: u64,
        committee_sk: u64,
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
        let aggregate = aggregate_for(&attested, signature_slot, committee_sk);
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

    /// The `eth_getProof` JSON-RPC response carrying the account and storage proofs in `proofs`.
    pub fn get_proof_response(proofs: &EthCertifyProofs) -> Vec<u8> {
        let hex_list = |nodes: &[Vec<u8>]| -> Vec<String> {
            nodes
                .iter()
                .map(|node| format!("0x{}", hex::encode(node)))
                .collect()
        };
        let storage: Vec<serde_json::Value> = proofs
            .storage_proofs
            .iter()
            .map(|proof| {
                serde_json::json!({
                    "key": format!("0x{}", hex::encode(&proof.key)),
                    "proof": hex_list(&proof.proof),
                })
            })
            .collect();
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "accountProof": hex_list(&proofs.account_proof),
                "storageProof": storage,
            },
        })
        .to_string()
        .into_bytes()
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
fn controller_only_access_control_on_all_five_canisters() {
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
fn unset_secret_refuses_vkey_and_certify_final_with_full_cycle_refund_on_all_five_canisters() {
    let env = TestEnv::new();
    let fixtures = pow_mainnet_fixtures();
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
                let proof = fixtures.bitcoin.proof();
                let (res, refunded) = env.certify_pow(id, &proof, attached);
                (res.expect_err("unprovisioned btc must fail"), refunded)
            }
            FinalityCanister::Litecoin => {
                let proof = fixtures.litecoin.proof();
                let (res, refunded) = env.certify_pow(id, &proof, attached);
                (res.expect_err("unprovisioned ltc must fail"), refunded)
            }
            FinalityCanister::Dogecoin => {
                let proof = fixtures.dogecoin.proof();
                let (res, refunded) = env.certify_pow(id, &proof, attached);
                (res.expect_err("unprovisioned doge must fail"), refunded)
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
fn provisioning_hpke_binding_write_once_and_free_vkey_on_all_five_canisters() {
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
fn finality_bitcoin_header_chain_certify_final_pricing_freshness_and_heap_cache() {
    let env = TestEnv::new();
    let fixtures = pow_mainnet_fixtures();
    let btc = &fixtures.bitcoin;
    let headers = btc.header_bytes();
    let tip6_time = btc.header_time(5);
    env.set_unix_time_secs(tip6_time);

    let id = env.install(FinalityCanister::Bitcoin);
    env.provision_secret(id, &[0xb1; 32], [0x01; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Bitcoin, Principal::anonymous())
        .expect("vkey succeeds");

    assert_eq!(env.pow_tip(id).height, 979_776);

    let tx = btc.tx();
    let txid = tx.compute_txid().to_byte_array();
    let proof = btc.proof();
    let expected_msg = bitcoin_finality_message(&txid, btc.block_height);

    // Permissionless stranger submits 5 real mainnet headers with zero cycles (depth 5 < k = 6).
    let sub5 = env
        .pow_submit_headers(id, env.stranger, headers[..5].to_vec())
        .expect("submit 5 real mainnet bitcoin headers");
    assert_eq!(sub5.accepted, 5);
    assert_eq!(sub5.tip_height, 979_781);

    // Insufficient cycles -> rejected with 100% refund.
    let (res, refunded) = env.certify_pow(id, &proof, POW_CERTIFY_FEE - 1);
    let err = res.expect_err("insufficient cycles must fail");
    assert!(err.contains("5000000000"), "unexpected error: {err}");
    assert_eq!(refunded, POW_CERTIFY_FEE - 1);

    // Depth 5 < 6 -> exact 5B verification fee charged, excess refunded.
    let (res, refunded) = env.certify_pow(id, &proof, 15_000_000_000);
    assert!(
        res.unwrap_err().contains("insufficient depth"),
        "5 blocks must fail depth check"
    );
    assert_eq!(refunded, 15_000_000_000 - POW_CERTIFY_FEE);

    // Submit 6th header -> depth 6 and chainwork >= 6 * w_ref.
    let sub6 = env
        .pow_submit_headers(id, env.stranger, vec![headers[5].clone()])
        .expect("submit 6th bitcoin header");
    assert_eq!(sub6.accepted, 1);
    assert_eq!(sub6.tip_height, 979_782);

    // Valid mainnet proof with excess cycles -> exact 5B fee charged, excess refunded.
    let attached = 12_345_678_901u128;
    let (res, refunded) = env.certify_pow(id, &proof, attached);
    let cert1 = res.expect("valid bitcoin mainnet proof certifies");
    assert_eq!(cert1.block_height, btc.block_height);
    assert_eq!(cert1.signature.len(), SIGNATURE_LEN);
    assert_eq!(refunded, attached - POW_CERTIFY_FEE);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &bitcoin_finality_message(&txid, btc.block_height + 1),
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &litecoin_finality_message(&txid, btc.block_height),
        &cert1.signature
    ));

    // Second certify_final proves heap-cached keypair: fresh valid signature AND canister
    // cycle balance increases (no 26.15B vetKD call).
    let balance_before = env.pic.cycle_balance(id);
    let (res2, refunded2) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    let cert2 = res2.expect("second bitcoin certify_final succeeds");
    let balance_after = env.pic.cycle_balance(id);
    assert_eq!(refunded2, 0);
    assert_eq!(cert2.block_height, btc.block_height);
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

    // Idempotent duplicate header submission skips already-known headers.
    let dup = env
        .pow_submit_headers(id, env.stranger, headers[..5].to_vec())
        .expect("duplicate submission succeeds idempotently");
    assert_eq!(dup.accepted, 0);
    assert_eq!(dup.tip_height, 979_782);

    // 64-byte base_size() transaction is rejected by the canister's Merkle leaf guard.
    let tx_64 = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([7u8; 32]), 0),
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x6a; 4]),
        }],
    };
    assert_eq!(tx_64.base_size(), 64);
    let bad_64_proof = PowFinalityProof {
        tx: bitcoin::consensus::serialize(&tx_64),
        block_hash: proof.block_hash.clone(),
        merkle_branch: proof.merkle_branch.clone(),
        tx_index: proof.tx_index,
    };
    let (res_64, _) = env.certify_pow(id, &bad_64_proof, POW_CERTIFY_FEE);
    assert!(
        res_64.unwrap_err().contains("64-byte transactions"),
        "64-byte transaction must be rejected"
    );

    // 2h freshness boundary: still passes at tip.time + 2h, rejected at tip.time + 2h + 1s.
    env.set_unix_time_secs(tip6_time + TWO_HOURS_SECS);
    let (res_edge, _) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    res_edge.expect("certify_final succeeds at exact 2h freshness boundary");

    env.set_unix_time_secs(tip6_time + TWO_HOURS_SECS + 1);
    let (res_stale, refunded_stale) = env.certify_pow(id, &proof, 10_000_000_000);
    assert!(
        res_stale.unwrap_err().contains("stale header tip"),
        "tip older than 2h must be rejected"
    );
    assert_eq!(refunded_stale, 10_000_000_000 - POW_CERTIFY_FEE);
}

#[test]
fn finality_litecoin_header_chain_certify_final_pricing_freshness_and_heap_cache() {
    let env = TestEnv::new();
    let fixtures = pow_mainnet_fixtures();
    let ltc = &fixtures.litecoin;
    let headers = ltc.header_bytes();
    let tip24_time = ltc.header_time(23);
    env.set_unix_time_secs(tip24_time);

    let id = env.install(FinalityCanister::Litecoin);
    env.provision_secret(id, &[0x1c; 32], [0x02; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Litecoin, Principal::anonymous())
        .expect("vkey succeeds");

    assert_eq!(env.pow_tip(id).height, 3_231_648);

    let tx = ltc.tx();
    let txid = tx.compute_txid().to_byte_array();
    let proof = ltc.proof();
    let expected_msg = litecoin_finality_message(&txid, ltc.block_height);

    // Invalid Scrypt header fails PoW without mutating tip.
    let mut junk_ltc = headers[0].clone();
    junk_ltc[79] ^= 0xff;
    let junk_err = env
        .pow_submit_headers(id, env.stranger, vec![junk_ltc])
        .expect_err("invalid scrypt header must fail");
    assert!(junk_err.contains("Scrypt PoW"), "{junk_err}");
    assert_eq!(env.pow_tip(id).height, 3_231_648);

    // Submit 23 real mainnet Scrypt headers permissionlessly (depth 23 < k = 24).
    let sub23 = env
        .pow_submit_headers(id, env.stranger, headers[..23].to_vec())
        .expect("submit 23 real mainnet litecoin headers");
    assert_eq!(sub23.accepted, 23);
    assert_eq!(sub23.tip_height, 3_231_671);

    // Insufficient cycles -> rejected with 100% refund.
    let (res, refunded) = env.certify_pow(id, &proof, POW_CERTIFY_FEE - 1);
    let err = res.expect_err("insufficient cycles must fail");
    assert!(err.contains("5000000000"), "unexpected error: {err}");
    assert_eq!(refunded, POW_CERTIFY_FEE - 1);

    // Depth 23 < 24 -> exact 5B fee charged, excess refunded.
    let (res, refunded) = env.certify_pow(id, &proof, 15_000_000_000);
    assert!(res.unwrap_err().contains("insufficient depth"));
    assert_eq!(refunded, 15_000_000_000 - POW_CERTIFY_FEE);

    // Submit 24th header -> depth 24 and work >= 24 * w_ref.
    let sub24 = env
        .pow_submit_headers(id, env.stranger, vec![headers[23].clone()])
        .expect("submit 24th litecoin header");
    assert_eq!(sub24.accepted, 1);
    assert_eq!(sub24.tip_height, 3_231_672);

    // Valid mainnet proof with excess cycles -> exact 5B fee charged, excess refunded.
    let attached = 9_000_000_000u128;
    let (res, refunded) = env.certify_pow(id, &proof, attached);
    let cert1 = res.expect("valid litecoin mainnet proof certifies");
    assert_eq!(cert1.block_height, ltc.block_height);
    assert_eq!(cert1.signature.len(), SIGNATURE_LEN);
    assert_eq!(refunded, attached - POW_CERTIFY_FEE);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &litecoin_finality_message(&txid, ltc.block_height + 1),
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &bitcoin_finality_message(&txid, ltc.block_height),
        &cert1.signature
    ));

    // Second certify_final proves heap-cached keypair (no vetKD).
    let balance_before = env.pic.cycle_balance(id);
    let (res2, refunded2) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    let cert2 = res2.expect("second litecoin certify_final succeeds");
    let balance_after = env.pic.cycle_balance(id);
    assert_eq!(refunded2, 0);
    assert_eq!(cert2.block_height, ltc.block_height);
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

    // Stale tip past 2h freshness window fails closed.
    env.set_unix_time_secs(tip24_time + TWO_HOURS_SECS + 1);
    let (res_stale, _) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    assert!(res_stale.unwrap_err().contains("stale header tip"));
}

#[test]
fn finality_dogecoin_header_chain_auxpow_certify_final_pricing_freshness_and_heap_cache() {
    let env = TestEnv::new();
    let fixtures = pow_mainnet_fixtures();
    let doge = &fixtures.dogecoin;
    let headers = doge.header_bytes();
    let tip60_time = doge.header_time(59);
    env.set_unix_time_secs(tip60_time);

    let id = env.install(FinalityCanister::Dogecoin);
    env.provision_secret(id, &[0xd0; 32], [0x05; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Dogecoin, Principal::anonymous())
        .expect("vkey succeeds");

    assert_eq!(env.pow_tip(id).height, 6_507_432);

    let tx = doge.tx();
    let txid = tx.compute_txid().to_byte_array();
    let proof = doge.proof();
    let expected_msg = dogecoin_finality_message(&txid, doge.block_height);

    // Legacy 80-byte header without AuxPoW payload is rejected atomically.
    let legacy_err = env
        .pow_submit_headers(id, env.stranger, vec![headers[0][..80].to_vec()])
        .expect_err("legacy 80-byte dogecoin header must be rejected");
    assert!(legacy_err.contains("AuxPoW"), "{legacy_err}");
    assert_eq!(env.pow_tip(id).height, 6_507_432);

    // Submit 59 real mainnet AuxPoW + DigiShield headers in two batches (depth 59 < k = 60).
    let sub_a = env
        .pow_submit_headers(id, env.stranger, headers[..30].to_vec())
        .expect("submit first 30 dogecoin AuxPoW headers");
    assert_eq!(sub_a.accepted, 30);
    assert_eq!(sub_a.tip_height, 6_507_462);

    let sub_b = env
        .pow_submit_headers(id, env.stranger, headers[30..59].to_vec())
        .expect("submit next 29 dogecoin AuxPoW headers");
    assert_eq!(sub_b.accepted, 29);
    assert_eq!(sub_b.tip_height, 6_507_491);

    // Insufficient cycles -> rejected with 100% refund.
    let (res, refunded) = env.certify_pow(id, &proof, POW_CERTIFY_FEE - 1);
    let err = res.expect_err("insufficient cycles must fail");
    assert!(err.contains("5000000000"), "unexpected error: {err}");
    assert_eq!(refunded, POW_CERTIFY_FEE - 1);

    // Depth 59 < 60 -> exact 5B fee charged, excess refunded.
    let (res, refunded) = env.certify_pow(id, &proof, 15_000_000_000);
    assert!(res.unwrap_err().contains("insufficient depth"));
    assert_eq!(refunded, 15_000_000_000 - POW_CERTIFY_FEE);

    // Submit 60th AuxPoW header -> depth 60 and work >= 60 * w_ref.
    let sub60 = env
        .pow_submit_headers(id, env.stranger, vec![headers[59].clone()])
        .expect("submit 60th dogecoin AuxPoW header");
    assert_eq!(sub60.accepted, 1);
    assert_eq!(sub60.tip_height, 6_507_492);

    // Valid mainnet proof with excess cycles -> exact 5B fee charged, excess refunded.
    let attached = 11_000_000_000u128;
    let (res, refunded) = env.certify_pow(id, &proof, attached);
    let cert1 = res.expect("valid dogecoin mainnet proof certifies");
    assert_eq!(cert1.block_height, doge.block_height);
    assert_eq!(cert1.signature.len(), SIGNATURE_LEN);
    assert_eq!(refunded, attached - POW_CERTIFY_FEE);
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &dogecoin_finality_message(&txid, doge.block_height + 1),
        &cert1.signature
    ));
    assert!(!verify_falcon_finality(
        Some(&pk),
        &litecoin_finality_message(&txid, doge.block_height),
        &cert1.signature
    ));

    // Second certify_final proves heap-cached keypair (no vetKD).
    let balance_before = env.pic.cycle_balance(id);
    let (res2, refunded2) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    let cert2 = res2.expect("second dogecoin certify_final succeeds");
    let balance_after = env.pic.cycle_balance(id);
    assert_eq!(refunded2, 0);
    assert_eq!(cert2.block_height, doge.block_height);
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
        "[finality_dogecoin] 2nd certify_final cycle delta: +{delta} (before={balance_before}, after={balance_after})"
    );

    // Stale tip past 2h freshness window fails closed.
    env.set_unix_time_secs(tip60_time + TWO_HOURS_SECS + 1);
    let (res_stale, _) = env.certify_pow(id, &proof, POW_CERTIFY_FEE);
    assert!(res_stale.unwrap_err().contains("stale header tip"));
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

    // Upgrading clears heap signing cache but preserves the two-epoch VerifiedChain in stable
    // memory; lazy re-derivation restores the exact same Falcon keypair and certifies with n=0.
    env.upgrade_wasm(id, &wasm, FinalityCanister::Cardano.upgrade_arg());
    let cert3 = retry_if_deriving(CARDANO_BASE_FEE, || {
        env.certify_cardano(id, &cached_chain_proof, CARDANO_BASE_FEE)
    });
    assert_eq!(cert3.tx_body_hash, expected_hash.to_vec());
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert3.signature
    ));
}

#[test]
fn finality_cardano_stable_chain_upgrade_persistence_and_fail_closed() {
    let fixture = cardano_certify_fixture();
    let cert_hashes: Vec<String> = fixture
        .certificates
        .iter()
        .map(|raw| {
            let v: serde_json::Value = serde_json::from_str(raw).expect("valid cert json");
            v["hash"].as_str().expect("cert hash string").to_string()
        })
        .collect();
    assert_eq!(cert_hashes.len(), 4);

    // Build both Wasms before starting PocketIC so the server never idles out during compilation.
    let test_wasm = build_cardano_test_override_wasm(&fixture.genesis_vk);
    let mainnet_wasm = FinalityCanister::Cardano.wasm();

    let env = TestEnv::new();
    let secret = [0x6b; 32];
    let expected_cv = ByteBuf::from(check_value(&secret).to_vec());
    let id = env.install_wasm(
        &test_wasm,
        FinalityCanister::Cardano.init_arg(VETKD_KEY_NAME),
    );
    env.provision_secret(id, &secret, [0x44; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Cardano, Principal::anonymous())
        .expect("vkey succeeds");
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);

    let assert_hedge_untouched = |env: &TestEnv, id: Principal| {
        assert_eq!(
            env.hedge_status(id, env.controller),
            Ok(HedgeStatus {
                state: HedgeState::Ready,
                check_value: Some(expected_cv.clone()),
            }),
            "StableHedgeStore hedge secret must stay untouched across upgrade"
        );
        assert_eq!(
            env.query_public_key(id, FinalityCanister::Cardano, Principal::anonymous())
                .expect("cached vkey survives upgrade"),
            pk,
            "StableHedgeStore cached public key must stay untouched across upgrade"
        );
    };

    // Reinstall a no-op module (no pre_upgrade), inject raw stable memory, then upgrade to `wasm`
    // so `wasm`'s `post_upgrade` executes directly against `stable_bytes`.
    let upgrade_from_raw_stable =
        |env: &TestEnv, id: Principal, stable_bytes: Vec<u8>, wasm: &[u8]| {
            env.pic
                .reinstall_canister(
                    id,
                    noop_canister_wasm().to_vec(),
                    Vec::new(),
                    Some(env.controller),
                )
                .expect("reinstall noop canister succeeds");
            env.pic
                .set_stable_memory(id, stable_bytes, BlobCompression::NoCompression);
            env.upgrade_wasm(id, wasm, FinalityCanister::Cardano.upgrade_arg());
        };

    // 1. Existing canister with no persisted chain (MemoryId(3) unallocated) upgrades cleanly.
    let legacy_stable = env.pic.get_stable_memory(id);
    assert!(
        find_subslice(&legacy_stable, b"FCMC").is_none(),
        "freshly provisioned canister must not have a persisted chain snapshot yet"
    );
    upgrade_from_raw_stable(&env, id, legacy_stable, &test_wasm);
    for hash in &cert_hashes {
        assert!(!env.cardano_is_verified(id, hash));
    }
    assert_hedge_untouched(&env, id);

    // 2. Certificates added before upgrade survive upgrade_canister without replaying from genesis.
    let four_cert_fee = CARDANO_BASE_FEE + 4 * CARDANO_PER_CERT_FEE;
    let (add_res, add_refund) =
        env.add_cardano_certificates(id, fixture.certificates.clone(), four_cert_fee);
    add_res.expect("add 4-certificate Mithril chain");
    assert_eq!(add_refund, 0);
    assert!(!env.cardano_is_verified(id, &cert_hashes[0]));
    assert!(env.cardano_is_verified(id, &cert_hashes[1]));
    assert!(env.cardano_is_verified(id, &cert_hashes[2]));
    assert!(env.cardano_is_verified(id, &cert_hashes[3]));

    env.upgrade_wasm(id, &test_wasm, FinalityCanister::Cardano.upgrade_arg());
    assert!(!env.cardano_is_verified(id, &cert_hashes[0]));
    assert!(env.cardano_is_verified(id, &cert_hashes[1]));
    assert!(env.cardano_is_verified(id, &cert_hashes[2]));
    assert!(env.cardano_is_verified(id, &cert_hashes[3]));
    assert_hedge_untouched(&env, id);

    let expected_hash: [u8; 32] = from_hex(&fixture.tx_body_hash)
        .try_into()
        .expect("32-byte tx_body_hash");
    let expected_msg = cardano_finality_message(&expected_hash);
    let cached_chain_proof = CardanoFinalityProof {
        tx: from_hex(&fixture.tx_hex),
        certificates: Vec::new(),
        transactions_proof: fixture.transactions_proof.clone(),
    };
    let cert = retry_if_deriving(CARDANO_BASE_FEE, || {
        env.certify_cardano(id, &cached_chain_proof, CARDANO_BASE_FEE)
    });
    assert_eq!(cert.tx_body_hash, expected_hash.to_vec());
    assert!(verify_falcon_finality(
        Some(&pk),
        &expected_msg,
        &cert.signature
    ));

    let stable_with_chain = env.pic.get_stable_memory(id);
    let magic_offset = find_subslice(&stable_with_chain, b"FCMC")
        .expect("persisted VerifiedChain snapshot must exist in stable memory");

    // 3a. Corrupt JSON payload in MemoryId(3) fails closed to an empty chain without trapping.
    let mut corrupt_payload = stable_with_chain.clone();
    corrupt_payload[magic_offset + 12..magic_offset + 20].copy_from_slice(b"corrupt!");
    upgrade_from_raw_stable(&env, id, corrupt_payload, &test_wasm);
    for hash in &cert_hashes {
        assert!(!env.cardano_is_verified(id, hash));
    }
    assert_hedge_untouched(&env, id);

    // 3b. Mismatched schema version in header fails closed to an empty chain without trapping.
    let mut bad_version = stable_with_chain.clone();
    bad_version[magic_offset + 4..magic_offset + 8].copy_from_slice(&99u32.to_be_bytes());
    upgrade_from_raw_stable(&env, id, bad_version, &test_wasm);
    for hash in &cert_hashes {
        assert!(!env.cardano_is_verified(id, hash));
    }
    assert_hedge_untouched(&env, id);

    // 3c. Wrong-network snapshot fails closed to an empty chain without trapping.
    let mut wrong_network = stable_with_chain.clone();
    let net_needle = b"\"network\":\"mainnet\"";
    let net_rel = find_subslice(&wrong_network[magic_offset..], net_needle)
        .expect("snapshot JSON contains network field");
    let net_pos = magic_offset + net_rel;
    wrong_network[net_pos..net_pos + net_needle.len()].copy_from_slice(b"\"network\":\"preprod\"");
    upgrade_from_raw_stable(&env, id, wrong_network, &test_wasm);
    for hash in &cert_hashes {
        assert!(!env.cardano_is_verified(id, hash));
    }
    assert_hedge_untouched(&env, id);

    // 3d. Wrong-genesis upgrade (test genesis_vk -> mainnet MITHRIL_GENESIS_VK) fails closed
    // without trapping, preserves StableHedgeStore, and accepts the mainnet genesis certificate.
    upgrade_from_raw_stable(&env, id, stable_with_chain, &test_wasm);
    assert!(env.cardano_is_verified(id, &cert_hashes[3]));
    for _ in 0..10 {
        env.pic.tick();
    }
    env.upgrade_wasm(id, mainnet_wasm, FinalityCanister::Cardano.upgrade_arg());
    for hash in &cert_hashes {
        assert!(!env.cardano_is_verified(id, hash));
    }
    assert_hedge_untouched(&env, id);

    let one_cert_fee = CARDANO_BASE_FEE + CARDANO_PER_CERT_FEE;
    let (res, refunded) = env.add_cardano_certificates(
        id,
        vec![CARDANO_GENESIS_CERTIFICATE.to_string()],
        one_cert_fee,
    );
    res.expect("mainnet genesis verifies after fail-closed reset");
    assert_eq!(refunded, 0);
    assert!(env.cardano_is_verified(id, CARDANO_GENESIS_HASH));

    for _ in 0..10 {
        env.pic.tick();
    }
    env.upgrade_wasm(id, mainnet_wasm, FinalityCanister::Cardano.upgrade_arg());
    assert!(env.cardano_is_verified(id, CARDANO_GENESIS_HASH));
    assert_hedge_untouched(&env, id);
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

/// `certify_final` takes the 5B signing fee upfront, before verifying supplied proofs, so a forged
/// proof is either rejected at the cycle gate (0 cycles -> full refund, no verification) or pays the
/// 5B when it fails verification (matching the Bitcoin/Litecoin/Cardano canisters). Cache hits for an
/// already-certified id stay free, including when `proofs` is omitted (no fetch).
#[test]
fn scrolls_ethereum_charges_the_signing_fee_before_verifying_proofs() {
    let env = TestEnv::new();
    let bootstrap_slot = eth_fixture::aligned_bootstrap_slot(&env.pic);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(bootstrap_slot));
    let id = env.install(FinalityCanister::Ethereum);
    env.eth_reset_checkpoint(id, eth_fixture::bootstrap_bytes(bootstrap_slot));
    env.provision_secret(id, &[0xe7; 32], [0x04; 32]);

    // (0) `proofs = None` with only the signing fee attached: rejected before any fetch, and the
    // first rejection already names the full price (fetch quote plus signing fee).
    let underfunded_tx_id = [0x11u8; 32];
    let (res, refunded) = env.certify_ethereum(id, underfunded_tx_id, None, ETH_SIGN_FEE);
    let err = res.expect_err("an underfunded fetch call must be rejected");
    let full_price = certification_price(&err);
    assert!(
        full_price > ETH_SIGN_FEE,
        "the first rejection must include the fetch quote, got: {err}"
    );
    assert_eq!(
        refunded, ETH_SIGN_FEE,
        "a rejected fetch call must refund every attached cycle, keeping none"
    );
    // One cycle short of the full price covers the fetch quote, so the call reaches the combined
    // gate, which rejects it and keeps none of its cycles.
    let (res, refunded) = env.certify_ethereum(id, underfunded_tx_id, None, full_price - 1);
    let err = res.expect_err("a fetch call one cycle short must be rejected");
    assert!(
        err.contains("certification requires"),
        "expected the combined cycle gate, got: {err}"
    );
    assert_eq!(certification_price(&err), full_price);
    assert_eq!(
        refunded,
        full_price - 1,
        "a fetch call rejected at the combined gate must refund every attached cycle"
    );

    // A forged finality update: well-formed, 342-bit participation, but signed by a key the
    // bootstrapped sync committee does not hold, so it fails only at the BLS pairing.
    let forged_tx_id = [0x44u8; 32];
    let (forged_slot, forged) =
        eth_fixture::certify_proofs_signed_by(bootstrap_slot + 32, &forged_tx_id, 100, 150, 99);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(forged_slot));

    // (1) 0-cycle forged supplied-proofs: rejected at the fee gate before any verification, 100% refund.
    let (res, refunded) = env.certify_ethereum(id, forged_tx_id, Some(forged.clone()), 0);
    let err = res.expect_err("0-cycle forged proof must be rejected");
    assert!(
        err.contains("5000000000"),
        "expected a cycle-fee error, got: {err}"
    );
    assert_eq!(refunded, 0);

    // (2) Forged supplied-proofs with enough cycles: fails verification, but the 5B is charged.
    let attached = 8_500_000_000u128;
    let (res, refunded) = env.certify_ethereum(id, forged_tx_id, Some(forged), attached);
    let err = res.expect_err("forged proof must fail verification");
    assert!(
        !err.contains("5000000000"),
        "should fail at verification, not the fee gate: {err}"
    );
    assert_eq!(
        refunded,
        attached - ETH_SIGN_FEE,
        "a forged proof that reaches verification must still pay the 5B signing fee"
    );

    // (2b) A malformed supplied proof (a storage key that is neither the beam slot nor the ERC-1967
    // slot) fails the cheap shape checks before the fee gate, so every attached cycle is refunded.
    let malformed_tx_id = [0x45u8; 32];
    let (_, mut malformed) =
        eth_fixture::certify_proofs(bootstrap_slot + 32, &malformed_tx_id, 100, 150);
    malformed.storage_proofs[0].key = vec![0x99; 32];
    let (res, refunded) = env.certify_ethereum(id, malformed_tx_id, Some(malformed), attached);
    let err = res.expect_err("a malformed storage proof key must be rejected");
    assert!(
        err.contains("storage proof key"),
        "expected the shape check, got: {err}"
    );
    assert_eq!(
        refunded, attached,
        "a shape error must be rejected before the fee gate, keeping none of the cycles"
    );

    // (3) Cache hits are free, including with `proofs = None`. First certify a valid id for 5B.
    let good_tx_id = [0x55u8; 32];
    let (good_slot, good) = eth_fixture::certify_proofs(bootstrap_slot + 64, &good_tx_id, 100, 150);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(good_slot));
    let (res, refunded) = env.certify_ethereum(id, good_tx_id, Some(good.clone()), ETH_SIGN_FEE);
    let sig = res.expect("valid proof certifies");
    assert_eq!(refunded, 0);

    // Replay with 0 cycles and supplied proofs: cached, free.
    let (res, refunded) = env.certify_ethereum(id, good_tx_id, Some(good), 0);
    assert_eq!(res.expect("cached replay with proofs succeeds"), sig);
    assert_eq!(refunded, 0);

    // Replay with 0 cycles and NO proofs: still a cache hit, returned before any fetch, free.
    let (res, refunded) = env.certify_ethereum(id, good_tx_id, None, 0);
    assert_eq!(res.expect("cached replay without proofs succeeds"), sig);
    assert_eq!(refunded, 0);
}

/// The total price named by a `certify_final` cycle-gate rejection
/// (`"... certification requires {price} cycles, attached {attached}"`).
fn certification_price(err: &str) -> u128 {
    err.split_once("certification requires ")
        .and_then(|(_, rest)| rest.split_once(' '))
        .and_then(|(price, _)| price.parse().ok())
        .unwrap_or_else(|| panic!("not a certification cycle-gate error: {err}"))
}

/// An uncached `proofs = None` call fetches the finality update and the `eth_getProof` proof,
/// charges the fetch quote plus the 5B signing fee exactly once, and refunds the rest.
#[test]
fn scrolls_ethereum_fetch_path_charges_the_fetch_quote_and_signing_fee_once() {
    let env = TestEnv::new();
    let bootstrap_slot = eth_fixture::aligned_bootstrap_slot(&env.pic);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(bootstrap_slot));
    let id = env.install(FinalityCanister::Ethereum);
    env.eth_reset_checkpoint(id, eth_fixture::bootstrap_bytes(bootstrap_slot));
    env.provision_secret(id, &[0xe7; 32], [0x04; 32]);
    let pk = env
        .query_public_key(id, FinalityCanister::Ethereum, Principal::anonymous())
        .expect("finality_public_key succeeds");

    let eth_tx_id = [0x66u8; 32];
    let (sig_slot, proofs) = eth_fixture::certify_proofs(bootstrap_slot + 32, &eth_tx_id, 100, 150);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(sig_slot));

    let (res, refunded) = env.certify_ethereum(id, eth_tx_id, None, 0);
    let price = certification_price(&res.expect_err("a 0-cycle fetch call must be rejected"));
    assert_eq!(refunded, 0);
    assert!(
        price > ETH_SIGN_FEE,
        "the price must include the fetch quote"
    );

    let excess = 1_234_567_890u128;
    let (res, refunded, outcalls) =
        env.certify_ethereum_fetching(id, eth_tx_id, &proofs, price + excess);
    let sig = res.expect("a funded fetch call certifies");
    assert_eq!(
        refunded, excess,
        "the fetch quote plus the signing fee must be charged exactly once"
    );
    assert_eq!(
        outcalls,
        vec![
            (
                CanisterHttpMethod::GET,
                "https://beacon.example/eth/v1/beacon/light_client/finality_update".to_string()
            ),
            (
                CanisterHttpMethod::POST,
                "https://execution.example".to_string()
            ),
        ],
        "the finality update is in a covered period, so no light-client update is fetched"
    );
    let msg =
        ethereum_finality_message(eth_fixture::CHAIN_ID, &eth_fixture::CHARMS_ADDR, &eth_tx_id);
    assert!(verify_falcon_finality(Some(&pk), &msg, &sig));

    // The fetched signature is cached: a replay without proofs is free and makes no outcall.
    let (res, refunded) = env.certify_ethereum(id, eth_tx_id, None, 0);
    assert_eq!(res.expect("cached replay succeeds"), sig);
    assert_eq!(refunded, 0);
}

/// The early cache return runs before the weak-subjectivity check, so an id certified while the
/// checkpoint was fresh is still served, for free, after the window closes. No new signature is
/// issued there: a cache miss at the same time is refused by the window check with a full refund.
#[test]
fn scrolls_ethereum_cache_hit_is_served_after_the_weak_subjectivity_window() {
    let env = TestEnv::new();
    let bootstrap_slot = eth_fixture::aligned_bootstrap_slot(&env.pic);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(bootstrap_slot));
    let id = env.install(FinalityCanister::Ethereum);
    env.eth_reset_checkpoint(id, eth_fixture::bootstrap_bytes(bootstrap_slot));
    env.provision_secret(id, &[0xe7; 32], [0x04; 32]);

    let fin_slot = bootstrap_slot + 32;
    let cached_tx_id = [0x77u8; 32];
    let (sig_slot, cached) = eth_fixture::certify_proofs(fin_slot, &cached_tx_id, 100, 150);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(sig_slot));
    let (res, refunded) =
        env.certify_ethereum(id, cached_tx_id, Some(cached.clone()), ETH_SIGN_FEE);
    let sig = res.expect("valid proof certifies");
    assert_eq!(refunded, 0);

    let expired_slot = fin_slot + (eth_fixture::WS_PERIOD_EPOCHS + 2) * 32;
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(expired_slot));

    let fresh_tx_id = [0x78u8; 32];
    let (_, fresh) = eth_fixture::certify_proofs(fin_slot, &fresh_tx_id, 100, 150);
    let attached = 8_500_000_000u128;
    let (res, refunded) = env.certify_ethereum(id, fresh_tx_id, Some(fresh), attached);
    let err = res.expect_err("a cache miss outside the window must be refused");
    assert!(
        err.contains("weak subjectivity"),
        "expected the weak-subjectivity check, got: {err}"
    );
    assert_eq!(refunded, attached);

    let (res, refunded) = env.certify_ethereum(id, cached_tx_id, Some(cached), 0);
    assert_eq!(res.expect("cached id with proofs is served"), sig);
    assert_eq!(refunded, 0);
    let (res, refunded) = env.certify_ethereum(id, cached_tx_id, None, 0);
    assert_eq!(res.expect("cached id without proofs is served"), sig);
    assert_eq!(refunded, 0);
}

/// An upgrade that changes any verification pin (`charms`, `implementation`, `proxy_code_hash`,
/// `beam_source_slot`) clears the signature cache, so a previously cached id is no longer served
/// for free. An upgrade that keeps every pin keeps the cache.
#[test]
fn scrolls_ethereum_verification_pin_change_on_upgrade_clears_the_signature_cache() {
    let env = TestEnv::new();
    let bootstrap_slot = eth_fixture::aligned_bootstrap_slot(&env.pic);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(bootstrap_slot));
    let id = env.install(FinalityCanister::Ethereum);
    env.eth_reset_checkpoint(id, eth_fixture::bootstrap_bytes(bootstrap_slot));
    env.provision_secret(id, &[0xe7; 32], [0x04; 32]);
    let pinned = || eth_fixture::deploy_config(Some(VETKD_KEY_NAME.to_string()));
    let upgrade_with = |config: Option<EthDeployConfig>| {
        let wasm = FinalityCanister::Ethereum.wasm();
        env.upgrade_wasm(
            id,
            wasm,
            encode_one(config).expect("encode EthDeployConfig"),
        );
        for _ in 0..10 {
            env.pic.tick();
        }
    };
    let certify_and_cache = |round: u64, eth_tx_id: [u8; 32]| {
        let (sig_slot, proofs) =
            eth_fixture::certify_proofs(bootstrap_slot + 32 * round, &eth_tx_id, 100, 150);
        env.set_unix_time_secs(eth_fixture::slot_unix_secs(sig_slot));
        let (res, refunded) =
            env.certify_ethereum(id, eth_tx_id, Some(proofs.clone()), ETH_SIGN_FEE);
        let sig = res.expect("valid proof certifies");
        assert_eq!(refunded, 0);
        let (res, refunded) = env.certify_ethereum(id, eth_tx_id, None, 0);
        assert_eq!(res.expect("cached replay is free"), sig);
        assert_eq!(refunded, 0);
        sig
    };

    // Control: upgrades without a config, or with the same pins, keep the cache.
    let control_tx_id = [0x80u8; 32];
    let sig = certify_and_cache(1, control_tx_id);
    upgrade_with(None);
    upgrade_with(Some(pinned()));
    let (res, refunded) = env.certify_ethereum(id, control_tx_id, None, 0);
    assert_eq!(res.expect("unchanged pins keep the cache"), sig);
    assert_eq!(refunded, 0);

    let changes: [(&str, PinChange); 4] = [
        ("charms", |config| config.charms = vec![0x12; 20]),
        ("implementation", |config| {
            config.implementation = vec![0x34; 20]
        }),
        ("proxy_code_hash", |config| {
            config.proxy_code_hash = vec![0x45; 32]
        }),
        ("beam_source_slot", |config| config.beam_source_slot += 1),
    ];
    for (round, (pin, change)) in (2u64..).zip(changes) {
        let eth_tx_id = [0x80 + round as u8; 32];
        certify_and_cache(round, eth_tx_id);
        let mut config = pinned();
        change(&mut config);
        upgrade_with(Some(config));
        // `proofs = None` with 0 cycles: a cache hit is free, a miss is refused at the fee gate.
        let (res, refunded) = env.certify_ethereum(id, eth_tx_id, None, 0);
        let err = res.expect_err("a pin change must clear the signature cache");
        assert!(
            err.contains("certification requires"),
            "changing `{pin}` must turn a cached id into a paid cache miss, got: {err}"
        );
        assert_eq!(refunded, 0);
        upgrade_with(Some(pinned()));
    }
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
fn upgrade_persistence_warmup_lazy_rederivation_and_reinstall_reset_on_all_five_canisters() {
    let env = TestEnv::new();
    let fixtures = pow_mainnet_fixtures();
    let secret = [0x5a; 32];
    let expected_cv = ByteBuf::from(check_value(&secret).to_vec());

    let btc_tip_time = fixtures.bitcoin.header_time(5);
    let ltc_tip_time = fixtures.litecoin.header_time(23);
    let doge_tip_time = fixtures.dogecoin.header_time(59);

    let btc_id = env.install(FinalityCanister::Bitcoin);
    let ltc_id = env.install(FinalityCanister::Litecoin);
    let doge_id = env.install(FinalityCanister::Dogecoin);
    let ada_id = env.install(FinalityCanister::Cardano);
    let eth_id = env.install(FinalityCanister::Ethereum);

    // Sync headers onto BTC, LTC, and DOGE BEFORE upgrading to prove header-tree persistence.
    env.set_unix_time_secs(btc_tip_time);
    env.pow_submit_headers(
        btc_id,
        env.stranger,
        fixtures.bitcoin.header_bytes()[..6].to_vec(),
    )
    .expect("sync bitcoin headers before upgrade");
    assert_eq!(env.pow_tip(btc_id).height, 979_782);

    let canisters = [
        (btc_id, FinalityCanister::Bitcoin),
        (ltc_id, FinalityCanister::Litecoin),
        (doge_id, FinalityCanister::Dogecoin),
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

    // --- Upgrade path A: BTC (at BTC tip time) ---
    env.upgrade(btc_id, FinalityCanister::Bitcoin);
    assert_eq!(
        env.pow_tip(btc_id).height,
        979_782,
        "btc header tree must survive upgrade"
    );
    assert_eq!(
        env.hedge_status(btc_id, env.controller),
        Ok(HedgeStatus {
            state: HedgeState::Ready,
            check_value: Some(expected_cv.clone()),
        })
    );
    assert_eq!(
        env.query_public_key(btc_id, FinalityCanister::Bitcoin, Principal::anonymous())
            .unwrap(),
        pks_before[0]
    );
    for _ in 0..10 {
        env.pic.tick();
    }
    let btc_tx = fixtures.bitcoin.tx();
    let btc_proof = fixtures.bitcoin.proof();
    let btc_msg = bitcoin_finality_message(
        &btc_tx.compute_txid().to_byte_array(),
        fixtures.bitcoin.block_height,
    );
    let btc_bal_before = env.pic.cycle_balance(btc_id);
    let (btc_cert, btc_refund) = env.certify_pow(btc_id, &btc_proof, POW_CERTIFY_FEE);
    let btc_cert = btc_cert.expect("warm post-upgrade btc certify_final succeeds without resync");
    assert_eq!(btc_refund, 0);
    assert!(verify_falcon_finality(
        Some(&pks_before[0]),
        &btc_msg,
        &btc_cert.signature
    ));
    assert!(env.pic.cycle_balance(btc_id) > btc_bal_before);

    // Immediate post-upgrade lazy re-derivation on BTC (no ticks).
    env.upgrade(btc_id, FinalityCanister::Bitcoin);
    assert_eq!(env.pow_tip(btc_id).height, 979_782);
    let btc_lazy = retry_if_deriving(POW_CERTIFY_FEE, || {
        env.certify_pow(btc_id, &btc_proof, POW_CERTIFY_FEE)
    });
    assert!(verify_falcon_finality(
        Some(&pks_before[0]),
        &btc_msg,
        &btc_lazy.signature
    ));

    // --- Upgrade path A+B: LTC (advance clock to LTC tip time) ---
    env.set_unix_time_secs(ltc_tip_time);
    env.pow_submit_headers(
        ltc_id,
        env.stranger,
        fixtures.litecoin.header_bytes()[..24].to_vec(),
    )
    .expect("sync litecoin headers before upgrade");
    env.upgrade(ltc_id, FinalityCanister::Litecoin);
    assert_eq!(
        env.pow_tip(ltc_id).height,
        3_231_672,
        "ltc header tree must survive upgrade"
    );
    assert_eq!(
        env.query_public_key(ltc_id, FinalityCanister::Litecoin, Principal::anonymous())
            .unwrap(),
        pks_before[1]
    );
    for _ in 0..10 {
        env.pic.tick();
    }
    let ltc_tx = fixtures.litecoin.tx();
    let ltc_proof = fixtures.litecoin.proof();
    let ltc_msg = litecoin_finality_message(
        &ltc_tx.compute_txid().to_byte_array(),
        fixtures.litecoin.block_height,
    );
    let ltc_bal_before = env.pic.cycle_balance(ltc_id);
    let (ltc_cert, ltc_refund) = env.certify_pow(ltc_id, &ltc_proof, POW_CERTIFY_FEE);
    let ltc_cert = ltc_cert.expect("warm post-upgrade ltc certify_final succeeds without resync");
    assert_eq!(ltc_refund, 0);
    assert!(verify_falcon_finality(
        Some(&pks_before[1]),
        &ltc_msg,
        &ltc_cert.signature
    ));
    assert!(env.pic.cycle_balance(ltc_id) > ltc_bal_before);

    env.upgrade(ltc_id, FinalityCanister::Litecoin);
    let ltc_lazy = retry_if_deriving(POW_CERTIFY_FEE, || {
        env.certify_pow(ltc_id, &ltc_proof, POW_CERTIFY_FEE)
    });
    assert!(verify_falcon_finality(
        Some(&pks_before[1]),
        &ltc_msg,
        &ltc_lazy.signature
    ));

    // --- Upgrade path A+B: DOGE (advance clock to DOGE tip time) ---
    env.set_unix_time_secs(doge_tip_time);
    let doge_headers = fixtures.dogecoin.header_bytes();
    env.pow_submit_headers(doge_id, env.stranger, doge_headers[..30].to_vec())
        .expect("sync doge headers 1..30 before upgrade");
    env.pow_submit_headers(doge_id, env.stranger, doge_headers[30..60].to_vec())
        .expect("sync doge headers 31..60 before upgrade");
    env.upgrade(doge_id, FinalityCanister::Dogecoin);
    assert_eq!(
        env.pow_tip(doge_id).height,
        6_507_492,
        "doge header tree must survive upgrade"
    );
    assert_eq!(
        env.query_public_key(doge_id, FinalityCanister::Dogecoin, Principal::anonymous())
            .unwrap(),
        pks_before[2]
    );
    for _ in 0..10 {
        env.pic.tick();
    }
    let doge_tx = fixtures.dogecoin.tx();
    let doge_proof = fixtures.dogecoin.proof();
    let doge_msg = dogecoin_finality_message(
        &doge_tx.compute_txid().to_byte_array(),
        fixtures.dogecoin.block_height,
    );
    let doge_bal_before = env.pic.cycle_balance(doge_id);
    let (doge_cert, doge_refund) = env.certify_pow(doge_id, &doge_proof, POW_CERTIFY_FEE);
    let doge_cert =
        doge_cert.expect("warm post-upgrade doge certify_final succeeds without resync");
    assert_eq!(doge_refund, 0);
    assert!(verify_falcon_finality(
        Some(&pks_before[2]),
        &doge_msg,
        &doge_cert.signature
    ));
    assert!(env.pic.cycle_balance(doge_id) > doge_bal_before);

    env.upgrade(doge_id, FinalityCanister::Dogecoin);
    let doge_lazy = retry_if_deriving(POW_CERTIFY_FEE, || {
        env.certify_pow(doge_id, &doge_proof, POW_CERTIFY_FEE)
    });
    assert!(verify_falcon_finality(
        Some(&pks_before[2]),
        &doge_msg,
        &doge_lazy.signature
    ));

    // --- Upgrade path A+B: ADA + ETH ---
    env.upgrade(ada_id, FinalityCanister::Cardano);
    assert_eq!(
        env.query_public_key(ada_id, FinalityCanister::Cardano, Principal::anonymous())
            .unwrap(),
        pks_before[3]
    );

    let bootstrap_slot = eth_fixture::aligned_bootstrap_slot(&env.pic);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(bootstrap_slot));
    env.eth_reset_checkpoint(eth_id, eth_fixture::bootstrap_bytes(bootstrap_slot));
    env.upgrade(eth_id, FinalityCanister::Ethereum);
    assert_eq!(
        env.query_public_key(eth_id, FinalityCanister::Ethereum, Principal::anonymous())
            .unwrap(),
        pks_before[4]
    );
    for _ in 0..10 {
        env.pic.tick();
    }

    let eth_tx_warm = [0x41u8; 32];
    let (eth_sig_slot_warm, eth_proofs_warm) =
        eth_fixture::certify_proofs(bootstrap_slot + 32, &eth_tx_warm, 100, 150);
    env.set_unix_time_secs(eth_fixture::slot_unix_secs(eth_sig_slot_warm));
    let eth_bal_before = env.pic.cycle_balance(eth_id);
    let (eth_sig_warm, eth_refund) =
        env.certify_ethereum(eth_id, eth_tx_warm, Some(eth_proofs_warm), ETH_SIGN_FEE);
    let eth_sig_warm = eth_sig_warm.expect("warm post-upgrade eth certify_final succeeds");
    assert_eq!(eth_refund, 0);
    let eth_msg_warm = ethereum_finality_message(
        eth_fixture::CHAIN_ID,
        &eth_fixture::CHARMS_ADDR,
        &eth_tx_warm,
    );
    assert!(verify_falcon_finality(
        Some(&pks_before[4]),
        &eth_msg_warm,
        &eth_sig_warm
    ));
    assert!(env.pic.cycle_balance(eth_id) > eth_bal_before);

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
        Some(&pks_before[4]),
        &eth_msg_lazy,
        &eth_lazy
    ));

    // --- Reinstall reset + deterministic key recovery with the same secret S (all 5 canisters) ---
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
        match kind {
            FinalityCanister::Bitcoin => assert_eq!(env.pow_tip(id).height, 979_776),
            FinalityCanister::Litecoin => assert_eq!(env.pow_tip(id).height, 3_231_648),
            FinalityCanister::Dogecoin => assert_eq!(env.pow_tip(id).height, 6_507_432),
            FinalityCanister::Cardano | FinalityCanister::Ethereum => {}
        }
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

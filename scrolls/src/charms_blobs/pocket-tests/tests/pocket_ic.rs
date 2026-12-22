use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    time::Duration,
};

use candid::{CandidType, Deserialize, Principal, decode_one, encode_one};
use ic_http_certification::{
    CERTIFICATE_EXPRESSION_HEADER_NAME, CERTIFICATE_HEADER_NAME, HeaderField, HttpRequest, Method,
    StatusCode,
};
use pocket_ic::{
    PocketIc, PocketIcBuilder,
    common::rest::{CanisterCyclesCostSchedule, ExtendedSubnetConfigSet, SubnetSpec},
    query_candid_as, update_candid_as,
};
use serde_bytes::{ByteArray, ByteBuf};

const DEFAULT_MAX_BLOB_BYTES: u32 = 2 * 1024 * 1024;
const MAX_BLOB_BYTES_LIMIT: u32 = 3 * 1024 * 1024 - 1024;
const DEFAULT_BASE_FEE_CYCLES: u128 = 50_000_000;
const DEFAULT_CYCLES_PER_BYTE: u128 = 50_000;
const CSP_SANDBOX: &str = "default-src 'none'; sandbox";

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
  (data (i32.const 0) "put")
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
  (func $call_put
    (local $total i32)
    (local $callee_len i32)
    (local $arg_off i32)
    (local $arg_len i32)
    (local.set $total (call $arg_size))
    (call $arg_copy (i32.const 64) (i32.const 0) (local.get $total))
    (local.set $callee_len (i32.load8_u (i32.const 80)))
    (local.set $arg_off (i32.add (i32.const 81) (local.get $callee_len)))
    (local.set $arg_len (i32.sub (local.get $total) (i32.add (i32.const 17) (local.get $callee_len))))
    (call $call_new
      (i32.const 81) (local.get $callee_len)
      (i32.const 0) (i32.const 3)
      (i32.const 0) (i32.const 0)
      (i32.const 1) (i32.const 0))
    (call $call_cycles_add128
      (i64.load (i32.const 72))
      (i64.load (i32.const 64)))
    (call $call_data_append (local.get $arg_off) (local.get $arg_len))
    (if (call $call_perform)
      (then (call $reject (i32.const 0) (i32.const 3)))))
  (export "canister_update call_put" (func $call_put)))
"#;

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
struct Config {
    max_blob_bytes: u32,
    base_fee_cycles: u128,
    cycles_per_byte: u128,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            base_fee_cycles: DEFAULT_BASE_FEE_CYCLES,
            cycles_per_byte: DEFAULT_CYCLES_PER_BYTE,
        }
    }
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ConfigUpdate {
    max_blob_bytes: Option<u32>,
    base_fee_cycles: Option<u128>,
    cycles_per_byte: Option<u128>,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Stats {
    blob_count: u64,
    total_bytes: u64,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
enum PutError {
    EmptyBlob,
    BlobTooLarge { size: u64, max_bytes: u64 },
    InsufficientCycles { required: u128, available: u128 },
    FeeOverflow,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigError {
    Unauthorized,
    InvalidMaxBlobBytes,
}

#[derive(CandidType, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
struct StreamingToken {
    hash: ByteArray<32>,
    offset: u32,
    hex: bool,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct StreamingCallbackHttpResponse {
    body: ByteBuf,
    token: Option<StreamingToken>,
}

candid::define_function!(
    StreamingCallback : (StreamingToken) -> (StreamingCallbackHttpResponse) query
);

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
enum StreamingStrategy {
    Callback {
        callback: StreamingCallback,
        token: StreamingToken,
    },
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
struct CanisterHttpResponse {
    status_code: u16,
    headers: Vec<HeaderField>,
    body: ByteBuf,
    upgrade: Option<bool>,
    streaming_strategy: Option<StreamingStrategy>,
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

fn charms_blobs_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        if let Ok(raw) = std::env::var("CHARMS_BLOBS_WASM") {
            let candidate = PathBuf::from(&raw);
            let path = if candidate.is_absolute() || candidate.exists() {
                candidate
            } else {
                repo_root().join(candidate)
            };
            return std::fs::read(&path)
                .unwrap_or_else(|e| panic!("failed to read CHARMS_BLOBS_WASM={raw}: {e}"));
        }

        let scrolls_dir = repo_root().join("scrolls");
        let wasm_path = scrolls_dir.join("target/wasm32-unknown-unknown/release/charms_blobs.wasm");
        let status = Command::new("cargo")
            .args([
                "build",
                "--target",
                "wasm32-unknown-unknown",
                "--release",
                "--manifest-path",
            ])
            .arg(scrolls_dir.join("Cargo.toml"))
            .args(["-p", "charms_blobs", "--locked"])
            .status()
            .expect("failed to invoke cargo build for charms_blobs");
        assert!(
            status.success(),
            "cargo build for charms_blobs failed with {status}"
        );
        std::fs::read(&wasm_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", wasm_path.display()))
    })
}

fn cycles_forwarder_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        wat::parse_str(CYCLES_FORWARDER_WAT).expect("CYCLES_FORWARDER_WAT compiles")
    })
}

struct Env {
    pic: PocketIc,
    blobs_id: Principal,
    caller_id: Principal,
    controller: Principal,
    stranger: Principal,
}

impl Env {
    fn new(init: Option<ConfigUpdate>) -> Self {
        let pic = PocketIcBuilder::new()
            .with_nns_subnet()
            .with_application_subnet()
            .build();
        Self::install_on(pic, init)
    }

    fn new_free_cycles(init: Option<ConfigUpdate>) -> Self {
        let config = ExtendedSubnetConfigSet {
            nns: Some(SubnetSpec::default()),
            application: vec![
                SubnetSpec::default().with_cost_schedule(CanisterCyclesCostSchedule::Free),
            ],
            ..Default::default()
        };
        let pic = PocketIcBuilder::new_with_config(config).build();
        Self::install_on(pic, init)
    }

    fn install_on(pic: PocketIc, init: Option<ConfigUpdate>) -> Self {
        let subnet = pic.topology().get_app_subnets()[0];
        let controller = principal(0xc0);
        let stranger = principal(0x55);

        let blobs_id = pic.create_canister_on_subnet(Some(controller), None, subnet);
        pic.add_cycles(blobs_id, 10_000_000_000_000);
        pic.install_canister(
            blobs_id,
            charms_blobs_wasm().to_vec(),
            encode_one(init).expect("encode init arg"),
            Some(controller),
        );

        let caller_id = pic.create_canister_on_subnet(Some(controller), None, subnet);
        pic.add_cycles(caller_id, 100_000_000_000_000);
        pic.install_canister(
            caller_id,
            cycles_forwarder_wasm().to_vec(),
            Vec::new(),
            Some(controller),
        );

        Self {
            pic,
            blobs_id,
            caller_id,
            controller,
            stranger,
        }
    }

    fn put_with_cycles(&self, blob: Vec<u8>, cycles: u128) -> (Result<[u8; 32], PutError>, u128) {
        let candid_arg = encode_one(ByteBuf::from(blob)).expect("encode put arg");
        let callee_bytes = self.blobs_id.as_slice();
        let mut raw = Vec::with_capacity(16 + 1 + callee_bytes.len() + candid_arg.len());
        raw.extend_from_slice(&cycles.to_le_bytes());
        raw.push(u8::try_from(callee_bytes.len()).expect("principal fits in u8"));
        raw.extend_from_slice(callee_bytes);
        raw.extend_from_slice(&candid_arg);

        let reply = self
            .pic
            .update_call(self.caller_id, self.stranger, "call_put", raw)
            .expect("call_put is not rejected");
        assert!(
            reply.len() >= 16,
            "caller reply too short ({} bytes)",
            reply.len()
        );
        let refunded = u128::from_le_bytes(reply[..16].try_into().unwrap());
        let res: Result<ByteArray<32>, PutError> =
            decode_one(&reply[16..]).expect("decode put reply");
        (res.map(ByteArray::into_array), refunded)
    }

    fn get(&self, hash: [u8; 32]) -> Option<Vec<u8>> {
        let (res,): (Option<ByteBuf>,) = query_candid_as(
            &self.pic,
            self.blobs_id,
            self.stranger,
            "get",
            (ByteArray::new(hash),),
        )
        .expect("get query succeeds");
        res.map(ByteBuf::into_vec)
    }

    fn has(&self, hash: [u8; 32]) -> bool {
        let (res,): (bool,) = query_candid_as(
            &self.pic,
            self.blobs_id,
            self.stranger,
            "has",
            (ByteArray::new(hash),),
        )
        .expect("has query succeeds");
        res
    }

    fn get_config(&self) -> Config {
        let (cfg,): (Config,) =
            query_candid_as(&self.pic, self.blobs_id, self.stranger, "get_config", ())
                .expect("get_config query succeeds");
        cfg
    }

    fn stats(&self) -> Stats {
        let (stats,): (Stats,) =
            query_candid_as(&self.pic, self.blobs_id, self.stranger, "stats", ())
                .expect("stats query succeeds");
        stats
    }

    fn set_config(&self, sender: Principal, update: ConfigUpdate) -> Result<Config, ConfigError> {
        let (res,): (Result<Config, ConfigError>,) =
            update_candid_as(&self.pic, self.blobs_id, sender, "set_config", (update,))
                .expect("set_config update succeeds");
        res
    }

    fn http_request(&self, req: HttpRequest<'static>) -> CanisterHttpResponse {
        let (res,): (CanisterHttpResponse,) = query_candid_as(
            &self.pic,
            self.blobs_id,
            self.stranger,
            "http_request",
            (req,),
        )
        .expect("http_request query succeeds");
        res
    }

    fn upgrade(&self, arg: Option<ConfigUpdate>) {
        self.pic
            .upgrade_canister(
                self.blobs_id,
                charms_blobs_wasm().to_vec(),
                encode_one(arg).expect("encode upgrade arg"),
                Some(self.controller),
            )
            .expect("upgrade_canister succeeds");
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn assert_skip_certification_headers(res: &CanisterHttpResponse) {
    let cert = header(&res.headers, CERTIFICATE_HEADER_NAME)
        .expect("IC-Certificate header must be present");
    assert!(cert.contains("version=2"), "missing version=2 in {cert}");
    assert!(
        cert.contains("certificate=:"),
        "missing certificate=: in {cert}"
    );
    assert!(cert.contains("tree=:"), "missing tree=: in {cert}");
    assert!(
        cert.contains("expr_path=:"),
        "missing expr_path=: in {cert}"
    );
    assert!(
        header(&res.headers, CERTIFICATE_EXPRESSION_HEADER_NAME).is_some(),
        "{CERTIFICATE_EXPRESSION_HEADER_NAME} header must be present"
    );
}

struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn send_http(
    port: u16,
    host: &str,
    method: &str,
    target: &str,
    extra_headers: &[(&str, &str)],
) -> RawHttpResponse {
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).expect("connect to PocketIC HTTP gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .expect("set write timeout");

    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .expect("write HTTP request");
    stream.flush().expect("flush HTTP request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response contains header terminator");
    let head = std::str::from_utf8(&raw[..split]).expect("HTTP response headers are UTF-8");
    let raw_body = &raw[split + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status code");

    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();

    let is_chunked = header(&headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if method.eq_ignore_ascii_case("HEAD") {
        raw_body.to_vec()
    } else if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };

    RawHttpResponse {
        status,
        headers,
        body,
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("chunk size terminator");
        let size_str = std::str::from_utf8(&input[..crlf])
            .expect("chunk size UTF-8")
            .split(';')
            .next()
            .unwrap()
            .trim();
        let size = usize::from_str_radix(size_str, 16).expect("hex chunk size");
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    out
}

#[test]
fn put_charges_exact_fee_and_refunds_excess() {
    let env = Env::new_free_cycles(None);
    let blob = b"charms_blobs pocket-ic pricing test payload".to_vec();
    let expected_hash = *blake3::hash(&blob).as_bytes();
    let required = DEFAULT_BASE_FEE_CYCLES + (blob.len() as u128) * DEFAULT_CYCLES_PER_BYTE;
    let excess = 1_234_567u128;

    let balance_before = env.pic.cycle_balance(env.blobs_id);
    let (res, refunded) = env.put_with_cycles(blob.clone(), required + excess);
    let balance_after = env.pic.cycle_balance(env.blobs_id);

    assert_eq!(res, Ok(expected_hash));
    assert_eq!(refunded, excess);
    assert_eq!(balance_after - balance_before, required);
    assert_eq!(
        env.stats(),
        Stats {
            blob_count: 1,
            total_bytes: blob.len() as u64,
        }
    );
    assert!(env.has(expected_hash));
    assert_eq!(env.get(expected_hash), Some(blob));
}

#[test]
fn put_rejects_insufficient_cycles_and_refunds_all() {
    let env = Env::new(None);
    let blob = b"insufficient cycles test".to_vec();
    let hash = *blake3::hash(&blob).as_bytes();
    let required = DEFAULT_BASE_FEE_CYCLES + (blob.len() as u128) * DEFAULT_CYCLES_PER_BYTE;
    let attached = required - 1;

    let (res, refunded) = env.put_with_cycles(blob, attached);

    assert_eq!(
        res,
        Err(PutError::InsufficientCycles {
            required,
            available: attached,
        })
    );
    assert_eq!(refunded, attached);
    assert!(!env.has(hash));
    assert_eq!(env.get(hash), None);
    assert_eq!(env.stats(), Stats::default());
}

#[test]
fn duplicate_put_is_idempotent_and_charges_only_base_fee() {
    let env = Env::new(None);
    let blob = vec![0xAB; 256];
    let expected_hash = *blake3::hash(&blob).as_bytes();
    let full_fee = DEFAULT_BASE_FEE_CYCLES + (blob.len() as u128) * DEFAULT_CYCLES_PER_BYTE;

    let (res1, refunded1) = env.put_with_cycles(blob.clone(), full_fee);
    assert_eq!(res1, Ok(expected_hash));
    assert_eq!(refunded1, 0);

    let attached_dup = full_fee + 500_000;
    let (res2, refunded2) = env.put_with_cycles(blob.clone(), attached_dup);
    assert_eq!(res2, Ok(expected_hash));
    assert_eq!(refunded2, attached_dup - DEFAULT_BASE_FEE_CYCLES);
    assert_eq!(
        env.stats(),
        Stats {
            blob_count: 1,
            total_bytes: blob.len() as u64,
        }
    );

    let too_low = DEFAULT_BASE_FEE_CYCLES - 1;
    let (res3, refunded3) = env.put_with_cycles(blob, too_low);
    assert_eq!(
        res3,
        Err(PutError::InsufficientCycles {
            required: DEFAULT_BASE_FEE_CYCLES,
            available: too_low,
        })
    );
    assert_eq!(refunded3, too_low);
}

#[test]
fn put_rejects_empty_and_oversized_blobs_with_full_refund() {
    let env = Env::new(None);
    let attached = 100_000_000u128;

    let (res_empty, refunded_empty) = env.put_with_cycles(Vec::new(), attached);
    assert_eq!(res_empty, Err(PutError::EmptyBlob));
    assert_eq!(refunded_empty, attached);

    env.set_config(
        env.controller,
        ConfigUpdate {
            max_blob_bytes: Some(16),
            ..Default::default()
        },
    )
    .expect("controller updates max_blob_bytes");

    let (res_big, refunded_big) = env.put_with_cycles(vec![7u8; 17], attached);
    assert_eq!(
        res_big,
        Err(PutError::BlobTooLarge {
            size: 17,
            max_bytes: 16,
        })
    );
    assert_eq!(refunded_big, attached);
    assert_eq!(env.stats(), Stats::default());
}

#[test]
fn init_args_override_defaults_and_invalid_init_or_upgrade_config_traps() {
    let custom = Config {
        max_blob_bytes: 512,
        base_fee_cycles: 1_234,
        cycles_per_byte: 56,
    };
    let env = Env::new(Some(ConfigUpdate {
        max_blob_bytes: Some(custom.max_blob_bytes),
        base_fee_cycles: Some(custom.base_fee_cycles),
        cycles_per_byte: Some(custom.cycles_per_byte),
    }));
    assert_eq!(env.get_config(), custom);

    for bad_max in [0, MAX_BLOB_BYTES_LIMIT + 1] {
        let upgrade_err = env
            .pic
            .upgrade_canister(
                env.blobs_id,
                charms_blobs_wasm().to_vec(),
                encode_one(Some(ConfigUpdate {
                    max_blob_bytes: Some(bad_max),
                    ..Default::default()
                }))
                .expect("encode bad upgrade arg"),
                Some(env.controller),
            )
            .unwrap_err();
        assert!(
            upgrade_err.reject_message.contains("InvalidMaxBlobBytes"),
            "expected InvalidMaxBlobBytes upgrade trap for {bad_max}, got: {}",
            upgrade_err.reject_message
        );
        assert_eq!(env.get_config(), custom);

        let reinstall_err = env
            .pic
            .reinstall_canister(
                env.blobs_id,
                charms_blobs_wasm().to_vec(),
                encode_one(Some(ConfigUpdate {
                    max_blob_bytes: Some(bad_max),
                    ..Default::default()
                }))
                .expect("encode bad init arg"),
                Some(env.controller),
            )
            .unwrap_err();
        assert!(
            reinstall_err.reject_message.contains("InvalidMaxBlobBytes"),
            "expected InvalidMaxBlobBytes init trap for {bad_max}, got: {}",
            reinstall_err.reject_message
        );
        assert_eq!(env.get_config(), custom);
    }
}

#[test]
fn config_access_control_and_query_methods() {
    let env = Env::new(None);
    assert_eq!(env.get_config(), Config::default());

    let err_unauth = env
        .set_config(
            env.stranger,
            ConfigUpdate {
                max_blob_bytes: Some(1024),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(err_unauth, ConfigError::Unauthorized);

    for bad_max in [0, MAX_BLOB_BYTES_LIMIT + 1] {
        let err_bad = env
            .set_config(
                env.controller,
                ConfigUpdate {
                    max_blob_bytes: Some(bad_max),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err_bad, ConfigError::InvalidMaxBlobBytes);
        assert_eq!(env.get_config(), Config::default());
    }

    let at_cap = env
        .set_config(
            env.controller,
            ConfigUpdate {
                max_blob_bytes: Some(MAX_BLOB_BYTES_LIMIT),
                ..Default::default()
            },
        )
        .expect("controller sets max_blob_bytes to MAX_BLOB_BYTES_LIMIT");
    assert_eq!(at_cap.max_blob_bytes, MAX_BLOB_BYTES_LIMIT);

    let expected_cfg = Config {
        max_blob_bytes: 4096,
        base_fee_cycles: 1_000,
        cycles_per_byte: 25,
    };
    let updated = env
        .set_config(
            env.controller,
            ConfigUpdate {
                max_blob_bytes: Some(expected_cfg.max_blob_bytes),
                base_fee_cycles: Some(expected_cfg.base_fee_cycles),
                cycles_per_byte: Some(expected_cfg.cycles_per_byte),
            },
        )
        .expect("controller updates config");
    assert_eq!(updated, expected_cfg);
    assert_eq!(env.get_config(), expected_cfg);

    let missing = [0xEE; 32];
    assert!(!env.has(missing));
    assert_eq!(env.get(missing), None);

    let payload = b"query methods check".to_vec();
    let fee = expected_cfg.base_fee_cycles + (payload.len() as u128) * expected_cfg.cycles_per_byte;
    let (res, refunded) = env.put_with_cycles(payload.clone(), fee);
    let hash = res.expect("put succeeds");
    assert_eq!(refunded, 0);
    assert!(env.has(hash));
    assert_eq!(env.get(hash), Some(payload.clone()));

    let (has_arr,): (bool,) = query_candid_as(&env.pic, env.blobs_id, env.stranger, "has", (hash,))
        .expect("has with [u8; 32] succeeds");
    assert!(has_arr);
    let (got_arr,): (Option<ByteBuf>,) =
        query_candid_as(&env.pic, env.blobs_id, env.stranger, "get", (hash,))
            .expect("get with [u8; 32] succeeds");
    assert_eq!(got_arr.map(ByteBuf::into_vec), Some(payload.clone()));
    assert_eq!(
        env.stats(),
        Stats {
            blob_count: 1,
            total_bytes: payload.len() as u64,
        }
    );
}

#[test]
fn http_request_candid_negotiation_headers_errors_and_skip_certification() {
    let env = Env::new(None);
    let blob = vec![0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0xFF];
    let fee = DEFAULT_BASE_FEE_CYCLES + (blob.len() as u128) * DEFAULT_CYCLES_PER_BYTE;
    let (res, _) = env.put_with_cycles(blob.clone(), fee);
    let hash = res.expect("put succeeds");
    let hash_hex = hex::encode(hash);
    let expected_hex_body = hex::encode(&blob).into_bytes();

    let browser_res = env.http_request(
        HttpRequest::get(format!("/{hash_hex}"))
            .with_headers(vec![(
                "Accept".into(),
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".into(),
            )])
            .build(),
    );
    assert_eq!(browser_res.status_code, StatusCode::OK.as_u16());
    assert_eq!(
        header(&browser_res.headers, "Content-Type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        header(&browser_res.headers, "ETag"),
        Some(format!("\"{hash_hex}-hex\"").as_str())
    );
    assert_eq!(
        header(&browser_res.headers, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(
        header(&browser_res.headers, "Content-Security-Policy"),
        None
    );
    assert_eq!(browser_res.body.as_slice(), expected_hex_body.as_slice());
    assert_eq!(browser_res.streaming_strategy, None);
    assert_skip_certification_headers(&browser_res);

    let curl_res = env.http_request(
        HttpRequest::get(format!("/{hash_hex}"))
            .with_headers(vec![("Accept".into(), "*/*".into())])
            .build(),
    );
    assert_eq!(curl_res.status_code, StatusCode::OK.as_u16());
    assert_eq!(
        header(&curl_res.headers, "Content-Type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        header(&curl_res.headers, "ETag"),
        Some(format!("\"{hash_hex}\"").as_str())
    );
    assert_eq!(
        header(&curl_res.headers, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(
        header(&curl_res.headers, "Content-Security-Policy"),
        Some(CSP_SANDBOX)
    );
    assert_eq!(curl_res.body.as_slice(), blob.as_slice());
    assert_skip_certification_headers(&curl_res);

    let default_res = env.http_request(HttpRequest::get(format!("/{hash_hex}")).build());
    assert_eq!(default_res.status_code, StatusCode::OK.as_u16());
    assert_eq!(
        header(&default_res.headers, "Content-Type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        header(&default_res.headers, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(
        header(&default_res.headers, "Content-Security-Policy"),
        Some(CSP_SANDBOX)
    );
    assert_eq!(default_res.body.as_slice(), blob.as_slice());
    assert_skip_certification_headers(&default_res);

    let force_hex = env.http_request(
        HttpRequest::get(format!("/{hash_hex}?format=hex"))
            .with_headers(vec![("Accept".into(), "application/octet-stream".into())])
            .build(),
    );
    assert_eq!(force_hex.status_code, StatusCode::OK.as_u16());
    assert_eq!(
        header(&force_hex.headers, "Content-Type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        header(&force_hex.headers, "ETag"),
        Some(format!("\"{hash_hex}-hex\"").as_str())
    );
    assert_eq!(force_hex.body.as_slice(), expected_hex_body.as_slice());

    for fmt in ["raw", "bin"] {
        let force_raw = env.http_request(
            HttpRequest::get(format!("/{hash_hex}?format={fmt}"))
                .with_headers(vec![("Accept".into(), "text/html".into())])
                .build(),
        );
        assert_eq!(force_raw.status_code, StatusCode::OK.as_u16());
        assert_eq!(
            header(&force_raw.headers, "Content-Type"),
            Some("application/octet-stream")
        );
        assert_eq!(
            header(&force_raw.headers, "ETag"),
            Some(format!("\"{hash_hex}\"").as_str())
        );
        assert_eq!(
            header(&force_raw.headers, "Content-Security-Policy"),
            Some(CSP_SANDBOX)
        );
        assert_eq!(force_raw.body.as_slice(), blob.as_slice());
    }

    let upper_res =
        env.http_request(HttpRequest::get(format!("/{}", hash_hex.to_uppercase())).build());
    assert_eq!(upper_res.status_code, StatusCode::OK.as_u16());
    assert_eq!(
        header(&upper_res.headers, "ETag"),
        Some(format!("\"{hash_hex}\"").as_str())
    );
    assert_eq!(
        header(&upper_res.headers, "Cache-Control"),
        Some("public, max-age=31536000, immutable")
    );
    assert_eq!(
        header(&upper_res.headers, "Access-Control-Allow-Origin"),
        Some("*")
    );
    assert_eq!(header(&upper_res.headers, "Vary"), Some("Accept"));
    assert_skip_certification_headers(&upper_res);

    let head_raw = env.http_request(
        HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hash_hex}"))
            .build(),
    );
    assert_eq!(head_raw.status_code, StatusCode::OK.as_u16());
    assert!(head_raw.body.is_empty());
    assert_eq!(head_raw.streaming_strategy, None);
    assert_eq!(
        header(&head_raw.headers, "Content-Length"),
        Some(blob.len().to_string().as_str())
    );
    assert_eq!(
        header(&head_raw.headers, "ETag"),
        Some(format!("\"{hash_hex}\"").as_str())
    );
    assert_eq!(
        header(&head_raw.headers, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(
        header(&head_raw.headers, "Content-Security-Policy"),
        Some(CSP_SANDBOX)
    );
    assert_skip_certification_headers(&head_raw);

    let head_hex = env.http_request(
        HttpRequest::builder()
            .with_method(Method::HEAD)
            .with_url(format!("/{hash_hex}"))
            .with_headers(vec![("Accept".into(), "text/html".into())])
            .build(),
    );
    assert_eq!(head_hex.status_code, StatusCode::OK.as_u16());
    assert!(head_hex.body.is_empty());
    assert_eq!(head_hex.streaming_strategy, None);
    assert_eq!(
        header(&head_hex.headers, "Content-Length"),
        Some(expected_hex_body.len().to_string().as_str())
    );
    assert_eq!(
        header(&head_hex.headers, "ETag"),
        Some(format!("\"{hash_hex}-hex\"").as_str())
    );
    assert_eq!(
        header(&head_hex.headers, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(header(&head_hex.headers, "Content-Security-Policy"), None);
    assert_skip_certification_headers(&head_hex);

    for bad_url in ["/not-a-hash", "/", &format!("/{hash_hex}?format=invalid")] {
        let bad = env.http_request(HttpRequest::get(bad_url).build());
        assert_eq!(
            bad.status_code,
            StatusCode::BAD_REQUEST.as_u16(),
            "url: {bad_url}"
        );
        assert_eq!(
            header(&bad.headers, "X-Content-Type-Options"),
            Some("nosniff")
        );
        assert_eq!(header(&bad.headers, "Content-Security-Policy"), None);
        assert_skip_certification_headers(&bad);
    }

    let missing_hex = hex::encode([0x11u8; 32]);
    let not_found = env.http_request(HttpRequest::get(format!("/{missing_hex}")).build());
    assert_eq!(not_found.status_code, StatusCode::NOT_FOUND.as_u16());
    assert_eq!(
        header(&not_found.headers, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(header(&not_found.headers, "Content-Security-Policy"), None);
    assert_skip_certification_headers(&not_found);

    let post = env.http_request(
        HttpRequest::builder()
            .with_method(Method::POST)
            .with_url(format!("/{hash_hex}"))
            .build(),
    );
    assert_eq!(post.status_code, StatusCode::METHOD_NOT_ALLOWED.as_u16());
    assert_eq!(header(&post.headers, "Allow"), Some("GET, HEAD"));
    assert_eq!(
        header(&post.headers, "X-Content-Type-Options"),
        Some("nosniff")
    );
    assert_eq!(header(&post.headers, "Content-Security-Policy"), None);
    assert_skip_certification_headers(&post);
}

#[test]
fn inspect_message_guards_ingress_put_and_zero_cycle_inter_canister_fails_pre_hash() {
    let env = Env::new(None);
    let payload = b"ingress guard test payload".to_vec();
    let expected_hash = *blake3::hash(&payload).as_bytes();

    let err = env
        .pic
        .update_call(
            env.blobs_id,
            env.stranger,
            "put",
            encode_one(ByteBuf::from(payload.clone())).expect("encode put arg"),
        )
        .unwrap_err();
    assert!(
        err.reject_message
            .contains("put requires cycles via an inter-canister call"),
        "expected inspect_message trap, got: {}",
        err.reject_message
    );
    assert!(!env.has(expected_hash));

    let (res, refunded) = env.put_with_cycles(payload.clone(), 0);
    assert_eq!(
        res,
        Err(PutError::InsufficientCycles {
            required: DEFAULT_BASE_FEE_CYCLES,
            available: 0,
        })
    );
    assert_eq!(refunded, 0);
    assert!(!env.has(expected_hash));

    env.set_config(
        env.controller,
        ConfigUpdate {
            base_fee_cycles: Some(0),
            cycles_per_byte: Some(0),
            ..Default::default()
        },
    )
    .expect("controller sets free config");

    let (ingress_res,): (Result<ByteArray<32>, PutError>,) = update_candid_as(
        &env.pic,
        env.blobs_id,
        env.stranger,
        "put",
        (ByteBuf::from(payload.clone()),),
    )
    .expect("ingress put succeeds with zero fees");
    assert_eq!(ingress_res.map(ByteArray::into_array), Ok(expected_hash));
    assert_eq!(env.get(expected_hash), Some(payload));
}

#[test]
fn live_http_gateway_accepts_skip_certification_headers() {
    let mut env = Env::new(None);
    let blob = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x23, 0x45, 0x67];
    let fee = DEFAULT_BASE_FEE_CYCLES + (blob.len() as u128) * DEFAULT_CYCLES_PER_BYTE;
    let (res, _) = env.put_with_cycles(blob.clone(), fee);
    let hash = res.expect("put succeeds");
    let hash_hex = hex::encode(hash);
    let expected_hex = hex::encode(&blob).into_bytes();

    let url = env.pic.make_live(None);
    let port = url.port_or_known_default().expect("gateway port");
    let host = format!("{}.localhost", env.blobs_id.to_text());

    let browser = send_http(
        port,
        &host,
        "GET",
        &format!("/{hash_hex}"),
        &[("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")],
    );
    assert_eq!(browser.status, 200);
    assert_eq!(
        header(&browser.headers, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        header(&browser.headers, "etag"),
        Some(format!("\"{hash_hex}-hex\"").as_str())
    );
    assert_eq!(
        header(&browser.headers, "x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(header(&browser.headers, "content-security-policy"), None);
    assert_eq!(browser.body, expected_hex);

    let curl = send_http(
        port,
        &host,
        "GET",
        &format!("/{hash_hex}"),
        &[("Accept", "*/*")],
    );
    assert_eq!(curl.status, 200);
    assert_eq!(
        header(&curl.headers, "content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        header(&curl.headers, "etag"),
        Some(format!("\"{hash_hex}\"").as_str())
    );
    assert_eq!(
        header(&curl.headers, "x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(
        header(&curl.headers, "content-security-policy"),
        Some(CSP_SANDBOX)
    );
    assert_eq!(curl.body, blob);

    let force_hex = send_http(
        port,
        &host,
        "GET",
        &format!("/{hash_hex}?format=hex"),
        &[("Accept", "application/octet-stream")],
    );
    assert_eq!(force_hex.status, 200);
    assert_eq!(
        header(&force_hex.headers, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        header(&force_hex.headers, "etag"),
        Some(format!("\"{hash_hex}-hex\"").as_str())
    );
    assert_eq!(
        header(&force_hex.headers, "x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(header(&force_hex.headers, "content-security-policy"), None);
    assert_eq!(force_hex.body, expected_hex);

    let head = send_http(port, &host, "HEAD", &format!("/{hash_hex}"), &[]);
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    assert_eq!(
        header(&head.headers, "content-length"),
        Some(blob.len().to_string().as_str())
    );
    assert_eq!(
        header(&head.headers, "etag"),
        Some(format!("\"{hash_hex}\"").as_str())
    );
    assert_eq!(
        header(&head.headers, "x-content-type-options"),
        Some("nosniff")
    );
    assert_eq!(
        header(&head.headers, "content-security-policy"),
        Some(CSP_SANDBOX)
    );

    let missing_hex = hex::encode([0x22u8; 32]);
    let not_found = send_http(port, &host, "GET", &format!("/{missing_hex}"), &[]);
    assert_eq!(not_found.status, 404);
    assert_eq!(
        header(&not_found.headers, "x-content-type-options"),
        Some("nosniff")
    );

    let bad = send_http(port, &host, "GET", "/not-a-hash", &[]);
    assert_eq!(bad.status, 400);
    assert_eq!(
        header(&bad.headers, "x-content-type-options"),
        Some("nosniff")
    );

    let post = send_http(port, &host, "POST", &format!("/{hash_hex}"), &[]);
    assert_eq!(post.status, 405);
    assert_eq!(
        header(&post.headers, "x-content-type-options"),
        Some("nosniff")
    );

    env.pic.stop_live();
}

#[test]
fn live_http_gateway_streams_large_blob_as_hex_raw_and_head() {
    let mut env = Env::new(None);
    let len = 1_835_008usize;
    let large_blob: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
    let expected_hash = *blake3::hash(&large_blob).as_bytes();
    let fee = DEFAULT_BASE_FEE_CYCLES + (len as u128) * DEFAULT_CYCLES_PER_BYTE;
    let (res, refunded) = env.put_with_cycles(large_blob.clone(), fee);
    assert_eq!(res, Ok(expected_hash));
    assert_eq!(refunded, 0);

    let hash_hex = hex::encode(expected_hash);
    let expected_hex_body = hex::encode(&large_blob).into_bytes();
    assert_eq!(expected_hex_body.len(), 3_670_016);

    let url = env.pic.make_live(None);
    let port = url.port_or_known_default().expect("gateway port");
    let host = format!("{}.localhost", env.blobs_id.to_text());

    let browser = send_http(
        port,
        &host,
        "GET",
        &format!("/{hash_hex}"),
        &[("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")],
    );
    assert_eq!(browser.status, 200);
    assert_eq!(
        header(&browser.headers, "content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        header(&browser.headers, "etag"),
        Some(format!("\"{hash_hex}-hex\"").as_str())
    );
    assert_eq!(browser.body.len(), 3_670_016);
    assert_eq!(browser.body, expected_hex_body);

    let curl = send_http(
        port,
        &host,
        "GET",
        &format!("/{hash_hex}"),
        &[("Accept", "*/*")],
    );
    assert_eq!(curl.status, 200);
    assert_eq!(
        header(&curl.headers, "content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        header(&curl.headers, "etag"),
        Some(format!("\"{hash_hex}\"").as_str())
    );
    assert_eq!(curl.body.len(), 1_835_008);
    assert_eq!(curl.body, large_blob);

    let head = send_http(
        port,
        &host,
        "HEAD",
        &format!("/{hash_hex}"),
        &[("Accept", "text/html")],
    );
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty());
    assert_eq!(header(&head.headers, "content-length"), Some("3670016"));
    assert_eq!(
        header(&head.headers, "etag"),
        Some(format!("\"{hash_hex}-hex\"").as_str())
    );

    env.pic.stop_live();
}

#[test]
fn state_persists_across_canister_upgrades() {
    let env = Env::new(None);
    let custom_cfg = Config {
        max_blob_bytes: 8192,
        base_fee_cycles: 25_000,
        cycles_per_byte: 100,
    };
    env.set_config(
        env.controller,
        ConfigUpdate {
            max_blob_bytes: Some(custom_cfg.max_blob_bytes),
            base_fee_cycles: Some(custom_cfg.base_fee_cycles),
            cycles_per_byte: Some(custom_cfg.cycles_per_byte),
        },
    )
    .expect("set initial config");

    let blob1 = b"first blob surviving upgrade".to_vec();
    let blob2 = vec![0x99u8; 128];
    let fee1 = custom_cfg.base_fee_cycles + (blob1.len() as u128) * custom_cfg.cycles_per_byte;
    let fee2 = custom_cfg.base_fee_cycles + (blob2.len() as u128) * custom_cfg.cycles_per_byte;

    let hash1 = env.put_with_cycles(blob1.clone(), fee1).0.expect("put 1");
    let hash2 = env.put_with_cycles(blob2.clone(), fee2).0.expect("put 2");
    let expected_stats = Stats {
        blob_count: 2,
        total_bytes: (blob1.len() + blob2.len()) as u64,
    };
    assert_eq!(env.stats(), expected_stats);

    env.upgrade(None);
    assert_eq!(env.get_config(), custom_cfg);
    assert_eq!(env.stats(), expected_stats);
    assert!(env.has(hash1));
    assert!(env.has(hash2));
    assert_eq!(env.get(hash1), Some(blob1.clone()));
    assert_eq!(env.get(hash2), Some(blob2.clone()));

    let http1 = env.http_request(HttpRequest::get(format!("/{}", hex::encode(hash1))).build());
    assert_eq!(http1.status_code, StatusCode::OK.as_u16());
    assert_eq!(http1.body.as_slice(), blob1.as_slice());
    assert_skip_certification_headers(&http1);

    env.upgrade(Some(ConfigUpdate {
        base_fee_cycles: Some(99),
        ..Default::default()
    }));
    let expected_upgraded_cfg = Config {
        base_fee_cycles: 99,
        ..custom_cfg
    };
    assert_eq!(env.get_config(), expected_upgraded_cfg);
    assert_eq!(env.stats(), expected_stats);
    assert_eq!(env.get(hash1), Some(blob1));
    assert_eq!(env.get(hash2), Some(blob2.clone()));

    let blob3 = b"post-upgrade blob".to_vec();
    let fee3 = 99 + (blob3.len() as u128) * custom_cfg.cycles_per_byte;
    let (res3, refunded3) = env.put_with_cycles(blob3.clone(), fee3 + 50);
    let hash3 = res3.expect("put 3 succeeds");
    assert_eq!(refunded3, 50);
    assert_eq!(env.get(hash3), Some(blob3));
    assert_eq!(
        env.stats(),
        Stats {
            blob_count: 3,
            total_bytes: expected_stats.total_bytes + 17,
        }
    );

    let http2 = env.http_request(HttpRequest::get(format!("/{}", hex::encode(hash2))).build());
    assert_eq!(http2.status_code, StatusCode::OK.as_u16());
    assert_eq!(http2.body.as_slice(), blob2.as_slice());
    assert_skip_certification_headers(&http2);
}

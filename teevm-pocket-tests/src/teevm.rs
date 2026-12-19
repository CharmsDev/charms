//! The teeVM canister and its credit ledger in PocketIC, called the way a Charms client calls
//! them: Candid wire types from `charms-teevm`, private inputs sealed with its HPKE envelope.

use std::{
    collections::BTreeSet,
    io::Write as _,
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use anyhow::{Context, ensure};
use candid::{CandidType, Deserialize, Int, Nat, Principal, decode_one, encode_args, encode_one};
use charms_teevm::{
    SignatureScheme,
    crypto::certified_attestation_key_hash,
    envelope::seal_private_input,
    types::{
        AttestationKeyResponse, AttestationKeyResult, CanisterError, DeployRequest, DeployResult,
        ModuleMetadataRequest, ModuleMetadataResult, PrepareError, PrepareRequest, PrepareResult,
        PublicKeyRequest, PublicKeyResult, RunRequest, RunResult, Signed,
    },
};
use flate2::{Compression, write::GzEncoder};
use ic_agent::{Agent, Certificate, lookup_value};
use pocket_ic::{
    CanisterSettings, EnvironmentVariable, PocketIc, PocketIcBuilder, Time, query_candid_as,
    update_candid_as,
};
use rand_chacha_010::{ChaCha20Rng, rand_core::SeedableRng};
use serde_bytes::ByteBuf;

use crate::hedge;

/// Instructions one update message may execute on an application subnet. teeVM runs the guest
/// in its own `exec_guest` message, so this is the cap on a guest run.
pub const MAX_RUN_INSTRUCTIONS: u64 = 40_000_000_000;
/// Ledger credits are microcents.
pub const DOLLAR: u64 = 100_000_000;

/// Largest `deploy` argument sent as an ingress message, below the 2 MiB ingress limit.
const MAX_INGRESS_DEPLOY_BYTES: usize = 2_000_000;
/// Same-subnet calls carry up to 10 MiB; the relay sends its buffer in 1 MiB `append`s.
const RELAY_CHUNK_BYTES: usize = 1 << 20;

/// A canister that buffers `append` arguments and `forward`s the buffer as the argument of
/// `method` on `callee`, replying with the callee's reply. `forward`'s argument is
/// `u8(len(callee)) || callee || u8(len(method)) || method`.
const RELAY_WAT: &str = r#"
(module
  (import "ic0" "msg_arg_data_size" (func $arg_size (result i32)))
  (import "ic0" "msg_arg_data_copy" (func $arg_copy (param i32 i32 i32)))
  (import "ic0" "msg_reply_data_append" (func $reply_append (param i32 i32)))
  (import "ic0" "msg_reply" (func $reply))
  (import "ic0" "msg_reject" (func $reject (param i32 i32)))
  (import "ic0" "msg_reject_msg_size" (func $reject_msg_size (result i32)))
  (import "ic0" "msg_reject_msg_copy" (func $reject_msg_copy (param i32 i32 i32)))
  (import "ic0" "call_new"
    (func $call_new (param i32 i32 i32 i32 i32 i32 i32 i32)))
  (import "ic0" "call_data_append" (func $call_data_append (param i32 i32)))
  (import "ic0" "call_perform" (func $call_perform (result i32)))
  (memory 200)
  (global $buffered (mut i32) (i32.const 0))
  (table 2 funcref)
  (elem (i32.const 0) func $on_reply $on_reject)
  (func $on_reply (param $env i32)
    (local $n i32)
    (local.set $n (call $arg_size))
    (call $arg_copy (i32.const 0) (i32.const 0) (local.get $n))
    (call $reply_append (i32.const 0) (local.get $n))
    (call $reply))
  (func $on_reject (param $env i32)
    (local $n i32)
    (local.set $n (call $reject_msg_size))
    (call $reject_msg_copy (i32.const 0) (i32.const 0) (local.get $n))
    (call $reject (i32.const 0) (local.get $n)))
  (func $append
    (local $n i32)
    (local.set $n (call $arg_size))
    (call $arg_copy
      (i32.add (i32.const 65536) (global.get $buffered)) (i32.const 0) (local.get $n))
    (global.set $buffered (i32.add (global.get $buffered) (local.get $n)))
    (call $reply))
  (func $forward
    (local $callee_len i32) (local $method_len i32)
    (call $arg_copy (i32.const 0) (i32.const 0) (call $arg_size))
    (local.set $callee_len (i32.load8_u (i32.const 0)))
    (local.set $method_len (i32.load8_u (i32.add (i32.const 1) (local.get $callee_len))))
    (call $call_new
      (i32.const 1) (local.get $callee_len)
      (i32.add (i32.const 2) (local.get $callee_len)) (local.get $method_len)
      (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 0))
    (call $call_data_append (i32.const 65536) (global.get $buffered))
    (global.set $buffered (i32.const 0))
    (if (call $call_perform)
      (then (call $reject (i32.const 0) (i32.const 0)))))
  (export "canister_update append" (func $append))
  (export "canister_update forward" (func $forward)))
"#;

const LEDGER_ID_VAR: &str = "PUBLIC_CANISTER_ID:ledger";
const TEEVM_ID_VAR: &str = "PUBLIC_CANISTER_ID:teevm";
const VETKD_KEY_NAME: &str = "test_key_1";

#[derive(CandidType)]
struct InitArgs {
    vetkd_key_name: String,
}

#[derive(CandidType)]
struct GrantRequest {
    account: Principal,
    amount: Nat,
}

#[derive(CandidType, Deserialize, Debug)]
enum LedgerError {
    Unauthorized(String),
    InvalidArgument(String),
    NoAccount,
    NotAccepted(String),
    PaymentFailed(String),
    NothingToClaim,
    PurchaseTooSmall(Nat),
}

type BalanceResult = Result<Int, LedgerError>;

/// Where teeVM is in hedge provisioning.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum HedgeState {
    /// The provisioning key is not ready yet.
    WaitingForProvisioningKey,
    /// The provisioning key is ready and teeVM is waiting for the sealed secret.
    AwaitingSecret,
    /// teeVM holds the hedge secret.
    Ready,
}

/// Reply of `hedge_status` and of a successful `provision`.
#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HedgeStatus {
    /// Current provisioning state.
    pub state: HedgeState,
    /// `BLAKE3-KDF("teevm/v0/hedge-check", S)` once teeVM holds S.
    pub check_value: Option<ByteBuf>,
}

type ProvisioningKeyResult = Result<ByteBuf, CanisterError>;
type HedgeStatusResult = Result<HedgeStatus, CanisterError>;

/// A test principal: 29 bytes of `tag`.
pub fn principal(tag: u8) -> Principal {
    Principal::from_slice(&[tag; 29])
}

/// The canister binary at the path held by the environment variable `var`.
pub fn wasm_from_env(var: &str) -> Vec<u8> {
    let path = std::env::var(var).unwrap_or_else(|_| {
        panic!(
            "{var} is not set. Point TEEVM_WASM and TEEVM_LEDGER_WASM at the pinned teeVM build, \
             e.g. TEEVM_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm.wasm \
             TEEVM_LEDGER_WASM=<teevm>/target/wasm32-unknown-unknown/release/teevm_ledger.wasm"
        )
    });
    std::fs::read(&path).unwrap_or_else(|e| panic!("{var}={path}: {e}"))
}

/// One `run`: the canister's reply and the instruction count teeVM logged for it.
#[derive(Clone, Debug)]
pub struct Run {
    /// Candid reply of the `run` call.
    pub result: RunResult,
    /// teeVM's `run instructions <n>` log line: setup, the guest's `exec_guest` message, and
    /// signing. `None` when teeVM logged none, which it does when the guest traps.
    pub instructions: Option<u64>,
}

/// A PocketIC instance with teeVM, its credit ledger, and a deploy relay.
pub struct TeeVm {
    /// PocketIC replica that hosts the canisters.
    pub pic: PocketIc,
    /// teeVM canister id.
    pub id: Principal,
    /// Credit ledger canister id.
    pub ledger: Principal,
    /// Controller principal used to install and configure the canisters.
    pub controller: Principal,
    /// Deploys modules too large for an ingress message; see [`TeeVm::deploy_via_relay`].
    pub relay: Principal,
    prepare_nonces: AtomicU64,
}

impl TeeVm {
    /// Installs teeVM and its ledger on one application subnet, each holding the other's ID the
    /// way `icp deploy` sets it, with vetKD `test_key_1` available.
    pub fn install(teevm_wasm: Vec<u8>, ledger_wasm: Vec<u8>) -> Self {
        let pic = PocketIcBuilder::new()
            .with_nns_subnet()
            .with_test_threshold_keys_subnet()
            .with_application_subnet()
            .build();
        let subnet = pic.topology().get_app_subnets()[0];
        let controller = principal(0xc0);
        let id = pic.create_canister_on_subnet(Some(controller), None, subnet);
        let ledger = pic.create_canister_on_subnet(Some(controller), None, subnet);
        pic.add_cycles(id, 1_000_000_000_000_000);
        for (canister, name, value) in [(id, LEDGER_ID_VAR, ledger), (ledger, TEEVM_ID_VAR, id)] {
            let settings = CanisterSettings {
                environment_variables: Some(vec![EnvironmentVariable {
                    name: name.to_string(),
                    value: value.to_text(),
                }]),
                ..Default::default()
            };
            pic.update_canister_settings(canister, Some(controller), settings)
                .expect("controller updates settings");
        }
        pic.install_canister(ledger, ledger_wasm, encode_args(()).unwrap(), Some(controller));
        let init = InitArgs {
            vetkd_key_name: VETKD_KEY_NAME.to_string(),
        };
        pic.install_canister(id, teevm_wasm, encode_one(init).unwrap(), Some(controller));
        let relay = pic.create_canister_on_subnet(Some(controller), None, subnet);
        pic.add_cycles(relay, 1_000_000_000_000_000);
        let relay_wasm = wat::parse_str(RELAY_WAT).expect("the relay assembles");
        pic.install_canister(relay, relay_wasm, Vec::new(), Some(controller));
        Self {
            pic,
            id,
            ledger,
            controller,
            relay,
            prepare_nonces: AtomicU64::new(1),
        }
    }

    /// Credits `account` with `dollars` whole dollars on the ledger.
    pub fn grant(&self, account: Principal, dollars: u64) {
        let request = GrantRequest {
            account,
            amount: Nat::from(dollars * DOLLAR),
        };
        let (result,): (BalanceResult,) =
            update_candid_as(&self.pic, self.ledger, self.controller, "grant", (request,))
                .expect("grant is not rejected");
        result.expect("the ledger grants credit");
    }

    /// The account's balance in microcents.
    pub fn credits(&self, account: Principal) -> Int {
        let (result,): (BalanceResult,) = query_candid_as(
            &self.pic,
            self.ledger,
            self.controller,
            "balance_of",
            (account,),
        )
        .expect("balance_of is not rejected");
        result.expect("the account has a balance")
    }

    /// Seals `secret` to the provisioning key and provisions it. Returns `provision`'s status.
    pub fn provision_hedge(&self, secret: &[u8; 32]) -> anyhow::Result<HedgeStatus> {
        let key = loop {
            let (result,): (ProvisioningKeyResult,) =
                update_candid_as(&self.pic, self.id, self.controller, "provisioning_key", ())
                    .expect("provisioning_key is not rejected");
            match result {
                Ok(key) => break key.into_vec(),
                Err(CanisterError::NotReady) => self.pic.tick(),
                Err(error) => anyhow::bail!("provisioning_key: {error:?}"),
            }
        };
        let sealed = hedge::seal_provision(
            &key,
            self.id.as_slice(),
            secret,
            &mut ChaCha20Rng::from_seed([0x5e; 32]),
        )?;
        let (result,): (HedgeStatusResult,) = update_candid_as(
            &self.pic,
            self.id,
            self.controller,
            "provision",
            (ByteBuf::from(sealed),),
        )
        .expect("provision is not rejected");
        result.map_err(|e| anyhow::anyhow!("provision: {e:?}"))
    }

    /// Queries teeVM `hedge_status` as the controller.
    pub fn hedge_status(&self) -> HedgeStatusResult {
        let (result,) = update_candid_as(&self.pic, self.id, self.controller, "hedge_status", ())
            .expect("hedge_status is not rejected");
        result
    }

    /// Waits until teeVM holds its vetKD decryption key, which `prepare` needs.
    pub fn wait_until_ready(&self, caller: Principal) {
        loop {
            match self.prepare(caller, &[0; 32], &[0; 32]) {
                Err(PrepareError {
                    error: CanisterError::NotReady,
                    ..
                }) => self.pic.tick(),
                _ => return,
            }
        }
    }

    /// `attestation_key`, queried with PocketIC's clock set to wall-clock time so the
    /// certificate is current.
    pub fn attestation_key(&self) -> AttestationKeyResponse {
        let now = Time::from(SystemTime::now());
        if self.pic.get_time().as_nanos_since_unix_epoch() < now.as_nanos_since_unix_epoch() {
            self.pic.set_time(now);
            self.pic.tick();
        }
        let (result,): (AttestationKeyResult,) = query_candid_as(
            &self.pic,
            self.id,
            Principal::anonymous(),
            "attestation_key",
            (),
        )
        .expect("attestation_key is not rejected");
        result.expect("teeVM has an attestation key")
    }

    /// Verifies `response.certificate` to the PocketIC root key with ic-agent and checks that it
    /// certifies `SHA-256("teevm/v0/certified-attestation-key" || public_key)` as teeVM's
    /// `certified_data`.
    pub fn verify_attestation_key(&self, response: &AttestationKeyResponse) -> anyhow::Result<()> {
        let root_key = self.pic.root_key().context("PocketIC has no NNS root key")?;
        let agent = Agent::builder().with_url("http://127.0.0.1:1").build()?;
        agent.set_root_key(root_key);
        let certificate: Certificate = serde_cbor::from_slice(&response.certificate)?;
        agent.verify(&certificate, self.id)?;
        let path: [&[u8]; 3] = [b"canister", self.id.as_slice(), b"certified_data"];
        let certified = lookup_value(&certificate, path)?;
        ensure!(
            certified == certified_attestation_key_hash(&response.public_key),
            "the certificate does not certify the attestation key"
        );
        Ok(())
    }

    /// Deploys `wasm` gzipped in one ingress message.
    pub fn deploy(
        &self,
        caller: Principal,
        wasm: &[u8],
        vk: &[u8; 32],
        signed: Option<Signed>,
    ) -> DeployResult {
        let request = deploy_request(wasm, vk, signed);
        assert!(
            request.len() <= MAX_INGRESS_DEPLOY_BYTES,
            "a {} byte deploy is over the ingress limit; use deploy_via_relay",
            request.len()
        );
        let reply = (self.pic.update_call(self.id, caller, "deploy", request))
            .expect("deploy is not rejected");
        decode_one(&reply).expect("a DeployResult")
    }

    /// Deploys `wasm` gzipped through [`TeeVm::relay`], which is then the paying caller. A
    /// module whose gzipped `deploy` is over the 2 MiB ingress limit can only reach teeVM this
    /// way: from a canister on its subnet, where calls carry up to 10 MiB.
    pub fn deploy_via_relay(&self, wasm: &[u8], vk: &[u8; 32], signed: Option<Signed>) -> DeployResult {
        let request = deploy_request(wasm, vk, signed);
        for chunk in request.chunks(RELAY_CHUNK_BYTES) {
            (self.pic.update_call(self.relay, self.controller, "append", chunk.to_vec()))
                .expect("the relay buffers the request");
        }
        let mut forward = vec![self.id.as_slice().len() as u8];
        forward.extend_from_slice(self.id.as_slice());
        forward.push(b"deploy".len() as u8);
        forward.extend_from_slice(b"deploy");
        let reply = (self.pic.update_call(self.relay, self.controller, "forward", forward))
            .expect("teeVM replies to the relay");
        decode_one(&reply).expect("a DeployResult")
    }

    /// Queries teeVM `module_metadata` for the module at `vk`.
    pub fn module_metadata(&self, vk: &[u8; 32]) -> ModuleMetadataResult {
        let request = ModuleMetadataRequest {
            vk: ByteBuf::from(vk.to_vec()),
        };
        let (result,) = query_candid_as(
            &self.pic,
            self.id,
            Principal::anonymous(),
            "module_metadata",
            (request,),
        )
        .expect("module_metadata is not rejected");
        result
    }

    /// Calls teeVM `public_keys` as `caller` for `vk`, `signing_nonce`, and `schemes`.
    pub fn public_keys(
        &self,
        caller: Principal,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        schemes: BTreeSet<SignatureScheme>,
    ) -> PublicKeyResult {
        let request = PublicKeyRequest {
            vk: ByteBuf::from(vk.to_vec()),
            signing_nonce: ByteBuf::from(signing_nonce.to_vec()),
            schemes,
        };
        let (result,) = update_candid_as(&self.pic, self.id, caller, "public_keys", (request,))
            .expect("public_keys is not rejected");
        result
    }

    /// Calls teeVM `prepare` as `caller` for `vk` and `nonce`.
    pub fn prepare(&self, caller: Principal, vk: &[u8; 32], nonce: &[u8; 32]) -> PrepareResult {
        let request = PrepareRequest {
            vk: ByteBuf::from(vk.to_vec()),
            nonce: ByteBuf::from(nonce.to_vec()),
        };
        let (result,) = update_candid_as(&self.pic, self.id, caller, "prepare", (request,))
            .expect("prepare is not rejected");
        result
    }

    /// Seals `stdin` to a fresh `prepare` key and runs the module at `vk`.
    pub fn run(
        &self,
        caller: Principal,
        vk: &[u8; 32],
        stdin: &[u8],
        schemes: BTreeSet<SignatureScheme>,
        signing_nonce: [u8; 32],
        committed: Option<Vec<u8>>,
    ) -> Run {
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&self.prepare_nonces.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let encryption_key = match self.prepare(caller, vk, &nonce) {
            Ok(response) => response.encryption_key.into_vec(),
            Err(error) => panic!("prepare failed: {error:?}"),
        };
        let encrypted_input = seal_private_input(
            &encryption_key,
            vk,
            &nonce,
            caller.as_slice(),
            stdin,
            &mut ChaCha20Rng::from_seed(nonce),
        )
        .expect("the prepare key seals");
        let request = RunRequest {
            vk: ByteBuf::from(vk.to_vec()),
            nonce: ByteBuf::from(nonce.to_vec()),
            encrypted_input: ByteBuf::from(encrypted_input),
            schemes,
            signing_nonce: ByteBuf::from(signing_nonce.to_vec()),
            committed: committed.map(ByteBuf::from),
        };
        let first_new_log = self.next_log_index();
        let (result,) = update_candid_as(&self.pic, self.id, caller, "run", (request,))
            .expect("run is not rejected");
        Run {
            result,
            instructions: self.instructions_logged_since(first_new_log, "run"),
        }
    }

    fn next_log_index(&self) -> u64 {
        let logs = (self.pic.fetch_canister_logs(self.id, self.controller))
            .expect("the controller reads teeVM's logs");
        logs.last().map_or(0, |record| record.idx + 1)
    }

    fn instructions_logged_since(&self, first: u64, label: &str) -> Option<u64> {
        let prefix = format!("{label} instructions ");
        let logs = (self.pic.fetch_canister_logs(self.id, self.controller))
            .expect("the controller reads teeVM's logs");
        logs.iter().filter(|record| record.idx >= first).find_map(|record| {
            let line = String::from_utf8_lossy(&record.content);
            let count = line.strip_prefix(&prefix)?.trim().parse();
            Some(count.expect("teeVM logs a decimal instruction count"))
        })
    }
}

fn deploy_request(wasm: &[u8], vk: &[u8; 32], signed: Option<Signed>) -> Vec<u8> {
    encode_one(DeployRequest {
        wasm_module: ByteBuf::from(gzip(wasm)),
        vk: ByteBuf::from(vk.to_vec()),
        signed,
    })
    .unwrap()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).expect("writing to memory");
    encoder.finish().expect("writing to memory")
}

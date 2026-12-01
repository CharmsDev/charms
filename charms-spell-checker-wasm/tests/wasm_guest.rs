use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction as BitcoinTransaction, TxIn, TxOut, Witness,
    absolute::LockTime, hashes::Hash as _, transaction::Version,
};
use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, NormalizedTransaction, SpellProverInput,
    bitcoin_tx::BitcoinTx,
    is_correct,
    tx::{EnchantedTx, Tx},
};
use charms_data::{App, AppInput, AppSignature, B32, Data, TOKEN, UtxoId, VersionedApp, util};
use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};
use wasmi::{Caller, Config, Engine, Error, Extern, Linker, Memory, Module, Store};

const MAX_WASM_BYTES: usize = 2_000_000;

/// Minimal valid Wasm module exporting `memory` and a no-op `_start`.
const MINIMAL_OK_APP: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
    0x03, 0x02, 0x01, 0x00, // func 0: type 0
    0x05, 0x03, 0x01, 0x00, 0x01, // memory: min 1 page
    0x07, 0x13, 0x02, // exports:
    0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // "memory" -> mem 0
    0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // "_start" -> func 0
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: empty body
];

/// Minimal valid Wasm module whose `_start` traps immediately (`unreachable`).
const MINIMAL_TRAP_APP: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
    0x03, 0x02, 0x01, 0x00, // func 0: type 0
    0x05, 0x03, 0x01, 0x00, 0x01, // memory: min 1 page
    0x07, 0x13, 0x02, // exports:
    0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // "memory" -> mem 0
    0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // "_start" -> func 0
    0x0a, 0x05, 0x01, 0x03, 0x00, 0x00, 0x0b, // code: unreachable
];

/// Minimal valid versioned Wasm module exporting `memory`, `_start`, and `__app_version() -> 1`.
const MINIMAL_VERSIONED_APP: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x08, 0x02, 0x60, 0x00, 0x00, 0x60, 0x00, 0x01, 0x7f, // types: ()->(), ()->i32
    0x03, 0x03, 0x02, 0x00, 0x01, // func 0 -> type 0, func 1 -> type 1
    0x05, 0x03, 0x01, 0x00, 0x01, // memory: min 1 page
    0x07, 0x23, 0x03, // exports:
    0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, // "memory" -> mem 0
    0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, // "_start" -> func 0
    0x0d, b'_', b'_', b'a', b'p', b'p', b'_', b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x00,
    0x01, // "__app_version" -> func 1
    0x0a, 0x09, 0x02, 0x02, 0x00, 0x0b, 0x04, 0x00, 0x41, 0x01, 0x0b, // bodies
];

const OPT_WASM_REL_PATH: &str = "wasm32-wasip1/release/charms-spell-checker-wasm.opt.wasm";

fn resolve_relative_target_dir(rel: &Path, current_exe: Option<&Path>) -> PathBuf {
    // Cargo resolves relative `CARGO_TARGET_DIR` against the caller's cwd, then runs test
    // binaries with cwd set to `CARGO_MANIFEST_DIR`. Recover the resolved target directory
    // from the test executable path (`<target_dir>/<profile>/deps/<bin>` or
    // `<target_dir>/<triple>/<profile>/deps/<bin>`).
    if let Some(exe) = current_exe
        && let Some(deps) = exe
            .parent()
            .filter(|p| p.file_name().is_some_and(|n| n == "deps"))
        && let Some(profile_dir) = deps.parent()
    {
        let normalized_rel: PathBuf = rel
            .components()
            .filter(|c| !matches!(c, Component::CurDir))
            .collect();
        if !normalized_rel.as_os_str().is_empty() {
            for candidate in [
                profile_dir.parent(),
                profile_dir.parent().and_then(Path::parent),
            ]
            .into_iter()
            .flatten()
            {
                if candidate.ends_with(&normalized_rel) {
                    return candidate.to_path_buf();
                }
            }
        }
        if let Some(target_dir) = profile_dir.parent() {
            return target_dir.to_path_buf();
        }
    }
    rel.to_path_buf()
}

fn wasm_guest_path_with(
    explicit: Option<OsString>,
    cargo_target_dir: Option<OsString>,
    current_exe: Option<&Path>,
    manifest_dir: &Path,
) -> PathBuf {
    if let Some(path) = explicit.filter(|v| !v.is_empty()) {
        return PathBuf::from(path);
    }
    let target_dir = match cargo_target_dir.filter(|v| !v.is_empty()) {
        Some(dir) => {
            let path = PathBuf::from(dir);
            if path.is_absolute() {
                path
            } else {
                resolve_relative_target_dir(&path, current_exe)
            }
        }
        None => manifest_dir.join("target"),
    };
    target_dir.join(OPT_WASM_REL_PATH)
}

fn wasm_guest_path() -> PathBuf {
    let current_exe = std::env::current_exe().ok();
    wasm_guest_path_with(
        std::env::var_os("CHARMS_SPELL_CHECKER_WASM"),
        std::env::var_os("CARGO_TARGET_DIR"),
        current_exe.as_deref(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

fn load_wasm_guest() -> Vec<u8> {
    let path = wasm_guest_path();
    fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "Wasm guest binary not found at {} ({e}); run charms-spell-checker-wasm/build.sh first",
            path.display()
        )
    })
}

fn sha256_b32(bytes: &[u8]) -> B32 {
    B32(Sha256::digest(bytes).into())
}

#[derive(Clone, Default)]
struct WasiState {
    stdin: Arc<Mutex<Vec<u8>>>,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    rng_counter: Arc<Mutex<u64>>,
}

struct WasiRunOutcome {
    succeeded: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    error: Option<String>,
}

fn guest_addr(value: i32) -> usize {
    value as u32 as usize
}

fn guest_len(value: i32) -> Result<usize, Error> {
    usize::try_from(value).map_err(|_| Error::new("guest length out of range"))
}

fn read_u32(memory: &Memory, caller: &Caller<'_, WasiState>, ptr: usize) -> Result<u32, Error> {
    let mut buf = [0u8; 4];
    memory
        .read(caller, ptr, &mut buf)
        .map_err(|e| Error::new(format!("memory read failed: {e}")))?;
    Ok(u32::from_le_bytes(buf))
}

fn write_u32(
    memory: &Memory,
    caller: &mut Caller<'_, WasiState>,
    ptr: usize,
    val: u32,
) -> Result<(), Error> {
    memory
        .write(caller, ptr, &val.to_le_bytes())
        .map_err(|e| Error::new(format!("memory write failed: {e}")))
}

fn read_iovecs(
    memory: &Memory,
    caller: &Caller<'_, WasiState>,
    iovs: i32,
    iovs_len: i32,
) -> Result<Vec<(usize, usize)>, Error> {
    let count = guest_len(iovs_len)?;
    let base = iovs as u32;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let offset = (i as u32)
            .checked_mul(8)
            .ok_or_else(|| Error::new("iovec offset overflow"))?;
        let entry = base
            .checked_add(offset)
            .ok_or_else(|| Error::new("iovec address overflow"))?;
        let ptr = read_u32(memory, caller, entry as usize)? as usize;
        let len_addr = entry
            .checked_add(4)
            .ok_or_else(|| Error::new("iovec len address overflow"))?;
        let len = read_u32(memory, caller, len_addr as usize)? as usize;
        out.push((ptr, len));
    }
    Ok(out)
}

fn get_memory(caller: &mut Caller<'_, WasiState>) -> Result<Memory, Error> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| Error::new("guest does not export memory"))
}

fn run_wasi_guest(wasm_bytes: &[u8], stdin_bytes: Vec<u8>) -> WasiRunOutcome {
    let engine = Engine::new(&Config::default());
    let module = Module::new(&engine, wasm_bytes).expect("guest wasm must pass wasmi validation");

    let state = WasiState {
        stdin: Arc::new(Mutex::new(stdin_bytes)),
        stdout: Arc::new(Mutex::new(Vec::new())),
        stderr: Arc::new(Mutex::new(Vec::new())),
        rng_counter: Arc::new(Mutex::new(1)),
    };

    let mut store = Store::new(&engine, state.clone());
    let mut linker = Linker::new(&engine);

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_read",
            |mut caller: Caller<'_, WasiState>,
             fd: i32,
             iovs: i32,
             iovs_len: i32,
             nread: i32|
             -> Result<i32, Error> {
                if fd != 0 {
                    return Ok(8); // EBADF
                }
                let memory = get_memory(&mut caller)?;
                let slices = read_iovecs(&memory, &caller, iovs, iovs_len)?;
                let mut total = 0usize;
                let mut writes = Vec::new();
                {
                    let mut stdin = caller.data().stdin.lock().unwrap();
                    for (ptr, len) in slices {
                        let n = len.min(stdin.len());
                        if n == 0 {
                            break;
                        }
                        let chunk: Vec<u8> = stdin.drain(..n).collect();
                        total += n;
                        writes.push((ptr, chunk));
                    }
                }
                for (ptr, chunk) in writes {
                    memory
                        .write(&mut caller, ptr, &chunk)
                        .map_err(|e| Error::new(format!("fd_read write failed: {e}")))?;
                }
                let nread_u32 =
                    u32::try_from(total).map_err(|_| Error::new("fd_read total exceeds u32"))?;
                write_u32(&memory, &mut caller, guest_addr(nread), nread_u32)?;
                Ok(0)
            },
        )
        .unwrap();

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "fd_write",
            |mut caller: Caller<'_, WasiState>,
             fd: i32,
             iovs: i32,
             iovs_len: i32,
             nwritten: i32|
             -> Result<i32, Error> {
                let target = match fd {
                    1 => caller.data().stdout.clone(),
                    2 => caller.data().stderr.clone(),
                    _ => return Ok(8), // EBADF
                };
                let memory = get_memory(&mut caller)?;
                let slices = read_iovecs(&memory, &caller, iovs, iovs_len)?;
                let mem_size = memory.data_size(&caller);
                let mut total = 0usize;
                let mut out = target.lock().unwrap();
                for (ptr, len) in slices {
                    if ptr.checked_add(len).is_none_or(|end| end > mem_size) {
                        return Err(Error::new("fd_write slice out of bounds"));
                    }
                    let mut buf = Vec::new();
                    buf.try_reserve_exact(len)
                        .map_err(|_| Error::new("fd_write buffer too large"))?;
                    buf.resize(len, 0);
                    memory
                        .read(&caller, ptr, &mut buf)
                        .map_err(|e| Error::new(format!("fd_write read failed: {e}")))?;
                    out.extend_from_slice(&buf);
                    total += len;
                }
                drop(out);
                let nwritten_u32 =
                    u32::try_from(total).map_err(|_| Error::new("fd_write total exceeds u32"))?;
                write_u32(&memory, &mut caller, guest_addr(nwritten), nwritten_u32)?;
                Ok(0)
            },
        )
        .unwrap();

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_sizes_get",
            |mut caller: Caller<'_, WasiState>,
             count_ptr: i32,
             size_ptr: i32|
             -> Result<i32, Error> {
                let memory = get_memory(&mut caller)?;
                write_u32(&memory, &mut caller, guest_addr(count_ptr), 0)?;
                write_u32(&memory, &mut caller, guest_addr(size_ptr), 0)?;
                Ok(0)
            },
        )
        .unwrap();

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "environ_get",
            |_caller: Caller<'_, WasiState>, _environ: i32, _environ_buf: i32| -> i32 { 0 },
        )
        .unwrap();

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "random_get",
            |mut caller: Caller<'_, WasiState>, buf_ptr: i32, buf_len: i32| -> Result<i32, Error> {
                let len = guest_len(buf_len)?;
                let memory = get_memory(&mut caller)?;
                let dst = guest_addr(buf_ptr);
                if dst
                    .checked_add(len)
                    .is_none_or(|end| end > memory.data_size(&caller))
                {
                    return Err(Error::new("random_get slice out of bounds"));
                }
                let mut ctr = caller.data().rng_counter.lock().unwrap();
                let mut filled = Vec::new();
                filled
                    .try_reserve_exact(len)
                    .map_err(|_| Error::new("random_get buffer too large"))?;
                while filled.len() < len {
                    let hash = Sha256::digest(ctr.to_le_bytes());
                    *ctr += 1;
                    let remaining = len - filled.len();
                    filled.extend_from_slice(&hash[..remaining.min(hash.len())]);
                }
                drop(ctr);
                memory
                    .write(&mut caller, dst, &filled)
                    .map_err(|e| Error::new(format!("random_get write failed: {e}")))?;
                Ok(0)
            },
        )
        .unwrap();

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "sched_yield",
            |_caller: Caller<'_, WasiState>| -> i32 { 0 },
        )
        .unwrap();

    linker
        .func_wrap(
            "wasi_snapshot_preview1",
            "proc_exit",
            |_caller: Caller<'_, WasiState>, code: i32| -> Result<(), Error> {
                Err(Error::i32_exit(code))
            },
        )
        .unwrap();

    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .expect("guest wasm instantiation must succeed");
    let start = instance
        .get_typed_func::<(), ()>(&store, "_start")
        .expect("guest wasm must export _start");

    let (succeeded, error) = match start.call(&mut store, ()) {
        Ok(()) => (true, None),
        Err(e) if e.i32_exit_status() == Some(0) => (true, None),
        Err(e) => (false, Some(e.to_string())),
    };

    WasiRunOutcome {
        succeeded,
        stdout: state.stdout.lock().unwrap().clone(),
        stderr: state.stderr.lock().unwrap().clone(),
        error,
    }
}

fn funding_bitcoin_tx(seed_byte: u8) -> Tx {
    let tx = BitcoinTransaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([seed_byte; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::default(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new_op_return([]),
        }],
    };
    Tx::Bitcoin(BitcoinTx::Simple(tx))
}

fn build_immutable_spell_input(app_wasm: &[u8]) -> SpellProverInput {
    let prev_tx = funding_bitcoin_tx(0x11);
    let utxo = UtxoId(prev_tx.tx_id(), 0);
    let vk = sha256_b32(app_wasm);
    let app = App {
        tag: TOKEN,
        identity: B32([0x22; 32]),
        vk: vk.clone(),
    };

    let mut app_public_inputs = BTreeMap::new();
    app_public_inputs.insert(app, Data::empty());

    let mut out_charms = NormalizedCharms::new();
    out_charms.insert(0, Data::from(&1_000u64));

    let spell = NormalizedSpell {
        version: CURRENT_VERSION,
        tx: NormalizedTransaction {
            ins: Some(vec![utxo]),
            refs: None,
            outs: vec![out_charms],
            beamed_outs: None,
            coins: None,
            scrolls: None,
        },
        app_public_inputs,
        versioned_apps: BTreeMap::new(),
        mock: false,
    };

    let mut app_binaries = BTreeMap::new();
    app_binaries.insert(vk, app_wasm.to_vec());

    SpellProverInput {
        self_spell_vk: [0x33; 32],
        prev_txs: vec![prev_tx],
        spell,
        tx_ins_beamed_source_utxos: BTreeMap::new(),
        app_input: Some(AppInput {
            app_binaries,
            app_private_inputs: BTreeMap::new(),
            app_signatures: BTreeMap::new(),
        }),
        scroll_outputs: None,
    }
}

fn build_versioned_spell_input(tamper_signature: bool) -> SpellProverInput {
    let prev_tx = funding_bitcoin_tx(0x44);
    let utxo = UtxoId(prev_tx.tx_id(), 0);

    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x55; 32]).expect("valid secret key");
    let keypair = Keypair::from_secret_key(&secp, &sk);
    let (xonly_pk, _) = XOnlyPublicKey::from_keypair(&keypair);
    let pk_bytes = xonly_pk.serialize();
    let app_vk = sha256_b32(&pk_bytes);

    let wasm_hash = sha256_b32(MINIMAL_VERSIONED_APP);
    let msg = Message::from_digest(wasm_hash.0);
    let mut sig_bytes = secp.sign_schnorr_no_aux_rand(&msg, &keypair).serialize();
    if tamper_signature {
        sig_bytes[0] ^= 0xff;
    }

    let app = App {
        tag: TOKEN,
        identity: B32([0x66; 32]),
        vk: app_vk.clone(),
    };

    let mut app_public_inputs = BTreeMap::new();
    app_public_inputs.insert(app, Data::empty());

    let mut versioned_apps = BTreeMap::new();
    versioned_apps.insert(
        app_vk.clone(),
        VersionedApp {
            version: 1,
            wasm_hash: wasm_hash.clone(),
        },
    );

    let mut out_charms = NormalizedCharms::new();
    out_charms.insert(0, Data::from(&500u64));

    let spell = NormalizedSpell {
        version: CURRENT_VERSION,
        tx: NormalizedTransaction {
            ins: Some(vec![utxo]),
            refs: None,
            outs: vec![out_charms],
            beamed_outs: None,
            coins: None,
            scrolls: None,
        },
        app_public_inputs,
        versioned_apps,
        mock: false,
    };

    let mut app_binaries = BTreeMap::new();
    app_binaries.insert(wasm_hash, MINIMAL_VERSIONED_APP.to_vec());

    let mut app_signatures = BTreeMap::new();
    app_signatures.insert(
        app_vk,
        AppSignature {
            public_key: B32(pk_bytes),
            signature: sig_bytes,
        },
    );

    SpellProverInput {
        self_spell_vk: [0x77; 32],
        prev_txs: vec![prev_tx],
        spell,
        tx_ins_beamed_source_utxos: BTreeMap::new(),
        app_input: Some(AppInput {
            app_binaries,
            app_private_inputs: BTreeMap::new(),
            app_signatures,
        }),
        scroll_outputs: None,
    }
}

#[test]
fn wasm_binary_is_under_2mb_and_imports_only_wasi() {
    let wasm_bytes = load_wasm_guest();
    assert!(
        wasm_bytes.len() < MAX_WASM_BYTES,
        "wasm binary is {} bytes, must be < {} bytes",
        wasm_bytes.len(),
        MAX_WASM_BYTES
    );

    let engine = Engine::new(&Config::default());
    let module = Module::new(&engine, &wasm_bytes).expect("wasm must validate under wasmi");

    let imports: Vec<(String, String)> = module
        .imports()
        .map(|imp| (imp.module().to_string(), imp.name().to_string()))
        .collect();
    assert!(!imports.is_empty(), "expected WASI imports");
    for (module_name, field_name) in &imports {
        assert_eq!(
            module_name, "wasi_snapshot_preview1",
            "unexpected non-WASI import: {module_name}.{field_name}"
        );
    }

    let exports: Vec<String> = module.exports().map(|exp| exp.name().to_string()).collect();
    assert!(
        exports.iter().any(|e| e == "memory"),
        "missing memory export"
    );
    assert!(
        exports.iter().any(|e| e == "_start"),
        "missing _start export"
    );
}

#[test]
fn manifest_and_lockfile_have_no_direct_sp1_dependencies() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).unwrap();
    assert!(
        !cargo_toml.contains("sp1-"),
        "Cargo.toml must not declare any direct SP1 dependency or sp1-patches override"
    );

    let cargo_lock = fs::read_to_string(manifest_dir.join("Cargo.lock")).unwrap();
    let guest_block = cargo_lock
        .split("[[package]]")
        .find(|block| block.contains("name = \"charms-spell-checker-wasm\""))
        .expect("Cargo.lock must contain charms-spell-checker-wasm package");
    assert!(
        !guest_block.contains("sp1-"),
        "charms-spell-checker-wasm must have no direct SP1 dependencies in Cargo.lock"
    );
    assert!(
        !cargo_lock.contains("name = \"sp1-zkvm\""),
        "Cargo.lock must not contain sp1-zkvm"
    );
    assert!(
        !cargo_lock.contains("sp1-patches"),
        "Cargo.lock must not contain sp1-patches git overrides"
    );
    assert!(
        cargo_lock.contains("name = \"sp1-verifier\""),
        "charms-client must keep its transitive sp1-verifier dependency for older protocol versions"
    );
    assert!(
        cargo_lock.contains("name = \"sp1-primitives\""),
        "charms-client must keep its transitive sp1-primitives dependency for older protocol versions"
    );
}

#[test]
fn valid_immutable_app_spell_succeeds_in_wasmi() {
    let wasm_bytes = load_wasm_guest();
    let input = build_immutable_spell_input(MINIMAL_OK_APP);
    let expected = (input.self_spell_vk, input.spell.clone());

    let outcome = run_wasi_guest(&wasm_bytes, util::write(&input).unwrap());
    assert!(
        outcome.succeeded,
        "valid spell failed in wasmi: {:?}, stderr: {}",
        outcome.error,
        String::from_utf8_lossy(&outcome.stderr)
    );
    assert!(
        String::from_utf8_lossy(&outcome.stderr).contains("Spell is correct!"),
        "expected stderr confirmation, got: {}",
        String::from_utf8_lossy(&outcome.stderr)
    );

    let decoded: ([u8; 32], NormalizedSpell) =
        util::read(outcome.stdout.as_slice()).expect("stdout must be valid CBOR output");
    assert_eq!(decoded, expected);
}

#[test]
fn versioned_app_schnorr_verification_succeeds_and_rejects_tampered_sig() {
    let wasm_bytes = load_wasm_guest();

    let valid_input = build_versioned_spell_input(false);
    let expected = (valid_input.self_spell_vk, valid_input.spell.clone());
    let ok_outcome = run_wasi_guest(&wasm_bytes, util::write(&valid_input).unwrap());
    assert!(
        ok_outcome.succeeded,
        "valid versioned-app spell failed in wasmi: {:?}, stderr: {}",
        ok_outcome.error,
        String::from_utf8_lossy(&ok_outcome.stderr)
    );
    let decoded: ([u8; 32], NormalizedSpell) =
        util::read(ok_outcome.stdout.as_slice()).expect("stdout must decode");
    assert_eq!(decoded, expected);

    let bad_input = build_versioned_spell_input(true);
    let bad_outcome = run_wasi_guest(&wasm_bytes, util::write(&bad_input).unwrap());
    assert!(
        !bad_outcome.succeeded,
        "tampered Schnorr signature must trap in wasmi"
    );
    assert!(
        bad_outcome.stdout.is_empty(),
        "failed spell must not emit stdout bytes"
    );
}

#[test]
fn invalid_spells_trap_without_emitting_stdout() {
    let wasm_bytes = load_wasm_guest();

    // 1. App contract traps.
    let trapping_app_input = build_immutable_spell_input(MINIMAL_TRAP_APP);
    let trap_outcome = run_wasi_guest(&wasm_bytes, util::write(&trapping_app_input).unwrap());
    assert!(!trap_outcome.succeeded, "trapping app contract must fail");
    assert!(trap_outcome.stdout.is_empty());

    // 2. Missing prerequisite transaction.
    let mut missing_prev = build_immutable_spell_input(MINIMAL_OK_APP);
    missing_prev.prev_txs.clear();
    let missing_outcome = run_wasi_guest(&wasm_bytes, util::write(&missing_prev).unwrap());
    assert!(!missing_outcome.succeeded, "missing prev_txs must fail");
    assert!(missing_outcome.stdout.is_empty());

    // 3. Wrong protocol version (`well_formed` fails inside `is_correct`, returning `Err`).
    let mut wrong_version = build_immutable_spell_input(MINIMAL_OK_APP);
    wrong_version.spell.version = CURRENT_VERSION - 1;
    let version_outcome = run_wasi_guest(&wasm_bytes, util::write(&wrong_version).unwrap());
    assert!(!version_outcome.succeeded, "stale spell version must fail");
    assert!(version_outcome.stdout.is_empty());

    // 4. Valid spell declaring a Scrolls output without signed `scroll_outputs`:
    //    `is_correct()` returns `Ok(false)` (not `Err`), exercising the guest's `assert!`.
    let mut unbound_scrolls = build_immutable_spell_input(MINIMAL_OK_APP);
    unbound_scrolls.spell.tx.scrolls = Some(BTreeSet::from([0]));
    assert!(
        !is_correct(
            &unbound_scrolls.spell,
            &unbound_scrolls.prev_txs,
            unbound_scrolls.app_input.clone(),
            &unbound_scrolls.self_spell_vk,
            &unbound_scrolls.tx_ins_beamed_source_utxos,
            unbound_scrolls.scroll_outputs.as_ref(),
        )
        .expect("unbound Scrolls outputs must return Ok(false), not Err"),
        "expected is_correct() to return Ok(false)"
    );
    let unbound_scrolls_outcome =
        run_wasi_guest(&wasm_bytes, util::write(&unbound_scrolls).unwrap());
    assert!(
        !unbound_scrolls_outcome.succeeded,
        "guest must trap when is_correct returns Ok(false)"
    );
    assert!(unbound_scrolls_outcome.stdout.is_empty());

    // 5. Malformed CBOR input.
    let bad_cbor_outcome = run_wasi_guest(&wasm_bytes, vec![0xff, 0xfe, 0xfd]);
    assert!(!bad_cbor_outcome.succeeded, "malformed CBOR must fail");
    assert!(bad_cbor_outcome.stdout.is_empty());
}

#[test]
fn wasm_guest_path_honors_override_then_cargo_target_dir_then_manifest_target() {
    let manifest_dir = Path::new("/repo/charms-spell-checker-wasm");
    let exe_default = Path::new("/repo/custom-target/debug/deps/wasm_guest-1234");
    let exe_triple =
        Path::new("/repo/custom-target/x86_64-unknown-linux-gnu/debug/deps/wasm_guest-1234");

    assert_eq!(
        wasm_guest_path_with(
            Some(OsString::from("/explicit/guest.wasm")),
            Some(OsString::from("/other-target")),
            Some(exe_default),
            manifest_dir,
        ),
        PathBuf::from("/explicit/guest.wasm")
    );

    assert_eq!(
        wasm_guest_path_with(
            None,
            Some(OsString::from("/abs/target")),
            Some(exe_default),
            manifest_dir,
        ),
        PathBuf::from("/abs/target").join(OPT_WASM_REL_PATH)
    );

    assert_eq!(
        wasm_guest_path_with(
            Some(OsString::from("")),
            Some(OsString::from("custom-target")),
            Some(exe_default),
            manifest_dir,
        ),
        PathBuf::from("/repo/custom-target").join(OPT_WASM_REL_PATH)
    );

    assert_eq!(
        wasm_guest_path_with(
            None,
            Some(OsString::from("custom-target")),
            Some(exe_triple),
            manifest_dir,
        ),
        PathBuf::from("/repo/custom-target").join(OPT_WASM_REL_PATH)
    );

    assert_eq!(
        wasm_guest_path_with(
            None,
            Some(OsString::from("./custom-target")),
            Some(exe_triple),
            manifest_dir,
        ),
        PathBuf::from("/repo/custom-target").join(OPT_WASM_REL_PATH)
    );

    assert_eq!(
        wasm_guest_path_with(None, Some(OsString::from("")), None, manifest_dir),
        manifest_dir.join("target").join(OPT_WASM_REL_PATH)
    );
}

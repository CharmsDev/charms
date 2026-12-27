//! Runs Charms app contracts compiled to `wasm32-wasip1`.
//!
//! [`AppRunner`] loads a Wasm binary with wasmi, applies a small WASI shim, and calls
//! `app_contract`. It checks immutable apps against `SHA256(binary)` and versioned apps
//! against [`charms_data::VersionedApp`] and [`charms_data::AppSignature`].

#![warn(missing_docs)]

use anyhow::{Result, bail, ensure};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use charms_data::{
    App, AppSignature, B32, Data, Transaction, VersionedApp, is_simple_transfer, util,
};
use secp256k1::{Message, Secp256k1, VerifyOnly, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::Write,
    sync::OnceLock,
};
use wasmi::{
    Caller, CompilationMode, Config, Engine, Extern, Linker, Memory, Module, Store, TypedFunc,
    errors::HostError,
};

/// Single shared verification-only secp256k1 context. The context owns precomputed tables
/// (~1 MB) and is expensive to allocate; `verify_app_binary` may be called many times per
/// spell, so we build it once and reuse.
fn secp_verifier() -> &'static Secp256k1<VerifyOnly> {
    static CTX: OnceLock<Secp256k1<VerifyOnly>> = OnceLock::new();
    CTX.get_or_init(Secp256k1::verification_only)
}

/// Wasm runtime for Charms app contracts.
#[derive(Clone)]
pub struct AppRunner {
    count_cycles: bool,
    engine: Engine,
}

const WASI_ESUCCESS: i32 = 0;
const WASI_EBADF: i32 = 8;

/// Maximum iovec entries accepted in a single `fd_read` or `fd_write` call.
const MAX_IOVS_LEN: usize = 1024;
/// Maximum bytes read or written in a single `fd_read` or `fd_write` call (WASI short I/O).
const MAX_IO_BYTES: usize = 65_536;
/// Chunk size for streaming guest stderr writes.
const IO_CHUNK_SIZE: usize = 4096;
/// Maximum stderr bytes forwarded per `AppRunner::run` invocation.
const MAX_STDERR_BYTES: usize = 65_536;
/// Maximum bytes accepted in a single `random_get` call.
const MAX_RANDOM_GET_LEN: usize = 65_536;

struct HostState {
    stdin: Vec<u8>,
    stdin_pos: usize,
    stderr: Box<dyn Write>,
    stderr_remaining: usize,
    stream: ChaCha20,
}

#[derive(Debug)]
struct ProcExit(i32);

impl fmt::Display for ProcExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proc_exit({})", self.0)
    }
}

impl std::error::Error for ProcExit {}
impl HostError for ProcExit {}

// Wasm32 addresses are `u32`. Values at or above 2 GiB arrive as a negative `i32`.
fn guest_addr(value: i32) -> usize {
    value as u32 as usize
}

// Lengths at or above 2 GiB stay rejected. Zero-extending them would allocate gigabytes.
fn guest_len(value: i32) -> Result<usize> {
    usize::try_from(value).map_err(|_| anyhow::anyhow!("guest length out of range"))
}

fn iovec_addr(iovs: i32, index: usize) -> Result<u32> {
    let offset = u32::try_from(index)
        .ok()
        .and_then(|idx| idx.checked_mul(8))
        .ok_or_else(|| anyhow::anyhow!("iovec address overflow"))?;
    (iovs as u32)
        .checked_add(offset)
        .ok_or_else(|| anyhow::anyhow!("iovec address overflow"))
}

fn get_memory(caller: &Caller<'_, HostState>) -> Result<Memory> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| anyhow::anyhow!("No memory export"))
}

fn mem_slice(mem: &[u8], addr: usize, len: usize) -> Result<&[u8]> {
    let end = addr
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("out of bounds memory access"))?;
    mem.get(addr..end)
        .ok_or_else(|| anyhow::anyhow!("out of bounds memory access"))
}

fn mem_slice_mut(mem: &mut [u8], addr: usize, len: usize) -> Result<&mut [u8]> {
    let end = addr
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("out of bounds memory access"))?;
    mem.get_mut(addr..end)
        .ok_or_else(|| anyhow::anyhow!("out of bounds memory access"))
}

fn write_u32_in_mem(mem: &mut [u8], ptr: i32, value: u32) -> Result<()> {
    let dst = mem_slice_mut(mem, guest_addr(ptr), 4)?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn read_iovecs(mem: &[u8], iovs: i32, iov_count: usize) -> Result<Vec<(usize, usize)>> {
    if iov_count == 0 {
        return Ok(Vec::new());
    }
    let last_addr = iovec_addr(iovs, iov_count - 1)?;
    ensure!(last_addr <= u32::MAX - 7, "iovec address overflow");
    let table = mem_slice(mem, guest_addr(iovs), iov_count * 8)?;

    let mut parsed = Vec::with_capacity(iov_count);
    for header in table.as_chunks::<8>().0 {
        let buf_ptr = guest_addr(i32::from_le_bytes(header[0..4].try_into().unwrap()));
        let buf_len = guest_len(i32::from_le_bytes(header[4..8].try_into().unwrap()))?;
        let _ = mem_slice(mem, buf_ptr, buf_len)?;
        parsed.push((buf_ptr, buf_len));
    }
    Ok(parsed)
}

fn parse_iovs_len(iovs_len: i32) -> Result<usize> {
    let count = guest_len(iovs_len)?;
    ensure!(count <= MAX_IOVS_LEN, "iovs_len exceeds {MAX_IOVS_LEN}");
    Ok(count)
}

fn io_fuel_cost(iov_count: usize, bytes: usize) -> u64 {
    (iov_count as u64).saturating_add(bytes as u64)
}

fn consume_fuel(caller: &mut Caller<'_, HostState>, cost: u64) -> Result<()> {
    match caller.get_fuel() {
        Ok(remaining) => {
            ensure!(remaining >= cost, "insufficient fuel");
            caller.set_fuel(remaining - cost)?;
            Ok(())
        }
        Err(err)
            if matches!(
                err.kind(),
                wasmi::errors::ErrorKind::Fuel(wasmi::errors::FuelError::FuelMeteringDisabled)
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(anyhow::anyhow!(err.to_string())),
    }
}

fn map_host_err(err: anyhow::Error) -> wasmi::Error {
    wasmi::Error::new(err.to_string())
}

fn fd_read_impl(
    mut caller: Caller<'_, HostState>,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nread: i32,
) -> Result<i32> {
    if fd != 0 {
        return Ok(WASI_EBADF);
    }

    let iov_count = parse_iovs_len(iovs_len)?;
    let memory = get_memory(&caller)?;
    let (parsed_iovs, total_to_read) = {
        let mem = memory.data(&caller);
        let _ = mem_slice(mem, guest_addr(nread), 4)?;
        let parsed = read_iovecs(mem, iovs, iov_count)?;
        let available = caller
            .data()
            .stdin
            .len()
            .saturating_sub(caller.data().stdin_pos);
        let cap = available.min(MAX_IO_BYTES);
        let total = parsed
            .iter()
            .fold(0usize, |acc, &(_, len)| acc.saturating_add(len).min(cap));
        (parsed, total)
    };

    consume_fuel(&mut caller, io_fuel_cost(parsed_iovs.len(), total_to_read))?;

    let (mem, state) = memory.data_and_store_mut(&mut caller);
    let mut remaining = total_to_read;
    for (buf_ptr, buf_len) in parsed_iovs {
        if remaining == 0 {
            break;
        }
        let to_read = buf_len.min(remaining);
        let dst = mem_slice_mut(mem, buf_ptr, to_read)?;
        dst.copy_from_slice(&state.stdin[state.stdin_pos..][..to_read]);
        state.stdin_pos += to_read;
        remaining -= to_read;
    }

    write_u32_in_mem(mem, nread, u32::try_from(total_to_read)?)?;
    Ok(WASI_ESUCCESS)
}

fn fd_write_impl(
    mut caller: Caller<'_, HostState>,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nwritten: i32,
) -> Result<i32> {
    if fd != 2 {
        return Ok(WASI_EBADF);
    }

    let iov_count = parse_iovs_len(iovs_len)?;
    let memory = get_memory(&caller)?;
    let (parsed_iovs, total_to_write) = {
        let mem = memory.data(&caller);
        let _ = mem_slice(mem, guest_addr(nwritten), 4)?;
        let parsed = read_iovecs(mem, iovs, iov_count)?;
        let total = parsed.iter().fold(0usize, |acc, &(_, len)| {
            acc.saturating_add(len).min(MAX_IO_BYTES)
        });
        (parsed, total)
    };

    consume_fuel(&mut caller, io_fuel_cost(parsed_iovs.len(), total_to_write))?;

    let (mem, state) = memory.data_and_store_mut(&mut caller);
    let mut remaining = total_to_write;
    for (buf_ptr, buf_len) in parsed_iovs {
        if remaining == 0 || state.stderr_remaining == 0 {
            break;
        }
        let to_write = buf_len.min(remaining);
        let mut src = mem_slice(mem, buf_ptr, to_write)?;
        while !src.is_empty() && state.stderr_remaining > 0 {
            let n = src.len().min(IO_CHUNK_SIZE).min(state.stderr_remaining);
            state.stderr.write_all(&src[..n])?;
            state.stderr_remaining -= n;
            src = &src[n..];
        }
        remaining -= to_write;
    }

    write_u32_in_mem(mem, nwritten, u32::try_from(total_to_write)?)?;
    Ok(WASI_ESUCCESS)
}

fn fd_write(
    caller: Caller<'_, HostState>,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nwritten: i32,
) -> Result<i32, wasmi::Error> {
    fd_write_impl(caller, fd, iovs, iovs_len, nwritten).map_err(map_host_err)
}

fn fd_read(
    caller: Caller<'_, HostState>,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nread: i32,
) -> Result<i32, wasmi::Error> {
    fd_read_impl(caller, fd, iovs, iovs_len, nread).map_err(map_host_err)
}

fn environ_sizes_get_impl(
    mut caller: Caller<'_, HostState>,
    environc_ptr: i32,
    environ_buf_size_ptr: i32,
) -> Result<i32> {
    let memory = get_memory(&caller)?;
    let mem = memory.data_mut(&mut caller);
    let _ = mem_slice(mem, guest_addr(environc_ptr), 4)?;
    let _ = mem_slice(mem, guest_addr(environ_buf_size_ptr), 4)?;
    write_u32_in_mem(mem, environc_ptr, 0)?;
    write_u32_in_mem(mem, environ_buf_size_ptr, 0)?;
    Ok(WASI_ESUCCESS)
}

fn environ_sizes_get(
    caller: Caller<'_, HostState>,
    environc_ptr: i32,
    environ_buf_size_ptr: i32,
) -> Result<i32, wasmi::Error> {
    environ_sizes_get_impl(caller, environc_ptr, environ_buf_size_ptr).map_err(map_host_err)
}

fn environ_get(
    _caller: Caller<'_, HostState>,
    _environ_ptr: i32,
    _environ_buf_ptr: i32,
) -> Result<i32, wasmi::Error> {
    Ok(WASI_ESUCCESS)
}

fn proc_exit(_caller: Caller<'_, HostState>, code: i32) -> Result<(), wasmi::Error> {
    Err(wasmi::Error::host(ProcExit(code)))
}

/// The bytes are a public deterministic function of `(wasm hash, version, app, tx, x)`.
/// `w` cannot change them. The transaction author still chooses `tx` and `x`, so this
/// is not a beacon and must not be used for secret keys, nonces, or unbiased lotteries.
/// The CBOR from `util::write` is part of the consensus encoding. Do not bump `ciborium` casually.
fn random_seed(
    wasm_hash: &B32,
    version: u32,
    app: &App,
    tx: &Transaction,
    x: &Data,
) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"charms-app-runner/random/v1\0");
    hasher.update(wasm_hash.0);
    hasher.update(version.to_le_bytes());
    hasher.update(util::write(&(app, tx, x))?);
    Ok(hasher.finalize().into())
}

/// IETF ChaCha20 stream for `random_get`.
///
/// `chacha20` 0.10.2 `ChaChaCore::new_internal` zero-fills the state and does not
/// write the counter word, so the 32-bit block counter starts at 0.
fn random_stream(seed: [u8; 32]) -> ChaCha20 {
    ChaCha20::new(&seed.into(), &[0u8; 12].into())
}

/// The bytes are a public deterministic function of `(wasm hash, version, app, tx, x)`.
/// `w` cannot change them. The transaction author still chooses `tx` and `x`, so this
/// is not a beacon and must not be used for secret keys, nonces, or unbiased lotteries.
/// The CBOR from `util::write` is part of the consensus encoding. Do not bump `ciborium` casually.
fn random_get_impl(mut caller: Caller<'_, HostState>, buf: i32, buf_len: i32) -> Result<i32> {
    let len = guest_len(buf_len)?;
    if len > MAX_RANDOM_GET_LEN {
        bail!("random_get length exceeds {MAX_RANDOM_GET_LEN}");
    }
    let memory = get_memory(&caller)?;
    let addr = guest_addr(buf);
    let _ = mem_slice(memory.data(&caller), addr, len)?;
    consume_fuel(&mut caller, len as u64)?;

    let (mem, state) = memory.data_and_store_mut(&mut caller);
    let dst = mem_slice_mut(mem, addr, len)?;
    dst.fill(0);
    state.stream.apply_keystream(dst);
    Ok(WASI_ESUCCESS)
}

fn random_get(caller: Caller<'_, HostState>, buf: i32, buf_len: i32) -> Result<i32, wasmi::Error> {
    random_get_impl(caller, buf, buf_len).map_err(map_host_err)
}

const MAX_FUEL_PER_RUN: u64 = 1000000000;

#[cfg(test)]
thread_local! {
    static CAPTURE_GUEST_MEMORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static GUEST_MEMORY: std::cell::RefCell<Option<Vec<u8>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn store_guest_memory(instance: &wasmi::Instance, store: &Store<HostState>) {
    if !CAPTURE_GUEST_MEMORY.with(|flag| flag.get()) {
        return;
    }
    let Some(memory) = instance.get_memory(store, "memory") else {
        return;
    };
    let mut bytes = vec![0u8; memory.data_size(store)];
    if memory.read(store, 0, &mut bytes).is_ok() {
        GUEST_MEMORY.with(|slot| *slot.borrow_mut() = Some(bytes));
    }
}

impl AppRunner {
    /// Create a runner. When `count_cycles` is true, wasmi meters fuel.
    pub fn new(count_cycles: bool) -> Self {
        let mut config = Config::default();
        if count_cycles {
            config.consume_fuel(true);
        }
        config.compilation_mode(CompilationMode::LazyTranslation);
        Self {
            count_cycles,
            engine: Engine::new(&config),
        }
    }

    /// SHA-256 of `binary`, the verification key of an immutable app.
    pub fn vk(&self, binary: &[u8]) -> B32 {
        let hash = Sha256::digest(binary);
        B32(hash.into())
    }

    /// Verify that `app_binary` is the correct binary for `app`, either as a simple (immutable)
    /// app where `app.vk == SHA256(binary)`, or as a versioned app where the binary hash matches
    /// the spell's [`VersionedApp::wasm_hash`] and is signed by a key whose SHA256 equals
    /// `app.vk`. Returns the SHA256 hash of the binary.
    fn verify_app_binary(
        &self,
        app: &App,
        app_binary: &[u8],
        versioned_apps: &BTreeMap<B32, VersionedApp>,
        app_signatures: &BTreeMap<B32, AppSignature>,
    ) -> Result<B32> {
        let binary_hash = self.vk(app_binary);
        match versioned_apps.get(&app.vk) {
            None => {
                ensure!(
                    !app_signatures.contains_key(&app.vk),
                    "signature provided for non-versioned app: {}",
                    app
                );
                ensure!(
                    app.vk == binary_hash,
                    "app.vk mismatch (binary hash) for app: {}",
                    app
                );
            }
            Some(versioned_app) => {
                ensure!(
                    versioned_app.wasm_hash == binary_hash,
                    "Wasm hash mismatch for versioned app: {}",
                    app
                );
                let sig = app_signatures.get(&app.vk).ok_or_else(|| {
                    anyhow::anyhow!("missing signature for versioned app: {}", app)
                })?;
                let pk_hash = self.vk(&sig.public_key.0);
                ensure!(
                    pk_hash == app.vk,
                    "public key hash does not match app.vk: {}",
                    app
                );
                let xonly_pk = XOnlyPublicKey::from_slice(&sig.public_key.0).map_err(|e| {
                    anyhow::anyhow!("invalid BIP-340 x-only public key for {}: {}", app, e)
                })?;
                let signature = schnorr::Signature::from_slice(&sig.signature).map_err(|e| {
                    anyhow::anyhow!("invalid BIP-340 Schnorr signature for {}: {}", app, e)
                })?;
                let msg = Message::from_digest(binary_hash.0);
                secp_verifier()
                    .verify_schnorr(&signature, &msg, &xonly_pk)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "BIP-340 Schnorr signature verification failed for {}: {}",
                            app,
                            e
                        )
                    })?;
            }
        }
        Ok(binary_hash)
    }

    /// Verify `app_binary` for `app` and run its contract. Returns the cycle count.
    pub fn run(
        &self,
        app_binary: &[u8],
        app: &App,
        tx: &Transaction,
        x: &Data,
        w: &Data,
        versioned_apps: &BTreeMap<B32, VersionedApp>,
        app_signatures: &BTreeMap<B32, AppSignature>,
    ) -> Result<u64> {
        self.run_with_stderr(
            app_binary,
            app,
            tx,
            x,
            w,
            versioned_apps,
            app_signatures,
            Box::new(std::io::stderr()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_with_stderr(
        &self,
        app_binary: &[u8],
        app: &App,
        tx: &Transaction,
        x: &Data,
        w: &Data,
        versioned_apps: &BTreeMap<B32, VersionedApp>,
        app_signatures: &BTreeMap<B32, AppSignature>,
        stderr: Box<dyn Write>,
    ) -> Result<u64> {
        let wasm_hash = self.verify_app_binary(app, app_binary, versioned_apps, app_signatures)?;

        let stdin_content = util::write(&(app, tx, x, w))?;
        let version = versioned_apps
            .get(&app.vk)
            .map(|versioned| versioned.version)
            .unwrap_or(0);
        let seed = random_seed(&wasm_hash, version, app, tx, x)?;
        let stream = random_stream(seed);
        let state = HostState {
            stdin: stdin_content,
            stdin_pos: 0,
            stderr,
            stderr_remaining: MAX_STDERR_BYTES,
            stream,
        };

        let mut store = Store::new(&self.engine, state);
        if self.count_cycles {
            store.set_fuel(MAX_FUEL_PER_RUN)?;
        }
        let mut linker = Linker::new(&self.engine);

        linker.func_wrap("wasi_snapshot_preview1", "fd_write", fd_write)?;
        linker.func_wrap("wasi_snapshot_preview1", "fd_read", fd_read)?;
        linker.func_wrap("wasi_snapshot_preview1", "environ_get", environ_get)?;
        linker.func_wrap(
            "wasi_snapshot_preview1",
            "environ_sizes_get",
            environ_sizes_get,
        )?;
        linker.func_wrap("wasi_snapshot_preview1", "proc_exit", proc_exit)?;
        linker.func_wrap("wasi_snapshot_preview1", "random_get", random_get)?;

        #[cfg(feature = "validate")]
        let module = Module::new(&self.engine, app_binary)?;
        #[cfg(not(feature = "validate"))]
        // SAFETY: this build leaves wasmi validation off. Invalid wasm is undefined behavior.
        let module = unsafe { Module::new_unchecked(&self.engine, app_binary) }?;

        let instance = linker.instantiate_and_start(&mut store, &module)?;

        if let Some(versioned_app) = versioned_apps.get(&app.vk) {
            let version_func = instance.get_func(&store, "__app_version").ok_or_else(|| {
                anyhow::anyhow!("versioned app {} does not export `__app_version`", app)
            })?;
            let typed: TypedFunc<(), u32> = version_func.typed(&store)?;
            let exported_version = typed.call(&mut store, ())?;
            ensure!(
                exported_version == versioned_app.version,
                "Wasm `__app_version` ({}) does not match spell version ({}) for app {}",
                exported_version,
                versioned_app.version,
                app
            );
        }

        let Some(main_func) = instance.get_func(&store, "_start") else {
            bail!("we should have a main function")
        };
        let result = main_func.typed::<(), ()>(&store)?.call(&mut store, ());
        let flush_result = store.data_mut().stderr.flush();

        match result {
            Ok(()) => flush_result?,
            Err(err) if err.downcast_ref::<ProcExit>().is_some_and(|e| e.0 == 0) => flush_result?,
            Err(err) => bail!("error running wasm: {:?}", err),
        }
        #[cfg(test)]
        store_guest_memory(&instance, &store);

        let cycles = match self.count_cycles {
            true => MAX_FUEL_PER_RUN - store.get_fuel()?,
            false => 0,
        };
        Ok(cycles)
    }

    /// Run every app named by `app_public_inputs`. Simple transfers skip the Wasm call.
    pub fn run_all(
        &self,
        app_binaries: &BTreeMap<B32, Vec<u8>>,
        versioned_apps: &BTreeMap<B32, VersionedApp>,
        app_signatures: &BTreeMap<B32, AppSignature>,
        tx: &Transaction,
        app_public_inputs: &BTreeMap<App, Data>,
        app_private_inputs: &BTreeMap<App, Data>,
        version_changed_apps: &BTreeSet<App>,
    ) -> Result<Vec<u64>> {
        let empty = Data::empty();
        let app_cycles = app_public_inputs
            .iter()
            .map(|(app, x)| {
                let w = app_private_inputs.get(app).unwrap_or(&empty);
                // Apps whose version is changing in this spell must execute so the new
                // contract authorizes the transition (the previous spell only signed off
                // on `(vk, prev_version, prev_wasm_hash)`). For all other apps, the
                // simple-transfer fast path is sound: same version implies same Wasm hash
                // (enforced by `check_app_version_continuity`), and the previous spell
                // already authenticated `(vk, version, wasm_hash)`.
                if !version_changed_apps.contains(app)
                    && x.is_empty()
                    && w.is_empty()
                    && is_simple_transfer(app, tx)
                {
                    eprintln!("➡️  simple transfer w.r.t. app: {}", app);
                    return Ok(0);
                }
                let binary_lookup_key = versioned_apps
                    .get(&app.vk)
                    .map(|va| &va.wasm_hash)
                    .unwrap_or(&app.vk);
                match app_binaries.get(binary_lookup_key) {
                    Some(app_binary) => {
                        let cycles =
                            self.run(app_binary, app, tx, x, w, versioned_apps, app_signatures)?;
                        eprintln!("✅  app contract satisfied: {}", app);
                        Ok(cycles)
                    }
                    None => bail!("app binary not found: {}", app),
                }
            })
            .collect::<Result<_>>()?;

        Ok(app_cycles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20::ChaCha20;
    use chacha20::cipher::{KeyIvInit, StreamCipher};

    const VALID_START: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, b'm', b'e', b'm',
        b'o', b'r', b'y', 0x02, 0x00, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, 0x0a,
        0x04, 0x01, 0x02, 0x00, 0x0b,
    ];

    const UNCALLED_ILL_TYPED: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x03, 0x02, 0x00, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, b'm', b'e',
        b'm', b'o', b'r', b'y', 0x02, 0x00, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00,
        0x0a, 0x08, 0x02, 0x02, 0x00, 0x0b, 0x03, 0x00, 0x6a, 0x0b,
    ];

    fn run_wasm(runner: &AppRunner, wasm: &[u8]) -> Result<u64> {
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(wasm),
        };
        let tx = Transaction {
            ins: vec![],
            refs: vec![],
            outs: vec![],
            coin_ins: None,
            coin_outs: None,
            prev_txs: BTreeMap::new(),
            app_public_inputs: BTreeMap::new(),
        };
        let empty = Data::empty();
        runner.run(
            wasm,
            &app,
            &tx,
            &empty,
            &empty,
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
    }

    #[test]
    fn valid_start_without_fuel_returns_zero() {
        let cycles = run_wasm(&AppRunner::new(false), VALID_START).unwrap();
        assert_eq!(cycles, 0);
    }

    #[test]
    fn valid_start_with_fuel_returns_observed_cycles() {
        let cycles = run_wasm(&AppRunner::new(true), VALID_START).unwrap();
        assert_eq!(cycles, 15);
    }

    #[cfg(feature = "validate")]
    #[test]
    fn uncalled_ill_typed_function_is_rejected() {
        for count_cycles in [false, true] {
            let err = run_wasm(&AppRunner::new(count_cycles), UNCALLED_ILL_TYPED)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("type mismatch: expected i32 but nothing on stack"),
                "{err}"
            );
        }
    }

    #[cfg(not(feature = "validate"))]
    #[test]
    fn uncalled_ill_typed_function_is_not_checked() {
        assert_eq!(
            run_wasm(&AppRunner::new(false), UNCALLED_ILL_TYPED).unwrap(),
            0
        );
        assert_eq!(
            run_wasm(&AppRunner::new(true), UNCALLED_ILL_TYPED).unwrap(),
            15
        );
    }

    #[test]
    fn truncated_module_is_rejected() {
        for count_cycles in [false, true] {
            let err = run_wasm(&AppRunner::new(count_cycles), b"\0asm")
                .unwrap_err()
                .to_string();
            assert!(err.contains("unexpected end-of-file"), "{err}");
        }
    }

    const RANDOM_NEG_LEN: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0b, 0x01, 0x09, 0x00, 0x41, 0x00, 0x41, 0x7f, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const RANDOM_NEG_PTR: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0b, 0x01, 0x09, 0x00, 0x41, 0x7f, 0x41, 0x10, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const FD_READ_NEG_LEN: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0c, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x22, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69,
        0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69,
        0x65, 0x77, 0x31, 0x07, 0x66, 0x64, 0x5f, 0x72, 0x65, 0x61, 0x64, 0x00, 0x01, 0x03, 0x02,
        0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f,
        0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a, 0x1d,
        0x01, 0x1b, 0x00, 0x41, 0x00, 0x41, 0x00, 0x36, 0x02, 0x00, 0x41, 0x04, 0x41, 0x7f, 0x36,
        0x02, 0x00, 0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const FD_READ_HIGH_IOV: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0c, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x22, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69,
        0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69,
        0x65, 0x77, 0x31, 0x07, 0x66, 0x64, 0x5f, 0x72, 0x65, 0x61, 0x64, 0x00, 0x01, 0x03, 0x02,
        0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f,
        0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a, 0x13,
        0x01, 0x11, 0x00, 0x41, 0x00, 0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x41, 0x01, 0x41, 0x00,
        0x10, 0x00, 0x1a, 0x0b,
    ];

    const MEMORY64: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x04, 0x01, 0x07, 0x13, 0x02, 0x06, b'm', b'e', b'm',
        b'o', b'r', b'y', 0x02, 0x00, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, 0x0a,
        0x04, 0x01, 0x02, 0x00, 0x0b,
    ];

    #[test]
    fn wasm32_address_at_or_above_2gib_is_zero_extended() {
        assert_eq!(guest_addr(i32::MIN), 0x8000_0000);
        assert_eq!(guest_addr(-1), 0xFFFF_FFFF);
        assert_eq!(iovec_addr(i32::MIN, 0).unwrap(), 0x8000_0000);
        assert_eq!(iovec_addr(i32::MIN, 1).unwrap(), 0x8000_0008);
    }

    #[test]
    fn guest_controlled_shim_args_trap() {
        for wasm in [RANDOM_NEG_LEN, FD_READ_NEG_LEN] {
            let err = run_wasm(&AppRunner::new(false), wasm)
                .unwrap_err()
                .to_string();
            assert!(err.contains("guest length out of range"), "{err}");
        }
        for wasm in [RANDOM_NEG_PTR, FD_READ_HIGH_IOV] {
            let err = run_wasm(&AppRunner::new(false), wasm)
                .unwrap_err()
                .to_string();
            assert!(err.contains("out of bounds"), "{err}");
            assert!(!err.contains("guest length out of range"), "{err}");
            assert!(!err.contains("iovec address overflow"), "{err}");
        }
    }

    #[cfg(feature = "validate")]
    #[test]
    fn memory64_module_is_rejected() {
        let err = run_wasm(&AppRunner::new(false), MEMORY64)
            .unwrap_err()
            .to_string();
        assert!(err.contains("memory64"), "{err}");
    }

    #[cfg(not(feature = "validate"))]
    #[test]
    #[should_panic(expected = "received invalid `MemoryType` from `wasmparser`")]
    fn memory64_module_panics_without_validation() {
        let _ = run_wasm(&AppRunner::new(false), MEMORY64);
    }

    const SIMPLE_SEED: [u8; 32] = [
        0xdf, 0xa0, 0x26, 0x40, 0xaf, 0x4f, 0xeb, 0xb3, 0xb4, 0x22, 0xb1, 0x6e, 0x2b, 0x7e, 0x55,
        0x0a, 0x9d, 0x26, 0x36, 0xcb, 0xea, 0x84, 0x17, 0xba, 0x3c, 0xb6, 0x04, 0xcc, 0xfa, 0x60,
        0x92, 0x6b,
    ];

    const SIMPLE_KEYSTREAM: [u8; 64] = [
        0xe1, 0x51, 0x36, 0x47, 0xf6, 0x81, 0x3f, 0x87, 0xe4, 0xd3, 0x2d, 0x47, 0x36, 0xeb, 0x26,
        0x8e, 0x8d, 0xeb, 0xc0, 0x10, 0xcb, 0xd7, 0xe7, 0xd2, 0xe3, 0xae, 0xb8, 0x43, 0xe9, 0x9d,
        0x40, 0x40, 0x5a, 0x3d, 0x87, 0x49, 0xdf, 0x9f, 0x78, 0x5b, 0x90, 0x76, 0xde, 0xee, 0x1e,
        0x7a, 0x9b, 0xc6, 0xe3, 0x37, 0xcc, 0x7b, 0xfc, 0x67, 0x94, 0x3d, 0x00, 0x5b, 0xb4, 0x26,
        0x3e, 0x51, 0xf2, 0x20,
    ];

    fn spell_inputs() -> (App, Transaction, Data) {
        let app = App {
            tag: 't',
            identity: B32([0x11; 32]),
            vk: B32([0x22; 32]),
        };
        let tx = Transaction {
            ins: vec![],
            refs: vec![],
            outs: vec![],
            coin_ins: None,
            coin_outs: None,
            prev_txs: BTreeMap::new(),
            app_public_inputs: BTreeMap::new(),
        };
        let x = Data::from(&0x5au8);
        (app, tx, x)
    }

    #[test]
    fn random_seed_keystream_matches_ietf_chacha20() {
        let (app, tx, x) = spell_inputs();
        let seed = random_seed(&app.vk, 0, &app, &tx, &x).unwrap();
        assert_eq!(seed, SIMPLE_SEED);

        let mut from_stream = [0u8; 64];
        random_stream(seed).apply_keystream(&mut from_stream);
        let mut from_literal_seed = [0u8; 64];
        ChaCha20::new(&SIMPLE_SEED.into(), &[0u8; 12].into())
            .apply_keystream(&mut from_literal_seed);
        assert_eq!(from_stream, SIMPLE_KEYSTREAM);
        assert_eq!(from_literal_seed, SIMPLE_KEYSTREAM);
    }

    #[test]
    fn private_input_does_not_change_seed_and_public_input_does() {
        let (app, tx, x) = spell_inputs();
        let seed = random_seed(&app.vk, 0, &app, &tx, &x).unwrap();
        let empty_w = Data::empty();
        let other_w = Data::from(&0x99u8);
        let stdin_empty = util::write(&(&app, &tx, &x, &empty_w)).unwrap();
        let stdin_other = util::write(&(&app, &tx, &x, &other_w)).unwrap();
        assert_ne!(stdin_empty, stdin_other);
        assert_eq!(seed, SIMPLE_SEED);
        let other_x = Data::from(&0x5bu8);
        assert_ne!(seed, random_seed(&app.vk, 0, &app, &tx, &other_x).unwrap());
    }

    #[test]
    fn simple_app_seed_uses_version_zero_and_wasm_hash() {
        let (app, tx, x) = spell_inputs();
        let wasm_hash = app.vk.clone();
        assert_eq!(wasm_hash, app.vk);
        let simple = random_seed(&wasm_hash, 0, &app, &tx, &x).unwrap();
        let version_3 = random_seed(&wasm_hash, 3, &app, &tx, &x).unwrap();
        let version_4 = random_seed(&wasm_hash, 4, &app, &tx, &x).unwrap();
        let other_hash = B32([0x23; 32]);
        let other_hash_version_3 = random_seed(&other_hash, 3, &app, &tx, &x).unwrap();
        assert_ne!(simple, version_3);
        assert_ne!(version_3, version_4);
        assert_ne!(version_3, other_hash_version_3);
    }

    const RANDOM_GET_65537_AT_0: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0d, 0x01, 0x0b, 0x00, 0x41, 0x00, 0x41, 0x81, 0x80, 0x04, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const RANDOM_GET_65537_AT_NEG1: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0d, 0x01, 0x0b, 0x00, 0x41, 0x7f, 0x41, 0x81, 0x80, 0x04, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const RANDOM_GET_65536_AT_0: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0d, 0x01, 0x0b, 0x00, 0x41, 0x00, 0x41, 0x80, 0x80, 0x04, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const RANDOM_GET_65536_AT_1: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0d, 0x01, 0x0b, 0x00, 0x41, 0x01, 0x41, 0x80, 0x80, 0x04, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const RANDOM_GET_32_AT_0: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0b, 0x01, 0x09, 0x00, 0x41, 0x00, 0x41, 0x20, 0x10, 0x00, 0x1a, 0x0b,
    ];

    const RANDOM_GET_0_AT_0: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x0b, 0x01, 0x09, 0x00, 0x41, 0x00, 0x41, 0x00, 0x10, 0x00, 0x1a, 0x0b,
    ];

    #[test]
    fn random_get_rejects_length_above_64k_before_bounds() {
        for wasm in [RANDOM_GET_65537_AT_0, RANDOM_GET_65537_AT_NEG1] {
            let err = run_wasm(&AppRunner::new(false), wasm)
                .unwrap_err()
                .to_string();
            assert!(err.contains("random_get length exceeds 65536"), "{err}");
            assert!(!err.contains("out of bounds"), "{err}");
        }
    }

    #[test]
    fn random_get_one_page_fits_at_zero_and_not_at_one() {
        assert_eq!(
            run_wasm(&AppRunner::new(false), RANDOM_GET_65536_AT_0).unwrap(),
            0
        );
        let err = run_wasm(&AppRunner::new(false), RANDOM_GET_65536_AT_1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("out of bounds"), "{err}");
        assert!(!err.contains("random_get length exceeds"), "{err}");
    }

    #[test]
    fn random_get_fuel_charges_one_per_byte() {
        let charged = run_wasm(&AppRunner::new(true), RANDOM_GET_32_AT_0).unwrap();
        let baseline = run_wasm(&AppRunner::new(true), RANDOM_GET_0_AT_0).unwrap();
        assert_eq!((baseline, charged), (67, 99));
        assert!(charged >= baseline + 32);
        assert_eq!(
            run_wasm(&AppRunner::new(false), RANDOM_GET_32_AT_0).unwrap(),
            0
        );
    }

    /// 60 bytes, then 20, then 4100. The second call crosses the 64-byte ChaCha
    /// block. The third call is one guest request that the host writes as 4096
    /// bytes and then the remainder.
    const RANDOM_GET_SPLIT: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0a, 0x02, 0x60, 0x00, 0x00, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x02, 0x25, 0x01, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73,
        0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77,
        0x31, 0x0a, 0x72, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x01, 0x03,
        0x02, 0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d,
        0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01, 0x0a,
        0x1b, 0x01, 0x19, 0x00, 0x41, 0x00, 0x41, 0x3c, 0x10, 0x00, 0x1a, 0x41, 0x3c, 0x41, 0x14,
        0x10, 0x00, 0x1a, 0x41, 0xd0, 0x00, 0x41, 0x84, 0x20, 0x10, 0x00, 0x1a, 0x0b,
    ];
    const SPLIT_TOTAL: usize = 60 + 20 + 4100;
    const BLOCK_AT: usize = 64;
    const CHUNK_AT: usize = 80 + 4096;

    fn empty_tx() -> Transaction {
        Transaction {
            ins: vec![],
            refs: vec![],
            outs: vec![],
            coin_ins: None,
            coin_outs: None,
            prev_txs: BTreeMap::new(),
            app_public_inputs: BTreeMap::new(),
        }
    }

    fn run_guest(wasm: &[u8], x: &Data, w: &Data) -> Vec<u8> {
        let runner = AppRunner::new(false);
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(wasm),
        };
        let tx = empty_tx();
        CAPTURE_GUEST_MEMORY.with(|flag| flag.set(true));
        GUEST_MEMORY.with(|slot| *slot.borrow_mut() = None);
        let ran = runner.run(wasm, &app, &tx, x, w, &BTreeMap::new(), &BTreeMap::new());
        CAPTURE_GUEST_MEMORY.with(|flag| flag.set(false));
        let memory = GUEST_MEMORY.with(|slot| slot.borrow_mut().take());
        ran.expect("guest ran");
        memory.expect("guest memory")
    }

    fn expected_keystream(wasm: &[u8], x: &Data) -> Vec<u8> {
        let runner = AppRunner::new(false);
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(wasm),
        };
        let tx = empty_tx();
        let seed = random_seed(&app.vk, 0, &app, &tx, x).unwrap();
        let mut bytes = vec![0u8; SPLIT_TOTAL];
        ChaCha20::new(&seed.into(), &[0u8; 12].into()).apply_keystream(&mut bytes);
        let mut again = vec![0u8; SPLIT_TOTAL];
        ChaCha20::new(&seed.into(), &[0u8; 12].into()).apply_keystream(&mut again);
        assert_eq!(bytes, again);
        bytes
    }

    #[test]
    fn random_get_bytes_ignore_w_follow_x_and_cross_block_and_chunk() {
        let x = Data::empty();
        let with_empty_w = run_guest(RANDOM_GET_SPLIT, &x, &Data::empty());
        let with_other_w = run_guest(RANDOM_GET_SPLIT, &x, &Data::from(&0x99u8));
        assert_eq!(&with_empty_w[..SPLIT_TOTAL], &with_other_w[..SPLIT_TOTAL]);

        let other_x = Data::from(&0x5bu8);
        let with_other_x = run_guest(RANDOM_GET_SPLIT, &other_x, &Data::empty());
        assert_ne!(&with_empty_w[..SPLIT_TOTAL], &with_other_x[..SPLIT_TOTAL]);

        let expected = expected_keystream(RANDOM_GET_SPLIT, &x);
        assert_eq!(&with_empty_w[..SPLIT_TOTAL], expected.as_slice());
        const AROUND_BLOCK: [u8; 16] = [
            0x1a, 0x31, 0xa3, 0xd3, 0x0c, 0x81, 0x1d, 0xb5, 0x65, 0xc5, 0x08, 0x87, 0x57, 0x03,
            0x6c, 0xbc,
        ];
        const AROUND_CHUNK: [u8; 8] = [0xb3, 0x20, 0x79, 0x2d, 0x22, 0x52, 0x70, 0x5f];
        assert_eq!(
            &with_empty_w[BLOCK_AT - 4..BLOCK_AT + 12],
            &AROUND_BLOCK,
            "block {:02x?}",
            &with_empty_w[BLOCK_AT - 4..BLOCK_AT + 12]
        );
        assert_eq!(
            &with_empty_w[CHUNK_AT - 4..CHUNK_AT + 4],
            &AROUND_CHUNK,
            "chunk {:02x?}",
            &with_empty_w[CHUNK_AT - 4..CHUNK_AT + 4]
        );
    }

    const I32: u8 = 0x7f;

    fn push_uleb128(out: &mut Vec<u8>, mut value: u32) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }

    fn push_sleb128(out: &mut Vec<u8>, mut value: i32) {
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            let done = (value == 0 && (byte & 0x40) == 0) || (value == -1 && (byte & 0x40) != 0);
            if done {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_uleb128(out, payload.len() as u32);
        out.extend_from_slice(payload);
    }

    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_uleb128(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    fn push_i32_const(code: &mut Vec<u8>, value: i32) {
        code.push(0x41);
        push_sleb128(code, value);
    }

    fn push_call(code: &mut Vec<u8>, func_idx: u32) {
        code.push(0x10);
        push_uleb128(code, func_idx);
    }

    fn push_i32_store(code: &mut Vec<u8>, addr: i32, value_code: impl FnOnce(&mut Vec<u8>)) {
        push_i32_const(code, addr);
        value_code(code);
        code.extend_from_slice(&[0x36, 0x02, 0x00]);
    }

    fn push_iovec(buf: &mut Vec<u8>, ptr: u32, len: u32) {
        buf.extend_from_slice(&ptr.to_le_bytes());
        buf.extend_from_slice(&len.to_le_bytes());
    }

    fn build_wasi_module(
        imports: &[(&str, &[u8], &[u8])],
        memory_pages: u32,
        data_segments: &[(u32, &[u8])],
        start_body: &[u8],
    ) -> Vec<u8> {
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

        // Type section: type 0 is () -> (), followed by one type per import.
        let mut types = Vec::new();
        push_uleb128(&mut types, (1 + imports.len()) as u32);
        types.extend_from_slice(&[0x60, 0x00, 0x00]);
        for &(_, params, results) in imports {
            types.push(0x60);
            push_uleb128(&mut types, params.len() as u32);
            types.extend_from_slice(params);
            push_uleb128(&mut types, results.len() as u32);
            types.extend_from_slice(results);
        }
        push_section(&mut wasm, 1, &types);

        // Import section.
        if !imports.is_empty() {
            let mut import_sec = Vec::new();
            push_uleb128(&mut import_sec, imports.len() as u32);
            for (idx, &(name, _, _)) in imports.iter().enumerate() {
                push_str(&mut import_sec, "wasi_snapshot_preview1");
                push_str(&mut import_sec, name);
                import_sec.push(0x00);
                push_uleb128(&mut import_sec, (1 + idx) as u32);
            }
            push_section(&mut wasm, 2, &import_sec);
        }

        // Function section: one function (_start) of type 0.
        push_section(&mut wasm, 3, &[0x01, 0x00]);

        // Memory section: one memory with initial = memory_pages.
        let mut mem_sec = vec![0x01, 0x00];
        push_uleb128(&mut mem_sec, memory_pages);
        push_section(&mut wasm, 5, &mem_sec);

        // Export section: memory (0) and _start (imports.len()).
        let mut export_sec = Vec::new();
        push_uleb128(&mut export_sec, 2);
        push_str(&mut export_sec, "memory");
        export_sec.extend_from_slice(&[0x02, 0x00]);
        push_str(&mut export_sec, "_start");
        export_sec.push(0x00);
        push_uleb128(&mut export_sec, imports.len() as u32);
        push_section(&mut wasm, 7, &export_sec);

        // Code section: _start body with 0 locals.
        let mut body = vec![0x00];
        body.extend_from_slice(start_body);
        body.push(0x0b);
        let mut code_sec = vec![0x01];
        push_uleb128(&mut code_sec, body.len() as u32);
        code_sec.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code_sec);

        // Data section.
        if !data_segments.is_empty() {
            let mut data_sec = Vec::new();
            push_uleb128(&mut data_sec, data_segments.len() as u32);
            for &(offset, bytes) in data_segments {
                data_sec.push(0x00);
                push_i32_const(&mut data_sec, offset as i32);
                data_sec.push(0x0b);
                push_uleb128(&mut data_sec, bytes.len() as u32);
                data_sec.extend_from_slice(bytes);
            }
            push_section(&mut wasm, 11, &data_sec);
        }

        wasm
    }

    struct SharedBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("disk full"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn read_u32_le(mem: &[u8], addr: usize) -> u32 {
        u32::from_le_bytes(mem[addr..addr + 4].try_into().unwrap())
    }

    fn run_with_capture(
        runner: &AppRunner,
        wasm: &[u8],
        x: &Data,
        w: &Data,
    ) -> Result<(u64, Vec<u8>, Vec<u8>)> {
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(wasm),
        };
        let tx = empty_tx();
        let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        CAPTURE_GUEST_MEMORY.with(|flag| flag.set(true));
        GUEST_MEMORY.with(|slot| *slot.borrow_mut() = None);
        let ran = runner.run_with_stderr(
            wasm,
            &app,
            &tx,
            x,
            w,
            &BTreeMap::new(),
            &BTreeMap::new(),
            Box::new(SharedBuffer(stderr_buf.clone())),
        );
        CAPTURE_GUEST_MEMORY.with(|flag| flag.set(false));
        let memory = GUEST_MEMORY.with(|slot| slot.borrow_mut().take());
        let captured_stderr = stderr_buf.lock().unwrap().clone();
        let cycles = ran?;
        Ok((cycles, memory.unwrap_or_default(), captured_stderr))
    }

    fn build_fd_call_module(
        func_name: &str,
        memory_pages: u32,
        data_segments: &[(u32, &[u8])],
        fd: i32,
        iovs: i32,
        iovs_len: i32,
        out_ptr: i32,
        ret_store_addr: Option<i32>,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        let emit_call = |code: &mut Vec<u8>| {
            push_i32_const(code, fd);
            push_i32_const(code, iovs);
            push_i32_const(code, iovs_len);
            push_i32_const(code, out_ptr);
            push_call(code, 0);
        };
        if let Some(addr) = ret_store_addr {
            push_i32_store(&mut body, addr, emit_call);
        } else {
            emit_call(&mut body);
            body.push(0x1a); // drop
        }
        build_wasi_module(
            &[(func_name, &[I32, I32, I32, I32], &[I32])],
            memory_pages,
            data_segments,
            &body,
        )
    }

    #[test]
    fn fd_write_rejects_adversarial_iovs_len_and_bounds() {
        let runner = AppRunner::new(false);
        let empty = Data::empty();

        // Negative iovs_len.
        let neg_iovs = build_fd_call_module("fd_write", 1, &[], 2, 0, -1, 64, None);
        let err = run_wasm(&runner, &neg_iovs).unwrap_err().to_string();
        assert!(err.contains("guest length out of range"), "{err}");

        // iovs_len above MAX_IOVS_LEN.
        let too_many = build_fd_call_module(
            "fd_write",
            1,
            &[],
            2,
            0,
            (MAX_IOVS_LEN + 1) as i32,
            64,
            None,
        );
        let err = run_wasm(&runner, &too_many).unwrap_err().to_string();
        assert!(err.contains("iovs_len exceeds 1024"), "{err}");

        // iovec address u32 overflow (-8 + 1 * 8 wraps u32).
        let overflow_iov = build_fd_call_module("fd_write", 1, &[], 2, -8, 2, 64, None);
        let err = run_wasm(&runner, &overflow_iov).unwrap_err().to_string();
        assert!(err.contains("iovec address overflow"), "{err}");

        // iovs pointer at 2 GiB (out of bounds on 1-page memory).
        let high_iov = build_fd_call_module("fd_write", 1, &[], 2, i32::MIN, 1, 64, None);
        let err = run_wasm(&runner, &high_iov).unwrap_err().to_string();
        assert!(err.contains("out of bounds"), "{err}");

        // Negative iovec buffer length.
        let mut neg_buf_len = Vec::new();
        push_iovec(&mut neg_buf_len, 128, u32::MAX);
        let wasm = build_fd_call_module("fd_write", 1, &[(0, &neg_buf_len)], 2, 0, 1, 64, None);
        let err = run_wasm(&runner, &wasm).unwrap_err().to_string();
        assert!(err.contains("guest length out of range"), "{err}");

        // iovec buffer extends past memory end.
        let mut oob_buf = Vec::new();
        push_iovec(&mut oob_buf, 65_532, 8);
        let wasm = build_fd_call_module("fd_write", 1, &[(0, &oob_buf)], 2, 0, 1, 64, None);
        let err = run_wasm(&runner, &wasm).unwrap_err().to_string();
        assert!(err.contains("out of bounds"), "{err}");

        // Invalid nwritten pointer traps before writing any bytes to stderr.
        let mut valid_iov = Vec::new();
        push_iovec(&mut valid_iov, 128, 2);
        let wasm = build_fd_call_module(
            "fd_write",
            1,
            &[(0, &valid_iov), (128, b"hi")],
            2,
            0,
            1,
            65_533,
            None,
        );
        let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(&wasm),
        };
        let err = runner
            .run_with_stderr(
                &wasm,
                &app,
                &empty_tx(),
                &empty,
                &empty,
                &BTreeMap::new(),
                &BTreeMap::new(),
                Box::new(SharedBuffer(stderr_buf.clone())),
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("out of bounds"), "{err}");
        assert!(stderr_buf.lock().unwrap().is_empty());
    }

    #[test]
    fn fd_read_rejects_adversarial_iovs_len_and_bounds() {
        let runner = AppRunner::new(false);

        let neg_iovs = build_fd_call_module("fd_read", 1, &[], 0, 0, -1, 64, None);
        let err = run_wasm(&runner, &neg_iovs).unwrap_err().to_string();
        assert!(err.contains("guest length out of range"), "{err}");

        let too_many =
            build_fd_call_module("fd_read", 1, &[], 0, 0, (MAX_IOVS_LEN + 1) as i32, 64, None);
        let err = run_wasm(&runner, &too_many).unwrap_err().to_string();
        assert!(err.contains("iovs_len exceeds 1024"), "{err}");

        let overflow_iov = build_fd_call_module("fd_read", 1, &[], 0, -8, 2, 64, None);
        let err = run_wasm(&runner, &overflow_iov).unwrap_err().to_string();
        assert!(err.contains("iovec address overflow"), "{err}");

        let mut oob_buf = Vec::new();
        push_iovec(&mut oob_buf, 65_532, 8);
        let wasm = build_fd_call_module("fd_read", 1, &[(0, &oob_buf)], 0, 0, 1, 64, None);
        let err = run_wasm(&runner, &wasm).unwrap_err().to_string();
        assert!(err.contains("out of bounds"), "{err}");

        let mut valid_iov = Vec::new();
        push_iovec(&mut valid_iov, 128, 4);
        let wasm = build_fd_call_module("fd_read", 1, &[(0, &valid_iov)], 0, 0, 1, 65_533, None);
        let err = run_wasm(&runner, &wasm).unwrap_err().to_string();
        assert!(err.contains("out of bounds"), "{err}");
    }

    #[test]
    fn fd_write_and_fd_read_return_ebadf_for_unsupported_fds() {
        let runner = AppRunner::new(false);
        let empty = Data::empty();

        let write_stdout = build_fd_call_module("fd_write", 1, &[], 1, 0, 0, 64, Some(0));
        let (_, mem, stderr) = run_with_capture(&runner, &write_stdout, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 0), WASI_EBADF as u32);
        assert!(stderr.is_empty());

        let read_stderr = build_fd_call_module("fd_read", 1, &[], 2, 0, 0, 64, Some(0));
        let (_, mem, _) = run_with_capture(&runner, &read_stderr, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 0), WASI_EBADF as u32);
    }

    #[test]
    fn fd_write_short_write_caps_per_call_at_64kib() {
        let runner = AppRunner::new(false);
        let empty = Data::empty();

        // Single iovec larger than 64 KiB on a 2-page (128 KiB) memory.
        let payload: Vec<u8> = (0..80_000u32).map(|i| (i % 251) as u8).collect();
        let mut iov = Vec::new();
        push_iovec(&mut iov, 0x100, payload.len() as u32);
        let wasm = build_fd_call_module(
            "fd_write",
            2,
            &[(0, &iov), (0x100, &payload)],
            2,
            0,
            1,
            64,
            Some(68),
        );
        let (_, mem, stderr) = run_with_capture(&runner, &wasm, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 68), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 64), MAX_IO_BYTES as u32);
        assert_eq!(stderr, &payload[..MAX_IO_BYTES]);

        // Two iovecs totaling 80_000 bytes spanning the 64 KiB boundary.
        let mut two_iovs = Vec::new();
        push_iovec(&mut two_iovs, 0x100, 40_000);
        push_iovec(&mut two_iovs, 0x100 + 40_000, 40_000);
        let wasm = build_fd_call_module(
            "fd_write",
            2,
            &[(0, &two_iovs), (0x100, &payload)],
            2,
            0,
            2,
            64,
            Some(68),
        );
        let (_, mem, stderr) = run_with_capture(&runner, &wasm, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 68), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 64), MAX_IO_BYTES as u32);
        assert_eq!(stderr, &payload[..MAX_IO_BYTES]);

        // Adversarial 1024 iovecs each referencing the full 64 KiB page (64 MiB logical write).
        let mut many_iovs = Vec::with_capacity(MAX_IOVS_LEN * 8);
        for _ in 0..MAX_IOVS_LEN {
            push_iovec(&mut many_iovs, 0, 65_536);
        }
        let wasm = build_fd_call_module(
            "fd_write",
            1,
            &[(0, &many_iovs)],
            2,
            0,
            MAX_IOVS_LEN as i32,
            65_532,
            Some(65_528),
        );
        let (_, mem, stderr) = run_with_capture(&runner, &wasm, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 65_528), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 65_532), MAX_IO_BYTES as u32);
        assert_eq!(stderr.len(), MAX_IO_BYTES);
    }

    #[test]
    fn fd_write_bounds_captured_stderr_across_calls() {
        let runner = AppRunner::new(false);
        let empty = Data::empty();

        let first_buf = vec![0xAAu8; 40_000];
        let second_buf = vec![0xBBu8; 40_000];
        let mut iovs = Vec::new();
        push_iovec(&mut iovs, 0x100, 40_000);
        push_iovec(&mut iovs, 0x100 + 40_000, 40_000);

        let mut body = Vec::new();
        // Call 1: iov[0] (40_000 bytes of 0xAA), nwritten at 64.
        push_i32_store(&mut body, 72, |code| {
            push_i32_const(code, 2);
            push_i32_const(code, 0);
            push_i32_const(code, 1);
            push_i32_const(code, 64);
            push_call(code, 0);
        });
        // Call 2: iov[1] (40_000 bytes of 0xBB), nwritten at 68.
        push_i32_store(&mut body, 76, |code| {
            push_i32_const(code, 2);
            push_i32_const(code, 8);
            push_i32_const(code, 1);
            push_i32_const(code, 68);
            push_call(code, 0);
        });

        let wasm = build_wasi_module(
            &[("fd_write", &[I32, I32, I32, I32], &[I32])],
            2,
            &[
                (0, &iovs),
                (0x100, &first_buf),
                (0x100 + 40_000, &second_buf),
            ],
            &body,
        );

        let (_, mem, stderr) = run_with_capture(&runner, &wasm, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 72), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 76), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 64), 40_000);
        assert_eq!(read_u32_le(&mem, 68), 40_000);
        assert_eq!(stderr.len(), MAX_STDERR_BYTES);
        assert!(stderr[..40_000].iter().all(|&b| b == 0xAA));
        assert!(stderr[40_000..].iter().all(|&b| b == 0xBB));
    }

    #[test]
    fn fd_write_traps_on_host_stderr_error() {
        let runner = AppRunner::new(false);
        let empty = Data::empty();
        let mut iov = Vec::new();
        push_iovec(&mut iov, 128, 5);
        let wasm = build_fd_call_module(
            "fd_write",
            1,
            &[(0, &iov), (128, b"hello")],
            2,
            0,
            1,
            64,
            None,
        );
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(&wasm),
        };
        let err = runner
            .run_with_stderr(
                &wasm,
                &app,
                &empty_tx(),
                &empty,
                &empty,
                &BTreeMap::new(),
                &BTreeMap::new(),
                Box::new(FailingWriter),
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("disk full"), "{err}");
    }

    #[test]
    fn fd_read_short_read_and_full_stream_over_64kib() {
        let runner = AppRunner::new(false);
        // Values 0..24 each encode as a single CBOR byte, yielding ~70 KiB total stdin.
        let large_bytes: Vec<u8> = (0..70_000u32).map(|i| (i % 24) as u8).collect();
        let x = Data::from(&large_bytes);
        let w = Data::empty();

        // 3 pages (192 KiB): iov table at 0, read counts at 64..76, destination buffer at 0x100.
        let mut iovs = Vec::new();
        push_iovec(&mut iovs, 0x100, 80_000);
        push_iovec(&mut iovs, 0x100 + MAX_IO_BYTES as u32, 80_000);
        push_iovec(&mut iovs, 0x100 + 2 * MAX_IO_BYTES as u32, 16);

        let mut body = Vec::new();
        for (call_idx, nread_addr) in [64, 68, 72].into_iter().enumerate() {
            push_i32_const(&mut body, 0);
            push_i32_const(&mut body, (call_idx * 8) as i32);
            push_i32_const(&mut body, 1);
            push_i32_const(&mut body, nread_addr);
            push_call(&mut body, 0);
            body.push(0x1a);
        }

        let wasm = build_wasi_module(
            &[("fd_read", &[I32, I32, I32, I32], &[I32])],
            3,
            &[(0, &iovs)],
            &body,
        );
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(&wasm),
        };
        let expected_stdin = util::write(&(&app, &empty_tx(), &x, &w)).unwrap();
        assert!(expected_stdin.len() > MAX_IO_BYTES);

        let (_, mem, _) = run_with_capture(&runner, &wasm, &x, &w).unwrap();
        let n1 = read_u32_le(&mem, 64) as usize;
        let n2 = read_u32_le(&mem, 68) as usize;
        let n3 = read_u32_le(&mem, 72) as usize;
        assert_eq!(n1, MAX_IO_BYTES);
        assert_eq!(n2, expected_stdin.len() - MAX_IO_BYTES);
        assert_eq!(n3, 0);
        assert_eq!(
            &mem[0x100..0x100 + expected_stdin.len()],
            expected_stdin.as_slice()
        );
    }

    #[test]
    fn fd_read_iovec_overlapping_iov_table_is_safe() {
        let runner = AppRunner::new(false);
        let empty = Data::empty();

        // iov[0] overwrites iov[1]'s descriptor in memory (address 8..16) with stdin bytes,
        // while iov[1] targets 0x200..0x208.
        let mut iovs = Vec::new();
        push_iovec(&mut iovs, 8, 8);
        push_iovec(&mut iovs, 0x200, 8);
        let wasm = build_fd_call_module("fd_read", 1, &[(0, &iovs)], 0, 0, 2, 64, Some(68));

        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(&wasm),
        };
        let expected_stdin = util::write(&(&app, &empty_tx(), &empty, &empty)).unwrap();
        assert!(expected_stdin.len() >= 16);

        let (_, mem, _) = run_with_capture(&runner, &wasm, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 68), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 64), 16);
        assert_eq!(&mem[8..16], &expected_stdin[..8]);
        assert_eq!(&mem[0x200..0x208], &expected_stdin[8..16]);
    }

    #[test]
    fn fd_write_and_fd_read_charge_fuel_when_count_cycles_enabled() {
        let metered = AppRunner::new(true);
        let unmetered = AppRunner::new(false);
        let empty = Data::empty();

        // fd_write byte cost: 32 bytes vs 0 bytes with identical instructions.
        let mut iov0 = Vec::new();
        push_iovec(&mut iov0, 128, 0);
        let mut iov32 = Vec::new();
        push_iovec(&mut iov32, 128, 32);
        let write0 = build_fd_call_module("fd_write", 1, &[(0, &iov0)], 2, 0, 1, 64, None);
        let write32 = build_fd_call_module("fd_write", 1, &[(0, &iov32)], 2, 0, 1, 64, None);
        let (base_write, _, _) = run_with_capture(&metered, &write0, &empty, &empty).unwrap();
        let (charged_write, _, _) = run_with_capture(&metered, &write32, &empty, &empty).unwrap();
        assert_eq!(charged_write, base_write + 32);
        assert_eq!(
            run_with_capture(&unmetered, &write32, &empty, &empty)
                .unwrap()
                .0,
            0
        );

        // fd_write iovec-count cost: 200 empty iovecs vs 100 empty iovecs (same data segment).
        let mut iovs200 = Vec::with_capacity(200 * 8);
        for _ in 0..200 {
            push_iovec(&mut iovs200, 2048, 0);
        }
        let write100 = build_fd_call_module("fd_write", 1, &[(0, &iovs200)], 2, 0, 100, 2000, None);
        let write200 = build_fd_call_module("fd_write", 1, &[(0, &iovs200)], 2, 0, 200, 2000, None);
        let (charged_100, _, _) = run_with_capture(&metered, &write100, &empty, &empty).unwrap();
        let (charged_200, _, _) = run_with_capture(&metered, &write200, &empty, &empty).unwrap();
        assert_eq!(charged_200, charged_100 + 100);

        // fd_read byte cost: 32 bytes vs 0 bytes with identical instructions.
        let read0 = build_fd_call_module("fd_read", 1, &[(0, &iov0)], 0, 0, 1, 64, None);
        let read32 = build_fd_call_module("fd_read", 1, &[(0, &iov32)], 0, 0, 1, 64, None);
        let (base_read, _, _) = run_with_capture(&metered, &read0, &empty, &empty).unwrap();
        let (charged_read, _, _) = run_with_capture(&metered, &read32, &empty, &empty).unwrap();
        assert_eq!(charged_read, base_read + 32);
        assert_eq!(
            run_with_capture(&unmetered, &read32, &empty, &empty)
                .unwrap()
                .0,
            0
        );
    }

    #[test]
    fn fd_write_fuel_for_aliased_iovecs_counts_only_bytes_written() {
        let metered = AppRunner::new(true);
        let empty = Data::empty();

        // Two modules with identical instructions and the iov table at the same address, differing
        // only in the table bytes: 1024 iovecs that each alias the whole 64 KiB page (64 MiB
        // logical write), or 1024 empty iovecs.
        let build = |iov_len: u32| {
            let mut table = Vec::with_capacity(MAX_IOVS_LEN * 8);
            for _ in 0..MAX_IOVS_LEN {
                push_iovec(&mut table, 0, iov_len);
            }
            build_fd_call_module(
                "fd_write",
                1,
                &[(0, &table)],
                2,
                0,
                MAX_IOVS_LEN as i32,
                65_532,
                Some(65_528),
            )
        };

        let (aliased_cycles, mem, stderr) =
            run_with_capture(&metered, &build(65_536), &empty, &empty).unwrap();
        let (empty_cycles, _, _) = run_with_capture(&metered, &build(0), &empty, &empty).unwrap();

        assert_eq!(read_u32_le(&mem, 65_528), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 65_532), MAX_IO_BYTES as u32);
        assert_eq!(stderr.len(), MAX_IO_BYTES);
        // Same iovec count, so the difference is the bytes actually written, not the logical size.
        assert_eq!(aliased_cycles, empty_cycles + MAX_IO_BYTES as u64);
    }

    #[test]
    fn fd_read_aliased_iovecs_cap_total_and_consume_only_64kib() {
        let runner = AppRunner::new(false);
        // Values 0..24 each encode as a single CBOR byte, yielding ~70 KiB total stdin.
        let large_bytes: Vec<u8> = (0..70_000u32).map(|i| (i % 24) as u8).collect();
        let x = Data::from(&large_bytes);
        let w = Data::empty();

        // 2 pages: 1024 iovecs at 0 that all alias the 64 KiB buffer at 0x2000, read counts at
        // 0x12000 and 0x12004. Two fd_read calls with the same aliased table.
        let buf = 0x2000u32;
        let mut iovs = Vec::with_capacity(MAX_IOVS_LEN * 8);
        for _ in 0..MAX_IOVS_LEN {
            push_iovec(&mut iovs, buf, MAX_IO_BYTES as u32);
        }
        let mut body = Vec::new();
        for nread_addr in [0x12000, 0x12004] {
            push_i32_const(&mut body, 0);
            push_i32_const(&mut body, 0);
            push_i32_const(&mut body, MAX_IOVS_LEN as i32);
            push_i32_const(&mut body, nread_addr);
            push_call(&mut body, 0);
            body.push(0x1a);
        }
        let wasm = build_wasi_module(
            &[("fd_read", &[I32, I32, I32, I32], &[I32])],
            2,
            &[(0, &iovs)],
            &body,
        );
        let app = App {
            tag: 't',
            identity: B32::default(),
            vk: runner.vk(&wasm),
        };
        let expected_stdin = util::write(&(&app, &empty_tx(), &x, &w)).unwrap();
        assert!(expected_stdin.len() > MAX_IO_BYTES);

        let (_, mem, _) = run_with_capture(&runner, &wasm, &x, &w).unwrap();
        let n1 = read_u32_le(&mem, 0x12000) as usize;
        let n2 = read_u32_le(&mem, 0x12004) as usize;
        // The first call is capped at 64 KiB however many iovecs alias the buffer, so the second
        // call gets exactly the rest of stdin.
        assert_eq!(n1, MAX_IO_BYTES);
        assert_eq!(n2, expected_stdin.len() - MAX_IO_BYTES);
        let buf = buf as usize;
        assert_eq!(&mem[buf..buf + n2], &expected_stdin[MAX_IO_BYTES..]);
    }

    #[test]
    fn fd_write_and_fd_read_fail_before_side_effects_when_out_of_fuel() {
        let runner = AppRunner::new(true);
        let sentinel_u32 = 0xDEAD_BEEFu32;
        let sentinel_bytes = [0x55u8; 32];

        let run_low_fuel = |wasm: &[u8], stdin: Vec<u8>, fuel: u64| {
            let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let state = HostState {
                stdin,
                stdin_pos: 0,
                stderr: Box::new(SharedBuffer(stderr_buf.clone())),
                stderr_remaining: MAX_STDERR_BYTES,
                stream: random_stream([0u8; 32]),
            };
            let mut store = Store::new(&runner.engine, state);
            store.set_fuel(fuel).unwrap();
            let mut linker = Linker::new(&runner.engine);
            linker
                .func_wrap("wasi_snapshot_preview1", "fd_write", fd_write)
                .unwrap();
            linker
                .func_wrap("wasi_snapshot_preview1", "fd_read", fd_read)
                .unwrap();
            #[cfg(feature = "validate")]
            let module = Module::new(&runner.engine, wasm).unwrap();
            #[cfg(not(feature = "validate"))]
            let module = unsafe { Module::new_unchecked(&runner.engine, wasm) }.unwrap();
            let instance = linker.instantiate_and_start(&mut store, &module).unwrap();
            let main_func = instance.get_func(&store, "_start").unwrap();
            let err = main_func
                .typed::<(), ()>(&store)
                .unwrap()
                .call(&mut store, ())
                .unwrap_err()
                .to_string();
            let mem = instance
                .get_memory(&store, "memory")
                .unwrap()
                .data(&store)
                .to_vec();
            let stdin_pos = store.data().stdin_pos;
            let captured_stderr = stderr_buf.lock().unwrap().clone();
            (err, mem, stdin_pos, captured_stderr)
        };

        let mut iov32 = Vec::new();
        push_iovec(&mut iov32, 128, 32);

        // fd_write: enough fuel to reach fd_write, not enough for 1 + 32 host fuel.
        let write_wasm = build_fd_call_module(
            "fd_write",
            1,
            &[
                (0, &iov32),
                (64, &sentinel_u32.to_le_bytes()),
                (128, &[0xABu8; 32]),
            ],
            2,
            0,
            1,
            64,
            None,
        );
        let (full_write_cycles, _, _) =
            run_with_capture(&runner, &write_wasm, &Data::empty(), &Data::empty()).unwrap();
        let (err, mem, stdin_pos, stderr) =
            run_low_fuel(&write_wasm, b"unused".to_vec(), full_write_cycles - 1);
        assert!(err.contains("insufficient fuel"), "{err}");
        assert!(stderr.is_empty());
        assert_eq!(read_u32_le(&mem, 64), sentinel_u32);
        assert_eq!(stdin_pos, 0);

        // fd_read: enough fuel to reach fd_read, not enough for 1 + 32 host fuel.
        let read_wasm = build_fd_call_module(
            "fd_read",
            1,
            &[
                (0, &iov32),
                (64, &sentinel_u32.to_le_bytes()),
                (128, &sentinel_bytes),
            ],
            0,
            0,
            1,
            64,
            None,
        );
        let (full_read_cycles, _, _) =
            run_with_capture(&runner, &read_wasm, &Data::empty(), &Data::empty()).unwrap();
        let (err, mem, stdin_pos, stderr) =
            run_low_fuel(&read_wasm, vec![0xCCu8; 64], full_read_cycles - 1);
        assert!(err.contains("insufficient fuel"), "{err}");
        assert!(stderr.is_empty());
        assert_eq!(read_u32_le(&mem, 64), sentinel_u32);
        assert_eq!(&mem[128..160], &sentinel_bytes);
        assert_eq!(stdin_pos, 0);
    }

    #[test]
    fn environ_sizes_get_and_environ_get_validate_bounds_and_return_zero() {
        let runner = AppRunner::new(false);
        let empty = Data::empty();

        // Valid call overwrites sentinel bytes with 0 and returns ESUCCESS.
        let mut body = Vec::new();
        push_i32_store(&mut body, 16, |code| {
            push_i32_const(code, 0);
            push_i32_const(code, 4);
            push_call(code, 0);
        });
        push_i32_store(&mut body, 20, |code| {
            push_i32_const(code, 8);
            push_i32_const(code, 12);
            push_call(code, 1);
        });
        let wasm = build_wasi_module(
            &[
                ("environ_sizes_get", &[I32, I32], &[I32]),
                ("environ_get", &[I32, I32], &[I32]),
            ],
            1,
            &[
                (0, &0xDEAD_BEEFu32.to_le_bytes()),
                (4, &0xCAFE_BABEu32.to_le_bytes()),
            ],
            &body,
        );
        let (_, mem, _) = run_with_capture(&runner, &wasm, &empty, &empty).unwrap();
        assert_eq!(read_u32_le(&mem, 0), 0);
        assert_eq!(read_u32_le(&mem, 4), 0);
        assert_eq!(read_u32_le(&mem, 16), WASI_ESUCCESS as u32);
        assert_eq!(read_u32_le(&mem, 20), WASI_ESUCCESS as u32);

        // Out-of-bounds second pointer traps cleanly.
        let mut oob_body = Vec::new();
        push_i32_const(&mut oob_body, 0);
        push_i32_const(&mut oob_body, 65_533);
        push_call(&mut oob_body, 0);
        oob_body.push(0x1a);
        let wasm = build_wasi_module(
            &[("environ_sizes_get", &[I32, I32], &[I32])],
            1,
            &[],
            &oob_body,
        );
        let err = run_wasm(&runner, &wasm).unwrap_err().to_string();
        assert!(err.contains("out of bounds"), "{err}");
    }

    #[test]
    fn proc_exit_handles_zero_and_nonzero_exit_codes() {
        // proc_exit(0) followed by `unreachable` terminates cleanly.
        let mut exit_zero = Vec::new();
        push_i32_const(&mut exit_zero, 0);
        push_call(&mut exit_zero, 0);
        exit_zero.push(0x00); // unreachable
        let wasm_ok = build_wasi_module(&[("proc_exit", &[I32], &[])], 1, &[], &exit_zero);
        assert_eq!(run_wasm(&AppRunner::new(false), &wasm_ok).unwrap(), 0);
        assert!(run_wasm(&AppRunner::new(true), &wasm_ok).unwrap() > 0);

        // proc_exit(1) followed by normal return traps and fails the contract.
        let mut exit_one = Vec::new();
        push_i32_const(&mut exit_one, 1);
        push_call(&mut exit_one, 0);
        let wasm_err = build_wasi_module(&[("proc_exit", &[I32], &[])], 1, &[], &exit_one);
        let err = run_wasm(&AppRunner::new(false), &wasm_err)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ProcExit(1)"), "{err}");
    }

    #[test]
    fn normal_wasi_p1_app_execution_end_to_end() {
        // Exercise environ_sizes_get, environ_get, fd_read, random_get, fd_write, proc_exit(0).
        let msg = b"app ok\n";
        let mut iovs = Vec::new();
        push_iovec(&mut iovs, 0x200, 1024); // iov[0]: stdin destination
        push_iovec(&mut iovs, 0x100, msg.len() as u32); // iov[1]: stderr source

        let mut body = Vec::new();
        // 0: environ_sizes_get(64, 68)
        push_i32_const(&mut body, 64);
        push_i32_const(&mut body, 68);
        push_call(&mut body, 0);
        body.push(0x1a);
        // 1: environ_get(72, 76)
        push_i32_const(&mut body, 72);
        push_i32_const(&mut body, 76);
        push_call(&mut body, 1);
        body.push(0x1a);
        // 2: fd_read(0, 0, 1, 80)
        push_i32_const(&mut body, 0);
        push_i32_const(&mut body, 0);
        push_i32_const(&mut body, 1);
        push_i32_const(&mut body, 80);
        push_call(&mut body, 2);
        body.push(0x1a);
        // 3: random_get(0x180, 32)
        push_i32_const(&mut body, 0x180);
        push_i32_const(&mut body, 32);
        push_call(&mut body, 3);
        body.push(0x1a);
        // 4: fd_write(2, 8, 1, 84)
        push_i32_const(&mut body, 2);
        push_i32_const(&mut body, 8);
        push_i32_const(&mut body, 1);
        push_i32_const(&mut body, 84);
        push_call(&mut body, 4);
        body.push(0x1a);
        // 5: proc_exit(0)
        push_i32_const(&mut body, 0);
        push_call(&mut body, 5);
        body.push(0x00); // unreachable

        let wasm = build_wasi_module(
            &[
                ("environ_sizes_get", &[I32, I32], &[I32]),
                ("environ_get", &[I32, I32], &[I32]),
                ("fd_read", &[I32, I32, I32, I32], &[I32]),
                ("random_get", &[I32, I32], &[I32]),
                ("fd_write", &[I32, I32, I32, I32], &[I32]),
                ("proc_exit", &[I32], &[]),
            ],
            1,
            &[(0, &iovs), (0x100, msg)],
            &body,
        );

        let x = Data::from(&42u32);
        let w = Data::from(&7u32);
        for count_cycles in [false, true] {
            let runner = AppRunner::new(count_cycles);
            let app = App {
                tag: 't',
                identity: B32::default(),
                vk: runner.vk(&wasm),
            };
            let expected_stdin = util::write(&(&app, &empty_tx(), &x, &w)).unwrap();
            let seed = random_seed(&app.vk, 0, &app, &empty_tx(), &x).unwrap();
            let mut expected_rand = [0u8; 32];
            random_stream(seed).apply_keystream(&mut expected_rand);

            let (cycles, mem, stderr) = run_with_capture(&runner, &wasm, &x, &w).unwrap();
            assert_eq!(count_cycles, cycles > 0);
            assert_eq!(read_u32_le(&mem, 80) as usize, expected_stdin.len());
            assert_eq!(
                &mem[0x200..0x200 + expected_stdin.len()],
                expected_stdin.as_slice()
            );
            assert_eq!(&mem[0x180..0x1a0], &expected_rand);
            assert_eq!(read_u32_le(&mem, 84) as usize, msg.len());
            assert_eq!(stderr, msg);
        }
    }
}

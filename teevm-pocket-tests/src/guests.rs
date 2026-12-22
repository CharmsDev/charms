//! Building the teeVM guests and the Cardano validators from this repository.

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

use anyhow::{Context, ensure};
use charms_client::pins::{PIN_ENV_PREFIX, PINS_FILE_ENV, V16DeploymentPins};
use serde_json::Value;

/// teeVM v0 rejects larger modules.
pub const MAX_MODULE_BYTES: usize = 10 * 1024 * 1024;

/// Repository root: the parent of this crate's manifest directory.
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate lives in the repository")
        .to_path_buf()
}

/// `TEEVM_GUESTS_TARGET_DIR`, or `teevm-pocket-tests-guests` in the system temp directory.
/// Later runs reuse it, so only guests whose pins changed are rebuilt.
pub fn guests_target_dir() -> PathBuf {
    std::env::var_os("TEEVM_GUESTS_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("teevm-pocket-tests-guests"))
}

/// Builds guest modules into one cargo target directory.
pub struct GuestBuilder {
    target_dir: PathBuf,
}

impl GuestBuilder {
    /// A builder that writes guest artifacts under `target_dir`.
    pub fn new(target_dir: PathBuf) -> Self {
        Self { target_dir }
    }

    /// Writes `pins` to `<target>/pins/<name>.json`. An unchanged file is left alone, so cargo
    /// does not rebuild the guests that read it.
    pub fn write_pins(&self, name: &str, pins: &V16DeploymentPins) -> anyhow::Result<PathBuf> {
        let dir = self.target_dir.join("pins");
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{name}.json"));
        let json = serde_json::to_string_pretty(pins)?;
        if fs::read_to_string(&path).ok().as_deref() != Some(json.as_str()) {
            fs::write(&path, json)?;
        }
        Ok(path)
    }

    /// Builds `bin` of the guest crate `crate_name` under `guests/` for `wasm32-wasip1` the way
    /// `guests/build-guests.sh` does, with `pins_file` as the only pin source.
    /// When `attestation_key` is `Some`, compiles with `--features test-overrides` and
    /// `TEEVM_ATTESTATION_KEY` so `teevm_core::PINNED_ATTESTATION_KEY` pins PocketIC's key.
    /// `while_building` runs every few seconds until cargo exits: a PocketIC server stops once it
    /// has gone a minute without a request.
    pub fn build(
        &self,
        crate_name: &str,
        bin: &str,
        pins_file: Option<&Path>,
        attestation_key: Option<&[u8]>,
        mut while_building: impl FnMut(),
    ) -> anyhow::Result<Vec<u8>> {
        let dir = repo_root().join("guests").join(crate_name);
        let mut cargo = Command::new("cargo");
        cargo
            .current_dir(&dir)
            .args(["build", "--locked", "--release", "--target", "wasm32-wasip1"])
            .arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .args(["--bin", bin])
            .arg("--target-dir")
            .arg(&self.target_dir);
        for name in inherited_build_env() {
            cargo.env_remove(name);
        }
        if let Some(path) = pins_file {
            cargo.env(PINS_FILE_ENV, path);
        }
        if let Some(key) = attestation_key {
            cargo.args(["--features", "test-overrides"]);
            cargo.env("TEEVM_ATTESTATION_KEY", hex::encode(key));
        }
        eprintln!(
            "building {bin} (guests/{crate_name}) into {}",
            self.target_dir.display()
        );
        let mut child = cargo.spawn().context("running cargo")?;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            while_building();
            thread::sleep(Duration::from_secs(5));
        };
        ensure!(status.success(), "building {bin} failed: {status}");
        let path = (self.target_dir)
            .join("wasm32-wasip1/release")
            .join(format!("{bin}.wasm"));
        let wasm = fs::read(&path).with_context(|| format!("{}", path.display()))?;
        ensure!(
            wasm.len() <= MAX_MODULE_BYTES,
            "{bin}.wasm is {} bytes, over teeVM's {MAX_MODULE_BYTES} byte module cap",
            wasm.len()
        );
        Ok(wasm)
    }
}

/// Variables the outer `cargo test` may have set that would change how a guest builds: its
/// toolchain comes from its own `rust-toolchain.toml` and its pins only from the pins file.
fn inherited_build_env() -> Vec<OsString> {
    let fixed = [
        "RUSTUP_TOOLCHAIN",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
        "TEEVM_ATTESTATION_KEY",
        PINS_FILE_ENV,
    ];
    let mut names: Vec<OsString> = fixed.iter().map(OsString::from).collect();
    names.extend(
        std::env::vars_os()
            .map(|(name, _)| name)
            .filter(|name| name.to_string_lossy().starts_with(PIN_ENV_PREFIX)),
    );
    names
}

/// The compiled `cardano/` blueprint validators.
#[derive(Clone, Debug)]
pub struct CardanoScripts {
    /// `v16_charms` before its `app_vk` parameter is applied: `V16_CARDANO_SCRIPT`.
    pub v16_charms: Vec<u8>,
    /// Hash of the `pre_v16_burn` spend validator.
    pub pre_v16_burn_hash: [u8; 28],
}

/// Compiles `cardano/` with `cardano_vkey_hash` set in `aiken.toml`, in a temporary copy so the
/// repository's `cardano/` stays as it is.
pub fn compile_cardano_validators(cardano_vkey_hash: &[u8; 28]) -> anyhow::Result<CardanoScripts> {
    let copy = tempfile::Builder::new()
        .prefix("teevm-pocket-tests-cardano-")
        .tempdir()?;
    copy_dir(&repo_root().join("cardano"), copy.path())?;
    let _ = fs::remove_file(copy.path().join("plutus.json"));

    let manifest = copy.path().join("aiken.toml");
    let unset = format!("bytes = \"{}\"", "00".repeat(28));
    let toml = fs::read_to_string(&manifest)?;
    ensure!(
        toml.contains(&unset),
        "aiken.toml no longer holds the unset cardano_vkey_hash"
    );
    let pinned = format!("bytes = \"{}\"", hex::encode(cardano_vkey_hash));
    fs::write(&manifest, toml.replace(&unset, &pinned))?;

    let home = std::env::var_os("HOME").context("HOME is not set")?;
    let mut path = vec![Path::new(&home).join(".local/bin")];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
    let status = Command::new("aiken")
        .arg("build")
        .current_dir(copy.path())
        .env("PATH", std::env::join_paths(path)?)
        .status()
        .context("running aiken (install it to ~/.local/bin or PATH)")?;
    ensure!(status.success(), "aiken build failed: {status}");

    let blueprint: Value =
        serde_json::from_str(&fs::read_to_string(copy.path().join("plutus.json"))?)?;
    let validator = |title: &str| -> anyhow::Result<(Vec<u8>, [u8; 28])> {
        let found = (blueprint["validators"].as_array().into_iter().flatten())
            .find(|v| v["title"] == title)
            .with_context(|| format!("plutus.json has no {title}"))?;
        let code = hex::decode(found["compiledCode"].as_str().context("compiledCode")?)?;
        let hash = hex::decode(found["hash"].as_str().context("hash")?)?;
        Ok((code, hash.try_into().map_err(|_| anyhow::anyhow!("hash"))?))
    };
    let (v16_charms, _) = validator("v16_charms.v16_charms.mint")?;
    let (_, pre_v16_burn_hash) = validator("pre_v16_burn.pre_v16_burn.spend")?;
    Ok(CardanoScripts {
        v16_charms,
        pre_v16_burn_hash,
    })
}

fn copy_dir(from: &Path, to: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// `wasm` with a custom section appended: another module with another hash that runs the same
/// code.
pub fn with_custom_section(wasm: &[u8], name: &str, payload: &[u8]) -> Vec<u8> {
    let mut content = leb128(name.len());
    content.extend_from_slice(name.as_bytes());
    content.extend_from_slice(payload);
    let mut out = wasm.to_vec();
    out.push(0);
    out.extend(leb128(content.len()));
    out.extend(content);
    out
}

fn leb128(mut value: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}
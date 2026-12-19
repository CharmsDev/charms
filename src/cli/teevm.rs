//! teeVM developer keys, module VKs and `deploy` requests. Runs offline.

use anyhow::{Context, Result, anyhow, bail, ensure};
use charms_teevm::{
    SignatureScheme,
    crypto::{
        FALCON_1024_PUBKEY_LEN, immutable_vk, keygen_falcon_1024, sign_updatable_deploy,
        updatable_vk, wasm_hash,
    },
    types::DeployRequest,
};
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const WASM_MAGIC: &[u8] = b"\0asm";

/// The largest decompressed module teeVM deploys.
pub const MAX_DECOMPRESSED_WASM_BYTES: usize = 10 * 1024 * 1024;

/// The ICP ingress message limit a `deploy` call from an agent must fit.
pub const MAX_INGRESS_BYTES: usize = 2 * 1024 * 1024;

/// A Falcon-1024 teeVM developer key, as `teevm keygen` writes it (hex fields).
#[derive(Debug, Serialize, Deserialize)]
pub struct DeveloperKey {
    /// Falcon-1024 scheme used by teeVM developer keys.
    pub scheme: SignatureScheme,
    /// Hex-encoded Falcon-1024 public key.
    pub public_key: String,
    /// Hex-encoded Falcon-1024 secret key.
    pub secret_key: String,
    /// VK of every module deployed under this key.
    pub vk: String,
}

/// Prints a new Falcon-1024 developer key as JSON on stdout.
/// The `charms` shell wrapper writes that JSON to a file with mode `0600`.
pub fn keygen() -> Result<()> {
    let key = generate_developer_key()?;
    println!("{}", serde_json::to_string_pretty(&key)?);
    Ok(())
}

fn generate_developer_key() -> Result<DeveloperKey> {
    let (secret_key, public_key) = keygen_falcon_1024(&mut crate::utils::os_rng()?);
    Ok(DeveloperKey {
        scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
        public_key: hex::encode(&public_key),
        secret_key: hex::encode(&secret_key),
        vk: hex::encode(updatable_vk(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &public_key,
        )),
    })
}

#[cfg(test)]
fn write_test_developer_key(out: &Path) -> Result<()> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let key = generate_developer_key()?;
    fs::write(out, serde_json::to_string_pretty(&key)?)?;
    Ok(())
}

/// The VK of the module deployed under `pubkey`, or of the immutable module `wasm`.
pub fn vk(pubkey: Option<&Path>, wasm: Option<&Path>) -> Result<[u8; 32]> {
    match (pubkey, wasm) {
        (Some(pubkey), None) => Ok(updatable_vk(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &read_public_key(pubkey)?,
        )),
        (None, Some(wasm)) => Ok(immutable_vk(&read_wasm(wasm)?)),
        _ => bail!("pass exactly one of --pubkey or --wasm"),
    }
}

/// Writes the Candid `DeployRequest` for `wasm` and returns its VK. Without `key` the module is
/// immutable. The VK and signature cover the decompressed module; the request carries it
/// gzipped when that is smaller. A request over [`MAX_INGRESS_BYTES`] needs `allow_oversized`.
pub fn sign_deploy(
    wasm: &Path,
    key: Option<&Path>,
    version: Option<u32>,
    previous_wasm: Option<&Path>,
    previous_hash: Option<&str>,
    out: &Path,
    allow_oversized: bool,
) -> Result<[u8; 32]> {
    let wasm_module = read_wasm(wasm)?;
    ensure!(
        wasm_module.len() <= MAX_DECOMPRESSED_WASM_BYTES,
        "{} is {} bytes: teeVM deploys modules of at most {MAX_DECOMPRESSED_WASM_BYTES} bytes \
         (10 MiB) decompressed",
        wasm.display(),
        wasm_module.len()
    );
    let (vk, signed) = match key {
        None => {
            ensure!(
                version.is_none() && previous_wasm.is_none() && previous_hash.is_none(),
                "--version, --previous-wasm and --previous-hash need --key: an immutable deploy is \
                 unsigned"
            );
            (immutable_vk(&wasm_module), None)
        }
        Some(key) => {
            let key = read_key(key)?;
            let version = version.context("--version is required with --key")?;
            let previous_hash = match (previous_wasm, previous_hash) {
                (Some(_), Some(_)) => bail!("pass one of --previous-wasm or --previous-hash"),
                (Some(path), None) => Some(wasm_hash(&read_wasm(path)?)),
                (None, Some(hash)) => Some(parse_hash(hash)?),
                (None, None) => None,
            };
            let signed = sign_updatable_deploy(
                &hex::decode(&key.secret_key).context("secret_key is not hex")?,
                &hex::decode(&key.public_key).context("public_key is not hex")?,
                version,
                &wasm_module,
                previous_hash,
                &mut crate::utils::os_rng()?,
            )?;
            (signed.vk(), Some(signed))
        }
    };
    let request = DeployRequest {
        wasm_module: ByteBuf::from(smaller_encoding(wasm_module)?),
        vk: ByteBuf::from(vk.to_vec()),
        signed: signed.map(Into::into),
    };
    let encoded = candid::encode_one(&request)?;
    ensure!(
        allow_oversized || encoded.len() <= MAX_INGRESS_BYTES,
        "the deploy request is {} bytes, over the {MAX_INGRESS_BYTES}-byte (2 MiB) ICP ingress \
         limit even with the module gzipped. Pass --allow-oversized to write it for a canister \
         that relays it to teeVM by inter-canister call",
        encoded.len()
    );
    fs::write(crate::utils::open_path(out), encoded)
        .with_context(|| format!("failed to write {}", out.display()))?;
    Ok(vk)
}

/// `wasm_module` gzipped, or as is when gzip does not make it smaller.
fn smaller_encoding(wasm_module: Vec<u8>) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&wasm_module)?;
    let gzipped = encoder.finish()?;
    Ok(match gzipped.len() < wasm_module.len() {
        true => gzipped,
        false => wasm_module,
    })
}

fn read_wasm(path: &Path) -> Result<Vec<u8>> {
    let wasm = fs::read(crate::utils::open_path(path))
        .with_context(|| format!("failed to read {}", path.display()))?;
    ensure!(
        wasm.starts_with(WASM_MAGIC),
        "{} is not a decompressed Wasm module",
        path.display()
    );
    Ok(wasm)
}

fn read_key(path: &Path) -> Result<DeveloperKey> {
    let key: DeveloperKey = serde_json::from_slice(
        &fs::read(crate::utils::open_path(path))
            .with_context(|| format!("failed to read {}", path.display()))?,
    )
    .with_context(|| format!("{} is not a teeVM developer key", path.display()))?;
    ensure!(
        key.scheme == SignatureScheme::Fn_Dsa_1024_V0_4_0,
        "teeVM developer keys are {}",
        SignatureScheme::Fn_Dsa_1024_V0_4_0.id()
    );
    Ok(key)
}

/// A developer key file or a hex Falcon-1024 public key.
fn read_public_key(path: &Path) -> Result<Vec<u8>> {
    let text = fs::read_to_string(crate::utils::open_path(path))
        .with_context(|| format!("failed to read {}", path.display()))?;
    let hex_key = match serde_json::from_str::<DeveloperKey>(&text) {
        Ok(key) => key.public_key,
        Err(_) => text.trim().to_string(),
    };
    let public_key = hex::decode(&hex_key)
        .map_err(|_| anyhow!("{} holds no hex Falcon-1024 public key", path.display()))?;
    ensure!(
        public_key.len() == FALCON_1024_PUBKEY_LEN,
        "a Falcon-1024 public key is {FALCON_1024_PUBKEY_LEN} bytes, got {}",
        public_key.len()
    );
    Ok(public_key)
}

fn parse_hash(text: &str) -> Result<[u8; 32]> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .context("--previous-hash must be 32 hex bytes")
}

pub(crate) fn default_out(wasm: &Path) -> PathBuf {
    wasm.with_extension("deploy.bin")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::rand::{RngCore, SeedableRng, rngs::StdRng};
    use charms_teevm::{
        crypto::{SignedDeploy, verify_updatable_deploy},
        types::Signed,
    };
    use std::io::Read;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("charms-teevm-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn module(byte: u8) -> Vec<u8> {
        [WASM_MAGIC, &[1, 0, 0, 0, byte]].concat()
    }

    fn signed_deploy(signed: Signed) -> SignedDeploy {
        SignedDeploy {
            version: signed.version,
            signature_scheme: signed.signature_scheme,
            public_key: signed.public_key.into_vec(),
            previous_hash: signed
                .previous_hash
                .map(|hash| hash.into_vec().try_into().unwrap()),
            signature: signed.signature.into_vec(),
        }
    }

    #[test]
    fn a_signed_deploy_verifies_at_the_key_vk_and_chains_to_the_previous_module() {
        let dir = temp_dir("signed");
        let key = dir.join("keys/cardano.json");
        write_test_developer_key(&key).unwrap();
        let key_vk = vk(Some(&key), None).unwrap();
        let written: DeveloperKey = serde_json::from_slice(&fs::read(&key).unwrap()).unwrap();
        assert_eq!(written.vk, hex::encode(key_vk));

        let (v1, v2) = (dir.join("v1.wasm"), dir.join("v2.wasm"));
        fs::write(&v1, module(1)).unwrap();
        fs::write(&v2, module(2)).unwrap();
        let out = default_out(&v2);
        let deployed_vk =
            sign_deploy(&v2, Some(&key), Some(2), Some(&v1), None, &out, false).unwrap();
        assert_eq!(deployed_vk, key_vk);

        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(request.vk.as_slice(), key_vk.as_slice());
        assert_eq!(request.wasm_module.as_slice(), module(2).as_slice());
        let signed = signed_deploy(request.signed.unwrap());
        assert_eq!(signed.previous_hash, Some(wasm_hash(&module(1))));
        verify_updatable_deploy(
            &signed,
            &key_vk,
            &wasm_hash(&module(2)),
            Some(1),
            Some(&wasm_hash(&module(1))),
        )
        .unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn an_unsigned_deploy_is_immutable() {
        let dir = temp_dir("immutable");
        let wasm = dir.join("spell-checker.wasm");
        fs::write(&wasm, module(7)).unwrap();
        let out = dir.join("spell-checker.deploy.bin");
        let deployed_vk = sign_deploy(&wasm, None, None, None, None, &out, false).unwrap();
        assert_eq!(deployed_vk, immutable_vk(&module(7)));
        assert_eq!(vk(None, Some(&wasm)).unwrap(), deployed_vk);
        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert!(request.signed.is_none());
        assert_eq!(
            sign_deploy(&wasm, None, Some(1), None, None, &out, false)
                .unwrap_err()
                .to_string(),
            "--version, --previous-wasm and --previous-hash need --key: an immutable deploy is \
             unsigned"
        );
        fs::write(&wasm, b"\x1f\x8bgzip").unwrap();
        assert!(vk(None, Some(&wasm)).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    fn padded_module(len: usize, fill: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut wasm = vec![0; len];
        fill(&mut wasm);
        wasm[..WASM_MAGIC.len()].copy_from_slice(WASM_MAGIC);
        wasm
    }

    fn gunzip(bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![];
        flate2::read::GzDecoder::new(bytes)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn a_compressible_module_is_deployed_gzipped_and_signed_decompressed() {
        let dir = temp_dir("gzipped");
        let key = dir.join("key.json");
        write_test_developer_key(&key).unwrap();
        let wasm = dir.join("big.wasm");
        let module = padded_module(3 * MAX_INGRESS_BYTES, |_| {});
        fs::write(&wasm, &module).unwrap();
        let out = dir.join("big.deploy.bin");

        let deployed_vk = sign_deploy(&wasm, Some(&key), Some(1), None, None, &out, false).unwrap();

        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert!(request.wasm_module.starts_with(&[0x1f, 0x8b]));
        assert!(request.wasm_module.len() < MAX_INGRESS_BYTES);
        assert_eq!(gunzip(&request.wasm_module), module);
        verify_updatable_deploy(
            &signed_deploy(request.signed.unwrap()),
            &deployed_vk,
            &wasm_hash(&module),
            None,
            None,
        )
        .unwrap();

        let immutable_out = dir.join("immutable.deploy.bin");
        let immutable = sign_deploy(&wasm, None, None, None, None, &immutable_out, false).unwrap();
        assert_eq!(immutable, immutable_vk(&module));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn an_incompressible_module_over_the_ingress_limit_needs_allow_oversized() {
        let dir = temp_dir("oversized");
        let wasm = dir.join("random.wasm");
        let module = padded_module(MAX_INGRESS_BYTES + 1024, |bytes| {
            StdRng::seed_from_u64(8).fill_bytes(bytes)
        });
        fs::write(&wasm, &module).unwrap();
        let out = dir.join("random.deploy.bin");

        let err = sign_deploy(&wasm, None, None, None, None, &out, false).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("2 MiB) ICP ingress limit"), "{text}");
        assert!(text.contains("--allow-oversized"), "{text}");
        assert!(!out.exists());

        sign_deploy(&wasm, None, None, None, None, &out, true).unwrap();
        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(request.wasm_module.as_slice(), module.as_slice());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a_module_over_10_mib_decompressed_is_refused() {
        let dir = temp_dir("too-big");
        let wasm = dir.join("huge.wasm");
        fs::write(
            &wasm,
            padded_module(MAX_DECOMPRESSED_WASM_BYTES + 1, |_| {}),
        )
        .unwrap();
        let err = sign_deploy(&wasm, None, None, None, None, &dir.join("out"), true).unwrap_err();
        assert!(err.to_string().contains("at most 10485760 bytes"), "{err}");
        let _ = fs::remove_dir_all(dir);
    }
}

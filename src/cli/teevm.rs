//! teeVM developer keys, module VKs and `deploy` requests. Runs offline.

use crate::cli::app::write_secret_file;
use anyhow::{Context, Result, anyhow, bail, ensure};
use charms_teevm::{
    SignatureScheme,
    crypto::{
        FALCON_1024_PUBKEY_LEN, immutable_vk, keygen_falcon_1024, sign_updatable_deploy,
        updatable_vk, wasm_hash,
    },
    types::DeployRequest,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::{
    fs,
    path::{Path, PathBuf},
};

const WASM_MAGIC: &[u8] = b"\0asm";

/// A Falcon-1024 teeVM developer key, as `teevm keygen` writes it (hex fields).
#[derive(Debug, Serialize, Deserialize)]
pub struct DeveloperKey {
    pub scheme: SignatureScheme,
    pub public_key: String,
    pub secret_key: String,
    /// VK of every module deployed under this key.
    pub vk: String,
}

pub fn keygen(out: &Path) -> Result<()> {
    let (secret_key, public_key) = keygen_falcon_1024(&mut bitcoin::secp256k1::rand::thread_rng());
    let key = DeveloperKey {
        scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
        public_key: hex::encode(&public_key),
        secret_key: hex::encode(&secret_key),
        vk: hex::encode(updatable_vk(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &public_key,
        )),
    };
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    write_secret_file(out, serde_json::to_string_pretty(&key)?.as_bytes())?;
    eprintln!(
        "wrote teeVM developer key {} to {} (keep it offline; it can replace the module)",
        key.vk,
        out.display()
    );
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
/// immutable.
pub fn sign_deploy(
    wasm: &Path,
    key: Option<&Path>,
    version: Option<u32>,
    previous_wasm: Option<&Path>,
    previous_hash: Option<&str>,
    out: &Path,
) -> Result<[u8; 32]> {
    let wasm_module = read_wasm(wasm)?;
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
                &mut bitcoin::secp256k1::rand::thread_rng(),
            )?;
            (signed.vk(), Some(signed))
        }
    };
    let request = DeployRequest {
        wasm_module: ByteBuf::from(wasm_module),
        vk: ByteBuf::from(vk.to_vec()),
        signed: signed.map(Into::into),
    };
    fs::write(out, candid::encode_one(&request)?)
        .with_context(|| format!("failed to write {}", out.display()))?;
    Ok(vk)
}

fn read_wasm(path: &Path) -> Result<Vec<u8>> {
    let wasm = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    ensure!(
        wasm.starts_with(WASM_MAGIC),
        "{} is not a decompressed Wasm module",
        path.display()
    );
    Ok(wasm)
}

fn read_key(path: &Path) -> Result<DeveloperKey> {
    let key: DeveloperKey = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("failed to read {}", path.display()))?,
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
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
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
    use charms_teevm::{
        crypto::{SignedDeploy, verify_updatable_deploy},
        types::Signed,
    };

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
        keygen(&key).unwrap();
        assert!(keygen(&key).is_err(), "keygen must not overwrite a key");
        let key_vk = vk(Some(&key), None).unwrap();
        let written: DeveloperKey = serde_json::from_slice(&fs::read(&key).unwrap()).unwrap();
        assert_eq!(written.vk, hex::encode(key_vk));

        let (v1, v2) = (dir.join("v1.wasm"), dir.join("v2.wasm"));
        fs::write(&v1, module(1)).unwrap();
        fs::write(&v2, module(2)).unwrap();
        let out = default_out(&v2);
        let deployed_vk = sign_deploy(&v2, Some(&key), Some(2), Some(&v1), None, &out).unwrap();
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
        let deployed_vk = sign_deploy(&wasm, None, None, None, None, &out).unwrap();
        assert_eq!(deployed_vk, immutable_vk(&module(7)));
        assert_eq!(vk(None, Some(&wasm)).unwrap(), deployed_vk);
        let request: DeployRequest = candid::decode_one(&fs::read(&out).unwrap()).unwrap();
        assert!(request.signed.is_none());
        assert_eq!(
            sign_deploy(&wasm, None, Some(1), None, None, &out)
                .unwrap_err()
                .to_string(),
            "--version, --previous-wasm and --previous-hash need --key: an immutable deploy is \
             unsigned"
        );
        fs::write(&wasm, b"\x1f\x8bgzip").unwrap();
        assert!(vk(None, Some(&wasm)).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}

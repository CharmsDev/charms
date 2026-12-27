//! Compiles v16 deployment pins into `charms-verifier`.

use charms_client::pins::{PINS_FILE_ENV, V16DeploymentPins};
use std::{env, fs, path::Path};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let default_pins = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("v16-mainnet-pins.json")
        .into_os_string()
        .into_string()
        .expect("default pins path is valid UTF-8");
    let pins = V16DeploymentPins::from_env(|name| {
        println!("cargo:rerun-if-env-changed={name}");
        let value = match env::var(name) {
            Ok(v) => Some(v),
            Err(env::VarError::NotPresent) => (name == PINS_FILE_ENV).then(|| default_pins.clone()),
            Err(env::VarError::NotUnicode(_)) => panic!("{name} is not valid UTF-8"),
        };
        if let Some(path) = value.as_ref().filter(|_| name == PINS_FILE_ENV) {
            println!("cargo:rerun-if-changed={path}");
        }
        value
    })
    .unwrap_or_else(|e| panic!("invalid Charms v16 deployment pins: {e}"));

    let spell_vk = pins.spell_vk.unwrap_or([0; 32]);
    let falcon_pubkey = match &pins.v16_falcon_pubkey {
        Some(key) => format!("Some(&{key:?})"),
        None => "None".to_string(),
    };
    let pins_json = serde_json::to_string(&pins).expect("pins serialize to JSON");
    let code = format!(
        "/// VK of the v16 `charms-spell-checker` this build verifies spells against. `[0; 32]` until
/// pinned, which no proof verifies under.
pub const SPELL_VK: [u8; 32] = {spell_vk:?};

/// Falcon-1024 key v16 spell proofs verify under. `None` until pinned, which rejects every v16
/// proof.
pub const V16_FALCON_PUBKEY: Option<&[u8]> = {falcon_pubkey};

const DEPLOYMENT_PINS_JSON: &str = {pins_json:?};
"
    );
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("pins.rs");
    fs::write(out, code).expect("write pins.rs");
}

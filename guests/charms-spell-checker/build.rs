//! Compiles the spell-checker deployment pins. `SPELL_VK` and `V16_FALCON_PUBKEY` stay out.

use charms_client::pins::{PINS_FILE_ENV, V16DeploymentPins};
use serde_json::Value;
use std::{env, fs, path::Path};

/// The only pins compiled into this guest. `spell_vk` and `v16_falcon_pubkey` stay out: they
/// are this module's own identity and come from stdin under a teeVM attestation.
const COMPILED: &[&str] = &[
    "teevm_canister_id",
    "scrolls_bitcoin_vk",
    "scrolls_litecoin_vk",
    "scrolls_dogecoin_vk",
    "cardano_vkey_hash",
    "v16_cardano_script",
    "pre_v16_burn_script_hash",
    "bitcoin_finality_vkey",
    "litecoin_finality_vkey",
    "dogecoin_finality_vkey",
    "cardano_finality_vkey",
    "ethereum_finality_vkey",
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let default_pins = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../charms-verifier/v16-mainnet-pins.json")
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

    let Value::Object(mut fields) = serde_json::to_value(&pins).expect("pins serialize to JSON")
    else {
        unreachable!("pins serialize to a JSON object")
    };
    for name in COMPILED {
        assert!(fields.contains_key(*name), "unknown pin {name}");
    }
    fields.retain(|name, _| COMPILED.contains(&name.as_str()));
    let json = Value::Object(fields).to_string();
    let code = format!(
        "/// Compiled deployment pins. An unset pin is `null` and fails closed.\n\
         const DEPLOYMENT_PINS_JSON: &str = {json:?};\n"
    );
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("pins.rs");
    fs::write(out, code).expect("write pins.rs");
}

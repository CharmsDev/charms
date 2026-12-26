use super::*;
use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell,
    attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
    tx::to_serialized_pv,
};
use charms_data::{App, B32, Data, TOKEN, TxId, UtxoId};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use serde_json::Value;
use sha3::{Digest, Keccak256};
use std::sync::OnceLock;

const SPELL_VK: [u8; 32] = [0x16; 32];
const CHAIN_ID: u64 = 1;
const PROXY: [u8; 20] = [0x33; 20];

/// `(secret_key, public_key)` of the test Falcon key.
fn falcon() -> &'static (Vec<u8>, Vec<u8>) {
    static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| {
        let (secret_key, public_key) = keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(16));
        (secret_key.to_vec(), public_key)
    })
}

fn sign(message: &[u8]) -> Vec<u8> {
    sign_falcon_1024(&falcon().0, message, &mut ChaCha20Rng::seed_from_u64(17)).unwrap()
}

fn pins() -> Pins {
    Pins {
        spell_vk: SPELL_VK,
        v16_falcon_pubkey: Some(falcon().1.clone()),
    }
}

fn token_spell(amount: u64) -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell.app_public_inputs.insert(
        App {
            tag: TOKEN,
            identity: B32([0x31; 32]),
            vk: B32([0x32; 32]),
        },
        Data::empty(),
    );
    spell.tx.ins = Some(vec![UtxoId(TxId([0x07; 32]), 0)]);
    spell.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&amount))])];
    spell
}

/// A spell proven the way `charms-spell-checker` proves it for `host_chain`.
fn proven_for(spell: &NormalizedSpell, host_chain: Chain) -> EthVerifierInput {
    EthVerifierInput {
        chain_id: CHAIN_ID,
        charms_proxy: PROXY,
        spell_vk: SPELL_VK,
        spell_cbor: util::write(spell).unwrap(),
        falcon_proof: sign(&to_serialized_pv(
            CURRENT_VERSION,
            &SPELL_VK,
            host_chain,
            spell,
        )),
    }
}

/// A spell proven the way `charms-spell-checker` proves it for Ethereum.
fn proven(spell: &NormalizedSpell) -> EthVerifierInput {
    proven_for(spell, Chain::Ethereum)
}

fn run(input: &EthVerifierInput, pins: &Pins) -> anyhow::Result<Vec<u8>> {
    process(&util::write(input).unwrap(), pins)
}

fn assert_rejected(input: &EthVerifierInput, pins: &Pins, expected: &str) {
    let err = run(input, pins).unwrap_err();
    assert!(
        err.to_string().contains(expected),
        "`{err}` should mention `{expected}`"
    );
}

fn word(value: u64) -> [u8; 32] {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

/// `keccak256(abi.encode(ETH_VERIFIER_DOMAIN, chainId, charmsProxy, publicValues,
/// keccak256(falconProof)))`, built word by word.
fn abi_digest(
    chain_id: u64,
    proxy: [u8; 20],
    public_values: &[u8],
    falcon_proof: &[u8],
) -> Vec<u8> {
    let mut proxy_word = [0; 32];
    proxy_word[12..].copy_from_slice(&proxy);
    let mut padded = public_values.to_vec();
    padded.resize(public_values.len().div_ceil(32) * 32, 0);
    let encoded = [
        Keccak256::digest(b"charms/ethereum/eth-verifier/v16").to_vec(),
        word(chain_id).to_vec(),
        proxy_word.to_vec(),
        word(5 * 32).to_vec(),
        Keccak256::digest(falcon_proof).to_vec(),
        word(public_values.len() as u64).to_vec(),
        padded,
    ]
    .concat();
    Keccak256::digest(&encoded).to_vec()
}

fn repo_json(path: &str) -> Value {
    let path = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    let json = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&json).unwrap()
}

fn hex_field(case: &Value, field: &str) -> Vec<u8> {
    let hex = case[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is a string"));
    hex::decode(hex.trim_start_matches("0x")).unwrap()
}

#[test]
fn a_proven_spell_yields_the_verifier_digest() {
    let spell = token_spell(1000);
    let input = proven(&spell);
    let public_values = to_serialized_pv(CURRENT_VERSION, &SPELL_VK, Chain::Ethereum, &spell);
    assert_eq!(
        run(&input, &pins()).unwrap(),
        abi_digest(CHAIN_ID, PROXY, &public_values, &input.falcon_proof)
    );
}

#[test]
fn a_proof_for_another_host_chain_is_rejected() {
    let spell = token_spell(1000);
    for other_chain in [
        Chain::Bitcoin,
        Chain::Cardano,
        Chain::Dogecoin,
        Chain::Litecoin,
    ] {
        assert_rejected(&proven_for(&spell, other_chain), &pins(), "does not verify");
    }
}

#[test]
fn the_digest_binds_the_chain_and_the_charms_proxy() {
    let input = proven(&token_spell(1000));
    let digest = run(&input, &pins()).unwrap();
    let other_chain = EthVerifierInput {
        chain_id: 11155111,
        ..input.clone()
    };
    let other_proxy = EthVerifierInput {
        charms_proxy: [0x34; 20],
        ..input.clone()
    };
    let other_chain_digest = run(&other_chain, &pins()).unwrap();
    let other_proxy_digest = run(&other_proxy, &pins()).unwrap();
    assert_ne!(other_chain_digest, digest);
    assert_ne!(other_proxy_digest, digest);
    assert_ne!(other_chain_digest, other_proxy_digest);
}

#[test]
fn unfinalized_pins_fail_closed() {
    let input = proven(&token_spell(1000));
    let unset = Pins::from_deployment(&V16DeploymentPins::default());
    assert_eq!(unset, Pins::default());
    assert_rejected(&input, &unset, "SPELL_VK is not pinned");
    let no_key = Pins {
        v16_falcon_pubkey: None,
        ..pins()
    };
    assert_rejected(&input, &no_key, "V16_FALCON_PUBKEY is not pinned");
}

#[test]
fn a_spell_vk_other_than_the_pinned_one_is_rejected() {
    let spell = token_spell(1000);
    let other_vk = [0x17; 32];
    let input = EthVerifierInput {
        spell_vk: other_vk,
        falcon_proof: sign(&to_serialized_pv(
            CURRENT_VERSION,
            &other_vk,
            Chain::Ethereum,
            &spell,
        )),
        ..proven(&spell)
    };
    assert_rejected(&input, &pins(), "not the pinned SPELL_VK");
}

#[test]
fn a_bad_proof_is_rejected() {
    let mut flipped = proven(&token_spell(1000));
    flipped.falcon_proof[100] ^= 1;
    assert_rejected(&flipped, &pins(), "does not verify");

    let other_spell = EthVerifierInput {
        spell_cbor: util::write(&token_spell(1001)).unwrap(),
        ..proven(&token_spell(1000))
    };
    assert_rejected(&other_spell, &pins(), "does not verify");
}

#[test]
fn the_proof_must_be_1280_bytes() {
    let input = proven(&token_spell(1000));
    assert_eq!(input.falcon_proof.len(), 1280);
    let mut short = input.clone();
    short.falcon_proof.pop();
    assert_rejected(&short, &pins(), "must be 1280 bytes");
    let mut long = input;
    long.falcon_proof.push(0);
    assert_rejected(&long, &pins(), "must be 1280 bytes");
}

#[test]
fn public_values_are_capped_at_96_kib() {
    let chain_cbor = util::write(&Chain::Ethereum).unwrap();
    let overhead = 1 + util::write(&SPELL_VK).unwrap().len() + chain_cbor.len();
    let at_cap = |spell_len: usize| {
        let spell_cbor = vec![0x60; spell_len];
        let public_values = [
            &[0x83][..],
            &util::write(&SPELL_VK).unwrap(),
            &chain_cbor,
            &spell_cbor,
        ]
        .concat();
        EthVerifierInput {
            spell_cbor,
            falcon_proof: sign(&public_values),
            ..proven(&token_spell(1000))
        }
    };
    run(&at_cap(96 * 1024 - overhead), &pins()).unwrap();
    assert_rejected(
        &at_cap(96 * 1024 - overhead + 1),
        &pins(),
        "exceed 98304 bytes",
    );
}

#[test]
fn public_values_match_the_shared_vectors() {
    let shared = repo_json("test-vectors/cbor-public-values.json");
    let solidity = repo_json("ethereum/test/vectors/spells.json");
    let mut eth_matches = 0;
    let mut other_chain_mismatches = 0;
    for case in shared["cases"].as_array().unwrap() {
        let spell_vk: [u8; 32] = hex_field(case, "spellVk").try_into().unwrap();
        let pv = public_values(&spell_vk, &hex_field(case, "spellCbor"));
        if case["hostChain"].as_str() == Some("ethereum") {
            assert_eq!(pv, hex_field(case, "publicValues"), "{}", case["name"]);
            eth_matches += 1;
        } else {
            assert_ne!(pv, hex_field(case, "publicValues"), "{}", case["name"]);
            other_chain_mismatches += 1;
        }
    }
    assert!(eth_matches > 0);
    assert!(other_chain_mismatches > 0);

    let mut v16_solidity = 0;
    let mut v15_solidity = 0;
    for case in solidity["spells"].as_array().unwrap() {
        let spell_vk: [u8; 32] = hex_field(case, "programVKey").try_into().unwrap();
        let pv = public_values(&spell_vk, &hex_field(case, "spellCbor"));
        let version = case["spell"]["version"].as_u64().unwrap();
        if version == 16 {
            assert_eq!(pv, hex_field(case, "publicValues"), "{}", case["name"]);
            v16_solidity += 1;
        } else {
            assert_eq!(version, 15, "{}", case["name"]);
            assert_ne!(pv, hex_field(case, "publicValues"), "{}", case["name"]);
            v15_solidity += 1;
        }
    }
    assert!(v16_solidity > 0);
    assert!(v15_solidity > 0);
}

#[test]
fn trailing_stdin_bytes_are_rejected() {
    let input = proven(&token_spell(1000));
    let mut bytes = util::write(&input).unwrap();
    assert!(process(&bytes, &pins()).is_ok());

    bytes.push(0x00);
    let err = format!("{:#}", process(&bytes, &pins()).unwrap_err());
    assert!(err.contains("trailing bytes"), "{err}");
}

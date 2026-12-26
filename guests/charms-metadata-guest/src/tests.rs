use super::*;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime,
    consensus::encode::deserialize_hex,
    opcodes::all::OP_RETURN,
    script::{PushBytes, PushBytesBuf},
    transaction::Version,
};
use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell,
    attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
    bitcoin_tx::{SPELL_MARKER, parse_spell_and_proof_from_op_return},
    finality::FinalityCert,
    tx::{Chain, extract_spell_for_display, to_serialized_pv},
};
use charms_data::{B32, Data, NFT, TOKEN};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use serde::Serialize;
use serde_json::Value;
use sha3::{Digest, Keccak256};
use std::sync::OnceLock;

const SPELL_VK: [u8; 32] = [0x16; 32];
const CHAIN_ID: u64 = 1;
const HEIGHT: u64 = 900_000;

fn vector(name: &str) -> Value {
    let path = format!(
        "{}/../../ethereum/test/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex32(value: &Value) -> [u8; 32] {
    let text = value.as_str().unwrap();
    hex::decode(text.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

/// `(secret_key, public_key)` of a deterministic Falcon-1024 key.
fn falcon_key(seed: u64) -> (Vec<u8>, Vec<u8>) {
    static PINNED: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    static FINALITY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    let generate = || {
        let (secret_key, public_key) = keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(seed));
        (secret_key.to_vec(), public_key)
    };
    match seed {
        16 => PINNED.get_or_init(generate).clone(),
        0x0b => FINALITY.get_or_init(generate).clone(),
        _ => generate(),
    }
}

/// Holder of `BITCOIN_FINALITY_VKEY` (Falcon-1024).
fn finality_key() -> (Vec<u8>, Vec<u8>) {
    falcon_key(0x0b)
}

fn pins() -> Pins {
    Pins {
        spell_vk: SPELL_VK,
        v16_falcon_pubkey: Some(falcon_key(16).1),
        bitcoin_finality_vkey: Some(finality_key().1),
    }
}

fn charms_proxy() -> [u8; 20] {
    hex::decode("7f7ab9224782dE7a20e89E6fc0DE52Ff6b48d8f0")
        .unwrap()
        .try_into()
        .unwrap()
}

/// The token of `metadata-digest.json`.
fn token() -> App {
    App {
        tag: TOKEN,
        identity: B32([0x22; 32]),
        vk: B32([0x33; 32]),
    }
}

fn nft() -> App {
    App {
        tag: NFT,
        ..token()
    }
}

#[derive(Serialize, Clone)]
struct Meta {
    name: String,
    description: String,
    ticker: String,
    url: String,
    image: String,
    /// `None` leaves the field out, `Some(None)` encodes `null`.
    #[serde(skip_serializing_if = "Option::is_none")]
    image_hash: Option<Option<String>>,
    decimals: u8,
}

/// `metadata-digest.json`'s metadata.
fn example() -> Meta {
    let v = vector("metadata-digest.json");
    let text = |field: &str| v[field].as_str().unwrap().to_string();
    Meta {
        name: text("name"),
        description: text("description"),
        ticker: text("symbol"),
        url: text("url"),
        image: text("image"),
        image_hash: Some(Some(text("imageHash"))),
        decimals: v["decimals"].as_u64().unwrap().try_into().unwrap(),
    }
}

/// A spell putting the NFT data `outs[i]` on output `i`.
fn spell_with(outs: &[Option<&Meta>]) -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell.app_public_inputs.insert(nft(), Data::empty());
    spell.tx.outs = (outs.iter())
        .map(|data| match data {
            Some(data) => NormalizedCharms::from([(0, Data::from(data))]),
            None => NormalizedCharms::new(),
        })
        .collect();
    spell
}

/// The spell `OP_RETURN` carrying `(spell, proof)`.
fn spell_output(spell: &NormalizedSpell, proof: &[u8]) -> TxOut {
    let payload = util::write(&(spell, proof.to_vec())).unwrap();
    TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::builder()
            .push_opcode(OP_RETURN)
            .push_slice(<&PushBytes>::try_from(SPELL_MARKER).unwrap())
            .push_slice(PushBytesBuf::try_from(payload).unwrap())
            .into_script(),
    }
}

/// One output per spell output, then the spell `OP_RETURN` carrying `(spell, proof)`.
fn spell_tx(spell: &NormalizedSpell, proof: &[u8]) -> Transaction {
    let coin = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    };
    let mut output = vec![coin; spell.tx.outs.len()];
    output.push(spell_output(spell, proof));
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output,
    }
}

/// `spell` in a transaction carrying its proof under `spell_vk` and `host_chain` by the Falcon
/// key of `seed`.
fn proven_for(
    spell: &NormalizedSpell,
    spell_vk: &[u8; 32],
    host_chain: Chain,
    seed: u64,
) -> Transaction {
    let unproven = Tx::Bitcoin(BitcoinTx::Simple(spell_tx(spell, &[])));
    let committed = extract_spell_for_display(&unproven).unwrap();
    let public_values = to_serialized_pv(CURRENT_VERSION, spell_vk, host_chain, &committed);
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let proof = sign_falcon_1024(&falcon_key(seed).0, &public_values, &mut rng).unwrap();
    spell_tx(spell, &proof)
}

/// `spell` in a transaction carrying its proof under `spell_vk` by the Falcon key of `seed`.
fn proven_by(spell: &NormalizedSpell, spell_vk: &[u8; 32], seed: u64) -> Transaction {
    proven_for(spell, spell_vk, Chain::Bitcoin, seed)
}

fn proven(spell: &NormalizedSpell) -> Transaction {
    proven_by(spell, &SPELL_VK, 16)
}

/// `tx` certified final at `block_height` by Falcon-1024 `secret_key`.
fn certified_by(tx: Transaction, block_height: u64, secret_key: &[u8]) -> BitcoinTx {
    let message = bitcoin_finality_message(&tx.compute_txid().to_byte_array(), block_height);
    let signature =
        sign_falcon_1024(secret_key, &message, &mut ChaCha20Rng::seed_from_u64(2)).unwrap();
    BitcoinTx::extended(
        tx,
        None,
        Some(FinalityCert {
            block_height,
            signature,
        }),
    )
}

fn certified(tx: Transaction) -> BitcoinTx {
    certified_by(tx, HEIGHT, &finality_key().0)
}

fn stdin(app: App, tx: BitcoinTx) -> Vec<u8> {
    util::write(&MetadataGuestInput {
        chain_id: CHAIN_ID,
        charms_proxy: charms_proxy(),
        app,
        tx,
    })
    .unwrap()
}

fn example_stdin() -> Vec<u8> {
    stdin(token(), certified(proven(&spell_with(&[Some(&example())]))))
}

#[test]
fn a_proof_for_another_host_chain_is_rejected() {
    let wrong_chain = proven_for(
        &spell_with(&[Some(&example())]),
        &SPELL_VK,
        Chain::Litecoin,
        16,
    );
    assert_rejected(
        process(&stdin(token(), certified(wrong_chain)), &pins()),
        "could not verify v16 spell proof",
    );
}

#[track_caller]
fn assert_rejected(result: anyhow::Result<Vec<u8>>, expected: &str) {
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains(expected), "expected {expected:?}, got {err:?}");
}

#[test]
fn a_final_spell_yields_the_v16_metadata_digest() {
    let v = vector("metadata-digest.json");
    let (app_key_vector, metadata_hash_vector) = (hex32(&v["appKey"]), hex32(&v["metadataHash"]));
    assert_eq!(app_key(&token()), app_key_vector);
    let metadata = metadata_from(&Data::from(&example())).unwrap();
    assert_eq!(metadata_hash(&metadata), metadata_hash_vector);

    let version = V16_METADATA_VERSION_BIT + HEIGHT;
    let mut preimage = Keccak256::digest(b"charms/ethereum/metadata/v16").to_vec();
    preimage.extend([0u8; 24]);
    preimage.extend(CHAIN_ID.to_be_bytes());
    preimage.extend([0u8; 12]);
    preimage.extend(charms_proxy());
    preimage.extend(app_key_vector);
    preimage.extend([0u8; 24]);
    preimage.extend(version.to_be_bytes());
    preimage.extend(metadata_hash_vector);
    let expected: [u8; 32] = Keccak256::digest(&preimage).into();

    assert_eq!(process(&example_stdin(), &pins()).unwrap(), expected);
}

#[test]
fn unset_pins_fail_closed() {
    let stdin = example_stdin();
    for (unset, expected) in [
        (Pins::default(), "SPELL_VK is not pinned"),
        (
            Pins {
                v16_falcon_pubkey: None,
                ..pins()
            },
            "V16_FALCON_PUBKEY is not pinned",
        ),
        (
            Pins {
                bitcoin_finality_vkey: None,
                ..pins()
            },
            "BITCOIN_FINALITY_VKEY is not pinned",
        ),
    ] {
        assert_rejected(process(&stdin, &unset), expected);
    }
}

#[test]
fn the_compiled_pins_decode() {
    compiled_pins();
}

#[test]
fn only_a_certified_final_transaction_is_accepted() {
    let tx = proven(&spell_with(&[Some(&example())]));
    let run = |tx: BitcoinTx| process(&stdin(token(), tx), &pins());

    assert_rejected(
        run(BitcoinTx::Simple(tx.clone())),
        "needs a Bitcoin finality certificate",
    );
    assert_rejected(
        run(BitcoinTx::extended(tx.clone(), None, None)),
        "needs a Bitcoin finality certificate",
    );
    assert_rejected(
        run(certified_by(tx.clone(), HEIGHT, &falcon_key(0x0c).0)),
        "certificate does not verify",
    );

    let cert = certified(tx.clone()).finality().unwrap().clone();
    let lowered = BitcoinTx::extended(
        tx.clone(),
        None,
        Some(FinalityCert {
            block_height: HEIGHT - 1,
            signature: cert.signature.clone(),
        }),
    );
    assert_rejected(run(lowered), "certificate does not verify");
    let other_tx = proven(&spell_with(&[Some(&example()), None]));
    let transplanted = BitcoinTx::extended(other_tx, None, Some(cert));
    assert_rejected(run(transplanted), "certificate does not verify");

    assert_rejected(
        run(certified_by(
            tx,
            V16_METADATA_VERSION_BIT,
            &finality_key().0,
        )),
        "below 2^63",
    );
}

#[test]
fn the_spell_must_verify_under_the_pinned_keys() {
    let spell = spell_with(&[Some(&example())]);
    let run = |tx| process(&stdin(token(), certified(tx)), &pins());

    assert_rejected(
        run(proven_by(&spell, &[0x17; 32], 16)),
        "the spell does not verify",
    );
    assert_rejected(
        run(proven_by(&spell, &SPELL_VK, 17)),
        "the spell does not verify",
    );
    assert_rejected(
        run(spell_tx(&spell, &[0; 1280])),
        "the spell does not verify",
    );
}

#[test]
fn the_digest_binds_chain_contract_and_height() {
    let tx = proven(&spell_with(&[Some(&example())]));
    let digest = |chain_id, charms_proxy, block_height| {
        let input = MetadataGuestInput {
            chain_id,
            charms_proxy,
            app: token(),
            tx: certified_by(tx.clone(), block_height, &finality_key().0),
        };
        process(&util::write(&input).unwrap(), &pins()).unwrap()
    };
    let base = digest(CHAIN_ID, charms_proxy(), HEIGHT);
    assert_ne!(base, digest(CHAIN_ID + 1, charms_proxy(), HEIGHT));
    assert_ne!(base, digest(CHAIN_ID, [0x01; 20], HEIGHT));
    assert_ne!(base, digest(CHAIN_ID, charms_proxy(), HEIGHT + 1));
}

#[test]
fn the_spell_creates_exactly_one_reference_nft() {
    let example = example();
    let run = |app, outs: &[Option<&Meta>]| {
        process(&stdin(app, certified(proven(&spell_with(outs)))), &pins())
    };

    assert_rejected(run(nft(), &[Some(&example)]), "is not a token");
    let other = App {
        identity: B32([0x23; 32]),
        ..token()
    };
    assert_rejected(
        run(other, &[Some(&example)]),
        "does not create the reference NFT",
    );
    assert_rejected(
        run(token(), &[Some(&example), Some(&example)]),
        "more than one reference NFT",
    );

    let tickerless = Meta {
        ticker: String::new(),
        ..example.clone()
    };
    assert_rejected(
        run(token(), &[Some(&tickerless)]),
        "invalid metadata symbol",
    );
}

#[test]
fn image_admission_matches_the_ethereum_vectors() {
    let admission = vector("image-admission.json");
    let cases = admission["cases"].as_array().unwrap();
    assert_eq!(cases.len() as u64, admission["count"].as_u64().unwrap());
    let nonzero = admission["nonzero_hash"].as_str().unwrap();
    for case in cases {
        let note = case["note"].as_str().unwrap();
        let image_hash = match case["hash"].as_str().unwrap() {
            "nonzero" => Some(Some(nonzero.to_string())),
            "zero" => Some(Some("0".repeat(64))),
            "empty" => Some(Some(String::new())),
            "0x" => Some(Some("0x".to_string())),
            "null" => Some(None),
            "absent" => None,
            other => panic!("unknown hash {other} ({note})"),
        };
        let fields = Meta {
            image: case["image"].as_str().unwrap().to_string(),
            image_hash,
            ..example()
        };
        match (
            case["admit"].as_bool().unwrap(),
            metadata_from(&Data::from(&fields)),
        ) {
            (true, Ok(_)) => {}
            (false, Err(err)) => assert_eq!(err.to_string(), "invalid metadata image", "{note}"),
            (true, Err(err)) => panic!("admit {note}: {err}"),
            (false, Ok(_)) => panic!("reject {note}"),
        }
    }
}

#[test]
fn image_admission_runs_through_the_guest() {
    let https_without_hash = Meta {
        image: "https://example.com/icon.png".into(),
        image_hash: None,
        ..example()
    };
    let tx = certified(proven(&spell_with(&[Some(&https_without_hash)])));
    assert_rejected(
        process(&stdin(token(), tx), &pins()),
        "invalid metadata image",
    );
}

#[test]
fn a_released_pre_v16_spell_verifies_with_groth16() {
    let path = format!(
        "{}/../../charms-verifier/test/bitcoin-tx.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let json: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let tx: Transaction = deserialize_hex(json["bitcoin"].as_str().unwrap()).unwrap();
    let spell = extract_spell_for_display(&Tx::Bitcoin(BitcoinTx::Simple(tx.clone()))).unwrap();
    assert!(spell.version < CURRENT_VERSION);
    let app = (spell.app_public_inputs.keys())
        .find(|app| app.tag == TOKEN)
        .unwrap()
        .clone();

    assert_rejected(
        process(&stdin(app.clone(), certified(tx.clone())), &pins()),
        "does not create the reference NFT",
    );

    let (carried, mut proof) = parse_spell_and_proof_from_op_return(&tx).unwrap();
    proof[100] ^= 1;
    let mut tampered = tx;
    let at = (tampered.output.iter())
        .position(|output| output.script_pubkey.is_op_return())
        .unwrap();
    tampered.output[at] = spell_output(&carried, &proof);
    assert_rejected(
        process(&stdin(app, certified(tampered)), &pins()),
        "the spell does not verify",
    );
}

#[test]
fn trailing_stdin_bytes_are_rejected() {
    let tx = certified(proven(&spell_with(&[Some(&example())])));
    let mut bytes = stdin(token(), tx);
    assert!(process(&bytes, &pins()).is_ok());

    bytes.push(0x00);
    assert_rejected(process(&bytes, &pins()), "trailing bytes");
}

//! Tests drive [`process`] the way teeVM does: CBOR stdin in, public values out.

use super::*;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime,
    hashes::Hash,
    opcodes::all::OP_RETURN,
    script::{PushBytes, PushBytesBuf},
    transaction::Version,
};
use charms_client::{
    NormalizedCharms, NormalizedSpell,
    attestation::{
        PublicKeyAttestation,
        test_support::{keygen_falcon_1024, sign_falcon_1024, sign_public_keys_attestation},
    },
    bitcoin_tx::{BitcoinTx, DogecoinTx, LitecoinTx, SPELL_MARKER, spell_commitment_op_return},
    ethereum_tx::EthereumFinality,
    finality::FinalityVkeys,
    tx::{Chain, Tx, extract_spell_for_display},
};
use charms_data::{App, AppInput, B32, Data, SCROLL, TOKEN, TxId, UtxoId};
use ed25519_dalek::SigningKey;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::OnceLock};
use teevm_core::{SignatureScheme, SigningNonce, Vk, public_keys_message};

mod beams;
mod cardano;
mod prev_txs;
mod public_values;
mod scrolls;

const SELF_VK: [u8; 32] = [0x16; 32];
const SCROLLS_BITCOIN_VK: [u8; 32] = [0x5b; 32];
const SCROLLS_LITECOIN_VK: [u8; 32] = [0x5c; 32];
const SCROLLS_DOGECOIN_VK: [u8; 32] = [0x5d; 32];
const ETH_CHAIN_ID: u64 = 1;
const ETH_CHARMS: [u8; 20] = [0x33; 20];

/// `(secret_key, public_key)` of a deterministic Falcon-1024 key.
fn falcon_key(seed: u64) -> (Vec<u8>, Vec<u8>) {
    keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(seed))
}

/// The test teeVM key: both `V16_FALCON_PUBKEY` and the canister `attestation_key`.
fn falcon() -> &'static (Vec<u8>, Vec<u8>) {
    static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEY.get_or_init(|| falcon_key(16))
}

/// Signs `stdout` the way teeVM signs a `SPELL_VK` run.
fn sign(stdout: &[u8]) -> Vec<u8> {
    sign_falcon_1024(&falcon().0, stdout, &mut ChaCha20Rng::seed_from_u64(1)).unwrap()
}

fn prove(spell_vk: &[u8; 32], host_chain: Chain, spell: &NormalizedSpell) -> Vec<u8> {
    sign(&to_serialized_pv(CURRENT_VERSION, spell_vk, host_chain, spell))
}

fn attest_with(
    attestation_secret_key: &[u8],
    vk: &[u8; 32],
    nonce: &[u8; 32],
    keys: BTreeMap<SignatureScheme, Vec<u8>>,
) -> PublicKeyAttestation {
    let canister = Pins::default().teevm_canister_id;
    let message =
        public_keys_message(&Vk::new(*vk), &SigningNonce::new(*nonce), &canister, &keys).unwrap();
    let attestation = sign_public_keys_attestation(
        attestation_secret_key,
        &message,
        &mut ChaCha20Rng::seed_from_u64(2),
    )
    .unwrap();
    PublicKeyAttestation { keys, attestation }
}

fn attest(
    vk: &[u8; 32],
    nonce: &[u8; 32],
    keys: BTreeMap<SignatureScheme, Vec<u8>>,
) -> PublicKeyAttestation {
    attest_with(&falcon().0, vk, nonce, keys)
}

fn falcon_keys() -> BTreeMap<SignatureScheme, Vec<u8>> {
    BTreeMap::from([(SignatureScheme::Fn_Dsa_1024_V0_4_0, falcon().1.clone())])
}

fn v16_key_attestation() -> PublicKeyAttestation {
    attest(&SELF_VK, &[0; 32], falcon_keys())
}

/// Ed25519 key of the Cardano co-signer.
fn ed25519_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

const BITCOIN_CANISTER: u64 = 0x41;
const LITECOIN_CANISTER: u64 = 0x42;
const CARDANO_CANISTER: u64 = 0x43;
const ETHEREUM_CANISTER: u64 = 0x44;
const DOGECOIN_CANISTER: u64 = 0x45;

/// Falcon-1024 `(secret_key, public_key)` of a dedicated finality canister.
fn finality_key(canister: u64) -> &'static (Vec<u8>, Vec<u8>) {
    static BITCOIN: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    static LITECOIN: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    static CARDANO: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    static ETHEREUM: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    static DOGECOIN: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    let cell = match canister {
        BITCOIN_CANISTER => &BITCOIN,
        LITECOIN_CANISTER => &LITECOIN,
        CARDANO_CANISTER => &CARDANO,
        ETHEREUM_CANISTER => &ETHEREUM,
        DOGECOIN_CANISTER => &DOGECOIN,
        other => panic!("unknown finality canister seed {other}"),
    };
    cell.get_or_init(|| falcon_key(canister))
}

fn finality_vkey(canister: u64) -> Vec<u8> {
    finality_key(canister).1.clone()
}

fn pins() -> Pins {
    VerificationPins {
        test_attestation_key: Some(falcon().1.clone()),
        scrolls_bitcoin_vk: SCROLLS_BITCOIN_VK,
        scrolls_litecoin_vk: SCROLLS_LITECOIN_VK,
        scrolls_dogecoin_vk: SCROLLS_DOGECOIN_VK,
        cardano_vkey_hash: cardano::vkey_hash(&cardano::cosigner()),
        v16_cardano_script: cardano::v16_script(),
        finality_vkeys: FinalityVkeys {
            bitcoin: Some(finality_vkey(BITCOIN_CANISTER)),
            litecoin: Some(finality_vkey(LITECOIN_CANISTER)),
            dogecoin: Some(finality_vkey(DOGECOIN_CANISTER)),
            cardano: Some(finality_vkey(CARDANO_CANISTER)),
            ethereum: EthereumFinality {
                vkey: Some(finality_vkey(ETHEREUM_CANISTER)),
                chain_id: ETH_CHAIN_ID,
                charms: ETH_CHARMS,
            },
        },
        ..Default::default()
    }
}

fn token() -> App {
    App {
        tag: TOKEN,
        identity: B32([0x31; 32]),
        vk: B32([0x32; 32]),
    }
}

/// A Wasm app whose `_start` returns at once: a contract that accepts any transaction.
const ACCEPT_ALL_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03, 0x02,
    0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, b'm', b'e', b'm', b'o', b'r',
    b'y', 0x02, 0x00, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, 0x0a, 0x04, 0x01, 0x02,
    0x00, 0x0b,
];

fn accept_all_vk() -> B32 {
    B32(Sha256::digest(ACCEPT_ALL_WASM).into())
}

/// A non-token app whose contract is [`ACCEPT_ALL_WASM`].
fn scroll_app(seed: u8) -> App {
    App {
        tag: SCROLL,
        identity: B32([seed; 32]),
        vk: accept_all_vk(),
    }
}

fn accept_all_binaries() -> AppInput {
    AppInput {
        app_binaries: BTreeMap::from([(accept_all_vk(), ACCEPT_ALL_WASM.to_vec())]),
        app_private_inputs: BTreeMap::new(),
        app_signatures: BTreeMap::new(),
    }
}

/// A spell whose outputs carry `amounts` of [`token`].
fn token_spell(amounts: &[u64]) -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell.app_public_inputs.insert(token(), Data::empty());
    spell.tx.outs = (amounts.iter())
        .map(|amount| NormalizedCharms::from([(0, Data::from(amount))]))
        .collect();
    spell
}

fn prover_input(spell: NormalizedSpell, prev_txs: Vec<Tx>) -> SpellProverInput {
    SpellProverInput {
        self_spell_vk: SELF_VK,
        prev_txs,
        spell,
        tx_ins_beamed_source_utxos: BTreeMap::new(),
        app_input: None,
        v16_pubkey_attestation: Some(v16_key_attestation()),
        scroll_attestations: None,
        scroll_chain: None,
    }
}

fn check(input: &SpellProverInput) -> anyhow::Result<Vec<u8>> {
    process(&util::write(input).unwrap(), &pins())
}

fn assert_rejected(input: &SpellProverInput, expected: &str) {
    let err = check(input).unwrap_err();
    assert!(
        format!("{err:#}").contains(expected),
        "`{err:#}` should mention `{expected}`"
    );
}

fn repo_path(path: &str) -> String {
    format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"))
}

fn repo_json(path: &str) -> serde_json::Value {
    let path = repo_path(path);
    let json = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&json).unwrap()
}

fn spending(utxo_id: &UtxoId) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(utxo_id.0.0), utxo_id.1),
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

fn coinbase_input(script_sig: &[u8]) -> TxIn {
    TxIn {
        previous_output: OutPoint::null(),
        script_sig: ScriptBuf::from_bytes(script_sig.to_vec()),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

fn plain(sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    }
}

fn bitcoin_tx(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    }
}

/// `tx` with a trailing spell `OP_RETURN` carrying `(carried, proof)`.
fn with_spell(mut tx: Transaction, carried: &NormalizedSpell, proof: &[u8]) -> Transaction {
    let payload = util::write(&(carried, proof.to_vec())).unwrap();
    let script_pubkey = ScriptBuf::builder()
        .push_opcode(OP_RETURN)
        .push_slice(<&PushBytes>::try_from(SPELL_MARKER).unwrap())
        .push_slice(PushBytesBuf::try_from(payload).unwrap())
        .into_script();
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey,
    });
    tx
}

/// `tx` with a trailing 39-byte BLAKE3 commitment `OP_RETURN` for `spell_cbor`.
fn with_commitment(mut tx: Transaction, spell_cbor: &[u8]) -> Transaction {
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: spell_commitment_op_return(spell_cbor),
    });
    tx
}

/// The spell `tx` commits to, with inputs and coins filled by the client code.
fn committed(tx: &Transaction) -> NormalizedSpell {
    extract_spell_for_display(&btc(tx.clone())).unwrap()
}

/// `tx` carrying `carried` and its v16 proof under `spell_vk` for `host_chain`.
fn proven_for(
    tx: Transaction,
    carried: &NormalizedSpell,
    spell_vk: &[u8; 32],
    host_chain: Chain,
) -> Transaction {
    let committed = committed(&with_spell(tx.clone(), carried, &[]));
    with_spell(tx, carried, &prove(spell_vk, host_chain, &committed))
}

/// `tx` carrying `carried` and its v16 Bitcoin proof under `spell_vk`.
fn proven(tx: Transaction, carried: &NormalizedSpell, spell_vk: &[u8; 32]) -> Transaction {
    proven_for(tx, carried, spell_vk, Chain::Bitcoin)
}

/// `(tx, spell_cbor)` where `tx` carries a 39-byte BLAKE3 commitment to `spell_cbor` proven
/// for `host_chain`.
fn proven_commitment(
    tx: Transaction,
    carried: &NormalizedSpell,
    spell_vk: &[u8; 32],
    host_chain: Chain,
) -> (Transaction, Vec<u8>) {
    let committed = committed(&with_spell(tx.clone(), carried, &[]));
    let spell_cbor = util::write(&(carried, prove(spell_vk, host_chain, &committed))).unwrap();
    (with_commitment(tx, &spell_cbor), spell_cbor)
}

fn btc(tx: Transaction) -> Tx {
    Tx::Bitcoin(BitcoinTx::Simple(tx))
}

fn ltc(tx: Transaction) -> Tx {
    Tx::Litecoin(LitecoinTx::new(tx))
}

fn doge(tx: Transaction) -> Tx {
    Tx::Dogecoin(DogecoinTx::new(tx))
}

fn utxo(tx: &Transaction, vout: u32) -> UtxoId {
    UtxoId(TxId(tx.compute_txid().to_byte_array()), vout)
}

/// A spell-less transaction with one 10 000 sat output.
fn funding(seed: u8) -> Transaction {
    bitcoin_tx(
        vec![spending(&UtxoId(TxId([seed; 32]), 0))],
        vec![plain(10_000)],
    )
}

/// A v16 transaction under [`SELF_VK`] whose output 0 holds `amount` of [`token`].
fn token_source(amount: u64) -> Transaction {
    proven(
        bitcoin_tx(vec![spending(&utxo(&funding(0xaa), 0))], vec![plain(5_000)]),
        &token_spell(&[amount]),
        &SELF_VK,
    )
}

/// `carried` as committed by a Bitcoin transaction spending `ins`, with one 1 000 sat output
/// per spell output.
fn hosted(ins: &[UtxoId], carried: &NormalizedSpell) -> NormalizedSpell {
    let outputs = carried.tx.outs.iter().map(|_| plain(1_000)).collect();
    let tx = bitcoin_tx(ins.iter().map(spending).collect(), outputs);
    committed(&with_spell(tx, carried, &[]))
}

#[test]
fn trailing_stdin_bytes_are_rejected() {
    let source = token_source(1000);
    let spell = hosted(&[utxo(&source, 0)], &token_spell(&[1000]));
    let input = prover_input(spell, vec![btc(source)]);
    let mut bytes = util::write(&input).unwrap();
    assert!(process(&bytes, &pins()).is_ok());

    bytes.push(0x00);
    let err = format!("{:#}", process(&bytes, &pins()).unwrap_err());
    assert!(err.contains("trailing bytes"), "{err}");
}

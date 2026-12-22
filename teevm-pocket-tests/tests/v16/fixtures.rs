//! Apps, transactions, and guest inputs shared by the flows.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    absolute::LockTime,
    consensus::encode::deserialize_hex,
    hashes::Hash,
    opcodes::all::OP_RETURN,
    script::{PushBytes, PushBytesBuf},
    transaction::Version,
};
use charms_client::{
    NormalizedCharms, NormalizedSpell,
    attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
    bitcoin_tx::{BitcoinTx, DogecoinTx, LitecoinTx, SPELL_MARKER},
    ethereum_tx::ETHEREUM_FINALITY as ETHEREUM_FINALITY_PIN,
    tx::{Tx, extract_spell_for_display},
};
pub use charms_cardano_guest::CardanoSignInput;
use charms_data::{App, AppInput, B32, Data, NFT, SCROLL, TOKEN, TxId, UtxoId, util};
pub use charms_eth_verifier_guest::EthVerifierInput;
pub use charms_metadata_guest::MetadataGuestInput;
use rand_chacha_03::{ChaCha20Rng, rand_core::SeedableRng};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sha3::Keccak256;

pub const ETH_CHAIN_ID: u64 = ETHEREUM_FINALITY_PIN.chain_id;
/// The production Charms proxy, which the pinned Ethereum finality also names.
pub const ETH_CHARMS_PROXY: [u8; 20] = ETHEREUM_FINALITY_PIN.charms;
pub const ETH_OWNER: [u8; 20] = [0xca; 20];
/// The block the test Bitcoin finality canister certifies.
pub const FINAL_HEIGHT: u64 = 900_000;
/// The BIP34 height of the coinbase transactions that create Scrolls outputs.
pub const COINBASE_HEIGHT: u32 = 840_000;

/// A Wasm app whose `_start` returns at once: a contract that accepts any transaction.
pub const ACCEPT_ALL_WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00, 0x03, 0x02,
    0x01, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, b'm', b'e', b'm', b'o', b'r',
    b'y', 0x02, 0x00, 0x06, b'_', b's', b't', b'a', b'r', b't', 0x00, 0x00, 0x0a, 0x04, 0x01, 0x02,
    0x00, 0x0b,
];

pub fn accept_all_vk() -> B32 {
    B32(Sha256::digest(ACCEPT_ALL_WASM).into())
}

pub fn accept_all_binaries() -> AppInput {
    AppInput {
        app_binaries: BTreeMap::from([(accept_all_vk(), ACCEPT_ALL_WASM.to_vec())]),
        app_private_inputs: BTreeMap::new(),
        app_signatures: BTreeMap::new(),
    }
}

/// A token whose contract is [`ACCEPT_ALL_WASM`], so a spell may mint it.
pub fn token() -> App {
    App {
        tag: TOKEN,
        identity: B32([0x31; 32]),
        vk: accept_all_vk(),
    }
}

/// Scrolls state whose contract is [`ACCEPT_ALL_WASM`].
pub fn scroll_app() -> App {
    App {
        tag: SCROLL,
        identity: B32([0x61; 32]),
        vk: accept_all_vk(),
    }
}

/// The token whose metadata the metadata guest certifies.
pub fn metadata_token() -> App {
    App {
        tag: TOKEN,
        identity: B32([0x22; 32]),
        vk: accept_all_vk(),
    }
}

/// [`metadata_token`]'s reference NFT.
pub fn reference_nft() -> App {
    App {
        tag: NFT,
        ..metadata_token()
    }
}

/// A spell putting the charms `outs[i]` on output `i`.
pub fn spell_of(outs: &[Vec<(App, Data)>]) -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    for (app, _) in outs.iter().flatten() {
        spell.app_public_inputs.insert(app.clone(), Data::empty());
    }
    let apps: Vec<App> = spell.app_public_inputs.keys().cloned().collect();
    spell.tx.outs = (outs.iter())
        .map(|charms| {
            (charms.iter())
                .map(|(app, data)| {
                    let index = apps.iter().position(|a| a == app).unwrap() as u32;
                    (index, data.clone())
                })
                .collect::<NormalizedCharms>()
        })
        .collect();
    spell
}

pub fn token_spell(amounts: &[u64]) -> NormalizedSpell {
    let outs: Vec<_> = (amounts.iter())
        .map(|amount| vec![(token(), Data::from(amount))])
        .collect();
    spell_of(&outs)
}

/// A spell spending Scrolls state: lists [`scroll_app`] and puts nothing on its `n_outs` outputs.
pub fn scroll_burn_spell(n_outs: usize) -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell.app_public_inputs.insert(scroll_app(), Data::empty());
    spell.tx.outs = vec![NormalizedCharms::new(); n_outs];
    spell
}

/// Reference NFT data of `ethereum/test/vectors/metadata-digest.json`.
#[derive(Serialize)]
pub struct ReferenceData {
    pub name: String,
    pub description: String,
    pub ticker: String,
    pub url: String,
    pub image: String,
    pub image_hash: Option<String>,
    pub decimals: u8,
}

pub fn metadata_vector() -> Value {
    let path = charms_root().join("ethereum/test/vectors/metadata-digest.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

pub fn reference_data() -> ReferenceData {
    let v = metadata_vector();
    let text = |field: &str| v[field].as_str().unwrap().to_string();
    ReferenceData {
        name: text("name"),
        description: text("description"),
        ticker: text("symbol"),
        url: text("url"),
        image: text("image"),
        image_hash: Some(text("imageHash")),
        decimals: v["decimals"].as_u64().unwrap().try_into().unwrap(),
    }
}

/// `keccak256(abi.encode(uint32(tag), identity, vk))`: the Charms contract's app key.
pub fn app_key(app: &App) -> [u8; 32] {
    let mut preimage = [0u8; 96];
    preimage[28..32].copy_from_slice(&(app.tag as u32).to_be_bytes());
    preimage[32..64].copy_from_slice(&app.identity.0);
    preimage[64..96].copy_from_slice(&app.vk.0);
    Keccak256::digest(preimage).into()
}

pub fn charms_root() -> std::path::PathBuf {
    teevm_pocket_tests::guests::repo_root()
}

/// The released v12 Bitcoin transaction of `charms-verifier/test/bitcoin-tx.json`: a Groth16-proven
/// spell whose output 0 holds charms.
pub fn v12_source() -> Transaction {
    let path = charms_root().join("charms-verifier/test/bitcoin-tx.json");
    let json: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    deserialize_hex(json["bitcoin"].as_str().unwrap()).unwrap()
}

pub fn spending(utxo_id: &UtxoId) -> TxIn {
    TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array(utxo_id.0.0), utxo_id.1),
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

/// A coinbase input whose `script_sig` pushes `height` the way BIP34 requires.
pub fn coinbase_input(height: u32) -> TxIn {
    let le = height.to_le_bytes();
    let mut len = 4;
    while len > 1 && le[len - 1] == 0 && le[len - 2] & 0x80 == 0 {
        len -= 1;
    }
    let mut script_sig = vec![len as u8];
    script_sig.extend_from_slice(&le[..len]);
    TxIn {
        previous_output: OutPoint::null(),
        script_sig: ScriptBuf::from_bytes(script_sig),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

pub fn plain(sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
    }
}

pub fn paying(sats: u64, script_pubkey: ScriptBuf) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey,
    }
}

pub fn bitcoin_tx(input: Vec<TxIn>, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output,
    }
}

/// A spell-less transaction with one 10 000 sat output.
pub fn funding(seed: u8) -> Transaction {
    bitcoin_tx(
        vec![spending(&UtxoId(TxId([seed; 32]), 0))],
        vec![plain(10_000)],
    )
}

pub fn utxo(tx: &Transaction, vout: u32) -> UtxoId {
    UtxoId(TxId(tx.compute_txid().to_byte_array()), vout)
}

/// The spell `OP_RETURN` carrying `(carried, proof)`.
pub fn spell_output(carried: &NormalizedSpell, proof: &[u8]) -> TxOut {
    let payload = util::write(&(carried, proof.to_vec())).unwrap();
    let script_pubkey = ScriptBuf::builder()
        .push_opcode(OP_RETURN)
        .push_slice(<&PushBytes>::try_from(SPELL_MARKER).unwrap())
        .push_slice(PushBytesBuf::try_from(payload).unwrap())
        .into_script();
    TxOut {
        value: Amount::ZERO,
        script_pubkey,
    }
}

/// `tx` with a trailing [`spell_output`].
pub fn with_spell(mut tx: Transaction, carried: &NormalizedSpell, proof: &[u8]) -> Transaction {
    tx.output.push(spell_output(carried, proof));
    tx
}

pub fn btc(tx: Transaction) -> Tx {
    Tx::Bitcoin(BitcoinTx::Simple(tx))
}

pub fn ltc(tx: Transaction) -> Tx {
    Tx::from(LitecoinTx::new(tx))
}

pub fn doge(tx: Transaction) -> Tx {
    Tx::from(DogecoinTx::new(tx))
}

/// The spell `tx` (wrapped by `host`) commits to, with inputs and coins filled from `tx`.
pub fn committed(tx: Transaction, host: fn(Transaction) -> Tx) -> NormalizedSpell {
    extract_spell_for_display(&host(tx)).unwrap()
}

/// Falcon-1024 `(secret_key, public_key)` of a test finality canister.
pub fn finality_keypair(seed: u8) -> (Vec<u8>, Vec<u8>) {
    keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(u64::from(seed)))
}

/// Sign `message` with a test finality canister's Falcon-1024 secret key.
pub fn sign_finality(seed: u8, message: &[u8; 32]) -> Vec<u8> {
    let (sk, _) = finality_keypair(seed);
    let mut rng = ChaCha20Rng::seed_from_u64(u64::from(seed) ^ 0x516e_516e);
    sign_falcon_1024(&sk, message, &mut rng).expect("the finality key signs")
}

pub const BITCOIN_FINALITY: u8 = 0x41;
pub const LITECOIN_FINALITY: u8 = 0x42;
pub const CARDANO_FINALITY: u8 = 0x43;
pub const ETHEREUM_FINALITY: u8 = 0x44;
pub const DOGECOIN_FINALITY: u8 = 0x45;

pub fn schnorr() -> BTreeSet<teevm_core::SignatureScheme> {
    BTreeSet::from([teevm_core::SignatureScheme::Schnorr_Secp256k1])
}

pub fn ecdsa() -> BTreeSet<teevm_core::SignatureScheme> {
    BTreeSet::from([teevm_core::SignatureScheme::Ecdsa_Secp256k1])
}

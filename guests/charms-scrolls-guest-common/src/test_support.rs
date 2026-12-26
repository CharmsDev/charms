//! A proven spend of one Scrolls output, for the Scrolls guests' tests.

use crate::ScrollsPins;
use bitcoin::{
    Amount, CompressedPublicKey, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, WPubkeyHash, Witness,
    absolute::LockTime,
    consensus::serialize,
    hashes::Hash,
    key::{Keypair, Secp256k1},
    opcodes::all::OP_RETURN,
    script::{PushBytes, PushBytesBuf},
    secp256k1::{PublicKey, SecretKey},
    transaction::Version,
};
use charms_client::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell,
    attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
    bitcoin_tx::{BitcoinTx, DogecoinTx, SPELL_MARKER, spell_commitment_op_return},
    scrolls::{ScrollsSpendInput, scrolls_p2pkh_script_pubkey, scrolls_p2tr_script_pubkey},
    tx::{Chain, Tx, extract_spell_for_display, to_serialized_pv},
};
use charms_data::util;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

/// Test spell-checker verification key. Not a production pin.
pub const SPELL_VK: [u8; 32] = [0x16; 32];

/// `(secret_key, public_key)` of a deterministic Falcon-1024 key.
pub fn falcon_key(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let (secret_key, public_key) = keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(seed));
    (secret_key.to_vec(), public_key)
}

/// teeVM's key for the Scrolls output being spent.
pub fn scrolls_key(seed: u8) -> Keypair {
    Keypair::from_seckey_slice(&Secp256k1::new(), &[seed; 32]).unwrap()
}

/// Unsigned input that spends `outpoint`.
pub fn spending(outpoint: OutPoint) -> TxIn {
    TxIn {
        previous_output: outpoint,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

/// A transaction spending `input` whose output 0 is the Scrolls output of [`scrolls_key`]`(0x42)`.
pub fn creating_tx(input: Vec<TxIn>) -> Transaction {
    let pubkey = scrolls_key(0x42).x_only_public_key().0;
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: scrolls_p2tr_script_pubkey(&pubkey),
        }],
    }
}

/// Coinbase input with `script_sig`.
pub fn coinbase(script_sig: &[u8]) -> TxIn {
    TxIn {
        script_sig: ScriptBuf::from_bytes(script_sig.to_vec()),
        ..spending(OutPoint::null())
    }
}

/// `tx` with a trailing spell `OP_RETURN` carrying `(spell, proof)`.
pub fn with_spell(mut tx: Transaction, spell: &NormalizedSpell, proof: &[u8]) -> Transaction {
    let payload = util::write(&(spell, proof.to_vec())).unwrap();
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

/// Current-version spell with one empty output.
pub fn empty_spell() -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell.tx.outs = vec![NormalizedCharms::new()];
    spell
}

/// A spend of a Scrolls output whose Scrolls input is not signed yet.
pub struct Spend {
    /// Pins the spend verifies under.
    pub pins: ScrollsPins,
    /// Transaction that spends the Scrolls output.
    pub spending_tx: Transaction,
    /// Previous outputs of `spending_tx`, in input order.
    pub prevouts: Vec<TxOut>,
    /// Guest stdin payload for this spend.
    pub input: ScrollsSpendInput,
}

impl Spend {
    /// CBOR encoding of [`Self::input`].
    pub fn stdin(&self) -> Vec<u8> {
        util::write(&self.input).unwrap()
    }
}

/// A spend of output 0 of `creating_tx` (input 0) and a user output (input 1), carrying
/// `spell` proven under [`SPELL_VK`] for `host_chain`.
pub fn spend_with_chain(
    host_chain: Chain,
    creating_tx: Transaction,
    spell: &NormalizedSpell,
) -> Spend {
    let (secret_key, public_key) = falcon_key(16);
    let user = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 0);
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            spending(OutPoint::new(creating_tx.compute_txid(), 0)),
            spending(user),
        ],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let committed = extract_spell_for_display(&Tx::Bitcoin(BitcoinTx::Simple(with_spell(
        unsigned.clone(),
        spell,
        &[],
    ))))
    .unwrap();
    let public_values = to_serialized_pv(CURRENT_VERSION, &SPELL_VK, host_chain, &committed);
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let proof = sign_falcon_1024(&secret_key, &public_values, &mut rng).unwrap();
    let spending_tx = with_spell(unsigned, spell, &proof);
    let prevouts = vec![
        creating_tx.output[0].clone(),
        TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
        },
    ];
    let input = ScrollsSpendInput {
        spending_tx: serialize(&spending_tx),
        input_index: 0,
        creating_tx: serialize(&creating_tx),
        prevouts: (prevouts.iter())
            .map(|out| (out.value.to_sat(), out.script_pubkey.to_bytes()))
            .collect(),
        scrolls_pubkey: scrolls_key(0x42).x_only_public_key().0.serialize().to_vec(),
        spell: None,
    };
    Spend {
        pins: ScrollsPins {
            spell_vk: SPELL_VK,
            v16_falcon_pubkey: Some(public_key),
        },
        spending_tx,
        prevouts,
        input,
    }
}

/// A Bitcoin-proven spend of output 0 of `creating_tx` (input 0) and a user output (input 1),
/// carrying `spell` proven under [`SPELL_VK`].
pub fn spend_with(creating_tx: Transaction, spell: &NormalizedSpell) -> Spend {
    spend_with_chain(Chain::Bitcoin, creating_tx, spell)
}

/// `tx` with a trailing 39-byte BLAKE3 commitment `OP_RETURN` for `spell_cbor`.
pub fn with_spell_commitment(mut tx: Transaction, spell_cbor: &[u8]) -> Transaction {
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: spell_commitment_op_return(spell_cbor),
    });
    tx
}

/// A commitment-backed spend of output 0 of `creating_tx` (input 0) and a user output (input 1),
/// carrying a 39-byte BLAKE3 `OP_RETURN` commitment and off-chain `ScrollsSpendInput::spell`,
/// proven for `host_chain`.
pub fn spend_commitment_with_chain(
    host_chain: Chain,
    creating_tx: Transaction,
    spell: &NormalizedSpell,
) -> Spend {
    let (secret_key, public_key) = falcon_key(16);
    let user = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 0);
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            spending(OutPoint::new(creating_tx.compute_txid(), 0)),
            spending(user),
        ],
        output: vec![TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let dummy_cbor = util::write(&(spell, Vec::<u8>::new())).unwrap();
    let committed = extract_spell_for_display(&Tx::Bitcoin(BitcoinTx::extended(
        with_spell_commitment(unsigned.clone(), &dummy_cbor),
        Some(dummy_cbor),
        None,
    )))
    .unwrap();
    let public_values = to_serialized_pv(CURRENT_VERSION, &SPELL_VK, host_chain, &committed);
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let proof = sign_falcon_1024(&secret_key, &public_values, &mut rng).unwrap();
    let spell_cbor = util::write(&(spell, proof)).unwrap();
    let spending_tx = with_spell_commitment(unsigned, &spell_cbor);
    let prevouts = vec![
        creating_tx.output[0].clone(),
        TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
        },
    ];
    let input = ScrollsSpendInput {
        spending_tx: serialize(&spending_tx),
        input_index: 0,
        creating_tx: serialize(&creating_tx),
        prevouts: (prevouts.iter())
            .map(|out| (out.value.to_sat(), out.script_pubkey.to_bytes()))
            .collect(),
        scrolls_pubkey: scrolls_key(0x42).x_only_public_key().0.serialize().to_vec(),
        spell: Some(spell_cbor),
    };
    Spend {
        pins: ScrollsPins {
            spell_vk: SPELL_VK,
            v16_falcon_pubkey: Some(public_key),
        },
        spending_tx,
        prevouts,
        input,
    }
}

/// A Bitcoin-proven commitment-backed spend of output 0 of `creating_tx` (input 0) and a user
/// output (input 1).
pub fn spend_commitment_with(creating_tx: Transaction, spell: &NormalizedSpell) -> Spend {
    spend_commitment_with_chain(Chain::Bitcoin, creating_tx, spell)
}

/// A proven commitment-backed spend for `host_chain` of a Scrolls output created by an ordinary
/// transaction.
pub fn spend_commitment_for(host_chain: Chain) -> Spend {
    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    spend_commitment_with_chain(host_chain, creating_tx(vec![spending(funding)]), &empty_spell())
}

/// A proven commitment-backed Bitcoin spend of a Scrolls output created by an ordinary
/// transaction.
pub fn spend_commitment() -> Spend {
    spend_commitment_for(Chain::Bitcoin)
}

/// A proven spend for `host_chain` of a Scrolls output created by an ordinary transaction.
pub fn spend_for(host_chain: Chain) -> Spend {
    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    spend_with_chain(host_chain, creating_tx(vec![spending(funding)]), &empty_spell())
}

/// A proven Bitcoin spend of a Scrolls output created by an ordinary transaction.
pub fn spend() -> Spend {
    spend_for(Chain::Bitcoin)
}

/// teeVM's compressed ECDSA keypair for a Dogecoin Scrolls output being spent.
pub fn dogecoin_scrolls_key(seed: u8) -> (SecretKey, CompressedPublicKey) {
    let secp = Secp256k1::new();
    let secret_key = SecretKey::from_slice(&[seed; 32]).unwrap();
    let pubkey = CompressedPublicKey(PublicKey::from_secret_key(&secp, &secret_key));
    (secret_key, pubkey)
}

/// A Dogecoin transaction spending `input` whose output 0 is the P2PKH Scrolls output of
/// [`dogecoin_scrolls_key`]`(0x42)`.
pub fn dogecoin_creating_tx(input: Vec<TxIn>) -> Transaction {
    let (_, pubkey) = dogecoin_scrolls_key(0x42);
    Transaction {
        version: Version::ONE,
        lock_time: LockTime::ZERO,
        input,
        output: vec![TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: scrolls_p2pkh_script_pubkey(&pubkey),
        }],
    }
}

/// A Dogecoin P2PKH spend of output 0 of `creating_tx` (input 0) and a user P2PKH output
/// (input 1), carrying `spell` inline in `OP_RETURN` proven under [`SPELL_VK`].
pub fn dogecoin_spend_with(creating_tx: Transaction, spell: &NormalizedSpell) -> Spend {
    let (secret_key, public_key) = falcon_key(16);
    let user = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 0);
    let unsigned = Transaction {
        version: Version::ONE,
        lock_time: LockTime::ZERO,
        input: vec![
            spending(OutPoint::new(creating_tx.compute_txid(), 0)),
            spending(user),
        ],
        output: vec![TxOut {
            value: Amount::from_sat(149_000_000),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x22; 20])),
        }],
    };
    let committed = extract_spell_for_display(&Tx::Dogecoin(DogecoinTx::Simple(with_spell(
        unsigned.clone(),
        spell,
        &[],
    ))))
    .unwrap();
    let public_values = to_serialized_pv(CURRENT_VERSION, &SPELL_VK, Chain::Dogecoin, &committed);
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let proof = sign_falcon_1024(&secret_key, &public_values, &mut rng).unwrap();
    let spending_tx = with_spell(unsigned, spell, &proof);
    let prevouts = vec![
        creating_tx.output[0].clone(),
        TxOut {
            value: Amount::from_sat(50_000_000),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::all_zeros()),
        },
    ];
    let (_, scrolls_pk) = dogecoin_scrolls_key(0x42);
    let input = ScrollsSpendInput {
        spending_tx: serialize(&spending_tx),
        input_index: 0,
        creating_tx: serialize(&creating_tx),
        prevouts: (prevouts.iter())
            .map(|out| (out.value.to_sat(), out.script_pubkey.to_bytes()))
            .collect(),
        scrolls_pubkey: scrolls_pk.to_bytes().to_vec(),
        spell: None,
    };
    Spend {
        pins: ScrollsPins {
            spell_vk: SPELL_VK,
            v16_falcon_pubkey: Some(public_key),
        },
        spending_tx,
        prevouts,
        input,
    }
}

/// A commitment-backed Dogecoin P2PKH spend of output 0 of `creating_tx` (input 0) and a user
/// P2PKH output (input 1), carrying a 39-byte BLAKE3 `OP_RETURN` commitment and off-chain
/// `ScrollsSpendInput::spell`.
pub fn dogecoin_spend_commitment_with(creating_tx: Transaction, spell: &NormalizedSpell) -> Spend {
    let (secret_key, public_key) = falcon_key(16);
    let user = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 0);
    let unsigned = Transaction {
        version: Version::ONE,
        lock_time: LockTime::ZERO,
        input: vec![
            spending(OutPoint::new(creating_tx.compute_txid(), 0)),
            spending(user),
        ],
        output: vec![TxOut {
            value: Amount::from_sat(149_000_000),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x22; 20])),
        }],
    };
    let dummy_cbor = util::write(&(spell, Vec::<u8>::new())).unwrap();
    let committed = extract_spell_for_display(&Tx::Dogecoin(DogecoinTx::extended(
        with_spell_commitment(unsigned.clone(), &dummy_cbor),
        Some(dummy_cbor),
        None,
    )))
    .unwrap();
    let public_values = to_serialized_pv(CURRENT_VERSION, &SPELL_VK, Chain::Dogecoin, &committed);
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let proof = sign_falcon_1024(&secret_key, &public_values, &mut rng).unwrap();
    let spell_cbor = util::write(&(spell, proof)).unwrap();
    let spending_tx = with_spell_commitment(unsigned, &spell_cbor);
    let prevouts = vec![
        creating_tx.output[0].clone(),
        TxOut {
            value: Amount::from_sat(50_000_000),
            script_pubkey: ScriptBuf::new_p2pkh(&PubkeyHash::all_zeros()),
        },
    ];
    let (_, scrolls_pk) = dogecoin_scrolls_key(0x42);
    let input = ScrollsSpendInput {
        spending_tx: serialize(&spending_tx),
        input_index: 0,
        creating_tx: serialize(&creating_tx),
        prevouts: (prevouts.iter())
            .map(|out| (out.value.to_sat(), out.script_pubkey.to_bytes()))
            .collect(),
        scrolls_pubkey: scrolls_pk.to_bytes().to_vec(),
        spell: Some(spell_cbor),
    };
    Spend {
        pins: ScrollsPins {
            spell_vk: SPELL_VK,
            v16_falcon_pubkey: Some(public_key),
        },
        spending_tx,
        prevouts,
        input,
    }
}

/// A proven Dogecoin P2PKH spend of a Scrolls output created by an ordinary transaction.
pub fn dogecoin_spend() -> Spend {
    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    dogecoin_spend_with(dogecoin_creating_tx(vec![spending(funding)]), &empty_spell())
}

/// A proven commitment-backed Dogecoin P2PKH spend of a Scrolls output created by an ordinary
/// transaction.
pub fn dogecoin_spend_commitment() -> Spend {
    let funding = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);
    dogecoin_spend_commitment_with(dogecoin_creating_tx(vec![spending(funding)]), &empty_spell())
}

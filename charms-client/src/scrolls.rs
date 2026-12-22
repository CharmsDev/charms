//! v16 Scrolls outputs: per-output teeVM keys behind a NUMS-keyed single-leaf Taproot tree.

use crate::NormalizedSpell;
use anyhow::{anyhow, bail, ensure};
use bitcoin::{
    ScriptBuf, Transaction, TxOut, Witness, XOnlyPublicKey,
    hashes::Hash,
    opcodes::all::OP_CHECKSIG,
    script::Builder,
    secp256k1::Secp256k1,
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo},
};
use charms_data::{TxId, UtxoId};
use hex_literal::hex;
use serde::{Deserialize, Serialize};
use serde_with::{Bytes, serde_as};
use sha2::{Digest, Sha256};

/// BIP-341 unspendable internal key.
pub const NUMS_H: [u8; 32] =
    hex!("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");

/// `[sig (64 B), tapscript (34 B), control_block (33 B)]` with their length prefixes and the
/// stack item count.
pub const SCROLLS_WITNESS_WEIGHT_UNITS: u64 = 135;

/// Parse the BIP34 block height from a coinbase `script_sig`: a minimally encoded,
/// non-negative `CScriptNum` that fits in `u32`, pushed with `OP_0`, `OP_1..=OP_16`, or a
/// direct 1..=5 byte push.
pub fn extract_coinbase_height(script_sig: &[u8]) -> anyhow::Result<u32> {
    let (&op, rest) = script_sig
        .split_first()
        .ok_or_else(|| anyhow!("empty coinbase script_sig"))?;
    match op {
        0x00 => Ok(0),
        0x51..=0x60 => Ok((op - 0x50) as u32),
        0x01..=0x05 => {
            let n = op as usize;
            ensure!(rest.len() >= n, "truncated coinbase height push");
            let num = &rest[..n];
            let last = num[n - 1];
            ensure!(last & 0x80 == 0, "negative coinbase height");
            ensure!(
                last != 0 || (n > 1 && num[n - 2] & 0x80 != 0),
                "non-minimal coinbase height"
            );
            let height = num.iter().rev().fold(0u64, |acc, &b| (acc << 8) | b as u64);
            ensure!(height > 16, "non-minimal coinbase height");
            u32::try_from(height).map_err(|_| anyhow!("coinbase height exceeds u32"))
        }
        _ => bail!("coinbase script_sig does not start with a height push"),
    }
}

/// The synthetic input of a coinbase-hosted spell: `height` (LE) in the first 4 TxId bytes
/// and the coinbase `vout`.
pub fn coinbase_utxo_id(height: u32) -> UtxoId {
    let mut txid = [0u8; 32];
    txid[..4].copy_from_slice(&height.to_le_bytes());
    UtxoId(TxId(txid), u32::MAX)
}

/// True when the spell has a single input whose `vout` is `u32::MAX`, the coinbase sentinel.
pub fn is_coinbase_hosted_spell(spell: &NormalizedSpell) -> bool {
    matches!(spell.tx.ins.as_deref(), Some([only]) if only.1 == u32::MAX)
}

/// `SHA-256(first_input.to_bytes() || vout_le)`: the teeVM `public_keys` nonce for Scrolls
/// output `vout` of the transaction whose first input is `first_input`.
pub fn scrolls_signing_nonce(first_input: &UtxoId, vout: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(first_input.to_bytes());
    hasher.update(vout.to_le_bytes());
    hasher.finalize().into()
}

/// [`scrolls_signing_nonce`] of the creating transaction's first input and `vout`. A coinbase
/// creator uses [`coinbase_utxo_id`].
pub fn scrolls_signing_nonce_from_creating_tx(
    creating_tx: &Transaction,
    vout: u32,
) -> anyhow::Result<[u8; 32]> {
    let first = creating_tx
        .input
        .first()
        .ok_or_else(|| anyhow!("creating transaction has no inputs"))?;
    let first_input = match first.previous_output.is_null() {
        false => UtxoId(
            TxId(first.previous_output.txid.to_byte_array()),
            first.previous_output.vout,
        ),
        true => {
            ensure!(
                creating_tx.is_coinbase(),
                "null outpoint in a non-coinbase transaction"
            );
            coinbase_utxo_id(extract_coinbase_height(first.script_sig.as_bytes())?)
        }
    };
    Ok(scrolls_signing_nonce(&first_input, vout))
}

/// `<P> OP_CHECKSIG`, 34 bytes.
pub fn scrolls_tapscript(pubkey: &XOnlyPublicKey) -> ScriptBuf {
    Builder::new()
        .push_x_only_key(pubkey)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// Taproot spend info for a NUMS internal key and the single [`scrolls_tapscript`] leaf of `pubkey`.
pub fn scrolls_taproot_spend_info(pubkey: &XOnlyPublicKey) -> TaprootSpendInfo {
    let internal_key = XOnlyPublicKey::from_slice(&NUMS_H).expect("NUMS_H is a valid x-only key");
    TaprootBuilder::new()
        .add_leaf(0, scrolls_tapscript(pubkey))
        .expect("a single leaf at depth 0")
        .finalize(&Secp256k1::verification_only(), internal_key)
        .unwrap_or_else(|_| unreachable!("a single-leaf tree is complete"))
}

/// P2TR `scriptPubKey` of [`scrolls_taproot_spend_info`].
pub fn scrolls_p2tr_script_pubkey(pubkey: &XOnlyPublicKey) -> ScriptBuf {
    ScriptBuf::new_p2tr_tweaked(scrolls_taproot_spend_info(pubkey).output_key())
}

/// Control block for spending the [`scrolls_tapscript`] leaf of `pubkey`.
pub fn scrolls_control_block(pubkey: &XOnlyPublicKey) -> ControlBlock {
    scrolls_taproot_spend_info(pubkey)
        .control_block(&(scrolls_tapscript(pubkey), LeafVersion::TapScript))
        .expect("the leaf is in the tree")
}

/// BIP-341 default sighash of `spending_tx` input `input_index` for the Scrolls tapscript of `pubkey`.
pub fn scrolls_tapscript_sighash(
    spending_tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
    pubkey: &XOnlyPublicKey,
) -> anyhow::Result<[u8; 32]> {
    let leaf_hash = TapLeafHash::from_script(&scrolls_tapscript(pubkey), LeafVersion::TapScript);
    let sighash = SighashCache::new(spending_tx).taproot_script_spend_signature_hash(
        input_index,
        &Prevouts::All(prevouts),
        leaf_hash,
        TapSighashType::Default,
    )?;
    Ok(sighash.to_byte_array())
}

/// Witness stack `[sig, tapscript, control_block]` that spends a Scrolls output of `pubkey`.
pub fn scrolls_witness(sig: &[u8; 64], pubkey: &XOnlyPublicKey) -> Witness {
    let mut witness = Witness::new();
    witness.push(sig);
    witness.push(scrolls_tapscript(pubkey).as_bytes());
    witness.push(scrolls_control_block(pubkey).serialize());
    witness
}

/// What the Scrolls guest receives to sign one Scrolls input of `spending_tx`.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrollsSpendInput {
    /// Consensus encoding of the spending transaction.
    #[serde_as(as = "Bytes")]
    pub spending_tx: Vec<u8>,
    /// Index of the Scrolls input being spent.
    pub input_index: u32,
    /// Consensus encoding of the transaction that created the Scrolls output.
    #[serde_as(as = "Bytes")]
    pub creating_tx: Vec<u8>,
    /// `(value, script_pubkey)` of every input of `spending_tx`, in order.
    #[serde_as(as = "Vec<(_, Bytes)>")]
    pub prevouts: Vec<(u64, Vec<u8>)>,
    /// X-only Scrolls public key of the output being spent.
    #[serde_as(as = "Bytes")]
    pub scrolls_pubkey: [u8; 32],
    /// Raw CBOR bytes of `(NormalizedSpell, Proof)` when `spending_tx`'s `OP_RETURN` holds a
    /// 32-byte BLAKE3 spell commitment. `None` for inline `OP_RETURN` spells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<Bytes>")]
    pub spell: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, TxIn, Txid, absolute::LockTime,
        consensus::encode::serialize, secp256k1::Keypair, secp256k1::Message, transaction::Version,
    };
    use std::str::FromStr;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../../test-vectors/scrolls-nonces.json")).unwrap()
    }

    fn hex_field(v: &serde_json::Value, key: &str) -> Vec<u8> {
        hex::decode(v[key].as_str().unwrap()).unwrap()
    }

    #[test]
    fn non_coinbase_nonce_vector() {
        let v = &vectors()["non_coinbase"];
        let txid = TxId::from_str(v["prev_txid_display"].as_str().unwrap()).unwrap();
        assert_eq!(txid.0.to_vec(), hex_field(v, "prev_txid_wire"));
        let first_input = UtxoId(txid, v["prev_vout"].as_u64().unwrap() as u32);
        let vout = v["vout"].as_u64().unwrap() as u32;

        let mut preimage = first_input.to_bytes().to_vec();
        preimage.extend(vout.to_le_bytes());
        assert_eq!(preimage, hex_field(v, "preimage"));
        assert_eq!(
            scrolls_signing_nonce(&first_input, vout).to_vec(),
            hex_field(v, "signing_nonce")
        );

        let creating_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_str(v["prev_txid_display"].as_str().unwrap()).unwrap(),
                    vout: first_input.1,
                },
                ..Default::default()
            }],
            output: vec![],
        };
        assert_eq!(
            scrolls_signing_nonce_from_creating_tx(&creating_tx, vout)
                .unwrap()
                .to_vec(),
            hex_field(v, "signing_nonce")
        );
    }

    #[test]
    fn coinbase_nonce_vector() {
        let v = &vectors()["coinbase"];
        let height = v["block_height"].as_u64().unwrap() as u32;
        let vout = v["vout"].as_u64().unwrap() as u32;
        let first_input = coinbase_utxo_id(height);
        assert_eq!(first_input.1 as u64, v["prev_vout"].as_u64().unwrap());

        let mut preimage = first_input.to_bytes().to_vec();
        preimage.extend(vout.to_le_bytes());
        assert_eq!(preimage, hex_field(v, "preimage"));

        let mut script_sig = hex_field(v, "script_sig_height_push");
        script_sig.extend(b"/charms miner/");
        let coinbase = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(script_sig),
                ..Default::default()
            }],
            output: vec![],
        };
        assert_eq!(
            scrolls_signing_nonce_from_creating_tx(&coinbase, vout)
                .unwrap()
                .to_vec(),
            hex_field(v, "signing_nonce")
        );
        assert_eq!(
            scrolls_signing_nonce(&first_input, vout).to_vec(),
            hex_field(v, "signing_nonce")
        );
    }

    #[test]
    fn coinbase_heights() {
        assert_eq!(extract_coinbase_height(&[0x00]).unwrap(), 0);
        assert_eq!(extract_coinbase_height(&[0x51]).unwrap(), 1);
        assert_eq!(extract_coinbase_height(&[0x60, 0xff]).unwrap(), 16);
        assert_eq!(extract_coinbase_height(&[0x01, 17]).unwrap(), 17);
        assert_eq!(extract_coinbase_height(&[0x02, 0x80, 0x00]).unwrap(), 128);
        assert_eq!(extract_coinbase_height(&hex!("0340d10c")).unwrap(), 840_000);
        assert_eq!(
            extract_coinbase_height(&hex!("05ffffffff00")).unwrap(),
            u32::MAX
        );

        for bad in [
            &[][..],
            &[0x03, 0x40, 0xd1][..],
            &[0x01, 0x81][..],
            &[0x02, 0x40, 0x80][..],
            &[0x02, 0x40, 0x00][..],
            &[0x01, 0x00][..],
            &[0x01, 16][..],
            &[0x05, 0x00, 0x00, 0x00, 0x00, 0x01][..],
            &[0x06, 1, 2, 3, 4, 5, 6][..],
            &[0x4c, 0x01, 0x11][..],
            &[0x4f][..],
        ] {
            assert!(extract_coinbase_height(bad).is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn coinbase_hosted_spell_shape() {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![coinbase_utxo_id(840_000)]);
        assert!(is_coinbase_hosted_spell(&spell));
        spell.tx.ins = Some(vec![coinbase_utxo_id(1), coinbase_utxo_id(2)]);
        assert!(!is_coinbase_hosted_spell(&spell));
        spell.tx.ins = Some(vec![UtxoId(TxId([1; 32]), 0)]);
        assert!(!is_coinbase_hosted_spell(&spell));
    }

    #[test]
    fn non_coinbase_null_outpoint_is_rejected() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::from_bytes(hex!("0340d10c").to_vec()),
                    ..Default::default()
                },
                TxIn::default(),
            ],
            output: vec![],
        };
        assert!(scrolls_signing_nonce_from_creating_tx(&tx, 0).is_err());
    }

    #[test]
    fn taproot_shapes() {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_seckey_slice(&secp, &[7u8; 32]).unwrap();
        let (pubkey, _) = keypair.x_only_public_key();
        assert_eq!(scrolls_tapscript(&pubkey).len(), 34);
        assert_eq!(scrolls_control_block(&pubkey).serialize().len(), 33);
        assert_eq!(scrolls_p2tr_script_pubkey(&pubkey).len(), 34);
        assert!(scrolls_p2tr_script_pubkey(&pubkey).is_p2tr());
        let witness = scrolls_witness(&[0u8; 64], &pubkey);
        let weight = 1 + witness.iter().map(|item| 1 + item.len()).sum::<usize>();
        assert_eq!(weight as u64, SCROLLS_WITNESS_WEIGHT_UNITS);
    }

    fn signed_spend(seckey: [u8; 32], sign_with: [u8; 32]) -> (Vec<u8>, Vec<TxOut>) {
        let secp = Secp256k1::new();
        let (pubkey, _) = Keypair::from_seckey_slice(&secp, &seckey)
            .unwrap()
            .x_only_public_key();
        let prevouts = vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()),
            },
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: scrolls_p2tr_script_pubkey(&pubkey),
            },
        ];
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: (0..2u32)
                .map(|vout| TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([3; 32]),
                        vout,
                    },
                    sequence: Sequence::MAX,
                    ..Default::default()
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(59_000),
                script_pubkey: ScriptBuf::new_op_return([1u8; 4]),
            }],
        };
        let sighash = scrolls_tapscript_sighash(&tx, 1, &prevouts, &pubkey).unwrap();
        let signer = Keypair::from_seckey_slice(&secp, &sign_with).unwrap();
        let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash), &signer);
        tx.input[1].witness = scrolls_witness(sig.as_ref(), &pubkey);
        (serialize(&tx), prevouts)
    }

    fn consensus_verify(tx: &[u8], prevouts: &[TxOut]) -> Result<(), bitcoinconsensus::Error> {
        let utxos: Vec<bitcoinconsensus::Utxo> = prevouts
            .iter()
            .map(|o| bitcoinconsensus::Utxo {
                script_pubkey: o.script_pubkey.as_bytes().as_ptr(),
                script_pubkey_len: o.script_pubkey.len() as u32,
                value: o.value.to_sat() as i64,
            })
            .collect();
        bitcoinconsensus::verify_with_flags(
            prevouts[1].script_pubkey.as_bytes(),
            prevouts[1].value.to_sat(),
            tx,
            Some(&utxos),
            1,
            bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT,
        )
    }

    #[test]
    fn script_path_spend_passes_libbitcoinconsensus() {
        let (tx, prevouts) = signed_spend([9u8; 32], [9u8; 32]);
        consensus_verify(&tx, &prevouts).unwrap();
    }

    #[test]
    fn script_path_spend_with_wrong_key_fails_libbitcoinconsensus() {
        let (tx, prevouts) = signed_spend([9u8; 32], [8u8; 32]);
        assert!(consensus_verify(&tx, &prevouts).is_err());
    }

    #[test]
    fn spend_input_round_trips_through_cbor() {
        for spell in [None, Some(vec![0xaa, 0xbb, 0xcc])] {
            let input = ScrollsSpendInput {
                spending_tx: vec![1, 2, 3],
                input_index: 1,
                creating_tx: vec![4, 5],
                prevouts: vec![(10_000, vec![0x51, 0x20])],
                scrolls_pubkey: [7; 32],
                spell,
            };
            let bytes = charms_data::util::write(&input).unwrap();
            assert_eq!(
                charms_data::util::read::<ScrollsSpendInput, _>(bytes.as_slice()).unwrap(),
                input
            );
        }
    }
}

//! v16 Scrolls outputs: per-output teeVM keys behind Taproot (Bitcoin/Litecoin) or P2PKH
//! (Dogecoin).

use crate::NormalizedSpell;
use anyhow::{anyhow, bail, ensure};
use bitcoin::{
    CompressedPublicKey, Script, ScriptBuf, Transaction, TxOut, Witness, XOnlyPublicKey,
    hashes::Hash,
    opcodes::all::OP_CHECKSIG,
    script::{Builder, PushBytesBuf},
    secp256k1::{self, Message, Secp256k1},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo},
};
use charms_data::{TxId, UtxoId};
use hex_literal::hex;
use serde::{Deserialize, Serialize};
use serde_with::{Bytes, serde_as};
use sha2::{Digest, Sha256};
use teevm_core::SignatureScheme;

/// BIP-341 unspendable internal key.
pub const NUMS_H: [u8; 32] =
    hex!("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");

/// `[sig (64 B), tapscript (34 B), control_block (33 B)]` with their length prefixes and the
/// stack item count.
pub const SCROLLS_WITNESS_WEIGHT_UNITS: u64 = 135;

/// Max legacy P2PKH `scriptSig` weight units: low-S DER + `SIGHASH_ALL` (72 B) + 33 B compressed
/// pubkey with push opcodes (`1 + 72 + 1 + 33 = 107 B` at 4 WU/B).
pub const SCROLLS_P2PKH_INPUT_WEIGHT_UNITS: u64 = 107 * 4;

/// A Scrolls output public key, typed by signature scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollsPubkey {
    /// 32-byte x-only BIP-340 Schnorr public key (Bitcoin and Litecoin Taproot).
    Schnorr(XOnlyPublicKey),
    /// 33-byte compressed SEC1 ECDSA public key (Dogecoin P2PKH).
    Ecdsa(CompressedPublicKey),
}

impl ScrollsPubkey {
    /// Signature scheme used by this Scrolls public key.
    pub fn scheme(&self) -> SignatureScheme {
        match self {
            Self::Schnorr(_) => SignatureScheme::Schnorr_Secp256k1,
            Self::Ecdsa(_) => SignatureScheme::Ecdsa_Secp256k1,
        }
    }

    /// Parse a Scrolls public key for `scheme` from raw key bytes.
    pub fn from_bytes(scheme: SignatureScheme, bytes: &[u8]) -> anyhow::Result<Self> {
        match scheme {
            SignatureScheme::Schnorr_Secp256k1 => {
                Ok(Self::Schnorr(XOnlyPublicKey::from_slice(bytes)?))
            }
            SignatureScheme::Ecdsa_Secp256k1 => {
                let expected = teevm_core::public_key_len(scheme);
                ensure!(
                    bytes.len() == expected,
                    "ECDSA Scrolls pubkey must be {expected} compressed SEC1 bytes, got {}",
                    bytes.len()
                );
                Ok(Self::Ecdsa(CompressedPublicKey::from_slice(bytes)?))
            }
            other => bail!("unsupported Scrolls signature scheme: {other}"),
        }
    }

    /// Raw public key bytes (32 bytes for Schnorr, 33 compressed SEC1 bytes for ECDSA).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Schnorr(pk) => pk.serialize().to_vec(),
            Self::Ecdsa(pk) => pk.to_bytes().to_vec(),
        }
    }

    /// Output `scriptPubKey` locking funds to this Scrolls key.
    pub fn script_pubkey(&self) -> ScriptBuf {
        match self {
            Self::Schnorr(pk) => scrolls_p2tr_script_pubkey(pk),
            Self::Ecdsa(pk) => scrolls_p2pkh_script_pubkey(pk),
        }
    }

    /// Spending sighash of `spending_tx` input `input_index` for this Scrolls key.
    pub fn sighash(
        &self,
        spending_tx: &Transaction,
        input_index: usize,
        prevouts: &[TxOut],
    ) -> anyhow::Result<[u8; 32]> {
        match self {
            Self::Schnorr(pk) => scrolls_tapscript_sighash(spending_tx, input_index, prevouts, pk),
            Self::Ecdsa(pk) => {
                scrolls_p2pkh_sighash(spending_tx, input_index, &scrolls_p2pkh_script_pubkey(pk))
            }
        }
    }
}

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

/// Legacy P2PKH `scriptPubKey` (`OP_DUP OP_HASH160 <HASH160(pubkey)> OP_EQUALVERIFY OP_CHECKSIG`)
/// for a compressed ECDSA Scrolls key.
pub fn scrolls_p2pkh_script_pubkey(pubkey: &CompressedPublicKey) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&pubkey.pubkey_hash())
}

/// Legacy `SIGHASH_ALL` digest of `spending_tx` input `input_index` for P2PKH `script_pubkey`.
pub fn scrolls_p2pkh_sighash(
    spending_tx: &Transaction,
    input_index: usize,
    script_pubkey: &Script,
) -> anyhow::Result<[u8; 32]> {
    ensure!(
        script_pubkey.is_p2pkh(),
        "expected a P2PKH scriptPubKey for legacy Scrolls sighash"
    );
    let sighash = SighashCache::new(spending_tx).legacy_signature_hash(
        input_index,
        script_pubkey,
        EcdsaSighashType::All.to_u32(),
    )?;
    Ok(sighash.to_byte_array())
}

fn parse_low_s_ecdsa(sig: &[u8; 64]) -> anyhow::Result<secp256k1::ecdsa::Signature> {
    ensure!(sig[..32] != [0u8; 32], "ECDSA signature has zero r");
    ensure!(sig[32..] != [0u8; 32], "ECDSA signature has zero s");
    let parsed = secp256k1::ecdsa::Signature::from_compact(sig)?;
    let mut normalized = parsed;
    normalized.normalize_s();
    ensure!(normalized == parsed, "ECDSA signature has high-S");
    Ok(parsed)
}

/// Encode a 64-byte compact low-S ECDSA signature as strict BIP-66 DER.
///
/// Rejects zero `r`, zero `s`, out-of-range scalars, and high-S signatures.
pub fn encode_strict_der_ecdsa(sig: &[u8; 64]) -> anyhow::Result<Vec<u8>> {
    Ok(parse_low_s_ecdsa(sig)?.serialize_der().to_vec())
}

/// Verify a 64-byte compact low-S ECDSA signature over `digest`.
///
/// Rejects the zero prehash scalar (`0` or `n`), zero `r`/`s`, and high-S signatures.
pub fn verify_ecdsa_low_s(pubkey: &CompressedPublicKey, digest: &[u8; 32], sig: &[u8; 64]) -> bool {
    if teevm_core::ecdsa_prehash_is_zero(digest) {
        return false;
    }
    let Ok(ecdsa) = parse_low_s_ecdsa(sig) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_ecdsa(&Message::from_digest(*digest), &ecdsa, &pubkey.0)
        .is_ok()
}

/// Legacy P2PKH `scriptSig` (`<strict-DER(sig) || SIGHASH_ALL> <33B compressed pubkey>`) that
/// spends a Dogecoin Scrolls output of `pubkey`.
pub fn scrolls_p2pkh_script_sig(
    sig: &[u8; 64],
    pubkey: &CompressedPublicKey,
) -> anyhow::Result<ScriptBuf> {
    let mut sig_bytes = encode_strict_der_ecdsa(sig)?;
    sig_bytes.push(EcdsaSighashType::All.to_u32() as u8);
    let sig_push = PushBytesBuf::try_from(sig_bytes)?;
    Ok(Builder::new()
        .push_slice(sig_push)
        .push_slice(pubkey.to_bytes())
        .into_script())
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
    /// Scrolls public key of the output being spent (32-byte x-only Schnorr or 33-byte
    /// compressed SEC1 ECDSA).
    #[serde_as(as = "Bytes")]
    pub scrolls_pubkey: Vec<u8>,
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
        #[serde_as]
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct LegacySchnorrScrollsSpendInput {
            #[serde_as(as = "Bytes")]
            spending_tx: Vec<u8>,
            input_index: u32,
            #[serde_as(as = "Bytes")]
            creating_tx: Vec<u8>,
            #[serde_as(as = "Vec<(_, Bytes)>")]
            prevouts: Vec<(u64, Vec<u8>)>,
            #[serde_as(as = "Bytes")]
            scrolls_pubkey: [u8; 32],
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[serde_as(as = "Option<Bytes>")]
            spell: Option<Vec<u8>>,
        }

        let legacy_cbor_without_spell = hex!(
            "a56b7370656e64696e675f7478430102036b696e7075745f696e646578016b6372656174696e675f747842\
             040568707265766f75747381821927104251206e7363726f6c6c735f7075626b6579582007070707070707\
             07070707070707070707070707070707070707070707070707"
        );
        let legacy_cbor_with_spell = hex!(
            "a66b7370656e64696e675f7478430102036b696e7075745f696e646578016b6372656174696e675f747842\
             040568707265766f75747381821927104251206e7363726f6c6c735f7075626b6579582007070707070707\
             07070707070707070707070707070707070707070707070707657370656c6c43aabbcc"
        );

        for (spell, expected_legacy_bytes) in [
            (None, legacy_cbor_without_spell.as_slice()),
            (Some(vec![0xaa, 0xbb, 0xcc]), legacy_cbor_with_spell.as_slice()),
        ] {
            let legacy = LegacySchnorrScrollsSpendInput {
                spending_tx: vec![1, 2, 3],
                input_index: 1,
                creating_tx: vec![4, 5],
                prevouts: vec![(10_000, vec![0x51, 0x20])],
                scrolls_pubkey: [7; 32],
                spell: spell.clone(),
            };
            let legacy_bytes = charms_data::util::write(&legacy).unwrap();
            assert_eq!(legacy_bytes.as_slice(), expected_legacy_bytes);

            let input = ScrollsSpendInput {
                spending_tx: vec![1, 2, 3],
                input_index: 1,
                creating_tx: vec![4, 5],
                prevouts: vec![(10_000, vec![0x51, 0x20])],
                scrolls_pubkey: vec![7u8; 32],
                spell,
            };
            let new_bytes = charms_data::util::write(&input).unwrap();
            assert_eq!(new_bytes, legacy_bytes);
            assert_eq!(
                charms_data::util::read::<ScrollsSpendInput, _>(expected_legacy_bytes).unwrap(),
                input
            );
            assert_eq!(
                charms_data::util::read::<LegacySchnorrScrollsSpendInput, _>(new_bytes.as_slice())
                    .unwrap(),
                legacy
            );
        }

        for spell in [None, Some(vec![0xaa, 0xbb, 0xcc])] {
            let input = ScrollsSpendInput {
                spending_tx: vec![1, 2, 3],
                input_index: 1,
                creating_tx: vec![4, 5],
                prevouts: vec![(10_000, vec![0x51, 0x20])],
                scrolls_pubkey: vec![2u8; 33],
                spell,
            };
            let bytes = charms_data::util::write(&input).unwrap();
            assert_eq!(
                charms_data::util::read::<ScrollsSpendInput, _>(bytes.as_slice()).unwrap(),
                input
            );
        }
    }

    fn ecdsa_keypair(seed: u8) -> (secp256k1::SecretKey, CompressedPublicKey) {
        let secp = Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap();
        let pk = CompressedPublicKey(secp256k1::PublicKey::from_secret_key(&secp, &sk));
        (sk, pk)
    }

    fn push_varint(buf: &mut Vec<u8>, n: usize) {
        assert!(n < 0xfd, "test helper only encodes small varints");
        buf.push(n as u8);
    }

    fn manual_legacy_sighash_all(
        tx: &Transaction,
        input_index: usize,
        script_code: &[u8],
    ) -> [u8; 32] {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&tx.version.0.to_le_bytes());
        push_varint(&mut preimage, tx.input.len());
        for (i, txin) in tx.input.iter().enumerate() {
            preimage.extend_from_slice(&txin.previous_output.txid.to_byte_array());
            preimage.extend_from_slice(&txin.previous_output.vout.to_le_bytes());
            if i == input_index {
                push_varint(&mut preimage, script_code.len());
                preimage.extend_from_slice(script_code);
            } else {
                preimage.push(0x00);
            }
            preimage.extend_from_slice(&txin.sequence.0.to_le_bytes());
        }
        push_varint(&mut preimage, tx.output.len());
        for txout in &tx.output {
            preimage.extend_from_slice(&txout.value.to_sat().to_le_bytes());
            push_varint(&mut preimage, txout.script_pubkey.len());
            preimage.extend_from_slice(txout.script_pubkey.as_bytes());
        }
        preimage.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
        preimage.extend_from_slice(&1u32.to_le_bytes());
        let first = Sha256::digest(&preimage);
        Sha256::digest(first).into()
    }

    fn p2pkh_spending_tx(pubkey: &CompressedPublicKey) -> (Transaction, Vec<TxOut>) {
        let spk = scrolls_p2pkh_script_pubkey(pubkey);
        let prevouts = vec![
            TxOut {
                value: Amount::from_sat(100_000_000),
                script_pubkey: ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::all_zeros()),
            },
            TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: spk,
            },
        ];
        let tx = Transaction {
            version: Version::ONE,
            lock_time: LockTime::ZERO,
            input: (0..2u32)
                .map(|vout| TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([0x44; 32]),
                        vout,
                    },
                    sequence: Sequence::MAX,
                    ..Default::default()
                })
                .collect(),
            output: vec![
                TxOut {
                    value: Amount::from_sat(149_000_000),
                    script_pubkey: ScriptBuf::new_p2pkh(&bitcoin::PubkeyHash::from_byte_array(
                        [0x22; 20],
                    )),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return([0xde, 0xad, 0xbe, 0xef]),
                },
            ],
        };
        (tx, prevouts)
    }

    #[test]
    fn p2pkh_script_pubkey_shape_and_scrolls_pubkey_enum() {
        let (_, ecdsa_pk) = ecdsa_keypair(0x11);
        let spk = scrolls_p2pkh_script_pubkey(&ecdsa_pk);
        assert_eq!(spk.len(), 25);
        assert!(spk.is_p2pkh());
        let bytes = spk.as_bytes();
        assert_eq!(&bytes[..3], &[0x76, 0xa9, 0x14]);
        assert_eq!(&bytes[3..23], ecdsa_pk.pubkey_hash().as_byte_array());
        assert_eq!(&bytes[23..], &[0x88, 0xac]);

        let parsed_ecdsa =
            ScrollsPubkey::from_bytes(SignatureScheme::Ecdsa_Secp256k1, &ecdsa_pk.to_bytes())
                .unwrap();
        assert_eq!(parsed_ecdsa, ScrollsPubkey::Ecdsa(ecdsa_pk));
        assert_eq!(parsed_ecdsa.scheme(), SignatureScheme::Ecdsa_Secp256k1);
        assert_eq!(parsed_ecdsa.to_bytes(), ecdsa_pk.to_bytes().to_vec());
        assert_eq!(parsed_ecdsa.script_pubkey(), spk);

        let uncompressed = ecdsa_pk.0.serialize_uncompressed();
        assert!(
            ScrollsPubkey::from_bytes(SignatureScheme::Ecdsa_Secp256k1, &uncompressed).is_err()
        );
        assert!(ScrollsPubkey::from_bytes(SignatureScheme::Ecdsa_Secp256k1, &[0x02; 32]).is_err());

        let secp = Secp256k1::new();
        let (xonly, _) = Keypair::from_seckey_slice(&secp, &[0x12; 32])
            .unwrap()
            .x_only_public_key();
        let parsed_schnorr =
            ScrollsPubkey::from_bytes(SignatureScheme::Schnorr_Secp256k1, &xonly.serialize())
                .unwrap();
        assert_eq!(parsed_schnorr, ScrollsPubkey::Schnorr(xonly));
        assert_eq!(parsed_schnorr.scheme(), SignatureScheme::Schnorr_Secp256k1);
        assert_eq!(parsed_schnorr.to_bytes(), xonly.serialize().to_vec());
        assert_eq!(
            parsed_schnorr.script_pubkey(),
            scrolls_p2tr_script_pubkey(&xonly)
        );

        assert!(ScrollsPubkey::from_bytes(SignatureScheme::Ed25519, &[1; 32]).is_err());
        assert!(ScrollsPubkey::from_bytes(SignatureScheme::Fn_Dsa_1024_V0_4_0, &[1; 32]).is_err());
    }

    #[test]
    fn p2pkh_legacy_sighash_matches_manual_preimage_and_commits_all_fields() {
        let (_, pk) = ecdsa_keypair(0x21);
        let spk = scrolls_p2pkh_script_pubkey(&pk);
        let (tx, prevouts) = p2pkh_spending_tx(&pk);

        let expected = manual_legacy_sighash_all(&tx, 1, spk.as_bytes());
        let actual = scrolls_p2pkh_sighash(&tx, 1, &spk).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            ScrollsPubkey::Ecdsa(pk).sighash(&tx, 1, &prevouts).unwrap(),
            expected
        );

        let mut mutated_in = tx.clone();
        mutated_in.input[0].previous_output.vout = 9;
        assert_ne!(scrolls_p2pkh_sighash(&mutated_in, 1, &spk).unwrap(), actual);

        let mut mutated_out = tx.clone();
        mutated_out.output[0].value = Amount::from_sat(148_000_000);
        assert_ne!(
            scrolls_p2pkh_sighash(&mutated_out, 1, &spk).unwrap(),
            actual
        );

        let mut mutated_op_return = tx.clone();
        mutated_op_return.output[1].script_pubkey =
            ScriptBuf::new_op_return([0xde, 0xad, 0xbe, 0xee]);
        assert_ne!(
            scrolls_p2pkh_sighash(&mutated_op_return, 1, &spk).unwrap(),
            actual
        );

        assert!(scrolls_p2pkh_sighash(&tx, 2, &spk).is_err());

        let secp = Secp256k1::new();
        let (xonly, _) = Keypair::from_seckey_slice(&secp, &[0x22; 32])
            .unwrap()
            .x_only_public_key();
        assert!(scrolls_p2pkh_sighash(&tx, 1, &scrolls_p2tr_script_pubkey(&xonly)).is_err());
        assert!(
            scrolls_p2pkh_sighash(
                &tx,
                1,
                &ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros())
            )
            .is_err()
        );
        assert!(scrolls_p2pkh_sighash(&tx, 1, &ScriptBuf::new_op_return([0x01])).is_err());
    }

    #[test]
    fn strict_der_encoding_and_low_s_verification_edge_cases() {
        const SECP256K1_ORDER: [u8; 32] =
            hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        const HALF_ORDER: [u8; 32] =
            hex!("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");
        const HALF_ORDER_PLUS_ONE: [u8; 32] =
            hex!("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1");

        let make_sig = |r: [u8; 32], s: [u8; 32]| -> [u8; 64] {
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&r);
            sig[32..].copy_from_slice(&s);
            sig
        };

        let mut high_r = [0x11u8; 32];
        high_r[0] = 0x80;
        let max_low_s_sig = make_sig(high_r, HALF_ORDER);
        let der = encode_strict_der_ecdsa(&max_low_s_sig).unwrap();
        assert_eq!(der[0], 0x30);
        assert_eq!(der[1] as usize, der.len() - 2);
        assert_eq!(der[2], 0x02);
        assert_eq!(der[3], 33);
        assert_eq!(der[4], 0x00);
        assert_eq!(&der[5..37], &high_r);
        assert_eq!(der[37], 0x02);
        assert_eq!(der[38], 32);
        assert_eq!(&der[39..71], &HALF_ORDER);
        assert_eq!(der.len(), 71);

        let (_, pk) = ecdsa_keypair(0x31);
        let max_script_sig = scrolls_p2pkh_script_sig(&max_low_s_sig, &pk).unwrap();
        assert_eq!(max_script_sig.len(), 107);
        assert_eq!(
            (max_script_sig.len() as u64) * 4,
            SCROLLS_P2PKH_INPUT_WEIGHT_UNITS
        );

        let mut leading_zero_r = [0u8; 32];
        leading_zero_r[2] = 0x7f;
        leading_zero_r[31] = 0x01;
        let der = encode_strict_der_ecdsa(&make_sig(leading_zero_r, HALF_ORDER)).unwrap();
        assert_eq!(der[2], 0x02);
        assert_eq!(der[3], 30);
        assert_eq!(der[4], 0x7f);

        let mut leading_zero_high_bit_r = [0u8; 32];
        leading_zero_high_bit_r[2] = 0x80;
        leading_zero_high_bit_r[31] = 0x01;
        let der = encode_strict_der_ecdsa(&make_sig(leading_zero_high_bit_r, HALF_ORDER)).unwrap();
        assert_eq!(der[2], 0x02);
        assert_eq!(der[3], 31);
        assert_eq!(der[4], 0x00);
        assert_eq!(der[5], 0x80);

        for bad in [
            make_sig(high_r, HALF_ORDER_PLUS_ONE),
            make_sig([0u8; 32], HALF_ORDER),
            make_sig(high_r, [0u8; 32]),
            make_sig(SECP256K1_ORDER, HALF_ORDER),
            make_sig([0xff; 32], HALF_ORDER),
            make_sig(high_r, SECP256K1_ORDER),
        ] {
            assert!(encode_strict_der_ecdsa(&bad).is_err());
            assert!(scrolls_p2pkh_script_sig(&bad, &pk).is_err());
            assert!(!verify_ecdsa_low_s(&pk, &[0x55; 32], &bad));
        }

        let secp = Secp256k1::new();
        let (sk, pk) = ecdsa_keypair(0x32);
        let digest = [0x42u8; 32];
        let sig = secp
            .sign_ecdsa(&Message::from_digest(digest), &sk)
            .serialize_compact();
        assert!(verify_ecdsa_low_s(&pk, &digest, &sig));
        assert!(!verify_ecdsa_low_s(&pk, &[0u8; 32], &sig));
        assert!(!verify_ecdsa_low_s(&pk, &SECP256K1_ORDER, &sig));

        let (_, other_pk) = ecdsa_keypair(0x33);
        assert!(!verify_ecdsa_low_s(&other_pk, &digest, &sig));

        let mut high_s = [0u8; 32];
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let diff = (SECP256K1_ORDER[i] as i16) - (sig[32 + i] as i16) - (borrow as i16);
            if diff < 0 {
                high_s[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                high_s[i] = diff as u8;
                borrow = 0;
            }
        }
        let mut malleable = sig;
        malleable[32..].copy_from_slice(&high_s);
        assert!(!verify_ecdsa_low_s(&pk, &digest, &malleable));
        assert!(encode_strict_der_ecdsa(&malleable).is_err());
    }

    fn verify_p2pkh_consensus(
        tx: &Transaction,
        prevouts: &[TxOut],
    ) -> Result<(), bitcoinconsensus::Error> {
        bitcoinconsensus::verify_with_flags(
            prevouts[1].script_pubkey.as_bytes(),
            prevouts[1].value.to_sat(),
            &serialize(tx),
            None,
            1,
            bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT,
        )
    }

    #[test]
    fn p2pkh_spend_passes_and_rejects_tampering_under_libbitcoinconsensus() {
        let secp = Secp256k1::new();
        let (sk, pk) = ecdsa_keypair(0x41);
        let (wrong_sk, _) = ecdsa_keypair(0x42);
        let (mut tx, prevouts) = p2pkh_spending_tx(&pk);

        let sighash = ScrollsPubkey::Ecdsa(pk).sighash(&tx, 1, &prevouts).unwrap();
        let sig = secp
            .sign_ecdsa(&Message::from_digest(sighash), &sk)
            .serialize_compact();
        assert!(verify_ecdsa_low_s(&pk, &sighash, &sig));

        tx.input[1].script_sig = scrolls_p2pkh_script_sig(&sig, &pk).unwrap();
        assert!(tx.input[1].script_sig.len() <= (SCROLLS_P2PKH_INPUT_WEIGHT_UNITS / 4) as usize);
        verify_p2pkh_consensus(&tx, &prevouts).unwrap();

        let mut mutated_out = tx.clone();
        mutated_out.output[0].value = Amount::from_sat(148_999_999);
        assert!(verify_p2pkh_consensus(&mutated_out, &prevouts).is_err());

        let mut mutated_op_return = tx.clone();
        mutated_op_return.output[1].script_pubkey =
            ScriptBuf::new_op_return([0xde, 0xad, 0xbe, 0xee]);
        assert!(verify_p2pkh_consensus(&mutated_op_return, &prevouts).is_err());

        let wrong_sig = secp
            .sign_ecdsa(&Message::from_digest(sighash), &wrong_sk)
            .serialize_compact();
        let mut wrong_tx = tx.clone();
        wrong_tx.input[1].script_sig = scrolls_p2pkh_script_sig(&wrong_sig, &pk).unwrap();
        assert!(verify_p2pkh_consensus(&wrong_tx, &prevouts).is_err());
    }
}

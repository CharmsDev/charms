//! Unified UTXO-chain transaction encoding, `OP_RETURN` spell parsing and BLAKE3 commitment
//! verification, and Falcon-1024 finality certificates for Bitcoin, Litecoin, and Dogecoin.

use crate::{
    NormalizedSpell, Proof, V7, V10, V16,
    finality::{
        FinalityCert, bitcoin_finality_message, dogecoin_finality_message,
        litecoin_finality_message, verify_falcon_finality,
    },
    scrolls::{coinbase_utxo_id, extract_coinbase_height},
    tx::{self, Chain, EnchantedTx, VerificationPins},
};
use anyhow::{anyhow, bail, ensure};
use bitcoin::{
    ScriptBuf, Transaction, TxIn, TxOut,
    consensus::encode::{deserialize_hex, serialize_hex},
    hashes::Hash,
    opcodes::all::{OP_ENDIF, OP_IF, OP_RETURN},
    script::{Instruction, PushBytes},
};
use charms_data::{NativeOutput, TxId, UtxoId, util};
use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};
use std::{fmt::Debug, marker::PhantomData};

serde_with::serde_conv!(
    pub(crate) TransactionHex,
    Transaction,
    |tx: &Transaction| serialize_hex(tx),
    |s: String| deserialize_hex(&s)
);

/// Chain-specific behavior for a Bitcoin-wire-compatible UTXO transaction.
pub trait UtxoChain: Clone + Debug + PartialEq + Eq {
    /// Hosting chain committed in v16 spell proof public values.
    const CHAIN: Chain;

    /// Whether spell extraction falls back to the last input's Taproot witness when no spell
    /// `OP_RETURN` output is present.
    const ALLOW_WITNESS_FALLBACK: bool;

    /// Domain-separated finality message for a transaction included at `block_height`.
    fn finality_message(txid: &[u8; 32], block_height: u64) -> [u8; 32];

    /// Pinned Falcon-1024 finality verification key for this chain.
    fn finality_vkey(pins: &VerificationPins) -> Option<&[u8]>;
}

/// Marker type for Bitcoin transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bitcoin;

impl UtxoChain for Bitcoin {
    const CHAIN: Chain = Chain::Bitcoin;
    const ALLOW_WITNESS_FALLBACK: bool = true;

    fn finality_message(txid: &[u8; 32], block_height: u64) -> [u8; 32] {
        bitcoin_finality_message(txid, block_height)
    }

    fn finality_vkey(pins: &VerificationPins) -> Option<&[u8]> {
        pins.finality_vkeys.bitcoin.as_deref()
    }
}

/// Marker type for Litecoin transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Litecoin;

impl UtxoChain for Litecoin {
    const CHAIN: Chain = Chain::Litecoin;
    const ALLOW_WITNESS_FALLBACK: bool = false;

    fn finality_message(txid: &[u8; 32], block_height: u64) -> [u8; 32] {
        litecoin_finality_message(txid, block_height)
    }

    fn finality_vkey(pins: &VerificationPins) -> Option<&[u8]> {
        pins.finality_vkeys.litecoin.as_deref()
    }
}

/// Marker type for Dogecoin transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dogecoin;

impl UtxoChain for Dogecoin {
    const CHAIN: Chain = Chain::Dogecoin;
    const ALLOW_WITNESS_FALLBACK: bool = false;

    fn finality_message(txid: &[u8; 32], block_height: u64) -> [u8; 32] {
        dogecoin_finality_message(txid, block_height)
    }

    fn finality_vkey(pins: &VerificationPins) -> Option<&[u8]> {
        pins.finality_vkeys.dogecoin.as_deref()
    }
}

/// A UTXO-chain transaction, optionally carrying off-chain spell CBOR bytes (for a 32-byte
/// BLAKE3 `OP_RETURN` commitment) and/or a Falcon-1024 finality certificate.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields, bound = "")]
pub enum UtxoTx<C: UtxoChain> {
    /// Bare UTXO transaction with no attachments.
    Simple(#[serde_as(as = "TransactionHex")] Transaction),
    /// UTXO transaction with optional off-chain spell bytes and/or finality certificate.
    Extended {
        /// The hosting UTXO transaction.
        #[serde_as(as = "TransactionHex")]
        tx: Transaction,
        /// Raw CBOR bytes of `(NormalizedSpell, Proof)` when `OP_RETURN` holds a 32-byte
        /// BLAKE3 hash.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[serde_as(as = "Option<Hex>")]
        spell: Option<Vec<u8>>,
        /// Falcon-1024 finality certificate issued by the chain's finality canister.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finality: Option<FinalityCert>,
        /// Phantom marker tying this transaction to its UTXO chain.
        #[serde(skip)]
        _chain: PhantomData<C>,
    },
}

/// A Bitcoin transaction, optionally with off-chain spell bytes and/or a finality certificate.
pub type BitcoinTx = UtxoTx<Bitcoin>;
/// A Litecoin transaction, optionally with off-chain spell bytes and/or a finality certificate.
pub type LitecoinTx = UtxoTx<Litecoin>;
/// A Dogecoin transaction, optionally with off-chain spell bytes and/or a finality certificate.
pub type DogecoinTx = UtxoTx<Dogecoin>;

impl<C: UtxoChain> UtxoTx<C> {
    /// Wrap a decoded transaction as [`UtxoTx::Simple`].
    pub fn new(tx: Transaction) -> Self {
        Self::Simple(tx)
    }

    /// Decode a consensus-hex transaction as [`UtxoTx::Simple`].
    pub fn from_hex(hex: &str) -> anyhow::Result<Self> {
        Ok(Self::Simple(deserialize_hex(hex)?))
    }

    /// Construct [`UtxoTx::Extended`] with optional off-chain spell CBOR and/or finality
    /// certificate.
    pub fn extended(
        tx: Transaction,
        spell: Option<Vec<u8>>,
        finality: Option<FinalityCert>,
    ) -> Self {
        Self::Extended {
            tx,
            spell,
            finality,
            _chain: PhantomData,
        }
    }

    /// The hosting transaction, ignoring any off-chain attachments.
    pub fn inner(&self) -> &Transaction {
        match self {
            Self::Simple(tx) => tx,
            Self::Extended { tx, .. } => tx,
        }
    }

    /// Attached off-chain spell CBOR bytes, if present.
    pub fn spell_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Simple(_) => None,
            Self::Extended { spell, .. } => spell.as_deref(),
        }
    }

    /// Attached Falcon-1024 finality certificate, if present.
    pub fn finality(&self) -> Option<&FinalityCert> {
        match self {
            Self::Simple(_) => None,
            Self::Extended { finality, .. } => finality.as_ref(),
        }
    }

    /// 32-byte BLAKE3 spell commitment digest from the single spell `OP_RETURN`, if present.
    pub fn spell_commitment(&self) -> Option<[u8; 32]> {
        spell_commitment_hash(self.inner())
    }

    /// Attach off-chain spell CBOR bytes, preserving any existing finality certificate.
    pub fn with_spell(self, spell: Vec<u8>) -> Self {
        match self {
            Self::Simple(tx) => Self::extended(tx, Some(spell), None),
            Self::Extended { tx, finality, .. } => Self::extended(tx, Some(spell), finality),
        }
    }

    /// Attach a Falcon-1024 finality certificate, preserving any existing off-chain spell bytes.
    pub fn with_finality(self, finality: FinalityCert) -> Self {
        match self {
            Self::Simple(tx) => Self::extended(tx, None, Some(finality)),
            Self::Extended { tx, spell, .. } => Self::extended(tx, spell, Some(finality)),
        }
    }

    /// Consensus-encoded raw transaction bytes.
    pub fn consensus_bytes(&self) -> Vec<u8> {
        bitcoin::consensus::encode::serialize(self.inner())
    }

    /// Consensus hex encoding of the hosting transaction.
    pub fn hex(&self) -> String {
        serialize_hex(self.inner())
    }

    /// Decode the spell this transaction carries **without** verifying its proof.
    /// Supports both inline `OP_RETURN`/witness spells and off-chain BLAKE3 commitments.
    pub fn spell_for_display(&self) -> anyhow::Result<NormalizedSpell> {
        let (spell, _proof) = self.parse_spell_and_proof()?;
        committed_spell(self.inner(), spell)
    }

    /// Sum of all output values in `u128` satoshis/koinu without Bitcoin's 21M `MAX_MONEY` cap.
    pub fn total_output_sats(&self) -> anyhow::Result<u128> {
        checked_output_sum(&self.inner().output)
    }

    /// Validate off-chain spell attachment rules before any spell/proof parsing.
    ///
    /// Returns `Ok(Some(bytes))` when the transaction carries a 32-byte BLAKE3 commitment and
    /// `self.spell_bytes()` matches that digest; `Ok(None)` when the transaction does not carry
    /// a 32-byte commitment and `self.spell_bytes()` is `None`; and `Err` on any mismatch or
    /// unexpected attachment so callers such as `virtual_spell_with_pins` fail closed rather than
    /// stripping charms.
    fn validate_spell_attachment(&self) -> anyhow::Result<Option<&[u8]>> {
        if let Some(expected_hash) = self.spell_commitment() {
            let spell_bytes = self.spell_bytes().ok_or_else(|| {
                anyhow!("missing off-chain spell bytes for 32-byte BLAKE3 commitment")
            })?;
            ensure!(
                blake3::hash(spell_bytes).as_bytes() == &expected_hash,
                "off-chain spell BLAKE3 digest does not match OP_RETURN commitment"
            );
            return Ok(Some(spell_bytes));
        }
        ensure!(
            self.spell_bytes().is_none(),
            "unexpected off-chain spell attachment for transaction without a 32-byte commitment OP_RETURN"
        );
        Ok(None)
    }

    pub(crate) fn parse_spell_and_proof(&self) -> anyhow::Result<(NormalizedSpell, Proof)> {
        let offchain_spell = self.validate_spell_attachment()?;
        self.parse_spell_and_proof_validated(offchain_spell, C::ALLOW_WITNESS_FALLBACK)
    }

    /// Decode `(NormalizedSpell, Proof)` strictly from the single spell `OP_RETURN` output
    /// (inline payload or 32-byte BLAKE3 commitment verified against `Extended.spell`), without
    /// falling back to Taproot witness parsing.
    pub fn parse_spell_and_proof_op_return(&self) -> anyhow::Result<(NormalizedSpell, Proof)> {
        let offchain_spell = self.validate_spell_attachment()?;
        self.parse_spell_and_proof_validated(offchain_spell, false)
    }

    /// Extract and verify a spell carried strictly in an `OP_RETURN` output (inline or 32-byte
    /// BLAKE3 commitment with matching `Extended.spell`), rejecting Taproot witness fallback.
    pub fn extract_and_verify_op_return_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let tx = self.inner();
        let (spell, proof) = self.parse_spell_and_proof_op_return()?;
        verify_committed_spell(committed_spell(tx, spell)?, &proof, spell_vk, C::CHAIN, pins)
    }

    fn parse_spell_and_proof_validated(
        &self,
        offchain_spell: Option<&[u8]>,
        allow_witness_fallback: bool,
    ) -> anyhow::Result<(NormalizedSpell, Proof)> {
        if let Some(spell_bytes) = offchain_spell {
            return util::read_exact(spell_bytes)
                .map_err(|e| anyhow!("could not parse spell and proof: {e}"));
        }
        let tx = self.inner();
        let op_returns: Vec<&TxOut> = tx.output.iter().filter(is_spell_op_return).collect();
        match op_returns.as_slice() {
            [] => {
                ensure!(allow_witness_fallback, "expected a spell OP_RETURN output");
                let spell_tx_in = tx
                    .input
                    .last()
                    .ok_or_else(|| anyhow!("transaction does not have inputs"))?;
                parse_spell_and_proof_from_witness(spell_tx_in)
            }
            [only] => {
                let (marker, payload) = op_return_marker_and_payload(only)?;
                ensure!(
                    !(marker == LEGACY_SPELL_MARKER && payload.len() == SPELL_COMMITMENT_LEN),
                    "legacy \"spell\" OP_RETURN marker only supports inline payloads longer than {SPELL_COMMITMENT_LEN} bytes"
                );
                ensure!(
                    payload.len() > SPELL_COMMITMENT_LEN,
                    "spell OP_RETURN payload too short ({} bytes)",
                    payload.len()
                );
                decode_inline_op_return_spell(marker, payload)
            }
            _ => bail!("expected at most one spell OP_RETURN output"),
        }
    }
}

impl<C: UtxoChain> EnchantedTx for UtxoTx<C> {
    fn extract_and_verify_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let tx = self.inner();
        let (spell, proof) = self.parse_spell_and_proof()?;
        verify_committed_spell(committed_spell(tx, spell)?, &proof, spell_vk, C::CHAIN, pins)
    }

    fn virtual_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        _next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let offchain_spell = self.validate_spell_attachment()?;
        let tx = self.inner();
        let verified = match self
            .parse_spell_and_proof_validated(offchain_spell, C::ALLOW_WITNESS_FALLBACK)
        {
            Ok((spell, proof)) => {
                if spell.version == V16 && pins.v16_falcon_pubkey.is_none() {
                    bail!("no v16 Falcon public key is pinned or attested");
                }
                committed_spell(tx, spell).and_then(|committed| {
                    verify_committed_spell(committed, &proof, spell_vk, C::CHAIN, pins)
                })
            }
            Err(err) => Err(err),
        };
        Ok(virtual_spell(tx, verified))
    }

    fn tx_outs_len(&self) -> usize {
        self.inner().output.len()
    }

    fn tx_id(&self) -> TxId {
        TxId(self.inner().compute_txid().to_byte_array())
    }

    fn hex(&self) -> String {
        UtxoTx::hex(self)
    }

    fn spell_ins(&self) -> Vec<UtxoId> {
        raw_spell_ins(self.inner())
    }

    fn all_coin_outs(&self, _spell: &NormalizedSpell) -> anyhow::Result<Vec<NativeOutput>> {
        Ok(native_coin_outputs(&self.inner().output))
    }

    fn proven_final_with_pins(&self, pins: &VerificationPins) -> bool {
        let Some(cert) = self.finality() else {
            return false;
        };
        let txid = self.inner().compute_txid().to_byte_array();
        verify_falcon_finality(
            C::finality_vkey(pins),
            &C::finality_message(&txid, cert.block_height),
            &cert.signature,
        )
    }
}

/// Sum output values in `u128` without Bitcoin's 21M `MAX_MONEY` cap, overflowing `u64`, or
/// panicking.
pub fn checked_output_sum(outputs: &[TxOut]) -> anyhow::Result<u128> {
    outputs.iter().try_fold(0u128, |acc, tx_out| {
        acc.checked_add(u128::from(tx_out.value.to_sat()))
            .ok_or_else(|| anyhow!("output value sum overflow"))
    })
}

/// The verified spell, or an empty spell with the transaction's inputs and coin outputs.
fn virtual_spell(tx: &Transaction, verified: anyhow::Result<NormalizedSpell>) -> NormalizedSpell {
    let mut spell = verified.unwrap_or_else(|_| {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(raw_spell_ins(tx));
        spell
    });
    spell.tx.coins = Some(native_coin_outputs(&tx.output));
    spell
}

fn verify_committed_spell(
    spell: NormalizedSpell,
    proof: &[u8],
    spell_vk: &[u8; 32],
    host_chain: Chain,
    pins: &VerificationPins,
) -> anyhow::Result<NormalizedSpell> {
    let spell_vk = tx::spell_vk(spell.version, spell_vk)?;
    let public_values = tx::to_serialized_pv(spell.version, spell_vk, host_chain, &spell);
    tx::verify_spell_proof(
        proof,
        &public_values,
        spell_vk,
        spell.version,
        pins.v16_falcon_pubkey.as_deref(),
    )?;
    Ok(spell)
}

/// The spell as its proof commits it: inputs and coin outputs filled from `tx`.
fn committed_spell(tx: &Transaction, spell: NormalizedSpell) -> anyhow::Result<NormalizedSpell> {
    ensure!(
        spell.tx.ins.is_none(),
        "spell must inherit inputs from the enchanted tx"
    );
    ensure!(
        spell.tx.outs.len() <= tx.output.len(),
        "spell tx outs mismatch"
    );
    spell_with_committed_ins_and_coins(tx, spell)
}

fn native_coin_outputs(outputs: &[TxOut]) -> Vec<NativeOutput> {
    outputs
        .iter()
        .map(|tx_out| NativeOutput {
            amount: tx_out.value.to_sat(),
            dest: tx_out.script_pubkey.to_bytes(),
            content: None,
        })
        .collect()
}

fn raw_spell_ins(tx: &Transaction) -> Vec<UtxoId> {
    tx.input
        .iter()
        .map(|tx_in| {
            let out_point = tx_in.previous_output;
            UtxoId(TxId(out_point.txid.to_byte_array()), out_point.vout)
        })
        .collect()
}

/// The v16 committed inputs: the raw outpoints, except that a coinbase's null outpoint
/// becomes [`coinbase_utxo_id`] of its BIP34 height.
pub fn spell_ins_for_spell(tx: &Transaction) -> anyhow::Result<Vec<UtxoId>> {
    match tx.is_coinbase() {
        true => Ok(vec![coinbase_utxo_id(extract_coinbase_height(
            tx.input[0].script_sig.as_bytes(),
        )?)]),
        false => Ok(raw_spell_ins(tx)),
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn spell_with_committed_ins_and_coins(
    tx: &Transaction,
    mut spell: NormalizedSpell,
) -> anyhow::Result<NormalizedSpell> {
    let mut tx_ins = match spell.version >= V16 {
        true => spell_ins_for_spell(tx)?,
        false => raw_spell_ins(tx),
    };

    // For V9 and earlier, exclude the last input (funding UTXO)
    if spell.version < V10 {
        tx_ins.pop();
    }

    spell.tx.ins = Some(tx_ins);
    if spell.version > V7 {
        let mut coins = native_coin_outputs(&tx.output);
        coins.truncate(spell.tx.outs.len());
        spell.tx.coins = Some(coins);
    }

    Ok(spell)
}

/// Current `OP_RETURN` push marker for a Charms spell payload (UTF-8 `💎`).
pub const SPELL_MARKER: &[u8] = b"\xf0\x9f\x92\x8e";
/// Legacy `OP_RETURN` and Taproot witness marker for a Charms spell payload (`b"spell"`).
pub const LEGACY_SPELL_MARKER: &[u8] = b"spell";
/// Byte length of a BLAKE3 spell commitment in an `OP_RETURN` payload.
pub const SPELL_COMMITMENT_LEN: usize = 32;

/// Build the 39-byte `OP_RETURN` script committing to `spell_cbor`:
/// `OP_RETURN PUSH4(0xf09f928e) PUSH32(blake3::hash(spell_cbor))`.
pub fn spell_commitment_op_return(spell_cbor: &[u8]) -> ScriptBuf {
    let digest = blake3::hash(spell_cbor);
    ScriptBuf::builder()
        .push_opcode(OP_RETURN)
        .push_slice(<&PushBytes>::try_from(SPELL_MARKER).expect("4-byte marker"))
        .push_slice(digest.as_bytes())
        .into_script()
}

/// Extract the 32-byte BLAKE3 spell commitment digest from `tx` when it contains a single
/// spell `OP_RETURN` carrying [`SPELL_MARKER`] and a canonical 32-byte push payload.
pub fn spell_commitment_hash(tx: &Transaction) -> Option<[u8; 32]> {
    let op_returns: Vec<&TxOut> = tx.output.iter().filter(is_spell_op_return).collect();
    if op_returns.len() != 1 {
        return None;
    }
    let (marker, payload) = op_return_marker_and_payload(op_returns[0]).ok()?;
    if marker != SPELL_MARKER || payload.len() != SPELL_COMMITMENT_LEN {
        return None;
    }
    payload.try_into().ok()
}

/// Check if a transaction output is a spell `OP_RETURN`: `OP_RETURN` followed by a minimal push of
/// either [`SPELL_MARKER`] or [`LEGACY_SPELL_MARKER`].
fn is_spell_op_return(out: &&TxOut) -> bool {
    let mut instructions = out.script_pubkey.instructions_minimal();
    if !matches!(instructions.next(), Some(Ok(Instruction::Op(OP_RETURN)))) {
        return false;
    }
    match instructions.next() {
        Some(Ok(Instruction::PushBytes(push_bytes))) => {
            matches!(push_bytes.as_bytes(), SPELL_MARKER | LEGACY_SPELL_MARKER)
        }
        _ => false,
    }
}

fn op_return_marker_and_payload(out: &TxOut) -> anyhow::Result<(&[u8], &[u8])> {
    let mut instructions = out.script_pubkey.instructions_minimal();
    ensure!(
        matches!(instructions.next(), Some(Ok(Instruction::Op(OP_RETURN)))),
        "expected OP_RETURN"
    );
    let marker = match instructions.next() {
        Some(Ok(Instruction::PushBytes(push_bytes))) => push_bytes.as_bytes(),
        _ => bail!("expected canonical spell marker push in OP_RETURN"),
    };
    let payload = match instructions.next() {
        Some(Ok(Instruction::PushBytes(push_bytes))) => push_bytes.as_bytes(),
        _ => bail!("expected canonical spell data payload in OP_RETURN"),
    };
    ensure!(
        instructions.next().is_none(),
        "unexpected additional data in OP_RETURN"
    );
    Ok((marker, payload))
}

fn decode_inline_op_return_spell(
    marker: &[u8],
    payload: &[u8],
) -> anyhow::Result<(NormalizedSpell, Proof)> {
    // Keep `util::read` for legacy `b"spell"` inline outputs (released v9-v15 compatibility),
    // and enforce `util::read_exact` on the new `SPELL_MARKER` format.
    let decoded = if marker == SPELL_MARKER {
        util::read_exact(payload)
    } else {
        util::read(payload)
    };
    decoded.map_err(|e| anyhow!("could not parse spell and proof: {e}"))
}

#[tracing::instrument(level = "debug", skip_all)]
/// Decode an inline `(NormalizedSpell, Proof)` pair from the single spell `OP_RETURN` output.
///
/// Accepts both [`SPELL_MARKER`] (`💎`) and [`LEGACY_SPELL_MARKER`] (`b"spell"`). Rejects
/// 32-byte BLAKE3 commitments, which require off-chain spell bytes via [`UtxoTx::Extended`].
pub fn parse_spell_and_proof_from_op_return(
    tx: &Transaction,
) -> anyhow::Result<(NormalizedSpell, Proof)> {
    let op_return_outputs: Vec<&TxOut> = tx.output.iter().filter(is_spell_op_return).collect();
    ensure!(
        op_return_outputs.len() == 1,
        "expected exactly one spell OP_RETURN output"
    );

    let (marker, spell_data) = op_return_marker_and_payload(op_return_outputs[0])?;
    ensure!(
        !(marker == SPELL_MARKER && spell_data.len() == SPELL_COMMITMENT_LEN),
        "OP_RETURN carries a 32-byte BLAKE3 commitment; off-chain spell bytes are required"
    );
    ensure!(
        !(marker == LEGACY_SPELL_MARKER && spell_data.len() == SPELL_COMMITMENT_LEN),
        "legacy \"spell\" OP_RETURN marker only supports inline payloads longer than {SPELL_COMMITMENT_LEN} bytes"
    );
    ensure!(
        spell_data.len() > SPELL_COMMITMENT_LEN,
        "spell OP_RETURN payload too short ({} bytes)",
        spell_data.len()
    );

    decode_inline_op_return_spell(marker, spell_data)
}

#[tracing::instrument(level = "debug", skip_all)]
fn parse_spell_and_proof_from_witness(
    spell_tx_in: &TxIn,
) -> anyhow::Result<(NormalizedSpell, Proof)> {
    ensure!(
        spell_tx_in
            .witness
            .taproot_control_block()
            .ok_or(anyhow!("no control block"))?
            .len()
            == 33,
        "the Taproot tree contains more than one leaf: only a single script is supported"
    );

    let leaf_script = spell_tx_in
        .witness
        .taproot_leaf_script()
        .ok_or(anyhow!("no spell data in the last input's witness"))?;

    let mut instructions = leaf_script.script.instructions();

    ensure!(instructions.next() == Some(Ok(Instruction::PushBytes(PushBytes::empty()))));
    ensure!(instructions.next() == Some(Ok(Instruction::Op(OP_IF))));
    let Some(Ok(Instruction::PushBytes(push_bytes))) = instructions.next() else {
        bail!("no spell data")
    };
    if push_bytes.as_bytes() != LEGACY_SPELL_MARKER {
        bail!("no spell marker")
    }

    let mut spell_data = vec![];

    loop {
        match instructions.next() {
            Some(Ok(Instruction::PushBytes(push_bytes))) => {
                spell_data.extend(push_bytes.as_bytes());
            }
            Some(Ok(Instruction::Op(OP_ENDIF))) => {
                break;
            }
            _ => {
                bail!("unexpected opcode")
            }
        }
    }

    let (spell, proof): (NormalizedSpell, Proof) = util::read(spell_data.as_slice())
        .map_err(|e| anyhow!("could not parse spell and proof: {e}"))?;
    Ok((spell, proof))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::tx::test_falcon;
    use bitcoin::{
        Amount, OutPoint, Sequence, Txid, Witness, absolute::LockTime, script::PushBytesBuf,
        transaction::Version,
    };

    /// A transaction whose inline spell `OP_RETURN` carries `(spell, proof)` under `marker`,
    /// with `outs` plain outputs before it.
    pub fn enchanted_tx_with_marker(
        input: Vec<TxIn>,
        outs: usize,
        spell: &NormalizedSpell,
        proof: &[u8],
        marker: &[u8],
    ) -> Transaction {
        let payload = util::write(&(spell, proof.to_vec())).unwrap();
        let mut output: Vec<TxOut> = (0..outs)
            .map(|i| TxOut {
                value: Amount::from_sat(1_000 + i as u64),
                script_pubkey: ScriptBuf::new_op_return([i as u8]),
            })
            .collect();
        let script = ScriptBuf::builder()
            .push_opcode(OP_RETURN)
            .push_slice(<&PushBytes>::try_from(marker).unwrap())
            .push_slice(PushBytesBuf::try_from(payload).unwrap())
            .into_script();
        output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: script,
        });
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        }
    }

    /// A transaction whose inline spell `OP_RETURN` carries `(spell, proof)` under
    /// [`SPELL_MARKER`], with `outs` plain outputs before it.
    pub fn enchanted_tx(
        input: Vec<TxIn>,
        outs: usize,
        spell: &NormalizedSpell,
        proof: &[u8],
    ) -> Transaction {
        enchanted_tx_with_marker(input, outs, spell, proof, SPELL_MARKER)
    }

    /// A transaction whose `OP_RETURN` carries a 39-byte BLAKE3 commitment to `spell_cbor`,
    /// with `outs` plain outputs before it.
    pub fn commitment_tx(input: Vec<TxIn>, outs: usize, spell_cbor: &[u8]) -> Transaction {
        let mut output: Vec<TxOut> = (0..outs)
            .map(|i| TxOut {
                value: Amount::from_sat(1_000 + i as u64),
                script_pubkey: ScriptBuf::new_op_return([i as u8]),
            })
            .collect();
        output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: spell_commitment_op_return(spell_cbor),
        });
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        }
    }

    pub fn spending(txid: [u8; 32], vout: u32) -> TxIn {
        TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array(txid), vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }
    }

    pub fn coinbase_input(script_sig: &[u8]) -> TxIn {
        TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(script_sig.to_vec()),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }
    }

    /// A v16 inline transaction whose spell is proven for `spell_vk` and `host_chain` under the
    /// test Falcon key.
    pub fn proven_v16_tx(
        input: Vec<TxIn>,
        outs: usize,
        spell_vk: &[u8; 32],
        host_chain: Chain,
        carried: &NormalizedSpell,
    ) -> (Transaction, NormalizedSpell) {
        let unsigned = enchanted_tx(input.clone(), outs, carried, &[]);
        let committed = committed_spell(&unsigned, carried.clone()).unwrap();
        let proof = test_falcon::prove(spell_vk, host_chain, &committed);
        (enchanted_tx(input, outs, carried, &proof), committed)
    }

    /// A v16 commitment transaction `(tx, spell_cbor, committed_spell)` proven for `spell_vk`
    /// and `host_chain` under the test Falcon key.
    pub fn proven_v16_commitment_tx(
        input: Vec<TxIn>,
        outs: usize,
        spell_vk: &[u8; 32],
        host_chain: Chain,
        carried: &NormalizedSpell,
    ) -> (Transaction, Vec<u8>, NormalizedSpell) {
        let dummy = commitment_tx(input.clone(), outs, &[]);
        let committed = committed_spell(&dummy, carried.clone()).unwrap();
        let proof = test_falcon::prove(spell_vk, host_chain, &committed);
        let spell_cbor = util::write(&(carried, proof)).unwrap();
        let tx = commitment_tx(input, outs, &spell_cbor);
        (tx, spell_cbor, committed)
    }
}

#[cfg(test)]
mod tests {
    use super::{test_support::*, *};
    use crate::{
        NormalizedCharms,
        attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
        finality::{
            bitcoin_finality_message, dogecoin_finality_message, litecoin_finality_message,
        },
        scrolls::coinbase_utxo_id,
        tx::{Tx, extract_spell_for_display, test_falcon},
    };
    use bitcoin::{Amount, absolute::LockTime, transaction::Version};
    use charms_data::{App, Data};
    use hex_literal::hex;
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use std::collections::BTreeMap;
    use std::str::FromStr;

    const SPELL_VK: [u8; 32] = [0x16; 32];

    fn token_spell(amount: u64) -> NormalizedSpell {
        let app = App::from_str(
            "t/2222222222222222222222222222222222222222222222222222222222222222/\
             3333333333333333333333333333333333333333333333333333333333333333",
        )
        .unwrap();
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(app, Data::empty());
        spell.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&amount))])];
        spell
    }

    fn plain_tx(marker: u8) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![spending([marker; 32], 0)],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    #[test]
    fn inline_op_return_accepts_diamond_and_legacy_spell_markers() {
        let carried = token_spell(5);
        let pins = test_falcon::pins();
        let input = vec![spending([1; 32], 0)];

        for marker in [SPELL_MARKER, LEGACY_SPELL_MARKER] {
            let unsigned = enchanted_tx_with_marker(input.clone(), 1, &carried, &[], marker);
            let committed = committed_spell(&unsigned, carried.clone()).unwrap();
            let btc_proof = test_falcon::prove(&SPELL_VK, Chain::Bitcoin, &committed);
            let btc_tx = enchanted_tx_with_marker(input.clone(), 1, &carried, &btc_proof, marker);

            let (parsed_spell, parsed_proof) =
                parse_spell_and_proof_from_op_return(&btc_tx).unwrap();
            assert_eq!(parsed_spell, carried);
            assert_eq!(parsed_proof, btc_proof);

            let btx = BitcoinTx::Simple(btc_tx.clone());
            assert_eq!(
                btx.extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                    .unwrap(),
                committed
            );
            assert_eq!(
                extract_spell_for_display(&Tx::Bitcoin(btx)).unwrap(),
                committed
            );
            assert!(
                LitecoinTx::Simple(btc_tx.clone())
                    .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                    .is_err()
            );
            assert!(
                DogecoinTx::Simple(btc_tx)
                    .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                    .is_err()
            );

            let ltc_proof = test_falcon::prove(&SPELL_VK, Chain::Litecoin, &committed);
            let ltx = LitecoinTx::Simple(enchanted_tx_with_marker(
                input.clone(),
                1,
                &carried,
                &ltc_proof,
                marker,
            ));
            assert_eq!(
                ltx.extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                    .unwrap(),
                committed
            );

            let doge_proof = test_falcon::prove(&SPELL_VK, Chain::Dogecoin, &committed);
            let dtx = DogecoinTx::Simple(enchanted_tx_with_marker(
                input.clone(),
                1,
                &carried,
                &doge_proof,
                marker,
            ));
            assert_eq!(
                dtx.extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                    .unwrap(),
                committed
            );
        }
    }

    #[test]
    fn commitment_op_return_is_39_bytes_and_verifies_only_on_its_host_chain() {
        let carried = token_spell(77);
        let pins = test_falcon::pins();
        let wrap = |chain: Chain, tx: &Transaction, spell_cbor: &[u8]| match chain {
            Chain::Bitcoin => Tx::Bitcoin(BitcoinTx::extended(
                tx.clone(),
                Some(spell_cbor.to_vec()),
                None,
            )),
            Chain::Litecoin => Tx::Litecoin(LitecoinTx::extended(
                tx.clone(),
                Some(spell_cbor.to_vec()),
                None,
            )),
            Chain::Dogecoin => Tx::Dogecoin(DogecoinTx::extended(
                tx.clone(),
                Some(spell_cbor.to_vec()),
                None,
            )),
            _ => unreachable!(),
        };

        let chains = [Chain::Bitcoin, Chain::Litecoin, Chain::Dogecoin];
        for chain in chains {
            let (tx, spell_cbor, committed) = proven_v16_commitment_tx(
                vec![spending([2; 32], 0)],
                1,
                &SPELL_VK,
                chain,
                &carried,
            );
            let script = spell_commitment_op_return(&spell_cbor);
            assert_eq!(script.len(), 39);
            assert_eq!(tx.output.last().unwrap().script_pubkey, script);

            // Inline-only parser rejects 32-byte commitment cleanly.
            assert!(parse_spell_and_proof_from_op_return(&tx).is_err());

            let wrapped = wrap(chain, &tx, &spell_cbor);
            let verified = wrapped
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .unwrap();
            assert_eq!(verified, committed);
            assert_eq!(extract_spell_for_display(&wrapped).unwrap(), committed);

            let vspell = wrapped
                .virtual_spell_with_pins(&SPELL_VK, &NormalizedSpell::default(), &pins)
                .unwrap();
            assert_eq!(vspell.tx.outs, committed.tx.outs);
            assert_eq!(vspell.tx.coins.unwrap().len(), tx.output.len());

            // The same v16 proof MUST fail verification when wrapped as any other UTXO chain.
            for other_chain in chains.into_iter().filter(|&c| c != chain) {
                let wrong = wrap(other_chain, &tx, &spell_cbor);
                assert!(
                    wrong
                        .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                        .is_err(),
                    "proof for {chain:?} must not verify on {other_chain:?}"
                );
                let wrong_vspell = wrong
                    .virtual_spell_with_pins(&SPELL_VK, &NormalizedSpell::default(), &pins)
                    .unwrap();
                assert!(wrong_vspell.tx.outs.is_empty());
                assert!(wrong_vspell.app_public_inputs.is_empty());
            }
        }
    }

    #[test]
    fn missing_or_mismatched_commitment_spell_fails_extraction_and_virtual_spell() {
        let carried = token_spell(77);
        let (tx, spell_cbor, _) = proven_v16_commitment_tx(
            vec![spending([3; 32], 0)],
            1,
            &SPELL_VK,
            Chain::Bitcoin,
            &carried,
        );
        let pins = test_falcon::pins();
        let next = NormalizedSpell::default();

        // Missing spell on Simple(tx) MUST fail virtual_spell_with_pins (no charm stripping).
        let simple = BitcoinTx::Simple(tx.clone());
        assert!(
            simple
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            simple
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );

        // Missing spell on Extended { spell: None } MUST also fail.
        let extended_none = LitecoinTx::extended(tx.clone(), None, None);
        assert!(
            extended_none
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            extended_none
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );

        // Mismatched BLAKE3 digest MUST fail both extraction and virtual_spell_with_pins.
        let mut wrong_cbor = spell_cbor;
        wrong_cbor[0] ^= 0xff;
        let mismatched = DogecoinTx::extended(tx, Some(wrong_cbor), None);
        assert!(
            mismatched
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            mismatched
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );
    }

    #[test]
    fn ambiguity_guard_rejects_offchain_spell_on_inline_witness_and_plain_txs() {
        let carried = token_spell(5);
        let (inline_tx, _) =
            proven_v16_tx(vec![spending([4; 32], 0)], 1, &SPELL_VK, Chain::Bitcoin, &carried);
        let pins = test_falcon::pins();
        let next = NormalizedSpell::default();

        // Inline OP_RETURN tx with Extended.spell = Some(...) MUST fail both extraction and
        // virtual_spell_with_pins so an attacker cannot trigger the ambiguity guard to strip charms.
        let ambiguous_inline = BitcoinTx::extended(inline_tx, Some(vec![1, 2, 3]), None);
        assert!(
            ambiguous_inline
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            ambiguous_inline
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );

        // Plain tx with Extended.spell = Some(...) MUST fail virtual_spell_with_pins.
        let plain_with_spell = LitecoinTx::extended(plain_tx(5), Some(vec![1, 2, 3]), None);
        assert!(
            plain_with_spell
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            plain_with_spell
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );

        // Witness-hosted pre-v9 tx with Extended.spell = Some(...) MUST fail virtual_spell_with_pins.
        let Tx::Bitcoin(v8_simple) =
            serde_json::from_str::<Tx>(include_str!("../testdata/bitcoin-v8-tx.json")).unwrap()
        else {
            unreachable!()
        };
        let witness_with_spell =
            BitcoinTx::extended(v8_simple.inner().clone(), Some(vec![9, 9, 9]), None);
        assert!(
            witness_with_spell
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            witness_with_spell
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );
    }

    #[test]
    fn witness_fallback_is_enabled_on_bitcoin_and_disabled_on_litecoin_and_dogecoin() {
        let Tx::Bitcoin(v8_btc) =
            serde_json::from_str::<Tx>(include_str!("../testdata/bitcoin-v8-tx.json")).unwrap()
        else {
            unreachable!()
        };
        let raw_tx = v8_btc.inner().clone();
        assert!(v8_btc.spell_for_display().is_ok());

        let ltc = LitecoinTx::Simple(raw_tx.clone());
        assert!(ltc.spell_for_display().is_err());

        let doge = DogecoinTx::Simple(raw_tx);
        assert!(doge.spell_for_display().is_err());
    }

    #[test]
    fn v16_spell_verifies_under_the_pinned_falcon_key() {
        let carried = token_spell(5);
        let (tx, committed) =
            proven_v16_tx(vec![spending([1; 32], 0)], 1, &SPELL_VK, Chain::Bitcoin, &carried);
        let btx = BitcoinTx::Simple(tx);
        let pins = test_falcon::pins();

        let spell = btx
            .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
            .unwrap();
        assert_eq!(spell, committed);
        assert_eq!(spell.tx.ins, Some(vec![UtxoId(TxId([1; 32]), 0)]));

        assert!(btx.extract_and_verify_spell(&SPELL_VK).is_err());
        assert!(
            btx.extract_and_verify_spell_with_pins(&[0x17; 32], &pins)
                .is_err()
        );
        assert_eq!(
            extract_spell_for_display(&Tx::Bitcoin(btx)).unwrap(),
            committed
        );
    }

    #[test]
    fn bad_v16_signature_gives_an_empty_virtual_spell() {
        let carried = token_spell(5);
        let input = vec![spending([1; 32], 0)];
        let good = proven_v16_tx(input.clone(), 1, &SPELL_VK, Chain::Bitcoin, &carried).0;
        let mut proof = test_falcon::prove(&SPELL_VK, Chain::Bitcoin, &carried);
        proof[10] ^= 1;
        let bad = BitcoinTx::Simple(enchanted_tx(input, 1, &carried, &proof));
        let pins = test_falcon::pins();

        assert!(
            bad.extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        let vspell = bad
            .virtual_spell_with_pins(&SPELL_VK, &NormalizedSpell::default(), &pins)
            .unwrap();
        assert!(vspell.tx.outs.is_empty());
        assert!(vspell.app_public_inputs.is_empty());
        assert_eq!(vspell.tx.ins, Some(bad.spell_ins()));
        assert_eq!(vspell.tx.coins.unwrap().len(), good.output.len());

        // Same for a valid BLAKE3 commitment whose preimage fails proof verification.
        let bad_cbor = util::write(&(&carried, proof)).unwrap();
        let bad_commit = BitcoinTx::extended(
            commitment_tx(vec![spending([1; 32], 0)], 1, &bad_cbor),
            Some(bad_cbor),
            None,
        );
        assert!(
            bad_commit
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        let vspell = bad_commit
            .virtual_spell_with_pins(&SPELL_VK, &NormalizedSpell::default(), &pins)
            .unwrap();
        assert!(vspell.tx.outs.is_empty());
        assert!(vspell.app_public_inputs.is_empty());
    }

    #[test]
    fn v16_virtual_spell_fails_closed_when_falcon_pubkey_is_missing() {
        let carried = token_spell(5);
        let input = vec![spending([1; 32], 0)];
        let (inline_tx, _) =
            proven_v16_tx(input.clone(), 1, &SPELL_VK, Chain::Bitcoin, &carried);
        let (commit_tx, spell_cbor, _) =
            proven_v16_commitment_tx(input, 1, &SPELL_VK, Chain::Litecoin, &carried);
        let no_key = VerificationPins::default();
        let next = NormalizedSpell::default();

        let err = BitcoinTx::Simple(inline_tx)
            .virtual_spell_with_pins(&SPELL_VK, &next, &no_key)
            .unwrap_err();
        assert!(
            err.to_string().contains("no v16 Falcon public key"),
            "{err}"
        );

        let err = LitecoinTx::extended(commit_tx, Some(spell_cbor), None)
            .virtual_spell_with_pins(&SPELL_VK, &next, &no_key)
            .unwrap_err();
        assert!(
            err.to_string().contains("no v16 Falcon public key"),
            "{err}"
        );

        // Plain UTXO transactions still yield an empty virtual spell when no v16 key is set.
        let plain_vspell = BitcoinTx::Simple(plain_tx(7))
            .virtual_spell_with_pins(&SPELL_VK, &next, &no_key)
            .unwrap();
        assert!(plain_vspell.tx.outs.is_empty());
    }

    #[test]
    fn coinbase_hosted_spell_commits_the_bip34_input() {
        let carried = token_spell(50);
        let script_sig = hex!("0340d10c0102");
        let (tx, committed) = proven_v16_tx(
            vec![coinbase_input(&script_sig)],
            1,
            &SPELL_VK,
            Chain::Bitcoin,
            &carried,
        );
        assert!(tx.is_coinbase());
        assert_eq!(committed.tx.ins, Some(vec![coinbase_utxo_id(840_000)]));
        assert!(crate::scrolls::is_coinbase_hosted_spell(&committed));

        let btx = BitcoinTx::Simple(tx);
        assert_eq!(
            btx.extract_and_verify_spell_with_pins(&SPELL_VK, &test_falcon::pins())
                .unwrap(),
            committed
        );
        assert_eq!(btx.spell_ins()[0].1, u32::MAX);
        assert_eq!(btx.spell_ins()[0].0, TxId([0; 32]));
    }

    #[test]
    fn coinbase_without_a_bip34_height_has_no_v16_spell() {
        let carried = token_spell(50);
        let tx = enchanted_tx(vec![coinbase_input(&[0x4f])], 1, &carried, &[0; 1280]);
        assert!(spell_ins_for_spell(&tx).is_err());
        assert!(
            BitcoinTx::Simple(tx)
                .extract_and_verify_spell_with_pins(&SPELL_VK, &test_falcon::pins())
                .is_err()
        );
    }

    #[test]
    fn falcon_finality_certificates_verify_with_domain_separation_across_utxo_chains() {
        let mut rng = ChaCha20Rng::seed_from_u64(301);
        let (btc_sk, btc_pk) = keygen_falcon_1024(&mut rng);
        let (ltc_sk, ltc_pk) = keygen_falcon_1024(&mut rng);
        let (doge_sk, doge_pk) = keygen_falcon_1024(&mut rng);

        let tx = plain_tx(9);
        let txid = tx.compute_txid().to_byte_array();
        let height = 900_000;

        let btc_sig = sign_falcon_1024(
            &btc_sk,
            &bitcoin_finality_message(&txid, height),
            &mut rng,
        )
        .unwrap();
        let ltc_sig = sign_falcon_1024(
            &ltc_sk,
            &litecoin_finality_message(&txid, height),
            &mut rng,
        )
        .unwrap();
        let doge_sig = sign_falcon_1024(
            &doge_sk,
            &dogecoin_finality_message(&txid, height),
            &mut rng,
        )
        .unwrap();

        let btc_cert = BitcoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: height,
                signature: btc_sig.clone(),
            }),
        );
        let ltc_cert = LitecoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: height,
                signature: ltc_sig.clone(),
            }),
        );
        let doge_cert = DogecoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: height,
                signature: doge_sig.clone(),
            }),
        );

        // Missing vkey pins fail closed.
        let empty_pins = VerificationPins::default();
        assert!(!btc_cert.proven_final_with_pins(&empty_pins));
        assert!(!ltc_cert.proven_final_with_pins(&empty_pins));
        assert!(!doge_cert.proven_final_with_pins(&empty_pins));

        // Valid pins verify each chain.
        let mut pins = VerificationPins::default();
        pins.finality_vkeys.bitcoin = Some(btc_pk.clone());
        pins.finality_vkeys.litecoin = Some(ltc_pk.clone());
        pins.finality_vkeys.dogecoin = Some(doge_pk.clone());
        assert!(btc_cert.proven_final_with_pins(&pins));
        assert!(ltc_cert.proven_final_with_pins(&pins));
        assert!(doge_cert.proven_final_with_pins(&pins));

        // Wrong height fails.
        let wrong_height = BitcoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: height + 1,
                signature: btc_sig.clone(),
            }),
        );
        assert!(!wrong_height.proven_final_with_pins(&pins));

        // Tampered signature fails.
        let mut bad_sig = doge_sig.clone();
        bad_sig[0] ^= 1;
        let tampered = DogecoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: height,
                signature: bad_sig,
            }),
        );
        assert!(!tampered.proven_final_with_pins(&pins));

        // Domain separation: Bitcoin message signed by Litecoin key does not verify on Litecoin,
        // and same key pinned on another chain rejects cross-chain cert.
        let cross_msg_sig = sign_falcon_1024(
            &ltc_sk,
            &bitcoin_finality_message(&txid, height),
            &mut rng,
        )
        .unwrap();
        let cross_ltc = LitecoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: height,
                signature: cross_msg_sig,
            }),
        );
        assert!(!cross_ltc.proven_final_with_pins(&pins));

        let mut swapped_pins = VerificationPins::default();
        swapped_pins.finality_vkeys.dogecoin = Some(btc_pk);
        let btc_as_doge = DogecoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: height,
                signature: btc_sig,
            }),
        );
        assert!(!btc_as_doge.proven_final_with_pins(&swapped_pins));

        // Beam gate accepts certified Litecoin and Dogecoin sources on a Bitcoin host.
        let host = Tx::Bitcoin(BitcoinTx::Simple(plain_tx(10)));
        for source in [Tx::Litecoin(ltc_cert), Tx::Dogecoin(doge_cert)] {
            let beamed = BTreeMap::from([(0, crate::BeamSource(UtxoId(source.tx_id(), 0), None))]);
            assert!(crate::beaming_txs_have_finality_proofs_with_pins(
                &[host.clone(), source.clone()],
                &beamed,
                &pins,
            ));
            assert!(!crate::beaming_txs_have_finality_proofs_with_pins(
                &[host.clone(), source],
                &beamed,
                &empty_pins,
            ));
        }
    }

    #[test]
    fn dogecoin_large_outputs_exceeding_btc_max_money_and_u64_sum_work_in_u128() {
        // 100 billion DOGE in koinu = 10_000_000_000_000_000_000 (~10^19 > u64::MAX / 2, >> 21M BTC)
        let huge_output_a = 10_000_000_000_000_000_000u64;
        let huge_output_b = 12_000_000_000_000_000_000u64;
        assert!(huge_output_a > Amount::MAX_MONEY.to_sat());
        assert!(huge_output_a.checked_add(huge_output_b).is_none());

        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![spending([0xdd; 32], 0)],
            output: vec![
                TxOut {
                    value: Amount::from_sat(huge_output_a),
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::from_sat(huge_output_b),
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        };

        let raw_hex = serialize_hex(&tx);
        let decoded = DogecoinTx::from_hex(&raw_hex).unwrap();
        assert_eq!(decoded.inner(), &tx);

        let coins = decoded.all_coin_outs(&NormalizedSpell::default()).unwrap();
        assert_eq!(coins.len(), 2);
        assert_eq!(coins[0].amount, huge_output_a);
        assert_eq!(coins[1].amount, huge_output_b);

        let expected = u128::from(huge_output_a) + u128::from(huge_output_b);
        assert_eq!(checked_output_sum(&tx.output).unwrap(), expected);
        assert_eq!(decoded.total_output_sats().unwrap(), expected);
    }

    #[test]
    fn serde_round_trips_and_rejects_legacy_block_proof_shape() {
        let tx = plain_tx(11);
        let cert = FinalityCert {
            block_height: 123_456,
            signature: vec![0xaa; 32],
        };
        let spell = vec![0xbb; 48];

        let variants = [
            BitcoinTx::Simple(tx.clone()),
            BitcoinTx::extended(tx.clone(), None, None),
            BitcoinTx::extended(tx.clone(), Some(spell.clone()), None),
            BitcoinTx::extended(tx.clone(), None, Some(cert.clone())),
            BitcoinTx::extended(tx.clone(), Some(spell.clone()), Some(cert.clone())),
        ];

        for variant in variants {
            let json = serde_json::to_string(&variant).unwrap();
            assert_eq!(serde_json::from_str::<BitcoinTx>(&json).unwrap(), variant);
            let yaml = serde_yaml::to_string(&variant).unwrap();
            assert_eq!(serde_yaml::from_str::<BitcoinTx>(&yaml).unwrap(), variant);
            let cbor = util::write(&variant).unwrap();
            assert_eq!(
                util::read::<BitcoinTx, _>(cbor.as_slice()).unwrap(),
                variant
            );

            let wrapped = Tx::Bitcoin(variant);
            let json = serde_json::to_string(&wrapped).unwrap();
            assert_eq!(serde_json::from_str::<Tx>(&json).unwrap(), wrapped);
            let yaml = serde_yaml::to_string(&wrapped).unwrap();
            assert_eq!(serde_yaml::from_str::<Tx>(&yaml).unwrap(), wrapped);
            let cbor = util::write(&wrapped).unwrap();
            assert_eq!(util::read::<Tx, _>(cbor.as_slice()).unwrap(), wrapped);
        }

        // Litecoin and Dogecoin Extended round-trips through JSON, YAML, CBOR.
        for wrapped in [
            Tx::Litecoin(LitecoinTx::Simple(tx.clone())),
            Tx::Litecoin(LitecoinTx::extended(
                tx.clone(),
                Some(spell.clone()),
                Some(cert.clone()),
            )),
            Tx::Dogecoin(DogecoinTx::Simple(tx.clone())),
            Tx::Dogecoin(DogecoinTx::extended(tx.clone(), Some(spell), Some(cert))),
        ] {
            let json = serde_json::to_string(&wrapped).unwrap();
            assert_eq!(serde_json::from_str::<Tx>(&json).unwrap(), wrapped);
            let yaml = serde_yaml::to_string(&wrapped).unwrap();
            assert_eq!(serde_yaml::from_str::<Tx>(&yaml).unwrap(), wrapped);
            let cbor = util::write(&wrapped).unwrap();
            assert_eq!(util::read::<Tx, _>(cbor.as_slice()).unwrap(), wrapped);
        }

        // Legacy `{tx, proof, headers}` object MUST be rejected in JSON, YAML, and CBOR.
        let legacy_json = serde_json::json!({
            "tx": serialize_hex(&tx),
            "proof": "deadbeef",
            "headers": ["00".repeat(80)],
        });
        assert!(serde_json::from_value::<BitcoinTx>(legacy_json.clone()).is_err());
        assert!(serde_json::from_value::<LitecoinTx>(legacy_json.clone()).is_err());
        assert!(serde_json::from_value::<DogecoinTx>(legacy_json.clone()).is_err());
        assert!(serde_json::from_value::<Tx>(serde_json::json!({ "bitcoin": legacy_json })).is_err());

        let legacy_yaml = format!(
            "!bitcoin {{tx: {}, proof: deadbeef, headers: []}}",
            serialize_hex(&tx)
        );
        assert!(serde_yaml::from_str::<Tx>(&legacy_yaml).is_err());

        let legacy_cbor = util::write(&BTreeMap::from([
            ("tx", ciborium::Value::Text(serialize_hex(&tx))),
            ("proof", ciborium::Value::Text("deadbeef".into())),
            ("headers", ciborium::Value::Array(vec![])),
        ]))
        .unwrap();
        assert!(util::read::<BitcoinTx, _>(legacy_cbor.as_slice()).is_err());
    }

    #[test]
    fn multiple_or_short_spell_op_returns_fail_extraction_and_enforce_attachment_guard() {
        let pins = test_falcon::pins();
        let next = NormalizedSpell::default();

        // Two spell OP_RETURN outputs.
        let dup_script = spell_commitment_op_return(b"a");
        let two_op_returns = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![spending([0xaa; 32], 0)],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: dup_script.clone(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: dup_script,
                },
            ],
        };
        let simple_dup = BitcoinTx::Simple(two_op_returns.clone());
        assert!(
            simple_dup
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            simple_dup
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .unwrap()
                .tx
                .outs
                .is_empty()
        );
        let extended_dup = BitcoinTx::extended(two_op_returns, Some(b"a".to_vec()), None);
        assert!(
            extended_dup
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );

        // Short (< 32 byte) payload after SPELL_MARKER.
        let short_script = ScriptBuf::builder()
            .push_opcode(OP_RETURN)
            .push_slice(<&PushBytes>::try_from(SPELL_MARKER).unwrap())
            .push_slice([0u8; 31])
            .into_script();
        let short_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![spending([0xbb; 32], 0)],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: short_script,
            }],
        };
        assert!(parse_spell_and_proof_from_op_return(&short_tx).is_err());
        let simple_short = DogecoinTx::Simple(short_tx.clone());
        assert!(
            simple_short
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            simple_short
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .unwrap()
                .tx
                .outs
                .is_empty()
        );
        let extended_short = DogecoinTx::extended(short_tx, Some(vec![1; 31]), None);
        assert!(
            extended_short
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );
    }

    #[test]
    fn trailing_bytes_in_offchain_spell_with_matching_commitment_are_rejected() {
        let carried = token_spell(99);
        let (base_tx, mut padded_cbor, _) = proven_v16_commitment_tx(
            vec![spending([0xc1; 32], 0)],
            1,
            &SPELL_VK,
            Chain::Bitcoin,
            &carried,
        );
        padded_cbor.extend_from_slice(&[0xde, 0xad]);

        let mut tx = base_tx;
        tx.output.last_mut().unwrap().script_pubkey = spell_commitment_op_return(&padded_cbor);
        assert_eq!(tx.output.last().unwrap().script_pubkey.len(), 39);

        let pins = test_falcon::pins();
        let wrapped = BitcoinTx::extended(tx, Some(padded_cbor), None);

        let err = wrapped
            .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
            .unwrap_err();
        assert!(
            err.to_string().contains("trailing bytes"),
            "expected trailing bytes error, got: {err}"
        );
        assert!(
            wrapped
                .extract_and_verify_op_return_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(wrapped.spell_for_display().is_err());

        // Legacy `b"spell"` inline outputs preserve v9-v15 compatibility for trailing bytes,
        // while `SPELL_MARKER` inline outputs reject them.
        let mut legacy_tx = wrapped.inner().clone();
        legacy_tx.output.last_mut().unwrap().script_pubkey = ScriptBuf::builder()
            .push_opcode(OP_RETURN)
            .push_slice(<&PushBytes>::try_from(LEGACY_SPELL_MARKER).unwrap())
            .push_slice(<&PushBytes>::try_from(wrapped.spell_bytes().unwrap()).unwrap())
            .into_script();
        assert!(
            BitcoinTx::Simple(legacy_tx.clone())
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_ok()
        );
        assert!(parse_spell_and_proof_from_op_return(&legacy_tx).is_ok());

        let mut diamond_inline_tx = legacy_tx;
        diamond_inline_tx.output.last_mut().unwrap().script_pubkey = ScriptBuf::builder()
            .push_opcode(OP_RETURN)
            .push_slice(<&PushBytes>::try_from(SPELL_MARKER).unwrap())
            .push_slice(<&PushBytes>::try_from(wrapped.spell_bytes().unwrap()).unwrap())
            .into_script();
        assert!(
            BitcoinTx::Simple(diamond_inline_tx.clone())
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(parse_spell_and_proof_from_op_return(&diamond_inline_tx).is_err());
    }

    #[test]
    fn non_minimal_op_return_pushdata_is_rejected() {
        let carried = token_spell(42);
        let (base_tx, spell_cbor, _) = proven_v16_commitment_tx(
            vec![spending([0xc2; 32], 0)],
            1,
            &SPELL_VK,
            Chain::Bitcoin,
            &carried,
        );
        let digest = blake3::hash(&spell_cbor);
        let pins = test_falcon::pins();
        let next = NormalizedSpell::default();

        // Non-minimal marker push: OP_RETURN OP_PUSHDATA1 0x04 <SPELL_MARKER> 0x20 <32-byte digest>.
        let mut non_minimal_marker = vec![OP_RETURN.to_u8(), 0x4c, SPELL_MARKER.len() as u8];
        non_minimal_marker.extend_from_slice(SPELL_MARKER);
        non_minimal_marker.push(SPELL_COMMITMENT_LEN as u8);
        non_minimal_marker.extend_from_slice(digest.as_bytes());
        let mut marker_tx = base_tx.clone();
        marker_tx.output.last_mut().unwrap().script_pubkey =
            ScriptBuf::from_bytes(non_minimal_marker);
        let marker_ext = LitecoinTx::extended(marker_tx.clone(), Some(spell_cbor.clone()), None);
        assert!(
            marker_ext
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            marker_ext
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );
        assert!(parse_spell_and_proof_from_op_return(&marker_tx).is_err());

        // Non-minimal commitment payload push: OP_RETURN 0x04 <SPELL_MARKER> OP_PUSHDATA1 0x20 <digest>.
        let mut non_minimal_payload = vec![OP_RETURN.to_u8(), SPELL_MARKER.len() as u8];
        non_minimal_payload.extend_from_slice(SPELL_MARKER);
        non_minimal_payload.extend_from_slice(&[0x4c, SPELL_COMMITMENT_LEN as u8]);
        non_minimal_payload.extend_from_slice(digest.as_bytes());
        let mut payload_tx = base_tx.clone();
        payload_tx.output.last_mut().unwrap().script_pubkey =
            ScriptBuf::from_bytes(non_minimal_payload);
        let payload_ext = BitcoinTx::extended(payload_tx.clone(), Some(spell_cbor.clone()), None);
        assert!(
            payload_ext
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            payload_ext
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );
        assert!(
            BitcoinTx::Simple(payload_tx.clone())
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(parse_spell_and_proof_from_op_return(&payload_tx).is_err());

        // Non-minimal inline payload push: OP_PUSHDATA4 for a valid inline (NormalizedSpell, Proof)
        // CBOR payload that fits in OP_PUSHDATA2 (< 65,536 bytes).
        let mut non_minimal_inline = vec![OP_RETURN.to_u8(), LEGACY_SPELL_MARKER.len() as u8];
        non_minimal_inline.extend_from_slice(LEGACY_SPELL_MARKER);
        non_minimal_inline.push(0x4e); // OP_PUSHDATA4
        non_minimal_inline.extend_from_slice(&(spell_cbor.len() as u32).to_le_bytes());
        non_minimal_inline.extend_from_slice(&spell_cbor);
        let mut inline_tx = base_tx;
        inline_tx.output.last_mut().unwrap().script_pubkey =
            ScriptBuf::from_bytes(non_minimal_inline);
        let err = parse_spell_and_proof_from_op_return(&inline_tx).unwrap_err();
        assert!(
            err.to_string().contains("expected canonical spell data payload"),
            "expected canonical push error, got: {err}"
        );
        let err = LitecoinTx::Simple(inline_tx)
            .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
            .unwrap_err();
        assert!(
            err.to_string().contains("expected canonical spell data payload"),
            "expected canonical push error, got: {err}"
        );
    }

    #[test]
    fn legacy_spell_marker_rejects_32_byte_commitment_payload() {
        let carried = token_spell(55);
        let (base_tx, spell_cbor, _) = proven_v16_commitment_tx(
            vec![spending([0xc4; 32], 0)],
            1,
            &SPELL_VK,
            Chain::Bitcoin,
            &carried,
        );
        let digest = blake3::hash(&spell_cbor);
        let legacy_32_script = ScriptBuf::builder()
            .push_opcode(OP_RETURN)
            .push_slice(<&PushBytes>::try_from(LEGACY_SPELL_MARKER).unwrap())
            .push_slice(digest.as_bytes())
            .into_script();
        let mut tx = base_tx;
        tx.output.last_mut().unwrap().script_pubkey = legacy_32_script;

        let pins = test_falcon::pins();
        let next = NormalizedSpell::default();

        assert!(parse_spell_and_proof_from_op_return(&tx).is_err());

        let simple = BitcoinTx::Simple(tx.clone());
        assert!(
            simple
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            simple
                .extract_and_verify_op_return_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );

        let extended = BitcoinTx::extended(tx, Some(spell_cbor), None);
        assert!(
            extended
                .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            extended
                .extract_and_verify_op_return_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        assert!(
            extended
                .virtual_spell_with_pins(&SPELL_VK, &next, &pins)
                .is_err()
        );
    }

    #[test]
    fn spell_commitment_hash_and_attachment_helpers_preserve_fields_across_all_utxo_chains() {
        let carried = token_spell(88);
        let (tx, spell_cbor, _) = proven_v16_commitment_tx(
            vec![spending([0xc9; 32], 0)],
            1,
            &SPELL_VK,
            Chain::Bitcoin,
            &carried,
        );
        let expected_hash = *blake3::hash(&spell_cbor).as_bytes();
        assert_eq!(spell_commitment_hash(&tx), Some(expected_hash));

        // Inline and plain txs have no 32-byte commitment hash.
        let (inline_tx, _) = proven_v16_tx(
            vec![spending([0xc8; 32], 0)],
            1,
            &SPELL_VK,
            Chain::Bitcoin,
            &carried,
        );
        assert_eq!(spell_commitment_hash(&inline_tx), None);
        assert_eq!(spell_commitment_hash(&plain_tx(7)), None);

        let cert = FinalityCert {
            block_height: 980_000,
            signature: vec![0xab; 1280],
        };

        for bare in [
            Tx::Bitcoin(BitcoinTx::Simple(tx.clone())),
            Tx::Litecoin(LitecoinTx::Simple(tx.clone())),
            Tx::Dogecoin(DogecoinTx::Simple(tx.clone())),
        ] {
            assert_eq!(bare.utxo_spell_commitment(), Some(expected_hash));
            assert_eq!(bare.utxo_spell_bytes(), None);
            assert_eq!(
                bare.utxo_consensus_bytes().unwrap(),
                bitcoin::consensus::encode::serialize(&tx)
            );

            let with_spell = bare.clone().with_utxo_spell(spell_cbor.clone()).unwrap();
            assert_eq!(with_spell.utxo_spell_bytes(), Some(spell_cbor.as_slice()));

            let with_both = with_spell.with_utxo_finality(cert.clone()).unwrap();
            assert_eq!(with_both.utxo_spell_bytes(), Some(spell_cbor.as_slice()));
            match &with_both {
                Tx::Bitcoin(u) => assert_eq!(u.finality(), Some(&cert)),
                Tx::Litecoin(u) => assert_eq!(u.finality(), Some(&cert)),
                Tx::Dogecoin(u) => assert_eq!(u.finality(), Some(&cert)),
                _ => unreachable!(),
            }

            // Attaching finality first, then spell, also preserves finality.
            let finality_first = bare
                .with_utxo_finality(cert.clone())
                .unwrap()
                .with_utxo_spell(spell_cbor.clone())
                .unwrap();
            assert_eq!(finality_first, with_both);
        }

        // Non-UTXO chains reject UTXO attachment helpers.
        let cardano: Tx = serde_json::from_str(include_str!("../../charms-verifier/test/cardano-tx.json"))
            .unwrap();
        assert_eq!(cardano.utxo_spell_commitment(), None);
        assert_eq!(cardano.utxo_spell_bytes(), None);
        assert!(cardano.utxo_consensus_bytes().is_err());
        assert!(cardano.clone().with_utxo_spell(spell_cbor).is_err());
        assert!(cardano.with_utxo_finality(cert).is_err());
    }
}

//! Bitcoin transaction encoding, spell `OP_RETURN` parsing, and Bitcoin finality certificates.
//!
//! [`crate::bitcoin_tx::LitecoinTx`] lives here because Litecoin reuses the Bitcoin transaction codec.

use crate::{
    NormalizedSpell, Proof, V7, V10, V16,
    finality::{bitcoin_finality_message, verify_ed25519_finality},
    scrolls::{coinbase_utxo_id, extract_coinbase_height},
    tx::{self, EnchantedTx, VerificationPins},
};
use anyhow::{anyhow, bail, ensure};
use bitcoin::{
    CompactTarget, MerkleBlock, Target, Transaction, TxIn, TxOut, Txid,
    block::Header,
    consensus::encode::{deserialize_hex, serialize_hex},
    hashes::Hash,
    opcodes::all::{OP_ENDIF, OP_IF},
    script::{Instruction, PushBytes},
};
use charms_data::{NativeOutput, TxId, UtxoId, util};
use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};

serde_with::serde_conv!(
    pub(crate) TransactionHex,
    Transaction,
    |tx: &Transaction| serialize_hex(tx),
    |s: String| deserialize_hex(&s)
);

serde_with::serde_conv!(
    pub(crate) MerkleBlockHex,
    MerkleBlock,
    |tx: &MerkleBlock| serialize_hex(tx),
    |s: String| deserialize_hex(&s)
);

serde_with::serde_conv!(
    pub(crate) HeaderHex,
    Header,
    |tx: &Header| serialize_hex(tx),
    |s: String| deserialize_hex(&s)
);

/// A Bitcoin transaction, optionally carrying a finality proof or certificate.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BitcoinTx {
    /// Bare Bitcoin transaction with no finality attachment.
    Simple(#[serde_as(as = "TransactionHex")] Transaction),
    /// Proof-of-work finality for the finality canister and legacy metadata. Not accepted by
    /// [`EnchantedTx::proven_final_with_pins`].
    WithBlockProof {
        /// The Bitcoin transaction.
        #[serde_as(as = "TransactionHex")]
        tx: Transaction,

        /// Merkle inclusion proof of `tx` in its block.
        #[serde_as(as = "MerkleBlockHex")]
        proof: MerkleBlock,

        /// Headers after the inclusion block, used to accumulate proof of work.
        #[serde_as(as = "Vec<HeaderHex>")]
        headers: Vec<Header>,
    },
    /// Ed25519 certificate over [`bitcoin_finality_message`] from the Bitcoin finality canister.
    WithFinalityCert {
        /// The Bitcoin transaction.
        #[serde_as(as = "TransactionHex")]
        tx: Transaction,
        /// Height of the block that includes `tx`.
        block_height: u64,
        /// Ed25519 signature of [`bitcoin_finality_message`] for `tx` at `block_height`.
        #[serde_as(as = "Hex")]
        signature: [u8; 64],
    },
}

impl BitcoinTx {
    /// Decode a consensus-hex Bitcoin transaction as [`BitcoinTx::Simple`].
    pub fn from_hex(hex: &str) -> anyhow::Result<Self> {
        let tx = deserialize_hex(hex)?;
        Ok(Self::Simple(tx))
    }

    /// The Bitcoin transaction, ignoring any finality attachment.
    pub fn inner(&self) -> &bitcoin::Transaction {
        match self {
            BitcoinTx::Simple(tx) => tx,
            BitcoinTx::WithBlockProof { tx, .. } => tx,
            BitcoinTx::WithFinalityCert { tx, .. } => tx,
        }
    }

    /// Check the Merkle inclusion and cumulative proof of work of [`BitcoinTx::WithBlockProof`].
    pub fn verify_block_work_finality(&self) -> anyhow::Result<()> {
        match self {
            BitcoinTx::WithBlockProof { tx, proof, headers } => {
                verify_finality_proof(tx, proof, headers)
            }
            _ => bail!("no block proof"),
        }
    }
}

/// A Litecoin transaction. The codec is the Bitcoin transaction codec.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LitecoinTx {
    #[serde_as(as = "TransactionHex")]
    tx: Transaction,
}

impl LitecoinTx {
    /// Wrap a decoded Litecoin transaction.
    pub fn new(tx: Transaction) -> Self {
        Self { tx }
    }

    /// Decode a consensus-hex Litecoin transaction.
    pub fn from_hex(hex: &str) -> anyhow::Result<Self> {
        Ok(Self {
            tx: deserialize_hex(hex)?,
        })
    }

    /// The Litecoin transaction.
    pub fn inner(&self) -> &Transaction {
        &self.tx
    }
}

impl EnchantedTx for BitcoinTx {
    fn extract_and_verify_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let tx = self.inner();
        let (spell, proof) = parse_spell_and_proof(tx)?;
        verify_committed_spell(committed_spell(tx, spell)?, &proof, spell_vk, pins)
    }

    fn virtual_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        _next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        Ok(virtual_spell(
            self.inner(),
            self.extract_and_verify_spell_with_pins(spell_vk, pins),
        ))
    }

    fn tx_outs_len(&self) -> usize {
        self.inner().output.len()
    }

    fn tx_id(&self) -> TxId {
        TxId(self.inner().compute_txid().to_byte_array())
    }

    fn hex(&self) -> String {
        serialize_hex(self.inner())
    }

    fn spell_ins(&self) -> Vec<UtxoId> {
        raw_spell_ins(self.inner())
    }

    fn all_coin_outs(&self, _spell: &NormalizedSpell) -> anyhow::Result<Vec<NativeOutput>> {
        Ok(native_coin_outputs(&self.inner().output))
    }

    fn proven_final_with_pins(&self, pins: &VerificationPins) -> bool {
        match self {
            BitcoinTx::WithFinalityCert {
                tx,
                block_height,
                signature,
            } => verify_ed25519_finality(
                &pins.finality_vkeys.bitcoin,
                &bitcoin_finality_message(&tx.compute_txid().to_byte_array(), *block_height),
                signature,
            ),
            BitcoinTx::Simple(_) | BitcoinTx::WithBlockProof { .. } => false,
        }
    }
}

impl EnchantedTx for LitecoinTx {
    fn extract_and_verify_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let tx = self.inner();
        let (spell, proof) = parse_spell_and_proof_from_op_return(tx)?;
        verify_committed_spell(committed_spell(tx, spell)?, &proof, spell_vk, pins)
    }

    fn virtual_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        _next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        Ok(virtual_spell(
            self.inner(),
            self.extract_and_verify_spell_with_pins(spell_vk, pins),
        ))
    }

    fn tx_outs_len(&self) -> usize {
        self.inner().output.len()
    }

    fn tx_id(&self) -> TxId {
        TxId(self.inner().compute_txid().to_byte_array())
    }

    fn hex(&self) -> String {
        serialize_hex(self.inner())
    }

    fn spell_ins(&self) -> Vec<UtxoId> {
        raw_spell_ins(self.inner())
    }

    fn all_coin_outs(&self, _spell: &NormalizedSpell) -> anyhow::Result<Vec<NativeOutput>> {
        Ok(native_coin_outputs(&self.inner().output))
    }

    fn proven_final_with_pins(&self, _pins: &VerificationPins) -> bool {
        false
    }
}

/// Compact target whose work is the Bitcoin proof-of-work finality threshold, about six
/// mainnet blocks at `0x16507000`.
pub const FINALITY_TARGET_BITS: u32 = 0x16507000; // mainnet finality target bits (~6 blocks)

fn verify_finality_proof(
    tx: &Transaction,
    tx_block_proof: &MerkleBlock,
    headers: &[Header],
) -> anyhow::Result<()> {
    block_has_tx(&tx_block_proof, tx.compute_txid())?;

    let tx_block_header = &tx_block_proof.header;
    let _ = tx_block_header.validate_pow(tx_block_header.target())?;

    let finality_target = Target::from_compact(CompactTarget::from_consensus(FINALITY_TARGET_BITS));
    let total_required_work = finality_target.to_work();

    let (_, cumulative_work) = headers.iter().try_fold(
        (tx_block_header, tx_block_header.work()),
        |(prev_header, prev_work), header| {
            ensure!(header.prev_blockhash == prev_header.block_hash());
            header.validate_pow(header.target())?;
            Ok((header, prev_work + header.work()))
        },
    )?;

    ensure!(cumulative_work >= total_required_work, "insufficient work");

    Ok(())
}

pub(crate) fn block_has_tx(tx_block_proof: &MerkleBlock, txid: Txid) -> anyhow::Result<()> {
    let mut txs = vec![];
    {
        let mut _indexes = vec![];
        tx_block_proof.extract_matches(&mut txs, &mut _indexes)?;
    }
    ensure!(txs.first() == Some(&txid));
    Ok(())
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
    pins: &VerificationPins,
) -> anyhow::Result<NormalizedSpell> {
    let spell_vk = tx::spell_vk(spell.version, spell_vk)?;
    let public_values = tx::to_serialized_pv(spell.version, spell_vk, &spell);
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

/// Decode the spell a Bitcoin or Litecoin transaction carries **without** verifying its proof.
pub(crate) fn spell_for_display(tx: &Transaction) -> anyhow::Result<NormalizedSpell> {
    let (spell, _proof) = parse_spell_and_proof(tx)?;
    committed_spell(tx, spell)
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

/// `OP_RETURN` push that marks a Charms spell payload.
pub const SPELL_MARKER: &[u8] = b"spell";

/// Check if a transaction output is a spell OP_RETURN.
/// Returns true if the output starts with OP_RETURN followed by the "spell" marker.
fn is_spell_op_return(out: &&TxOut) -> bool {
    let script = &out.script_pubkey;
    let mut instructions = script.instructions();

    // First instruction should be OP_RETURN
    if instructions.next().transpose().ok().flatten().is_none() {
        return false;
    }

    // Second instruction should be the "spell" marker
    match instructions.next() {
        Some(Ok(Instruction::PushBytes(push_bytes))) => push_bytes.as_bytes() == SPELL_MARKER,
        _ => false,
    }
}

/// OP_RETURN (protocol v9+), falling back to the Taproot witness of the last input.
pub(crate) fn parse_spell_and_proof(tx: &Transaction) -> anyhow::Result<(NormalizedSpell, Proof)> {
    match parse_spell_and_proof_from_op_return(tx) {
        Ok(result) => Ok(result),
        Err(_) => {
            let Some(spell_tx_in) = tx.input.last() else {
                bail!("transaction does not have inputs")
            };
            parse_spell_and_proof_from_witness(spell_tx_in)
        }
    }
}

#[tracing::instrument(level = "debug", skip_all)]
/// Decode the `(NormalizedSpell, Proof)` pair from the single spell `OP_RETURN` output.
pub fn parse_spell_and_proof_from_op_return(
    tx: &Transaction,
) -> anyhow::Result<(NormalizedSpell, Proof)> {
    // Find spell OP_RETURN output
    let op_return_outputs = tx
        .output
        .iter()
        .filter(is_spell_op_return)
        .collect::<Vec<_>>();
    ensure!(
        op_return_outputs.len() == 1,
        "expected exactly one spell OP_RETURN output"
    );

    let op_return_output = op_return_outputs[0];

    // Extract data from OP_RETURN script (skip OP_RETURN and marker, get payload)
    let mut instructions = op_return_output.script_pubkey.instructions();

    // Skip OP_RETURN
    instructions.next();

    // Skip "spell" marker
    instructions.next();

    // Get the spell data payload
    let spell_data = match instructions.next() {
        Some(Ok(Instruction::PushBytes(push_bytes))) => push_bytes.as_bytes(),
        _ => {
            bail!("expected spell data payload in OP_RETURN");
        }
    };

    // Ensure there are no more instructions
    if instructions.next().is_some() {
        bail!("unexpected additional data in OP_RETURN");
    }

    let (spell, proof): (NormalizedSpell, Proof) =
        util::read(spell_data).map_err(|e| anyhow!("could not parse spell and proof: {}", e))?;
    Ok((spell, proof))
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
    if push_bytes.as_bytes() != b"spell" {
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
        .map_err(|e| anyhow!("could not parse spell and proof: {}", e))?;
    Ok((spell, proof))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use crate::tx::test_falcon;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Witness, absolute::LockTime, script::PushBytesBuf,
        transaction::Version,
    };

    /// A transaction whose spell OP_RETURN carries `(spell, proof)`, with `outs` plain outputs
    /// before it.
    pub fn enchanted_tx(
        input: Vec<TxIn>,
        outs: usize,
        spell: &NormalizedSpell,
        proof: &[u8],
    ) -> Transaction {
        let payload = util::write(&(spell, proof.to_vec())).unwrap();
        let mut output: Vec<TxOut> = (0..outs)
            .map(|i| TxOut {
                value: Amount::from_sat(1_000 + i as u64),
                script_pubkey: ScriptBuf::new_op_return([i as u8]),
            })
            .collect();
        let mut script = ScriptBuf::builder()
            .push_opcode(bitcoin::opcodes::all::OP_RETURN)
            .push_slice(<&PushBytes>::try_from(SPELL_MARKER).unwrap());
        script = script.push_slice(PushBytesBuf::try_from(payload).unwrap());
        output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: script.into_script(),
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

    /// A v16 Bitcoin transaction whose spell is proven for `spell_vk` under the test Falcon
    /// key. `committed` is the spell as the proof commits it.
    pub fn proven_v16_tx(
        input: Vec<TxIn>,
        outs: usize,
        spell_vk: &[u8; 32],
        carried: &NormalizedSpell,
    ) -> (Transaction, NormalizedSpell) {
        let unsigned = enchanted_tx(input.clone(), outs, carried, &[]);
        let committed = committed_spell(&unsigned, carried.clone()).unwrap();
        let proof = test_falcon::prove(spell_vk, &committed);
        (enchanted_tx(input, outs, carried, &proof), committed)
    }
}

#[cfg(test)]
mod tests {
    use super::{test_support::*, *};
    use crate::{
        NormalizedCharms,
        finality::bitcoin_finality_message,
        scrolls::coinbase_utxo_id,
        tx::{Tx, test_falcon},
    };
    use charms_data::{App, Data};
    use ed25519_dalek::{Signer, SigningKey};
    use hex_literal::hex;
    use std::str::FromStr;

    fn compute_finality_target(target_bits: u32) -> CompactTarget {
        let compact = CompactTarget::from_consensus(target_bits);
        let work = Target::from_compact(compact).to_work();
        let required = work + work + work + work + work + work;
        required.to_target().to_compact_lossy()
    }

    const TARGET_BITS: u32 = 0x1701e2a0;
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

    #[test]
    fn test_target_bits() {
        let finality_target_bits = compute_finality_target(TARGET_BITS);
        dbg!(format!("0x{:x}", finality_target_bits));
        assert_eq!(
            FINALITY_TARGET_BITS,
            finality_target_bits.to_consensus() + 1,
        );
    }

    #[test]
    fn claimed_work_without_proof_of_work_is_not_final() {
        use bitcoin::absolute::LockTime;
        use bitcoin::block::Version;
        use bitcoin::hashes::Hash;
        use bitcoin::{
            Amount, Block, BlockHash, OutPoint, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut,
            Witness,
        };

        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let bits = CompactTarget::from_consensus(0x207f_ffff);
        let mut block = Block {
            header: Header {
                version: Version::ONE,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: u32::MAX,
                bits,
                nonce: 0,
            },
            txdata: vec![tx.clone()],
        };
        block.header.merkle_root = block.compute_merkle_root().expect("merkle root");
        let target = block.header.target();
        while block.header.validate_pow(target).is_err() {
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
        let proof = MerkleBlock::from_block_with_predicate(&block, |_| true);
        let fake = Header {
            version: Version::ONE,
            prev_blockhash: block.header.block_hash(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: u32::MAX,
            bits: CompactTarget::from_consensus(FINALITY_TARGET_BITS),
            nonce: 0,
        };
        assert!(fake.validate_pow(fake.target()).is_err());
        let with_proof = BitcoinTx::WithBlockProof {
            tx,
            proof,
            headers: vec![fake],
        };
        let result = with_proof.verify_block_work_finality();
        assert!(result.is_err(), "claimed work must not count: {result:?}");
        assert!(!with_proof.proven_final_with_pins(&VerificationPins::default()));
    }

    #[test]
    fn cumulative_work_test() {
        let finality_target =
            Target::from_compact(CompactTarget::from_consensus(FINALITY_TARGET_BITS));

        let work = Target::from_compact(CompactTarget::from_consensus(TARGET_BITS)).to_work();
        let cumulative_work = work + work + work + work + work + work;

        let required_work = finality_target.to_work();
        assert!(dbg!(cumulative_work) >= dbg!(required_work));
    }

    #[test]
    fn v16_spell_verifies_under_the_pinned_falcon_key() {
        let carried = token_spell(5);
        let (tx, committed) = proven_v16_tx(vec![spending([1; 32], 0)], 1, &SPELL_VK, &carried);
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
            crate::tx::extract_spell_for_display(&Tx::Bitcoin(btx)).unwrap(),
            committed
        );
    }

    #[test]
    fn bad_v16_signature_gives_an_empty_virtual_spell() {
        let carried = token_spell(5);
        let input = vec![spending([1; 32], 0)];
        let good = proven_v16_tx(input.clone(), 1, &SPELL_VK, &carried).0;
        let mut proof = test_falcon::prove(&SPELL_VK, &carried);
        proof[10] ^= 1;
        let bad = BitcoinTx::Simple(enchanted_tx(input, 1, &carried, &proof));
        let pins = test_falcon::pins();

        assert!(
            bad.extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                .is_err()
        );
        let virtual_spell = bad
            .virtual_spell_with_pins(&SPELL_VK, &NormalizedSpell::default(), &pins)
            .unwrap();
        assert!(virtual_spell.tx.outs.is_empty());
        assert!(virtual_spell.app_public_inputs.is_empty());
        assert_eq!(virtual_spell.tx.ins, Some(bad.spell_ins()));
        assert_eq!(virtual_spell.tx.coins.unwrap().len(), good.output.len());
    }

    #[test]
    fn coinbase_hosted_spell_commits_the_bip34_input() {
        let carried = token_spell(50);
        let script_sig = hex!("0340d10c0102");
        let (tx, committed) =
            proven_v16_tx(vec![coinbase_input(&script_sig)], 1, &SPELL_VK, &carried);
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
    fn finality_certificate_is_checked_against_the_pinned_canister_key() {
        let tx = enchanted_tx(vec![spending([1; 32], 0)], 1, &token_spell(1), &[]);
        let key = SigningKey::from_bytes(&[3; 32]);
        let message = bitcoin_finality_message(&tx.compute_txid().to_byte_array(), 900_000);
        let cert = BitcoinTx::WithFinalityCert {
            tx: tx.clone(),
            block_height: 900_000,
            signature: key.sign(&message).to_bytes(),
        };
        let mut pins = VerificationPins::default();
        assert!(!cert.proven_final_with_pins(&pins));
        pins.finality_vkeys.bitcoin = key.verifying_key().to_bytes();
        assert!(cert.proven_final_with_pins(&pins));

        let BitcoinTx::WithFinalityCert { signature, .. } = cert.clone() else {
            unreachable!()
        };
        let wrong_height = BitcoinTx::WithFinalityCert {
            tx: tx.clone(),
            block_height: 900_001,
            signature,
        };
        assert!(!wrong_height.proven_final_with_pins(&pins));
        pins.finality_vkeys.litecoin = pins.finality_vkeys.bitcoin;
        pins.finality_vkeys.bitcoin = [0; 32];
        assert!(!cert.proven_final_with_pins(&pins));
    }

    #[test]
    fn finality_certificate_round_trips_through_json_and_cbor() {
        let tx = enchanted_tx(vec![spending([1; 32], 0)], 1, &token_spell(1), &[]);
        let cert = Tx::Bitcoin(BitcoinTx::WithFinalityCert {
            tx,
            block_height: 7,
            signature: [9; 64],
        });
        let json = serde_json::to_string(&cert).unwrap();
        assert_eq!(serde_json::from_str::<Tx>(&json).unwrap(), cert);
        let cbor = util::write(&cert).unwrap();
        assert_eq!(util::read::<Tx, _>(cbor.as_slice()).unwrap(), cert);
    }
}

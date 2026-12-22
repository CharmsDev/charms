//! Bitcoin, Litecoin, and Dogecoin spell transactions: coin outputs, the spell `OP_RETURN`, and change.

use crate::spell::prove::clear_inputs_and_coins;
use anyhow::{Context, anyhow, bail, ensure};
use bitcoin::consensus::encode::serialize;
use bitcoin::{
    self, Amount, FeeRate, Network, OutPoint, PubkeyHash, Script, ScriptBuf, ScriptHash, Sequence,
    Transaction, TxIn, TxOut, Txid, Weight, Witness, WitnessProgram, WitnessVersion,
    absolute::LockTime, hashes::Hash, opcodes::all::OP_RETURN, script::Builder,
    script::PushBytesBuf, transaction::Version,
};
use charms_client::{
    NormalizedSpell, NormalizedTransaction,
    attestation::FALCON_1024_SIG_LEN,
    bitcoin_tx::{
        BitcoinTx, DogecoinTx, LitecoinTx, SPELL_MARKER, checked_output_sum,
        spell_commitment_op_return,
    },
    scrolls::{
        SCROLLS_P2PKH_INPUT_WEIGHT_UNITS, SCROLLS_WITNESS_WEIGHT_UNITS, is_coinbase_hosted_spell,
    },
    tx::{Chain, Tx},
};
use charms_data::{TxId, UtxoId, util};
use std::{collections::BTreeMap, str::FromStr};

pub(crate) const DUST_LIMIT: Amount = Amount::from_sat(300);
pub(crate) const DOGECOIN_DUST_LIMIT: Amount = Amount::from_sat(1_000_000);

/// Witness of a Taproot key-path spend by the user's wallet.
pub const KEY_PATH_WITNESS_WEIGHT_UNITS: u64 = 65;
/// Legacy P2PKH `script_sig` (~107 bytes) at 4 weight units per byte.
pub const LEGACY_P2PKH_INPUT_WEIGHT_UNITS: u64 = 107 * 4;
pub(crate) const CHANGE_OUTPUT_WEIGHT_UNITS: u64 = 172;

const LTC_MAIN_PUBKEY_VERSION: u8 = 48;
const LTC_MAIN_SCRIPT_VERSIONS: [u8; 2] = [5, 50];
const LTC_TEST_PUBKEY_VERSION: u8 = 111;
const LTC_TEST_SCRIPT_VERSIONS: [u8; 2] = [196, 58];

const DOGE_MAIN_PUBKEY_VERSION: u8 = 30;
const DOGE_MAIN_SCRIPT_VERSION: u8 = 22;
const DOGE_TEST_PUBKEY_VERSION: u8 = 113;
const DOGE_TEST_SCRIPT_VERSION: u8 = 196;
const DOGE_REGTEST_PUBKEY_VERSION: u8 = 111;
const DOGE_REGTEST_SCRIPT_VERSION: u8 = 196;

const LITECOIN_DUST_RELAY_TX_FEE: u64 = 30_000;
const LITECOIN_WITNESS_INPUT_SIZE: u64 = 32 + 4 + 1 + (107 / 4) + 4;
const LITECOIN_LEGACY_INPUT_SIZE: u64 = 32 + 4 + 1 + 107 + 4;

struct LitecoinChainParams {
    fee_key: &'static str,
    hrp: &'static str,
    pubkey_version: u8,
    script_versions: &'static [u8],
}

const LITECOIN_CHAINS: [LitecoinChainParams; 3] = [
    LitecoinChainParams {
        fee_key: "main",
        hrp: "ltc",
        pubkey_version: LTC_MAIN_PUBKEY_VERSION,
        script_versions: &LTC_MAIN_SCRIPT_VERSIONS,
    },
    LitecoinChainParams {
        fee_key: "test",
        hrp: "tltc",
        pubkey_version: LTC_TEST_PUBKEY_VERSION,
        script_versions: &LTC_TEST_SCRIPT_VERSIONS,
    },
    LitecoinChainParams {
        fee_key: "regtest",
        hrp: "rltc",
        pubkey_version: LTC_TEST_PUBKEY_VERSION,
        script_versions: &LTC_TEST_SCRIPT_VERSIONS,
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
/// A decoded Litecoin address.
pub struct LitecoinAddress {
    /// Script pubkey of the address.
    pub script_pubkey: ScriptBuf,
    /// Networks this address encoding is valid on.
    pub networks: Vec<&'static str>,
}

/// Decode a Litecoin address to its script pubkey.
pub fn decode_litecoin_address(address: &str) -> anyhow::Result<LitecoinAddress> {
    if let Ok((hrp, version, program)) = bech32::segwit::decode(address) {
        return litecoin_witness_address(hrp, version, program);
    }
    litecoin_base58_address(address)
}

fn litecoin_witness_address(
    hrp: bech32::Hrp,
    version: bech32::Fe32,
    program: Vec<u8>,
) -> anyhow::Result<LitecoinAddress> {
    let networks: Vec<&'static str> = LITECOIN_CHAINS
        .iter()
        .filter(|chain| hrp == bech32::Hrp::parse(chain.hrp).expect("litecoin hrp"))
        .map(|chain| chain.fee_key)
        .collect();
    if networks.is_empty() {
        bail!("invalid Litecoin address");
    }
    let version = WitnessVersion::try_from(version.to_u8())?;
    let program = WitnessProgram::new(version, &program)?;
    Ok(LitecoinAddress {
        script_pubkey: ScriptBuf::new_witness_program(&program),
        networks,
    })
}

fn litecoin_base58_address(address: &str) -> anyhow::Result<LitecoinAddress> {
    let payload =
        base58ck::decode_check(address).map_err(|_| anyhow!("invalid Litecoin address"))?;
    if payload.len() != 21 {
        bail!("invalid Litecoin address");
    }
    let (version, hash) = payload.split_first().expect("length checked");
    let hash: [u8; 20] = hash.try_into().expect("length checked");
    let mut script_pubkey = None;
    let mut networks = Vec::new();
    for chain in &LITECOIN_CHAINS {
        if *version == chain.pubkey_version {
            script_pubkey = Some(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(hash)));
            networks.push(chain.fee_key);
        } else if chain.script_versions.contains(version) {
            script_pubkey = Some(ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(hash)));
            networks.push(chain.fee_key);
        }
    }
    let Some(script_pubkey) = script_pubkey else {
        bail!("invalid Litecoin address");
    };
    Ok(LitecoinAddress {
        script_pubkey,
        networks,
    })
}

/// The one Litecoin network an address selects. Base58 test and regtest addresses share a
/// prefix and select `test`.
pub(crate) fn litecoin_fee_key<'a>(networks: &'a [&'a str]) -> anyhow::Result<&'a str> {
    if let [fee_key] = networks {
        return Ok(*fee_key);
    }
    if networks.len() == 2 && networks.contains(&"test") && networks.contains(&"regtest") {
        return Ok("test");
    }
    bail!("litecoin change address does not select one network");
}

pub(crate) fn ensure_litecoin_coin_dust(spell: &NormalizedSpell) -> anyhow::Result<()> {
    let coins = spell
        .tx
        .coins
        .as_ref()
        .ok_or_else(|| anyhow!("coins must be present"))?;
    let scrolls = spell.tx.scrolls.clone().unwrap_or_default();
    for (i, coin) in coins.iter().enumerate() {
        if scrolls.contains(&(i as u32)) && coin.dest.is_empty() {
            continue;
        }
        let dust = litecoin_dust(Script::from_bytes(&coin.dest)).to_sat();
        if coin.amount < dust {
            bail!(
                "coins[{i}].amount {} is below the Litecoin dust limit {dust}",
                coin.amount
            );
        }
    }
    Ok(())
}

pub(crate) fn litecoin_dust(script: &Script) -> Amount {
    if script.is_op_return() {
        return Amount::ZERO;
    }
    let output_size = serialize(&TxOut {
        value: Amount::ZERO,
        script_pubkey: script.to_owned(),
    })
    .len() as u64;
    let input_size = if script.is_witness_program() {
        LITECOIN_WITNESS_INPUT_SIZE
    } else {
        LITECOIN_LEGACY_INPUT_SIZE
    };
    Amount::from_sat((output_size + input_size) * LITECOIN_DUST_RELAY_TX_FEE / 1000)
}

pub(crate) fn litecoin_output_script_ok(script: &Script) -> bool {
    if script.is_p2pkh() || script.is_p2sh() {
        return true;
    }
    let Some(version) = script.witness_version() else {
        return false;
    };
    WitnessProgram::new(version, &script.as_bytes()[2..]).is_ok()
}

struct DogecoinChainParams {
    fee_key: &'static str,
    pubkey_version: u8,
    script_version: u8,
}

const DOGECOIN_CHAINS: [DogecoinChainParams; 3] = [
    DogecoinChainParams {
        fee_key: "main",
        pubkey_version: DOGE_MAIN_PUBKEY_VERSION,
        script_version: DOGE_MAIN_SCRIPT_VERSION,
    },
    DogecoinChainParams {
        fee_key: "test",
        pubkey_version: DOGE_TEST_PUBKEY_VERSION,
        script_version: DOGE_TEST_SCRIPT_VERSION,
    },
    DogecoinChainParams {
        fee_key: "regtest",
        pubkey_version: DOGE_REGTEST_PUBKEY_VERSION,
        script_version: DOGE_REGTEST_SCRIPT_VERSION,
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
/// A decoded Dogecoin address.
pub struct DogecoinAddress {
    /// Script pubkey of the address.
    pub script_pubkey: ScriptBuf,
    /// Networks this address encoding is valid on.
    pub networks: Vec<&'static str>,
}

/// Decode a Dogecoin Base58Check address to its script pubkey.
pub fn decode_dogecoin_address(address: &str) -> anyhow::Result<DogecoinAddress> {
    let payload =
        base58ck::decode_check(address).map_err(|_| anyhow!("invalid Dogecoin address"))?;
    if payload.len() != 21 {
        bail!("invalid Dogecoin address");
    }
    let (version, hash) = payload.split_first().expect("length checked");
    let hash: [u8; 20] = hash.try_into().expect("length checked");
    let mut script_pubkey = None;
    let mut networks = Vec::new();
    for chain in &DOGECOIN_CHAINS {
        if *version == chain.pubkey_version {
            script_pubkey = Some(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(hash)));
            networks.push(chain.fee_key);
        } else if *version == chain.script_version {
            script_pubkey = Some(ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(hash)));
            networks.push(chain.fee_key);
        }
    }
    let Some(script_pubkey) = script_pubkey else {
        bail!("invalid Dogecoin address");
    };
    Ok(DogecoinAddress {
        script_pubkey,
        networks,
    })
}

pub(crate) fn dogecoin_output_script_ok(script: &Script) -> bool {
    script.is_p2pkh() || script.is_p2sh()
}

pub(crate) fn ensure_dogecoin_coin_dust(spell: &NormalizedSpell) -> anyhow::Result<()> {
    let coins = spell
        .tx
        .coins
        .as_ref()
        .ok_or_else(|| anyhow!("coins must be present"))?;
    let dust = DOGECOIN_DUST_LIMIT.to_sat();
    for (i, coin) in coins.iter().enumerate() {
        if coin.amount < dust {
            bail!(
                "coins[{i}].amount {} is below the Dogecoin dust limit {dust}",
                coin.amount
            );
        }
    }
    Ok(())
}

pub(crate) fn prevout(prev: &Tx, vout: u32) -> Option<&TxOut> {
    let outputs = match prev {
        Tx::Bitcoin(tx) => &tx.inner().output,
        Tx::Litecoin(tx) => &tx.inner().output,
        Tx::Dogecoin(tx) => &tx.inner().output,
        Tx::Cardano(_) | Tx::Ethereum(_) => return None,
    };
    outputs.get(vout as usize)
}

pub(crate) fn prevout_amount(prev: &Tx, vout: u32) -> Option<Amount> {
    prevout(prev, vout).map(|output| output.value)
}

/// The change `scriptPubKey` for `change_address` on `chain` and the smallest change output
/// worth adding.
pub(crate) fn change_script(
    chain: Chain,
    change_address: &str,
) -> anyhow::Result<(ScriptBuf, Amount)> {
    match chain {
        Chain::Bitcoin => {
            let address = bitcoin::Address::from_str(change_address)?;
            let network = bitcoin_network(&address)
                .ok_or_else(|| anyhow!("Unsupported network of change address: {address:?}"))?;
            Ok((
                address.require_network(network)?.script_pubkey(),
                DUST_LIMIT,
            ))
        }
        Chain::Litecoin => {
            let decoded = decode_litecoin_address(change_address)?;
            litecoin_fee_key(&decoded.networks).map_err(|_| {
                anyhow!("Unsupported network of change address: {change_address:?}")
            })?;
            let dust = litecoin_dust(&decoded.script_pubkey);
            Ok((decoded.script_pubkey, dust))
        }
        Chain::Dogecoin => {
            let decoded = decode_dogecoin_address(change_address)?;
            Ok((decoded.script_pubkey, DOGECOIN_DUST_LIMIT))
        }
        Chain::Cardano | Chain::Ethereum => bail!("unsupported chain"),
    }
}

pub(crate) fn bitcoin_network(
    address: &bitcoin::Address<bitcoin::address::NetworkUnchecked>,
) -> Option<Network> {
    [Network::Bitcoin, Network::Testnet4, Network::Regtest]
        .into_iter()
        .find(|&network| address.is_valid_for_network(network))
}

/// `OP_RETURN 💎 <spell_data>`.
pub fn spell_op_return(spell_data: &[u8]) -> anyhow::Result<ScriptBuf> {
    let spell_marker = PushBytesBuf::try_from(SPELL_MARKER.to_vec())
        .map_err(|_| anyhow!("failed to create spell marker"))?;
    let spell_payload = PushBytesBuf::try_from(spell_data.to_vec())
        .map_err(|_| anyhow!("spell data too large for OP_RETURN"))?;
    Ok(Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(&spell_marker)
        .push_slice(&spell_payload)
        .into_script())
}

/// Placeholder CBOR `(NormalizedSpell, Proof)` payload with a Falcon-1024-sized proof.
/// [`make_transaction`] commits to `spell_data` with a fixed 39-byte BLAKE3 `OP_RETURN`, so fee
/// sizing is independent of the payload length.
pub fn estimated_spell_data(spell: &NormalizedSpell) -> anyhow::Result<Vec<u8>> {
    let proof = vec![0xff; FALCON_1024_SIG_LEN];
    Ok(util::write(&(
        clear_inputs_and_coins(spell.clone()),
        proof,
    ))?)
}

/// Appends the 39-byte BLAKE3 spell commitment `OP_RETURN` and, when at least `change_dust`, the
/// change output. The fee covers `scrolls_inputs` Scrolls witnesses on Bitcoin/Litecoin or legacy
/// P2PKH input scripts on Dogecoin (see [`compute_change_amount`]).
#[allow(clippy::too_many_arguments)]
pub fn add_spell(
    chain: Chain,
    mut tx: Transaction,
    spell_data: &[u8],
    change_pubkey: ScriptBuf,
    fee_rate: FeeRate,
    prev_txs: &BTreeMap<TxId, Tx>,
    change_dust: Amount,
    scrolls_inputs: usize,
) -> anyhow::Result<Transaction> {
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: spell_commitment_op_return(spell_data),
    });
    let change_amount = compute_change_amount(chain, fee_rate, &tx, prev_txs, scrolls_inputs)?;
    if change_amount >= change_dust {
        tx.output.push(TxOut {
            value: change_amount,
            script_pubkey: change_pubkey,
        });
    }
    Ok(tx)
}

/// Inputs minus outputs minus the fee for `tx` with its input signatures and a change output:
/// [`SCROLLS_P2PKH_INPUT_WEIGHT_UNITS`] per Scrolls input and [`LEGACY_P2PKH_INPUT_WEIGHT_UNITS`]
/// per other input on Dogecoin, or [`SCROLLS_WITNESS_WEIGHT_UNITS`] per Scrolls input and
/// [`KEY_PATH_WITNESS_WEIGHT_UNITS`] per other input on Bitcoin and Litecoin.
pub fn compute_change_amount(
    chain: Chain,
    fee_rate: FeeRate,
    tx: &Transaction,
    prev_txs: &BTreeMap<TxId, Tx>,
    scrolls_inputs: usize,
) -> anyhow::Result<Amount> {
    let witness_weight = match chain {
        Chain::Dogecoin => {
            let user_inputs = tx
                .input
                .len()
                .checked_sub(scrolls_inputs)
                .ok_or_else(|| anyhow!("more Scrolls inputs than inputs"))?;
            Weight::from_wu(SCROLLS_P2PKH_INPUT_WEIGHT_UNITS)
                .checked_mul(scrolls_inputs as u64)
                .zip(
                    Weight::from_wu(LEGACY_P2PKH_INPUT_WEIGHT_UNITS)
                        .checked_mul(user_inputs as u64),
                )
                .and_then(|(scrolls, user)| scrolls.checked_add(user))
                .ok_or_else(|| anyhow!("input signature weight overflow"))?
        }
        _ => {
            let key_path_inputs = tx
                .input
                .len()
                .checked_sub(scrolls_inputs)
                .ok_or_else(|| anyhow!("more Scrolls inputs than inputs"))?;
            Weight::from_wu(SCROLLS_WITNESS_WEIGHT_UNITS)
                .checked_mul(scrolls_inputs as u64)
                .zip(
                    Weight::from_wu(KEY_PATH_WITNESS_WEIGHT_UNITS)
                        .checked_mul(key_path_inputs as u64),
                )
                .and_then(|(scrolls, key_path)| scrolls.checked_add(key_path))
                .ok_or_else(|| anyhow!("witness weight overflow"))?
        }
    };
    let total_weight = (tx.weight().checked_add(witness_weight))
        .and_then(|weight| weight.checked_add(Weight::from_wu(CHANGE_OUTPUT_WEIGHT_UNITS)))
        .ok_or_else(|| anyhow!("transaction weight overflow"))?;
    let fee = fee_rate
        .fee_wu(total_weight)
        .ok_or_else(|| anyhow!("fee overflow"))?;

    let amount_in = tx_total_amount_in(prev_txs, tx)?;
    let amount_out = tx_total_amount_out(tx)?;
    let fee_sats = u128::from(fee.to_sat());
    let change_sats = amount_in
        .checked_sub(amount_out)
        .and_then(|change| change.checked_sub(fee_sats))
        .ok_or_else(|| {
            anyhow!(
                "spell inputs must have sufficient value to cover outputs and fees: \
                 in {amount_in}, out {amount_out}, fee {fee_sats}"
            )
        })?;
    let change_sats = u64::try_from(change_sats)
        .map_err(|_| anyhow!("change amount {change_sats} exceeds u64::MAX"))?;
    Ok(Amount::from_sat(change_sats))
}

/// Sum of the previous outputs `tx` spends, looked up in `prev_txs`, in `u128` satoshis/koinu
/// without Bitcoin's 21M `MAX_MONEY` cap.
pub fn tx_total_amount_in(
    prev_txs: &BTreeMap<TxId, Tx>,
    tx: &Transaction,
) -> anyhow::Result<u128> {
    tx.input.iter().try_fold(0u128, |total, tx_in| {
        let out_point = tx_in.previous_output;
        let amount = prev_txs
            .get(&TxId(out_point.txid.to_byte_array()))
            .and_then(|prev| prevout_amount(prev, out_point.vout))
            .ok_or_else(|| anyhow!("utxo not found in prev_txs: {out_point}"))?;
        total
            .checked_add(u128::from(amount.to_sat()))
            .ok_or_else(|| anyhow!("total input amount overflow"))
    })
}

/// Sum of `tx` output values in `u128` satoshis/koinu without Bitcoin's 21M `MAX_MONEY` cap.
pub fn tx_total_amount_out(tx: &Transaction) -> anyhow::Result<u128> {
    checked_output_sum(&tx.output)
}

/// Bitcoin outputs for `tx.coins`.
pub fn tx_output(tx: &NormalizedTransaction) -> anyhow::Result<Vec<TxOut>> {
    let coins = tx.coins.as_ref().context("coins should be provided")?;
    Ok(coins
        .iter()
        .map(|coin| TxOut {
            value: Amount::from_sat(coin.amount),
            script_pubkey: ScriptBuf::from_bytes(coin.dest.to_vec()),
        })
        .collect())
}

/// Unsigned Bitcoin inputs spending `ins`.
pub fn tx_input(ins: &[UtxoId]) -> Vec<TxIn> {
    ins.iter()
        .map(|utxo_id| TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array(utxo_id.0.0),
                vout: utxo_id.1,
            },
            script_sig: Default::default(),
            sequence: Default::default(),
            witness: Default::default(),
        })
        .collect()
}

/// The coinbase input of a coinbase-hosted spell: the BIP34 height push and the witness
/// reserved value.
fn coinbase_input(utxo_id: &UtxoId) -> TxIn {
    let height = u32::from_le_bytes(utxo_id.0.0[..4].try_into().expect("4 bytes"));
    TxIn {
        previous_output: OutPoint::null(),
        script_sig: Builder::new().push_int(height as i64).into_script(),
        sequence: Sequence::MAX,
        witness: Witness::from_slice(&[[0u8; 32]]),
    }
}

/// The unsigned transaction spending `spell.tx.ins` into `spell.tx.coins`.
pub fn from_spell(spell: &NormalizedSpell) -> anyhow::Result<Transaction> {
    let ins = spell.tx.ins.as_ref().context("inputs are expected")?;
    let input = match is_coinbase_hosted_spell(spell) {
        true => vec![coinbase_input(&ins[0])],
        false => tx_input(ins),
    };
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output: tx_output(&spell.tx)?,
    })
}

/// The v16 Bitcoin, Litecoin, or Dogecoin transaction: coin outputs, the spell `OP_RETURN` and
/// change. A coinbase-hosted spell yields the miner's coinbase template without change.
/// `scrolls_inputs` counts the inputs spending Scrolls outputs.
pub fn make_transaction(
    chain: Chain,
    spell: &NormalizedSpell,
    change_address: &str,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    spell_data: &[u8],
    fee_rate: f64,
    scrolls_inputs: usize,
) -> anyhow::Result<Tx> {
    match chain {
        Chain::Litecoin => ensure_litecoin_coin_dust(spell)?,
        Chain::Dogecoin => ensure_dogecoin_coin_dust(spell)?,
        _ => {}
    }
    let tx = from_spell(spell)?;
    let tx = match tx.is_coinbase() {
        true => {
            let mut tx = tx;
            tx.output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: spell_commitment_op_return(spell_data),
            });
            tx
        }
        false => {
            let (change_pubkey, change_dust) = change_script(chain, change_address)?;
            ensure!(fee_rate >= 0.0, "fee rate must not be negative");
            let fee_rate = FeeRate::from_sat_per_kwu((fee_rate * 250.0) as u64);
            add_spell(
                chain,
                tx,
                spell_data,
                change_pubkey,
                fee_rate,
                prev_txs_by_id,
                change_dust,
                scrolls_inputs,
            )?
        }
    };
    let spell = Some(spell_data.to_vec());
    Ok(match chain {
        Chain::Bitcoin => Tx::Bitcoin(BitcoinTx::extended(tx, spell, None)),
        Chain::Litecoin => Tx::Litecoin(LitecoinTx::extended(tx, spell, None)),
        Chain::Dogecoin => Tx::Dogecoin(DogecoinTx::extended(tx, spell, None)),
        Chain::Cardano | Chain::Ethereum => bail!("unsupported chain"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::opcodes::all::{OP_ENDIF, OP_IF, OP_PUSHBYTES_0};
    use bitcoin::script::Instruction;
    use bitcoin::{WPubkeyHash, XOnlyPublicKey};
    use charms_client::bitcoin_tx::parse_spell_and_proof_from_op_return;
    use charms_client::scrolls::{coinbase_utxo_id, scrolls_p2tr_script_pubkey};
    use charms_client::tx::EnchantedTx;
    use charms_data::{NativeOutput, util};
    use std::collections::BTreeSet;

    fn funding_tx(sats: u64, script_pubkey: ScriptBuf) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey,
            }],
        }
    }

    fn coin_spell(ins: Vec<UtxoId>, coins: Vec<NativeOutput>) -> NormalizedSpell {
        NormalizedSpell {
            tx: NormalizedTransaction {
                ins: Some(ins),
                outs: vec![Default::default(); coins.len()],
                coins: Some(coins),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn assert_spell_commitment_op_return(script: &Script, spell_data: &[u8]) {
        assert_eq!(script.len(), 39);
        assert_eq!(script, spell_commitment_op_return(spell_data).as_script());
        let mut instructions = script.instructions();
        assert_eq!(
            instructions.next().unwrap().unwrap(),
            Instruction::Op(OP_RETURN)
        );
        match instructions.next().unwrap().unwrap() {
            Instruction::PushBytes(bytes) => assert_eq!(bytes.as_bytes(), SPELL_MARKER),
            other => panic!("spell marker: {other:?}"),
        }
        match instructions.next().unwrap().unwrap() {
            Instruction::PushBytes(bytes) => assert_eq!(bytes.len(), 32),
            other => panic!("spell commitment: {other:?}"),
        }
        assert!(instructions.next().is_none());
    }

    fn change_address(network: Network) -> String {
        let script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x99; 20]));
        bitcoin::Address::from_script(&script, network)
            .unwrap()
            .to_string()
    }

    #[test]
    fn bitcoin_v16_outputs_are_coins_then_the_spell_then_change() {
        let regtest_change = change_address(Network::Regtest);
        let coin_script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x33; 20]));
        let prev = funding_tx(100_000, ScriptBuf::new());
        let txid = TxId(prev.compute_txid().to_byte_array());
        let prev_txs = BTreeMap::from([(txid, Tx::Bitcoin(BitcoinTx::Simple(prev)))]);
        let spell = coin_spell(
            vec![UtxoId(txid, 0)],
            vec![NativeOutput {
                amount: 50_000,
                dest: coin_script.to_bytes(),
                content: None,
            }],
        );
        let spell_data = estimated_spell_data(&spell).unwrap();
        let Tx::Bitcoin(built) = make_transaction(
            Chain::Bitcoin,
            &spell,
            &regtest_change,
            &prev_txs,
            &spell_data,
            2.0,
            0,
        )
        .unwrap() else {
            panic!("a bitcoin tx");
        };
        assert!(matches!(
            &built,
            BitcoinTx::Extended {
                spell: Some(bytes),
                finality: None,
                ..
            } if bytes == &spell_data
        ));
        let tx = built.inner();
        assert_eq!(tx.output.len(), 3);
        assert_eq!(tx.output[0].script_pubkey, coin_script);
        assert_eq!(tx.output[0].value.to_sat(), 50_000);
        assert_eq!(tx.output[1].value, Amount::ZERO);
        assert_spell_commitment_op_return(&tx.output[1].script_pubkey, &spell_data);
        let (change, _) = change_script(Chain::Bitcoin, &regtest_change).unwrap();
        assert_eq!(tx.output[2].script_pubkey, change);

        let mut without_change = tx.clone();
        without_change.output.pop();
        let weight = without_change.weight().to_wu()
            + KEY_PATH_WITNESS_WEIGHT_UNITS
            + CHANGE_OUTPUT_WEIGHT_UNITS;
        let fee = FeeRate::from_sat_per_kwu(500)
            .fee_wu(Weight::from_wu(weight))
            .unwrap();
        assert_eq!(tx.output[2].value.to_sat(), 100_000 - 50_000 - fee.to_sat());
        assert!(spell_data.len() > FALCON_1024_SIG_LEN);
    }

    #[test]
    fn mainnet_testnet4_and_regtest_change_addresses_are_accepted() {
        for network in [Network::Bitcoin, Network::Testnet4, Network::Regtest] {
            change_script(Chain::Bitcoin, &change_address(network)).unwrap();
        }
        assert!(change_script(Chain::Bitcoin, "not-an-address").is_err());
    }

    #[test]
    fn short_inputs_are_an_error_not_a_panic() {
        let prev = funding_tx(1_000, ScriptBuf::new());
        let txid = TxId(prev.compute_txid().to_byte_array());
        let prev_txs = BTreeMap::from([(txid, Tx::Bitcoin(BitcoinTx::Simple(prev)))]);
        let spell = coin_spell(
            vec![UtxoId(txid, 0)],
            vec![NativeOutput {
                amount: 999,
                dest: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([1; 20])).to_bytes(),
                content: None,
            }],
        );
        let err = make_transaction(
            Chain::Bitcoin,
            &spell,
            &change_address(Network::Regtest),
            &prev_txs,
            &estimated_spell_data(&spell).unwrap(),
            10.0,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("sufficient value"), "{err}");
    }

    #[test]
    fn scrolls_inputs_weigh_135_and_key_path_inputs_65() {
        let pubkey = XOnlyPublicKey::from_slice(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ])
        .unwrap();
        let mut creating = funding_tx(40_000, scrolls_p2tr_script_pubkey(&pubkey));
        creating.input = tx_input(&[UtxoId(TxId([7; 32]), 0)]);
        let user = funding_tx(60_000, ScriptBuf::new());
        let creating_id = TxId(creating.compute_txid().to_byte_array());
        let user_id = TxId(user.compute_txid().to_byte_array());
        let prev_txs = BTreeMap::from([
            (creating_id, Tx::Bitcoin(BitcoinTx::Simple(creating))),
            (user_id, Tx::Bitcoin(BitcoinTx::Simple(user))),
        ]);
        let spell = coin_spell(
            vec![UtxoId(creating_id, 0), UtxoId(user_id, 0)],
            vec![NativeOutput {
                amount: 90_000,
                dest: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([2; 20])).to_bytes(),
                content: None,
            }],
        );
        let tx = from_spell(&spell).unwrap();
        let fee_rate = FeeRate::from_sat_per_kwu(1_000);
        let change = compute_change_amount(Chain::Bitcoin, fee_rate, &tx, &prev_txs, 1).unwrap();
        let expected_weight = tx.weight().to_wu()
            + SCROLLS_WITNESS_WEIGHT_UNITS
            + KEY_PATH_WITNESS_WEIGHT_UNITS
            + 172;
        assert_eq!(
            change.to_sat(),
            10_000
                - fee_rate
                    .fee_wu(Weight::from_wu(expected_weight))
                    .unwrap()
                    .to_sat()
        );
        let all_key_path =
            compute_change_amount(Chain::Bitcoin, fee_rate, &tx, &prev_txs, 0).unwrap();
        assert_eq!(change + Amount::from_sat(70), all_key_path);
    }

    #[test]
    fn a_coinbase_hosted_spell_builds_a_coinbase_template() {
        let spell = coin_spell(
            vec![coinbase_utxo_id(840_000)],
            vec![NativeOutput {
                amount: 1_000,
                dest: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([3; 20])).to_bytes(),
                content: None,
            }],
        );
        let Tx::Bitcoin(built) = make_transaction(
            Chain::Bitcoin,
            &spell,
            &change_address(Network::Regtest),
            &BTreeMap::new(),
            b"spell-bytes",
            1.0,
            0,
        )
        .unwrap() else {
            panic!("a bitcoin tx");
        };
        assert_eq!(built.spell_bytes(), Some(b"spell-bytes".as_slice()));
        let tx = built.inner();
        assert!(tx.is_coinbase());
        assert_eq!(tx.output.len(), 2);
        assert_spell_commitment_op_return(&tx.output[1].script_pubkey, b"spell-bytes");
        assert_eq!(
            charms_client::bitcoin_tx::spell_ins_for_spell(tx).unwrap(),
            vec![coinbase_utxo_id(840_000)]
        );
    }

    #[test]
    fn litecoin_spell_is_one_op_return_without_a_fee_output() {
        let mut change_payload = vec![LTC_MAIN_PUBKEY_VERSION];
        change_payload.extend_from_slice(&[0x22; 20]);
        let change_address = base58ck::encode_check(&change_payload);
        let change_script = decode_litecoin_address(&change_address)
            .unwrap()
            .script_pubkey;
        let legacy_dust = litecoin_dust(&change_script).to_sat();
        assert_eq!(legacy_dust, 5460);
        let coin_script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x33; 20]));
        assert_eq!(litecoin_dust(&coin_script).to_sat(), 2940);
        let witness_program = WitnessProgram::new(WitnessVersion::V1, &[0x44; 32]).unwrap();
        assert_eq!(
            litecoin_dust(&ScriptBuf::new_witness_program(&witness_program)).to_sat(),
            3300
        );

        let spell_cbor = b"litecoin spell payload 9f3ac7e1-cbor".to_vec();
        let coin_sats = 50_000u64;
        let built = |input_sats| {
            let prev = funding_tx(input_sats, ScriptBuf::new());
            let txid = TxId(prev.compute_txid().to_byte_array());
            let prev_txs = BTreeMap::from([(txid, Tx::Litecoin(LitecoinTx::Simple(prev)))]);
            let spell = coin_spell(
                vec![UtxoId(txid, 0)],
                vec![NativeOutput {
                    amount: coin_sats,
                    dest: coin_script.to_bytes(),
                    content: None,
                }],
            );
            make_transaction(
                Chain::Litecoin,
                &spell,
                &change_address,
                &prev_txs,
                &spell_cbor,
                0.0,
                0,
            )
            .unwrap()
        };

        let kept = built(coin_sats + legacy_dust);
        let json = serde_json::to_value(&kept).unwrap();
        let ltc_obj = json.get("litecoin").and_then(|v| v.as_object()).unwrap();
        assert!(ltc_obj.get("tx").and_then(|v| v.as_str()).is_some());
        assert_eq!(
            ltc_obj.get("spell").and_then(|v| v.as_str()),
            Some(hex::encode(&spell_cbor).as_str())
        );
        let Tx::Litecoin(litecoin_tx) = &kept else {
            panic!("litecoin tx");
        };
        assert_eq!(litecoin_tx.spell_bytes(), Some(spell_cbor.as_slice()));
        let tx = litecoin_tx.inner();
        assert_eq!(tx.output.len(), 3);
        assert_eq!(tx.output[0].script_pubkey, coin_script);
        assert_spell_commitment_op_return(&tx.output[1].script_pubkey, &spell_cbor);
        assert_eq!(tx.output[2].script_pubkey, change_script);
        assert_eq!(tx.output[2].value.to_sat(), legacy_dust);

        let Tx::Litecoin(omitted) = built(coin_sats + legacy_dust - 1) else {
            panic!("litecoin tx");
        };
        assert_eq!(omitted.inner().output.len(), 2);

        let mut doubled = tx.clone();
        doubled.output.push(tx.output[1].clone());
        let err = parse_spell_and_proof_from_op_return(&doubled).unwrap_err();
        assert!(
            err.to_string()
                .contains("expected exactly one spell OP_RETURN")
        );

        let witnessed = witness_only_spell();
        let extracted = witnessed.extract_and_verify_spell(&[9u8; 32]).unwrap_err();
        let parsed = parse_spell_and_proof_from_op_return(witnessed.inner()).unwrap_err();
        assert!(extracted.to_string().contains("OP_RETURN"), "{extracted}");
        assert!(parsed.to_string().contains("OP_RETURN"), "{parsed}");

        fn witness_only_spell() -> LitecoinTx {
            let spell_bytes = util::write(&(NormalizedSpell::default(), vec![1u8, 2, 3])).unwrap();
            let marker = PushBytesBuf::try_from(b"spell".to_vec()).unwrap();
            let payload = PushBytesBuf::try_from(spell_bytes).unwrap();
            let leaf = Builder::new()
                .push_opcode(OP_PUSHBYTES_0)
                .push_opcode(OP_IF)
                .push_slice(&marker)
                .push_slice(&payload)
                .push_opcode(OP_ENDIF)
                .into_script();
            let mut control = vec![0xc0];
            control.extend_from_slice(&[4u8; 32]);
            let mut tx = funding_tx(
                10_000,
                ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([5u8; 20])),
            );
            tx.input = tx_input(&[UtxoId(TxId([9; 32]), 0)]);
            tx.input[0].witness = Witness::from_slice(&[leaf.as_bytes(), &control]);
            LitecoinTx::new(tx)
        }
    }

    #[test]
    fn litecoin_networks_are_unambiguous() {
        let mut payload = vec![LTC_TEST_PUBKEY_VERSION];
        payload.extend_from_slice(&[0x55; 20]);
        let shared = base58ck::encode_check(&payload);
        let decoded = decode_litecoin_address(&shared).unwrap();
        assert_eq!(litecoin_fee_key(&decoded.networks).unwrap(), "test");

        for (hrp, network) in [("ltc", "main"), ("tltc", "test"), ("rltc", "regtest")] {
            let address =
                bech32::segwit::encode_v0(bech32::Hrp::parse(hrp).unwrap(), &[0x66; 20]).unwrap();
            let decoded = decode_litecoin_address(&address).unwrap();
            assert_eq!(litecoin_fee_key(&decoded.networks).unwrap(), network);
            change_script(Chain::Litecoin, &address).unwrap();
        }
    }

    #[test]
    fn litecoin_p2wpkh_coin_dust_rejects_300_and_accepts_2940() {
        let coin = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x33; 20]));
        let spell = |amount| {
            coin_spell(
                vec![UtxoId(TxId([1; 32]), 0)],
                vec![NativeOutput {
                    amount,
                    dest: coin.to_bytes(),
                    content: None,
                }],
            )
        };
        assert!(
            ensure_litecoin_coin_dust(&spell(300))
                .unwrap_err()
                .to_string()
                .contains("below the Litecoin dust limit")
        );
        ensure_litecoin_coin_dust(&spell(2_940)).unwrap();

        let mut exempt = spell(0);
        exempt.tx.scrolls = Some(BTreeSet::from([0]));
        exempt.tx.coins.as_mut().unwrap()[0].dest.clear();
        ensure_litecoin_coin_dust(&exempt).unwrap();
    }

    fn dogecoin_base58(version: u8, hash: [u8; 20]) -> String {
        let mut payload = vec![version];
        payload.extend_from_slice(&hash);
        base58ck::encode_check(&payload)
    }

    #[test]
    fn dogecoin_address_decoding_and_output_scripts() {
        let hash = [0x42; 20];
        let p2pkh = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(hash));
        let p2sh = ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(hash));

        let cases = [
            (DOGE_MAIN_PUBKEY_VERSION, p2pkh.clone(), vec!["main"]),
            (DOGE_MAIN_SCRIPT_VERSION, p2sh.clone(), vec!["main"]),
            (DOGE_TEST_PUBKEY_VERSION, p2pkh.clone(), vec!["test"]),
            (DOGE_REGTEST_PUBKEY_VERSION, p2pkh.clone(), vec!["regtest"]),
            (
                DOGE_TEST_SCRIPT_VERSION,
                p2sh.clone(),
                vec!["test", "regtest"],
            ),
        ];
        for (version, expected_script, expected_networks) in cases {
            let addr = dogecoin_base58(version, hash);
            let decoded = decode_dogecoin_address(&addr).unwrap();
            assert_eq!(decoded.script_pubkey, expected_script);
            assert_eq!(decoded.networks, expected_networks);
            let (script, dust) = change_script(Chain::Dogecoin, &addr).unwrap();
            assert_eq!(script, expected_script);
            assert_eq!(dust, DOGECOIN_DUST_LIMIT);
        }

        // SegWit and unknown version prefixes are rejected on Dogecoin.
        assert!(decode_dogecoin_address(&change_address(Network::Bitcoin)).is_err());
        assert!(decode_dogecoin_address(&dogecoin_base58(0x00, hash)).is_err());
        assert!(decode_dogecoin_address("not-a-dogecoin-address").is_err());

        assert!(dogecoin_output_script_ok(&p2pkh));
        assert!(dogecoin_output_script_ok(&p2sh));
        assert!(!dogecoin_output_script_ok(&ScriptBuf::new_p2wpkh(
            &WPubkeyHash::from_byte_array(hash)
        )));
    }

    #[test]
    fn dogecoin_make_transaction_and_dust_limit() {
        let change_addr = dogecoin_base58(DOGE_MAIN_PUBKEY_VERSION, [0x22; 20]);
        let change_spk = decode_dogecoin_address(&change_addr).unwrap().script_pubkey;
        let coin_spk = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x33; 20]));
        let spell_cbor = b"dogecoin spell payload 9f3ac7e1-cbor".to_vec();
        let coin_koinu = 5_000_000u64;
        let dust = DOGECOIN_DUST_LIMIT.to_sat();

        let built = |input_koinu: u64, out_koinu: u64| {
            let prev = funding_tx(input_koinu, ScriptBuf::new());
            let txid = TxId(prev.compute_txid().to_byte_array());
            let prev_txs = BTreeMap::from([(txid, Tx::Dogecoin(DogecoinTx::Simple(prev)))]);
            let spell = coin_spell(
                vec![UtxoId(txid, 0)],
                vec![NativeOutput {
                    amount: out_koinu,
                    dest: coin_spk.to_bytes(),
                    content: None,
                }],
            );
            make_transaction(
                Chain::Dogecoin,
                &spell,
                &change_addr,
                &prev_txs,
                &spell_cbor,
                0.0,
                0,
            )
        };

        // Below Dogecoin dust limit is rejected.
        let err = built(coin_koinu + dust, dust - 1).unwrap_err();
        assert!(
            err.to_string().contains("below the Dogecoin dust limit"),
            "{err}"
        );

        // Exact dust change is kept.
        let kept = built(coin_koinu + dust, coin_koinu).unwrap();
        let json = serde_json::to_value(&kept).unwrap();
        let doge_obj = json.get("dogecoin").and_then(|v| v.as_object()).unwrap();
        assert!(doge_obj.get("tx").and_then(|v| v.as_str()).is_some());
        assert_eq!(
            doge_obj.get("spell").and_then(|v| v.as_str()),
            Some(hex::encode(&spell_cbor).as_str())
        );
        let Tx::Dogecoin(doge_tx) = &kept else {
            panic!("dogecoin tx");
        };
        assert_eq!(doge_tx.spell_bytes(), Some(spell_cbor.as_slice()));
        let tx = doge_tx.inner();
        assert_eq!(tx.output.len(), 3);
        assert_eq!(tx.output[0].script_pubkey, coin_spk);
        assert_eq!(tx.output[0].value.to_sat(), coin_koinu);
        assert_spell_commitment_op_return(&tx.output[1].script_pubkey, &spell_cbor);
        assert_eq!(tx.output[2].script_pubkey, change_spk);
        assert_eq!(tx.output[2].value.to_sat(), dust);

        // Change below dust is omitted.
        let Tx::Dogecoin(omitted) = built(coin_koinu + dust - 1, coin_koinu).unwrap() else {
            panic!("dogecoin tx");
        };
        assert_eq!(omitted.inner().output.len(), 2);
    }

    #[test]
    fn dogecoin_fee_sizing_reserves_legacy_p2pkh_input_weight() {
        assert_eq!(LEGACY_P2PKH_INPUT_WEIGHT_UNITS, 428);
        let change_addr = dogecoin_base58(DOGE_MAIN_PUBKEY_VERSION, [0x44; 20]);
        let coin_spk = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x55; 20]));

        let prev_a = funding_tx(50_000_000, coin_spk.clone());
        let prev_b = funding_tx(50_000_000, coin_spk.clone());
        let id_a = TxId(prev_a.compute_txid().to_byte_array());
        let id_b = TxId(prev_b.compute_txid().to_byte_array());
        let prev_txs = BTreeMap::from([
            (id_a, Tx::Dogecoin(DogecoinTx::Simple(prev_a))),
            (id_b, Tx::Dogecoin(DogecoinTx::Simple(prev_b))),
        ]);

        let spell = coin_spell(
            vec![UtxoId(id_a, 0), UtxoId(id_b, 0)],
            vec![NativeOutput {
                amount: 10_000_000,
                dest: coin_spk.to_bytes(),
                content: None,
            }],
        );
        let requested_fee_rate = 10.0;
        let Tx::Dogecoin(built) = make_transaction(
            Chain::Dogecoin,
            &spell,
            &change_addr,
            &prev_txs,
            b"doge-fee-sizing-test",
            requested_fee_rate,
            0,
        )
        .unwrap() else {
            panic!("dogecoin tx");
        };
        let mut signed = built.inner().clone();
        assert_eq!(signed.output.len(), 3);

        // Verify reserved weight matches LEGACY_P2PKH_INPUT_WEIGHT_UNITS per input.
        let mut without_change = signed.clone();
        without_change.output.pop();
        let expected_weight = without_change.weight().to_wu()
            + 2 * LEGACY_P2PKH_INPUT_WEIGHT_UNITS
            + CHANGE_OUTPUT_WEIGHT_UNITS;
        let expected_fee = FeeRate::from_sat_per_kwu((requested_fee_rate * 250.0) as u64)
            .fee_wu(Weight::from_wu(expected_weight))
            .unwrap()
            .to_sat();
        let paid_fee = 100_000_000 - signed.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
        assert_eq!(paid_fee, expected_fee);

        // Simulate signing both inputs with a 107-byte legacy P2PKH script_sig (72B DER sig + 33B pubkey + 2 push bytes).
        let p2pkh_script_sig = ScriptBuf::from_bytes(vec![0xaa; 107]);
        for input in &mut signed.input {
            input.script_sig = p2pkh_script_sig.clone();
        }
        let signed_bytes = serialize(&signed).len() as f64;
        let actual_fee_rate = paid_fee as f64 / signed_bytes;
        assert!(
            actual_fee_rate >= requested_fee_rate,
            "actual fee rate {actual_fee_rate} must be >= requested {requested_fee_rate}"
        );
    }

    #[test]
    fn dogecoin_scrolls_inputs_reserve_p2pkh_script_sig_weight() {
        assert_eq!(SCROLLS_P2PKH_INPUT_WEIGHT_UNITS, 428);
        let change_addr = dogecoin_base58(DOGE_MAIN_PUBKEY_VERSION, [0x45; 20]);
        let coin_spk = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x56; 20]));

        let prev_scrolls = funding_tx(50_000_000, coin_spk.clone());
        let prev_user = funding_tx(50_000_000, coin_spk.clone());
        let id_scrolls = TxId(prev_scrolls.compute_txid().to_byte_array());
        let id_user = TxId(prev_user.compute_txid().to_byte_array());
        let prev_txs = BTreeMap::from([
            (id_scrolls, Tx::Dogecoin(DogecoinTx::Simple(prev_scrolls))),
            (id_user, Tx::Dogecoin(DogecoinTx::Simple(prev_user))),
        ]);

        let spell = coin_spell(
            vec![UtxoId(id_scrolls, 0), UtxoId(id_user, 0)],
            vec![NativeOutput {
                amount: 10_000_000,
                dest: coin_spk.to_bytes(),
                content: None,
            }],
        );
        let tx = from_spell(&spell).unwrap();
        let fee_rate = FeeRate::from_sat_per_kwu(2_500);

        let one_scrolls =
            compute_change_amount(Chain::Dogecoin, fee_rate, &tx, &prev_txs, 1).unwrap();
        let all_scrolls =
            compute_change_amount(Chain::Dogecoin, fee_rate, &tx, &prev_txs, 2).unwrap();
        let expected_weight = tx.weight().to_wu()
            + SCROLLS_P2PKH_INPUT_WEIGHT_UNITS
            + LEGACY_P2PKH_INPUT_WEIGHT_UNITS
            + CHANGE_OUTPUT_WEIGHT_UNITS;
        let expected_fee = fee_rate
            .fee_wu(Weight::from_wu(expected_weight))
            .unwrap()
            .to_sat();
        assert_eq!(one_scrolls.to_sat(), 90_000_000 - expected_fee);
        assert_eq!(all_scrolls, one_scrolls);

        let err = compute_change_amount(Chain::Dogecoin, fee_rate, &tx, &prev_txs, 3).unwrap_err();
        assert!(
            err.to_string().contains("more Scrolls inputs than inputs"),
            "{err}"
        );

        let requested_fee_rate = 10.0;
        let Tx::Dogecoin(built) = make_transaction(
            Chain::Dogecoin,
            &spell,
            &change_addr,
            &prev_txs,
            b"doge-scrolls-fee-sizing-test",
            requested_fee_rate,
            1,
        )
        .unwrap() else {
            panic!("dogecoin tx");
        };
        let mut signed = built.inner().clone();
        let paid_fee = 100_000_000 - signed.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
        let max_p2pkh_script_sig = ScriptBuf::from_bytes(vec![0xaa; 107]);
        for input in &mut signed.input {
            input.script_sig = max_p2pkh_script_sig.clone();
        }
        let actual_fee_rate = paid_fee as f64 / serialize(&signed).len() as f64;
        assert!(
            actual_fee_rate >= requested_fee_rate,
            "actual fee rate {actual_fee_rate} must be >= requested {requested_fee_rate}"
        );
    }

    #[test]
    fn u128_amount_sums_handle_values_above_btc_max_money_and_u64_max() {
        let change_addr = dogecoin_base58(DOGE_MAIN_PUBKEY_VERSION, [0x77; 20]);
        let coin_spk = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([0x88; 20]));

        // Each input exceeds Bitcoin's 21M MAX_MONEY (2.1e15) and together they exceed u64::MAX (~1.84e19).
        let in_a: u64 = 10_000_000_000_000_000_000;
        let in_b: u64 = 12_000_000_000_000_000_000;
        assert!(in_a > Amount::MAX_MONEY.to_sat());
        assert!(in_a.checked_add(in_b).is_none());

        let prev_a = funding_tx(in_a, ScriptBuf::new());
        let prev_b = funding_tx(in_b, ScriptBuf::new());
        let id_a = TxId(prev_a.compute_txid().to_byte_array());
        let id_b = TxId(prev_b.compute_txid().to_byte_array());
        let prev_txs = BTreeMap::from([
            (id_a, Tx::Dogecoin(DogecoinTx::Simple(prev_a))),
            (id_b, Tx::Dogecoin(DogecoinTx::Simple(prev_b))),
        ]);

        // Two outputs whose sum also exceeds u64::MAX, leaving change that fits in u64 (> MAX_MONEY).
        let out_a: u64 = 10_000_000_000_000_000_000;
        let out_b: u64 = 9_000_000_000_000_000_000;
        assert!(out_a.checked_add(out_b).is_none());
        let expected_change: u64 = 3_000_000_000_000_000_000;
        assert!(expected_change > Amount::MAX_MONEY.to_sat());

        let spell = coin_spell(
            vec![UtxoId(id_a, 0), UtxoId(id_b, 0)],
            vec![
                NativeOutput {
                    amount: out_a,
                    dest: coin_spk.to_bytes(),
                    content: None,
                },
                NativeOutput {
                    amount: out_b,
                    dest: coin_spk.to_bytes(),
                    content: None,
                },
            ],
        );
        let unsigned = from_spell(&spell).unwrap();
        assert_eq!(
            tx_total_amount_in(&prev_txs, &unsigned).unwrap(),
            u128::from(in_a) + u128::from(in_b)
        );
        assert_eq!(
            tx_total_amount_out(&unsigned).unwrap(),
            u128::from(out_a) + u128::from(out_b)
        );

        let Tx::Dogecoin(built) = make_transaction(
            Chain::Dogecoin,
            &spell,
            &change_addr,
            &prev_txs,
            b"doge-huge-spell-payload-32-bytes!",
            0.0,
            0,
        )
        .unwrap() else {
            panic!("dogecoin tx");
        };
        let tx = built.inner();
        assert_eq!(tx.output.len(), 4);
        assert_eq!(tx.output[3].value.to_sat(), expected_change);

        // If change itself exceeds u64::MAX, return an error instead of truncating or panicking.
        let small_out_spell = coin_spell(
            vec![UtxoId(id_a, 0), UtxoId(id_b, 0)],
            vec![NativeOutput {
                amount: DOGECOIN_DUST_LIMIT.to_sat(),
                dest: coin_spk.to_bytes(),
                content: None,
            }],
        );
        let err = compute_change_amount(
            Chain::Dogecoin,
            FeeRate::ZERO,
            &from_spell(&small_out_spell).unwrap(),
            &prev_txs,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds u64::MAX"), "{err}");
    }
}

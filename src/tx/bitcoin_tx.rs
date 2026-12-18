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
    NormalizedSpell, NormalizedTransaction, V16,
    bitcoin_tx::{BitcoinTx, LitecoinTx, SPELL_MARKER},
    scrolls::{SCROLLS_WITNESS_WEIGHT_UNITS, is_coinbase_hosted_spell},
    tx::{Chain, Tx, extract_spell_for_display},
};
use charms_data::{TxId, UtxoId, util};
use charms_teevm::crypto::FALCON_1024_SIG_LEN;
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

pub(crate) const DUST_LIMIT: Amount = Amount::from_sat(300);

/// Witness of a Taproot key-path spend by the user's wallet.
pub const KEY_PATH_WITNESS_WEIGHT_UNITS: u64 = 65;
const CHANGE_OUTPUT_WEIGHT_UNITS: u64 = 172;

const LTC_MAIN_PUBKEY_VERSION: u8 = 48;
const LTC_MAIN_SCRIPT_VERSIONS: [u8; 2] = [5, 50];
const LTC_TEST_PUBKEY_VERSION: u8 = 111;
const LTC_TEST_SCRIPT_VERSIONS: [u8; 2] = [196, 58];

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
pub(crate) struct LitecoinAddress {
    pub(crate) script_pubkey: ScriptBuf,
    pub(crate) networks: Vec<&'static str>,
}

pub(crate) fn decode_litecoin_address(address: &str) -> anyhow::Result<LitecoinAddress> {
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

pub(crate) fn prevout(prev: &Tx, vout: u32) -> Option<&TxOut> {
    let outputs = match prev {
        Tx::Bitcoin(tx) => &tx.inner().output,
        Tx::Litecoin(tx) => &tx.inner().output,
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
        Chain::Cardano | Chain::Ethereum => bail!("unsupported chain"),
    }
}

/// Mainnet, testnet4 or regtest.
pub(crate) fn bitcoin_network(
    address: &bitcoin::Address<bitcoin::address::NetworkUnchecked>,
) -> Option<Network> {
    [Network::Bitcoin, Network::Testnet4, Network::Regtest]
        .into_iter()
        .find(|&network| address.is_valid_for_network(network))
}

pub(crate) fn spell_op_return(spell_data: &[u8]) -> anyhow::Result<ScriptBuf> {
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

/// `OP_RETURN` payload of `spell` with a Falcon-1024-sized placeholder proof.
pub fn estimated_spell_data(spell: &NormalizedSpell) -> anyhow::Result<Vec<u8>> {
    let proof = vec![0xff; FALCON_1024_SIG_LEN];
    Ok(util::write(&(
        clear_inputs_and_coins(spell.clone()),
        proof,
    ))?)
}

/// Inputs of `tx` spending v16 Scrolls outputs: P2TR outputs their creating spell lists in
/// `tx.scrolls`.
pub fn scrolls_inputs(tx: &Transaction, prev_txs: &BTreeMap<TxId, Tx>) -> BTreeSet<usize> {
    (tx.input.iter().enumerate())
        .filter(|(_, tx_in)| {
            let out_point = tx_in.previous_output;
            let Some(prev) = prev_txs.get(&TxId(out_point.txid.to_byte_array())) else {
                return false;
            };
            prevout(prev, out_point.vout).is_some_and(|out| out.script_pubkey.is_p2tr())
                && extract_spell_for_display(prev).is_ok_and(|spell| {
                    spell.version >= V16
                        && (spell.tx.scrolls.as_ref()).is_some_and(|s| s.contains(&out_point.vout))
                })
        })
        .map(|(i, _)| i)
        .collect()
}

/// Appends the spell `OP_RETURN` and, when at least `change_dust`, the change output.
pub fn add_spell(
    mut tx: Transaction,
    spell_data: &[u8],
    change_pubkey: ScriptBuf,
    fee_rate: FeeRate,
    prev_txs: &BTreeMap<TxId, Tx>,
    change_dust: Amount,
) -> anyhow::Result<Transaction> {
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: spell_op_return(spell_data)?,
    });
    let scrolls_inputs = scrolls_inputs(&tx, prev_txs).len();
    let change_amount = compute_change_amount(fee_rate, &tx, prev_txs, scrolls_inputs)?;
    if change_amount >= change_dust {
        tx.output.push(TxOut {
            value: change_amount,
            script_pubkey: change_pubkey,
        });
    }
    Ok(tx)
}

/// Inputs minus outputs minus the fee for `tx` with its witnesses and a change output:
/// [`SCROLLS_WITNESS_WEIGHT_UNITS`] per Scrolls input and [`KEY_PATH_WITNESS_WEIGHT_UNITS`] per
/// other input.
pub fn compute_change_amount(
    fee_rate: FeeRate,
    tx: &Transaction,
    prev_txs: &BTreeMap<TxId, Tx>,
    scrolls_inputs: usize,
) -> anyhow::Result<Amount> {
    let key_path_inputs = tx
        .input
        .len()
        .checked_sub(scrolls_inputs)
        .ok_or_else(|| anyhow!("more Scrolls inputs than inputs"))?;
    let witness_weight = Weight::from_wu(SCROLLS_WITNESS_WEIGHT_UNITS)
        .checked_mul(scrolls_inputs as u64)
        .zip(Weight::from_wu(KEY_PATH_WITNESS_WEIGHT_UNITS).checked_mul(key_path_inputs as u64))
        .and_then(|(scrolls, key_path)| scrolls.checked_add(key_path))
        .ok_or_else(|| anyhow!("witness weight overflow"))?;
    let total_weight = (tx.weight().checked_add(witness_weight))
        .and_then(|weight| weight.checked_add(Weight::from_wu(CHANGE_OUTPUT_WEIGHT_UNITS)))
        .ok_or_else(|| anyhow!("transaction weight overflow"))?;
    let fee = fee_rate
        .fee_wu(total_weight)
        .ok_or_else(|| anyhow!("fee overflow"))?;

    let amount_in = tx_total_amount_in(prev_txs, tx)?;
    let amount_out = tx_total_amount_out(tx)?;
    amount_in
        .checked_sub(amount_out)
        .and_then(|change| change.checked_sub(fee))
        .ok_or_else(|| {
            anyhow!(
                "spell inputs must have sufficient value to cover outputs and fees: \
                 in {amount_in}, out {amount_out}, fee {fee}"
            )
        })
}

pub fn tx_total_amount_in(
    prev_txs: &BTreeMap<TxId, Tx>,
    tx: &Transaction,
) -> anyhow::Result<Amount> {
    tx.input.iter().try_fold(Amount::ZERO, |total, tx_in| {
        let out_point = tx_in.previous_output;
        let amount = prev_txs
            .get(&TxId(out_point.txid.to_byte_array()))
            .and_then(|prev| prevout_amount(prev, out_point.vout))
            .ok_or_else(|| anyhow!("utxo not found in prev_txs: {out_point}"))?;
        total
            .checked_add(amount)
            .ok_or_else(|| anyhow!("total input amount overflow"))
    })
}

pub fn tx_total_amount_out(tx: &Transaction) -> anyhow::Result<Amount> {
    tx.output.iter().try_fold(Amount::ZERO, |total, tx_out| {
        total
            .checked_add(tx_out.value)
            .ok_or_else(|| anyhow!("total output amount overflow"))
    })
}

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

/// The v16 Bitcoin or Litecoin transaction: coin outputs, the spell `OP_RETURN` and change.
/// A coinbase-hosted spell yields the miner's coinbase template without change.
pub fn make_transaction(
    chain: Chain,
    spell: &NormalizedSpell,
    change_address: &str,
    prev_txs_by_id: &BTreeMap<TxId, Tx>,
    spell_data: &[u8],
    fee_rate: f64,
) -> anyhow::Result<Tx> {
    if chain == Chain::Litecoin {
        ensure_litecoin_coin_dust(spell)?;
    }
    let tx = from_spell(spell)?;
    let tx = match tx.is_coinbase() {
        true => {
            let mut tx = tx;
            tx.output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: spell_op_return(spell_data)?,
            });
            tx
        }
        false => {
            let (change_pubkey, change_dust) = change_script(chain, change_address)?;
            ensure!(fee_rate >= 0.0, "fee rate must not be negative");
            let fee_rate = FeeRate::from_sat_per_kwu((fee_rate * 250.0) as u64);
            add_spell(
                tx,
                spell_data,
                change_pubkey,
                fee_rate,
                prev_txs_by_id,
                change_dust,
            )?
        }
    };
    Ok(match chain {
        Chain::Bitcoin => Tx::Bitcoin(BitcoinTx::Simple(tx)),
        Chain::Litecoin => Tx::Litecoin(LitecoinTx::new(tx).into()),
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

    fn assert_spell_op_return(script: &Script, payload: &[u8]) {
        let mut instructions = script.instructions();
        assert_eq!(
            instructions.next().unwrap().unwrap(),
            Instruction::Op(OP_RETURN)
        );
        match instructions.next().unwrap().unwrap() {
            Instruction::PushBytes(bytes) => assert_eq!(bytes.as_bytes(), b"spell"),
            other => panic!("spell marker: {other:?}"),
        }
        match instructions.next().unwrap().unwrap() {
            Instruction::PushBytes(bytes) => assert_eq!(bytes.as_bytes(), payload),
            other => panic!("spell payload: {other:?}"),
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
        )
        .unwrap() else {
            panic!("a bitcoin tx");
        };
        let tx = built.inner();
        assert_eq!(tx.output.len(), 3);
        assert_eq!(tx.output[0].script_pubkey, coin_script);
        assert_eq!(tx.output[0].value.to_sat(), 50_000);
        assert_eq!(tx.output[1].value, Amount::ZERO);
        assert_spell_op_return(&tx.output[1].script_pubkey, &spell_data);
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
        let scrolls_spk = scrolls_p2tr_script_pubkey(&pubkey);

        let mut creating_spell = coin_spell(
            vec![],
            vec![NativeOutput {
                amount: 40_000,
                dest: scrolls_spk.to_bytes(),
                content: None,
            }],
        );
        creating_spell.version = V16;
        creating_spell.tx.ins = None;
        creating_spell.tx.coins = None;
        creating_spell.tx.scrolls = Some(BTreeSet::from([0]));
        let creating_data = util::write(&(creating_spell, vec![0u8; FALCON_1024_SIG_LEN])).unwrap();
        let mut creating = funding_tx(40_000, scrolls_spk.clone());
        creating.input = tx_input(&[UtxoId(TxId([7; 32]), 0)]);
        creating.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: spell_op_return(&creating_data).unwrap(),
        });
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
        assert_eq!(scrolls_inputs(&tx, &prev_txs), BTreeSet::from([0]));

        let fee_rate = FeeRate::from_sat_per_kwu(1_000);
        let change = compute_change_amount(fee_rate, &tx, &prev_txs, 1).unwrap();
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
        let all_key_path = compute_change_amount(fee_rate, &tx, &prev_txs, 0).unwrap();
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
        )
        .unwrap() else {
            panic!("a bitcoin tx");
        };
        let tx = built.inner();
        assert!(tx.is_coinbase());
        assert_eq!(tx.output.len(), 2);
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
            let prev_txs = BTreeMap::from([(txid, Tx::Litecoin(LitecoinTx::new(prev).into()))]);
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
            )
            .unwrap()
        };

        let kept = built(coin_sats + legacy_dust);
        let json = serde_json::to_value(&kept).unwrap();
        assert!(json.get("litecoin").and_then(|v| v.as_str()).is_some());
        let Tx::Litecoin(litecoin_tx) = &kept else {
            panic!("litecoin tx");
        };
        let tx = litecoin_tx.inner();
        assert_eq!(tx.output.len(), 3);
        assert_eq!(tx.output[0].script_pubkey, coin_script);
        assert_spell_op_return(&tx.output[1].script_pubkey, &spell_cbor);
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
        assert_eq!(extracted.to_string(), parsed.to_string());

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
}

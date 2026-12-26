//! A beamed-in input needs its source transaction certified final by that chain's dedicated
//! finality canister.

use super::{cardano::*, *};
use charms_client::{
    BeamSource,
    cardano_tx::{CardanoTx, original_tx_body_hash},
    ethereum_tx::{EthereumTx, finality_message, record_with_proof},
    finality::{
        FinalityCert, bitcoin_finality_message, cardano_finality_message,
        dogecoin_finality_message, litecoin_finality_message,
    },
    tx::EnchantedTx,
    utxo_id_hash,
};
use charms_data::NativeOutput;
use cml_chain::assets::MultiAsset;

const NOT_FINAL: &str = "beaming_txs_have_finality_proofs";

/// The spell-less Bitcoin output the beam lands on.
fn destination() -> Transaction {
    funding(0xdd)
}

/// 1000 tokens at output 0, beamed to [`destination`].
fn beaming_spell() -> NormalizedSpell {
    let mut spell = token_spell(&[1000]);
    spell.tx.beamed_outs = Some(BTreeMap::from([(
        0,
        utxo_id_hash(&utxo(&destination(), 0)),
    )]));
    spell
}

/// The destination spell claiming output 0 of `source`.
fn claim(source: Tx) -> SpellProverInput {
    let spell = hosted(&[utxo(&destination(), 0)], &token_spell(&[1000]));
    let beamed = BeamSource(UtxoId(source.tx_id(), 0), None);
    SpellProverInput {
        tx_ins_beamed_source_utxos: BTreeMap::from([(0, beamed)]),
        ..prover_input(spell, vec![btc(destination()), source])
    }
}

fn finality_signature(canister: u64, message: &[u8; 32]) -> Vec<u8> {
    sign_falcon_1024(
        &finality_key(canister).0,
        message,
        &mut ChaCha20Rng::seed_from_u64(canister),
    )
    .unwrap()
}

fn utxo_source(host_chain: Chain) -> Transaction {
    proven_for(
        bitcoin_tx(vec![spending(&utxo(&funding(0xcc), 0))], vec![plain(1_000)]),
        &beaming_spell(),
        &SELF_VK,
        host_chain,
    )
}

#[test]
fn a_bitcoin_beam_source_needs_a_bitcoin_finality_cert() {
    let tx = utxo_source(Chain::Bitcoin);
    let txid = tx.compute_txid().to_byte_array();
    let certified = |canister, signed_height| {
        let message = bitcoin_finality_message(&txid, signed_height);
        Tx::Bitcoin(BitcoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: 900_000,
                signature: finality_signature(canister, &message),
            }),
        ))
    };
    check(&claim(certified(BITCOIN_CANISTER, 900_000))).unwrap();
    assert_rejected(&claim(btc(tx.clone())), NOT_FINAL);
    assert_rejected(&claim(certified(LITECOIN_CANISTER, 900_000)), NOT_FINAL);
    assert_rejected(&claim(certified(BITCOIN_CANISTER, 899_999)), NOT_FINAL);
}

#[test]
fn a_litecoin_beam_source_needs_a_litecoin_finality_cert() {
    let tx = utxo_source(Chain::Litecoin);
    let txid = tx.compute_txid().to_byte_array();
    let certified = |canister, message: [u8; 32]| {
        Tx::Litecoin(LitecoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: 3_000_000,
                signature: finality_signature(canister, &message),
            }),
        ))
    };
    let litecoin = litecoin_finality_message(&txid, 3_000_000);
    check(&claim(certified(LITECOIN_CANISTER, litecoin))).unwrap();
    assert_rejected(&claim(ltc(tx.clone())), NOT_FINAL);
    assert_rejected(&claim(certified(BITCOIN_CANISTER, litecoin)), NOT_FINAL);
    let bitcoin = bitcoin_finality_message(&txid, 3_000_000);
    assert_rejected(&claim(certified(LITECOIN_CANISTER, bitcoin)), NOT_FINAL);

    // Replaying a Bitcoin-proven tx with a valid Litecoin finality cert is rejected.
    let btc_tx = utxo_source(Chain::Bitcoin);
    let btc_txid = btc_tx.compute_txid().to_byte_array();
    let replayed = Tx::Litecoin(LitecoinTx::extended(
        btc_tx,
        None,
        Some(FinalityCert {
            block_height: 3_000_000,
            signature: finality_signature(
                LITECOIN_CANISTER,
                &litecoin_finality_message(&btc_txid, 3_000_000),
            ),
        }),
    ));
    assert_rejected(&claim(replayed), "well_formed");
}

#[test]
fn a_dogecoin_beam_source_needs_a_dogecoin_finality_cert() {
    let tx = utxo_source(Chain::Dogecoin);
    let txid = tx.compute_txid().to_byte_array();
    let certified = |canister, message: [u8; 32]| {
        Tx::Dogecoin(DogecoinTx::extended(
            tx.clone(),
            None,
            Some(FinalityCert {
                block_height: 5_000_000,
                signature: finality_signature(canister, &message),
            }),
        ))
    };
    let dogecoin = dogecoin_finality_message(&txid, 5_000_000);
    check(&claim(certified(DOGECOIN_CANISTER, dogecoin))).unwrap();
    assert_rejected(&claim(doge(tx.clone())), NOT_FINAL);
    assert_rejected(&claim(certified(BITCOIN_CANISTER, dogecoin)), NOT_FINAL);
    let bitcoin = bitcoin_finality_message(&txid, 5_000_000);
    assert_rejected(&claim(certified(DOGECOIN_CANISTER, bitcoin)), NOT_FINAL);
    let wrong_height = dogecoin_finality_message(&txid, 4_999_999);
    assert_rejected(
        &claim(certified(DOGECOIN_CANISTER, wrong_height)),
        NOT_FINAL,
    );
}

#[test]
fn a_cardano_beam_source_needs_a_cardano_finality_cert() {
    let tx = v16_tx(
        &beaming_spell(),
        &[output(key_address(1), MultiAsset::new())],
    );
    let certified = |canister, tx: &cml_chain::transaction::Transaction| {
        let message = cardano_finality_message(&original_tx_body_hash(tx));
        Tx::Cardano(CardanoTx::WithFinalityCert {
            tx: tx.clone(),
            finality: FinalityCert {
                block_height: 0,
                signature: finality_signature(canister, &message),
            },
        })
    };
    check(&claim(certified(CARDANO_CANISTER, &tx))).unwrap();
    assert_rejected(&claim(cardano(tx.clone())), NOT_FINAL);
    assert_rejected(&claim(certified(BITCOIN_CANISTER, &tx)), NOT_FINAL);
    let mut other = tx.clone();
    other.body.fee += 1;
    let Tx::Cardano(CardanoTx::WithFinalityCert { finality, .. }) =
        certified(CARDANO_CANISTER, &other)
    else {
        unreachable!()
    };
    let misattributed = Tx::Cardano(CardanoTx::WithFinalityCert { tx, finality });
    assert_rejected(&claim(misattributed), NOT_FINAL);
}

fn ethereum_source(chain_id: u64) -> EthereumTx {
    let mut spell = beaming_spell();
    spell.tx.ins = Some(vec![UtxoId(TxId([0xee; 32]), 0)]);
    spell.tx.coins = Some(vec![NativeOutput {
        amount: 0,
        dest: vec![0x77; 20],
        content: None,
    }]);
    let proof = [vec![0; 64], prove(&SELF_VK, Chain::Ethereum, &spell)].concat();
    record_with_proof(&spell, proof, chain_id, ETH_CHARMS, SELF_VK).unwrap()
}

#[test]
fn an_ethereum_beam_source_needs_an_ethereum_finality_cert() {
    let signed = |record: EthereumTx, canister| {
        let message = finality_message(record.chain_id, &record.charms, &record.eth_tx_id());
        Tx::Ethereum(EthereumTx {
            finality: Some(FinalityCert {
                block_height: 0,
                signature: finality_signature(canister, &message),
            }),
            ..record
        })
    };
    let record = ethereum_source(ETH_CHAIN_ID);
    check(&claim(signed(record.clone(), ETHEREUM_CANISTER))).unwrap();
    assert_rejected(&claim(Tx::Ethereum(record.clone())), "is not final");
    assert_rejected(&claim(signed(record, BITCOIN_CANISTER)), "is not final");
    let other_chain = ethereum_source(ETH_CHAIN_ID + 1);
    assert_rejected(
        &claim(signed(other_chain, ETHEREUM_CANISTER)),
        "is not final",
    );
}

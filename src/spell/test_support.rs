//! Helpers shared by charms and charms-cli host tests.

use super::{
    prove::test_transport::prover,
    prove_spell_tx::ProveSpellTxImpl,
    request::ProveRequest,
};
use charms_client::{
    NormalizedSpell,
    ethereum_tx::{PlaceholderRequest, plan_placeholder},
    tx::{Chain, EnchantedTx, Tx},
};

/// A prove request with empty app inputs and a placeholder change address.
pub fn request(spell: NormalizedSpell, prev_txs: Vec<Tx>, chain: Chain) -> ProveRequest {
    ProveRequest {
        spell,
        app_private_inputs: Default::default(),
        tx_ins_beamed_source_utxos: Default::default(),
        binaries: Default::default(),
        app_signatures: Default::default(),
        prev_txs,
        change_address: "addr".to_string(),
        fee_rate: 1.0,
        chain,
        collateral_utxo: None,
    }
}

/// A prover backed by the fake teeVM transport.
pub fn prove_spell_tx() -> ProveSpellTxImpl<super::prove::test_transport::FakeTeeVm> {
    ProveSpellTxImpl::new(prover())
}

/// A spell spending an Ethereum placeholder record's output 0 into one Ethereum output.
pub fn ethereum_hosted(amount: u64) -> (NormalizedSpell, Vec<Tx>) {
    let mut salt = [0u8; 32];
    salt[31] = 9;
    let carried: NormalizedSpell = serde_yaml::from_str(
        r#"
version: 16
tx:
  outs:
    - {}
  coins:
    - amount: 0
      dest: "0102030405060708090a0b0c0d0e0f1011121314"
app_public_inputs: {}
"#,
    )
    .unwrap();
    let plan = plan_placeholder(
        &carried,
        &PlaceholderRequest {
            chain_id: 1,
            charms: [0x33; 20],
            caller: [0x11; 20],
            salt,
            nonce: None,
        },
    )
    .unwrap();
    let mut spell = NormalizedSpell::default();
    spell.tx.ins = Some(vec![charms_data::UtxoId(plan.record.tx_id(), 0)]);
    spell.tx.outs = vec![charms_client::NormalizedCharms::new()];
    spell.tx.coins = Some(vec![charms_data::NativeOutput {
        amount,
        dest: vec![1; 20],
        content: None,
    }]);
    (spell, vec![Tx::Ethereum(plan.record)])
}

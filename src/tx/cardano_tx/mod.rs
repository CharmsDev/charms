//! v16 Cardano transactions. Pre-v16 proof checks stay in the client. Pre-v16
//! Cardano signing stays in the `scrolls_cardano` canister.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// v16 Cardano mint, spend, datum, and `CARDANO_VK` co-signing.
pub mod v16;

pub use charms_data::UtxoId;
pub use v16::{
    V16Cardano, V16Plan, fill_v16_coin_contents, from_v16_spell, plan_v16, sign_cardano_tx,
    v16_datum, v16_spend_address,
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExecutionUnitPrices {
    price_memory: f64,
    price_steps: f64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolParams {
    tx_fee_per_byte: u64,
    tx_fee_fixed: u64,
    min_fee_ref_script_cost_per_byte: u64,
    stake_pool_deposit: u64,
    stake_address_deposit: u64,
    max_value_size: u32,
    max_tx_size: u32,
    utxo_cost_per_byte: u64,
    collateral_percentage: u32,
    max_collateral_inputs: u32,
    execution_unit_prices: ExecutionUnitPrices,
    cost_models: BTreeMap<String, Vec<i64>>,
}

fn load_protocol_params() -> ProtocolParams {
    const PROTOCOL_JSON: &[u8] = include_bytes!("./protocol.json");
    serde_json::from_slice(PROTOCOL_JSON).expect("valid protocol.json")
}

/// Maps original spell input order to Cardano's sorted order.
/// `permutation[i]` is the sorted position of spell input `i`.
fn compute_input_permutation(spell_ins: &[UtxoId]) -> Vec<u32> {
    let mut indexed: Vec<(usize, &UtxoId)> = spell_ins.iter().enumerate().collect();
    indexed.sort_by_key(|(_, utxo)| {
        let mut tx_hash = utxo.0.0;
        tx_hash.reverse();
        (tx_hash, utxo.1)
    });

    let mut permutation = vec![0u32; spell_ins.len()];
    for (sorted_pos, (original_idx, _)) in indexed.iter().enumerate() {
        permutation[*original_idx] = sorted_pos as u32;
    }
    permutation
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_params_load() {
        let params = load_protocol_params();
        assert!(params.tx_fee_per_byte > 0);
        assert!(params.utxo_cost_per_byte > 0);
    }
}

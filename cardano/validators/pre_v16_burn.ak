use cardano/assets.{PolicyId}
use cardano/transaction.{OutputReference, Transaction, placeholder}

validator pre_v16_burn {
  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    _utxo: OutputReference,
    _self: Transaction,
  ) {
    False
  }

  mint(_redeemer: Data, _policy_id: PolicyId, _self: Transaction) {
    False
  }

  else(_) {
    fail
  }
}

const sample_utxo: OutputReference =
  OutputReference {
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: 0,
  }

test burn_spend_always_fails() {
  !pre_v16_burn.spend(None, Void, sample_utxo, placeholder)
}

test burn_mint_always_fails() {
  !pre_v16_burn.mint(Void, #"bb", placeholder)
}

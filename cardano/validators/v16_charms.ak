use aiken/collection/list
use cardano/assets.{PolicyId}
use cardano/transaction.{OutputReference, Transaction, placeholder}
use config

validator v16_charms(_app_vk: ByteArray) {
  mint(_redeemer: Data, _policy_id: PolicyId, self: Transaction) {
    list.has(self.extra_signatories, config.cardano_vkey_hash)
  }

  spend(
    _datum: Option<Data>,
    _redeemer: Data,
    _utxo: OutputReference,
    self: Transaction,
  ) {
    list.has(self.extra_signatories, config.cardano_vkey_hash)
  }

  else(_) {
    fail
  }
}

const sample_vk: ByteArray =
  #"1111111111111111111111111111111111111111111111111111111111111111"

const other_signer: ByteArray =
  #"ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

const sample_utxo: OutputReference =
  OutputReference {
    transaction_id: #"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    output_index: 0,
  }

test mint_succeeds_with_cardano_vkey_hash() {
  let tx = Transaction {
    ..placeholder,
    extra_signatories: [config.cardano_vkey_hash],
  }
  v16_charms.mint(sample_vk, Void, #"bb", tx)
}

test mint_fails_without_cardano_vkey_hash() {
  let tx = Transaction { ..placeholder, extra_signatories: [other_signer] }
  !v16_charms.mint(sample_vk, Void, #"bb", tx)
}

test mint_fails_with_empty_signatories() {
  !v16_charms.mint(sample_vk, Void, #"bb", placeholder)
}

test spend_succeeds_with_cardano_vkey_hash() {
  let tx = Transaction {
    ..placeholder,
    extra_signatories: [other_signer, config.cardano_vkey_hash],
  }
  v16_charms.spend(sample_vk, None, Void, sample_utxo, tx)
}

test spend_fails_without_cardano_vkey_hash() {
  let tx = Transaction { ..placeholder, extra_signatories: [other_signer] }
  !v16_charms.spend(sample_vk, None, Void, sample_utxo, tx)
}

test spend_fails_with_empty_signatories() {
  !v16_charms.spend(sample_vk, None, Void, sample_utxo, placeholder)
}

//! The v16 pipeline the acceptance tests read: spells proven by `SPELL_VK` on teeVM, then
//! authorized by the chain guests. Every successful run's instruction count is recorded for the
//! budget table.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

use bitcoin::{
    CompressedPublicKey, Transaction, TxOut,
    consensus::encode::serialize,
    hashes::Hash,
    key::XOnlyPublicKey,
    secp256k1::{Message, Secp256k1, schnorr},
};
use charms_client::{
    BeamSource, NormalizedCharms, NormalizedSpell, SpellProverInput,
    bitcoin_tx::BitcoinTx,
    cardano_tx::{CardanoTx, asset_name, original_tx_body_hash, v16_policy_id},
    ethereum_tx::{
        EthereumTx, PlaceholderRequest, V16_METADATA_VERSION_BIT, eth_verifier_digest,
        metadata_v16_digest, plan_placeholder, record_with_proof,
    },
    finality::{FinalityCert, bitcoin_finality_message},
    scrolls::{
        ScrollsPubkey, ScrollsSpendInput, coinbase_utxo_id, scrolls_p2pkh_script_pubkey,
        scrolls_p2pkh_script_sig, scrolls_p2tr_script_pubkey, scrolls_signing_nonce,
        scrolls_signing_nonce_from_creating_tx, scrolls_witness,
    },
    tx::{Chain, EnchantedTx, Tx, to_serialized_pv},
    utxo_id_hash,
};
use charms_data::{App, Data, NativeOutput, UtxoId, util};
use cml_chain::{
    Serialize as _, Value,
    address::{Address, EnterpriseAddress},
    assets::{Mint, MultiAsset},
    certs::Credential,
    crypto::{Ed25519KeyHash, Ed25519Signature, TransactionHash, Vkey, Vkeywitness},
    plutus::PlutusData,
    transaction::{
        DatumOption, Transaction as CardanoTransaction, TransactionBody, TransactionInput,
        TransactionOutput, TransactionWitnessSet,
    },
};
use teevm_core::SignatureScheme;
use cml_core::serialization::RawBytesEncoding;
use teevm_pocket_tests::teevm::{Run, TeeVm};

use crate::{
    fixtures::*,
    world::{World, once, world},
};

pub const SPELL_CHECKER: &str = "charms-spell-checker";
pub const SCROLLS_BITCOIN: &str = "charms-scrolls-bitcoin-guest";
pub const SCROLLS_LITECOIN: &str = "charms-scrolls-litecoin-guest";
pub const SCROLLS_DOGECOIN: &str = "charms-scrolls-dogecoin-guest";
pub const CARDANO: &str = "charms-cardano-guest";
pub const ETH_VERIFIER: &str = "charms-eth-verifier-guest";
pub const METADATA: &str = "charms-metadata-guest";
pub const SCHNORR: SignatureScheme = SignatureScheme::Schnorr_Secp256k1;
pub const ECDSA: SignatureScheme = SignatureScheme::Ecdsa_Secp256k1;

pub struct Measurement {
    pub guest: &'static str,
    pub scenario: String,
    pub instructions: u64,
}

/// A transaction carrying a spell `SPELL_VK` proved on teeVM.
pub struct Proven {
    pub input: SpellProverInput,
    pub proof: Vec<u8>,
    pub tx: Transaction,
}

/// A Scrolls input of a spending transaction and the guest run that signed it.
pub struct ScrollsInput {
    pub creating_tx: Transaction,
    pub pubkey: ScrollsPubkey,
    pub signing_nonce: [u8; 32],
    pub sighash: [u8; 32],
    pub stdin: Vec<u8>,
    pub signature: [u8; 64],
}

/// A proven transaction whose inputs all spend Scrolls outputs, witnessed by a Scrolls guest.
pub struct ScrollsSpend {
    pub proven: Proven,
    pub prevouts: Vec<TxOut>,
    pub inputs: Vec<ScrollsInput>,
    pub signed: Transaction,
}

pub struct CardanoFlow {
    pub funding: CardanoTransaction,
    pub input: SpellProverInput,
    /// The proven transaction before `CARDANO_VK` cosigned it.
    pub unsigned: CardanoTransaction,
    pub stdin: Vec<u8>,
    pub body_hash: [u8; 32],
    pub signature: [u8; 64],
    pub signed: CardanoTransaction,
}

pub struct EthereumFlow {
    pub input: SpellProverInput,
    pub proof: Vec<u8>,
    pub stdin: EthVerifierInput,
    pub digest: [u8; 32],
    pub signature: [u8; 64],
    /// The proved record `CharmsApply` would store.
    pub record: EthereumTx,
    /// A later spell spending [`Self::record`], proven by `SPELL_VK`.
    pub spend: SpellProverInput,
}

pub struct MetadataFlow {
    pub proven: Proven,
    pub stdin: MetadataGuestInput,
    pub version: u64,
    pub digest: [u8; 32],
    pub signature: [u8; 64],
}

pub struct Flows {
    pub v12: Transaction,
    /// A v16 mint whose output 0 is beamed to a spell-less output.
    pub beam_source: Proven,
    /// Spends a v12 output, `beam_source`:1, and the beamed output; creates a Scrolls output.
    pub kitchen_sink: Proven,
    /// Spends `kitchen_sink`:2 and a coinbase Scrolls output, signed by `SCROLLS_BITCOIN_VK`.
    pub bitcoin_spend: ScrollsSpend,
    /// Creates a Litecoin Scrolls output.
    pub litecoin_creation: Proven,
    /// Spends `litecoin_creation`:1 and a coinbase Scrolls output, signed by `SCROLLS_LITECOIN_VK`.
    pub litecoin_spend: ScrollsSpend,
    pub dogecoin_creation: Proven,
    pub dogecoin_spend: ScrollsSpend,
    /// Transfers `beam_source`:1 with no app binaries, so only a verified v16 proof admits it.
    pub transfer: Proven,
    pub cardano: CardanoFlow,
    pub ethereum: EthereumFlow,
    pub metadata: MetadataFlow,
    pub measurements: Vec<Measurement>,
}

/// Builds the pipeline on first use. Call it before taking [`World::teevm`], which it locks.
pub fn flows() -> &'static Flows {
    static FLOWS: OnceLock<Result<Flows, String>> = OnceLock::new();
    once(&FLOWS, || Flows::build(world()))
}

/// The teeVM key for a Scrolls output: `public_keys(scrolls_vk, signing_nonce, {schnorr})`.
pub fn scrolls_key(
    w: &World,
    teevm: &TeeVm,
    scrolls_vk: &[u8; 32],
    signing_nonce: &[u8; 32],
) -> (XOnlyPublicKey, charms_client::attestation::PublicKeyAttestation) {
    let (key, attestation) = w.attested_key(teevm, scrolls_vk, signing_nonce, SCHNORR);
    (XOnlyPublicKey::from_slice(&key).unwrap(), attestation)
}

pub fn scrolls_ecdsa_key(
    w: &World,
    teevm: &TeeVm,
    scrolls_vk: &[u8; 32],
    signing_nonce: &[u8; 32],
) -> (
    CompressedPublicKey,
    charms_client::attestation::PublicKeyAttestation,
) {
    let (key, attestation) = w.attested_key(teevm, scrolls_vk, signing_nonce, ECDSA);
    let ScrollsPubkey::Ecdsa(pk) = ScrollsPubkey::from_bytes(ECDSA, &key).unwrap() else {
        unreachable!("ECDSA scheme yields an Ecdsa ScrollsPubkey")
    };
    (pk, attestation)
}

/// The base prover input: `SPELL_VK`, the accept-all app binary, and the v16 key attestation.
pub fn prover_input(w: &World, spell: NormalizedSpell, prev_txs: Vec<Tx>) -> SpellProverInput {
    SpellProverInput {
        self_spell_vk: w.spell_vk,
        prev_txs,
        spell,
        tx_ins_beamed_source_utxos: BTreeMap::new(),
        app_input: Some(accept_all_binaries()),
        v16_pubkey_attestation: Some(w.v16_key.clone()),
        scroll_attestations: None,
        scroll_chain: None,
    }
}

pub fn scrolls_stdin(
    spend: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    creating_tx: &Transaction,
    pubkey: &ScrollsPubkey,
) -> Vec<u8> {
    util::write(&ScrollsSpendInput {
        spending_tx: serialize(spend),
        input_index: index as u32,
        creating_tx: serialize(creating_tx),
        prevouts: (prevouts.iter())
            .map(|out| (out.value.to_sat(), out.script_pubkey.to_bytes()))
            .collect(),
        scrolls_pubkey: pubkey.to_bytes(),
        spell: None,
    })
    .unwrap()
}

/// `libbitcoinconsensus` verification of input `index` with every flag, Taproot included.
pub fn consensus_verify(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
) -> Result<(), bitcoinconsensus::Error> {
    let spent: Vec<bitcoinconsensus::Utxo> = (prevouts.iter())
        .map(|out| bitcoinconsensus::Utxo {
            script_pubkey: out.script_pubkey.as_bytes().as_ptr(),
            script_pubkey_len: out.script_pubkey.len() as u32,
            value: out.value.to_sat() as i64,
        })
        .collect();
    bitcoinconsensus::verify_with_flags(
        prevouts[index].script_pubkey.as_bytes(),
        prevouts[index].value.to_sat(),
        &serialize(tx),
        Some(&spent),
        index,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT,
    )
}

pub fn consensus_verify_legacy(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
) -> Result<(), bitcoinconsensus::Error> {
    bitcoinconsensus::verify_with_flags(
        prevouts[index].script_pubkey.as_bytes(),
        prevouts[index].value.to_sat(),
        &serialize(tx),
        None,
        index,
        bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT,
    )
}

pub fn verify_bip340(pubkey: &[u8; 32], digest: &[u8; 32], signature: &[u8]) -> bool {
    let (Ok(pubkey), Ok(signature)) = (
        XOnlyPublicKey::from_slice(pubkey),
        schnorr::Signature::from_slice(signature),
    ) else {
        return false;
    };
    (Secp256k1::verification_only())
        .verify_schnorr(&signature, &Message::from_digest(*digest), &pubkey)
        .is_ok()
}

/// `tx` with a Bitcoin finality certificate for `block_height` from the test finality key.
pub fn certified(tx: Transaction, block_height: u64) -> BitcoinTx {
    let message = bitcoin_finality_message(&tx.compute_txid().to_byte_array(), block_height);
    BitcoinTx::extended(
        tx,
        None,
        Some(FinalityCert {
            block_height,
            signature: sign_finality(BITCOIN_FINALITY, &message),
        }),
    )
}

pub fn signature_bytes<const N: usize>(run: &Run, scheme: SignatureScheme) -> [u8; N] {
    let response = (run.result.as_ref()).unwrap_or_else(|e| panic!("the run failed: {e:?}"));
    (response.signatures[&scheme].to_vec()).try_into().unwrap()
}

pub fn cardano_key_address(seed: u8) -> Address {
    let hash = Ed25519KeyHash::from_raw_bytes(&[seed; 28]).unwrap();
    EnterpriseAddress::new(0, Credential::new_pub_key(hash)).to_address()
}

pub fn cardano(tx: CardanoTransaction) -> Tx {
    Tx::Cardano(CardanoTx::Simple(tx))
}

/// `tx` with `CARDANO_VK`'s Ed25519 witness `signature` by `vkey`.
pub fn cosigned(mut tx: CardanoTransaction, vkey: &[u8; 32], signature: &[u8; 64]) -> CardanoTransaction {
    let witness = Vkeywitness::new(
        Vkey::from_raw_bytes(vkey).unwrap(),
        Ed25519Signature::from_raw_bytes(signature).unwrap(),
    );
    tx.witness_set.vkeywitnesses = Some(vec![witness].into());
    tx
}

pub fn cardano_stdin(tx: &CardanoTransaction, prev_txs: &[CardanoTransaction]) -> Vec<u8> {
    util::write(&CardanoSignInput {
        tx_cbor: tx.to_cbor_bytes(),
        prev_txs_cbor: prev_txs.iter().map(|tx| tx.to_cbor_bytes()).collect(),
    })
    .unwrap()
}

impl Flows {
    fn build(w: &World) -> Self {
        let teevm = w.teevm();
        let mut flows = Recorder {
            w,
            teevm: &teevm,
            measurements: Vec::new(),
        };

        let beam_destination = funding(0xdd);
        let source_funding = funding(0xb0);
        let mut carried = token_spell(&[1000, 500]);
        carried.tx.beamed_outs = Some(BTreeMap::from([(
            0,
            utxo_id_hash(&utxo(&beam_destination, 0)),
        )]));
        let tx = bitcoin_tx(
            vec![spending(&utxo(&source_funding, 0))],
            vec![plain(1000), plain(1000)],
        );
        let beam_source = flows.prove("v16 Bitcoin mint beaming 1000 tokens", tx, &carried, btc, |spell| {
            prover_input(w, spell, vec![btc(source_funding.clone())])
        });

        let v12 = v12_source();
        let v12_spell = committed(v12.clone(), btc);
        let v12_apps: Vec<App> = v12_spell.app_public_inputs.keys().cloned().collect();
        let v12_charms: Vec<(App, Data)> = (v12_spell.tx.outs[0].iter())
            .map(|(index, data)| (v12_apps[*index as usize].clone(), data.clone()))
            .collect();
        assert!(!v12_charms.is_empty(), "v12 output 0 holds charms");
        let mut carried = spell_of(&[
            v12_charms,
            vec![(token(), Data::from(&1500u64))],
            vec![(scroll_app(), Data::from(&"state"))],
        ]);
        carried.tx.scrolls = Some(BTreeSet::from([2]));
        let first_input = utxo(&v12, 0);
        let scroll_nonce = scrolls_signing_nonce(&first_input, 2);
        let scrolls_bitcoin_vk = w.dev.scrolls_bitcoin.vk();
        let (scroll_key, scroll_attestation) =
            scrolls_key(w, &teevm, &scrolls_bitcoin_vk, &scroll_nonce);
        let tx = bitcoin_tx(
            vec![
                spending(&first_input),
                spending(&utxo(&beam_source.tx, 1)),
                spending(&utxo(&beam_destination, 0)),
            ],
            vec![
                plain(1000),
                plain(1000),
                paying(1000, scrolls_p2tr_script_pubkey(&scroll_key)),
            ],
        );
        let beam_certificate = Tx::Bitcoin(certified(beam_source.tx.clone(), FINAL_HEIGHT));
        let beamed = BeamSource(utxo(&beam_source.tx, 0), None);
        let kitchen_sink = flows.prove(
            "v12 Groth16 + v16 + beam prev_txs, Scrolls output",
            tx,
            &carried,
            btc,
            |spell| SpellProverInput {
                tx_ins_beamed_source_utxos: BTreeMap::from([(2, beamed)]),
                scroll_attestations: Some(BTreeMap::from([(2, scroll_attestation)])),
                ..prover_input(
                    w,
                    spell,
                    vec![btc(v12.clone()), beam_certificate, btc(beam_destination.clone())],
                )
            },
        );

        let coinbase_nonce = scrolls_signing_nonce(&coinbase_utxo_id(COINBASE_HEIGHT), 0);
        let (coinbase_btc_key, _) = scrolls_key(w, &teevm, &scrolls_bitcoin_vk, &coinbase_nonce);
        let btc_coinbase = bitcoin_tx(
            vec![coinbase_input(COINBASE_HEIGHT)],
            vec![paying(5000, scrolls_p2tr_script_pubkey(&coinbase_btc_key))],
        );
        let spend = bitcoin_tx(
            vec![
                spending(&utxo(&kitchen_sink.tx, 2)),
                spending(&utxo(&btc_coinbase, 0)),
            ],
            vec![plain(5500)],
        );
        let proven = flows.prove("Bitcoin Scrolls spend", spend, &scroll_burn_spell(1), btc, |spell| {
            prover_input(w, spell, vec![btc(kitchen_sink.tx.clone()), btc(btc_coinbase.clone())])
        });
        let bitcoin_spend = flows.authorize_scrolls(
            SCROLLS_BITCOIN,
            &scrolls_bitcoin_vk,
            proven,
            vec![
                (kitchen_sink.tx.clone(), ScrollsPubkey::Schnorr(scroll_key)),
                (btc_coinbase, ScrollsPubkey::Schnorr(coinbase_btc_key)),
            ],
        );

        let scrolls_litecoin_vk = w.dev.scrolls_litecoin.vk();
        let litecoin_funding = funding(0x1c);
        let litecoin_first = utxo(&litecoin_funding, 0);
        let (litecoin_key, litecoin_attestation) = scrolls_key(
            w,
            &teevm,
            &scrolls_litecoin_vk,
            &scrolls_signing_nonce(&litecoin_first, 1),
        );
        let mut carried = spell_of(&[vec![], vec![(scroll_app(), Data::from(&"state"))]]);
        carried.tx.scrolls = Some(BTreeSet::from([1]));
        let tx = bitcoin_tx(
            vec![spending(&litecoin_first)],
            vec![plain(1000), paying(1000, scrolls_p2tr_script_pubkey(&litecoin_key))],
        );
        let litecoin_creation = flows.prove("Litecoin Scrolls output", tx, &carried, ltc, |spell| {
            SpellProverInput {
                scroll_attestations: Some(BTreeMap::from([(1, litecoin_attestation)])),
                ..prover_input(w, spell, vec![ltc(litecoin_funding.clone())])
            }
        });

        let (coinbase_ltc_key, _) = scrolls_key(w, &teevm, &scrolls_litecoin_vk, &coinbase_nonce);
        let ltc_coinbase = bitcoin_tx(
            vec![coinbase_input(COINBASE_HEIGHT)],
            vec![paying(5000, scrolls_p2tr_script_pubkey(&coinbase_ltc_key))],
        );
        let spend = bitcoin_tx(
            vec![
                spending(&utxo(&litecoin_creation.tx, 1)),
                spending(&utxo(&ltc_coinbase, 0)),
            ],
            vec![plain(5500)],
        );
        let proven = flows.prove("Litecoin Scrolls spend", spend, &scroll_burn_spell(1), ltc, |spell| {
            prover_input(w, spell, vec![ltc(litecoin_creation.tx.clone()), ltc(ltc_coinbase.clone())])
        });
        let litecoin_spend = flows.authorize_scrolls(
            SCROLLS_LITECOIN,
            &scrolls_litecoin_vk,
            proven,
            vec![
                (litecoin_creation.tx.clone(), ScrollsPubkey::Schnorr(litecoin_key)),
                (ltc_coinbase, ScrollsPubkey::Schnorr(coinbase_ltc_key)),
            ],
        );

        let scrolls_dogecoin_vk = w.dev.scrolls_dogecoin.vk();
        let dogecoin_funding = funding(0xd0);
        let dogecoin_first = utxo(&dogecoin_funding, 0);
        let (dogecoin_key, dogecoin_attestation) = scrolls_ecdsa_key(
            w,
            &teevm,
            &scrolls_dogecoin_vk,
            &scrolls_signing_nonce(&dogecoin_first, 1),
        );
        let mut carried = spell_of(&[vec![], vec![(scroll_app(), Data::from(&"state"))]]);
        carried.tx.scrolls = Some(BTreeSet::from([1]));
        let tx = bitcoin_tx(
            vec![spending(&dogecoin_first)],
            vec![plain(1000), paying(1000, scrolls_p2pkh_script_pubkey(&dogecoin_key))],
        );
        let dogecoin_creation = flows.prove("Dogecoin Scrolls output", tx, &carried, doge, |spell| {
            SpellProverInput {
                scroll_attestations: Some(BTreeMap::from([(1, dogecoin_attestation)])),
                ..prover_input(w, spell, vec![doge(dogecoin_funding.clone())])
            }
        });

        let (coinbase_doge_key, _) =
            scrolls_ecdsa_key(w, &teevm, &scrolls_dogecoin_vk, &coinbase_nonce);
        let doge_coinbase = bitcoin_tx(
            vec![coinbase_input(COINBASE_HEIGHT)],
            vec![paying(5000, scrolls_p2pkh_script_pubkey(&coinbase_doge_key))],
        );
        let spend = bitcoin_tx(
            vec![
                spending(&utxo(&dogecoin_creation.tx, 1)),
                spending(&utxo(&doge_coinbase, 0)),
            ],
            vec![plain(5500)],
        );
        let proven = flows.prove("Dogecoin Scrolls spend", spend, &scroll_burn_spell(1), doge, |spell| {
            prover_input(
                w,
                spell,
                vec![doge(dogecoin_creation.tx.clone()), doge(doge_coinbase.clone())],
            )
        });
        let dogecoin_spend = flows.authorize_scrolls(
            SCROLLS_DOGECOIN,
            &scrolls_dogecoin_vk,
            proven,
            vec![
                (dogecoin_creation.tx.clone(), ScrollsPubkey::Ecdsa(dogecoin_key)),
                (doge_coinbase, ScrollsPubkey::Ecdsa(coinbase_doge_key)),
            ],
        );

        let tx = bitcoin_tx(vec![spending(&utxo(&beam_source.tx, 1))], vec![plain(1000)]);
        let transfer = flows.prove("v16 prev_tx transfer, no app binaries", tx, &token_spell(&[500]), btc, |spell| {
            SpellProverInput {
                app_input: None,
                ..prover_input(w, spell, vec![btc(beam_source.tx.clone())])
            }
        });

        let cardano = flows.cardano();
        let ethereum = flows.ethereum();
        let metadata = flows.metadata();

        let measurements = flows.measurements;
        Self {
            v12,
            beam_source,
            kitchen_sink,
            bitcoin_spend,
            litecoin_creation,
            litecoin_spend,
            dogecoin_creation,
            dogecoin_spend,
            transfer,
            cardano,
            ethereum,
            metadata,
            measurements,
        }
    }
}

struct Recorder<'a> {
    w: &'a World,
    teevm: &'a TeeVm,
    measurements: Vec<Measurement>,
}

impl Recorder<'_> {
    fn record(&mut self, guest: &'static str, scenario: &str, run: &Run) {
        let instructions = run.instructions.expect("teeVM logs the run's instructions");
        self.measurements.push(Measurement {
            guest,
            scenario: scenario.to_string(),
            instructions,
        });
    }

    /// Proves the spell `tx` carries once its `host` fills inputs and coins, then returns `tx`
    /// carrying the proof.
    fn prove(
        &mut self,
        scenario: &str,
        tx: Transaction,
        carried: &NormalizedSpell,
        host: fn(Transaction) -> Tx,
        input: impl FnOnce(NormalizedSpell) -> SpellProverInput,
    ) -> Proven {
        let input = input(committed(with_spell(tx.clone(), carried, &[]), host));
        let (proof, run) = self.w.prove(self.teevm, &input);
        self.record(SPELL_CHECKER, scenario, &run);
        let tx = with_spell(tx, carried, &proof);
        Proven { input, proof, tx }
    }

    /// Signs every input of `proven` with the Scrolls guest at `guest_vk`. Input `i` spends an
    /// output of `creators[i].0` paying `creators[i].1`.
    fn authorize_scrolls(
        &mut self,
        guest: &'static str,
        guest_vk: &[u8; 32],
        proven: Proven,
        creators: Vec<(Transaction, ScrollsPubkey)>,
    ) -> ScrollsSpend {
        let prevouts: Vec<TxOut> = (proven.tx.input.iter())
            .zip(&creators)
            .map(|(input, (creating_tx, _))| {
                creating_tx.output[input.previous_output.vout as usize].clone()
            })
            .collect();
        let mut signed = proven.tx.clone();
        let mut inputs = Vec::new();
        for (index, (creating_tx, pubkey)) in creators.into_iter().enumerate() {
            let vout = proven.tx.input[index].previous_output.vout;
            let signing_nonce = scrolls_signing_nonce_from_creating_tx(&creating_tx, vout).unwrap();
            let scheme = pubkey.scheme();
            let sighash = pubkey.sighash(&proven.tx, index, &prevouts).unwrap();
            let stdin = scrolls_stdin(&proven.tx, index, &prevouts, &creating_tx, &pubkey);
            let run = self.teevm.run(
                self.w.user,
                guest_vk,
                &stdin,
                BTreeSet::from([scheme]),
                signing_nonce,
                Some(sighash.to_vec()),
            );
            let committed = &(run.result.as_ref()).unwrap_or_else(|e| panic!("{guest}: {e:?}")).committed;
            assert_eq!(committed.as_slice(), sighash);
            let signature = signature_bytes::<64>(&run, scheme);
            let creator = match creating_tx.is_coinbase() {
                true => "coinbase",
                false => "spell",
            };
            self.record(guest, &format!("spend of a {creator}-created Scrolls output"), &run);
            match pubkey {
                ScrollsPubkey::Schnorr(pk) => {
                    signed.input[index].witness = scrolls_witness(&signature, &pk);
                }
                ScrollsPubkey::Ecdsa(pk) => {
                    signed.input[index].script_sig = scrolls_p2pkh_script_sig(&signature, &pk).unwrap();
                }
            }
            inputs.push(ScrollsInput {
                creating_tx,
                pubkey,
                signing_nonce,
                sighash,
                stdin,
                signature,
            });
        }
        ScrollsSpend {
            proven,
            prevouts,
            inputs,
            signed,
        }
    }

    /// Mints 1000 v16 CNTs of [`token`] under the compiled `V16_CARDANO_SCRIPT`, then has
    /// `CARDANO_VK` cosign.
    fn cardano(&mut self) -> CardanoFlow {
        let w = self.w;
        let funding_input = TransactionInput::new(TransactionHash::from([0xc0; 32]), 0);
        let funding_out = TransactionOutput::new(cardano_key_address(1), Value::from(10_000_000u64), None, None);
        let funding = CardanoTransaction::new(
            TransactionBody::new(vec![funding_input].into(), vec![funding_out], 200_000),
            TransactionWitnessSet::new(),
            true,
            None,
        );
        let (policy, _) = v16_policy_id(&w.scripts.v16_charms, &token()).unwrap();
        let mut units = MultiAsset::new();
        units.set(policy, asset_name(&token()), 1000);
        let mut mint = Mint::new();
        mint.set(policy, asset_name(&token()), 1000);
        let carried = token_spell(&[1000]);
        let carrying = |proof: Vec<u8>| {
            let datum = PlutusData::new_bytes(util::write(&(&carried, proof, vec![0u32])).unwrap());
            let outputs = vec![
                TransactionOutput::new(cardano_key_address(2), Value::new(2_000_000, units.clone()), None, None),
                TransactionOutput::new(
                    cardano_key_address(9),
                    Value::from(1_000_000u64),
                    Some(DatumOption::new_datum(datum)),
                    None,
                ),
            ];
            let input = TransactionInput::new(TransactionHash::from(original_tx_body_hash(&funding)), 0);
            let mut body = TransactionBody::new(vec![input].into(), outputs, 200_000);
            body.mint = Some(mint.clone());
            let signer = Ed25519KeyHash::from_raw_bytes(&w.cardano_vkey_hash).unwrap();
            body.required_signers = Some(vec![signer].into());
            CardanoTransaction::new(body, TransactionWitnessSet::new(), true, None)
        };
        let spell = CardanoTx::Simple(carrying(vec![])).spell_for_display().unwrap();
        let input = prover_input(w, spell, vec![cardano(funding.clone())]);
        let (proof, run) = w.prove(self.teevm, &input);
        self.record(SPELL_CHECKER, "Cardano v16 CNT mint", &run);

        let unsigned = carrying(proof);
        let stdin = cardano_stdin(&unsigned, &[funding.clone()]);
        let body_hash = original_tx_body_hash(&unsigned);
        let run = self.teevm.run(
            w.user,
            &w.dev.cardano.vk(),
            &stdin,
            BTreeSet::from([SignatureScheme::Ed25519]),
            [0; 32],
            Some(body_hash.to_vec()),
        );
        self.record(CARDANO, "cosign of a v16 CNT mint", &run);
        let signature = signature_bytes::<64>(&run, SignatureScheme::Ed25519);
        let signed = cosigned(unsigned.clone(), &w.cardano_vkey, &signature);
        CardanoFlow {
            funding,
            input,
            unsigned,
            stdin,
            body_hash,
            signature,
            signed,
        }
    }

    /// Mints 1000 tokens on an Ethereum placeholder, has `ETH_VERIFIER_VK` sign the proof, then
    /// spends the resulting proved record in a later spell.
    fn ethereum(&mut self) -> EthereumFlow {
        let w = self.w;
        let owner = NativeOutput {
            amount: 0,
            dest: ETH_OWNER.to_vec(),
            content: None,
        };
        let mut empty = NormalizedSpell::default();
        empty.tx.outs = vec![NormalizedCharms::new()];
        empty.tx.coins = Some(vec![owner.clone()]);
        let request = PlaceholderRequest {
            chain_id: ETH_CHAIN_ID,
            charms: ETH_CHARMS_PROXY,
            caller: ETH_OWNER,
            salt: [0x5a; 32],
            nonce: None,
        };
        let placeholder = plan_placeholder(&empty, &request).unwrap().record;

        let mut spell = token_spell(&[1000]);
        spell.tx.ins = Some(vec![UtxoId(Tx::Ethereum(placeholder.clone()).tx_id(), 0)]);
        spell.tx.coins = Some(vec![owner.clone()]);
        let input = prover_input(w, spell.clone(), vec![Tx::Ethereum(placeholder.clone())]);
        let (proof, run) = w.prove(self.teevm, &input);
        self.record(SPELL_CHECKER, "Ethereum mint on a placeholder", &run);

        let stdin = EthVerifierInput {
            chain_id: ETH_CHAIN_ID,
            charms_proxy: ETH_CHARMS_PROXY,
            spell_vk: w.spell_vk,
            spell_cbor: util::write(&spell).unwrap(),
            falcon_proof: proof.clone(),
        };
        let public_values = to_serialized_pv(16, &w.spell_vk, Chain::Ethereum, &spell);
        let digest = eth_verifier_digest(ETH_CHAIN_ID, &ETH_CHARMS_PROXY, &public_values, &proof);
        let run = self.teevm.run(
            w.user,
            &w.dev.eth_verifier.vk(),
            &util::write(&stdin).unwrap(),
            schnorr(),
            [0; 32],
            Some(digest.to_vec()),
        );
        self.record(ETH_VERIFIER, "signature over a v16 Ethereum mint", &run);
        let signature = signature_bytes::<64>(&run, SCHNORR);
        let record = record_with_proof(
            &spell,
            [signature.as_slice(), &proof].concat(),
            ETH_CHAIN_ID,
            ETH_CHARMS_PROXY,
            w.spell_vk,
        )
        .unwrap();

        let mut later = token_spell(&[1000]);
        later.tx.ins = Some(vec![UtxoId(Tx::Ethereum(record.clone()).tx_id(), 0)]);
        later.tx.coins = Some(vec![owner]);
        let spend = SpellProverInput {
            app_input: None,
            ..prover_input(w, later, vec![Tx::Ethereum(record.clone())])
        };
        let (_, run) = w.prove(self.teevm, &spend);
        self.record(SPELL_CHECKER, "Ethereum transfer of a proved record", &run);

        EthereumFlow {
            input,
            proof,
            stdin,
            digest,
            signature,
            record,
            spend,
        }
    }

    /// Creates [`metadata_token`]'s reference NFT on Bitcoin, then has `METADATA_VK` sign its
    /// metadata at the certified block height.
    fn metadata(&mut self) -> MetadataFlow {
        let w = self.w;
        let nft_funding = funding(0x3e);
        let carried = spell_of(&[vec![(reference_nft(), Data::from(&reference_data()))]]);
        let tx = bitcoin_tx(vec![spending(&utxo(&nft_funding, 0))], vec![plain(1000)]);
        let proven = self.prove("reference NFT creation", tx, &carried, btc, |spell| {
            prover_input(w, spell, vec![btc(nft_funding.clone())])
        });

        let stdin = MetadataGuestInput {
            chain_id: ETH_CHAIN_ID,
            charms_proxy: ETH_CHARMS_PROXY,
            app: metadata_token(),
            tx: certified(proven.tx.clone(), FINAL_HEIGHT),
        };
        let version = V16_METADATA_VERSION_BIT + FINAL_HEIGHT;
        let metadata_hash: [u8; 32] = hex_field(&metadata_vector(), "metadataHash");
        let digest = metadata_v16_digest(
            ETH_CHAIN_ID,
            &ETH_CHARMS_PROXY,
            &app_key(&metadata_token()),
            version,
            &metadata_hash,
        );
        let run = self.teevm.run(
            w.user,
            &w.dev.metadata.vk(),
            &util::write(&stdin).unwrap(),
            schnorr(),
            [0; 32],
            Some(digest.to_vec()),
        );
        self.record(METADATA, "signature over reference NFT metadata", &run);
        let signature = signature_bytes::<64>(&run, SCHNORR);
        MetadataFlow {
            proven,
            stdin,
            version,
            digest,
            signature,
        }
    }
}

/// A `0x`-prefixed 32-byte hex field of a JSON vector.
pub fn hex_field(vector: &serde_json::Value, field: &str) -> [u8; 32] {
    let text = vector[field].as_str().unwrap();
    hex::decode(text.trim_start_matches("0x")).unwrap().try_into().unwrap()
}

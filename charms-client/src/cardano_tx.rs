//! Cardano transaction encoding, CNT mapping, and Cardano finality certificates.

use crate::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, Proof, V10, V16, beamed_out_to_hash,
    charms,
    finality::{FinalityCert, cardano_finality_message, verify_falcon_finality},
    tx,
    tx::{EnchantedTx, VerificationPins},
};
use anyhow::{Context, anyhow, bail, ensure};
use charms_data::{App, B32, Charms, Data, NFT, NativeOutput, TOKEN, TxId, UtxoId, util};
use cml_chain::{
    Deserialize, PolicyId, Serialize,
    address::Address,
    assets::{AssetName, ClampedSub, MultiAsset},
    certs::Credential,
    crypto::{ScriptHash, TransactionHash},
    plutus::{PlutusData, PlutusV3Script, RedeemerTag},
    transaction::{ConwayFormatTxOut, DatumOption, ScriptRef, Transaction, TransactionOutput},
};
use cml_core::serialization::RawBytesEncoding;
use ed25519_dalek::{Signature, VerifyingKey};
use hex_literal::hex;
use pallas_codec::minicbor;
use pallas_crypto::hash::Hasher;
use serde_with::serde_as;
use std::collections::{BTreeMap, BTreeSet};

serde_with::serde_conv!(
    TransactionHex,
    Transaction,
    |tx: &Transaction| hex::encode(tx.to_cbor_bytes()),
    |s: String| Transaction::from_cbor_bytes(&hex::decode(s.as_bytes())?)
        .map_err(|e| anyhow!("{}", e))
);

/// A Cardano transaction, optionally carrying a finality certificate.
#[serde_as]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum CardanoTx {
    /// Bare Cardano transaction with no finality attachment.
    Simple(#[serde_as(as = "TransactionHex")] Transaction),
    /// Carries a Cardano finality canister Falcon-1024 certificate over
    /// [`cardano_finality_message`] of the original body hash.
    WithFinalityCert {
        /// The Cardano transaction.
        #[serde_as(as = "TransactionHex")]
        tx: Transaction,
        /// Falcon-1024 finality certificate issued by the Cardano finality canister.
        finality: FinalityCert,
    },
}

impl PartialEq for CardanoTx {
    fn eq(&self, other: &Self) -> bool {
        if std::ptr::eq(self, other) {
            return true;
        }
        match (self, other) {
            (CardanoTx::Simple(a), CardanoTx::Simple(b)) => a.to_cbor_bytes() == b.to_cbor_bytes(),
            (
                CardanoTx::WithFinalityCert {
                    tx: a,
                    finality: fa,
                },
                CardanoTx::WithFinalityCert {
                    tx: b,
                    finality: fb,
                },
            ) => a.to_cbor_bytes() == b.to_cbor_bytes() && fa == fb,
            _ => false,
        }
    }
}

impl CardanoTx {
    /// Decode a CBOR-hex Cardano transaction as [`CardanoTx::Simple`].
    pub fn from_hex(hex: &str) -> anyhow::Result<Self> {
        Ok(Self::Simple(
            Transaction::from_cbor_bytes(&hex::decode(hex.as_bytes())?)
                .map_err(|e| anyhow!("{}", e))?,
        ))
    }

    /// The Cardano transaction, ignoring any finality attachment.
    pub fn inner(&self) -> &Transaction {
        match self {
            CardanoTx::Simple(tx) => tx,
            CardanoTx::WithFinalityCert { tx, .. } => tx,
        }
    }

    /// Decodes the carried spell and fills inputs and coins without verifying anything.
    pub fn spell_for_display(&self) -> anyhow::Result<NormalizedSpell> {
        let (spell, _, permutation) = decode_carried(self.inner())?;
        committed_spell(self, spell, &permutation)
    }

    /// Spell built only from ledger `TOKEN` CNTs (pre-v16 and v16 policies) of `next_spell`'s
    /// apps. Non-token state is never reconstructed.
    fn token_virtual_spell(
        &self,
        next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let apps = crate::apps(next_spell);
        let mut token_assets = vec![];
        for (i, app) in apps.iter().enumerate() {
            if app.tag != TOKEN {
                continue;
            }
            let mut policies = vec![policy_id(app).0];
            if !pins.v16_cardano_script.is_empty() {
                policies.push(v16_policy_id(&pins.v16_cardano_script, app)?.0);
            }
            token_assets.push((i as u32, policies, asset_name(app)));
        }

        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(self.spell_ins());
        spell.tx.outs = (self.inner().body.outputs.iter())
            .map(|tx_out| -> anyhow::Result<NormalizedCharms> {
                let ma = &tx_out.amount().multiasset;
                let mut n_charms = NormalizedCharms::new();
                for (i, policies, name) in &token_assets {
                    let mut amounts = policies.iter().filter_map(|p| ma.get(p, name)).peekable();
                    if amounts.peek().is_none() {
                        continue;
                    }
                    let amount = amounts
                        .try_fold(0u64, |acc, a| acc.checked_add(a))
                        .ok_or_else(|| anyhow!("token amount overflow"))?;
                    n_charms.insert(*i, Data::from(&amount));
                }
                Ok(n_charms)
            })
            .collect::<anyhow::Result<_>>()?;
        spell.app_public_inputs = apps
            .iter()
            .map(|app| (app.clone(), Data::empty()))
            .collect();
        spell.tx.coins = Some(self.all_coin_outs(&spell)?);
        Ok(spell)
    }

    fn verify_decoded_spell_body(
        &self,
        spell: NormalizedSpell,
        proof: Proof,
        permutation: Vec<u32>,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let tx = self.inner();
        let spell = committed_spell(self, spell, &permutation)?;

        if spell.version == CURRENT_VERSION {
            verify_cardano_required_signer(tx, &pins.cardano_vkey_hash)?;
            v16_outs_comply(&spell, tx, &pins.v16_cardano_script)?;
        } else {
            native_outs_comply(&spell, self)?;
        }

        let spell_vk = tx::spell_vk(spell.version, spell_vk)?;
        let public_values = tx::to_serialized_pv(spell.version, spell_vk, tx::Chain::Cardano, &spell);
        tx::verify_spell_proof(
            &proof,
            &public_values,
            spell_vk,
            spell.version,
            pins.v16_falcon_pubkey.as_deref(),
        )?;

        Ok(spell)
    }

    fn verify_decoded_spell(
        &self,
        spell: NormalizedSpell,
        proof: Proof,
        permutation: Vec<u32>,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let spell = self.verify_decoded_spell_body(spell, proof, permutation, spell_vk, pins)?;
        if spell.version == CURRENT_VERSION {
            verify_cardano_vkey_witness(self.inner(), &pins.cardano_vkey_hash)?;
        }
        Ok(spell)
    }

    fn pre_v16_body_commits_spell(&self, spell: &NormalizedSpell, spell_vk: &[u8; 32]) -> bool {
        let tx = self.inner();
        has_required_signer(tx, &PRE_V16_SCROLLS_VKEY_HASH)
            && !tx.body.inputs.is_empty()
            && spell.tx.ins.is_none()
            && spell.tx.outs.len() < tx.body.outputs.len()
            && tx::spell_vk(spell.version, spell_vk).is_ok()
            && native_outs_comply(spell, self).is_ok()
    }

    /// [`EnchantedTx::virtual_spell_with_pins`], and whether `self` is a plain CNT transfer:
    /// a transaction without a valid spell, whose virtual spell is only its ledger `TOKEN` CNTs.
    pub fn virtual_spell_and_is_plain(
        &self,
        spell_vk: &[u8; 32],
        next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<(NormalizedSpell, bool)> {
        let verified = match decode_carried_body(self.inner()) {
            Ok(CarriedBody::V16 {
                spell,
                proof,
                permutation,
            }) => {
                ensure!(
                    pins.v16_falcon_pubkey.is_some(),
                    "no v16 Falcon public key is pinned or attested"
                );
                ensure!(
                    pins.cardano_vkey_hash != [0; 28],
                    "CARDANO_VKEY_HASH is not pinned"
                );
                match self.verify_decoded_spell_body(spell, proof, permutation, spell_vk, pins) {
                    Ok(spell) => {
                        verify_cardano_vkey_witness(self.inner(), &pins.cardano_vkey_hash)?;
                        Some(spell)
                    }
                    Err(_) => None,
                }
            }
            Ok(CarriedBody::PreV16 { spell, proof }) => {
                if self.pre_v16_body_commits_spell(&spell, spell_vk) {
                    let permutation = extract_input_permutation(self.inner())?;
                    #[cfg(feature = "pre-v16-groth16")]
                    {
                        Some(self.verify_decoded_spell(spell, proof, permutation, spell_vk, pins)?)
                    }
                    #[cfg(not(feature = "pre-v16-groth16"))]
                    {
                        self.verify_decoded_spell(spell, proof, permutation, spell_vk, pins)
                            .ok()
                    }
                } else {
                    extract_input_permutation(self.inner())
                        .and_then(|permutation| {
                            self.verify_decoded_spell(spell, proof, permutation, spell_vk, pins)
                        })
                        .ok()
                }
            }
            Err(_) => None,
        };
        match verified {
            Some(mut spell) => {
                spell.tx.coins = Some(self.all_coin_outs(&spell)?);
                Ok((spell, false))
            }
            None => Ok((self.token_virtual_spell(next_spell, pins)?, true)),
        }
    }
}

impl EnchantedTx for CardanoTx {
    fn extract_and_verify_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let (spell, proof, permutation) = decode_carried(self.inner())?;
        self.verify_decoded_spell(spell, proof, permutation, spell_vk, pins)
    }

    fn virtual_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        Ok(self
            .virtual_spell_and_is_plain(spell_vk, next_spell, pins)?
            .0)
    }

    fn tx_outs_len(&self) -> usize {
        self.inner().body.outputs.len()
    }

    fn tx_id(&self) -> TxId {
        tx_id(self.inner().body.hash())
    }

    fn hex(&self) -> String {
        hex::encode(self.inner().to_cbor_bytes())
    }

    fn spell_ins(&self) -> Vec<UtxoId> {
        self.inner()
            .body
            .inputs
            .iter()
            .map(|tx_in| UtxoId(tx_id(tx_in.transaction_id), tx_in.index as u32))
            .collect()
    }

    /// Pre-v16 coins exclude the spell's pre-v16 charm CNTs. v16 coins carry the full
    /// multiasset, because v16 policies depend on the pinned `V16_CARDANO_SCRIPT`.
    fn all_coin_outs(&self, spell: &NormalizedSpell) -> anyhow::Result<Vec<NativeOutput>> {
        let default_charms = Default::default();
        self.inner()
            .body
            .outputs
            .iter()
            .enumerate()
            .map(|(i, tx_out)| -> anyhow::Result<NativeOutput> {
                let ma_all = tx_out.amount().multiasset.clone();
                let multiasset = if spell.version >= V16 {
                    ma_all
                } else {
                    let spell_out = spell.tx.outs.get(i).unwrap_or(&default_charms);
                    let beamed_out = beamed_out_to_hash(spell, i as u32).is_some();
                    let (ma_charms, _) = multi_asset(&charms(spell, spell_out), beamed_out);
                    ma_all.checked_sub(&ma_charms)?
                };
                let output_content = OutputContent {
                    multiasset,
                    datum: tx_out.datum(),
                    script_ref: tx_out.script_ref().cloned(),
                };
                Ok(NativeOutput {
                    amount: tx_out.amount().coin.into(),
                    dest: tx_out.address().to_raw_bytes(),
                    content: Some((&output_content).into()),
                })
            })
            .collect()
    }

    fn proven_final_with_pins(&self, pins: &VerificationPins) -> bool {
        match self {
            CardanoTx::Simple(_) => false,
            CardanoTx::WithFinalityCert { tx, finality } => verify_falcon_finality(
                pins.finality_vkeys.cardano.as_deref(),
                &cardano_finality_message(&original_tx_body_hash(tx)),
                &finality.signature,
            ),
        }
    }
}

/// Native Cardano output content stored on [`charms_data::NativeOutput::content`].
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct OutputContent {
    /// Remaining multiasset after pre-v16 charm CNTs are subtracted. v16 keeps the full multiasset.
    pub multiasset: MultiAsset,
    /// Output datum, if present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub datum: Option<DatumOption>,
    /// Reference script, if present.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub script_ref: Option<ScriptRef>,
}

/// v16 datum payload: `(spell, falcon_proof, input_permutation)`.
type V16Carried = (NormalizedSpell, Proof, Vec<u32>);

enum CarriedBody {
    V16 {
        spell: NormalizedSpell,
        proof: Proof,
        permutation: Vec<u32>,
    },
    PreV16 {
        spell: NormalizedSpell,
        proof: Proof,
    },
}

fn decode_carried_body(tx: &Transaction) -> anyhow::Result<CarriedBody> {
    let data = extract_single_bytes_datum(&tx.body.outputs)?;
    if let Ok((spell, proof, permutation)) = util::read_exact::<V16Carried>(data.as_slice()) {
        ensure!(
            spell.version == CURRENT_VERSION,
            "a 3-tuple datum must carry a v{CURRENT_VERSION} spell"
        );
        return Ok(CarriedBody::V16 {
            spell,
            proof,
            permutation,
        });
    }
    let (spell, proof): (NormalizedSpell, Proof) = util::read_exact(data.as_slice())
        .map_err(|e| anyhow!("could not parse spell and proof: {}", e))?;
    ensure!(
        spell.version < CURRENT_VERSION,
        "a v{CURRENT_VERSION} spell must carry its input permutation in the datum"
    );
    Ok(CarriedBody::PreV16 { spell, proof })
}

/// Decodes `(spell, proof, input_permutation)`. A v16 spell carries its permutation in the
/// datum; a pre-v16 spell carries it in the withdraw-0 redeemer.
pub(crate) fn decode_carried(tx: &Transaction) -> anyhow::Result<V16Carried> {
    match decode_carried_body(tx)? {
        CarriedBody::V16 {
            spell,
            proof,
            permutation,
        } => Ok((spell, proof, permutation)),
        CarriedBody::PreV16 { spell, proof } => {
            Ok((spell, proof, extract_input_permutation(tx)?))
        }
    }
}

fn committed_spell(
    tx: &CardanoTx,
    spell: NormalizedSpell,
    permutation: &[u32],
) -> anyhow::Result<NormalizedSpell> {
    let outputs = &tx.inner().body.outputs;
    ensure!(
        tx.inner().body.inputs.len() > 0,
        "Transaction has no inputs"
    );
    ensure!(
        spell.tx.ins.is_none(),
        "spell must inherit inputs from the enchanted tx"
    );
    ensure!(
        spell.tx.outs.len() < outputs.len(),
        "spell tx outs mismatch"
    );
    if spell.version >= V16 {
        ensure!(
            is_bijection(permutation, tx.inner().body.inputs.len()),
            "input permutation must be a bijection over the transaction inputs"
        );
    }
    spell_with_committed_ins_and_coins(spell, tx, permutation)
}

fn is_bijection(permutation: &[u32], len: usize) -> bool {
    permutation.len() == len
        && permutation
            .iter()
            .map(|&i| i as usize)
            .filter(|&i| i < len)
            .collect::<BTreeSet<_>>()
            .len()
            == len
}

/// The single inline bytes datum among the last two outputs. Zero or two matches are rejected.
pub fn extract_single_bytes_datum(outputs: &[TransactionOutput]) -> anyhow::Result<Vec<u8>> {
    let mut datums = outputs
        .iter()
        .rev()
        .take(2)
        .filter_map(|output| match output {
            TransactionOutput::ConwayFormatTxOut(ConwayFormatTxOut {
                datum_option:
                    Some(DatumOption::Datum {
                        datum: PlutusData::Bytes { bytes, .. },
                        ..
                    }),
                ..
            }) => Some(bytes),
            _ => None,
        });
    let Some(datum) = datums.next() else {
        bail!("Transaction has no spell output");
    };
    ensure!(
        datums.next().is_none(),
        "both of the last two outputs carry a bytes datum"
    );
    Ok(datum.clone())
}

/// `Blake2b-256` of the transaction body exactly as encoded in `raw_tx_cbor`, including
/// non-canonical CBOR.
pub fn original_tx_body_hash_from_raw(raw_tx_cbor: &[u8]) -> anyhow::Result<[u8; 32]> {
    let mut decoder = minicbor::Decoder::new(raw_tx_cbor);
    decoder
        .array()
        .map_err(|e| anyhow!("transaction is not a CBOR array: {e}"))?;
    let start = decoder.position();
    decoder
        .skip()
        .map_err(|e| anyhow!("malformed transaction body: {e}"))?;
    let body = &raw_tx_cbor[start..decoder.position()];
    Ok(*Hasher::<256>::hash(body))
}

/// Original-body hash of a decoded transaction. Decoding keeps the original encoding details,
/// so re-encoding reproduces the original body bytes.
pub fn original_tx_body_hash(tx: &Transaction) -> [u8; 32] {
    tx.body.hash().into()
}

/// Decodes `raw_tx_cbor` and returns `(tx, body_hash)` where `body_hash` is the `Blake2b-256` of
/// the original body bytes as sent. Rejects transactions whose decoded body does not re-encode to
/// `body_hash`, so callers inspect the exact body committed by `body_hash`.
pub fn decode_tx_with_original_body_hash(
    raw_tx_cbor: &[u8],
) -> anyhow::Result<(Transaction, [u8; 32])> {
    let body_hash = original_tx_body_hash_from_raw(raw_tx_cbor)?;
    let tx = Transaction::from_cbor_bytes(raw_tx_cbor)
        .map_err(|e| anyhow!("could not decode the transaction: {e}"))?;
    ensure!(
        original_tx_body_hash(&tx) == body_hash,
        "the decoded body does not re-encode to the body as sent"
    );
    Ok((tx, body_hash))
}

/// Checks that `raw_tx` (`T1`) has at least one regular output and that `raw_confirming_tx` (`T2`)
/// references `(tx_id(T1), i)` with `i < T1.body.outputs.len()` via `inputs`, `reference_inputs`,
/// or `collateral_inputs`, returning `(tx_body_hash(T1), tx_body_hash(T2))`.
///
/// Phase-1 validation requires every spend, reference, and collateral input to exist in the UTxO
/// set before scripts run, while a phase-2-invalid transaction creates only `collateral_return`
/// at index `T1.body.outputs.len()`. Requiring `i < T1.body.outputs.len()` excludes
/// `collateral_return`, proving `T1` passed phase 2 once both `T1` and `T2` are Mithril-certified.
pub fn verify_tx_confirmed_by(
    raw_tx: &[u8],
    raw_confirming_tx: &[u8],
) -> anyhow::Result<([u8; 32], [u8; 32])> {
    let (tx, tx_body_hash) =
        decode_tx_with_original_body_hash(raw_tx).context("invalid transaction")?;
    ensure!(
        !tx.body.outputs.is_empty(),
        "transaction must have at least one output"
    );
    let (confirming_tx, confirming_tx_body_hash) =
        decode_tx_with_original_body_hash(raw_confirming_tx)
            .context("invalid confirming transaction")?;
    let outputs_len = u64::try_from(tx.body.outputs.len())
        .map_err(|_| anyhow!("transaction output count overflows u64"))?;
    let references_regular_output = confirming_tx
        .body
        .inputs
        .iter()
        .chain(
            confirming_tx
                .body
                .reference_inputs
                .iter()
                .flat_map(|s| s.iter()),
        )
        .chain(
            confirming_tx
                .body
                .collateral_inputs
                .iter()
                .flat_map(|s| s.iter()),
        )
        .any(|input| {
            <[u8; 32]>::from(input.transaction_id) == tx_body_hash && input.index < outputs_len
        });
    ensure!(
        references_regular_output,
        "confirming transaction does not reference any regular output of the certified transaction"
    );
    Ok((tx_body_hash, confirming_tx_body_hash))
}

fn has_required_signer(tx: &Transaction, vkey_hash: &[u8; 28]) -> bool {
    tx.body
        .required_signers
        .iter()
        .flat_map(|signers| signers.iter())
        .any(|signer| signer.to_raw_bytes() == vkey_hash)
}

fn verify_cardano_required_signer(tx: &Transaction, vkey_hash: &[u8; 28]) -> anyhow::Result<()> {
    ensure!(*vkey_hash != [0; 28], "CARDANO_VKEY_HASH is not pinned");
    ensure!(
        has_required_signer(tx, vkey_hash),
        "CARDANO_VKEY_HASH is not a required signer"
    );
    Ok(())
}

fn verify_cardano_vkey_witness(tx: &Transaction, vkey_hash: &[u8; 28]) -> anyhow::Result<()> {
    ensure!(*vkey_hash != [0; 28], "CARDANO_VKEY_HASH is not pinned");
    let body_hash = original_tx_body_hash(tx);
    let witnessed = (tx.witness_set.vkeywitnesses.iter())
        .flat_map(|witnesses| witnesses.iter())
        .filter(|w| *Hasher::<224>::hash(w.vkey.to_raw_bytes()) == *vkey_hash)
        .any(|w| {
            let Ok(vkey) = <[u8; 32]>::try_from(w.vkey.to_raw_bytes()) else {
                return false;
            };
            let Ok(sig) = <[u8; 64]>::try_from(w.ed25519_signature.to_raw_bytes()) else {
                return false;
            };
            VerifyingKey::from_bytes(&vkey).is_ok_and(|vk| {
                vk.verify_strict(&body_hash, &Signature::from_bytes(&sig))
                    .is_ok()
            })
        });
    ensure!(
        witnessed,
        "no valid CARDANO_VKEY witness over the original body hash"
    );
    Ok(())
}

/// Spell outputs carry exact v16 `TOKEN` CNT amounts, no output carries extra units of a spell
/// CNT, each non-token charm sits alone at its app's v16 spend address, and no other output
/// pays a spell app's v16 spend address. Cardano NFT charms are rejected.
fn v16_outs_comply(
    spell: &NormalizedSpell,
    tx: &Transaction,
    v16_cardano_script: &[u8],
) -> anyhow::Result<()> {
    ensure!(
        !v16_cardano_script.is_empty(),
        "V16_CARDANO_SCRIPT is not pinned"
    );
    let apps = crate::apps(spell);
    ensure!(
        apps.iter().all(|app| app.tag != NFT),
        "v16 Cardano spells cannot carry NFT charms"
    );
    let mut scripts: BTreeMap<&B32, ScriptHash> = BTreeMap::new();
    for app in &apps {
        if !scripts.contains_key(&app.vk) {
            scripts.insert(&app.vk, v16_script_for_vk(v16_cardano_script, &app.vk)?.0);
        }
    }
    let token_assets: Vec<(&App, PolicyId, AssetName)> = (apps.iter())
        .filter(|app| app.tag == TOKEN)
        .map(|app| (app, scripts[&app.vk], asset_name(app)))
        .collect();

    let no_charms = NormalizedCharms::new();
    for (i, native_out) in tx.body.outputs.iter().enumerate() {
        let spell_out = spell.tx.outs.get(i).unwrap_or(&no_charms);
        let charms = charms(spell, spell_out);
        let is_beamed_out = beamed_out_to_hash(spell, i as u32).is_some();

        let non_token: Vec<&App> = charms.keys().filter(|app| app.tag != TOKEN).collect();
        ensure!(
            non_token.len() <= 1,
            "output {i} carries more than one non-token app"
        );
        let paid_script = match native_out.address().payment_cred() {
            Some(Credential::Script { hash, .. }) => Some(*hash),
            _ => None,
        };
        match non_token.first() {
            Some(app) => ensure!(
                paid_script == Some(scripts[&app.vk]),
                "output {i} must pay the v16 spend address of its non-token app"
            ),
            None => ensure!(
                paid_script.is_none_or(|hash| !scripts.values().any(|s| *s == hash)),
                "output {i} pays a v16 spend address without its non-token charm"
            ),
        }

        let ma = &native_out.amount().multiasset;
        for (app, policy, name) in &token_assets {
            let expected = match charms.get(*app) {
                Some(data) if !is_beamed_out => data
                    .value::<u64>()
                    .map_err(|e| anyhow!("output {i}: invalid token amount: {e}"))?,
                _ => 0,
            };
            ensure!(
                ma.get(policy, name).unwrap_or(0) == expected,
                "output {i} must carry exactly {expected} units of {app}"
            );
        }
    }
    Ok(())
}

/// Always-fail Plutus V3 script that locks retired pre-v16 CNTs.
pub const PRE_V16_BURN_SCRIPT_BYTES: &[u8] = &hex!(
    "587601010029800aba2aba1aab9eaab9dab9a48888966002646465300130053754003300700398038012444b30013370e9001001c4c8cc892818058009805980600098049baa0048acc004cdc3a40000071324a06eb8c028c024dd5002459007200e18031803800980300098019baa0068a4d13656400401"
);

/// Script hash of [`PRE_V16_BURN_SCRIPT_BYTES`].
pub const PRE_V16_BURN_SCRIPT_HASH: [u8; 28] =
    hex!("0c1af4c02d5c61fc1976fec764becf8ffe6fe863dc90c468d4864313");

/// Key hash of the pre-v16 `scrolls_cardano` canister (`Blake2b-224` of its Ed25519 signing
/// key), required in `body.required_signers` on pre-v16 Cardano spell transactions.
pub const PRE_V16_SCROLLS_VKEY_HASH: [u8; 28] =
    hex!("15bf560dabf4fe7f7ef78ac49c4fa846ebcde7009b1e886dd70d350d");

/// `V16_CARDANO_SCRIPT` applied to `app_vk`: the script behind that app's minting policy and
/// Scrolls spend address.
pub fn v16_script_for_vk(
    v16_cardano_script: &[u8],
    app_vk: &B32,
) -> anyhow::Result<(ScriptHash, PlutusV3Script)> {
    let param_data = PlutusData::new_list(vec![PlutusData::new_bytes(app_vk.0.to_vec())]);
    let program = uplc::tx::apply_params_to_script(&param_data.to_cbor_bytes(), v16_cardano_script)
        .map_err(|e| anyhow!("could not apply app_vk to V16_CARDANO_SCRIPT: {e:?}"))?;
    let script = PlutusV3Script::from_cbor_bytes(&program)
        .map_err(|e| anyhow!("invalid applied V16_CARDANO_SCRIPT: {e}"))?;
    Ok((script_hash(&script), script))
}

/// Policy id and applied script of `app` under `v16_cardano_script`.
pub fn v16_policy_id(
    v16_cardano_script: &[u8],
    app: &App,
) -> anyhow::Result<(PolicyId, PlutusV3Script)> {
    v16_script_for_vk(v16_cardano_script, &app.vk)
}

/// This script is parameterized with app VK for every token, NFT or spending contract.
pub const CHARMS_APP_PROXY_SCRIPT: &[u8] = &hex!(
    "59024401010032229800aba2aba1aba0aab9faab9eaab9dab9a9bae0039bae0024888888889660033001300537540152259800800c530103d87a80008992cc004006266e9520003300a300b0024bd7044cc00c00c0050091805800a010918049805000cdc3a400091111991194c004c02cdd5000cc03c01e44464b30013008300f37540031325980099b87323322330020020012259800800c00e2646644b30013372201400515980099b8f00a0028800c01901544cc014014c06c0110151bae3014001375a602a002602e00280a8c8c8cc004004dd59806980a1baa300d3014375400844b3001001801c4c8cc896600266e4403000a2b30013371e0180051001803202c899802802980e002202c375c602a0026eacc058004c0600050160a5eb7bdb180520004800a264b3001300a301137540031323322330020020012259800800c528456600266ebc00cc050c0600062946266004004603200280990161bab30163017301730173017301730173017301730173013375400a66e952004330143374a90011980a180a98091baa0014bd7025eb822c8080c050c054c054c054c044dd5180518089baa0018b201e301330103754003164038600a6eb0c020c03cdd5000cc03c00d222259800980400244ca600201d375c005004400c6eb8c04cc040dd5002c56600266e1d200200489919914c0040426eb801200c8028c050004c050c054004c040dd5002c5900e201c1807180780118068021801801a29344d959003130011e581c1775920b2f415d295553835fb7d26d8186cff73d352c9e9b98cad2400001"
);

/// Pre-v16 policy id and applied [`CHARMS_APP_PROXY_SCRIPT`] for `app`.
pub fn policy_id(app: &App) -> (PolicyId, PlutusV3Script) {
    let param_data = PlutusData::new_list(vec![PlutusData::new_bytes(app.vk.0.to_vec())]);
    let program =
        uplc::tx::apply_params_to_script(&param_data.to_cbor_bytes(), CHARMS_APP_PROXY_SCRIPT)
            .expect("app VK should successfully apply to the Charms app proxy script");
    let script = PlutusV3Script::from_cbor_bytes(&program)
        .expect("script should successfully deserialize from CBOR");
    let policy_id = script_hash(&script);
    (policy_id, script)
}

/// Pre-v16 proxy script hash for the non-token `apps` locked at that address.
pub fn proxy_script_hash(apps: &[&App]) -> (ScriptHash, PlutusV3Script) {
    let apps_hash = apps_hash(apps);

    let param_data = PlutusData::new_list(vec![PlutusData::new_bytes(apps_hash)]);
    let program =
        uplc::tx::apply_params_to_script(&param_data.to_cbor_bytes(), CHARMS_APP_PROXY_SCRIPT)
            .expect("app VK should successfully apply to the Charms app proxy script");
    let script = PlutusV3Script::from_cbor_bytes(&program)
        .expect("script should successfully deserialize from CBOR");
    let script_hash = script_hash(&script);
    (script_hash, script)
}

fn apps_hash(apps: &[&App]) -> Vec<u8> {
    let mut apps = apps.to_vec();
    apps.sort();
    let hasher = apps.iter().fold(Hasher::<256>::new(), |mut acc, &app| {
        acc.input(&util::write(app).expect("infallible"));
        acc
    });
    hasher.finalize().to_vec()
}

/// Compute the correct script hash for a PlutusV3 script.
/// The Cardano ledger expects: blake2b-224(0x03 || cbor_bytes)
/// where cbor_bytes includes the CBOR header (e.g., 59026b for a 619-byte script).
fn script_hash(script: &PlutusV3Script) -> ScriptHash {
    let cbor_bytes = script.to_cbor_bytes();
    let hash = Hasher::<224>::hash_tagged(&cbor_bytes, 0x03); // PlutusV3 namespace tag
    ScriptHash::from_raw_bytes(hash.as_ref()).expect("hash should be valid")
}

/// CIP-67 asset name of a token or NFT `app`. Other tags panic.
pub fn asset_name(app: &App) -> AssetName {
    const FT_LABEL: &[u8] = &[0x00, 0x14, 0xdf, 0x10];
    const NFT_LABEL: &[u8] = &[0x00, 0x0d, 0xe1, 0x40];
    let label = match app.tag {
        TOKEN => FT_LABEL,
        NFT => NFT_LABEL,
        _ => unreachable!("unsupported tag: {}", app.tag),
    };
    AssetName::new([label, &app.identity.0[4..]].concat())
        .expect(format!("error converting app to Cardano AssetName: {}", app).as_str())
}

/// CNT amount of `data` for `app`. Tokens use the `u64` value. NFTs are 1. Other tags panic.
pub fn get_value(app: &App, data: &Data) -> u64 {
    match app.tag {
        TOKEN => data.value().expect("numeric value expected"),
        NFT => 1,
        _ => unreachable!("unsupported tag: {}", app.tag),
    }
}

/// Pre-v16 CNT multiasset and proxy scripts for token and NFT charms. A beamed output
/// yields an empty multiasset.
pub fn multi_asset(
    charms: &Charms,
    beamed_out: bool,
) -> (MultiAsset, BTreeMap<PolicyId, PlutusV3Script>) {
    let mut multi_asset = MultiAsset::new();
    let mut scripts = BTreeMap::new();
    if beamed_out {
        return (multi_asset, scripts);
    }
    for (app, data) in charms {
        if app.tag != TOKEN && app.tag != NFT {
            continue; // skip non-token charms
        }
        let (policy_id, script) = policy_id(app);
        let asset_name = asset_name(app);
        let value = get_value(app, data);
        scripts.insert(policy_id, script);
        multi_asset.set(policy_id, asset_name, value);
    }
    (multi_asset, scripts)
}

/// Native outputs contain CNTs representing Charms.
/// Native outputs with non-token Charms are at the Charms proxy script addresses.
fn native_outs_comply(spell: &NormalizedSpell, tx: &CardanoTx) -> anyhow::Result<()> {
    // for each spell output, check that the corresponding native output has CNTs corresponding to
    // charms in it
    for (i, (spell_out, native_out)) in (spell.tx.outs)
        .iter()
        .zip(tx.inner().body.outputs.iter())
        .enumerate()
    {
        let is_beamed_out = beamed_out_to_hash(spell, i as u32).is_some();

        let present_all = &native_out.amount().multiasset;
        let charms = charms(spell, spell_out);

        native_out_address_complies(&charms, native_out.address())?;

        let (expected_charms, _) = multi_asset(&charms, is_beamed_out);

        let missing_charms = expected_charms.clamped_sub(&present_all);
        ensure!(
            missing_charms.is_empty(),
            format!("Output {i} missing Charms CNTs: {missing_charms:?}")
        );

        // now present_all >= expected_charms

        // might contain non-expected CNTs (we don't care) PLUS extra amounts of expected CNTs (bad)
        let extra_all = present_all.clamped_sub(&expected_charms);
        if extra_all.is_empty() {
            // present_all == expected_charms
            continue;
        }

        // Check if any of the extra tokens overlap with expected CNTs (indicating excess amounts)
        let extra_charms = {
            let mut extra_charms = MultiAsset::new();
            for (policy, assets) in expected_charms.iter() {
                for (asset_name, _) in assets.iter() {
                    if let Some(amount) = extra_all.get(policy, asset_name) {
                        extra_charms.set(*policy, asset_name.clone(), amount);
                    }
                }
            }
            extra_charms
        };
        ensure!(
            extra_charms.is_empty(),
            format!("Output {i} has excess amounts of expected Charms CNTs: {extra_charms:?}")
        );
    }
    Ok(())
}

fn native_out_address_complies(charms: &Charms, address: &Address) -> anyhow::Result<()> {
    let non_token_charms_apps = non_token_apps(charms);
    let non_token_charms_present = !non_token_charms_apps.is_empty();

    let is_address_charms_proxy_script: bool =
        is_proxy_script_address(&non_token_charms_apps, address)?;

    ensure!(
        non_token_charms_present && is_address_charms_proxy_script
            || !non_token_charms_present && !is_address_charms_proxy_script
    );

    Ok(())
}

/// Apps in `charms` whose tag is neither token nor NFT.
pub fn non_token_apps(charms: &Charms) -> Vec<&App> {
    charms
        .keys()
        .filter(|&app| app.tag != TOKEN && app.tag != NFT)
        .collect::<Vec<_>>()
}

fn is_proxy_script_address(apps: &[&App], address: &Address) -> anyhow::Result<bool> {
    let (script_hash, _) = proxy_script_hash(apps);
    if let Credential::Script { hash, .. } = address
        .payment_cred()
        .ok_or(anyhow!("Address does not have payment credential"))?
    {
        return Ok(hash == &script_hash);
    }
    Ok(false)
}

fn spell_with_committed_ins_and_coins(
    spell: NormalizedSpell,
    tx: &CardanoTx,
    permutation: &[u32],
) -> anyhow::Result<NormalizedSpell> {
    let tx_ins: Vec<UtxoId> = tx.spell_ins();

    // Restore the original order using permutation
    let original_ins: Vec<UtxoId> = permutation
        .iter()
        .map(|&pos| {
            tx_ins
                .get(pos as usize)
                .cloned()
                .ok_or_else(|| anyhow!("input permutation index {pos} is out of range"))
        })
        .collect::<anyhow::Result<_>>()?;

    let mut spell = spell;
    spell.tx.ins = Some(original_ins);

    // this code is coming online with V10, so `spell.version > V7` holds
    let mut coins = tx.all_coin_outs(&spell)?;
    coins.truncate(spell.tx.outs.len());
    // `native_output.content` is available since V11
    if spell.version <= V10 {
        for native_output in &mut coins {
            native_output.content = None;
        }
    }
    spell.tx.coins = Some(coins);

    Ok(spell)
}

/// Extracts the input permutation from the withdraw-0 redeemer data.
fn extract_input_permutation(tx: &Transaction) -> anyhow::Result<Vec<u32>> {
    use cml_chain::plutus::Redeemers;

    let redeemers = tx
        .witness_set
        .redeemers
        .as_ref()
        .ok_or_else(|| anyhow!("Transaction has no redeemers"))?;

    match redeemers {
        Redeemers::ArrLegacyRedeemer {
            arr_legacy_redeemer,
            ..
        } => {
            for redeemer in arr_legacy_redeemer {
                if redeemer.tag == RedeemerTag::Reward {
                    if let PlutusData::Bytes { bytes, .. } = &redeemer.data {
                        return util::read(bytes.as_slice())
                            .map_err(|e| anyhow!("Failed to decode input permutation: {}", e));
                    }
                }
            }
        }
        Redeemers::MapRedeemerKeyToRedeemerVal {
            map_redeemer_key_to_redeemer_val,
            ..
        } => {
            for (key, val) in map_redeemer_key_to_redeemer_val.iter() {
                if key.tag == RedeemerTag::Reward {
                    if let PlutusData::Bytes { bytes, .. } = &val.data {
                        return util::read(bytes.as_slice())
                            .map_err(|e| anyhow!("Failed to decode input permutation: {}", e));
                    }
                }
            }
        }
    }
    bail!("Transaction has no withdraw redeemer with input permutation")
}

/// Charms [`TxId`] of a Cardano transaction hash. Bytes are reversed to Bitcoin display order.
pub fn tx_id(transaction_hash: TransactionHash) -> TxId {
    let mut txid: [u8; 32] = transaction_hash.into();
    txid.reverse(); // Charms use Bitcoin's reverse byte order for txids
    let tx_id = TxId(txid);
    tx_id
}

/// Cardano transaction hash of a Charms [`TxId`]. Bytes are reversed from Bitcoin display order.
pub fn tx_hash(tx_id: TxId) -> TransactionHash {
    let mut txid_bytes = tx_id.0;
    txid_bytes.reverse(); // Charms use Bitcoin's reverse byte order for txids
    let tx_hash = txid_bytes.into();
    tx_hash
}

#[cfg(all(test, feature = "app-runner"))]
pub(crate) mod test_support {
    use super::*;
    use cml_chain::{
        Value,
        address::EnterpriseAddress,
        crypto::Ed25519KeyHash,
        transaction::{TransactionBody, TransactionInput, TransactionWitnessSet},
    };

    /// A datum-less wallet transfer whose output 0 holds `amount` `app` CNTs.
    pub fn plain_token_transfer(app: &App, amount: u64) -> CardanoTx {
        let mut multiasset = MultiAsset::new();
        multiasset.set(policy_id(app).0, asset_name(app), amount);
        let key_hash = Ed25519KeyHash::from_raw_bytes(&[0x51; 28]).unwrap();
        let address = EnterpriseAddress::new(0, Credential::new_pub_key(key_hash)).to_address();
        let output = TransactionOutput::new(address, Value::new(2_000_000, multiasset), None, None);
        let input = TransactionInput::new(TransactionHash::from([0x52; 32]), 0);
        let body = TransactionBody::new(vec![input].into(), vec![output], 200_000);
        CardanoTx::Simple(Transaction::new(
            body,
            TransactionWitnessSet::new(),
            true,
            None,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{V15, finality::FinalityVkeys, tx::test_falcon};
    use charms_data::{B32, SCROLL};
    use cml_chain::{
        Value,
        address::EnterpriseAddress,
        crypto::{Ed25519KeyHash, Ed25519Signature, Vkey, Vkeywitness},
        transaction::{TransactionBody, TransactionInput, TransactionWitnessSet},
    };
    use cml_core::serialization::RawBytesEncoding;
    use ed25519_dalek::{Signer, SigningKey};
    use std::str::FromStr;
    use uplc::ast::{DeBruijn, Program};

    const UNPARAMETERIZED_MAIN_SCRIPT: &[u8] = &hex!(
        "5902210101002229800aba2aba1aba0aab9faab9eaab9dab9a9bae0039bae0024888888889660033001300537540152259800800c5300103d87a80008992cc004006266e9520003300a300b0024bd7044cc00c00c0050091805800a010918049805000cdc3a400091111991194c004c02cdd5000cc03c01e44464b30013008300f37540031325980099b87323322330020020012259800800c00e2646644b30013372201400515980099b8f00a0028800c01901544cc014014c06c0110151bae3014001375a602a002602e00280a8c8c8cc004004dd59806980a1baa300d3014375400844b3001001801c4c8cc896600266e4403000a2b30013371e0180051001803202c899802802980e002202c375c602a0026eacc058004c0600050160a5eb7bdb180520004800a264b3001300a301137540031323322330020020012259800800c528456600266ebc00cc050c0600062946266004004603200280990161bab30163017301730173017301730173017301730173013375400a66e952004330143374a90011980a180a98091baa0014bd7025eb822c8080c050c054c054c054c044dd5180518089baa0018b201e301330103754003164038600a6eb0c020c03cdd5000cc03c00d222259800980400244ca600201d375c005004400c6eb8c04cc040dd5002c56600266e1d200200489919914c0040426eb801200c8028c050004c050c054004c040dd5002c5900e201c1807180780118068021801801a29344d9590031"
    );
    const PROTOCOL_VERSION_NFT_POLICY_ID: &[u8] =
        &hex!("1775920b2f415d295553835fb7d26d8186cff73d352c9e9b98cad240");

    fn apply_policy_id_to_main_script(policy_id: PolicyId) -> Vec<u8> {
        let param_data =
            PlutusData::new_list(vec![PlutusData::new_bytes(policy_id.to_raw_bytes().into())]);
        let program_cbor = uplc::tx::apply_params_to_script(
            &param_data.to_cbor_bytes(),
            UNPARAMETERIZED_MAIN_SCRIPT,
        )
        .unwrap();
        program_cbor
    }

    #[test]
    fn charms_app_proxy_script() {
        let policy_id = PolicyId::from_raw_bytes(PROTOCOL_VERSION_NFT_POLICY_ID).unwrap();
        let applied_script_cbor = apply_policy_id_to_main_script(policy_id);
        // dbg!(hex::encode(&applied_script_cbor));
        assert_eq!(CHARMS_APP_PROXY_SCRIPT, &applied_script_cbor);

        let mut buffer = Vec::new();
        let program = Program::<DeBruijn>::from_cbor(CHARMS_APP_PROXY_SCRIPT, &mut buffer).unwrap();
        // eprintln!("{}", program.to_pretty());
        assert_eq!(583, program.to_cbor().unwrap().len());
    }

    #[test]
    fn test_flat_encoding_roundtrip() {
        // Test if round-tripping through uplc changes the flat encoding
        // Get the raw flat bytes from CHARMS_APP_PROXY_SCRIPT (skip CBOR header)
        // CBOR header is 590244 (3 bytes: 59 = bytes with 2-byte length, 0244 = 580)
        let original_flat = &CHARMS_APP_PROXY_SCRIPT[3..];
        eprintln!("Original flat length: {}", original_flat.len());
        eprintln!(
            "Original flat first 10 bytes: {}",
            hex::encode(&original_flat[..10])
        );

        // Parse from flat
        let program =
            Program::<DeBruijn>::from_flat(original_flat).expect("should parse from flat");
        eprintln!(
            "Parsed program version: {}.{}.{}",
            program.version.0, program.version.1, program.version.2
        );

        // Re-encode to flat
        let re_encoded = program.to_flat().expect("should encode to flat");
        eprintln!("Re-encoded flat length: {}", re_encoded.len());
        eprintln!(
            "Re-encoded flat first 10 bytes: {}",
            hex::encode(&re_encoded[..10])
        );

        // Compare
        eprintln!("Same encoding: {}", original_flat == re_encoded.as_slice());

        if original_flat != re_encoded.as_slice() {
            eprintln!("\nDifferences found!");
            for (i, (a, b)) in original_flat.iter().zip(re_encoded.iter()).enumerate() {
                if a != b {
                    eprintln!("  Byte {}: original={:02x}, re-encoded={:02x}", i, a, b);
                }
            }
            if original_flat.len() != re_encoded.len() {
                eprintln!(
                    "  Length differs: {} vs {}",
                    original_flat.len(),
                    re_encoded.len()
                );
            }
        }

        // The encoding should be stable - this would catch any issues with the flat encoding
        assert_eq!(
            original_flat,
            re_encoded.as_slice(),
            "Flat encoding changed after round-trip!"
        );
    }

    #[test]
    fn test_apply_params_encoding() {
        // Test what apply_params_to_script produces
        let app = App {
            tag: TOKEN,
            identity: B32::from_str(
                "3d7fe7e4cea6121947af73d70e5119bebd8aa5b7edfe74bfaf6e779a1847bd9b",
            )
            .unwrap(),
            vk: B32::from_str("c975d4e0c292fb95efbda5c13312d6ac1d8b5aeff7f0f1e5578645a2da70ff5f")
                .unwrap(),
        };

        let param_data = PlutusData::new_list(vec![PlutusData::new_bytes(app.vk.0.to_vec())]);
        eprintln!(
            "param_data CBOR: {}",
            hex::encode(param_data.to_cbor_bytes())
        );

        // Apply params
        let program_cbor =
            uplc::tx::apply_params_to_script(&param_data.to_cbor_bytes(), CHARMS_APP_PROXY_SCRIPT)
                .expect("apply_params_to_script should work");

        eprintln!("Result CBOR length: {}", program_cbor.len());
        eprintln!(
            "Result CBOR first 10 bytes: {}",
            hex::encode(&program_cbor[..10])
        );

        // Extract flat bytes (skip CBOR header)
        // The header could be 59 XX XX (3 bytes) for lengths up to 65535
        let flat_bytes = if program_cbor[0] == 0x59 {
            &program_cbor[3..]
        } else if program_cbor[0] == 0x58 {
            &program_cbor[2..]
        } else {
            panic!("Unexpected CBOR header: {:02x}", program_cbor[0]);
        };

        eprintln!("Flat bytes length: {}", flat_bytes.len());
        eprintln!("Flat bytes first 10: {}", hex::encode(&flat_bytes[..10]));

        // Parse the flat bytes
        let program = Program::<DeBruijn>::from_flat(flat_bytes).expect("should parse from flat");
        eprintln!(
            "Parsed program version: {}.{}.{}",
            program.version.0, program.version.1, program.version.2
        );
        eprintln!("Program pretty:\n{}", program.to_pretty());

        // Re-encode to flat and compare
        let re_encoded = program.to_flat().expect("should encode to flat");
        eprintln!("\nRe-encoded flat length: {}", re_encoded.len());
        eprintln!(
            "Re-encoded flat first 10: {}",
            hex::encode(&re_encoded[..10])
        );

        if flat_bytes != re_encoded.as_slice() {
            eprintln!("\nEncoding changed after round-trip!");
            for (i, (a, b)) in flat_bytes.iter().zip(re_encoded.iter()).enumerate() {
                if a != b {
                    eprintln!("  Byte {}: original={:02x}, re-encoded={:02x}", i, a, b);
                }
            }
        } else {
            eprintln!("\nEncoding is stable after round-trip");
        }
    }

    #[test]
    fn charms_app_policy_id() {
        let app = App {
            tag: TOKEN,
            identity: B32::from_str(
                "3d7fe7e4cea6121947af73d70e5119bebd8aa5b7edfe74bfaf6e779a1847bd9b",
            )
            .unwrap(),
            vk: B32::from_str("c975d4e0c292fb95efbda5c13312d6ac1d8b5aeff7f0f1e5578645a2da70ff5f")
                .unwrap(),
        };

        // Check intermediate steps
        let param_data = PlutusData::new_list(vec![PlutusData::new_bytes(app.vk.0.to_vec())]);
        eprintln!(
            "param_data CBOR: {}",
            hex::encode(param_data.to_cbor_bytes())
        );

        let program_cbor =
            uplc::tx::apply_params_to_script(&param_data.to_cbor_bytes(), CHARMS_APP_PROXY_SCRIPT)
                .expect("apply_params_to_script should work");
        eprintln!("program_cbor length: {}", program_cbor.len());
        eprintln!(
            "program_cbor first 20 bytes: {}",
            hex::encode(&program_cbor[..20])
        );

        // Try to parse the CBOR output
        let mut buffer = Vec::new();
        let program = Program::<DeBruijn>::from_cbor(&program_cbor, &mut buffer)
            .expect("should parse from CBOR");
        eprintln!(
            "Parsed program version: {}.{}.{}",
            program.version.0, program.version.1, program.version.2
        );

        // Encode back to flat and compare
        let flat_bytes = program.to_flat().expect("should encode to flat");
        eprintln!("Flat encoding length: {}", flat_bytes.len());
        eprintln!(
            "Flat encoding first 20 bytes: {}",
            hex::encode(&flat_bytes[..20])
        );

        let (policy_id, script) = policy_id(&app);
        dbg!(policy_id.to_hex());

        // Check what's in script.inner
        eprintln!("script.inner length: {}", script.inner.len());
        eprintln!(
            "script.inner first 20 bytes: {}",
            hex::encode(&script.inner[..20])
        );
        eprintln!("script.inner == flat_bytes: {}", script.inner == flat_bytes);

        // Check if the first 3 bytes indicate the right version
        eprintln!(
            "UPLC version from inner: {}.{}.{}",
            script.inner[0], script.inner[1], script.inner[2]
        );

        let app_script = script.to_cbor_bytes();

        let mut buffer = Vec::new();
        let program = Program::<DeBruijn>::from_cbor(&app_script, &mut buffer).unwrap();
        // eprintln!("{}", program.to_pretty());
        assert_eq!(622, program.to_cbor().unwrap().len());
    }

    #[test]
    fn test_script_bytes() {
        let app = App {
            tag: TOKEN,
            identity: B32::from_str(
                "3d7fe7e4cea6121947af73d70e5119bebd8aa5b7edfe74bfaf6e779a1847bd9b",
            )
            .unwrap(),
            vk: B32::from_str("c975d4e0c292fb95efbda5c13312d6ac1d8b5aeff7f0f1e5578645a2da70ff5f")
                .unwrap(),
        };
        let (policy_id, script) = policy_id(&app);
        eprintln!("policy_id: {}", policy_id.to_hex());
        eprintln!("script.inner length: {}", script.inner.len());
        eprintln!(
            "script.inner first 20 bytes: {}",
            hex::encode(&script.inner[..20])
        );
        eprintln!(
            "script.to_cbor_bytes length: {}",
            script.to_cbor_bytes().len()
        );
        eprintln!(
            "script.to_cbor_bytes first 20 bytes: {}",
            hex::encode(&script.to_cbor_bytes()[..20])
        );
        eprintln!(
            "script.to_raw_bytes length: {}",
            script.to_raw_bytes().len()
        );
        eprintln!(
            "script.to_raw_bytes first 20 bytes: {}",
            hex::encode(&script.to_raw_bytes()[..20])
        );

        // Also test SCROLLS_V10 reference script for comparison
        let scrolls_v10_cbor = hex::decode("58ca0101003229800aba2aba1aab9eaab9dab9a9bae0024888889660026464646644b30013370e900200144ca600200f375c60166018601860186018601860186018601860186018601860146ea8c02c01a6eb800976a300a3009375400715980099b874801800a2653001375a6016003300b300c0019bae0024889288c024dd5001c59007200e300637540026010004600e6010002600e00260086ea801e29344d95900213001225820aa75665a675fc5bcbaded7b8ae8d833b07d3559ab352db6c83efd361392840cb0001").unwrap();
        // Decode CBOR to get raw bytes (58ca is the CBOR header)
        let scrolls_raw = &scrolls_v10_cbor[2..]; // Skip 58ca header
        match Program::<DeBruijn>::from_flat(scrolls_raw) {
            Ok(program) => {
                eprintln!(
                    "SCROLLS_V10 parsed! version: {}.{}.{}",
                    program.version.0, program.version.1, program.version.2
                );
            }
            Err(e) => {
                eprintln!("SCROLLS_V10 failed to parse: {:?}", e);
            }
        }

        // Test the exact bytes extracted from a failing transaction
        let extracted_script = hex::decode("010100332229800aba2aba1aba0aab9faab9eaab9dab9a9bae0039bae0024888888889660033001300537540152259800800c5300103d87a80008992cc004006266e9520003300a300b0024bd7044cc00c00c0050091805800a010918049805000cdc3a400091111991194c004c02cdd5000cc03c01e44464b30013008300f37540031325980099b87323322330020020012259800800c00e2646644b30013372201400515980099b8f00a0028800c01901544cc014014c06c0110151bae3014001375a602a002602e00280a8c8c8cc004004dd59806980a1baa300d3014375400844b3001001801c4c8cc896600266e4403000a2b30013371e0180051001803202c899802802980e002202c375c602a0026eacc058004c0600050160a5eb7bdb180520004800a264b3001300a301137540031323322330020020012259800800c528456600266ebc00cc050c0600062946266004004603200280990161bab30163017301730173017301730173017301730173013375400a66e952004330143374a90011980a180a98091baa0014bd7025eb822c8080c050c054c054c054c044dd5180518089baa0018b201e301330103754003164038600a6eb0c020c03cdd5000cc03c00d222259800980400244ca600201d375c005004400c6eb8c04cc040dd5002c56600266e1d200200489919914c0040426eb801200c8028c050004c050c054004c040dd5002c5900e201c1807180780118068021801801a29344d959003130011e581c1775920b2f415d295553835fb7d26d8186cff73d352c9e9b98cad240004c01225820c975d4e0c292fb95efbda5c13312d6ac1d8b5aeff7f0f1e5578645a2da70ff5f0001").unwrap();
        match Program::<DeBruijn>::from_flat(&extracted_script) {
            Ok(program) => {
                eprintln!(
                    "Extracted script parsed! version: {}.{}.{}",
                    program.version.0, program.version.1, program.version.2
                );
            }
            Err(e) => {
                eprintln!("Extracted script failed to parse: {:?}", e);
            }
        }

        // Try to parse with uplc from flat encoding
        match Program::<DeBruijn>::from_flat(&script.inner) {
            Ok(program) => {
                eprintln!(
                    "Successfully parsed UPLC program from flat! version: {}.{}.{}",
                    program.version.0, program.version.1, program.version.2
                );
            }
            Err(e) => {
                eprintln!("Failed to parse UPLC program from flat: {:?}", e);
                // Try from cbor
                let mut buffer = Vec::new();
                match Program::<DeBruijn>::from_cbor(&script.to_cbor_bytes(), &mut buffer) {
                    Ok(program) => {
                        eprintln!(
                            "Successfully parsed UPLC program from CBOR! version: {}.{}.{}",
                            program.version.0, program.version.1, program.version.2
                        );
                    }
                    Err(e2) => {
                        eprintln!("Also failed to parse from CBOR: {:?}", e2);
                    }
                }
            }
        }
    }

    #[test]
    fn test_save_and_decode_scripts() {
        let app = App {
            tag: TOKEN,
            identity: B32::from_str(
                "3d7fe7e4cea6121947af73d70e5119bebd8aa5b7edfe74bfaf6e779a1847bd9b",
            )
            .unwrap(),
            vk: B32::from_str("c975d4e0c292fb95efbda5c13312d6ac1d8b5aeff7f0f1e5578645a2da70ff5f")
                .unwrap(),
        };
        let (_, script) = policy_id(&app);

        // Save our script flat bytes
        let our_flat = &script.inner;
        std::fs::write("/tmp/our_script_flat.hex", hex::encode(our_flat)).unwrap();
        eprintln!(
            "Saved our script to /tmp/our_script_flat.hex ({} bytes flat)",
            our_flat.len()
        );

        // Save SCROLLS_V10 flat bytes for comparison
        let scrolls_cbor = hex::decode("58ca0101003229800aba2aba1aab9eaab9dab9a9bae0024888889660026464646644b30013370e900200144ca600200f375c60166018601860186018601860186018601860186018601860146ea8c02c01a6eb800976a300a3009375400715980099b874801800a2653001375a6016003300b300c0019bae0024889288c024dd5001c59007200e300637540026010004600e6010002600e00260086ea801e29344d95900213001225820aa75665a675fc5bcbaded7b8ae8d833b07d3559ab352db6c83efd361392840cb0001").unwrap();
        let scrolls_flat = &scrolls_cbor[2..]; // Skip 58ca CBOR header
        std::fs::write("/tmp/scrolls_flat.hex", hex::encode(scrolls_flat)).unwrap();
        eprintln!(
            "Saved SCROLLS_V10 to /tmp/scrolls_flat.hex ({} bytes flat)",
            scrolls_flat.len()
        );

        // Also save the base script (CHARMS_APP_PROXY_SCRIPT) before param application
        let base_flat = &CHARMS_APP_PROXY_SCRIPT[3..]; // Skip 590244 CBOR header
        std::fs::write("/tmp/base_script_flat.hex", hex::encode(base_flat)).unwrap();
        eprintln!(
            "Saved base script to /tmp/base_script_flat.hex ({} bytes flat)",
            base_flat.len()
        );
    }

    #[test]
    fn test_script_hash_both_ways() {
        use pallas_crypto::hash::Hasher;

        let app = App {
            tag: TOKEN,
            identity: B32::from_str(
                "3d7fe7e4cea6121947af73d70e5119bebd8aa5b7edfe74bfaf6e779a1847bd9b",
            )
            .unwrap(),
            vk: B32::from_str("c975d4e0c292fb95efbda5c13312d6ac1d8b5aeff7f0f1e5578645a2da70ff5f")
                .unwrap(),
        };
        let (policy_id, script) = policy_id(&app);
        assert_eq!(
            policy_id.to_hex(),
            "b8f72e95dee612df98ac5a90b7604f7815c2af07a6db209a5c70abe4"
        );

        // Method 1: Hash flat bytes with 0x03 prefix (what cml-chain does)
        let flat_bytes = &script.inner;
        let mut data1 = vec![0x03u8]; // PlutusV3 namespace
        data1.extend_from_slice(flat_bytes);
        let hash1 = Hasher::<224>::hash(&data1);

        // Method 2: Hash CBOR-wrapped bytes with 0x03 prefix
        let cbor_bytes = script.to_cbor_bytes();
        let mut data2 = vec![0x03u8]; // PlutusV3 namespace
        data2.extend_from_slice(&cbor_bytes);
        let hash2 = Hasher::<224>::hash(&data2);

        eprintln!("Policy ID:          {}", policy_id.to_hex());
        eprintln!("Hash of flat bytes: {}", hex::encode(hash1));
        eprintln!("Hash of CBOR bytes: {}", hex::encode(hash2));
        eprintln!(
            "Expected from cli:        b8f72e95dee612df98ac5a90b7604f7815c2af07a6db209a5c70abe4"
        );
        eprintln!("");
        eprintln!("Flat bytes length: {}", flat_bytes.len());
        eprintln!("CBOR bytes length: {}", cbor_bytes.len());
    }

    #[test]
    fn pre_v16_burn_script_hash_matches_its_bytes() {
        let script = PlutusV3Script::from_cbor_bytes(PRE_V16_BURN_SCRIPT_BYTES).unwrap();
        assert_eq!(
            script_hash(&script).to_raw_bytes(),
            PRE_V16_BURN_SCRIPT_HASH
        );
    }

    #[test]
    fn the_original_body_hash_keeps_non_canonical_cbor() {
        let raw = [
            hex!("84a30081825820").as_slice(),
            &[0x41; 32],
            &hex!("00018182581d61"),
            &[0x51; 28],
            &hex!("1a000f4240"),
            &hex!("021a0000000a"),
            &hex!("a0f5f6"),
        ]
        .concat();
        let tx = Transaction::from_cbor_bytes(&raw).unwrap();
        let body = &raw[1..raw.len() - 3];
        let expected = *Hasher::<256>::hash(body);
        assert_eq!(tx.to_cbor_bytes(), raw);
        assert_eq!(original_tx_body_hash_from_raw(&raw).unwrap(), expected);
        assert_eq!(original_tx_body_hash(&tx), expected);
        assert_ne!(
            *Hasher::<256>::hash(&tx.body.to_canonical_cbor_bytes()),
            expected,
            "the fee is not minimally encoded"
        );
    }

    #[test]
    fn exactly_one_of_the_last_two_outputs_carries_the_spell_datum() {
        let plain = || output(key_address(1), MultiAsset::new());
        let datum = |byte: u8| datum_output(&vec![byte]);
        let read = |outputs: Vec<TransactionOutput>| extract_single_bytes_datum(&outputs);

        assert_eq!(
            read(vec![plain(), datum(1)]).unwrap(),
            util::write(&vec![1u8]).unwrap()
        );
        assert_eq!(
            read(vec![datum(1), plain()]).unwrap(),
            util::write(&vec![1u8]).unwrap()
        );
        let err = read(vec![datum(1), datum(2)]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "both of the last two outputs carry a bytes datum"
        );
        let err = read(vec![datum(1), plain(), plain()]).unwrap_err();
        assert_eq!(err.to_string(), "Transaction has no spell output");
        assert!(read(vec![]).is_err());
    }

    fn cosigner() -> SigningKey {
        SigningKey::from_bytes(&[0x21; 32])
    }

    fn vkey_hash(key: &SigningKey) -> [u8; 28] {
        *Hasher::<224>::hash(key.verifying_key().as_bytes())
    }

    /// The test Falcon key, [`cosigner`], and the unparameterized main script standing in for
    /// `V16_CARDANO_SCRIPT`.
    fn v16_pins() -> VerificationPins {
        VerificationPins {
            cardano_vkey_hash: vkey_hash(&cosigner()),
            v16_cardano_script: UNPARAMETERIZED_MAIN_SCRIPT.to_vec(),
            ..test_falcon::pins()
        }
    }

    fn token_app() -> App {
        App {
            tag: TOKEN,
            identity: B32([0x31; 32]),
            vk: B32([0x32; 32]),
        }
    }

    fn scroll_app(seed: u8) -> App {
        App {
            tag: SCROLL,
            identity: B32([seed; 32]),
            vk: B32([seed + 1; 32]),
        }
    }

    fn key_address(seed: u8) -> Address {
        let hash = Ed25519KeyHash::from_raw_bytes(&[seed; 28]).unwrap();
        EnterpriseAddress::new(0, Credential::new_pub_key(hash)).to_address()
    }

    fn spend_address(app: &App) -> Address {
        let (hash, _) = v16_script_for_vk(UNPARAMETERIZED_MAIN_SCRIPT, &app.vk).unwrap();
        EnterpriseAddress::new(0, Credential::new_script(hash)).to_address()
    }

    fn v16_tokens(app: &App, amount: u64) -> MultiAsset {
        let mut multiasset = MultiAsset::new();
        let (policy, _) = v16_policy_id(UNPARAMETERIZED_MAIN_SCRIPT, app).unwrap();
        multiasset.set(policy, asset_name(app), amount);
        multiasset
    }

    fn output(address: Address, multiasset: MultiAsset) -> TransactionOutput {
        TransactionOutput::new(address, Value::new(2_000_000, multiasset), None, None)
    }

    fn datum_output(datum: &impl serde::Serialize) -> TransactionOutput {
        let bytes = PlutusData::new_bytes(util::write(datum).unwrap());
        TransactionOutput::new(
            key_address(9),
            Value::from(1_000_000u64),
            Some(DatumOption::new_datum(bytes)),
            None,
        )
    }

    fn unsigned_tx(n_inputs: usize, outputs: Vec<TransactionOutput>) -> Transaction {
        let inputs: Vec<TransactionInput> = (0..n_inputs as u64)
            .map(|i| TransactionInput::new(TransactionHash::from([0x41; 32]), i))
            .collect();
        let mut body = TransactionBody::new(inputs.into(), outputs, 200_000);
        let signer = Ed25519KeyHash::from_raw_bytes(&vkey_hash(&cosigner())).unwrap();
        body.required_signers = Some(vec![signer].into());
        Transaction::new(body, TransactionWitnessSet::new(), true, None)
    }

    fn cosign(tx: &mut Transaction, key: &SigningKey) {
        let signature = key.sign(&original_tx_body_hash(tx));
        let witness = Vkeywitness::new(
            Vkey::from_raw_bytes(key.verifying_key().as_bytes()).unwrap(),
            Ed25519Signature::from_raw_bytes(&signature.to_bytes()).unwrap(),
        );
        tx.witness_set.vkeywitnesses = Some(vec![witness].into());
    }

    fn carrying(
        spell: &NormalizedSpell,
        outputs: &[TransactionOutput],
        permutation: &[u32],
        proof: Proof,
    ) -> Transaction {
        let carried: V16Carried = (spell.clone(), proof, permutation.to_vec());
        let mut outputs = outputs.to_vec();
        outputs.push(datum_output(&carried));
        unsigned_tx(permutation.len(), outputs)
    }

    /// `outputs` plus a trailing datum output carrying `spell` and its proof under spell VK
    /// `[0; 32]`, cosigned by [`cosigner`].
    fn v16_tx(spell: &NormalizedSpell, outputs: Vec<TransactionOutput>) -> Transaction {
        let unproven = CardanoTx::Simple(carrying(spell, &outputs, &[0], vec![]));
        let committed = unproven.spell_for_display().unwrap();
        let mut tx = carrying(
            spell,
            &outputs,
            &[0],
            test_falcon::prove(&[0; 32], tx::Chain::Cardano, &committed),
        );
        cosign(&mut tx, &cosigner());
        tx
    }

    fn token_spell(amount: u64) -> NormalizedSpell {
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(token_app(), Data::empty());
        spell.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&amount))])];
        spell
    }

    fn token_out(amount: u64) -> TransactionOutput {
        output(key_address(1), v16_tokens(&token_app(), amount))
    }

    #[test]
    fn a_cosigned_v16_spell_verifies() {
        let spell = token_spell(1000);
        let tx = CardanoTx::Simple(v16_tx(&spell, vec![token_out(1000)]));
        let pins = v16_pins();
        let verified = tx
            .extract_and_verify_spell_with_pins(&[0; 32], &pins)
            .unwrap();
        assert_eq!(verified.tx.ins, Some(tx.spell_ins()));
        assert_eq!(verified.tx.outs, spell.tx.outs);
        assert_eq!(verified.tx.coins.as_ref().map(Vec::len), Some(1));

        let next_spell = NormalizedSpell::default();
        let prev = tx
            .virtual_spell_with_pins(&[0; 32], &next_spell, &pins)
            .unwrap();
        assert_eq!(prev.tx.outs, spell.tx.outs);
        assert_eq!(prev.tx.coins.map(|coins| coins.len()), Some(2));
    }

    #[test]
    fn a_non_token_charm_sits_alone_at_its_spend_address() {
        let scroll = scroll_app(0x61);
        let mut spell = token_spell(1000);
        spell
            .app_public_inputs
            .insert(scroll.clone(), Data::empty());
        let scroll_index = crate::apps(&spell)
            .iter()
            .position(|app| *app == scroll)
            .unwrap();
        let token_index = crate::apps(&spell)
            .iter()
            .position(|app| *app == token_app())
            .unwrap();
        spell.tx.outs = vec![NormalizedCharms::from([
            (scroll_index as u32, Data::from(&7u64)),
            (token_index as u32, Data::from(&1000u64)),
        ])];
        let at_spend = output(spend_address(&scroll), v16_tokens(&token_app(), 1000));
        let tx = CardanoTx::Simple(v16_tx(&spell, vec![at_spend]));
        let verified = tx
            .extract_and_verify_spell_with_pins(&[0; 32], &v16_pins())
            .unwrap();
        assert_eq!(verified.tx.outs, spell.tx.outs);
    }

    /// Extraction fails with `expected`, and the transaction still yields the ledger-only token
    /// virtual spell.
    fn assert_rejected(tx: Transaction, pins: &VerificationPins, expected: &str) {
        let tx = CardanoTx::Simple(tx);
        let err = tx
            .extract_and_verify_spell_with_pins(&[0; 32], pins)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains(expected),
            "`{err:#}` should mention `{expected}`"
        );
        let next_spell = token_spell(0);
        assert_eq!(
            tx.virtual_spell_with_pins(&[0; 32], &next_spell, pins)
                .unwrap(),
            tx.token_virtual_spell(&next_spell, pins).unwrap()
        );
    }

    /// Extraction and virtual-spell derivation both fail closed with `expected`.
    fn assert_fails_closed(tx: Transaction, pins: &VerificationPins, expected: &str) {
        let tx = CardanoTx::Simple(tx);
        let err = tx
            .extract_and_verify_spell_with_pins(&[0; 32], pins)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains(expected),
            "`{err:#}` should mention `{expected}`"
        );
        let err = tx
            .virtual_spell_and_is_plain(&[0; 32], &token_spell(0), pins)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains(expected),
            "`{err:#}` should mention `{expected}`"
        );
    }

    #[test]
    fn v16_extraction_rejects_unsigned_or_noncompliant_transactions() {
        let pins = v16_pins();
        let spell = token_spell(1000);
        let signed = || v16_tx(&spell, vec![token_out(1000)]);

        assert_rejected(
            v16_tx(&spell, vec![token_out(999)]),
            &pins,
            "output 0 must carry exactly 1000 units",
        );
        assert_rejected(
            v16_tx(&spell, vec![token_out(1000), token_out(5)]),
            &pins,
            "output 1 must carry exactly 0 units",
        );

        let unpinned = VerificationPins {
            cardano_vkey_hash: [0; 28],
            ..v16_pins()
        };
        assert_fails_closed(signed(), &unpinned, "CARDANO_VKEY_HASH is not pinned");
        let mut not_required = signed();
        not_required.body.required_signers = None;
        cosign(&mut not_required, &cosigner());
        assert_rejected(not_required, &pins, "is not a required signer");
        let mut mutated = signed();
        mutated.body.fee += 1;
        assert_fails_closed(mutated, &pins, "no valid CARDANO_VKEY witness");
        let mut wrong_key = signed();
        cosign(&mut wrong_key, &SigningKey::from_bytes(&[0x22; 32]));
        assert_fails_closed(wrong_key, &pins, "no valid CARDANO_VKEY witness");

        let no_script = VerificationPins {
            v16_cardano_script: Vec::new(),
            ..v16_pins()
        };
        assert_rejected(signed(), &no_script, "V16_CARDANO_SCRIPT is not pinned");
        let no_falcon = VerificationPins {
            v16_falcon_pubkey: None,
            ..v16_pins()
        };
        assert_fails_closed(signed(), &no_falcon, "no v16 Falcon public key");

        let mut forged = carrying(
            &spell,
            &[token_out(1000)],
            &[0],
            test_falcon::prove(&[0; 32], tx::Chain::Cardano, &token_spell(1)),
        );
        cosign(&mut forged, &cosigner());
        assert_rejected(forged, &pins, "could not verify v16 spell proof");

        let unproven = CardanoTx::Simple(carrying(&spell, &[token_out(1000)], &[0], vec![]));
        let committed = unproven.spell_for_display().unwrap();
        let mut wrong_chain = carrying(
            &spell,
            &[token_out(1000)],
            &[0],
            test_falcon::prove(&[0; 32], tx::Chain::Bitcoin, &committed),
        );
        cosign(&mut wrong_chain, &cosigner());
        assert_rejected(wrong_chain, &pins, "could not verify v16 spell proof");
    }

    #[test]
    fn v16_extraction_rejects_malformed_datums() {
        let pins = v16_pins();
        let spell = token_spell(1000);

        let mut two_inputs = carrying(&spell, &[token_out(1000)], &[0, 0], vec![]);
        cosign(&mut two_inputs, &cosigner());
        assert_rejected(two_inputs, &pins, "bijection");

        let mut pair = unsigned_tx(
            1,
            vec![token_out(1000), datum_output(&(&spell, Vec::<u8>::new()))],
        );
        cosign(&mut pair, &cosigner());
        assert_rejected(pair, &pins, "must carry its input permutation in the datum");

        let mut v15 = spell.clone();
        v15.version = V15;
        let mut old_triple = carrying(&v15, &[token_out(1000)], &[0], vec![]);
        cosign(&mut old_triple, &cosigner());
        assert_rejected(old_triple, &pins, "a 3-tuple datum must carry a v16 spell");

        let mut ambiguous = v16_tx(&spell, vec![token_out(1000)]);
        let extra = datum_output(&vec![0u8]);
        ambiguous.body.outputs.push(extra);
        cosign(&mut ambiguous, &cosigner());
        assert_rejected(ambiguous, &pins, "both of the last two outputs");
    }

    #[test]
    fn decode_carried_rejects_trailing_bytes() {
        let pins = v16_pins();
        let spell = token_spell(1000);
        let good = v16_tx(&spell, vec![token_out(1000)]);
        let (decoded_spell, proof, permutation) = decode_carried(&good).unwrap();

        let with_raw_datum = |raw: Vec<u8>| {
            let out = TransactionOutput::new(
                key_address(9),
                Value::from(1_000_000u64),
                Some(DatumOption::new_datum(PlutusData::new_bytes(raw))),
                None,
            );
            let mut tx = unsigned_tx(1, vec![token_out(1000), out]);
            cosign(&mut tx, &cosigner());
            tx
        };

        // v16 3-tuple datum with trailing bytes must fail decode_carried and extraction.
        let mut v16_bytes = util::write(&(decoded_spell, proof.clone(), permutation)).unwrap();
        v16_bytes.push(0x00);
        let v16_trailing = with_raw_datum(v16_bytes);
        assert!(decode_carried(&v16_trailing).is_err());
        assert_rejected(v16_trailing, &pins, "could not parse spell and proof");

        // Pre-v16 2-tuple datum with trailing bytes must also fail decode_carried.
        let mut v15_spell = spell;
        v15_spell.version = V15;
        let mut v15_bytes = util::write(&(v15_spell, proof)).unwrap();
        v15_bytes.push(0x00);
        let v15_trailing = with_raw_datum(v15_bytes);
        let err = decode_carried(&v15_trailing).unwrap_err();
        assert!(
            err.to_string().contains("trailing bytes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn v16_extraction_enforces_the_cardano_output_rules() {
        let pins = v16_pins();
        let scroll = scroll_app(0x61);
        let other = scroll_app(0x71);
        let with_apps = |apps: &[&App]| {
            let mut spell = NormalizedSpell::default();
            for app in apps {
                spell
                    .app_public_inputs
                    .insert((*app).clone(), Data::empty());
            }
            spell.tx.outs = vec![
                (0..apps.len() as u32)
                    .map(|i| (i, Data::from(&1u64)))
                    .collect(),
            ];
            spell
        };

        let nft = App {
            tag: NFT,
            ..token_app()
        };
        let nft_spell = with_apps(&[&nft]);
        assert_rejected(
            v16_tx(&nft_spell, vec![output(key_address(1), MultiAsset::new())]),
            &pins,
            "cannot carry NFT charms",
        );

        let both = with_apps(&[&scroll, &other]);
        assert_rejected(
            v16_tx(
                &both,
                vec![output(spend_address(&scroll), MultiAsset::new())],
            ),
            &pins,
            "more than one non-token app",
        );

        let lone = with_apps(&[&scroll]);
        assert_rejected(
            v16_tx(&lone, vec![output(key_address(1), MultiAsset::new())]),
            &pins,
            "must pay the v16 spend address of its non-token app",
        );
        assert_rejected(
            v16_tx(
                &lone,
                vec![output(spend_address(&other), MultiAsset::new())],
            ),
            &pins,
            "must pay the v16 spend address of its non-token app",
        );
        assert_rejected(
            v16_tx(
                &lone,
                vec![
                    output(spend_address(&scroll), MultiAsset::new()),
                    output(spend_address(&scroll), MultiAsset::new()),
                ],
            ),
            &pins,
            "output 1 pays a v16 spend address without its non-token charm",
        );
    }

    #[test]
    fn a_plain_transfer_yields_ledger_token_charms_only() {
        let token = token_app();
        let scroll = scroll_app(0x61);
        let mut next_spell = NormalizedSpell::default();
        next_spell
            .app_public_inputs
            .insert(token.clone(), Data::empty());
        next_spell
            .app_public_inputs
            .insert(scroll.clone(), Data::empty());
        let apps = crate::apps(&next_spell);
        let token_index = apps.iter().position(|app| *app == token).unwrap() as u32;

        let mut claimed = next_spell.clone();
        claimed.tx.outs = vec![NormalizedCharms::from([
            (0, Data::from(&9u64)),
            (1, Data::from(&9u64)),
        ])];
        let mut tokens = v16_tokens(&token, 7);
        tokens.set(policy_id(&token).0, asset_name(&token), 3);
        let tx = CardanoTx::Simple(carrying(
            &claimed,
            &[output(spend_address(&scroll), tokens)],
            &[0],
            vec![0; 1280],
        ));

        let pins = v16_pins();
        let virtual_spell = tx
            .virtual_spell_with_pins(&[0; 32], &next_spell, &pins)
            .unwrap();
        assert_eq!(virtual_spell.tx.ins, Some(tx.spell_ins()));
        assert_eq!(
            virtual_spell.tx.outs,
            vec![
                NormalizedCharms::from([(token_index, Data::from(&10u64))]),
                NormalizedCharms::new(),
            ]
        );

        let pre_v16_only = VerificationPins {
            v16_cardano_script: Vec::new(),
            ..v16_pins()
        };
        let virtual_spell = tx
            .virtual_spell_with_pins(&[0; 32], &next_spell, &pre_v16_only)
            .unwrap();
        assert_eq!(
            virtual_spell.tx.outs[0],
            NormalizedCharms::from([(token_index, Data::from(&3u64))])
        );

        let missing_falcon = VerificationPins::default();
        let err = tx
            .virtual_spell_and_is_plain(&[0; 32], &next_spell, &missing_falcon)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("no v16 Falcon public key"),
            "{err:#}"
        );

        let missing_vkey_hash = VerificationPins {
            cardano_vkey_hash: [0; 28],
            ..v16_pins()
        };
        let err = tx
            .virtual_spell_and_is_plain(&[0; 32], &next_spell, &missing_vkey_hash)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("CARDANO_VKEY_HASH is not pinned"),
            "{err:#}"
        );
    }

    #[test]
    fn a_finality_cert_signs_the_original_body_hash() {
        use crate::attestation::test_support::{keygen_falcon_1024, sign_falcon_1024};
        use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

        let tx = unsigned_tx(1, vec![output(key_address(1), MultiAsset::new())]);
        let mut rng = ChaCha20Rng::seed_from_u64(23);
        let (sk, pk) = keygen_falcon_1024(&mut rng);
        let message = cardano_finality_message(&original_tx_body_hash(&tx));
        let signature = sign_falcon_1024(&sk, &message, &mut rng).unwrap();
        let pins = VerificationPins {
            finality_vkeys: FinalityVkeys {
                cardano: Some(pk),
                ..Default::default()
            },
            ..Default::default()
        };

        let finality = FinalityCert {
            block_height: 100,
            signature: signature.clone(),
        };
        let certified = CardanoTx::WithFinalityCert {
            tx: tx.clone(),
            finality: finality.clone(),
        };
        assert!(certified.proven_final_with_pins(&pins));
        assert!(!certified.proven_final_with_pins(&VerificationPins::default()));
        assert!(!CardanoTx::Simple(tx.clone()).proven_final_with_pins(&pins));
        let mut forged = signature;
        forged[0] ^= 1;
        let forged = CardanoTx::WithFinalityCert {
            tx: tx.clone(),
            finality: FinalityCert {
                block_height: 100,
                signature: forged,
            },
        };
        assert!(!forged.proven_final_with_pins(&pins));

        let json = serde_json::to_string(&certified).unwrap();
        let decoded: CardanoTx = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, certified);
        let yaml = serde_yaml::to_string(&certified).unwrap();
        let decoded_yaml: CardanoTx = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(decoded_yaml, certified);
        let cbor = util::write(&certified).unwrap();
        let decoded_cbor: CardanoTx = util::read(cbor.as_slice()).unwrap();
        assert_eq!(decoded_cbor, certified);

        // Legacy `{tx, signature}` shape is rejected by `deny_unknown_fields`.
        let legacy = serde_json::json!({
            "tx": hex::encode(tx.to_cbor_bytes()),
            "signature": "00".repeat(64),
        });
        assert!(serde_json::from_value::<CardanoTx>(legacy).is_err());
    }

    #[test]
    fn a_v16_prev_tx_with_a_stripped_witness_set_fails_closed() {
        let scroll = scroll_app(0x61);
        let token = token_app();
        let mut spell = token_spell(1000);
        spell
            .app_public_inputs
            .insert(scroll.clone(), Data::empty());
        let apps = crate::apps(&spell);
        let scroll_index = apps.iter().position(|app| *app == scroll).unwrap() as u32;
        let token_index = apps.iter().position(|app| *app == token).unwrap() as u32;
        spell.tx.outs = vec![NormalizedCharms::from([
            (scroll_index, Data::from(&7u64)),
            (token_index, Data::from(&1000u64)),
        ])];
        let at_spend = output(spend_address(&scroll), v16_tokens(&token, 1000));
        let intact_tx = v16_tx(&spell, vec![at_spend]);
        let intact = CardanoTx::Simple(intact_tx.clone());
        let pins = v16_pins();
        let next_spell = token_spell(1000);

        // Control: intact witness set preserves the non-token SCROLL charm and reports non-plain.
        let (prev_spell, is_plain) = intact
            .virtual_spell_and_is_plain(&[0; 32], &next_spell, &pins)
            .unwrap();
        assert!(!is_plain);
        assert_eq!(prev_spell.tx.outs[0].get(&scroll_index), Some(&Data::from(&7u64)));
        assert_eq!(prev_spell.tx.outs[0].get(&token_index), Some(&Data::from(&1000u64)));

        // Stripping witness_set leaves tx_id unchanged and must fail closed instead of dropping SCROLL.
        let mut stripped_tx = intact_tx.clone();
        stripped_tx.witness_set = TransactionWitnessSet::new();
        let stripped = CardanoTx::Simple(stripped_tx);
        assert_eq!(stripped.tx_id(), intact.tx_id());
        let err = stripped
            .virtual_spell_and_is_plain(&[0; 32], &next_spell, &pins)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("no valid CARDANO_VKEY witness"),
            "{err:#}"
        );

        // Replacing the witness with the wrong key must also fail closed.
        let mut wrong_key_tx = intact_tx;
        cosign(&mut wrong_key_tx, &SigningKey::from_bytes(&[0x22; 32]));
        let err = CardanoTx::Simple(wrong_key_tx)
            .virtual_spell_and_is_plain(&[0; 32], &next_spell, &pins)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("no valid CARDANO_VKEY witness"),
            "{err:#}"
        );

        // Unpinned zero cardano_vkey_hash must fail closed rather than falling back.
        let unpinned = VerificationPins {
            cardano_vkey_hash: [0; 28],
            ..v16_pins()
        };
        let err = intact
            .virtual_spell_and_is_plain(&[0; 32], &next_spell, &unpinned)
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("CARDANO_VKEY_HASH is not pinned"),
            "{err:#}"
        );
    }

    #[cfg(feature = "pre-v16-groth16")]
    #[test]
    fn a_pre_v16_prev_tx_with_non_token_charms_and_stripped_witness_fails_closed() {
        let tx::Tx::Cardano(intact) =
            serde_json::from_str::<tx::Tx>(include_str!("../../charms-verifier/test/cardano-tx.json"))
                .unwrap()
        else {
            panic!("fixture must be a Cardano transaction");
        };
        let pins = v16_pins();
        let next_spell = NormalizedSpell::default();

        // Control: intact real mainnet v11 tx verifies and preserves its non-token `'c'` charm.
        let (prev_spell, is_plain) = intact
            .virtual_spell_and_is_plain(&[0; 32], &next_spell, &pins)
            .unwrap();
        assert!(!is_plain);
        assert!(
            crate::apps(&prev_spell)
                .iter()
                .any(|app| app.tag != TOKEN && app.tag != NFT),
            "fixture must carry a non-token charm"
        );

        // Stripping witness_set leaves tx_id unchanged and must fail closed instead of dropping the charm.
        let mut stripped_tx = intact.inner().clone();
        stripped_tx.witness_set = TransactionWitnessSet::new();
        let stripped = CardanoTx::Simple(stripped_tx);
        assert_eq!(stripped.tx_id(), intact.tx_id());
        assert!(
            stripped
                .virtual_spell_and_is_plain(&[0; 32], &next_spell, &pins)
                .is_err(),
            "stripped pre-v16 witness set must fail closed"
        );

        // Tampering the Reward redeemer permutation must also fail closed under pre-v16-groth16.
        let mut tampered_tx = intact.inner().clone();
        let wrong_perm = util::write(&vec![0u32, 1, 2]).unwrap();
        match tampered_tx.witness_set.redeemers.as_mut().unwrap() {
            cml_chain::plutus::Redeemers::ArrLegacyRedeemer {
                arr_legacy_redeemer,
                ..
            } => {
                for r in arr_legacy_redeemer.iter_mut() {
                    if r.tag == RedeemerTag::Reward {
                        r.data = PlutusData::new_bytes(wrong_perm.clone());
                    }
                }
            }
            cml_chain::plutus::Redeemers::MapRedeemerKeyToRedeemerVal {
                map_redeemer_key_to_redeemer_val,
                ..
            } => {
                for (k, v) in map_redeemer_key_to_redeemer_val.iter_mut() {
                    if k.tag == RedeemerTag::Reward {
                        v.data = PlutusData::new_bytes(wrong_perm.clone());
                    }
                }
            }
        }
        let tampered = CardanoTx::Simple(tampered_tx);
        assert_eq!(tampered.tx_id(), intact.tx_id());
        assert!(
            tampered
                .virtual_spell_and_is_plain(&[0; 32], &next_spell, &pins)
                .is_err(),
            "tampered pre-v16 permutation must fail closed"
        );
    }

    #[test]
    fn verify_tx_confirmed_by_checks_regular_outputs_across_input_sets() {
        let mut t1 = unsigned_tx(1, vec![output(key_address(1), MultiAsset::new())]);
        t1.body.collateral_return = Some(output(key_address(2), MultiAsset::new()));
        let t1_raw = t1.to_cbor_bytes();
        let t1_hash = original_tx_body_hash(&t1);
        let t1_tx_hash = TransactionHash::from(t1_hash);

        let other_input = TransactionInput::new(TransactionHash::from([0x99; 32]), 0);
        let regular_ref = TransactionInput::new(t1_tx_hash, 0);
        let collateral_return_ref = TransactionInput::new(t1_tx_hash, 1);
        let high_u64_ref = TransactionInput::new(t1_tx_hash, 1u64 << 32);

        let make_t2 = |inputs: Vec<TransactionInput>,
                       reference_inputs: Option<Vec<TransactionInput>>,
                       collateral_inputs: Option<Vec<TransactionInput>>| {
            let mut body = TransactionBody::new(
                inputs.into(),
                vec![output(key_address(3), MultiAsset::new())],
                200_000,
            );
            body.reference_inputs = reference_inputs.map(Into::into);
            body.collateral_inputs = collateral_inputs.map(Into::into);
            Transaction::new(body, TransactionWitnessSet::new(), true, None)
        };

        // Accepted via inputs, reference_inputs, and collateral_inputs when index < len(T1.outputs).
        for t2 in [
            make_t2(vec![regular_ref.clone()], None, None),
            make_t2(vec![other_input.clone()], Some(vec![regular_ref.clone()]), None),
            make_t2(vec![other_input.clone()], None, Some(vec![regular_ref])),
        ] {
            let (h1, h2) = verify_tx_confirmed_by(&t1_raw, &t2.to_cbor_bytes()).unwrap();
            assert_eq!(h1, t1_hash);
            assert_eq!(h2, original_tx_body_hash(&t2));
        }

        // Rejected when T2 references collateral_return index (== len(T1.outputs)) or high u64.
        for bad_ref in [collateral_return_ref, high_u64_ref] {
            for t2 in [
                make_t2(vec![bad_ref.clone()], None, None),
                make_t2(vec![other_input.clone()], Some(vec![bad_ref.clone()]), None),
                make_t2(vec![other_input.clone()], None, Some(vec![bad_ref])),
            ] {
                assert!(verify_tx_confirmed_by(&t1_raw, &t2.to_cbor_bytes()).is_err());
            }
        }

        // Rejected when T1 has zero regular outputs even with collateral_return at index 0.
        let mut zero_out = unsigned_tx(1, vec![]);
        zero_out.body.collateral_return = Some(output(key_address(2), MultiAsset::new()));
        let zero_hash = TransactionHash::from(original_tx_body_hash(&zero_out));
        let t2_zero = make_t2(vec![TransactionInput::new(zero_hash, 0)], None, None);
        let err = verify_tx_confirmed_by(&zero_out.to_cbor_bytes(), &t2_zero.to_cbor_bytes())
            .unwrap_err();
        assert!(err.to_string().contains("at least one output"), "{err:#}");
    }
}

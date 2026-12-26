//! Ethereum Charms records, native transfers, placeholders, and `transact` calldata.

use crate::{
    CURRENT_VERSION, NormalizedCharms, NormalizedSpell, V15,
    attestation::FALCON_1024_SIG_LEN,
    finality::{FinalityCert, verify_falcon_finality},
    tx::{self, EnchantedTx, Tx, VerificationPins},
    utxo_id_hash_with_nonce,
};
use anyhow::{Context, ensure};
use charms_data::{App, B32, Data, NFT, NativeOutput, TOKEN, TxId, UtxoId, VersionedApp, util};
use hex_literal::hex;
use serde::{Deserialize, Serialize};
use serde_with::{Bytes, IfIsHumanReadable, hex::Hex, serde_as};
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Prefix of an Ethereum Charms envelope: `CHET` followed by CBOR of [`EthereumTx`].
pub const ENVELOPE_PREFIX: &[u8] = b"CHET";

const MAX_OUTPUTS: usize = 64;

/// `keccak256("charms/ethereum/eth-verifier/v16")`.
pub const ETH_VERIFIER_DOMAIN: [u8; 32] =
    hex!("a3f0c5c392564dc40ac36b14e1af3f9267650a30951feed07afc85e8d72a70fb");
/// `keccak256("charms/ethereum/metadata/v16")`.
pub const METADATA_V16_DOMAIN: [u8; 32] =
    hex!("aebb4d158ab24eddac11def2b537fc9e6bafb5c328dafd84731845867e0103d2");
/// A v16 metadata version is `V16_METADATA_VERSION_BIT + proven_block_height`.
pub const V16_METADATA_VERSION_BIT: u64 = 1 << 63;
/// A v16 record proof: the `ETH_VERIFIER_VK` BIP-340 signature `r || s`, then the Falcon proof.
pub const ETH_V16_PROOF_LEN: usize = 64 + FALCON_1024_SIG_LEN;

/// Solidity signature of `CharmsApply.transact`.
pub const TRANSACT_SIGNATURE: &str = "transact((uint32,(uint32,bytes32,bytes32)[],bytes[],(bytes32,uint32,bytes32)[],((bytes32,uint32),(uint32,uint64,bytes)[],(bytes32,uint32,bytes32)[])[],(bytes32,uint32)[],(address,(uint32,uint64,bytes)[])[],(uint32,bytes32)[],uint32[]),bytes32,bytes,bytes[])";

/// One Ethereum Charms record. The id is `keccak256` of the CHIP-0020 preimage, not the
/// Ethereum transaction hash. `anchor` is set only when `ins` is empty. `caller` and `salt`
/// are not part of the id. `proof` is empty on the native path and is not part of the id.
/// A v16 proved record carries the `spell_vk` its proof commits to and an
/// [`ETH_V16_PROOF_LEN`]-byte `proof`.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct EthereumTx {
    /// Ethereum chain id of the Charms contract.
    pub chain_id: u64,
    /// Charms proxy address.
    #[serde_as(as = "IfIsHumanReadable<Hex>")]
    pub charms: [u8; 20],
    /// Placeholder anchor. Set only when the spell has no inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<IfIsHumanReadable<Hex>>")]
    pub anchor: Option<[u8; 32]>,
    /// CBOR of the [`NormalizedSpell`].
    #[serde_as(as = "IfIsHumanReadable<Hex>")]
    pub spell: Vec<u8>,
    /// Spell proof. Empty on the native and placeholder paths.
    #[serde_as(as = "IfIsHumanReadable<Hex>")]
    pub proof: Vec<u8>,
    /// Spell verification key a v16 proved record commits to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<IfIsHumanReadable<Hex, Bytes>>")]
    pub spell_vk: Option<[u8; 32]>,
    /// Placeholder caller. Not part of the record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<IfIsHumanReadable<Hex>>")]
    pub caller: Option<[u8; 20]>,
    /// Placeholder salt. Not part of the record id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<IfIsHumanReadable<Hex>>")]
    pub salt: Option<[u8; 32]>,
    /// Falcon-1024 finality certificate from the Ethereum finality canister. Absent on a record
    /// that is not final. Omitted from CBOR when empty, so an existing envelope still decodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality: Option<FinalityCert>,
    /// Creating records of a native spell's inputs. Empty on other paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_sources: Vec<InputSource>,
}

/// Creating record of one native-spell input.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputSource {
    /// Ethereum chain id of the creating record.
    pub chain_id: u64,
    /// Charms proxy of the creating record.
    #[serde_as(as = "IfIsHumanReadable<Hex>")]
    pub charms: [u8; 20],
    /// Anchor of the creating record, if it was a placeholder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<IfIsHumanReadable<Hex>>")]
    pub anchor: Option<[u8; 32]>,
    /// CBOR of the creating record's spell.
    #[serde_as(as = "IfIsHumanReadable<Hex>")]
    pub spell: Vec<u8>,
}

/// Charms and version pins opened from one native-spell input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    /// Charms on the spent output, reindexed to the spending spell's apps.
    pub charms: NormalizedCharms,
    /// Version pins of those charms in the creating spell.
    pub pins: BTreeMap<B32, VersionedApp>,
}

/// Chain, Charms proxy, and Falcon-1024 key a finality certificate is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthereumFinality {
    /// Falcon-1024 verification key. `None` never verifies.
    pub vkey: Option<Vec<u8>>,
    /// Ethereum chain id the certificate is bound to.
    pub chain_id: u64,
    /// Charms proxy address the certificate is bound to. All zeros never verifies.
    pub charms: [u8; 20],
}

/// Production Ethereum finality pin: mainnet chain id 1 and the deployed Charms proxy.
pub const ETHEREUM_FINALITY: EthereumFinality = EthereumFinality {
    vkey: None,
    chain_id: 1,
    charms: hex!("7f7ab9224782de7a20e89e6fc0de52ff6b48d8f0"),
};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
/// Why a spell is not a native Ethereum transfer.
pub enum NativeFailure {
    /// App at `index` is neither a token nor an NFT.
    #[error("app {index} has tag {tag}, not t or n")]
    NotTokenOrNft {
        /// Index of the app in the spell.
        index: u32,
        /// Tag of that app.
        tag: char,
    },
    /// Public input at `index` is not empty.
    #[error("public input {index} is not null")]
    PublicInput {
        /// Index of the public input.
        index: u32,
    },
    /// A native spell listed reference inputs.
    #[error("a native spell has no reference inputs")]
    Refs,
    /// A native spell listed Scrolls outputs.
    #[error("a native spell has no scroll outputs")]
    Scrolls,
    /// Version pins of spent charms differ from the spending spell.
    #[error("pins differ from the inputs")]
    PinsChanged,
    /// Token amounts of `app` overflow `u64`.
    #[error("token sums for app {app} do not fit in u64")]
    SumOverflow {
        /// Index of the token app.
        app: u32,
    },
    /// Token amounts of `app` are not conserved.
    #[error("app {app} moves {input} in and {output} out")]
    Unbalanced {
        /// Index of the token app.
        app: u32,
        /// Sum of input amounts.
        input: u128,
        /// Sum of output amounts.
        output: u128,
    },
    /// Token `app` has a zero amount.
    #[error("app {app} has a zero token amount")]
    ZeroAmount {
        /// Index of the token app.
        app: u32,
    },
    /// NFT multiset of `app` changed.
    #[error("nft multiset for app {app} changed")]
    NftMismatch {
        /// Index of the NFT app.
        app: u32,
    },
    /// Input `index` has no creating record.
    #[error("input {index} has no creator in the witness")]
    MissingSource {
        /// Input index.
        index: usize,
    },
    /// Creating record id of input `index` does not match the spent UTXO.
    #[error("input {index} creator id does not match")]
    SourceId {
        /// Input index.
        index: usize,
    },
    /// Creating record of input `index` has no output at that index.
    #[error("input {index} creator has no output at that index")]
    SourceOutput {
        /// Input index.
        index: usize,
    },
    /// Input `index` carries an app the spending spell does not list.
    #[error("input {index} carries an app the spending spell does not list")]
    AppMissing {
        /// Input index.
        index: usize,
    },
    /// Creating records are not all on the same chain and Charms contract.
    #[error("creators are not all on the same chain and contract")]
    HostMismatch,
    /// Embedded creating record of input `index` disagrees with `prev_txs`.
    #[error("embedded creator disagrees with the prev-tx pool")]
    SourceConflict {
        /// Input index.
        index: usize,
    },
    /// Native inputs are not all owned by one non-zero address.
    #[error("native transact sends from one input owner")]
    OneSender,
    /// Native spells must be version 16.
    #[error("a native spell is version 16, not {version}")]
    Version {
        /// Spell version that was rejected.
        version: u32,
    },
}

impl NativeFailure {
    /// True when this native-path failure also blocks proving. The CLI returns the error.
    /// False means the spell is not native and proving may continue.
    pub fn blocks_prove(&self) -> bool {
        matches!(
            self,
            Self::MissingSource { .. }
                | Self::SourceId { .. }
                | Self::SourceOutput { .. }
                | Self::AppMissing { .. }
                | Self::HostMismatch
                | Self::SourceConflict { .. }
                | Self::OneSender
                | Self::ZeroAmount { .. }
        )
    }
}

/// Native Ethereum record and the `transact` call that submits it.
pub struct NativePlan {
    /// Native record with empty proof and filled `input_sources`.
    pub record: EthereumTx,
    /// Display form of [`EthereumTx::eth_tx_id`].
    pub tx_id: String,
    /// `transact` call for `record`.
    pub call: EthCall,
}

/// `_isNative` with vault delta 0. Beamed outputs count. A wrap or unwrap is not native here.
pub fn native_spell(spell: &NormalizedSpell, sources: &[InputSource]) -> Result<(), NativeFailure> {
    if spell.version != CURRENT_VERSION {
        return Err(NativeFailure::Version {
            version: spell.version,
        });
    }
    let apps: Vec<&App> = spell.app_public_inputs.keys().collect();
    for (index, app) in apps.iter().enumerate() {
        if app.tag != TOKEN && app.tag != NFT {
            return Err(NativeFailure::NotTokenOrNft {
                index: index as u32,
                tag: app.tag,
            });
        }
    }
    for (index, input) in spell.app_public_inputs.values().enumerate() {
        if !input.is_empty() {
            return Err(NativeFailure::PublicInput {
                index: index as u32,
            });
        }
    }
    if spell.tx.refs.as_ref().is_some_and(|refs| !refs.is_empty()) {
        return Err(NativeFailure::Refs);
    }
    if spell
        .tx
        .scrolls
        .as_ref()
        .is_some_and(|scrolls| !scrolls.is_empty())
    {
        return Err(NativeFailure::Scrolls);
    }
    let Some(ins) = spell.tx.ins.as_ref().filter(|ins| !ins.is_empty()) else {
        return Err(NativeFailure::MissingSource { index: 0 });
    };
    if sources.len() != ins.len() {
        return Err(NativeFailure::MissingSource {
            index: sources.len().min(ins.len()),
        });
    }
    for (index, (utxo, source)) in ins.iter().zip(sources).enumerate() {
        if source_tx_id(source) != utxo.0 {
            return Err(NativeFailure::SourceId { index });
        }
    }
    let host = &sources[0];
    if sources
        .iter()
        .any(|source| source.chain_id != host.chain_id || source.charms != host.charms)
    {
        return Err(NativeFailure::HostMismatch);
    }
    let input_openings = openings(spell, sources)?;
    pins_unchanged(spell, &input_openings)?;
    check_native_sums(spell, &input_openings)
}

/// Open each input of `spell` from the matching [`InputSource`].
pub fn openings(
    spell: &NormalizedSpell,
    sources: &[InputSource],
) -> Result<Vec<Opening>, NativeFailure> {
    let ins = spell.tx.ins.as_deref().unwrap_or(&[]);
    if sources.len() != ins.len() {
        return Err(NativeFailure::MissingSource {
            index: sources.len().min(ins.len()),
        });
    }
    let spend_apps: Vec<App> = spell.app_public_inputs.keys().cloned().collect();
    let mut result = Vec::with_capacity(ins.len());
    for (index, (utxo, source)) in ins.iter().zip(sources).enumerate() {
        if source_tx_id(source) != utxo.0 {
            return Err(NativeFailure::SourceId { index });
        }
        let creator: NormalizedSpell = util::read(source.spell.as_slice())
            .map_err(|_| NativeFailure::SourceOutput { index })?;
        let Some(output) = creator.tx.outs.get(utxo.1 as usize) else {
            return Err(NativeFailure::SourceOutput { index });
        };
        let creator_apps: Vec<App> = creator.app_public_inputs.keys().cloned().collect();
        let mut charms = NormalizedCharms::new();
        for (&creator_index, data) in output {
            let Some(app) = creator_apps.get(creator_index as usize) else {
                return Err(NativeFailure::AppMissing { index });
            };
            let Some(spend_index) = spend_apps.iter().position(|candidate| candidate == app) else {
                return Err(NativeFailure::AppMissing { index });
            };
            charms.insert(spend_index as u32, data.clone());
        }
        result.push(Opening {
            charms,
            pins: pins_on_output(&creator, output),
        });
    }
    Ok(result)
}

/// Build a native Ethereum record for `spell` from creating records in `prev`.
pub fn plan_native(spell: &NormalizedSpell, prev: &[Tx]) -> anyhow::Result<NativePlan> {
    let by_id = index_prev(prev);
    let mut used = BTreeSet::new();
    let sources = sources_from_pool(spell, &by_id, &BTreeSet::new(), &mut used)?;
    native_spell(spell, &sources)?;
    let record = EthereumTx {
        chain_id: sources[0].chain_id,
        charms: sources[0].charms,
        anchor: None,
        spell: util::write(spell).expect("spell CBOR"),
        proof: Vec::new(),
        spell_vk: None,
        caller: None,
        salt: None,
        finality: None,
        input_sources: sources,
    };
    let call = transact_call(&record)?;
    let tx_id = record.tx_id().to_string();
    Ok(NativePlan {
        record,
        tx_id,
        call,
    })
}

pub(crate) fn bind_native_sources(
    direct: &BTreeSet<TxId>,
    prev: &[Tx],
) -> Result<Vec<Tx>, NativeFailure> {
    let by_id = index_prev(prev);
    let mut used = BTreeSet::new();
    let mut bound = Vec::new();
    for tx in prev {
        if !direct.contains(&tx.tx_id()) {
            continue;
        }
        bound.push(fill_direct(tx, &by_id, direct, &mut used)?);
    }
    for tx in prev {
        let id = tx.tx_id();
        if direct.contains(&id) || used.contains(&id) {
            continue;
        }
        bound.push(tx.clone());
    }
    Ok(bound)
}

fn fill_direct(
    tx: &Tx,
    by_id: &BTreeMap<TxId, &Tx>,
    direct: &BTreeSet<TxId>,
    used: &mut BTreeSet<TxId>,
) -> Result<Tx, NativeFailure> {
    let Tx::Ethereum(record) = tx else {
        return Ok(tx.clone());
    };
    if !record.proof.is_empty() {
        return Ok(tx.clone());
    }
    let Ok(spell) = record.decode() else {
        return Ok(tx.clone());
    };
    if spell.tx.ins.as_ref().is_none_or(|ins| ins.is_empty()) {
        return Ok(tx.clone());
    }
    if record.input_sources.is_empty() {
        let sources = sources_from_pool(&spell, by_id, direct, used)?;
        let mut filled = record.clone();
        filled.input_sources = sources;
        return Ok(Tx::Ethereum(filled));
    }
    sources_match_pool(record, by_id)?;
    for source in &record.input_sources {
        let id = source_tx_id(source);
        if !direct.contains(&id) && by_id.contains_key(&id) {
            used.insert(id);
        }
    }
    Ok(tx.clone())
}

fn sources_from_pool(
    spell: &NormalizedSpell,
    by_id: &BTreeMap<TxId, &Tx>,
    direct: &BTreeSet<TxId>,
    used: &mut BTreeSet<TxId>,
) -> Result<Vec<InputSource>, NativeFailure> {
    let ins = spell.tx.ins.as_deref().unwrap_or(&[]);
    let mut sources = Vec::with_capacity(ins.len());
    for (index, utxo) in ins.iter().enumerate() {
        let Some(Tx::Ethereum(creator)) = by_id.get(&utxo.0).copied() else {
            return Err(NativeFailure::MissingSource { index });
        };
        if !direct.contains(&utxo.0) {
            used.insert(utxo.0);
        }
        sources.push(InputSource {
            chain_id: creator.chain_id,
            charms: creator.charms,
            anchor: creator.anchor,
            spell: creator.spell.clone(),
        });
    }
    Ok(sources)
}

fn sources_match_pool(
    record: &EthereumTx,
    by_id: &BTreeMap<TxId, &Tx>,
) -> Result<(), NativeFailure> {
    for (index, source) in record.input_sources.iter().enumerate() {
        let Some(tx) = by_id.get(&source_tx_id(source)) else {
            continue;
        };
        let Tx::Ethereum(pool) = *tx else {
            return Err(NativeFailure::SourceConflict { index });
        };
        if pool.chain_id != source.chain_id
            || pool.charms != source.charms
            || pool.anchor != source.anchor
            || pool.spell != source.spell
        {
            return Err(NativeFailure::SourceConflict { index });
        }
    }
    Ok(())
}

fn index_prev(prev: &[Tx]) -> BTreeMap<TxId, &Tx> {
    prev.iter().map(|tx| (tx.tx_id(), tx)).collect()
}

fn source_tx_id(source: &InputSource) -> TxId {
    let mut raw = eth_tx_id(
        source.chain_id,
        &source.charms,
        source.anchor,
        &source.spell,
    );
    raw.reverse();
    TxId(raw)
}

fn pins_on_output(
    creator: &NormalizedSpell,
    output: &NormalizedCharms,
) -> BTreeMap<B32, VersionedApp> {
    let apps: Vec<&App> = creator.app_public_inputs.keys().collect();
    let mut pins = BTreeMap::new();
    for &index in output.keys() {
        let Some(app) = apps.get(index as usize) else {
            continue;
        };
        if let Some(pin) = creator.versioned_apps.get(&app.vk) {
            pins.insert(app.vk.clone(), pin.clone());
        }
    }
    pins
}

fn pins_unchanged(
    spell: &NormalizedSpell,
    input_openings: &[Opening],
) -> Result<(), NativeFailure> {
    let apps: Vec<&App> = spell.app_public_inputs.keys().collect();
    let mut seen = BTreeSet::new();
    for opening in input_openings {
        for (vk, pin) in &opening.pins {
            let Some(expected) = spell.versioned_apps.get(vk) else {
                return Err(NativeFailure::PinsChanged);
            };
            if expected != pin {
                return Err(NativeFailure::PinsChanged);
            }
            seen.insert(vk);
        }
        for &index in opening.charms.keys() {
            let Some(app) = apps.get(index as usize) else {
                return Err(NativeFailure::PinsChanged);
            };
            if spell.versioned_apps.contains_key(&app.vk) && !opening.pins.contains_key(&app.vk) {
                return Err(NativeFailure::PinsChanged);
            }
        }
    }
    if seen.len() != spell.versioned_apps.len() {
        return Err(NativeFailure::PinsChanged);
    }
    Ok(())
}

fn check_native_sums(
    spell: &NormalizedSpell,
    input_openings: &[Opening],
) -> Result<(), NativeFailure> {
    let apps: Vec<&App> = spell.app_public_inputs.keys().collect();
    for (index, app) in apps.iter().enumerate() {
        let app_index = index as u32;
        if app.tag == TOKEN {
            let input = token_sum(
                input_openings.iter().map(|opening| &opening.charms),
                app_index,
            )?;
            let output = token_sum(spell.tx.outs.iter(), app_index)?;
            if input > u128::from(u64::MAX) || output > u128::from(u64::MAX) {
                return Err(NativeFailure::SumOverflow { app: app_index });
            }
            if input != output {
                return Err(NativeFailure::Unbalanced {
                    app: app_index,
                    input,
                    output,
                });
            }
        } else if app.tag == NFT {
            let input = nft_items(
                input_openings.iter().map(|opening| &opening.charms),
                app_index,
            );
            let output = nft_items(spell.tx.outs.iter(), app_index);
            if input != output {
                return Err(NativeFailure::NftMismatch { app: app_index });
            }
        }
    }
    Ok(())
}

fn token_sum<'a>(
    groups: impl Iterator<Item = &'a NormalizedCharms>,
    app: u32,
) -> Result<u128, NativeFailure> {
    let mut sum = 0u128;
    for charms in groups {
        if let Some(data) = charms.get(&app) {
            let amount = data
                .value::<u64>()
                .map_err(|_| NativeFailure::SumOverflow { app })?;
            if amount == 0 {
                return Err(NativeFailure::ZeroAmount { app });
            }
            sum = sum.saturating_add(u128::from(amount));
        }
    }
    Ok(sum)
}

fn nft_items<'a>(groups: impl Iterator<Item = &'a NormalizedCharms>, app: u32) -> Vec<Vec<u8>> {
    let mut items: Vec<Vec<u8>> = groups
        .filter_map(|charms| charms.get(&app).map(Data::bytes))
        .collect();
    items.sort();
    items
}

fn one_sender(spell: &NormalizedSpell, sources: &[InputSource]) -> Result<[u8; 20], NativeFailure> {
    let Some(ins) = spell.tx.ins.as_ref() else {
        return Err(NativeFailure::OneSender);
    };
    let mut from = None;
    for (index, utxo) in ins.iter().enumerate() {
        let owner = output_owner(&sources[index], utxo.1, index)?;
        if owner == [0u8; 20] {
            return Err(NativeFailure::OneSender);
        }
        if let Some(prev) = from {
            if prev != owner {
                return Err(NativeFailure::OneSender);
            }
        } else {
            from = Some(owner);
        }
    }
    from.ok_or(NativeFailure::OneSender)
}

fn output_owner(
    source: &InputSource,
    output: u32,
    index: usize,
) -> Result<[u8; 20], NativeFailure> {
    let creator: NormalizedSpell =
        util::read(source.spell.as_slice()).map_err(|_| NativeFailure::SourceOutput { index })?;
    let coins = creator
        .tx
        .coins
        .as_ref()
        .ok_or(NativeFailure::SourceOutput { index })?;
    let coin = coins
        .get(output as usize)
        .ok_or(NativeFailure::SourceOutput { index })?;
    coin.dest
        .as_slice()
        .try_into()
        .map_err(|_| NativeFailure::SourceOutput { index })
}

fn ensure_beam_destinations(spell: &NormalizedSpell) -> anyhow::Result<()> {
    let beamed = spell.tx.beamed_outs.as_ref();
    for (index, coin) in spell.tx.coins.iter().flatten().enumerate() {
        ensure!(
            beamed.is_some_and(|outs| outs.contains_key(&(index as u32)))
                == (coin.dest.as_slice() == [0u8; 20]),
            "coins[{index}].dest must be the zero address exactly when output {index} is beamed"
        );
    }
    Ok(())
}

/// Inputs for creating an Ethereum placeholder record.
pub struct PlaceholderRequest {
    /// Ethereum chain id of the Charms contract.
    pub chain_id: u64,
    /// Charms proxy address.
    pub charms: [u8; 20],
    /// Address that will send `transact`.
    pub caller: [u8; 20],
    /// Salt mixed into [`placeholder_anchor`].
    pub salt: [u8; 32],
    /// Optional nonce hashed into each beamed-out destination.
    pub nonce: Option<u64>,
}

/// Ethereum call that submits a Charms record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EthCall {
    /// Sender address as `0x`-prefixed hex.
    pub from: String,
    /// Charms proxy address as `0x`-prefixed hex.
    pub to: String,
    /// ABI-encoded `transact` calldata as `0x`-prefixed hex.
    pub data: String,
    /// Call value. Always `"0"`.
    pub value: String,
}

/// Placeholder record, output ids, and the `transact` call that creates it.
#[derive(Debug)]
pub struct PlaceholderPlan {
    /// Placeholder record.
    pub record: EthereumTx,
    /// Display form of [`EthereumTx::eth_tx_id`].
    pub tx_id: String,
    /// UTXO ids of the placeholder outputs.
    pub utxo_ids: Vec<String>,
    /// Hex destination hashes of those outputs, keyed by output index.
    pub beamed_outs: BTreeMap<String, String>,
    /// Nonce hashed into each destination, if the request supplied one.
    pub nonce: Option<u64>,
    /// `transact` call for `record`.
    pub call: EthCall,
}

impl EthereumTx {
    /// [`eth_tx_id`] of this record.
    pub fn eth_tx_id(&self) -> [u8; 32] {
        eth_tx_id(self.chain_id, &self.charms, self.anchor, &self.spell)
    }

    /// Decode [`EthereumTx::spell`] as a [`NormalizedSpell`] without verifying a proof.
    pub fn decode(&self) -> anyhow::Result<NormalizedSpell> {
        util::read(self.spell.as_slice()).context("ethereum spell CBOR")
    }

    fn accept_placeholder(&self, committed: NormalizedSpell) -> anyhow::Result<NormalizedSpell> {
        ensure!(
            self.anchor.is_some(),
            "ethereum placeholder is missing an anchor"
        );
        ensure!(
            self.proof.is_empty(),
            "ethereum placeholder proof must be empty"
        );
        let canonical = util::write(&committed)?;
        ensure!(
            self.spell == canonical,
            "ethereum spell CBOR is not the committed placeholder"
        );
        Ok(committed)
    }

    fn verify_proved_spell(
        &self,
        spell: &NormalizedSpell,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        // The proof does not cover the anchor. `transact` writes 32 zero
        // bytes when the spell spends an input, so any other anchor names
        // an output id the contract never creates.
        ensure!(
            self.anchor.unwrap_or([0u8; 32]) == [0u8; 32],
            "a proved ethereum spell's anchor must be zero"
        );
        let ins = spell
            .tx
            .ins
            .as_ref()
            .context("ethereum spell is missing inputs")?;
        ensure!(!ins.is_empty(), "a proved ethereum spell spends an input");
        ensure_ethereum_output_coins(spell)?;
        let canonical = util::write(spell)?;
        ensure!(
            self.spell == canonical,
            "ethereum spell CBOR is not canonical"
        );
        let spell_vk = tx::spell_vk(spell.version, spell_vk)?;
        let proof = match spell.version {
            CURRENT_VERSION => {
                ensure!(
                    self.spell_vk.as_ref() == Some(spell_vk),
                    "a v16 ethereum record must carry the spell VK it is proven under"
                );
                ensure!(
                    self.proof.len() == ETH_V16_PROOF_LEN,
                    "a v16 ethereum proof is {ETH_V16_PROOF_LEN} bytes, got {}",
                    self.proof.len()
                );
                &self.proof[64..]
            }
            _ => &self.proof,
        };
        let public_values = tx::to_serialized_pv(spell.version, spell_vk, tx::Chain::Ethereum, spell);
        tx::verify_spell_proof(
            proof,
            &public_values,
            spell_vk,
            spell.version,
            pins.v16_falcon_pubkey.as_deref(),
        )?;
        Ok(spell.clone())
    }

    fn accept_native(&self, spell: &NormalizedSpell) -> anyhow::Result<NormalizedSpell> {
        ensure!(
            self.anchor.unwrap_or([0u8; 32]) == [0u8; 32],
            "a native ethereum spell's anchor must be zero"
        );
        let canonical = util::write(spell)?;
        ensure!(
            self.spell == canonical,
            "ethereum spell CBOR is not canonical"
        );
        ensure_ethereum_output_coins(spell)?;
        native_spell(spell, &self.input_sources)?;
        if let Some(source) = self.input_sources.first()
            && (source.chain_id != self.chain_id || source.charms != self.charms)
        {
            return Err(NativeFailure::HostMismatch.into());
        }
        ensure_beam_destinations(spell)?;
        Ok(spell.clone())
    }
}

impl EnchantedTx for EthereumTx {
    fn extract_and_verify_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        let spell = self.decode()?;
        if let Ok((committed, _)) = committed_placeholder(&spell) {
            return self.accept_placeholder(committed);
        }
        let ins_empty = spell.tx.ins.as_ref().is_none_or(|ins| ins.is_empty());
        if self.proof.is_empty() && !ins_empty {
            return self.accept_native(&spell);
        }
        if self.proof.is_empty() {
            return Err(committed_placeholder(&spell).expect_err("placeholder checks failed"));
        }
        self.verify_proved_spell(&spell, spell_vk, pins)
    }

    /// A record without a valid spell is not a transaction the Charms contract accepted, so it
    /// has no virtual spell.
    fn virtual_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        _next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell> {
        self.extract_and_verify_spell_with_pins(spell_vk, pins)
    }

    fn tx_outs_len(&self) -> usize {
        self.decode().map(|spell| spell.tx.outs.len()).unwrap_or(0)
    }

    fn tx_id(&self) -> TxId {
        let mut raw = self.eth_tx_id();
        raw.reverse();
        TxId(raw)
    }

    fn hex(&self) -> String {
        hex::encode(envelope_bytes(self))
    }

    fn spell_ins(&self) -> Vec<UtxoId> {
        self.decode()
            .ok()
            .and_then(|spell| spell.tx.ins)
            .unwrap_or_default()
    }

    fn all_coin_outs(&self, _spell: &NormalizedSpell) -> anyhow::Result<Vec<NativeOutput>> {
        self.decode()?
            .tx
            .coins
            .context("ethereum spell is missing coins")
    }

    fn proven_final_with_pins(&self, pins: &VerificationPins) -> bool {
        self.finality.as_ref().is_some_and(|finality| {
            signature_proves_final(self, finality, &pins.finality_vkeys.ethereum)
        })
    }
}

/// `SHA-256("charms/ethereum/finality/v1" ‖ chainId as uint256 ‖ proxy ‖ ethTxId)`.
pub fn finality_message(chain_id: u64, charms: &[u8; 20], eth_tx_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"charms/ethereum/finality/v1");
    let mut chain = [0u8; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    hasher.update(chain);
    hasher.update(charms);
    hasher.update(eth_tx_id);
    hasher.finalize().into()
}

/// True when `finality` carries a Falcon-1024 signature of [`finality_message`] under `params`.
/// A `None` verification key or a zero Charms address is unset and is not final.
pub fn signature_proves_final(
    tx: &EthereumTx,
    finality: &FinalityCert,
    params: &EthereumFinality,
) -> bool {
    if params.charms == [0u8; 20] {
        return false;
    }
    if tx.chain_id != params.chain_id || tx.charms != params.charms {
        return false;
    }
    let message = finality_message(tx.chain_id, &tx.charms, &tx.eth_tx_id());
    verify_falcon_finality(params.vkey.as_deref(), &message, &finality.signature)
}

/// What `ETH_VERIFIER_VK` signs and `CharmsApply._verifyProof` checks:
/// `keccak256(abi.encode(ETH_VERIFIER_DOMAIN, chainId, charmsProxy, publicValues,
/// keccak256(falconProof)))`.
pub fn eth_verifier_digest(
    chain_id: u64,
    charms_proxy: &[u8; 20],
    public_values: &[u8],
    falcon_proof: &[u8],
) -> [u8; 32] {
    Keccak256::digest(tuple(vec![
        Abi::Static(ETH_VERIFIER_DOMAIN.to_vec()),
        Abi::Static(word(chain_id).to_vec()),
        Abi::Static(address_word(*charms_proxy).to_vec()),
        Abi::Dynamic(encode_bytes(public_values)),
        Abi::Static(Keccak256::digest(falcon_proof).to_vec()),
    ]))
    .into()
}

/// What `METADATA_VK` signs and `CharmsMetadata.v16Digest` checks:
/// `keccak256(abi.encode(METADATA_V16_DOMAIN, chainId, charms, appKey, version, metadataHash))`.
pub fn metadata_v16_digest(
    chain_id: u64,
    charms_proxy: &[u8; 20],
    app_key: &[u8; 32],
    version: u64,
    metadata_hash: &[u8; 32],
) -> [u8; 32] {
    Keccak256::digest(
        [
            METADATA_V16_DOMAIN,
            word(chain_id),
            address_word(*charms_proxy),
            *app_key,
            word(version),
            *metadata_hash,
        ]
        .concat(),
    )
    .into()
}

/// `CHET` plus CBOR of the record.
pub fn from_envelope_hex(hex_str: &str) -> anyhow::Result<Option<EthereumTx>> {
    let Ok(bytes) = hex::decode(hex_str) else {
        return Ok(None);
    };
    if bytes.len() < ENVELOPE_PREFIX.len() || &bytes[..ENVELOPE_PREFIX.len()] != ENVELOPE_PREFIX {
        return Ok(None);
    }
    let tx = util::read(&bytes[ENVELOPE_PREFIX.len()..]).context("invalid CHET envelope")?;
    Ok(Some(tx))
}

fn envelope_bytes(tx: &EthereumTx) -> Vec<u8> {
    let mut bytes = ENVELOPE_PREFIX.to_vec();
    bytes.extend(util::write(tx).expect("EthereumTx CBOR"));
    bytes
}

/// `keccak256(abi.encode(caller, salt))`.
pub fn placeholder_anchor(caller: [u8; 20], salt: [u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 64];
    preimage[12..32].copy_from_slice(&caller);
    preimage[32..].copy_from_slice(&salt);
    Keccak256::digest(preimage).into()
}

/// `ethTxId = keccak256("charms/ethereum/tx/v1" ‖ chainid as uint256 ‖ proxy ‖ anchor ‖ spellCbor)`.
pub fn eth_tx_id(
    chain_id: u64,
    charms: &[u8; 20],
    anchor: Option<[u8; 32]>,
    spell_cbor: &[u8],
) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"charms/ethereum/tx/v1");
    let mut chain = [0u8; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    hasher.update(chain);
    hasher.update(charms);
    hasher.update(anchor.unwrap_or([0u8; 32]));
    hasher.update(spell_cbor);
    hasher.finalize().into()
}

/// Output coins of a spell whose transaction is `Tx::Ethereum`.
///
/// The record reader rejects any other shape, so the prover must too.
pub fn ensure_ethereum_output_coins(spell: &NormalizedSpell) -> anyhow::Result<()> {
    let coins = spell
        .tx
        .coins
        .as_ref()
        .context("ethereum spell is missing coins")?;
    ensure!(
        coins.len() == spell.tx.outs.len(),
        "coins length ({}) must match outs length ({})",
        coins.len(),
        spell.tx.outs.len()
    );
    for (index, coin) in coins.iter().enumerate() {
        ensure!(coin.amount == 0, "coins[{index}].amount must be 0");
        ensure!(
            coin.content.is_none(),
            "coins[{index}].content must be empty"
        );
        ensure!(
            coin.dest.len() == 20,
            "coins[{index}].dest must be a 20-byte address"
        );
    }
    Ok(())
}

/// True when `spell` is a version 15 or 16 placeholder: no apps, no inputs, and empty charm
/// outputs whose coin destinations are non-zero 20-byte addresses.
pub fn is_placeholder(spell: &NormalizedSpell) -> bool {
    committed_placeholder(spell).is_ok()
}

/// Chain id and Charms contract of the record that created `spell.tx.ins[0]`.
pub fn hosting_chain(spell: &NormalizedSpell, prev_txs: &[Tx]) -> anyhow::Result<(u64, [u8; 20])> {
    let first = spell
        .tx
        .ins
        .as_ref()
        .and_then(|ins| ins.first())
        .context("a proved ethereum spell spends an input")?;
    let host = prev_txs
        .iter()
        .find_map(|tx| match tx {
            Tx::Ethereum(record) if record.tx_id() == first.0 => Some(record),
            _ => None,
        })
        .context("prev_txs must include the Ethereum record that created the spent input")?;
    Ok((host.chain_id, host.charms))
}

/// Proved Ethereum record for `spell` on `chain_id` and `charms`, carrying `proof` and `spell_vk`.
pub fn record_with_proof(
    spell: &NormalizedSpell,
    proof: Vec<u8>,
    chain_id: u64,
    charms: [u8; 20],
    spell_vk: [u8; 32],
) -> anyhow::Result<EthereumTx> {
    Ok(EthereumTx {
        chain_id,
        charms,
        anchor: None,
        spell: util::write(spell)?,
        proof,
        spell_vk: Some(spell_vk),
        caller: None,
        salt: None,
        finality: None,
        input_sources: Vec::new(),
    })
}

/// Build a placeholder record and destination hashes from `spell` and `request`.
pub fn plan_placeholder(
    spell: &NormalizedSpell,
    request: &PlaceholderRequest,
) -> anyhow::Result<PlaceholderPlan> {
    let (committed, owners) = committed_placeholder(spell)?;
    let spell_cbor = util::write(&committed)?;
    let anchor = placeholder_anchor(request.caller, request.salt);
    let record = EthereumTx {
        chain_id: request.chain_id,
        charms: request.charms,
        anchor: Some(anchor),
        spell: spell_cbor,
        proof: Vec::new(),
        spell_vk: None,
        caller: Some(request.caller),
        salt: Some(request.salt),
        finality: None,
        input_sources: Vec::new(),
    };
    let tx_id = record.tx_id();
    let mut utxo_ids = Vec::with_capacity(owners.len());
    let mut beamed_outs = BTreeMap::new();
    for (index, _) in owners.iter().enumerate() {
        let utxo_id = UtxoId(tx_id, index as u32);
        let hash = utxo_id_hash_with_nonce(&utxo_id, request.nonce);
        beamed_outs.insert(index.to_string(), hex::encode(hash.0));
        utxo_ids.push(utxo_id.to_string());
    }
    let call = transact_call(&record)?;
    Ok(PlaceholderPlan {
        tx_id: tx_id.to_string(),
        utxo_ids,
        beamed_outs,
        nonce: request.nonce,
        call,
        record,
    })
}

enum RecordKind {
    Placeholder,
    Native,
    Proved,
}

fn record_kind(record: &EthereumTx) -> anyhow::Result<RecordKind> {
    let spell = record.decode()?;
    let ins_empty = spell.tx.ins.as_ref().is_none_or(|ins| ins.is_empty());
    if record.proof.is_empty() && ins_empty {
        Ok(RecordKind::Placeholder)
    } else if record.proof.is_empty() {
        Ok(RecordKind::Native)
    } else {
        Ok(RecordKind::Proved)
    }
}

/// `transact` call for a placeholder, native, or proved `record`.
pub fn transact_call(record: &EthereumTx) -> anyhow::Result<EthCall> {
    let (spell, from, salt, openings) = match record_kind(record)? {
        RecordKind::Placeholder => {
            let (spell, from, salt) = placeholder_sender(record)?;
            let openings = empty_openings(&spell);
            (spell, from, salt, openings)
        }
        RecordKind::Native => native_sender(record)?,
        RecordKind::Proved => proved_sender(record)?,
    };
    let data = transact_calldata_with(&spell, salt, &calldata_proof(record, &spell)?, &openings)?;
    Ok(EthCall {
        from: format!("0x{}", hex::encode(from)),
        to: format!("0x{}", hex::encode(record.charms)),
        data: format!("0x{}", hex::encode(data)),
        value: "0".to_string(),
    })
}

/// `transact`'s `proof` argument: `spellVk || r || s || falconProof` for a v16 proved record,
/// the record proof otherwise.
fn calldata_proof(record: &EthereumTx, spell: &NormalizedSpell) -> anyhow::Result<Vec<u8>> {
    if record.proof.is_empty() || spell.version != CURRENT_VERSION {
        return Ok(record.proof.clone());
    }
    let spell_vk = record
        .spell_vk
        .context("a v16 ethereum record must carry the spell VK it is proven under")?;
    ensure!(
        record.proof.len() == ETH_V16_PROOF_LEN,
        "a v16 ethereum proof is {ETH_V16_PROOF_LEN} bytes, got {}",
        record.proof.len()
    );
    Ok([spell_vk.as_slice(), &record.proof].concat())
}

fn native_sender(
    record: &EthereumTx,
) -> anyhow::Result<(NormalizedSpell, [u8; 20], [u8; 32], Vec<Opening>)> {
    ensure!(
        record.anchor.unwrap_or([0u8; 32]) == [0u8; 32],
        "a native ethereum spell's anchor must be zero"
    );
    ensure!(
        record.caller.is_none() && record.salt.is_none(),
        "a native ethereum record has no caller or salt"
    );
    let spell = record.decode()?;
    native_spell(&spell, &record.input_sources)?;
    ensure_ethereum_output_coins(&spell)?;
    ensure_beam_destinations(&spell)?;
    let input_openings = openings(&spell, &record.input_sources)?;
    let from = one_sender(&spell, &record.input_sources)?;
    Ok((spell, from, [0u8; 32], input_openings))
}

fn placeholder_sender(
    record: &EthereumTx,
) -> anyhow::Result<(NormalizedSpell, [u8; 20], [u8; 32])> {
    let spell = record.extract_and_verify_spell(&[0u8; 32])?;
    let caller = record
        .caller
        .context("ethereum placeholder is missing a caller")?;
    let salt = record
        .salt
        .context("ethereum placeholder is missing a salt")?;
    ensure!(
        record.anchor == Some(placeholder_anchor(caller, salt)),
        "ethereum placeholder anchor does not match the caller and salt"
    );
    Ok((spell, caller, salt))
}

fn proved_sender(
    record: &EthereumTx,
) -> anyhow::Result<(NormalizedSpell, [u8; 20], [u8; 32], Vec<Opening>)> {
    ensure!(
        record.anchor.unwrap_or([0u8; 32]) == [0u8; 32],
        "a proved ethereum spell's anchor must be zero"
    );
    ensure!(
        record.caller.is_none() && record.salt.is_none(),
        "a proved ethereum record has no caller or salt"
    );
    let spell = record.decode()?;
    ensure!(
        spell.tx.ins.as_ref().is_some_and(|ins| !ins.is_empty()),
        "a proved ethereum spell spends an input"
    );
    ensure_ethereum_output_coins(&spell)?;
    ensure_beam_destinations(&spell)?;
    let owner = spell
        .tx
        .coins
        .iter()
        .flatten()
        .find(|coin| coin.dest.as_slice() != [0u8; 20])
        .context("a proved ethereum spell needs an output owner to send it")?;
    let from = owner.dest.as_slice().try_into()?;
    let input_openings = if record.input_sources.is_empty() {
        empty_openings(&spell)
    } else {
        openings(&spell, &record.input_sources)?
    };
    Ok((spell, from, [0u8; 32], input_openings))
}

fn committed_placeholder(
    spell: &NormalizedSpell,
) -> anyhow::Result<(NormalizedSpell, Vec<[u8; 20]>)> {
    // A version-15 empty UTXO keeps the bytes it was committed with.
    // Rewriting the version would change the transaction id.
    ensure!(
        spell.version == V15 || spell.version == CURRENT_VERSION,
        "placeholder spell version must be {V15} or {CURRENT_VERSION}"
    );
    ensure!(
        spell.app_public_inputs.is_empty(),
        "a placeholder has no apps"
    );
    ensure!(
        spell.versioned_apps.is_empty(),
        "a placeholder has no versioned apps"
    );
    ensure!(
        spell.tx.ins.as_ref().is_none_or(|ins| ins.is_empty()),
        "a placeholder has no inputs"
    );
    ensure!(
        spell.tx.refs.as_ref().is_none_or(|refs| refs.is_empty()),
        "a placeholder has no reference inputs"
    );
    ensure!(
        spell
            .tx
            .beamed_outs
            .as_ref()
            .is_none_or(|outs| outs.is_empty()),
        "a placeholder has no beamed outputs"
    );
    ensure!(
        spell
            .tx
            .scrolls
            .as_ref()
            .is_none_or(|scrolls| scrolls.is_empty()),
        "a placeholder has no scroll outputs"
    );
    ensure!(
        !spell.tx.outs.is_empty(),
        "a placeholder needs at least one output"
    );
    ensure!(
        spell.tx.outs.len() <= MAX_OUTPUTS,
        "a placeholder has at most {MAX_OUTPUTS} outputs"
    );
    for (index, charms) in spell.tx.outs.iter().enumerate() {
        ensure!(
            charms.is_empty(),
            "output {index} must carry an empty charm set"
        );
    }
    let coins = spell
        .tx
        .coins
        .as_ref()
        .context("coins must list each output owner in dest")?;
    ensure!(
        coins.len() == spell.tx.outs.len(),
        "coins length ({}) must match outs length ({})",
        coins.len(),
        spell.tx.outs.len()
    );
    let mut owners = Vec::with_capacity(coins.len());
    for (index, coin) in coins.iter().enumerate() {
        ensure!(coin.amount == 0, "coins[{index}].amount must be 0");
        ensure!(
            coin.content.is_none(),
            "coins[{index}].content must be empty"
        );
        ensure!(
            coin.dest.len() == 20,
            "coins[{index}].dest must be a 20-byte address"
        );
        let mut owner = [0u8; 20];
        owner.copy_from_slice(&coin.dest);
        ensure!(
            owner != [0u8; 20],
            "coins[{index}].dest must not be the zero address"
        );
        owners.push(owner);
    }

    let mut committed = spell.clone();
    committed.tx.ins = Some(Vec::new());
    committed.tx.refs = None;
    committed.tx.beamed_outs = None;
    committed.tx.scrolls = None;
    Ok((committed, owners))
}

enum Abi {
    Static(Vec<u8>),
    Dynamic(Vec<u8>),
}

/// ABI encoding of `transact(spell, salt, proof, [])`.
pub fn transact_calldata(
    spell: &NormalizedSpell,
    salt: [u8; 32],
    proof: &[u8],
) -> anyhow::Result<Vec<u8>> {
    transact_calldata_with(spell, salt, proof, &empty_openings(spell))
}

fn transact_calldata_with(
    spell: &NormalizedSpell,
    salt: [u8; 32],
    proof: &[u8],
    openings: &[Opening],
) -> anyhow::Result<Vec<u8>> {
    let mut data = selector(TRANSACT_SIGNATURE).to_vec();
    data.extend(tuple(vec![
        encode_spell(spell, openings)?,
        Abi::Static(salt.to_vec()),
        Abi::Dynamic(encode_bytes(proof)),
        array(Vec::new()),
    ]));
    Ok(data)
}

fn empty_openings(spell: &NormalizedSpell) -> Vec<Opening> {
    let count = spell.tx.ins.as_ref().map(|ins| ins.len()).unwrap_or(0);
    vec![
        Opening {
            charms: NormalizedCharms::new(),
            pins: BTreeMap::new(),
        };
        count
    ]
}

fn encode_spell(spell: &NormalizedSpell, openings: &[Opening]) -> anyhow::Result<Abi> {
    let tx = &spell.tx;
    let apps: Vec<&App> = spell.app_public_inputs.keys().collect();
    let app_heads = apps
        .iter()
        .map(|app| {
            words(&[
                word(u64::from(u32::from(app.tag))),
                app.identity.0,
                app.vk.0,
            ])
        })
        .collect();
    let public_inputs = spell
        .app_public_inputs
        .values()
        .map(|input| Abi::Dynamic(encode_bytes(&input.bytes())))
        .collect();
    let pins = spell
        .versioned_apps
        .iter()
        .map(|(vk, pin)| words(&[vk.0, word(pin.version.into()), pin.wasm_hash.0]))
        .collect();
    let ins = tx
        .ins
        .iter()
        .flatten()
        .zip(openings)
        .map(|(utxo, opening)| {
            let pins = opening
                .pins
                .iter()
                .map(|(vk, pin)| words(&[vk.0, word(u64::from(pin.version)), pin.wasm_hash.0]))
                .collect();
            let encoded = vec![
                utxo_ref(utxo),
                encode_charms(&apps, &opening.charms)?,
                array(pins),
            ];
            Ok(Abi::Dynamic(tuple(encoded)))
        })
        .collect::<anyhow::Result<_>>()?;
    let refs = tx.refs.iter().flatten().map(utxo_ref).collect();
    let outs = tx
        .outs
        .iter()
        .zip(tx.coins.iter().flatten())
        .map(|(charms, coin)| {
            let owner = coin.dest.as_slice().try_into()?;
            let output = vec![
                Abi::Static(address_word(owner).to_vec()),
                encode_charms(&apps, charms)?,
            ];
            Ok(Abi::Dynamic(tuple(output)))
        })
        .collect::<anyhow::Result<_>>()?;
    let beamed_outs = tx
        .beamed_outs
        .iter()
        .flatten()
        .map(|(index, dest_hash)| words(&[word((*index).into()), dest_hash.0]))
        .collect();
    let scrolls = tx
        .scrolls
        .iter()
        .flatten()
        .map(|index| words(&[word((*index).into())]))
        .collect();
    Ok(Abi::Dynamic(tuple(vec![
        words(&[word(spell.version.into())]),
        array(app_heads),
        array(public_inputs),
        array(pins),
        array(ins),
        array(refs),
        array(outs),
        array(beamed_outs),
        array(scrolls),
    ])))
}

fn encode_charms(apps: &[&App], charms: &NormalizedCharms) -> anyhow::Result<Abi> {
    let charms = charms
        .iter()
        .map(|(&index, data)| {
            let app = apps
                .get(index as usize)
                .with_context(|| format!("charm app index {index} has no app"))?;
            let (amount, bytes) = match app.tag {
                TOKEN => (
                    data.value::<u64>().context("a token charm must be a u64")?,
                    Vec::new(),
                ),
                _ => (0, data.bytes()),
            };
            let charm = vec![
                words(&[word(index.into()), word(amount)]),
                Abi::Dynamic(encode_bytes(&bytes)),
            ];
            Ok(Abi::Dynamic(tuple(charm)))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(array(charms))
}

/// `UtxoRef.txId` is in keccak byte order, the reverse of `TxId`.
fn utxo_ref(utxo: &UtxoId) -> Abi {
    let mut tx_id = utxo.0.0;
    tx_id.reverse();
    words(&[tx_id, word(utxo.1.into())])
}

fn tuple(fields: Vec<Abi>) -> Vec<u8> {
    let heads: usize = fields
        .iter()
        .map(|field| match field {
            Abi::Static(bytes) => bytes.len(),
            Abi::Dynamic(_) => 32,
        })
        .sum();
    let mut head = Vec::with_capacity(heads);
    let mut tail = Vec::new();
    for field in fields {
        match field {
            Abi::Static(bytes) => head.extend(bytes),
            Abi::Dynamic(bytes) => {
                head.extend(word((heads + tail.len()) as u64));
                tail.extend(bytes);
            }
        }
    }
    head.extend(tail);
    head
}

fn array(items: Vec<Abi>) -> Abi {
    let mut encoded = word(items.len() as u64).to_vec();
    encoded.extend(tuple(items));
    Abi::Dynamic(encoded)
}

fn words(words: &[[u8; 32]]) -> Abi {
    Abi::Static(words.concat())
}

fn encode_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut encoded = word(bytes.len() as u64).to_vec();
    encoded.extend(bytes);
    let pad = (32 - (bytes.len() % 32)) % 32;
    encoded.extend(std::iter::repeat_n(0, pad));
    encoded
}

fn selector(signature: &str) -> [u8; 4] {
    let digest = Keccak256::digest(signature.as_bytes());
    digest[..4].try_into().expect("keccak prefix")
}

fn word(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&value.to_be_bytes());
    out
}

fn address_word(addr: [u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(&addr);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitcoin_tx::BitcoinTx;
    #[cfg(feature = "app-runner")]
    use crate::finality::FinalityVkeys;
    use crate::tx::{Chain, EnchantedTx, Tx, test_falcon};
    #[cfg(feature = "app-runner")]
    use crate::{BeamSource, SpellProverInput, is_correct_with_pins, is_correct_with_trusted_pins};
    use crate::{NormalizedCharms, V14};
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
    use charms_data::{B32, Data, NFT, NativeOutput, UtxoId, VersionedApp};
    use std::str::FromStr;

    const CBOR: &str = "a36776657273696f6e10627478a363696e7380646f75747381a065636f696e7381a266616d6f756e74006464657374940102030405060708090a0b0c0d0e0f1011121314716170705f7075626c69635f696e70757473a0";
    const TX_ID: &str = "8cb5ef4b8fd977bd570fbe98db1eaed4f1bb223086ab3e8d0b1b6e892abe2b5d";
    const BEAM: &str = "07703e3d628141aaae43f70cafe8eaa764b9da77b076817be1c847e472665718";
    const BEAM_NONCE_1: &str = "c203c462cba325170ab8eb66e6b350d3a84bb4acf1545f680f471fa4278de2d7";
    const CALL: &str = "0x27485a9300000000000000000000000000000000000000000000000000000000000000800000000000000000000000000000000000000000000000000000000000000007000000000000000000000000000000000000000000000000000000000000032000000000000000000000000000000000000000000000000000000000000003400000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000012000000000000000000000000000000000000000000000000000000000000001400000000000000000000000000000000000000000000000000000000000000160000000000000000000000000000000000000000000000000000000000000018000000000000000000000000000000000000000000000000000000000000001a000000000000000000000000000000000000000000000000000000000000001c00000000000000000000000000000000000000000000000000000000000000260000000000000000000000000000000000000000000000000000000000000028000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000102030405060708090a0b0c0d0e0f1011121314000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    /// [`is_correct_with_pins`] with the test key attested as `V16_FALCON_PUBKEY` for spell VK
    /// `[0; 32]`.
    #[cfg(feature = "app-runner")]
    fn check_with_pins(
        spell: &NormalizedSpell,
        prev_txs: &[Tx],
        beamed: &BTreeMap<usize, BeamSource>,
        pins: &VerificationPins,
    ) -> anyhow::Result<bool> {
        let input = SpellProverInput {
            self_spell_vk: [0; 32],
            prev_txs: prev_txs.to_vec(),
            spell: spell.clone(),
            tx_ins_beamed_source_utxos: beamed.clone(),
            app_input: None,
            v16_pubkey_attestation: Some(test_falcon::v16_key_attestation(&[0; 32])),
            scroll_attestations: None,
            scroll_chain: None,
        };
        is_correct_with_pins(&input, pins)
    }

    #[cfg(feature = "app-runner")]
    fn check(
        spell: &NormalizedSpell,
        prev_txs: &[Tx],
        beamed: &BTreeMap<usize, BeamSource>,
    ) -> anyhow::Result<bool> {
        check_with_pins(spell, prev_txs, beamed, &test_falcon::attesting_pins())
    }

    fn request(nonce: Option<u64>) -> PlaceholderRequest {
        let mut salt = [0u8; 32];
        salt[31] = 7;
        PlaceholderRequest {
            chain_id: 1,
            charms: [0x33; 20],
            caller: [0x11; 20],
            salt,
            nonce,
        }
    }

    fn spell(outs: u32) -> NormalizedSpell {
        let mut coins = String::new();
        let mut outputs = String::new();
        for index in 0..outs {
            outputs.push_str("    - {}\n");
            let dest = if index == 0 {
                "0102030405060708090a0b0c0d0e0f1011121314"
            } else {
                "2222222222222222222222222222222222222222"
            };
            coins.push_str(&format!("    - amount: 0\n      dest: \"{dest}\"\n"));
        }
        let yaml = format!(
            "version: 16\ntx:\n  outs:\n{outputs}  coins:\n{coins}app_public_inputs: {{}}\n"
        );
        serde_yaml::from_str(&yaml).unwrap()
    }

    #[test]
    fn the_printed_record_encodes_transact() {
        let plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        let spell = plan.record.decode().unwrap();
        assert!(spell.tx.beamed_outs.is_none());
        let json = serde_json::to_string(&Tx::Ethereum(plan.record)).unwrap();
        let Tx::Ethereum(parsed) = serde_json::from_str::<Tx>(&json).unwrap() else {
            panic!("ethereum record");
        };
        let call = transact_call(&parsed).unwrap();
        assert_eq!(call.data, CALL);
        assert_eq!(call.from, "0x1111111111111111111111111111111111111111");
        assert_eq!(call.to, "0x3333333333333333333333333333333333333333");
        assert_eq!(call.value, "0");
        assert!(!call.data.contains(BEAM));
    }

    #[test]
    fn a_record_without_its_caller_is_not_signable() {
        let mut plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        plan.record.caller = None;
        let err = transact_call(&plan.record).unwrap_err();
        assert_eq!(err.to_string(), "ethereum placeholder is missing a caller");
    }

    #[test]
    fn a_record_without_its_salt_is_not_signable() {
        let mut plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        plan.record.salt = None;
        let err = transact_call(&plan.record).unwrap_err();
        assert_eq!(err.to_string(), "ethereum placeholder is missing a salt");
    }

    #[test]
    fn a_changed_caller_does_not_encode_transact() {
        let mut plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        plan.record.caller = Some([0x22; 20]);
        let err = transact_call(&plan.record).unwrap_err();
        assert_eq!(
            err.to_string(),
            "ethereum placeholder anchor does not match the caller and salt"
        );
    }

    #[test]
    fn a_changed_salt_does_not_encode_transact() {
        let mut plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        let mut salt = plan.record.salt.unwrap();
        salt[31] = salt[31].wrapping_add(1);
        plan.record.salt = Some(salt);
        let err = transact_call(&plan.record).unwrap_err();
        assert_eq!(
            err.to_string(),
            "ethereum placeholder anchor does not match the caller and salt"
        );
    }

    #[test]
    fn placeholder_names_the_beam_target() {
        let plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        assert_eq!(hex::encode(&plan.record.spell), CBOR);
        assert_eq!(plan.tx_id, TX_ID);
        assert_eq!(plan.utxo_ids, vec![format!("{TX_ID}:0")]);
        assert_eq!(plan.beamed_outs["0"], BEAM);
        assert_eq!(plan.call.data, CALL);
        assert_eq!(plan.call.from, "0x1111111111111111111111111111111111111111");
        assert_eq!(plan.call.to, "0x3333333333333333333333333333333333333333");
        assert_eq!(plan.call.value, "0");
        assert_eq!(plan.record.caller, Some(request(None).caller));
        assert_eq!(plan.record.salt, Some(request(None).salt));
        assert_eq!(
            plan.record.anchor,
            Some(placeholder_anchor(request(None).caller, request(None).salt))
        );
        assert!(plan.record.proof.is_empty());
        assert!(!plan.record.proven_final());

        let tx = Tx::Ethereum(plan.record.clone());
        assert_eq!(tx.tx_id().to_string(), TX_ID);
        let parsed = from_envelope_hex(&tx.hex()).unwrap().unwrap();
        assert_eq!(parsed, plan.record);
        assert_eq!(transact_call(&parsed).unwrap().data, CALL);
        assert_eq!(
            UtxoId::from_str(&plan.utxo_ids[0]).unwrap().to_string(),
            format!("{TX_ID}:0")
        );
        assert_eq!(Chain::from_str("ethereum").unwrap(), Chain::Ethereum);
    }

    #[test]
    fn the_saved_call_names_its_caller() {
        let plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        let mut other = request(None);
        other.caller = [0x22; 20];
        let other_plan = plan_placeholder(&spell(1), &other).unwrap();
        assert_eq!(plan.call.from, "0x1111111111111111111111111111111111111111");
        assert_eq!(
            other_plan.call.from,
            "0x2222222222222222222222222222222222222222"
        );
        assert_ne!(plan.tx_id, other_plan.tx_id);
        assert_ne!(plan.beamed_outs["0"], other_plan.beamed_outs["0"]);
        assert_eq!(plan.call.data, other_plan.call.data);
    }

    #[test]
    fn nonce_changes_only_the_beam_hash() {
        let plan = plan_placeholder(&spell(1), &request(Some(1))).unwrap();
        assert_eq!(plan.tx_id, TX_ID);
        assert_eq!(plan.beamed_outs["0"], BEAM_NONCE_1);
        assert_ne!(plan.beamed_outs["0"], BEAM);
    }

    #[test]
    fn two_empty_outputs_keep_their_indexes() {
        let plan = plan_placeholder(&spell(2), &request(None)).unwrap();
        assert_eq!(
            plan.tx_id,
            "4736b5c20eb90bbfb63815d4864551dcc71c7988983aabc244c498eddda6cce7"
        );
        assert_eq!(
            plan.beamed_outs["0"],
            "872a4fefe34ec766f5d02b94fbc95c52f7eae8130f40f549408c644e40bf46f3"
        );
        assert_eq!(
            plan.beamed_outs["1"],
            "e014ac9cae206f740ed6ef90179b42d5e399b7227b646d90099fe6738b2ddd73"
        );
        assert_eq!(
            plan.utxo_ids[1],
            "4736b5c20eb90bbfb63815d4864551dcc71c7988983aabc244c498eddda6cce7:1"
        );
        assert_eq!(
            hex::encode(&plan.record.spell),
            "a36776657273696f6e10627478a363696e7380646f75747382a0a065636f696e7382a266616d6f756e74006464657374940102030405060708090a0b0c0d0e0f1011121314a266616d6f756e740064646573749418221822182218221822182218221822182218221822182218221822182218221822182218221822716170705f7075626c69635f696e70757473a0"
        );
    }

    #[test]
    fn a_charm_on_the_output_is_not_a_placeholder() {
        let yaml = r#"
version: 16
tx:
  outs:
    - 0: 1
  coins:
    - amount: 0
      dest: "0102030405060708090a0b0c0d0e0f1011121314"
app_public_inputs: {}
"#;
        let spell: NormalizedSpell = serde_yaml::from_str(yaml).unwrap();
        let err = plan_placeholder(&spell, &request(None)).unwrap_err();
        assert_eq!(err.to_string(), "output 0 must carry an empty charm set");
    }

    #[test]
    fn a_charm_envelope_is_not_accepted() {
        let yaml = r#"
version: 16
tx:
  ins:
    - 8cb5ef4b8fd977bd570fbe98db1eaed4f1bb223086ab3e8d0b1b6e892abe2b5d:0
  outs:
    - 0: 1
  coins:
    - amount: 0
      dest: "0102030405060708090a0b0c0d0e0f1011121314"
app_public_inputs: {}
"#;
        let carried: NormalizedSpell = serde_yaml::from_str(yaml).unwrap();
        let record = EthereumTx {
            chain_id: 1,
            charms: [0x33; 20],
            anchor: Some([7u8; 32]),
            spell: util::write(&carried).unwrap(),
            proof: Vec::new(),
            spell_vk: None,
            caller: None,
            salt: None,
            finality: None,
            input_sources: Vec::new(),
        };
        let err = record.extract_and_verify_spell(&[0u8; 32]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "a native ethereum spell's anchor must be zero"
        );

        let mut charm_only = spell(1);
        charm_only.tx.outs[0].insert(0, charms_data::Data::from(&1u64));
        charm_only.tx.ins = Some(Vec::new());
        let record = EthereumTx {
            chain_id: 1,
            charms: [0x33; 20],
            anchor: Some([7u8; 32]),
            spell: util::write(&charm_only).unwrap(),
            proof: Vec::new(),
            spell_vk: None,
            caller: None,
            salt: None,
            finality: None,
            input_sources: Vec::new(),
        };
        let err = record.extract_and_verify_spell(&[0u8; 32]).unwrap_err();
        assert_eq!(err.to_string(), "output 0 must carry an empty charm set");
    }

    #[test]
    fn a_placeholder_envelope_must_be_canonical() {
        let plan = plan_placeholder(&spell(1), &request(None)).unwrap();
        plan.record.extract_and_verify_spell(&[0u8; 32]).unwrap();

        let mut proved = plan.record.clone();
        proved.proof = vec![1];
        let err = proved.extract_and_verify_spell(&[0u8; 32]).unwrap_err();
        assert_eq!(err.to_string(), "ethereum placeholder proof must be empty");

        let mut unanchored = plan.record.clone();
        unanchored.anchor = None;
        let err = unanchored.extract_and_verify_spell(&[0u8; 32]).unwrap_err();
        assert_eq!(err.to_string(), "ethereum placeholder is missing an anchor");

        let mut loose = spell(1);
        loose.tx.refs = Some(Vec::new());
        let mut record = plan.record.clone();
        record.spell = util::write(&loose).unwrap();
        let err = record.extract_and_verify_spell(&[0u8; 32]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "ethereum spell CBOR is not the committed placeholder"
        );
    }

    #[test]
    fn sixty_four_outputs_are_the_contract_limit() {
        plan_placeholder(&spell(64), &request(None)).unwrap();
        let err = plan_placeholder(&spell(65), &request(None)).unwrap_err();
        assert_eq!(err.to_string(), "a placeholder has at most 64 outputs");
    }

    #[test]
    fn a_zero_owner_is_not_a_placeholder() {
        let yaml = r#"
version: 16
tx:
  outs:
    - {}
  coins:
    - amount: 0
      dest: "0000000000000000000000000000000000000000"
app_public_inputs: {}
"#;
        let spell: NormalizedSpell = serde_yaml::from_str(yaml).unwrap();
        let err = plan_placeholder(&spell, &request(None)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "coins[0].dest must not be the zero address"
        );
    }

    fn claim_of(source: &EthereumTx, amount: u64, dest: Vec<u8>) -> NormalizedSpell {
        let mut claim = NormalizedSpell::default();
        claim.tx.ins = Some(vec![UtxoId(source.tx_id(), 0)]);
        claim.tx.outs = vec![NormalizedCharms::new()];
        claim.tx.coins = Some(vec![NativeOutput {
            amount,
            dest,
            content: None,
        }]);
        claim
    }

    fn token_claim(source: &EthereumTx) -> NormalizedSpell {
        let mut claim = claim_of(source, 0, vec![0x44; 20]);
        let token = App {
            tag: TOKEN,
            identity: B32([1; 32]),
            vk: B32([2; 32]),
        };
        claim.app_public_inputs.insert(token, Data::empty());
        claim.tx.outs[0].insert(0, Data::from(&1000u64));
        claim
    }

    #[test]
    fn a_proved_claim_encodes_transact_with_a_zero_salt() {
        let source = plan_placeholder(&spell(1), &request(None)).unwrap().record;
        let proof: Vec<u8> = (0..ETH_V16_PROOF_LEN).map(|i| i as u8).collect();
        let claim = token_claim(&source);
        let record = record_with_proof(&claim, proof.clone(), 1, [0x33; 20], [0x77; 32]).unwrap();
        let call = transact_call(&record).unwrap();
        let data = hex::decode(&call.data[2..]).unwrap();
        assert_eq!(hex::encode(&data[..4]), "27485a93");
        assert_eq!(data[36..68], [0u8; 32]);
        let packed = [[0x77; 32].as_slice(), &proof].concat();
        assert_eq!(packed.len(), 1376);
        assert!(
            call.data
                .contains(&format!("{:064x}{}", 1376, hex::encode(&packed)))
        );
        assert!(call.data.contains(&hex::encode(source.eth_tx_id())));
        assert_eq!(call.from, "0x4444444444444444444444444444444444444444");
        assert_eq!(call.to, "0x3333333333333333333333333333333333333333");
        assert_eq!(call.value, "0");

        let placeholder = plan_placeholder(&spell(1), &request(None)).unwrap().record;
        assert_eq!(transact_call(&placeholder).unwrap().data, CALL);
    }

    fn rich_claim() -> NormalizedSpell {
        let nft = App {
            tag: NFT,
            identity: B32([0x10; 32]),
            vk: B32([0x20; 32]),
        };
        let token = App {
            tag: TOKEN,
            identity: B32([0x30; 32]),
            vk: B32([0x40; 32]),
        };
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(TxId([0x51; 32]), 2)]);
        spell.tx.refs = Some(vec![UtxoId(TxId([0x61; 32]), 4)]);
        spell
            .app_public_inputs
            .insert(nft.clone(), Data::from(&7u64));
        spell.app_public_inputs.insert(token, Data::empty());
        spell.versioned_apps.insert(
            nft.vk,
            VersionedApp {
                version: 3,
                wasm_hash: B32([0x70; 32]),
            },
        );
        let mut both = NormalizedCharms::new();
        both.insert(0, Data::from(&9u64));
        both.insert(1, Data::from(&1000u64));
        let mut token_only = NormalizedCharms::new();
        token_only.insert(1, Data::from(&5u64));
        spell.tx.outs = vec![both, token_only, NormalizedCharms::new()];
        spell.tx.coins = Some(vec![
            NativeOutput {
                amount: 0,
                dest: vec![0x11; 20],
                content: None,
            },
            NativeOutput {
                amount: 0,
                dest: vec![0x22; 20],
                content: None,
            },
            NativeOutput {
                amount: 0,
                dest: vec![0; 20],
                content: None,
            },
        ]);
        spell.tx.beamed_outs = Some(BTreeMap::from([(2, B32([0x80; 32]))]));
        spell
    }

    #[test]
    fn a_rich_proved_call_matches_the_guest_spell() {
        let spell = rich_claim();
        let data = transact_calldata(&spell, [0u8; 32], &[0xab, 0xcd]).unwrap();
        let cbor = util::write(&spell).unwrap();
        assert_eq!(
            format!("0x{}", hex::encode(data)),
            include_str!("../../ethereum/test/vectors/proved-claim-call.hex").trim()
        );
        assert_eq!(
            format!("0x{}", hex::encode(cbor)),
            include_str!("../../ethereum/test/vectors/proved-claim-cbor.hex").trim()
        );
    }

    #[test]
    fn a_proved_claim_the_contract_would_reject_is_not_encoded() {
        let source = plan_placeholder(&spell(1), &request(None)).unwrap().record;
        let claim = token_claim(&source);
        let mut record =
            record_with_proof(&claim, vec![1; ETH_V16_PROOF_LEN], 1, [0x33; 20], [0; 32]).unwrap();
        record.anchor = Some([0u8; 32]);
        transact_call(&record).expect("a zero anchor is the contract's anchor");

        record.anchor = Some([7u8; 32]);
        let err = transact_call(&record).unwrap_err();
        assert_eq!(
            err.to_string(),
            "a proved ethereum spell's anchor must be zero"
        );

        record.anchor = None;
        record.proof = Vec::new();
        let err = transact_call(&record).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<NativeFailure>(),
            Some(NativeFailure::MissingSource { index: 0 })
        ));

        let mut beamed = claim.clone();
        beamed.tx.beamed_outs = Some(BTreeMap::from([(0, B32([5; 32]))]));
        let record =
            record_with_proof(&beamed, vec![1; ETH_V16_PROOF_LEN], 1, [0x33; 20], [0; 32]).unwrap();
        let err = transact_call(&record).unwrap_err();
        assert_eq!(
            err.to_string(),
            "coins[0].dest must be the zero address exactly when output 0 is beamed"
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn deploy_fixture_placeholder_has_the_contract_id() {
        let caller = [0x11; 20];
        let reference = [0x22; 20];
        let next = [0x33; 20];
        let charms: [u8; 20] = hex::decode("7269cc778b9b90eee6717b3d3050e372e399d8e7")
            .unwrap()
            .try_into()
            .unwrap();
        let mut salt = [0u8; 32];
        salt[31] = 1;
        let carried = NormalizedSpell {
            version: 16,
            tx: crate::NormalizedTransaction {
                outs: vec![NormalizedCharms::new(), NormalizedCharms::new()],
                coins: Some(vec![
                    NativeOutput {
                        amount: 0,
                        dest: caller.to_vec(),
                        content: None,
                    },
                    NativeOutput {
                        amount: 0,
                        dest: reference.to_vec(),
                        content: None,
                    },
                ]),
                ..Default::default()
            },
            ..Default::default()
        };
        let plan = plan_placeholder(
            &carried,
            &PlaceholderRequest {
                chain_id: 31_337,
                charms,
                caller,
                salt,
                nonce: None,
            },
        )
        .unwrap();
        assert_eq!(
            plan.tx_id,
            "97c2b57e3d80acbe4b1d574557e61dc8737d890a029674075a98f7a892054f7c"
        );

        let tx_id = plan.record.tx_id();
        let claim = NormalizedSpell {
            version: 16,
            tx: crate::NormalizedTransaction {
                ins: Some(vec![UtxoId(tx_id, 0)]),
                refs: Some(vec![UtxoId(tx_id, 1)]),
                outs: vec![NormalizedCharms::new()],
                coins: Some(vec![NativeOutput {
                    amount: 0,
                    dest: next.to_vec(),
                    content: None,
                }]),
                ..Default::default()
            },
            ..Default::default()
        };
        let prev_txs = vec![Tx::Ethereum(plan.record)];
        assert!(check(&claim, &prev_txs, &BTreeMap::new()).expect("host accepts the deploy claim"));
        let expected =
            hex::decode(include_str!("../../ethereum/test/vectors/v16-deploy-claim.hex").trim())
                .unwrap();
        assert_eq!(charms_data::util::write(&claim).unwrap(), expected);
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_v15_placeholder_still_extracts_and_can_be_spent() {
        let mut carried = spell(1);
        carried.version = V15;
        let plan = plan_placeholder(&carried, &request(None)).unwrap();
        let bytes = plan.record.spell.clone();
        let tx_id = plan.record.tx_id();
        let extracted = plan
            .record
            .extract_and_verify_spell(&[0; 32])
            .expect("v15 placeholder");
        assert_eq!(extracted.version, V15);
        assert_eq!(util::write(&extracted).unwrap(), bytes);
        assert_eq!(plan.record.spell, bytes);
        assert_eq!(plan.record.tx_id(), tx_id);

        let mut rewritten = extracted.clone();
        rewritten.version = CURRENT_VERSION;
        let mut rewritten_record = plan.record.clone();
        rewritten_record.spell = util::write(&rewritten).unwrap();
        assert_ne!(rewritten_record.spell, bytes);
        assert_ne!(rewritten_record.tx_id(), tx_id);

        let mut claim = NormalizedSpell::default();
        claim.tx.ins = Some(vec![UtxoId(tx_id, 0)]);
        claim.tx.outs = vec![NormalizedCharms::new()];
        claim.tx.coins = Some(vec![NativeOutput {
            amount: 0,
            dest: vec![1; 20],
            content: None,
        }]);
        assert_eq!(claim.version, CURRENT_VERSION);
        let ok = check(&claim, &vec![Tx::Ethereum(plan.record)], &BTreeMap::new())
            .expect("v16 spell spends the v15 placeholder");
        assert!(ok);
    }

    #[test]
    fn a_version_14_placeholder_is_rejected() {
        let mut carried = spell(1);
        carried.version = V14;
        let err = plan_placeholder(&carried, &request(None)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "placeholder spell version must be 15 or 16"
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_nonzero_amount_is_rejected_for_an_ethereum_spell() {
        let source = plan_placeholder(&spell(1), &request(None)).unwrap().record;
        let claim = claim_of(&source, 1, vec![1; 20]);
        let err = check(&claim, &vec![Tx::Ethereum(source)], &BTreeMap::new()).unwrap_err();
        assert_eq!(err.to_string(), "coins[0].amount must be 0");
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_short_destination_is_rejected_for_an_ethereum_spell() {
        let source = plan_placeholder(&spell(1), &request(None)).unwrap().record;
        let claim = claim_of(&source, 0, vec![1; 19]);
        let err = check(&claim, &vec![Tx::Ethereum(source)], &BTreeMap::new()).unwrap_err();
        assert_eq!(err.to_string(), "coins[0].dest must be a 20-byte address");
    }

    fn proved_spell() -> NormalizedSpell {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(charms_data::TxId([9; 32]), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 0,
            dest: vec![1; 20],
            content: None,
        }]);
        spell
    }

    /// Stand-in `r || s`, then the test-key Falcon proof under spell VK `[0; 32]`.
    fn v16_proof(spell: &NormalizedSpell) -> Vec<u8> {
        [
            vec![0x5a; 64],
            test_falcon::prove(&[0; 32], tx::Chain::Ethereum, spell),
        ]
        .concat()
    }

    fn proved_record(spell: &NormalizedSpell, proof: Vec<u8>) -> EthereumTx {
        EthereumTx {
            chain_id: 1,
            charms: [0x33; 20],
            anchor: None,
            spell: util::write(spell).unwrap(),
            proof,
            spell_vk: Some([0; 32]),
            caller: None,
            salt: None,
            finality: None,
            input_sources: Vec::new(),
        }
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_valid_ethereum_proof_is_accepted() {
        let spell = proved_spell();
        let record = proved_record(&spell, v16_proof(&spell));
        let verified = record
            .extract_and_verify_spell_with_pins(&[0; 32], &test_falcon::pins())
            .expect("valid proof");
        assert_eq!(verified, spell);

        let mut claim = NormalizedSpell::default();
        claim.tx.ins = Some(vec![UtxoId(record.tx_id(), 0)]);
        claim.tx.coins = Some(Vec::new());
        let ok = check(&claim, &vec![Tx::Ethereum(record)], &BTreeMap::new())
            .expect("claim checks the source proof");
        assert_eq!(ok, true);
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn trusted_pins_verify_a_proved_record_without_an_attestation() {
        let spell = proved_spell();
        let record = proved_record(&spell, v16_proof(&spell));
        let mut claim = NormalizedSpell::default();
        claim.tx.ins = Some(vec![UtxoId(record.tx_id(), 0)]);
        claim.tx.coins = Some(Vec::new());
        let input = SpellProverInput {
            self_spell_vk: [0; 32],
            prev_txs: vec![Tx::Ethereum(record)],
            spell: claim,
            tx_ins_beamed_source_utxos: BTreeMap::new(),
            app_input: None,
            v16_pubkey_attestation: None,
            scroll_attestations: None,
            scroll_chain: None,
        };
        let pins = test_falcon::pins();

        assert!(is_correct_with_trusted_pins(&input, &pins).unwrap());
        let err = is_correct_with_pins(&input, &pins).unwrap_err();
        assert_eq!(err.to_string(), "missing V16_FALCON_PUBKEY attestation");
        let err = is_correct_with_trusted_pins(&input, &VerificationPins::default()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "no v16 Falcon public key is pinned or attested"
        );
    }

    #[test]
    fn a_proved_record_copies_the_host_and_verifies() {
        let source_spell = proved_spell();
        let source = proved_record(&source_spell, v16_proof(&source_spell));
        let mut claim = proved_spell();
        claim.tx.ins = Some(vec![UtxoId(source.tx_id(), 0)]);
        let (chain_id, charms) = hosting_chain(&claim, &[Tx::Ethereum(source.clone())]).unwrap();
        assert_eq!((chain_id, charms), (source.chain_id, source.charms));
        let record =
            record_with_proof(&claim, v16_proof(&claim), chain_id, charms, [0; 32]).unwrap();
        let verified = record
            .extract_and_verify_spell_with_pins(&[0; 32], &test_falcon::pins())
            .expect("proof of the committed spell");
        assert_eq!(verified, claim);
        assert!(is_placeholder(&spell(1)));
        assert!(!is_placeholder(&claim));
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_bad_ethereum_proof_is_rejected() {
        let spell = proved_spell();
        let proof = v16_proof(&spell);
        let mut other = spell.clone();
        other.tx.coins.as_mut().unwrap()[0].dest[0] ^= 1;
        let record = proved_record(&other, proof);
        let err = record
            .extract_and_verify_spell_with_pins(&[0; 32], &test_falcon::pins())
            .expect_err("bad proof");
        assert_eq!(err.to_string(), "could not verify v16 spell proof");

        let mut claim = NormalizedSpell::default();
        claim.tx.ins = Some(vec![UtxoId(record.tx_id(), 0)]);
        claim.tx.coins = Some(Vec::new());
        let err = check(&claim, &vec![Tx::Ethereum(record)], &BTreeMap::new())
            .expect_err("claim rejects the source proof");
        assert_eq!(err.to_string(), "could not verify v16 spell proof");
    }

    #[cfg(feature = "app-runner")]
    fn claim_spending(records: &[EthereumTx]) -> NormalizedSpell {
        let mut claim = NormalizedSpell::default();
        claim.tx.ins = Some(
            records
                .iter()
                .map(|record| UtxoId(record.tx_id(), 0))
                .collect(),
        );
        claim.tx.coins = Some(Vec::new());
        claim
    }

    #[cfg(feature = "app-runner")]
    fn check_claim(records: Vec<EthereumTx>) -> anyhow::Result<bool> {
        let claim = claim_spending(&records);
        let prev_txs: Vec<Tx> = records.into_iter().map(Tx::Ethereum).collect();
        check(&claim, &prev_txs, &BTreeMap::new())
    }

    #[test]
    fn a_v16_record_is_proven_under_its_own_spell_vk() {
        let spell = proved_spell();
        let pins = test_falcon::pins();
        let mut record = proved_record(&spell, v16_proof(&spell));
        record.proof[..64].fill(0xee);
        assert_eq!(
            record
                .extract_and_verify_spell_with_pins(&[0; 32], &pins)
                .unwrap(),
            spell,
            "r || s is checked on chain, not by the client"
        );

        let reject = |record: &EthereumTx| {
            record
                .extract_and_verify_spell_with_pins(&[0; 32], &pins)
                .unwrap_err();
            record
                .virtual_spell_with_pins(&[0; 32], &NormalizedSpell::default(), &pins)
                .unwrap_err();
        };
        let mut missing = record.clone();
        missing.spell_vk = None;
        reject(&missing);
        let mut other_vk = record.clone();
        other_vk.spell_vk = Some([1; 32]);
        reject(&other_vk);
        let mut short = record.clone();
        short.proof.pop();
        reject(&short);
        let mut forged = record.clone();
        forged.proof[64] ^= 1;
        reject(&forged);

        let unpinned = VerificationPins::default();
        record
            .extract_and_verify_spell_with_pins(&[0; 32], &unpinned)
            .expect_err("no V16_FALCON_PUBKEY pinned");
        let mut unproved = record.clone();
        unproved.spell_vk = None;
        assert!(
            transact_call(&unproved).is_err(),
            "the calldata needs the spell VK"
        );
    }

    #[test]
    fn v16_domains_are_the_keccak_of_their_tags() {
        let keccak = |tag: &[u8]| <[u8; 32]>::from(Keccak256::digest(tag));
        assert_eq!(
            ETH_VERIFIER_DOMAIN,
            keccak(b"charms/ethereum/eth-verifier/v16")
        );
        assert_eq!(METADATA_V16_DOMAIN, keccak(b"charms/ethereum/metadata/v16"));
    }

    fn padded(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out.resize(bytes.len().div_ceil(32) * 32, 0);
        out
    }

    #[test]
    fn eth_verifier_digest_is_the_abi_encoded_tuple() {
        let public_values = [0xa1u8; 33];
        let falcon_proof = [0xb2u8; FALCON_1024_SIG_LEN];
        let encoded = [
            ETH_VERIFIER_DOMAIN.to_vec(),
            word(5).to_vec(),
            address_word([0x33; 20]).to_vec(),
            word(5 * 32).to_vec(),
            Keccak256::digest(falcon_proof).to_vec(),
            word(33).to_vec(),
            padded(&public_values),
        ]
        .concat();
        assert_eq!(
            eth_verifier_digest(5, &[0x33; 20], &public_values, &falcon_proof),
            <[u8; 32]>::from(Keccak256::digest(&encoded))
        );
    }

    #[test]
    fn metadata_v16_digest_is_the_abi_encoded_tuple() {
        let version = V16_METADATA_VERSION_BIT | 9;
        let encoded = [
            METADATA_V16_DOMAIN.to_vec(),
            word(5).to_vec(),
            address_word([0x33; 20]).to_vec(),
            [0x44; 32].to_vec(),
            word(version).to_vec(),
            [0x55; 32].to_vec(),
        ]
        .concat();
        assert_eq!(
            metadata_v16_digest(5, &[0x33; 20], &[0x44; 32], version, &[0x55; 32]),
            <[u8; 32]>::from(Keccak256::digest(&encoded))
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_proved_spell_with_a_nonzero_anchor_is_rejected() {
        let spell = proved_spell();
        let mut record = proved_record(&spell, v16_proof(&spell));
        record.anchor = Some([0u8; 32]);
        record
            .extract_and_verify_spell_with_pins(&[0; 32], &test_falcon::pins())
            .expect("a zero anchor is the contract's anchor");

        record.anchor = Some([7u8; 32]);
        let err = record
            .extract_and_verify_spell_with_pins(&[0; 32], &test_falcon::pins())
            .expect_err("nonzero anchor");
        assert_eq!(
            err.to_string(),
            "a proved ethereum spell's anchor must be zero"
        );
        let err = check_claim(vec![record]).expect_err("claim of that output");
        assert_eq!(
            err.to_string(),
            "a proved ethereum spell's anchor must be zero"
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_record_from_another_host_is_rejected() {
        let host_spell = proved_spell();
        let host = proved_record(&host_spell, v16_proof(&host_spell));
        let mut sibling_spell = proved_spell();
        sibling_spell.tx.coins.as_mut().unwrap()[0].dest[0] = 2;
        let sibling = proved_record(&sibling_spell, v16_proof(&sibling_spell));
        assert!(check_claim(vec![host.clone(), sibling.clone()]).expect("same host"));

        let mut other_chain = sibling.clone();
        other_chain.chain_id = host.chain_id + 1;
        let err = check_claim(vec![host.clone(), other_chain.clone()]).expect_err("other chain");
        assert_eq!(
            err.to_string(),
            format!(
                "Ethereum previous transaction {} is not on the same chain \
                 and contract as the hosting record",
                other_chain.tx_id()
            )
        );

        let mut other_contract = sibling;
        other_contract.charms[0] ^= 1;
        let err = check_claim(vec![host, other_contract.clone()]).expect_err("other contract");
        assert_eq!(
            err.to_string(),
            format!(
                "Ethereum previous transaction {} is not on the same chain \
                 and contract as the hosting record",
                other_contract.tx_id()
            )
        );
    }

    fn token_app() -> App {
        App {
            tag: TOKEN,
            identity: B32([1; 32]),
            vk: B32([2; 32]),
        }
    }

    fn eth_coin(dest: [u8; 20]) -> NativeOutput {
        NativeOutput {
            amount: 0,
            dest: dest.to_vec(),
            content: None,
        }
    }

    fn token_output(amount: u64) -> NormalizedCharms {
        let mut charms = NormalizedCharms::new();
        charms.insert(0, Data::from(&amount));
        charms
    }

    fn creator_record(
        amount: u64,
        dest: [u8; 20],
        anchor: [u8; 32],
        charms: [u8; 20],
    ) -> EthereumTx {
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(token_app(), Data::empty());
        spell.tx.ins = Some(Vec::new());
        spell.tx.outs = vec![token_output(amount)];
        spell.tx.coins = Some(vec![eth_coin(dest)]);
        EthereumTx {
            chain_id: 1,
            charms,
            anchor: Some(anchor),
            spell: util::write(&spell).unwrap(),
            proof: Vec::new(),
            spell_vk: None,
            caller: None,
            salt: None,
            finality: None,
            input_sources: Vec::new(),
        }
    }

    fn source_of(record: &EthereumTx) -> InputSource {
        InputSource {
            chain_id: record.chain_id,
            charms: record.charms,
            anchor: record.anchor,
            spell: record.spell.clone(),
        }
    }

    fn native_record(spell: &NormalizedSpell, creator: &EthereumTx) -> EthereumTx {
        EthereumTx {
            chain_id: creator.chain_id,
            charms: creator.charms,
            anchor: None,
            spell: util::write(spell).unwrap(),
            proof: Vec::new(),
            spell_vk: None,
            caller: None,
            salt: None,
            finality: None,
            input_sources: vec![source_of(creator)],
        }
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_bitcoin_spell_claims_a_proof_free_ethereum_beam_out() {
        use crate::attestation::test_support::{keygen_falcon_1024, sign_falcon_1024};
        use crate::{BeamSource, utxo_id_hash_with_nonce};
        use bitcoin::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::{
            Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
        };
        use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

        let charms = [0x33; 20];
        let creator = creator_record(8_000, [0x44; 20], [9; 32], charms);
        let funding = BitcoinTx::Simple(Transaction {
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
        });
        let claim_input = UtxoId(funding.tx_id(), 0);
        let mut beam_spell = NormalizedSpell::default();
        beam_spell
            .app_public_inputs
            .insert(token_app(), Data::empty());
        beam_spell.tx.ins = Some(vec![UtxoId(source_tx_id(&source_of(&creator)), 0)]);
        beam_spell.tx.outs = vec![token_output(8_000)];
        beam_spell.tx.coins = Some(vec![eth_coin([0; 20])]);
        beam_spell.tx.beamed_outs = Some(BTreeMap::from([(
            0,
            utxo_id_hash_with_nonce(&claim_input, None),
        )]));
        let mut beam = native_record(&beam_spell, &creator);
        assert!(native_spell(&beam_spell, &beam.input_sources).is_ok());
        let plan = plan_native(&beam_spell, &[Tx::Ethereum(creator.clone())]).unwrap();
        assert!(plan.record.proof.is_empty());
        assert_eq!(plan.record.input_sources, beam.input_sources);
        assert_eq!(plan.call.from, "0x4444444444444444444444444444444444444444");
        assert!(plan.call.data.starts_with("0x27485a93"));
        assert_eq!(plan.call.value, "0");

        let mut rng = ChaCha20Rng::seed_from_u64(707);
        let (sk, pk) = keygen_falcon_1024(&mut rng);
        let message = finality_message(beam.chain_id, &beam.charms, &beam.eth_tx_id());
        let cert = FinalityCert {
            block_height: 20_000_000,
            signature: sign_falcon_1024(&sk, &message, &mut rng).unwrap(),
        };
        assert!(!signature_proves_final(&beam, &cert, &ETHEREUM_FINALITY));
        beam.finality = Some(cert);
        assert!(!beam.proven_final());

        let mut claim = NormalizedSpell::default();
        claim.app_public_inputs.insert(token_app(), Data::empty());
        claim.tx.ins = Some(vec![claim_input]);
        claim.tx.outs = vec![token_output(8_000)];
        claim.tx.coins = Some(vec![NativeOutput {
            amount: 1_000,
            dest: vec![0x51; 22],
            content: None,
        }]);
        let beamed = BTreeMap::from([(0, BeamSource(UtxoId(beam.tx_id(), 0), None))]);
        let pins = VerificationPins {
            finality_vkeys: FinalityVkeys {
                ethereum: EthereumFinality {
                    vkey: Some(pk),
                    chain_id: 1,
                    charms,
                },
                ..Default::default()
            },
            ..test_falcon::attesting_pins()
        };
        assert!(beam.proven_final_with_pins(&pins));
        let ok = check_with_pins(
            &claim,
            &vec![Tx::Bitcoin(funding.clone()), Tx::Ethereum(beam.clone())],
            &beamed,
            &pins,
        )
        .expect("beam claim");
        assert!(ok);

        let mut bare = beam;
        bare.input_sources.clear();
        let ok = check_with_pins(
            &claim,
            &vec![
                Tx::Bitcoin(funding),
                Tx::Ethereum(bare),
                Tx::Ethereum(creator),
            ],
            &beamed,
            &pins,
        )
        .expect("beam claim filled from the creator");
        assert!(ok);
    }

    #[test]
    fn an_explicit_zero_token_amount_is_rejected_and_a_missing_charm_is_not() {
        let creator = creator_record(8_000, [0x44; 20], [6; 32], [0x33; 20]);
        let source = source_of(&creator);
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(token_app(), Data::empty());
        spell.tx.ins = Some(vec![UtxoId(source_tx_id(&source), 0)]);
        spell.tx.outs = vec![token_output(8_000), NormalizedCharms::new()];
        spell.tx.coins = Some(vec![eth_coin([0x55; 20]), eth_coin([0x66; 20])]);
        assert!(native_spell(&spell, &[source.clone()]).is_ok());

        spell.tx.outs[1] = token_output(0);
        assert!(matches!(
            native_spell(&spell, &[source]).unwrap_err(),
            NativeFailure::ZeroAmount { app: 0 }
        ));
        assert!(NativeFailure::ZeroAmount { app: 0 }.blocks_prove());
    }

    #[test]
    fn a_witness_creator_is_dropped_and_an_unrelated_record_stays() {
        let charms = [0x33; 20];
        let creator = creator_record(8_000, [0x44; 20], [8; 32], charms);
        let unrelated = creator_record(1, [0x45; 20], [10; 32], charms);
        let funding = BitcoinTx::Simple(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        });
        let claim_input = UtxoId(funding.tx_id(), 0);
        let mut beam_spell = NormalizedSpell::default();
        beam_spell
            .app_public_inputs
            .insert(token_app(), Data::empty());
        beam_spell.tx.ins = Some(vec![UtxoId(source_tx_id(&source_of(&creator)), 0)]);
        beam_spell.tx.outs = vec![token_output(8_000)];
        beam_spell.tx.coins = Some(vec![eth_coin([0; 20])]);
        beam_spell.tx.beamed_outs = Some(BTreeMap::from([(
            0,
            utxo_id_hash_with_nonce(&claim_input, None),
        )]));
        let mut beam = native_record(&beam_spell, &creator);
        beam.input_sources.clear();
        let direct = BTreeSet::from([funding.tx_id(), beam.tx_id()]);
        let bound = bind_native_sources(
            &direct,
            &[
                Tx::Bitcoin(funding),
                Tx::Ethereum(beam.clone()),
                Tx::Ethereum(creator.clone()),
                Tx::Ethereum(unrelated.clone()),
            ],
        )
        .unwrap();
        assert!(bound.iter().all(|tx| tx.tx_id() != creator.tx_id()));
        assert!(bound.iter().any(|tx| tx.tx_id() == unrelated.tx_id()));
        let Tx::Ethereum(filled) = bound.iter().find(|tx| tx.tx_id() == beam.tx_id()).unwrap()
        else {
            panic!("beam record stays");
        };
        assert_eq!(
            filled.input_sources,
            native_record(&beam_spell, &creator).input_sources
        );
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_proved_ethereum_spell_spends_a_proof_free_transfer() {
        let creator = creator_record(8_000, [0x44; 20], [4; 32], [0x33; 20]);
        let mut transfer = NormalizedSpell::default();
        transfer
            .app_public_inputs
            .insert(token_app(), Data::empty());
        transfer.tx.ins = Some(vec![UtxoId(source_tx_id(&source_of(&creator)), 0)]);
        transfer.tx.outs = vec![token_output(8_000), NormalizedCharms::new()];
        transfer.tx.coins = Some(vec![eth_coin([0x55; 20]), eth_coin([0x66; 20])]);
        let transfer_record = native_record(&transfer, &creator);
        assert!(native_spell(&transfer, &transfer_record.input_sources).is_ok());
        assert!(transfer_record.finality.is_none());

        let mut spend = NormalizedSpell::default();
        spend.app_public_inputs.insert(token_app(), Data::empty());
        spend.tx.ins = Some(vec![UtxoId(transfer_record.tx_id(), 0)]);
        spend.tx.refs = Some(vec![UtxoId(transfer_record.tx_id(), 1)]);
        spend.tx.outs = vec![token_output(8_000)];
        spend.tx.coins = Some(vec![eth_coin([0x77; 20])]);
        assert!(matches!(
            native_spell(&spend, &[]).unwrap_err(),
            NativeFailure::Refs
        ));
        let ok = check(
            &spend,
            &vec![Tx::Ethereum(transfer_record)],
            &BTreeMap::new(),
        )
        .expect("proved spend of a proof-free transfer");
        assert!(ok);
    }

    #[test]
    #[cfg(feature = "app-runner")]
    fn a_proof_free_record_that_breaks_native_rules_is_rejected() {
        let creator = creator_record(8_000, [0x44; 20], [5; 32], [0x33; 20]);
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(token_app(), Data::empty());
        spell.tx.ins = Some(vec![UtxoId(source_tx_id(&source_of(&creator)), 0)]);
        spell.tx.outs = vec![token_output(1)];
        spell.tx.coins = Some(vec![eth_coin([0x55; 20])]);
        let record = native_record(&spell, &creator);
        let decoded: EthereumTx = util::read(util::write(&record).unwrap().as_slice()).unwrap();
        assert_eq!(decoded, record);
        assert_eq!(record.decode().unwrap(), spell);

        let err = record.extract_and_verify_spell(&[0; 32]).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<NativeFailure>(),
            Some(NativeFailure::Unbalanced {
                app: 0,
                input: 8_000,
                output: 1
            })
        ));
        let text = err.to_string();
        assert!(!text.contains("placeholder"));
        assert!(!text.to_lowercase().contains("cbor"));

        let mut claim = NormalizedSpell::default();
        claim.app_public_inputs.insert(token_app(), Data::empty());
        claim.tx.ins = Some(vec![UtxoId(record.tx_id(), 0)]);
        claim.tx.outs = vec![NormalizedCharms::new()];
        claim.tx.coins = Some(vec![eth_coin([0x77; 20])]);
        let err = check(&claim, &vec![Tx::Ethereum(record)], &BTreeMap::new()).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<NativeFailure>(),
            Some(NativeFailure::Unbalanced { .. })
        ));
    }

    #[test]
    fn a_finality_signature_binds_the_chain_the_proxy_and_the_id() {
        use crate::attestation::test_support::{keygen_falcon_1024, sign_falcon_1024};
        use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};

        let mut record = plan_placeholder(&spell(1), &request(None)).unwrap().record;
        assert!(record.finality.is_none());
        assert!(!record.proven_final());
        let without = Tx::Ethereum(record.clone()).hex();

        let mut rng = ChaCha20Rng::seed_from_u64(708);
        let (sk, vkey) = keygen_falcon_1024(&mut rng);
        let params = EthereumFinality {
            vkey: Some(vkey.clone()),
            chain_id: record.chain_id,
            charms: record.charms,
        };
        let message = finality_message(record.chain_id, &record.charms, &record.eth_tx_id());
        let cert = FinalityCert {
            block_height: 20_000_001,
            signature: sign_falcon_1024(&sk, &message, &mut rng).unwrap(),
        };
        assert!(signature_proves_final(&record, &cert, &params));
        record.finality = Some(cert.clone());
        assert!(!record.proven_final());
        assert_ne!(Tx::Ethereum(record.clone()).hex(), without);

        let parsed = from_envelope_hex(&Tx::Ethereum(record.clone()).hex())
            .unwrap()
            .unwrap();
        assert_eq!(parsed, record);
        let json = serde_json::to_string(&Tx::Ethereum(record.clone())).unwrap();
        let Tx::Ethereum(from_json) = serde_json::from_str(&json).unwrap() else {
            panic!("json prev tx is ethereum");
        };
        assert_eq!(from_json.finality, Some(cert.clone()));
        let yaml = serde_yaml::to_string(&Tx::Ethereum(record.clone())).unwrap();
        assert_eq!(
            serde_yaml::from_str::<Tx>(&yaml).unwrap(),
            Tx::Ethereum(record.clone())
        );

        let mut other_chain = params.clone();
        other_chain.chain_id += 1;
        assert!(!signature_proves_final(&record, &cert, &other_chain));
        let mut other_proxy = params.clone();
        other_proxy.charms[0] ^= 1;
        assert!(!signature_proves_final(&record, &cert, &other_proxy));
        let mut other_key = params.clone();
        other_key.vkey.as_mut().unwrap()[0] ^= 1;
        assert!(!signature_proves_final(&record, &cert, &other_key));
        let mut tampered = cert.clone();
        tampered.signature[0] ^= 1;
        assert!(!signature_proves_final(&record, &tampered, &params));
        let mut moved = record.clone();
        moved.spell.push(0);
        moved.finality = None;
        assert!(!signature_proves_final(&moved, &cert, &params));
        assert!(!signature_proves_final(
            &record,
            &cert,
            &EthereumFinality {
                vkey: None,
                chain_id: record.chain_id,
                charms: record.charms,
            }
        ));
        assert!(!signature_proves_final(
            &record,
            &cert,
            &EthereumFinality {
                vkey: Some(vkey),
                chain_id: record.chain_id,
                charms: [0u8; 20],
            }
        ));
    }
}

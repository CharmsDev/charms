//! Chain-agnostic transaction types, verification pins, and spell-proof checks.

use crate::{
    CURRENT_VERSION, NormalizedSpell, V0, V0_SPELL_VK, V1, V1_SPELL_VK, V2, V2_SPELL_VK, V3,
    V3_SPELL_VK, V4, V4_SPELL_VK, V5, V5_SPELL_VK, V6, V6_SPELL_VK, V7, V7_SPELL_VK, V8,
    V8_SPELL_VK, V9, V9_SPELL_VK, V10, V10_SPELL_VK, V11, V11_SPELL_VK, V12, V12_SPELL_VK, V13,
    V13_SPELL_VK, V14, V14_SPELL_VK, V15, V15_SPELL_VK,
    attestation::{FALCON_1024_SIG_LEN, PublicKeyAttestation},
    cardano_tx::{CardanoTx, PRE_V16_BURN_SCRIPT_HASH},
    ethereum_tx::{ETHEREUM_FINALITY, EthereumTx},
    finality::FinalityVkeys,
    pins::V16DeploymentPins,
    utxo_tx::{BitcoinTx, DogecoinTx, LitecoinTx},
};
use anyhow::{anyhow, bail, ensure};
use charms_data::{NativeOutput, TxId, UtxoId, util};
use enum_dispatch::enum_dispatch;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use strum::{AsRefStr, EnumDiscriminants, EnumString};
use teevm_core::{MAINNET_TEEVM_PRINCIPAL, SignatureScheme, verify_stdout};
use thiserror::Error;

/// Returned by [`spell_vk`] and [`groth16_vk`] when the requested spell version
/// is not supported by this build of `charms-client`.
///
/// Downstream callers (e.g. ICP canisters that delegate to a newer-version
/// canister) should detect this via `err.downcast_ref::<UnsupportedSpellVersion>()`
/// rather than substring-matching the `Display` output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("unsupported spell version: {0}")]
pub struct UnsupportedSpellVersion(
    /// Spell version this build does not support.
    pub u32,
);

/// Keys and scripts a v16 verifier trusts. The default holds the production teeVM canister,
/// the pre-v16 burn script hash and the Ethereum finality pin; every other pin is an
/// unfinalized sentinel (empty, zero or `None`) under which the dependent check fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationPins {
    /// teeVM canister id that attestations must name.
    pub teevm_canister_id: Vec<u8>,
    /// Runtime test attestation key override for host unit tests and PocketIC pre-flight checks.
    /// Absent in production and Wasm guest builds, which verify against `teevm_core::PINNED_ATTESTATION_KEY`.
    #[cfg(any(test, feature = "test-support"))]
    pub test_attestation_key: Option<Vec<u8>>,
    /// v16 Falcon-1024 public key. `None` means v16 proofs fail closed unless attested.
    pub v16_falcon_pubkey: Option<Vec<u8>>,
    /// Bitcoin Scrolls module VK. All zeros means Scrolls checks fail closed.
    pub scrolls_bitcoin_vk: [u8; 32],
    /// Litecoin Scrolls module VK. All zeros means Scrolls checks fail closed.
    pub scrolls_litecoin_vk: [u8; 32],
    /// Dogecoin Scrolls module VK. All zeros means Scrolls checks fail closed.
    pub scrolls_dogecoin_vk: [u8; 32],
    /// Hash of the Cardano verification key that v16 Cardano transactions must list.
    pub cardano_vkey_hash: [u8; 28],
    /// Unparameterized `V16_CARDANO_SCRIPT` bytes. Empty means v16 Cardano checks fail closed.
    pub v16_cardano_script: Vec<u8>,
    /// Script hash that locks retired pre-v16 Cardano native tokens.
    pub pre_v16_burn_script_hash: [u8; 28],
    /// Falcon-1024 keys of the Bitcoin, Litecoin, Dogecoin, Cardano, and Ethereum finality canisters.
    pub finality_vkeys: FinalityVkeys,
}

impl Default for VerificationPins {
    fn default() -> Self {
        Self {
            teevm_canister_id: MAINNET_TEEVM_PRINCIPAL.as_slice().to_vec(),
            #[cfg(any(test, feature = "test-support"))]
            test_attestation_key: None,
            v16_falcon_pubkey: None,
            scrolls_bitcoin_vk: [0; 32],
            scrolls_litecoin_vk: [0; 32],
            scrolls_dogecoin_vk: [0; 32],
            cardano_vkey_hash: [0; 28],
            v16_cardano_script: Vec::new(),
            pre_v16_burn_script_hash: PRE_V16_BURN_SCRIPT_HASH,
            finality_vkeys: FinalityVkeys::default(),
        }
    }
}

impl VerificationPins {
    /// Map deployment pins onto verification pins. An unset deployment field keeps the
    /// corresponding [`Default`] sentinel.
    pub fn from_deployment_pins(pins: &V16DeploymentPins) -> Self {
        let defaults = Self::default();
        Self {
            teevm_canister_id: pins.teevm_canister_id().to_vec(),
            #[cfg(any(test, feature = "test-support"))]
            test_attestation_key: None,
            v16_falcon_pubkey: pins.v16_falcon_pubkey.clone(),
            scrolls_bitcoin_vk: pins.scrolls_bitcoin_vk.unwrap_or_default(),
            scrolls_litecoin_vk: pins.scrolls_litecoin_vk.unwrap_or_default(),
            scrolls_dogecoin_vk: pins.scrolls_dogecoin_vk.unwrap_or_default(),
            cardano_vkey_hash: pins.cardano_vkey_hash.unwrap_or_default(),
            v16_cardano_script: pins.v16_cardano_script.clone().unwrap_or_default(),
            pre_v16_burn_script_hash: pins
                .pre_v16_burn_script_hash
                .unwrap_or(defaults.pre_v16_burn_script_hash),
            finality_vkeys: FinalityVkeys {
                bitcoin: pins.bitcoin_finality_vkey.clone(),
                litecoin: pins.litecoin_finality_vkey.clone(),
                dogecoin: pins.dogecoin_finality_vkey.clone(),
                cardano: pins.cardano_finality_vkey.clone(),
                ethereum: crate::ethereum_tx::EthereumFinality {
                    vkey: pins.ethereum_finality_vkey.clone(),
                    ..ETHEREUM_FINALITY
                },
            },
        }
    }

    /// Verifies `attestation` for `(vk, signing_nonce, self.teevm_canister_id)` against the
    /// build-time `teevm_core::PINNED_ATTESTATION_KEY` (or [`Self::test_attestation_key`] when
    /// set in host tests).
    pub fn verify_attestation(
        &self,
        attestation: &PublicKeyAttestation,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
    ) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(key) = &self.test_attestation_key {
            return attestation.verify_with_key(key, vk, signing_nonce, &self.teevm_canister_id);
        }
        attestation.verify(vk, signing_nonce, &self.teevm_canister_id)
    }
}

/// A chain transaction that can carry a Charms spell.
#[enum_dispatch]
pub trait EnchantedTx {
    /// The spell this transaction commits to, with its proof verified under `pins`.
    fn extract_and_verify_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell>;
    /// The verified spell, or an empty spell with the inputs and coin outputs the chain itself
    /// proves when the transaction carries no valid spell.
    fn virtual_spell_with_pins(
        &self,
        spell_vk: &[u8; 32],
        next_spell: &NormalizedSpell,
        pins: &VerificationPins,
    ) -> anyhow::Result<NormalizedSpell>;
    /// Number of outputs in the hosting transaction.
    fn tx_outs_len(&self) -> usize;
    /// Transaction id in Charms byte order.
    fn tx_id(&self) -> TxId;
    /// Hex encoding of the hosting transaction, or of the Ethereum `CHET` envelope.
    fn hex(&self) -> String;
    /// Inputs of the hosting transaction as Charms UTXO ids.
    fn spell_ins(&self) -> Vec<UtxoId>;
    /// Native coin outputs of the hosting transaction, interpreted with `spell`.
    fn all_coin_outs(&self, spell: &NormalizedSpell) -> anyhow::Result<Vec<NativeOutput>>;
    /// True when this transaction carries a finality certificate valid under `pins`.
    fn proven_final_with_pins(&self, pins: &VerificationPins) -> bool;

    /// [`Self::extract_and_verify_spell_with_pins`] under [`VerificationPins::default`], which
    /// verifies no v16 proof.
    fn extract_and_verify_spell(&self, spell_vk: &[u8; 32]) -> anyhow::Result<NormalizedSpell> {
        self.extract_and_verify_spell_with_pins(spell_vk, &VerificationPins::default())
    }
    /// [`Self::virtual_spell_with_pins`] under [`VerificationPins::default`].
    fn virtual_spell(
        &self,
        spell_vk: &[u8; 32],
        next_spell: &NormalizedSpell,
    ) -> anyhow::Result<NormalizedSpell> {
        self.virtual_spell_with_pins(spell_vk, next_spell, &VerificationPins::default())
    }
    /// [`Self::proven_final_with_pins`] under [`VerificationPins::default`].
    fn proven_final(&self) -> bool {
        self.proven_final_with_pins(&VerificationPins::default())
    }
}

/// A Charms-hosting transaction on Bitcoin, Cardano, Dogecoin, Ethereum, or Litecoin.
#[enum_dispatch(EnchantedTx)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, EnumDiscriminants)]
#[serde(rename_all = "snake_case")]
#[strum_discriminants(
    name(Chain),
    derive(AsRefStr, EnumString, Ord, PartialOrd, Serialize, Deserialize),
    serde(rename_all = "snake_case"),
    strum(serialize_all = "snake_case")
)]
pub enum Tx {
    /// Bitcoin transaction, optionally with off-chain spell bytes and/or a finality certificate.
    Bitcoin(BitcoinTx),
    /// Cardano transaction, optionally with a finality certificate.
    Cardano(CardanoTx),
    /// Dogecoin transaction, optionally with off-chain spell bytes and/or a finality certificate.
    Dogecoin(DogecoinTx),
    /// Ethereum Charms record.
    Ethereum(EthereumTx),
    /// Litecoin transaction, optionally with off-chain spell bytes and/or a finality certificate.
    Litecoin(LitecoinTx),
}

impl TryFrom<&str> for Tx {
    type Error = anyhow::Error;

    fn try_from(hex: &str) -> Result<Self, Self::Error> {
        if let Some(tx) = crate::ethereum_tx::from_envelope_hex(hex)? {
            return Ok(Self::Ethereum(tx));
        }
        if let Ok(b_tx) = BitcoinTx::from_hex(hex) {
            Ok(Self::Bitcoin(b_tx))
        } else if let Ok(c_tx) = CardanoTx::from_hex(hex) {
            Ok(Self::Cardano(c_tx))
        } else {
            bail!("invalid hex")
        }
    }
}

impl Tx {
    /// Wrap a chain-specific transaction as [`Tx`].
    pub fn new(tx: impl Into<Tx>) -> Self {
        tx.into()
    }

    /// Hex encoding of the hosting transaction, or of the Ethereum `CHET` envelope.
    pub fn hex(&self) -> String {
        match self {
            Tx::Bitcoin(tx) => tx.hex(),
            Tx::Cardano(tx) => tx.hex(),
            Tx::Dogecoin(tx) => tx.hex(),
            Tx::Ethereum(tx) => tx.hex(),
            Tx::Litecoin(tx) => tx.hex(),
        }
    }

    /// 32-byte BLAKE3 spell commitment digest for a UTXO transaction carrying a commitment
    /// `OP_RETURN`, or `None` for non-UTXO transactions and inline/plain transactions.
    pub fn utxo_spell_commitment(&self) -> Option<[u8; 32]> {
        match self {
            Tx::Bitcoin(tx) => tx.spell_commitment(),
            Tx::Litecoin(tx) => tx.spell_commitment(),
            Tx::Dogecoin(tx) => tx.spell_commitment(),
            Tx::Cardano(_) | Tx::Ethereum(_) => None,
        }
    }

    /// Attached off-chain spell CBOR bytes for a UTXO transaction, if present.
    pub fn utxo_spell_bytes(&self) -> Option<&[u8]> {
        match self {
            Tx::Bitcoin(tx) => tx.spell_bytes(),
            Tx::Litecoin(tx) => tx.spell_bytes(),
            Tx::Dogecoin(tx) => tx.spell_bytes(),
            Tx::Cardano(_) | Tx::Ethereum(_) => None,
        }
    }

    /// Consensus-encoded raw bytes of a UTXO transaction.
    pub fn utxo_consensus_bytes(&self) -> anyhow::Result<Vec<u8>> {
        match self {
            Tx::Bitcoin(tx) => Ok(tx.consensus_bytes()),
            Tx::Litecoin(tx) => Ok(tx.consensus_bytes()),
            Tx::Dogecoin(tx) => Ok(tx.consensus_bytes()),
            Tx::Cardano(_) | Tx::Ethereum(_) => {
                bail!("transaction is on {}, not a UTXO chain", Chain::from(self).as_ref())
            }
        }
    }

    /// Attach off-chain spell CBOR bytes to a UTXO transaction, preserving any existing
    /// finality certificate.
    pub fn with_utxo_spell(self, spell: Vec<u8>) -> anyhow::Result<Self> {
        match self {
            Tx::Bitcoin(tx) => Ok(Tx::Bitcoin(tx.with_spell(spell))),
            Tx::Litecoin(tx) => Ok(Tx::Litecoin(tx.with_spell(spell))),
            Tx::Dogecoin(tx) => Ok(Tx::Dogecoin(tx.with_spell(spell))),
            other @ (Tx::Cardano(_) | Tx::Ethereum(_)) => {
                bail!(
                    "off-chain spell attachment is only supported on UTXO chains, not {}",
                    Chain::from(&other).as_ref()
                )
            }
        }
    }

    /// Attach a Falcon-1024 finality certificate to a UTXO transaction, preserving any existing
    /// off-chain spell bytes.
    pub fn with_utxo_finality(
        self,
        finality: crate::finality::FinalityCert,
    ) -> anyhow::Result<Self> {
        match self {
            Tx::Bitcoin(tx) => Ok(Tx::Bitcoin(tx.with_finality(finality))),
            Tx::Litecoin(tx) => Ok(Tx::Litecoin(tx.with_finality(finality))),
            Tx::Dogecoin(tx) => Ok(Tx::Dogecoin(tx.with_finality(finality))),
            other @ (Tx::Cardano(_) | Tx::Ethereum(_)) => {
                bail!(
                    "PoW finality attachment is only supported on UTXO chains, not {}",
                    Chain::from(&other).as_ref()
                )
            }
        }
    }
}

/// Extract a [`NormalizedSpell`] from a transaction and verify it.
/// Incorrect spells are rejected.
#[tracing::instrument(level = "debug", skip_all)]
pub fn committed_normalized_spell(
    spell_vk: &[u8; 32],
    tx: &Tx,
    pins: &VerificationPins,
) -> anyhow::Result<NormalizedSpell> {
    tx.extract_and_verify_spell_with_pins(spell_vk, pins)
}

/// Extract and verify [`NormalizedSpell`] from a transaction. Return an empty spell if the
/// transaction does not have one. Extend with native coin output amounts if necessary.
pub fn extended_normalized_spell(
    spell_vk: &[u8; 32],
    next_spell: &NormalizedSpell,
    tx: &Tx,
    pins: &VerificationPins,
) -> anyhow::Result<NormalizedSpell> {
    tx.virtual_spell_with_pins(spell_vk, next_spell, pins)
}

/// The spell a transaction carries, decoded **without** proof verification. For display only:
/// never feed the result into verification or state.
pub fn extract_spell_for_display(tx: &Tx) -> anyhow::Result<NormalizedSpell> {
    match tx {
        Tx::Bitcoin(tx) => tx.spell_for_display(),
        Tx::Litecoin(tx) => tx.spell_for_display(),
        Tx::Dogecoin(tx) => tx.spell_for_display(),
        Tx::Cardano(tx) => tx.spell_for_display(),
        Tx::Ethereum(tx) => tx.decode(),
    }
}

/// Spell verification key for `spell_version`. Version 16 returns `spell_vk`. Versions 0
/// through 15 return the frozen [`crate::V0_SPELL_VK`] through [`crate::V15_SPELL_VK`].
pub fn spell_vk(spell_version: u32, spell_vk: &[u8; 32]) -> anyhow::Result<&[u8; 32]> {
    match spell_version {
        CURRENT_VERSION => Ok(spell_vk),
        V15 => Ok(&V15_SPELL_VK),
        V14 => Ok(&V14_SPELL_VK),
        V13 => Ok(&V13_SPELL_VK),
        V12 => Ok(&V12_SPELL_VK),
        V11 => Ok(&V11_SPELL_VK),
        V10 => Ok(&V10_SPELL_VK),
        V9 => Ok(&V9_SPELL_VK),
        V8 => Ok(&V8_SPELL_VK),
        V7 => Ok(&V7_SPELL_VK),
        V6 => Ok(&V6_SPELL_VK),
        V5 => Ok(&V5_SPELL_VK),
        V4 => Ok(&V4_SPELL_VK),
        V3 => Ok(&V3_SPELL_VK),
        V2 => Ok(&V2_SPELL_VK),
        V1 => Ok(&V1_SPELL_VK),
        V0 => Ok(&V0_SPELL_VK),
        _ => Err(UnsupportedSpellVersion(spell_version).into()),
    }
}

/// Render a 32-byte verification key as a `"0x"`-prefixed hex string. Versions 0 through 14
/// commit this string form in their public values.
pub fn vk_hex(vk: &[u8; 32]) -> String {
    let mut hex_buf = [0u8; 64];
    hex::encode_to_slice(vk, &mut hex_buf).expect("encoding 32-byte vk into 64-byte buffer");
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    out.push_str(std::str::from_utf8(&hex_buf).expect("hex output is valid ASCII"));
    out
}

/// The gnark Groth16 verifying key of a released (V0..=V15) spell version.
pub fn groth16_vk(spell_version: u32) -> anyhow::Result<&'static [u8]> {
    match spell_version {
        V15 => Ok(V15_GROTH16_VK_BYTES),
        V14 => Ok(V14_GROTH16_VK_BYTES),
        V13 => Ok(V13_GROTH16_VK_BYTES),
        V12 => Ok(V12_GROTH16_VK_BYTES),
        V11 => Ok(V11_GROTH16_VK_BYTES),
        V10 => Ok(V10_GROTH16_VK_BYTES),
        V9 => Ok(V9_GROTH16_VK_BYTES),
        V8 => Ok(V8_GROTH16_VK_BYTES),
        V7 => Ok(V7_GROTH16_VK_BYTES),
        V6 => Ok(V6_GROTH16_VK_BYTES),
        V5 => Ok(V5_GROTH16_VK_BYTES),
        V4 => Ok(V4_GROTH16_VK_BYTES),
        V3 => Ok(V3_GROTH16_VK_BYTES),
        V2 => Ok(V2_GROTH16_VK_BYTES),
        V1 => Ok(V1_GROTH16_VK_BYTES),
        V0 => Ok(V0_GROTH16_VK_BYTES),
        _ => Err(UnsupportedSpellVersion(spell_version).into()),
    }
}

/// Groth16 verifying key bytes for released spell version 0.
pub const V0_GROTH16_VK_BYTES: &'static [u8] = include_bytes!("../vk/v0/groth16_vk.bin");
/// Groth16 verifying key bytes for released spell version 1.
pub const V1_GROTH16_VK_BYTES: &'static [u8] = include_bytes!("../vk/v1/groth16_vk.bin");
/// Groth16 verifying key bytes for released spell version 2. Same key as version 1.
pub const V2_GROTH16_VK_BYTES: &'static [u8] = V1_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 3. Same key as version 1.
pub const V3_GROTH16_VK_BYTES: &'static [u8] = V1_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 4.
pub const V4_GROTH16_VK_BYTES: &'static [u8] = include_bytes!("../vk/v4/groth16_vk.bin");
/// Groth16 verifying key bytes for released spell version 5. Same key as version 4.
pub const V5_GROTH16_VK_BYTES: &'static [u8] = V4_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 6. Same key as version 4.
pub const V6_GROTH16_VK_BYTES: &'static [u8] = V4_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 7. Same key as version 4.
pub const V7_GROTH16_VK_BYTES: &'static [u8] = V4_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 8. Same key as version 4.
pub const V8_GROTH16_VK_BYTES: &'static [u8] = V4_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 9. Same key as version 4.
pub const V9_GROTH16_VK_BYTES: &'static [u8] = V4_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 10. Same key as version 4.
pub const V10_GROTH16_VK_BYTES: &'static [u8] = V4_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 11. Same key as version 4.
pub const V11_GROTH16_VK_BYTES: &'static [u8] = V4_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 12.
pub const V12_GROTH16_VK_BYTES: &'static [u8] = include_bytes!("../vk/v12/groth16_vk.bin");
/// Groth16 verifying key bytes for released spell version 13. Same key as version 12.
pub const V13_GROTH16_VK_BYTES: &'static [u8] = V12_GROTH16_VK_BYTES;
/// Groth16 verifying key bytes for released spell version 14.
pub const V14_GROTH16_VK_BYTES: &'static [u8] = include_bytes!("../vk/v14/groth16_vk.bin");
/// Groth16 verifying key bytes for released spell version 15. Same key as version 14.
pub const V15_GROTH16_VK_BYTES: &'static [u8] = V14_GROTH16_VK_BYTES;

/// Public values a spell proof commits to. Version 0 uses bincode of `(`[`vk_hex`]`, spell)`.
/// Versions 1 through 14 use CBOR of that pair. Version 15 uses CBOR of `(spell_vk, spell)` with
/// the raw 32-byte key. Version 16 uses CBOR of `(spell_vk, host_chain, spell)` so a proof is
/// domain-separated by the chain hosting the transaction.
pub fn to_serialized_pv(
    spell_version: u32,
    spell_vk: &[u8; 32],
    host_chain: Chain,
    spell: &NormalizedSpell,
) -> Vec<u8> {
    match spell_version {
        V0 => {
            // V0 committed `(spell_vk, n_spell)` as a `(String, NormalizedSpell)` tuple
            // serialized with bincode by SP1.
            bincode::serialize(&(vk_hex(spell_vk), spell)).unwrap()
        }
        v if v <= V14 => {
            // V1..=V14 committed `(spell_vk, n_spell)` as CBOR of `(String, NormalizedSpell)`.
            util::write(&(vk_hex(spell_vk), spell)).unwrap()
        }
        V15 => {
            // V15 committed `(spell_vk, n_spell)` as CBOR of `([u8; 32], NormalizedSpell)`.
            util::write(&(spell_vk, spell)).unwrap()
        }
        _ => {
            // V16+ commits `(spell_vk, host_chain, n_spell)` as CBOR of
            // `([u8; 32], Chain, NormalizedSpell)`.
            util::write(&(spell_vk, host_chain, spell)).unwrap()
        }
    }
}

/// Verify a spell proof over `public_values` (see [`to_serialized_pv`]). V16 proofs are
/// 1280-byte Falcon-1024 signatures under `v16_falcon_pubkey`; V0..=V15 proofs are SP1 gnark
/// Groth16 proofs for program `spell_vk`.
pub fn verify_spell_proof(
    proof: &[u8],
    public_values: &[u8],
    spell_vk: &[u8; 32],
    spell_version: u32,
    v16_falcon_pubkey: Option<&[u8]>,
) -> anyhow::Result<()> {
    match spell_version {
        CURRENT_VERSION => {
            let pubkey = v16_falcon_pubkey
                .ok_or_else(|| anyhow!("no v16 Falcon public key is pinned or attested"))?;
            ensure!(
                proof.len() == FALCON_1024_SIG_LEN,
                "v16 spell proof must be {FALCON_1024_SIG_LEN} bytes, got {}",
                proof.len()
            );
            ensure!(
                verify_stdout(
                    SignatureScheme::Fn_Dsa_1024_V0_4_0,
                    pubkey,
                    public_values,
                    proof
                ),
                "could not verify v16 spell proof"
            );
            Ok(())
        }
        v if v < CURRENT_VERSION => verify_pre_v16_proof(proof, public_values, spell_vk, v),
        v => Err(UnsupportedSpellVersion(v).into()),
    }
}

#[cfg(feature = "pre-v16-groth16")]
fn verify_pre_v16_proof(
    proof: &[u8],
    public_values: &[u8],
    spell_vk: &[u8; 32],
    spell_version: u32,
) -> anyhow::Result<()> {
    crate::groth16_bn254::verify_snark_proof(proof, public_values, spell_vk, spell_version)
}

#[cfg(not(feature = "pre-v16-groth16"))]
fn verify_pre_v16_proof(
    _proof: &[u8],
    _public_values: &[u8],
    _spell_vk: &[u8; 32],
    spell_version: u32,
) -> anyhow::Result<()> {
    bail!(
        "spell version {spell_version} needs Groth16 verification, which is built only with \
         the `pre-v16-groth16` feature (guest builds)"
    )
}

/// Index `prev_txs` by transaction id. Later duplicates overwrite earlier ones.
pub fn by_txid(prev_txs: &[Tx]) -> BTreeMap<TxId, Tx> {
    prev_txs
        .iter()
        .map(|prev_tx| (prev_tx.tx_id(), prev_tx.clone()))
        .collect::<BTreeMap<_, _>>()
}

#[cfg(test)]
pub(crate) mod test_falcon {
    use super::*;
    use crate::attestation::test_support::{
        keygen_falcon_1024, sign_falcon_1024, sign_public_keys_attestation,
    };
    use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
    use std::sync::OnceLock;
    use teevm_core::{SigningNonce, Vk, public_keys_message};

    /// A deterministic `(secret_key, public_key)` Falcon-1024 pair standing in for the teeVM
    /// `SPELL_VK` key.
    pub fn keypair() -> &'static (Vec<u8>, Vec<u8>) {
        static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        KEY.get_or_init(|| keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(16)))
    }

    pub fn pins() -> VerificationPins {
        VerificationPins {
            v16_falcon_pubkey: Some(keypair().1.clone()),
            ..Default::default()
        }
    }

    /// The v16 proof of `spell` committed under `spell_vk` and `host_chain`.
    pub fn prove(spell_vk: &[u8; 32], host_chain: Chain, spell: &NormalizedSpell) -> Vec<u8> {
        let pv = to_serialized_pv(CURRENT_VERSION, spell_vk, host_chain, spell);
        sign_falcon_1024(&keypair().0, &pv, &mut ChaCha20Rng::seed_from_u64(1)).unwrap()
    }

    /// Pins whose teeVM attestation key is the test key.
    pub fn attesting_pins() -> VerificationPins {
        VerificationPins {
            test_attestation_key: Some(keypair().1.clone()),
            ..Default::default()
        }
    }

    /// A `public_keys` attestation signed by the test key.
    pub fn attest(
        vk: &[u8; 32],
        nonce: &[u8; 32],
        canister_id: &[u8],
        keys: BTreeMap<SignatureScheme, Vec<u8>>,
    ) -> PublicKeyAttestation {
        let message = public_keys_message(
            &Vk::new(*vk),
            &SigningNonce::new(*nonce),
            canister_id,
            &keys,
        )
        .unwrap();
        let attestation = sign_public_keys_attestation(
            &keypair().0,
            &message,
            &mut ChaCha20Rng::seed_from_u64(7),
        )
        .unwrap();
        PublicKeyAttestation { keys, attestation }
    }

    /// The test key attested as `V16_FALCON_PUBKEY` for `spell_vk` under [`attesting_pins`].
    #[cfg(feature = "app-runner")]
    pub fn v16_key_attestation(spell_vk: &[u8; 32]) -> PublicKeyAttestation {
        attest(
            spell_vk,
            &[0; 32],
            MAINNET_TEEVM_PRINCIPAL.as_slice(),
            BTreeMap::from([(SignatureScheme::Fn_Dsa_1024_V0_4_0, keypair().1.clone())]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn version_15_keeps_its_program_key() {
        let current = [9u8; 32];
        assert_eq!(spell_vk(V15, &current).unwrap(), &V15_SPELL_VK);
        assert_eq!(spell_vk(CURRENT_VERSION, &current).unwrap(), &current);
    }

    #[test]
    fn spell_vk_unsupported_version_typed_error() {
        let err = spell_vk(u32::MAX, &[0u8; 32]).unwrap_err();
        assert_eq!(
            err.downcast_ref::<UnsupportedSpellVersion>(),
            Some(&UnsupportedSpellVersion(u32::MAX))
        );
    }

    #[test]
    fn groth16_vk_unsupported_version_typed_error() {
        for version in [CURRENT_VERSION, u32::MAX] {
            let err = groth16_vk(version).unwrap_err();
            assert_eq!(
                err.downcast_ref::<UnsupportedSpellVersion>(),
                Some(&UnsupportedSpellVersion(version))
            );
        }
    }

    #[test]
    fn v16_proof_verifies_only_under_its_key_chain_and_public_values() {
        let spell_vk = [7u8; 32];
        let spell = NormalizedSpell::default();
        let pv = to_serialized_pv(CURRENT_VERSION, &spell_vk, Chain::Bitcoin, &spell);
        let proof = test_falcon::prove(&spell_vk, Chain::Bitcoin, &spell);
        let pubkey = test_falcon::keypair().1.as_slice();

        verify_spell_proof(&proof, &pv, &spell_vk, CURRENT_VERSION, Some(pubkey)).unwrap();

        let err = verify_spell_proof(&proof, &pv, &spell_vk, CURRENT_VERSION, None).unwrap_err();
        assert!(
            err.to_string().contains("no v16 Falcon public key"),
            "{err}"
        );

        let other_pv = to_serialized_pv(CURRENT_VERSION, &[8u8; 32], Chain::Bitcoin, &spell);
        assert!(
            verify_spell_proof(&proof, &other_pv, &spell_vk, CURRENT_VERSION, Some(pubkey))
                .is_err()
        );

        for other_chain in [
            Chain::Cardano,
            Chain::Dogecoin,
            Chain::Ethereum,
            Chain::Litecoin,
        ] {
            let cross_chain_pv =
                to_serialized_pv(CURRENT_VERSION, &spell_vk, other_chain, &spell);
            assert!(
                verify_spell_proof(
                    &proof,
                    &cross_chain_pv,
                    &spell_vk,
                    CURRENT_VERSION,
                    Some(pubkey)
                )
                .is_err()
            );
        }

        let mut bad = proof.clone();
        bad[100] ^= 1;
        assert!(verify_spell_proof(&bad, &pv, &spell_vk, CURRENT_VERSION, Some(pubkey)).is_err());
        assert!(
            verify_spell_proof(
                &proof[..1279],
                &pv,
                &spell_vk,
                CURRENT_VERSION,
                Some(pubkey)
            )
            .is_err()
        );
    }

    #[test]
    fn v0_public_values_are_bincode_of_the_hex_vk_and_spell() {
        let vk = [7u8; 32];
        let spell = NormalizedSpell::default();
        let v0 = to_serialized_pv(V0, &vk, Chain::Bitcoin, &spell);
        assert_eq!(v0, bincode::serialize(&(vk_hex(&vk), &spell)).unwrap());
        assert_eq!(v0[..8], 66u64.to_le_bytes());
        assert_eq!(&v0[8..74], vk_hex(&vk).as_bytes());

        for version in V1..=V14 {
            let cbor = to_serialized_pv(version, &vk, Chain::Bitcoin, &spell);
            assert_eq!(cbor[..3], [0x82, 0x78, 66], "v{version}");
            assert_ne!(cbor, v0, "v{version}");
        }
        let v15 = to_serialized_pv(V15, &vk, Chain::Bitcoin, &spell);
        assert_eq!(v15[0], 0x82, "v15");
        assert_eq!(v15, to_serialized_pv(V15, &vk, Chain::Ethereum, &spell));
        assert_ne!(v15, v0, "v15");

        let v16_btc = to_serialized_pv(CURRENT_VERSION, &vk, Chain::Bitcoin, &spell);
        let v16_eth = to_serialized_pv(CURRENT_VERSION, &vk, Chain::Ethereum, &spell);
        assert_eq!(v16_btc[0], 0x83, "v16");
        assert_eq!(v16_eth[0], 0x83, "v16");
        assert_ne!(v16_btc, v16_eth);
        assert_ne!(v16_btc, v15);
    }

    #[test]
    fn future_versions_are_unsupported() {
        let err = verify_spell_proof(&[], &[], &[0; 32], CURRENT_VERSION + 1, None).unwrap_err();
        assert_eq!(
            err.downcast_ref::<UnsupportedSpellVersion>(),
            Some(&UnsupportedSpellVersion(CURRENT_VERSION + 1))
        );
    }

    #[cfg(not(feature = "pre-v16-groth16"))]
    #[test]
    fn pre_v16_proofs_need_the_guest_feature() {
        let err = verify_spell_proof(&[], &[], &V15_SPELL_VK, V15, None).unwrap_err();
        assert!(err.to_string().contains("pre-v16-groth16"), "{err}");
    }

    #[test]
    fn default_pins_are_unfinalized_sentinels() {
        let pins = VerificationPins::default();
        assert_eq!(pins.teevm_canister_id, MAINNET_TEEVM_PRINCIPAL.as_slice());
        assert!(pins.test_attestation_key.is_none());
        assert!(pins.v16_falcon_pubkey.is_none());
        assert_eq!(pins.scrolls_bitcoin_vk, [0; 32]);
        assert_eq!(pins.scrolls_litecoin_vk, [0; 32]);
        assert_eq!(pins.scrolls_dogecoin_vk, [0; 32]);
        assert_eq!(pins.cardano_vkey_hash, [0; 28]);
        assert!(pins.v16_cardano_script.is_empty());
        assert_eq!(pins.pre_v16_burn_script_hash, PRE_V16_BURN_SCRIPT_HASH);
        assert_eq!(pins.finality_vkeys.ethereum, ETHEREUM_FINALITY);
        assert_eq!(
            VerificationPins::from_deployment_pins(&V16DeploymentPins::default()),
            pins
        );
    }

    #[test]
    fn deployment_pins_map_onto_verification_pins() {
        let deployment = V16DeploymentPins {
            v16_falcon_pubkey: Some(vec![1; 1793]),
            scrolls_bitcoin_vk: Some([2; 32]),
            scrolls_litecoin_vk: Some([10; 32]),
            scrolls_dogecoin_vk: Some([9; 32]),
            cardano_vkey_hash: Some([3; 28]),
            bitcoin_finality_vkey: Some(vec![4; 1793]),
            litecoin_finality_vkey: Some(vec![5; 1793]),
            dogecoin_finality_vkey: Some(vec![6; 1793]),
            cardano_finality_vkey: Some(vec![7; 1793]),
            ethereum_finality_vkey: Some(vec![8; 1793]),
            ..Default::default()
        };
        let pins = VerificationPins::from_deployment_pins(&deployment);
        assert_eq!(pins.v16_falcon_pubkey, Some(vec![1; 1793]));
        assert_eq!(pins.scrolls_bitcoin_vk, [2; 32]);
        assert_eq!(pins.scrolls_litecoin_vk, [10; 32]);
        assert_eq!(pins.scrolls_dogecoin_vk, [9; 32]);
        assert_eq!(pins.cardano_vkey_hash, [3; 28]);
        assert_eq!(pins.finality_vkeys.bitcoin, Some(vec![4; 1793]));
        assert_eq!(pins.finality_vkeys.litecoin, Some(vec![5; 1793]));
        assert_eq!(pins.finality_vkeys.dogecoin, Some(vec![6; 1793]));
        assert_eq!(pins.finality_vkeys.cardano, Some(vec![7; 1793]));
        assert_eq!(pins.finality_vkeys.ethereum.vkey, Some(vec![8; 1793]));
        assert_eq!(
            pins.finality_vkeys.ethereum.charms,
            ETHEREUM_FINALITY.charms
        );
    }

    #[test]
    fn chain_names() {
        assert_eq!(Chain::Bitcoin.as_ref(), "bitcoin");
        assert_eq!(Chain::Cardano.as_ref(), "cardano");
        assert_eq!(Chain::Dogecoin.as_ref(), "dogecoin");
        assert_eq!(Chain::Ethereum.as_ref(), "ethereum");
        assert_eq!(Chain::Litecoin.as_ref(), "litecoin");
    }

    #[test]
    fn chain_name_from_str() {
        assert_eq!(Chain::from_str("bitcoin").unwrap(), Chain::Bitcoin);
        assert_eq!(Chain::from_str("cardano").unwrap(), Chain::Cardano);
        assert_eq!(Chain::from_str("dogecoin").unwrap(), Chain::Dogecoin);
        assert_eq!(Chain::from_str("ethereum").unwrap(), Chain::Ethereum);
        assert_eq!(Chain::from_str("litecoin").unwrap(), Chain::Litecoin);
    }

    #[test]
    fn chain_name_deserialize() {
        assert_eq!(
            serde_json::from_str::<Chain>(r#""bitcoin""#).unwrap(),
            Chain::Bitcoin
        );
        assert_eq!(
            serde_json::from_str::<Chain>(r#""cardano""#).unwrap(),
            Chain::Cardano
        );
    }

    #[test]
    fn chain_name_serialize() {
        assert_eq!(
            serde_json::to_string(&Chain::Bitcoin).unwrap(),
            r#""bitcoin""#
        );
        assert_eq!(
            serde_json::to_string(&Chain::Cardano).unwrap(),
            r#""cardano""#
        );
    }

    #[test]
    fn ser_to_json() {
        let c_tx_hex = "84a400d901028182582011a2338987035057f6c36286cf5aadc02573059b2cde9790017eb4e148f0c67a0001828258390174f84e13070bb755eaa01cb717da8c7450daf379948e979f6de99d26ba89ff199fde572546b9a044eb129ad2edb184bd79cde63ab4b47aec1a01312d008258390184f1c3b1fff5241088acc4ce0aec81f45a71a70e35c94e30a70b7cdfeb0785cdec744029db6b4f344b1123497c9cabfeeb94af20fcfddfe01a33e578fd021a000299e90758201e8eb8575d879922d701c12daa7366cb71b6518a9500e083a966a8e66b56ed23a10081825820ea444825bbd5cc97b6c795437849fe55694b52e2f51485ac76ca2d9f991e83305840d59db4fa0b4bb233504f5e6826261a2e18b2e22cb3df4f631ab77d94d62e8df3200536271f3f3a625bc86919714972964f070f909f145b342f2889f58ccc210ff5a11902a2a1636d736765546f6b656f";

        let b_tx_hex = "0200000000010115ccf0534b7969e5ac0f4699e51bf7805168244057059caa333397fcf8a9acdd0000000000fdffffff027a6faf85150000001600147b458433d0c04323426ef88365bd4cfef141ac7520a107000000000022512087a397fc19d816b6f938dad182a54c778d2d5db8b31f4528a758b989d42f0b78024730440220072d64b2e3bbcd27bd79cb8859c83ca524dad60dc6310569c2a04c997d116381022071d4df703d037a9fe16ccb1a2b8061f10cda86ccbb330a49c5dcc95197436c960121030db9616d96a7b7a8656191b340f77e905ee2885a09a7a1e80b9c8b64ec746fb300000000";

        let c_tx: Tx = Tx::try_from(c_tx_hex).unwrap();
        let Tx::Cardano(_) = c_tx.clone() else {
            unreachable!("not a cardano tx: {c_tx:?}")
        };
        let b_tx: Tx = Tx::try_from(b_tx_hex).unwrap();
        let Tx::Bitcoin(_) = b_tx.clone() else {
            unreachable!("not a bitcoin tx: {b_tx:?}")
        };

        let v = vec![b_tx, c_tx];
        let json_str = serde_json::to_string_pretty(&v).unwrap();
        eprintln!("{json_str}");
    }

    #[test]
    fn ser_to_cbor() {
        let c_tx_hex = "84a400d901028182582011a2338987035057f6c36286cf5aadc02573059b2cde9790017eb4e148f0c67a0001828258390174f84e13070bb755eaa01cb717da8c7450daf379948e979f6de99d26ba89ff199fde572546b9a044eb129ad2edb184bd79cde63ab4b47aec1a01312d008258390184f1c3b1fff5241088acc4ce0aec81f45a71a70e35c94e30a70b7cdfeb0785cdec744029db6b4f344b1123497c9cabfeeb94af20fcfddfe01a33e578fd021a000299e90758201e8eb8575d879922d701c12daa7366cb71b6518a9500e083a966a8e66b56ed23a10081825820ea444825bbd5cc97b6c795437849fe55694b52e2f51485ac76ca2d9f991e83305840d59db4fa0b4bb233504f5e6826261a2e18b2e22cb3df4f631ab77d94d62e8df3200536271f3f3a625bc86919714972964f070f909f145b342f2889f58ccc210ff5a11902a2a1636d736765546f6b656f";

        let b_tx_hex = "0200000000010115ccf0534b7969e5ac0f4699e51bf7805168244057059caa333397fcf8a9acdd0000000000fdffffff027a6faf85150000001600147b458433d0c04323426ef88365bd4cfef141ac7520a107000000000022512087a397fc19d816b6f938dad182a54c778d2d5db8b31f4528a758b989d42f0b78024730440220072d64b2e3bbcd27bd79cb8859c83ca524dad60dc6310569c2a04c997d116381022071d4df703d037a9fe16ccb1a2b8061f10cda86ccbb330a49c5dcc95197436c960121030db9616d96a7b7a8656191b340f77e905ee2885a09a7a1e80b9c8b64ec746fb300000000";

        let c_tx: Tx = Tx::try_from(c_tx_hex).unwrap();
        let b_tx: Tx = Tx::try_from(b_tx_hex).unwrap();

        let v0 = vec![b_tx, c_tx];
        let v0_cbor = ciborium::Value::serialized(&v0).unwrap();

        let v1: Vec<Tx> = ciborium::Value::deserialized(&v0_cbor).unwrap();
        let v1_cbor = ciborium::Value::serialized(&v1).unwrap();
        assert_eq!(v0, v1);
        assert_eq!(v0_cbor, v1_cbor);
    }
}

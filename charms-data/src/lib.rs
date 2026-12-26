//! Core Charms types shared by apps, the client, and the spell checker.
//!
//! [`Transaction`], [`App`], [`Charms`], and [`Data`] are the values an app contract
//! receives. [`util`] reads and writes those values as CBOR.

#![warn(missing_docs)]

use anyhow::{Result, anyhow, ensure};
use ark_std::{
    cmp::Ordering,
    collections::BTreeMap,
    format,
    str::FromStr,
    string::{String, ToString},
    vec::Vec,
};
use ciborium::Value;
use core::{convert::TryInto, fmt};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer, de,
    de::{DeserializeOwned, SeqAccess, Visitor},
    ser::SerializeTuple,
};
use serde_with::{Bytes, IfIsHumanReadable, hex::Hex, serde_as};

/// CBOR serialization helpers for Charms values.
pub mod util;

/// Macro to check a condition and return false (early) if it does not hold.
/// This is useful for checking pre-requisite conditions in predicate-type functions.
/// Inspired by the `ensure!` macro from the `anyhow` crate.
/// The function must return a boolean.
/// Example:
/// ```rust
/// use charms_data::check;
///
/// fn b_is_multiple_of_a(a: u32, b: u32) -> bool {
///     check!(a <= b && a != 0);    // returns false early if `a` is greater than `b` or `a` is zero
///     match b % a {
///         0 => true,
///         _ => false,
///     }
/// }
#[macro_export]
macro_rules! check {
    ($condition:expr) => {
        if !$condition {
            eprintln!("condition does not hold: {}", stringify!($condition));
            return false;
        }
    };
}

/// Represents a transaction involving Charms.
/// A Charms transaction sits on top of a Bitcoin transaction. Therefore, it transforms a set of
/// input UTXOs into a set of output UTXOs.
/// A Charms transaction may also reference other valid UTXOs that are not being spent or created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Transaction {
    /// Input UTXOs.
    pub ins: Vec<(UtxoId, Charms)>,
    /// Reference UTXOs.
    pub refs: Vec<(UtxoId, Charms)>,
    /// Output charms.
    pub outs: Vec<Charms>,
    /// Amounts of native coin in inputs
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coin_ins: Option<Vec<NativeOutput>>,
    /// Amounts of native coin in outputs
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coin_outs: Option<Vec<NativeOutput>>,
    /// Previous transactions (creating outputs spent by this transaction) by transaction ID.
    pub prev_txs: BTreeMap<TxId, Data>,
    /// All apps used in this transaction with their public inputs.
    pub app_public_inputs: BTreeMap<App, Data>,
}

/// Native coin moved by a Charms transaction.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NativeOutput {
    /// Amount of native coin in the chain's smallest unit.
    pub amount: u64,
    /// Destination bytes. Human-readable encodings use hex.
    #[serde_as(as = "IfIsHumanReadable<Hex>")]
    pub dest: Vec<u8>,
    /// Optional extra data attached to the coin output.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub content: Option<Data>,
}

/// Charms are tokens, NFTs or instances of arbitrary app state.
/// This type alias represents a collection of charms.
/// Structurally it is a map of `app -> data`.
pub type Charms = BTreeMap<App, Data>;

/// ID of a UTXO (Unspent Transaction Output) in the underlying ledger system (e.g. Bitcoin).
/// A UTXO ID is a pair of `(transaction ID, index of the output)`.
#[cfg_attr(any(test, feature = "test"), derive(test_strategy::Arbitrary))]
#[derive(Clone, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct UtxoId(
    /// Transaction that created the output.
    pub TxId,
    /// Index of the output in that transaction.
    pub u32,
);

impl UtxoId {
    /// Convert to a byte array (of 36 bytes).
    pub fn to_bytes(&self) -> [u8; 36] {
        let mut bytes = [0u8; 36];
        bytes[..32].copy_from_slice(&self.0.0); // Copy TxId
        bytes[32..].copy_from_slice(&self.1.to_le_bytes()); // Copy index as little-endian
        bytes
    }

    /// Create `UtxoId` from a byte array (of 36 bytes).
    pub fn from_bytes(bytes: [u8; 36]) -> Self {
        let mut txid_bytes = [0u8; 32];
        txid_bytes.copy_from_slice(&bytes[..32]);
        let index = u32::from_le_bytes(bytes[32..].try_into().expect("exactly 4 bytes expected"));
        UtxoId(TxId(txid_bytes), index)
    }

    fn to_string_internal(&self) -> String {
        format!("{}:{}", self.0.to_string(), self.1)
    }
}

impl FromStr for UtxoId {
    type Err = anyhow::Error;

    /// Try to create `UtxoId` from a string in the format `txid_hex:index`.
    /// Example:
    /// ```
    /// use std::str::FromStr;
    /// use charms_data::UtxoId;
    /// let utxo_id = UtxoId::from_str("92077a14998b31367efeec5203a00f1080facdb270cbf055f09b66ae0a273c7d:3").unwrap();
    /// ```
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 2 {
            return Err(anyhow!("expected format: txid_hex:index"));
        }

        let txid = TxId::from_str(parts[0])?;

        let index = parts[1]
            .parse::<u32>()
            .map_err(|e| anyhow!("invalid index: {}", e))?;

        Ok(UtxoId(txid, index))
    }
}

impl fmt::Display for UtxoId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.to_string_internal().fmt(f)
    }
}

impl fmt::Debug for UtxoId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "UtxoId({})", self.to_string_internal())
    }
}

impl Serialize for UtxoId {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            serializer.serialize_bytes(self.to_bytes().as_ref())
        }
    }
}

impl<'de> Deserialize<'de> for UtxoId {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UtxoIdVisitor;

        impl<'de> Visitor<'de> for UtxoIdVisitor {
            type Value = UtxoId;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a string in format 'txid_hex:index' or a tuple (TxId, u32)")
            }

            // Handle human-readable format ("txid_hex:index")
            fn visit_str<E>(self, value: &str) -> Result<UtxoId, E>
            where
                E: de::Error,
            {
                UtxoId::from_str(value).map_err(E::custom)
            }

            // Handle non-human-readable byte format [u8; 36]
            fn visit_bytes<E>(self, v: &[u8]) -> core::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(UtxoId::from_bytes(v.try_into().map_err(|e| {
                    E::custom(format!("invalid utxo_id bytes: {}", e))
                })?))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(UtxoIdVisitor)
        } else {
            deserializer.deserialize_bytes(UtxoIdVisitor)
        }
    }
}

/// CBOR preimage of `(tx_in_0, script_pubkeys)` signed for a Scrolls spend.
pub fn signed_scroll_script_pubkeys_preimage(
    tx_in_0: &UtxoId,
    script_pubkeys: &impl Serialize,
) -> Result<Vec<u8>> {
    util::write(&(tx_in_0, script_pubkeys))
}

/// Bitcoin's coinbase input spends this outpoint: an all-zero txid and vout `0xffffffff`.
/// Every coinbase transaction shares it. `spell_ins` copies it unchanged onto the spell.
pub fn is_null_outpoint(utxo_id: &UtxoId) -> bool {
    utxo_id.0 == TxId([0; 32]) && utxo_id.1 == u32::MAX
}

/// App represents an application that can be used to create, transform or destroy charms (tokens,
/// NFTs and other instances of app data).
///
/// An app is identified by a single character `tag`, a 32-byte `identity` and a 32-byte `vk`
/// (verification key).
/// The `tag` is a single character that represents the type of the app, with two special values:
/// - `TOKEN` (tag `t`) for tokens,
/// - `NFT` (tag `n`) for NFTs.
///
/// Other values of `tag` are perfectly legal. The above ones are special: tokens and NFTs can be
/// transferred without providing the app's implementation (RISC-V binary).
///
/// The `vk` is a 32-byte byte string (hash) that is used to verify proofs that the app's contract
/// is satisfied (against the certain transaction, additional public input and private input).
///
/// The `identity` is a 32-byte byte string (hash) that uniquely identifies the app among other apps
/// implemented using the same code.
#[cfg_attr(any(test, feature = "test"), derive(proptest_derive::Arbitrary))]
#[derive(Clone, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct App {
    /// App kind. [`TOKEN`], [`NFT`], and [`SCROLL`] are the built-in tags.
    pub tag: char,
    /// Distinguishes apps that share a verification key.
    pub identity: B32,
    /// Verification key. Immutable apps use `SHA256(wasm)`. Versioned apps use `SHA256(public key)`.
    pub vk: B32,
}

impl FromStr for App {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // Split the string at '/'
        let mut parts = value.split('/').collect::<Vec<&str>>();
        let mut parts = parts.as_mut_slice();
        ensure!(parts.len() >= 3);
        if parts[0].is_empty() && parts[1].is_empty() {
            parts = &mut parts[1..];
            parts[0] = "/";
        }
        ensure!(
            parts.len() == 3,
            "expected format: tag_char/identity_hex/vk_hex"
        );

        let tag = char::from_str(parts[0]).map_err(|e| anyhow!(e))?;

        let identity = B32::from_str(parts[1]).map_err(|e| anyhow!(e))?;

        let vk = B32::from_str(parts[2]).map_err(|e| anyhow!(e))?;

        Ok(App { tag, identity, vk })
    }
}

impl fmt::Display for App {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}/{}", self.tag, self.identity, self.vk)
    }
}

impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "App({}/{}/{})", self.tag, self.identity, self.vk)
    }
}

impl Serialize for App {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            let mut s = serializer.serialize_tuple(3)?;
            s.serialize_element(&self.tag)?;
            s.serialize_element(&self.identity)?;
            s.serialize_element(&self.vk)?;
            s.end()
        }
    }
}

impl<'de> Deserialize<'de> for App {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AppVisitor;

        impl<'de> Visitor<'de> for AppVisitor {
            type Value = App;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a string in format 'tag_char/identity_hex/vk_hex' or a struct with tag, identity and vk fields")
            }

            // Handle human-readable format ("tag_char/identity_hex/vk_hex")
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                App::from_str(value).map_err(E::custom)
            }

            fn visit_seq<A>(self, mut seq: A) -> core::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let tag = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::missing_field("tag"))?;
                let identity = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::missing_field("identity"))?;
                let vk = seq
                    .next_element()?
                    .ok_or_else(|| de::Error::missing_field("vk"))?;

                Ok(App { tag, identity, vk })
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(AppVisitor)
        } else {
            deserializer.deserialize_tuple(3, AppVisitor)
        }
    }
}

/// ID (hash) of a transaction in the underlying ledger (Bitcoin).
#[cfg_attr(any(test, feature = "test"), derive(proptest_derive::Arbitrary))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct TxId(
    /// Transaction hash in wire byte order. Display and `FromStr` reverse the bytes.
    pub [u8; 32],
);

impl TxId {
    fn to_string_internal(&self) -> String {
        let mut txid = self.0;
        txid.reverse();
        hex::encode(&txid)
    }
}

impl FromStr for TxId {
    type Err = anyhow::Error;

    /// Try to create `TxId` from a string of 64 hex characters.
    /// Note that string representation of transaction IDs in Bitcoin is reversed, and so is ours
    /// (for compatibility).
    ///
    /// Example:
    /// ```
    /// use std::str::FromStr;
    /// use charms_data::TxId;
    /// let tx_id = TxId::from_str("92077a14998b31367efeec5203a00f1080facdb270cbf055f09b66ae0a273c7d").unwrap();
    /// ```
    fn from_str(s: &str) -> Result<Self> {
        ensure!(s.len() == 64, "expected 64 hex characters");
        let bytes = hex::decode(s).map_err(|e| anyhow!("invalid txid hex: {}", e))?;
        let mut txid: [u8; 32] = bytes.try_into().expect("exactly 32 bytes expected");
        txid.reverse();
        Ok(TxId(txid))
    }
}

impl fmt::Display for TxId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.to_string_internal().fmt(f)
    }
}

impl fmt::Debug for TxId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "TxId({})", self.to_string_internal())
    }
}

impl Serialize for TxId {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for TxId {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct TxIdVisitor;

        impl<'de> Visitor<'de> for TxIdVisitor {
            type Value = TxId;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a string of 64 hex characters or a byte array of 32 bytes")
            }

            // Handle human-readable format ("txid_hex")
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                TxId::from_str(value).map_err(E::custom)
            }

            // Handle non-human-readable byte format [u8; 32]
            fn visit_bytes<E>(self, v: &[u8]) -> core::result::Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(TxId(v.try_into().map_err(|e| {
                    E::custom(format!("invalid txid bytes: {}", e))
                })?))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(TxIdVisitor)
        } else {
            deserializer.deserialize_bytes(TxIdVisitor)
        }
    }
}

/// 32-byte byte string (e.g. a hash, like SHA256).
#[cfg_attr(any(test, feature = "test"), derive(proptest_derive::Arbitrary))]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct B32(
    /// The 32 bytes.
    pub [u8; 32],
);

impl FromStr for B32 {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ensure!(s.len() == 64, "expected 64 hex characters");
        let bytes = hex::decode(s).map_err(|e| anyhow!("invalid hex: {}", e))?;
        let hash: [u8; 32] = bytes.try_into().expect("exactly 32 bytes expected");
        Ok(B32(hash))
    }
}

impl AsRef<[u8]> for B32 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for B32 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        hex::encode(&self.0).fmt(f)
    }
}

impl fmt::Debug for B32 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Bytes32({})", hex::encode(&self.0))
    }
}

impl Serialize for B32 {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            let mut seq = serializer.serialize_tuple(32)?;
            for &byte in &self.0 {
                seq.serialize_element(&byte)?;
            }
            seq.end()
        }
    }
}

impl<'de> Deserialize<'de> for B32 {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct B32Visitor;

        impl<'de> Visitor<'de> for B32Visitor {
            type Value = B32;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a string of 64 hex characters or a sequence of 32 bytes")
            }

            // Handle human-readable format ("hex")
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                B32::from_str(value).map_err(E::custom)
            }

            // Handle non-human-readable byte format [u8; 32]
            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut bytes = [0u8; 32];
                for i in 0..32 {
                    bytes[i] = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &"32 elements"))?;
                }

                // Check if there are extra elements
                if seq.next_element::<u8>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(33, &"exactly 32 elements"));
                }

                Ok(B32(bytes))
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_str(B32Visitor)
        } else {
            deserializer.deserialize_tuple(32, B32Visitor)
        }
    }
}

/// Represents a data value that is guaranteed to be serialized/deserialized to/from CBOR.
#[derive(Clone, Serialize, Deserialize)]
pub struct Data(Value);

impl PartialEq for Data {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Data {}

impl PartialOrd for Data {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Data {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_cbor_value(&self.0, &other.0)
    }
}

fn value_discriminant_rank(value: &Value) -> u8 {
    match value {
        Value::Integer(_) => 0,
        Value::Bytes(_) => 1,
        Value::Float(_) => 2,
        Value::Text(_) => 3,
        Value::Bool(_) => 4,
        Value::Null => 5,
        Value::Tag(_, _) => 6,
        Value::Array(_) => 7,
        Value::Map(_) => 8,
        _ => 9,
    }
}

fn cmp_cbor_value(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Integer(a), Value::Integer(b)) => a.cmp(b),
        (Value::Bytes(a), Value::Bytes(b)) => a.cmp(b),
        (Value::Float(a), Value::Float(b)) => {
            let norm = |x: f64| if x == 0.0 { 0.0 } else { x };
            norm(*a).total_cmp(&norm(*b))
        }
        (Value::Text(a), Value::Text(b)) => a.cmp(b),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Tag(t1, v1), Value::Tag(t2, v2)) => {
            t1.cmp(t2).then_with(|| cmp_cbor_value(v1, v2))
        }
        (Value::Array(a), Value::Array(b)) => {
            for (x, y) in a.iter().zip(b.iter()) {
                match cmp_cbor_value(x, y) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            a.len().cmp(&b.len())
        }
        (Value::Map(a), Value::Map(b)) => {
            for ((k1, v1), (k2, v2)) in a.iter().zip(b.iter()) {
                match cmp_cbor_value(k1, k2).then_with(|| cmp_cbor_value(v1, v2)) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            a.len().cmp(&b.len())
        }
        _ => value_discriminant_rank(a)
            .cmp(&value_discriminant_rank(b))
            .then_with(|| {
                let a_bytes = util::write(a).unwrap_or_default();
                let b_bytes = util::write(b).unwrap_or_default();
                a_bytes.cmp(&b_bytes)
            }),
    }
}

impl Data {
    /// Create an empty data value.
    pub fn empty() -> Self {
        Self(Value::Null)
    }

    /// Check if the data value is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_null()
    }

    /// Try to cast to a value of a deserializable type (implementing
    /// `serde::de::DeserializeOwned`).
    pub fn value<T: DeserializeOwned>(&self) -> Result<T> {
        self.0
            .deserialized()
            .map_err(|e| anyhow!("deserialization error: {}", e))
    }

    /// Serialize to bytes.
    pub fn bytes(&self) -> Vec<u8> {
        util::write(&self).expect("serialization is expected to succeed")
    }

    /// Decode a CBOR [`Data`] value from `bytes`.
    pub fn try_from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        Ok(Self(util::read(bytes)?))
    }
}

impl<T> From<&T> for Data
where
    T: Serialize,
{
    fn from(value: &T) -> Self {
        Self(Value::serialized(value).expect("casting to a CBOR Value is expected to succeed"))
    }
}

impl Default for Data {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for Data {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Data({})", format!("{:?}", &self.0))
    }
}

/// Special `App.tag` value for fungible tokens. See [`App`] for more details.
pub const TOKEN: char = 't';
/// Special `App.tag` value for non-fungible tokens (NFTs). See [`App`] for more details.
pub const NFT: char = 'n';
/// Special `App.tag` value for scrolls: Bitcoin outputs with such charms can only be created at
/// Scrolls addresses. It works as any other non-token app for Cardano.
pub const SCROLL: char = 's';

/// Check if the transaction is a simple transfer of assets specified by `app`.
pub fn is_simple_transfer(app: &App, tx: &Transaction) -> bool {
    match app.tag {
        TOKEN => token_amounts_balanced(app, tx),
        NFT => nft_state_preserved(app, tx),
        _ => false,
    }
}

/// Check if the provided app's token amounts are balanced in the transaction. This means that the
/// sum of the token amounts in the `tx` inputs is equal to the sum of the token amounts in the `tx`
/// outputs.
pub fn token_amounts_balanced(app: &App, tx: &Transaction) -> bool {
    match (
        sum_token_amount(app, tx.ins.iter().map(|(_, v)| v)),
        sum_token_amount(app, tx.outs.iter()),
    ) {
        (Ok(amount_in), Ok(amount_out)) => amount_in == amount_out,
        (..) => false,
    }
}

/// Check if the NFT states are preserved in the transaction. This means that the NFTs (created by
/// the provided `app`) in the `tx` inputs are the same as the NFTs in the `tx` outputs.
pub fn nft_state_preserved(app: &App, tx: &Transaction) -> bool {
    let nft_states_in = app_state_multiset(app, tx.ins.iter().map(|(_, v)| v));
    let nft_states_out = app_state_multiset(app, tx.outs.iter());

    nft_states_in == nft_states_out
}

/// Deprecated. Use [charm_values] instead.
#[deprecated(since = "0.7.0", note = "use `charm_values` instead")]
pub fn app_datas<'a>(
    app: &'a App,
    strings_of_charms: impl Iterator<Item = &'a Charms>,
) -> impl Iterator<Item = &'a Data> {
    charm_values(app, strings_of_charms)
}

/// Iterate over all charm values of a given app (charm key) in the given outputs
/// (strings of charms).
pub fn charm_values<'a>(
    app: &'a App,
    strings_of_charms: impl Iterator<Item = &'a Charms>,
) -> impl Iterator<Item = &'a Data> {
    strings_of_charms.filter_map(|charms| charms.get(app))
}

fn app_state_multiset<'a>(
    app: &App,
    strings_of_charms: impl Iterator<Item = &'a Charms>,
) -> BTreeMap<&'a Data, usize> {
    strings_of_charms
        .filter_map(|charms| charms.get(app))
        .fold(BTreeMap::new(), |mut r, s| {
            match r.get_mut(s) {
                Some(count) => *count += 1,
                None => {
                    r.insert(s, 1);
                }
            }
            r
        })
}

/// Sum the token amounts in the provided `strings_of_charms`.
pub fn sum_token_amount<'a>(
    app: &App,
    strings_of_charms: impl Iterator<Item = &'a Charms>,
) -> Result<u64> {
    ensure!(app.tag == TOKEN);
    strings_of_charms.fold(Ok(0u64), |amount, charms| match charms.get(app) {
        Some(state) => amount?
            .checked_add(state.value::<u64>()?)
            .ok_or_else(|| anyhow!("token amount overflow")),
        None => amount,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;
    use proptest::prelude::*;
    use test_strategy::proptest;

    #[proptest]
    fn doesnt_crash(s: String) {
        let _ = TxId::from_str(&s);
    }

    #[proptest]
    fn txid_roundtrip(txid: TxId) {
        let s = txid.to_string();
        let txid2 = TxId::from_str(&s).unwrap();
        prop_assert_eq!(txid, txid2);
    }

    #[proptest]
    fn vk_serde_roundtrip(vk: B32) {
        let bytes = util::write(&vk).unwrap();
        let vk2 = util::read(bytes.as_slice()).unwrap();
        prop_assert_eq!(vk, vk2);
    }

    #[proptest]
    fn vk_serde_json_roundtrip(vk: App) {
        let json_str = serde_json::to_string(&vk).unwrap();
        // dbg!(&json_str);
        let vk2 = serde_json::from_str(&json_str).unwrap();
        prop_assert_eq!(vk, vk2);
    }

    #[proptest]
    fn vk_serde_yaml_roundtrip(vk: App) {
        let yaml_str = serde_yaml::to_string(&vk).unwrap();
        // dbg!(&yaml_str);
        let vk2 = serde_yaml::from_str(&yaml_str).unwrap();
        prop_assert_eq!(vk, vk2);
    }

    #[proptest]
    fn app_serde_roundtrip(app: App) {
        let bytes = util::write(&app).unwrap();
        let app2 = util::read(bytes.as_slice()).unwrap();
        prop_assert_eq!(app, app2);
    }

    #[proptest]
    fn utxo_id_serde_roundtrip(utxo_id: UtxoId) {
        let bytes = util::write(&utxo_id).unwrap();
        let utxo_id2 = util::read(bytes.as_slice()).unwrap();
        prop_assert_eq!(utxo_id, utxo_id2);
    }

    #[proptest]
    fn tx_id_serde_roundtrip(tx_id: TxId) {
        let bytes = util::write(&tx_id).unwrap();
        let tx_id2 = util::read(bytes.as_slice()).unwrap();
        prop_assert_eq!(tx_id, tx_id2);
    }

    #[test]
    fn minimal_txid() {
        let tx_id_bytes: [u8; 32] = [&[1u8], [0u8; 31].as_ref()].concat().try_into().unwrap();
        let tx_id = TxId(tx_id_bytes);
        let tx_id_str = tx_id.to_string();
        let tx_id_str_expected = "0000000000000000000000000000000000000000000000000000000000000001";
        assert_eq!(tx_id_str, tx_id_str_expected);
    }

    #[test]
    fn data_dbg() {
        let v = 42u64;
        let data: Data = Data::from(&v);
        assert_eq!(format!("{:?}", data), format!("Data({:?})", Value::from(v)));

        let data = Data::empty();
        assert_eq!(format!("{:?}", data), "Data(Null)");

        let vec1: Vec<u64> = vec![];
        let data: Data = Data::from(&vec1);
        assert_eq!(format!("{:?}", data), "Data(Array([]))");
    }

    #[test]
    fn data_bytes() {
        let v = ("42u64", 42u64);
        let data = Data::from(&v);
        let value = Value::serialized(&v).expect("serialization should have succeeded");

        let buf = util::write(&value).expect("serialization should have succeeded");

        assert_eq!(data.bytes(), buf);
    }

    #[test]
    fn dummy() {}

    #[test]
    fn scroll_script_pubkey_preimage_binds_the_first_input() {
        let mut scripts = std::collections::BTreeMap::new();
        scripts.insert(
            1u32,
            "0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        );
        let first = UtxoId(TxId([0x11; 32]), 0);
        let other = UtxoId(TxId([0x22; 32]), 7);
        let bound = signed_scroll_script_pubkeys_preimage(&first, &scripts).unwrap();
        let rebound = signed_scroll_script_pubkeys_preimage(&other, &scripts).unwrap();
        let bare = util::write(&scripts).unwrap();
        assert_ne!(bound, rebound);
        assert_ne!(bound, bare);
        let decoded: (UtxoId, std::collections::BTreeMap<u32, String>) =
            util::read(bound.as_slice()).unwrap();
        assert_eq!(decoded.0, first);
        assert_eq!(decoded.1, scripts);
    }

    #[test]
    fn null_outpoint_is_the_shared_coinbase_input() {
        assert!(is_null_outpoint(&UtxoId(TxId([0; 32]), u32::MAX)));
        assert!(!is_null_outpoint(&UtxoId(TxId([0; 32]), 100)));
        assert!(!is_null_outpoint(&UtxoId(TxId([1; 32]), u32::MAX)));
    }

    #[test]
    fn sum_token_amount_rejects_u64_overflow() {
        let app = App {
            tag: TOKEN,
            identity: B32([1; 32]),
            vk: B32([2; 32]),
        };
        let charms = [
            BTreeMap::from([(app.clone(), Data::from(&u64::MAX))]),
            BTreeMap::from([(app.clone(), Data::from(&1u64))]),
        ];
        let err = sum_token_amount(&app, charms.iter()).unwrap_err();
        assert!(err.to_string().contains("token amount overflow"), "{err}");
    }

    #[test]
    fn data_total_order_handles_nan_floats_without_panicking() {
        let neg_nan = Data(Value::Float(-f64::NAN));
        let neg_inf = Data(Value::Float(f64::NEG_INFINITY));
        let neg_zero = Data(Value::Float(-0.0));
        let pos_zero = Data(Value::Float(0.0));
        let one = Data(Value::Float(1.0));
        let pos_inf = Data(Value::Float(f64::INFINITY));
        let pos_nan = Data(Value::Float(f64::NAN));
        let payload_nan = Data(Value::Float(f64::from_bits(0x7ff8_0000_0000_0001)));

        // -0.0 and +0.0 compare equal across Eq, Ord, PartialOrd, and BTreeMap keys.
        assert_eq!(neg_zero, pos_zero);
        assert_eq!(neg_zero.cmp(&pos_zero), Ordering::Equal);
        assert_eq!(pos_zero.cmp(&neg_zero), Ordering::Equal);
        assert_eq!(neg_zero.partial_cmp(&pos_zero), Some(Ordering::Equal));
        let mut map = BTreeMap::new();
        map.insert(&neg_zero, 1usize);
        assert_eq!(map.get(&pos_zero), Some(&1usize));

        let values = vec![
            Data(Value::Integer((-1).into())),
            Data(Value::Integer(0.into())),
            Data(Value::Bytes(vec![1])),
            neg_nan.clone(),
            neg_inf,
            pos_zero.clone(),
            one,
            pos_inf,
            pos_nan.clone(),
            payload_nan.clone(),
            Data(Value::Text("a".into())),
            Data(Value::Bool(false)),
            Data(Value::Bool(true)),
            Data(Value::Null),
            Data(Value::Tag(1, Box::new(Value::Float(f64::NAN)))),
            Data(Value::Array(vec![Value::Float(f64::NAN)])),
            Data(Value::Map(vec![(
                Value::Float(f64::NAN),
                Value::Float(-f64::NAN),
            )])),
        ];

        // Strictly increasing order, reflexive, antisymmetric, transitive, and consistent across
        // Ord, PartialOrd, PartialEq, and Eq.
        for (i, a) in values.iter().enumerate() {
            assert_eq!(a, a);
            assert_eq!(a.cmp(a), Ordering::Equal);
            assert_eq!(a.partial_cmp(a), Some(Ordering::Equal));
            for (j, b) in values.iter().enumerate() {
                let expected = i.cmp(&j);
                assert_eq!(a.cmp(b), expected);
                assert_eq!(a.partial_cmp(b), Some(expected));
                assert_eq!(a == b, expected == Ordering::Equal);
                assert_eq!(b.cmp(a), expected.reverse());
            }
        }
        // Ordering against every element is identical for -0.0 and +0.0.
        for v in &values {
            assert_eq!(neg_zero.cmp(v), pos_zero.cmp(v));
            assert_eq!(v.cmp(&neg_zero), v.cmp(&pos_zero));
        }
    }

    #[test]
    fn nft_state_preserved_handles_nan_and_signed_zero_float_data() {
        let app = App {
            tag: NFT,
            identity: B32([1; 32]),
            vk: B32([2; 32]),
        };
        let nan_state = Data(Value::Array(vec![Value::Float(f64::NAN)]));
        let neg_nan_state = Data(Value::Array(vec![Value::Float(-f64::NAN)]));
        let mut in_charms = Charms::new();
        in_charms.insert(app.clone(), nan_state.clone());

        let tx_preserved = Transaction {
            ins: vec![(UtxoId(TxId([3; 32]), 0), in_charms.clone())],
            refs: vec![],
            outs: vec![in_charms.clone()],
            coin_ins: None,
            coin_outs: None,
            prev_txs: BTreeMap::new(),
            app_public_inputs: BTreeMap::new(),
        };
        assert!(nft_state_preserved(&app, &tx_preserved));
        assert!(is_simple_transfer(&app, &tx_preserved));

        let mut out_different = Charms::new();
        out_different.insert(app.clone(), neg_nan_state);
        let tx_changed = Transaction {
            ins: vec![(UtxoId(TxId([3; 32]), 0), in_charms)],
            refs: vec![],
            outs: vec![out_different],
            coin_ins: None,
            coin_outs: None,
            prev_txs: BTreeMap::new(),
            app_public_inputs: BTreeMap::new(),
        };
        assert!(!nft_state_preserved(&app, &tx_changed));

        // -0.0 input state and +0.0 output state still preserve NFT state for simple transfers.
        let in_neg_zero = Charms::from([(app.clone(), Data(Value::Float(-0.0)))]);
        let out_pos_zero = Charms::from([(app.clone(), Data(Value::Float(0.0)))]);
        let tx_signed_zero = Transaction {
            ins: vec![(UtxoId(TxId([4; 32]), 0), in_neg_zero)],
            refs: vec![],
            outs: vec![out_pos_zero],
            coin_ins: None,
            coin_outs: None,
            prev_txs: BTreeMap::new(),
            app_public_inputs: BTreeMap::new(),
        };
        assert!(nft_state_preserved(&app, &tx_signed_zero));
        assert!(is_simple_transfer(&app, &tx_signed_zero));
    }
}

/// App binaries, private inputs, and versioned-app signatures supplied with a spell.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppInput {
    /// Wasm binaries keyed by verification key, or by wasm hash for a versioned app.
    pub app_binaries: BTreeMap<B32, Vec<u8>>,
    /// Private inputs keyed by app.
    pub app_private_inputs: BTreeMap<App, Data>,
    /// Signatures of Wasm binary hashes for versioned app modules, keyed by app `vk` (which is
    /// the SHA256 of the signing public key).
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub app_signatures: BTreeMap<B32, AppSignature>,
}

/// Identifies a specific version of an app's Wasm binary, signed by the app's owning key.
///
/// For a versioned app, the app's `vk` is the SHA256 of a public key. The corresponding
/// [`AppSignature`] proves that the holder of that key has authorized this particular Wasm
/// binary as the given `version` of the app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedApp {
    /// Version number, as exposed by the `__app_version` export of the Wasm binary.
    pub version: u32,
    /// SHA256 hash of the Wasm binary that implements this version of the app.
    pub wasm_hash: B32,
}

/// Signature on a Wasm binary hash, together with the x-only public key it was produced with.
///
/// The signature scheme is BIP-340 Schnorr over secp256k1. `public_key` is the 32-byte x-only
/// verifying key (BIP-340); `signature` is the 64-byte Schnorr signature over the SHA256 hash
/// of the Wasm binary (i.e. over the corresponding [`VersionedApp::wasm_hash`]). Both fields
/// are typed as fixed-size byte arrays so that bad lengths are rejected at the
/// (de)serialization boundary rather than deep inside signature verification.
#[serde_as]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSignature {
    /// BIP-340 x-only public key (32 bytes).
    pub public_key: B32,
    /// BIP-340 Schnorr signature over the Wasm binary's SHA256 hash (64 bytes).
    #[serde_as(as = "IfIsHumanReadable<Hex, Bytes>")]
    pub signature: [u8; 64],
}

//! CHIP-0020 reference-NFT metadata, admitted and hashed as `CharmsMetadata.check` and
//! `Charms.setMetadata` do.

use anyhow::{Context, anyhow, bail, ensure};
use charms_client::NormalizedSpell;
use charms_data::{App, Data, NFT, TOKEN};
use serde::Deserialize;
use sha3::{Digest, Keccak256};

#[derive(Clone, Debug, PartialEq, Eq)]
/// CHIP-0020 token metadata read from a reference NFT.
pub struct Metadata {
    /// Token name.
    pub name: String,
    /// Token ticker. The NFT field is `ticker`.
    pub symbol: String,
    /// Decimal places.
    pub decimals: u8,
    /// Token description.
    pub description: String,
    /// Token URL.
    pub url: String,
    /// Token image URL.
    pub image: String,
    /// Hash of the image bytes.
    pub image_hash: [u8; 32],
}

#[derive(Deserialize)]
struct Fields {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    ticker: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    image_hash: Option<HashField>,
    #[serde(default)]
    decimals: u8,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum HashField {
    Hex(String),
    Bytes(Vec<u8>),
}

/// The NFT carrying `token`'s metadata.
pub fn reference_nft(token: &App) -> anyhow::Result<App> {
    ensure!(token.tag == TOKEN, "app {token} is not a token");
    Ok(App {
        tag: NFT,
        identity: token.identity.clone(),
        vk: token.vk.clone(),
    })
}

/// The data of the one output of `spell` carrying `nft`.
pub fn created_reference<'a>(spell: &'a NormalizedSpell, nft: &App) -> anyhow::Result<&'a Data> {
    let index = (spell.app_public_inputs.keys())
        .position(|app| app == nft)
        .context("the transaction does not create the reference NFT")?;
    let index = u32::try_from(index)?;
    let mut created = spell.tx.outs.iter().filter_map(|charms| charms.get(&index));
    let data = created
        .next()
        .context("the transaction does not create the reference NFT")?;
    ensure!(
        created.next().is_none(),
        "the transaction creates more than one reference NFT"
    );
    Ok(data)
}

/// Parse and check CHIP-0020 metadata from reference NFT data.
pub fn metadata_from(data: &Data) -> anyhow::Result<Metadata> {
    let fields: Fields = data
        .value()
        .map_err(|e| anyhow!("invalid reference NFT data: {e}"))?;
    let metadata = Metadata {
        name: fields.name,
        symbol: fields.ticker,
        decimals: fields.decimals,
        description: fields.description,
        url: fields.url,
        image: fields.image,
        image_hash: parse_hash(fields.image_hash)?,
    };
    check(&metadata)?;
    Ok(metadata)
}

/// `keccak256(abi.encode(metadata))` of `ICharmsTypes.Metadata`.
pub fn metadata_hash(metadata: &Metadata) -> [u8; 32] {
    keccak(&abi_encode(metadata))
}

/// `keccak256(abi.encode(uint32(tag), identity, vk))`.
pub fn app_key(app: &App) -> [u8; 32] {
    let mut preimage = [0u8; 96];
    preimage[28..32].copy_from_slice(&(app.tag as u32).to_be_bytes());
    preimage[32..64].copy_from_slice(&app.identity.0);
    preimage[64..96].copy_from_slice(&app.vk.0);
    keccak(&preimage)
}

fn check(metadata: &Metadata) -> anyhow::Result<()> {
    ensure!(metadata.name.len() <= 64, "invalid metadata name");
    ensure!(
        (1..=32).contains(&metadata.symbol.len()),
        "invalid metadata symbol"
    );
    ensure!(
        metadata.description.len() <= 256,
        "invalid metadata description"
    );
    ensure!(
        metadata.url.len() <= 128 && allowed_url(&metadata.url),
        "invalid metadata url"
    );
    ensure!(
        image_admitted(&metadata.image, &metadata.image_hash),
        "invalid metadata image"
    );
    Ok(())
}

fn allowed_url(url: &str) -> bool {
    url.is_empty()
        || ["https://", "ipfs://", "ar://", "data:"]
            .iter()
            .any(|p| url.starts_with(p))
}

const IMAGE_SVG_MAX: usize = 256;
const IMAGE_REMOTE_MAX: usize = 128;
const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A zero hash admits only an empty image, a short SVG data URI, or an IPFS CID that commits to
/// the image itself. A nonzero hash admits a short `https`, `ipfs` or `ar` URI.
fn image_admitted(image: &str, hash: &[u8; 32]) -> bool {
    let zero = hash == &[0u8; 32];
    if image.is_empty() {
        return zero;
    }
    if image.starts_with("data:image/svg+xml") {
        return image.len() <= IMAGE_SVG_MAX && zero;
    }
    if zero {
        return image.len() <= IMAGE_REMOTE_MAX && ipfs_content_commitment(image.as_bytes());
    }
    image.len() <= IMAGE_REMOTE_MAX
        && ["https://", "ipfs://", "ar://"]
            .iter()
            .any(|p| image.starts_with(p))
}

fn ipfs_content_commitment(image: &[u8]) -> bool {
    let Some(rest) = image.strip_prefix(b"ipfs://") else {
        return false;
    };
    cid_v0(rest) || cid_v1(rest)
}

/// Base58btc `Qm…`: a SHA-256 multihash.
fn cid_v0(rest: &[u8]) -> bool {
    if rest.len() != 46 {
        return false;
    }
    let mut acc = [0u8; 34];
    for &c in rest {
        let Some(mut carry) = alphabet_index(BASE58, c) else {
            return false;
        };
        for byte in acc.iter_mut().rev() {
            carry += 58 * u32::from(*byte);
            *byte = (carry % 256) as u8;
            carry /= 256;
        }
        if carry != 0 {
            return false;
        }
    }
    acc[0] == 0x12 && acc[1] == 0x20
}

/// Lowercase base32 `b…`: CIDv1 of any codec over a SHA-256 multihash.
fn cid_v1(rest: &[u8]) -> bool {
    if rest.len() != 59 || rest[0] != b'b' {
        return false;
    }
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut n = 0usize;
    let mut out = [0u8; 36];
    for &c in &rest[1..] {
        let Some(v) = alphabet_index(BASE32, c) else {
            return false;
        };
        acc = (acc << 5) + v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[n] = ((acc >> bits) & 0xff) as u8;
            n += 1;
            acc &= (1u32 << bits) - 1;
        }
    }
    if bits != 2 || (acc & 3) != 0 || n != 36 {
        return false;
    }
    out[0] == 0x01 && (0x01..=0x7f).contains(&out[1]) && out[2] == 0x12 && out[3] == 0x20
}

fn alphabet_index(alphabet: &[u8], byte: u8) -> Option<u32> {
    let index = alphabet.iter().position(|&candidate| candidate == byte)?;
    u32::try_from(index).ok()
}

/// An absent, `null`, `""` or `"0x"` hash is zero.
fn parse_hash(field: Option<HashField>) -> anyhow::Result<[u8; 32]> {
    let bytes = match field {
        None => return Ok([0u8; 32]),
        Some(HashField::Bytes(bytes)) => bytes,
        Some(HashField::Hex(text)) => {
            let text = text.strip_prefix("0x").unwrap_or(&text);
            if text.is_empty() {
                return Ok([0u8; 32]);
            }
            hex::decode(text).context("invalid metadata image_hash")?
        }
    };
    match bytes.try_into() {
        Ok(hash) => Ok(hash),
        Err(_) => bail!("invalid metadata image_hash"),
    }
}

fn abi_encode(metadata: &Metadata) -> Vec<u8> {
    let parts = [
        encode_string(&metadata.name),
        encode_string(&metadata.symbol),
        encode_string(&metadata.description),
        encode_string(&metadata.url),
        encode_string(&metadata.image),
    ];
    let mut cursor = 32 * 7;
    let mut offsets = [0usize; 5];
    for (offset, part) in offsets.iter_mut().zip(&parts) {
        *offset = cursor;
        cursor += part.len();
    }
    let mut out = Vec::with_capacity(cursor);
    out.extend(word(offsets[0]));
    out.extend(word(offsets[1]));
    out.extend(word(usize::from(metadata.decimals)));
    out.extend(word(offsets[2]));
    out.extend(word(offsets[3]));
    out.extend(word(offsets[4]));
    out.extend(metadata.image_hash);
    for part in parts {
        out.extend(part);
    }
    out
}

fn encode_string(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = word(bytes.len()).to_vec();
    out.extend_from_slice(bytes);
    let pad = (32 - (bytes.len() % 32)) % 32;
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

fn word(value: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = (value as u64).to_be_bytes();
    out[24..].copy_from_slice(&bytes);
    out
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

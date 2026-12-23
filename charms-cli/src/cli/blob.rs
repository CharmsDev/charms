//! `charms blob put`, `blob get`, and `blob has`.

use crate::cli::{BlobGetParams, BlobHasParams, BlobPutParams, tx::parse_tx_for_chain};
use anyhow::{Context, Result, bail, ensure};
use charms::{
    blobs::{BlobsClient, parse_blob_hash},
    ic::{BlobHttpTransport, CanisterTransport},
};
use charms_client::tx::Chain;
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

/// Reads raw blob bytes from `--file`, `--hex`, or `--tx` (extracting `Extended.spell`).
pub fn load_put_payload(params: &BlobPutParams) -> Result<Vec<u8>> {
    let sources = usize::from(params.file.is_some())
        + usize::from(params.hex.is_some())
        + usize::from(params.tx.is_some());
    ensure!(sources == 1, "pass exactly one of --file, --hex, or --tx");
    if let Some(path) = &params.file {
        let bytes = read_file_or_stdin(path)?;
        ensure!(!bytes.is_empty(), "blob file {} is empty", path.display());
        return Ok(bytes);
    }
    if let Some(hex_str) = &params.hex {
        let trimmed = hex_str.trim();
        let trimmed = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let bytes = hex::decode(trimmed).context("--hex must be valid hex")?;
        ensure!(!bytes.is_empty(), "blob hex must not be empty");
        return Ok(bytes);
    }
    let tx_raw = params.tx.as_deref().expect("checked sources == 1");
    let chain = params.chain;
    ensure!(
        matches!(chain, Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin),
        "--tx on blob put only supports UTXO chains, not {}",
        chain.as_ref()
    );
    let tx = parse_tx_for_chain(chain, tx_raw)?;
    let spell = tx
        .utxo_spell_bytes()
        .context("transaction carries no off-chain spell bytes to upload")?;
    let commitment = tx
        .utxo_spell_commitment()
        .context("transaction carries no 32-byte BLAKE3 OP_RETURN commitment")?;
    let actual = *blake3::hash(spell).as_bytes();
    ensure!(
        actual == commitment,
        "off-chain spell digest {} does not match transaction OP_RETURN commitment {}",
        hex::encode(actual),
        hex::encode(commitment)
    );
    Ok(spell.to_vec())
}

/// Uploads a blob using `client` and returns its lowercase hex BLAKE3 digest.
pub async fn put_with_client<T: CanisterTransport>(
    client: &BlobsClient<T>,
    params: &BlobPutParams,
) -> Result<String> {
    let payload = load_put_payload(params)?;
    let hash = if params.force {
        client.put(&payload).await?
    } else {
        client.ensure_put(&payload).await?
    };
    Ok(hex::encode(hash))
}

/// Fetches a blob using `client` and returns the verified bytes.
pub async fn get_with_client<T: CanisterTransport + BlobHttpTransport>(
    client: &BlobsClient<T>,
    params: &BlobGetParams,
) -> Result<Vec<u8>> {
    let hash = parse_blob_hash(&params.hash)?;
    let Some(bytes) = client.get(&hash).await? else {
        bail!("blob {} not found in charms_blobs", hex::encode(hash));
    };
    Ok(bytes)
}

/// Checks blob existence using `client`.
pub async fn has_with_client<T: CanisterTransport>(
    client: &BlobsClient<T>,
    params: &BlobHasParams,
) -> Result<bool> {
    let hash = parse_blob_hash(&params.hash)?;
    client.has(&hash).await
}

/// Writes fetched blob bytes to `--out` or stdout (raw or hex).
pub fn write_fetched_blob(bytes: &[u8], out: Option<&Path>, raw: bool) -> Result<()> {
    if let Some(path) = out {
        fs::write(charms::utils::open_path(path), bytes)
            .with_context(|| format!("writing blob to {}", path.display()))?;
        return Ok(());
    }
    if raw {
        std::io::stdout().write_all(bytes)?;
    } else {
        println!("{}", hex::encode(bytes));
    }
    Ok(())
}

fn read_file_or_stdin(path: &Path) -> Result<Vec<u8>> {
    let max_bytes = charms::ic::MAX_BLOB_RESPONSE_BYTES;
    if path == Path::new("-") || path == Path::new("/dev/stdin") {
        let mut bytes = Vec::new();
        std::io::Read::take(std::io::stdin(), (max_bytes + 1) as u64)
            .read_to_end(&mut bytes)
            .context("reading blob from stdin")?;
        ensure!(
            bytes.len() <= max_bytes,
            "blob input exceeds maximum allowed size of {max_bytes} bytes"
        );
        return Ok(bytes);
    }
    let file = fs::File::open(charms::utils::open_path(path))
        .with_context(|| format!("opening blob file {}", path.display()))?;
    if let Ok(meta) = file.metadata() {
        ensure!(
            meta.len() <= max_bytes as u64,
            "blob file {} is {} bytes, exceeding maximum allowed size of {max_bytes} bytes",
            path.display(),
            meta.len()
        );
    }
    let mut bytes = Vec::new();
    std::io::Read::take(file, (max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading blob file {}", path.display()))?;
    ensure!(
        bytes.len() <= max_bytes,
        "blob file {} exceeds maximum allowed size of {max_bytes} bytes",
        path.display()
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{BlobsParams, IcEndpointParams, OptionalIdentityParams};
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
        absolute::LockTime, hashes::Hash, transaction::Version,
    };
    use candid::Principal;
    use charms::blobs::{BlobStats, BlobsConfig};
    use charms::ic::CanisterTransport;
    use charms_client::bitcoin_tx::{BitcoinTx, spell_commitment_op_return};
    use serde_bytes::{ByteArray, ByteBuf};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    struct MockBlobs {
        store: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
    }

    impl MockBlobs {
        fn new() -> Self {
            Self {
                store: Mutex::new(BTreeMap::new()),
            }
        }
    }

    impl CanisterTransport for MockBlobs {
        async fn query(&self, _: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>> {
            match method {
                "get" => {
                    let h: ByteArray<32> = candid::decode_one(args)?;
                    let val = self.store.lock().unwrap().get(&h.into_array()).cloned();
                    Ok(candid::encode_one(val.map(ByteBuf::from))?)
                }
                "has" => {
                    let h: ByteArray<32> = candid::decode_one(args)?;
                    let ok = self.store.lock().unwrap().contains_key(&h.into_array());
                    Ok(candid::encode_one(ok)?)
                }
                "stats" => Ok(candid::encode_one(BlobStats {
                    blob_count: 0,
                    total_bytes: 0,
                })?),
                other => bail!("unexpected query {other}"),
            }
        }

        async fn update(&self, _: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>> {
            ensure!(method == "put");
            let blob: ByteBuf = candid::decode_one(args)?;
            let hash = *blake3::hash(&blob).as_bytes();
            self.store.lock().unwrap().insert(hash, blob.into_vec());
            let ok: Result<ByteArray<32>, charms::blobs::PutError> = Ok(ByteArray::new(hash));
            Ok(candid::encode_one(ok)?)
        }
    }

    impl BlobHttpTransport for MockBlobs {
        async fn get(&self, _url: &str) -> Result<(u16, Vec<u8>)> {
            bail!("not used in Candid mode")
        }
    }

    #[tokio::test]
    async fn blob_put_has_get_roundtrip_from_hex_and_extended_tx() {
        let canister = Principal::from_slice(&[0x51; 10]);
        let transport = MockBlobs::new();
        let client = BlobsClient::new(
            &transport,
            BlobsConfig::default().with_canister_id(Some(canister)),
        );

        let payload = b"cli-blob-payload".to_vec();
        let put_params = BlobPutParams {
            file: None,
            hex: Some(hex::encode(&payload)),
            tx: None,
            chain: Chain::Bitcoin,
            force: false,
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
            identity: OptionalIdentityParams::default(),
        };
        let hash_hex = put_with_client(&client, &put_params).await.unwrap();
        assert_eq!(hash_hex, hex::encode(blake3::hash(&payload).as_bytes()));

        let has_params = BlobHasParams {
            hash: hash_hex.clone(),
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
        };
        assert!(has_with_client(&client, &has_params).await.unwrap());

        let get_params = BlobGetParams {
            hash: hash_hex,
            out: None,
            raw: false,
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
        };
        assert_eq!(
            get_with_client(&client, &get_params).await.unwrap(),
            payload
        );

        // Also extracts Extended.spell from a commitment-backed UTXO tx.
        let spell = b"extended-tx-spell-bytes".to_vec();
        let inner = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x11; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: spell_commitment_op_return(&spell),
            }],
        };
        let ext_json =
            serde_json::to_string(&BitcoinTx::extended(inner, Some(spell.clone()), None)).unwrap();
        let tx_put = BlobPutParams {
            file: None,
            hex: None,
            tx: Some(ext_json),
            chain: Chain::Bitcoin,
            force: false,
            blobs: BlobsParams::default(),
            ic: IcEndpointParams::default(),
            identity: OptionalIdentityParams::default(),
        };
        let tx_hash_hex = put_with_client(&client, &tx_put).await.unwrap();
        assert_eq!(tx_hash_hex, hex::encode(blake3::hash(&spell).as_bytes()));
    }
}

//! `charms finality tip`, `finality vkey`, `finality submit-headers`, and `finality certify`.

use crate::cli::{
    FinalityCertifyParams, FinalitySubmitHeadersParams, FinalityTipParams, FinalityVkeyParams,
    tx::parse_tx_for_chain,
};
use anyhow::{Context, Result, bail, ensure};
use charms::{
    finality::{PowFinalityBundle, PowFinalityClient, SubmitHeadersSummary, TipInfo},
    ic::CanisterTransport,
};
use charms_client::{VerificationPins, tx::Chain};
use std::{fs, path::Path};

/// Queries the canonical tip of `params.chain`'s PoW finality canister.
pub async fn tip_with_client<T: CanisterTransport>(
    client: &PowFinalityClient<T>,
    params: &FinalityTipParams,
) -> Result<TipInfo> {
    client.tip(params.chain).await
}

/// Queries the Falcon-1024 verifying key of `params.chain`'s PoW finality canister.
pub async fn vkey_with_client<T: CanisterTransport>(
    client: &PowFinalityClient<T>,
    params: &FinalityVkeyParams,
) -> Result<String> {
    let bytes = client.vkey(params.chain).await?;
    Ok(hex::encode(bytes))
}

/// Parses headers from `--headers-file` and/or repeated `--header` hex flags.
pub fn load_headers(
    headers_file: Option<&Path>,
    inline_headers: &[String],
) -> Result<Vec<Vec<u8>>> {
    let mut headers = Vec::new();
    if let Some(path) = headers_file {
        let text = fs::read_to_string(charms::utils::open_path(path))
            .with_context(|| format!("reading headers file {}", path.display()))?;
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            if let Ok(hex_list) = serde_yaml::from_str::<Vec<String>>(trimmed) {
                for item in hex_list {
                    headers.push(decode_hex_bytes(&item, "header")?);
                }
            } else {
                for line in trimmed.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    headers.push(decode_hex_bytes(line, "header")?);
                }
            }
        }
    }
    for raw in inline_headers {
        headers.push(decode_hex_bytes(raw, "--header")?);
    }
    ensure!(
        !headers.is_empty(),
        "provide at least one header via --header or --headers-file"
    );
    Ok(headers)
}

/// Submits headers to `params.chain`'s PoW finality canister.
pub async fn submit_headers_with_client<T: CanisterTransport>(
    client: &PowFinalityClient<T>,
    params: &FinalitySubmitHeadersParams,
) -> Result<SubmitHeadersSummary> {
    let headers = load_headers(params.headers_file.as_deref(), &params.header)?;
    client.submit_headers(params.chain, &headers).await
}

/// Loads a [`PowFinalityBundle`] from `--proof` or inline `--block-hash` / `--tx-index` /
/// `--merkle-branch` / `--headers-file` flags.
pub fn load_certify_bundle(params: &FinalityCertifyParams) -> Result<PowFinalityBundle> {
    let mut bundle = if let Some(path) = &params.proof {
        ensure!(
            params.block_hash.is_none()
                && params.tx_index.is_none()
                && params.merkle_branch.is_empty(),
            "--proof cannot be combined with --block-hash, --tx-index, or --merkle-branch"
        );
        let data = fs::read(charms::utils::open_path(path))
            .with_context(|| format!("reading finality proof {}", path.display()))?;
        serde_yaml::from_slice::<PowFinalityBundle>(&data)
            .with_context(|| format!("parsing finality proof {}", path.display()))?
    } else {
        let block_hash_hex = params
            .block_hash
            .as_deref()
            .context("pass --proof <PATH> or --block-hash <HEX> with --tx-index <N>")?;
        let tx_index = params
            .tx_index
            .context("--tx-index is required when using --block-hash")?;
        let block_hash = decode_hex_32(block_hash_hex, "--block-hash")?;
        let merkle_branch = params
            .merkle_branch
            .iter()
            .map(|h| decode_hex_32(h, "--merkle-branch"))
            .collect::<Result<Vec<_>>>()?;
        PowFinalityBundle {
            block_hash,
            merkle_branch,
            tx_index,
            headers: Vec::new(),
        }
    };

    if params.headers_file.is_some() || !params.header.is_empty() {
        let extra = load_headers(params.headers_file.as_deref(), &params.header)?;
        bundle.headers.extend(extra);
    }

    Ok(bundle)
}

/// Certifies a UTXO transaction's finality and formats either the updated `Tx` JSON (with
/// `UtxoTx::Extended.finality` attached) or just the `FinalityCert` JSON when `--cert-only`.
pub async fn certify_with_client<T: CanisterTransport>(
    client: &PowFinalityClient<T>,
    params: &FinalityCertifyParams,
    pins: Option<&VerificationPins>,
) -> Result<String> {
    ensure!(
        matches!(
            params.chain,
            Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin
        ),
        "finality certify only supports PoW UTXO chains, not {}",
        params.chain.as_ref()
    );
    let tx = parse_tx_for_chain(params.chain, &params.tx)?;
    let bundle = load_certify_bundle(params)?;
    let certified = client.certify_tx(tx, &bundle, pins).await?;
    if params.cert_only {
        let cert = match &certified {
            charms_client::tx::Tx::Bitcoin(u) => u.finality(),
            charms_client::tx::Tx::Litecoin(u) => u.finality(),
            charms_client::tx::Tx::Dogecoin(u) => u.finality(),
            _ => bail!("expected a UTXO transaction"),
        }
        .context("missing attached finality certificate")?;
        return Ok(serde_json::to_string_pretty(cert)?);
    }
    Ok(serde_json::to_string(&certified)?)
}

fn decode_hex_bytes(raw: &str, label: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    hex::decode(trimmed).with_context(|| format!("{label} must be valid hex"))
}

fn decode_hex_32(raw: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = decode_hex_bytes(raw, label)?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("{label} must be 32 bytes, got {}", v.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{FinalityCanisterParams, IcEndpointParams, OptionalIdentityParams};
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
        absolute::LockTime,
        consensus::encode::serialize_hex,
        hashes::Hash,
        secp256k1::rand::{SeedableRng, rngs::StdRng},
        transaction::Version,
    };
    use candid::{CandidType, Principal};
    use charms::finality::PowFinalityConfig;
    use charms_client::{
        attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
        finality::{
            FinalityCert, bitcoin_finality_message, dogecoin_finality_message,
            litecoin_finality_message,
        },
        tx::{EnchantedTx, Tx},
    };
    use serde::Deserialize;
    use serde_bytes::ByteBuf;

    #[derive(CandidType, Deserialize)]
    struct MockProof {
        tx: ByteBuf,
        block_hash: ByteBuf,
        merkle_branch: Vec<ByteBuf>,
        tx_index: u32,
    }

    #[derive(CandidType, Deserialize)]
    struct MockCert {
        block_height: u64,
        signature: ByteBuf,
    }

    #[derive(CandidType, Deserialize)]
    struct MockSubmitRes {
        accepted: u32,
        tip_height: u64,
        tip_hash: ByteBuf,
    }

    struct MockFinality {
        chain: Chain,
        sk: Vec<u8>,
        pk: Vec<u8>,
    }

    impl CanisterTransport for MockFinality {
        async fn query(&self, _: Principal, method: &str, _: &[u8]) -> Result<Vec<u8>> {
            match method {
                "vkey" => {
                    let res: Result<String, String> = Ok(hex::encode(&self.pk));
                    Ok(candid::encode_one(res)?)
                }
                other => bail!("unexpected query {other}"),
            }
        }

        async fn update(&self, _: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>> {
            match method {
                "submit_headers" => {
                    let headers: Vec<ByteBuf> = candid::decode_one(args)?;
                    let res: Result<MockSubmitRes, String> = Ok(MockSubmitRes {
                        accepted: headers.len() as u32,
                        tip_height: 980_010,
                        tip_hash: ByteBuf::from(vec![0xaa; 32]),
                    });
                    Ok(candid::encode_one(res)?)
                }
                "certify_final" => {
                    let proof: MockProof = candid::decode_one(args)?;
                    let tx: Transaction = bitcoin::consensus::deserialize(&proof.tx)?;
                    let txid = tx.compute_txid().to_byte_array();
                    let height = 980_000;
                    let msg = match self.chain {
                        Chain::Bitcoin => bitcoin_finality_message(&txid, height),
                        Chain::Litecoin => litecoin_finality_message(&txid, height),
                        Chain::Dogecoin => dogecoin_finality_message(&txid, height),
                        _ => unreachable!(),
                    };
                    let sig = sign_falcon_1024(&self.sk, &msg, &mut StdRng::seed_from_u64(7))?;
                    let res: Result<MockCert, String> = Ok(MockCert {
                        block_height: height,
                        signature: ByteBuf::from(sig),
                    });
                    Ok(candid::encode_one(res)?)
                }
                other => bail!("unexpected update {other}"),
            }
        }
    }

    #[tokio::test]
    async fn certify_attaches_verified_finality_to_all_three_utxo_chains() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x33; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let tx_hex = serialize_hex(&tx);

        for chain in [Chain::Bitcoin, Chain::Litecoin, Chain::Dogecoin] {
            let mut rng = StdRng::seed_from_u64(chain as u64 + 100);
            let (sk, pk) = keygen_falcon_1024(&mut rng);
            let canister = Principal::from_slice(&[0x60 + chain as u8; 10]);
            let transport = MockFinality {
                chain,
                sk,
                pk: pk.clone(),
            };
            let cfg = PowFinalityConfig::default()
                .with_canister_for(chain, Some(canister))
                .unwrap();
            let client = PowFinalityClient::new(&transport, cfg);

            let mut pins = VerificationPins::default();
            match chain {
                Chain::Bitcoin => pins.finality_vkeys.bitcoin = Some(pk.clone()),
                Chain::Litecoin => pins.finality_vkeys.litecoin = Some(pk.clone()),
                Chain::Dogecoin => pins.finality_vkeys.dogecoin = Some(pk.clone()),
                _ => unreachable!(),
            }

            let params = FinalityCertifyParams {
                chain,
                tx: tx_hex.clone(),
                proof: None,
                block_hash: Some("11".repeat(32)),
                merkle_branch: vec!["22".repeat(32)],
                tx_index: Some(0),
                headers_file: None,
                header: vec!["00".repeat(80)],
                cert_only: false,
                finality: FinalityCanisterParams::default(),
                ic: IcEndpointParams::default(),
                identity: OptionalIdentityParams::default(),
            };
            let out_json = certify_with_client(&client, &params, Some(&pins))
                .await
                .unwrap();
            let decoded: Tx = serde_json::from_str(&out_json).unwrap();
            assert!(decoded.proven_final_with_pins(&pins));

            let cert_only_params = FinalityCertifyParams {
                cert_only: true,
                ..params
            };
            let cert_json = certify_with_client(&client, &cert_only_params, Some(&pins))
                .await
                .unwrap();
            let cert: FinalityCert = serde_json::from_str(&cert_json).unwrap();
            assert_eq!(cert.block_height, 980_000);
            assert_eq!(cert.signature.len(), 1280);
        }
    }
}

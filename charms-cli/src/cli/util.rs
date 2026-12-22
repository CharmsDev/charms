//! `charms util dest`.

use crate::cli::DestParams;
use charms::spell::deployment_pins;
use charms::tx::{
    bitcoin_tx::{decode_dogecoin_address, decode_litecoin_address},
    cardano_tx::v16_spend_address,
};
use anyhow::{bail, ensure};
use charms_client::{cardano_tx::proxy_script_hash, tx::Chain};
use cml_core::serialization::RawBytesEncoding;
use std::str::FromStr;

const CARDANO_MAINNET: u8 = 1;

/// Prints the hex `dest` for `--addr` or `--apps`.
pub fn dest(params: DestParams) -> anyhow::Result<()> {
    let has_addr = params.addr.is_some();
    let has_apps = !params.apps.is_empty();
    ensure!(
        has_addr != has_apps,
        "exactly one of --addr or --apps must be provided"
    );
    if has_apps {
        match params.chain {
            Some(Chain::Cardano) | None => {}
            Some(Chain::Bitcoin)
            | Some(Chain::Litecoin)
            | Some(Chain::Dogecoin)
            | Some(Chain::Ethereum) => {
                bail!("--apps only works with Cardano");
            }
        }
    }

    let dest_bytes = if let Some(addr) = &params.addr {
        dest_from_addr(addr, params.chain)?
    } else {
        dest_from_apps(&params.apps)?
    };

    println!("{}", hex::encode(dest_bytes));
    Ok(())
}

fn dest_from_addr(addr: &str, chain: Option<Chain>) -> anyhow::Result<Vec<u8>> {
    match chain {
        Some(Chain::Bitcoin) => bitcoin_dest(addr),
        Some(Chain::Cardano) => cardano_dest(addr),
        Some(Chain::Dogecoin) => dogecoin_dest(addr),
        Some(Chain::Ethereum) => ethereum_dest(addr),
        Some(Chain::Litecoin) => litecoin_dest(addr),
        None => {
            // Auto-detect: try Cardano first (bech32 with addr/addr_test prefix),
            // then Bitcoin
            if let Ok(bytes) = cardano_dest(addr) {
                return Ok(bytes);
            }
            if let Ok(bytes) = bitcoin_dest(addr) {
                return Ok(bytes);
            }
            bail!("could not parse address as Bitcoin or Cardano; try specifying --chain")
        }
    }
}

fn ethereum_dest(addr: &str) -> anyhow::Result<Vec<u8>> {
    let text = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))
        .unwrap_or(addr);
    let bytes = hex::decode(text).map_err(|_| anyhow::anyhow!("expected hex"))?;
    ensure!(bytes.len() == 20, "expected a 20-byte Ethereum address");
    Ok(bytes)
}

fn litecoin_dest(addr: &str) -> anyhow::Result<Vec<u8>> {
    Ok(decode_litecoin_address(addr)?.script_pubkey.to_bytes())
}

fn dogecoin_dest(addr: &str) -> anyhow::Result<Vec<u8>> {
    Ok(decode_dogecoin_address(addr)?.script_pubkey.to_bytes())
}

fn bitcoin_dest(addr: &str) -> anyhow::Result<Vec<u8>> {
    let address = bitcoin::Address::from_str(addr)?;
    Ok(address.assume_checked().script_pubkey().to_bytes())
}

fn cardano_dest(addr: &str) -> anyhow::Result<Vec<u8>> {
    let address = pallas_addresses::Address::from_bech32(addr)
        .map_err(|e| anyhow::anyhow!("invalid Cardano address: {:?}", e))?;
    Ok(address.to_vec())
}

/// The v16 Scrolls spend address of the one app once `V16_CARDANO_SCRIPT` is pinned, or the
/// pre-v16 proxy script address of the apps.
fn dest_from_apps(apps: &[charms_data::App]) -> anyhow::Result<Vec<u8>> {
    ensure!(!apps.is_empty(), "--apps must not be empty");
    if let Some(script) = deployment_pins()?.v16_cardano_script {
        let [app] = apps else {
            bail!("a v16 Scrolls spend address belongs to one app; pass one --apps");
        };
        return Ok(v16_spend_address(&script, app, CARDANO_MAINNET)?.to_raw_bytes());
    }

    let app_refs: Vec<&charms_data::App> = apps.iter().collect();
    let (script_hash, _) = proxy_script_hash(&app_refs);

    let hash_bytes: [u8; 28] = script_hash
        .to_raw_bytes()
        .try_into()
        .expect("script hash must be 28 bytes");
    let pallas_hash = pallas_crypto::hash::Hash::<28>::new(hash_bytes);
    let shelley_addr = pallas_addresses::ShelleyAddress::new(
        pallas_addresses::Network::Mainnet,
        pallas_addresses::ShelleyPaymentPart::Script(pallas_hash),
        pallas_addresses::ShelleyDelegationPart::Null,
    );
    Ok(pallas_addresses::Address::Shelley(shelley_addr).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_dest_is_the_address() {
        let bytes = ethereum_dest("0x0102030405060708090a0b0c0d0e0f1011121314").unwrap();
        assert_eq!(
            hex::encode(bytes),
            "0102030405060708090a0b0c0d0e0f1011121314"
        );
    }

    #[test]
    fn dogecoin_dest_decodes_base58_and_rejects_segwit() {
        let mut payload = vec![30u8];
        payload.extend_from_slice(&[0x42; 20]);
        let addr = bitcoin::base58::encode_check(&payload);
        let bytes = dest_from_addr(&addr, Some(Chain::Dogecoin)).unwrap();
        assert_eq!(
            hex::encode(bytes),
            "76a914424242424242424242424242424242424242424288ac"
        );
        assert!(dest_from_addr("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", Some(Chain::Dogecoin)).is_err());
    }
}

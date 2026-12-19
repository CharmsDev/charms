use std::str::FromStr;

use charms_sdk::data::{
    charm_values, check, sum_token_amount, App, Data, Transaction, UtxoId, B32, NFT, TOKEN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NftContent {
    pub ticker: String,
    pub remaining: u64,
}

pub fn app_contract(app: &App, tx: &Transaction, x: &Data, w: &Data) -> bool {
    let empty = Data::empty();
    assert_eq!(x, &empty);
    match app.tag {
        NFT => {
            check!(nft_contract_satisfied(app, tx, w))
        }
        TOKEN => {
            check!(token_contract_satisfied(app, tx))
        }
        _ => unreachable!(),
    }
    true
}

// TODO replace with your own logic
fn nft_contract_satisfied(app: &App, tx: &Transaction, w: &Data) -> bool {
    let token_app = &App {
        tag: TOKEN,
        identity: app.identity.clone(),
        vk: app.vk.clone(),
    };
    check!(can_mint_nft(app, tx, w) || can_mint_token(&token_app, tx));
    true
}

fn can_mint_nft(nft_app: &App, tx: &Transaction, w: &Data) -> bool {
    let w_str: Option<String> = w.value().ok();

    check!(w_str.is_some());
    let w_str = w_str.unwrap();

    // can only mint an NFT with this contract if the hash of `w` is the identity of the NFT.
    check!(hash(&w_str) == nft_app.identity);

    // can only mint an NFT with this contract if spending a UTXO with the same ID as passed in `w`.
    let w_utxo_id = UtxoId::from_str(&w_str).unwrap();
    check!(tx.ins.iter().any(|(utxo_id, _)| utxo_id == &w_utxo_id));

    let nft_charms = charm_values(nft_app, tx.outs.iter()).collect::<Vec<_>>();

    // can mint exactly one NFT.
    check!(nft_charms.len() == 1);
    // the NFT has the correct structure.
    check!(nft_charms[0].value::<NftContent>().is_ok());
    true
}

pub(crate) fn hash(data: &str) -> B32 {
    let hash = Sha256::digest(data);
    B32(hash.into())
}

// TODO replace with your own logic
fn token_contract_satisfied(token_app: &App, tx: &Transaction) -> bool {
    check!(can_mint_token(token_app, tx));
    true
}

fn one_managing_nft<'a>(
    nft_app: &'a App,
    charms: impl Iterator<Item = &'a charms_sdk::data::Charms>,
) -> Option<NftContent> {
    let mut found = None;
    for data in charm_values(nft_app, charms) {
        let content: NftContent = data.value().ok()?;
        if found.is_some() {
            eprintln!("managing NFT must appear once");
            return None;
        }
        found = Some(content);
    }
    found
}

fn can_mint_token(token_app: &App, tx: &Transaction) -> bool {
    let nft_app = App {
        tag: NFT,
        identity: token_app.identity.clone(),
        vk: token_app.vk.clone(),
    };

    let Some(nft_content) = one_managing_nft(&nft_app, tx.ins.iter().map(|(_, v)| v)) else {
        eprintln!("could not determine incoming remaining supply");
        return false;
    };
    let incoming_supply = nft_content.remaining;

    let Some(nft_content) = one_managing_nft(&nft_app, tx.outs.iter()) else {
        eprintln!("could not determine outgoing remaining supply");
        return false;
    };
    let outgoing_supply = nft_content.remaining;

    if !(incoming_supply >= outgoing_supply) {
        eprintln!("incoming remaining supply must be >= outgoing remaining supply");
        return false;
    }

    let Some(input_token_amount) = sum_token_amount(&token_app, tx.ins.iter().map(|(_, v)| v)).ok()
    else {
        eprintln!("could not determine input total token amount");
        return false;
    };
    let Some(output_token_amount) = sum_token_amount(&token_app, tx.outs.iter()).ok() else {
        eprintln!("could not determine output total token amount");
        return false;
    };

    // can mint no more than what's allowed by the managing NFT state change.
    output_token_amount - input_token_amount == incoming_supply - outgoing_supply
}

#[cfg(test)]
mod test {
    use super::*;
    use charms_sdk::data::UtxoId;

    #[test]
    fn dummy() {}

    #[test]
    fn test_hash() {
        let utxo_id =
            UtxoId::from_str("dc78b09d767c8565c4a58a95e7ad5ee22b28fc1685535056a395dc94929cdd5f:1")
                .unwrap();
        let data = dbg!(utxo_id.to_string());
        let expected = "f54f6d40bd4ba808b188963ae5d72769ad5212dd1d29517ecc4063dd9f033faa";
        assert_eq!(&hash(&data).to_string(), expected);
    }

    fn apps() -> (App, App) {
        let identity = B32([1u8; 32]);
        let vk = B32([2u8; 32]);
        (
            App {
                tag: NFT,
                identity: identity.clone(),
                vk: vk.clone(),
            },
            App {
                tag: TOKEN,
                identity,
                vk,
            },
        )
    }

    fn nft_charms(nft: &App, remaining: u64) -> charms_sdk::data::Charms {
        let mut charms = charms_sdk::data::Charms::new();
        charms.insert(
            nft.clone(),
            Data::from(&NftContent {
                ticker: "TOK".into(),
                remaining,
            }),
        );
        charms
    }

    #[test]
    fn duplicate_managing_nft_outputs_cannot_mint() {
        let (nft, token) = apps();
        let tx = Transaction {
            ins: vec![(
                UtxoId::from_str(
                    "dc78b09d767c8565c4a58a95e7ad5ee22b28fc1685535056a395dc94929cdd5f:1",
                )
                .unwrap(),
                nft_charms(&nft, 100_000),
            )],
            refs: vec![],
            outs: vec![nft_charms(&nft, 100_000), nft_charms(&nft, 100_000)],
            coin_ins: None,
            coin_outs: None,
            prev_txs: Default::default(),
            app_public_inputs: Default::default(),
        };
        assert!(!can_mint_token(&token, &tx));
        assert!(!app_contract(&nft, &tx, &Data::empty(), &Data::empty()));
    }

    #[test]
    fn one_managing_nft_can_mint_against_the_remaining_supply() {
        let (nft, token) = apps();
        let input = nft_charms(&nft, 100);
        let mut output = nft_charms(&nft, 90);
        output.insert(token.clone(), Data::from(&10u64));
        let tx = Transaction {
            ins: vec![(
                UtxoId::from_str(
                    "dc78b09d767c8565c4a58a95e7ad5ee22b28fc1685535056a395dc94929cdd5f:1",
                )
                .unwrap(),
                input,
            )],
            refs: vec![],
            outs: vec![output],
            coin_ins: None,
            coin_outs: None,
            prev_txs: Default::default(),
            app_public_inputs: Default::default(),
        };
        assert!(can_mint_token(&token, &tx));
    }
}

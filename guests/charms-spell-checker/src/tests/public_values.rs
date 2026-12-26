use super::{prev_txs::*, scrolls::*, *};
use charms_client::{
    apps,
    scrolls::{coinbase_utxo_id, scrolls_signing_nonce},
    tx::EnchantedTx,
};
use charms_data::{NFT, NativeOutput, VersionedApp};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const VECTORS: &str = "test-vectors/cbor-public-values.json";

#[test]
fn bitcoin_and_litecoin_carry_chain_bound_public_values() {
    let carried = token_spell(&[600, 400]);
    let verifying = VerificationPins {
        v16_falcon_pubkey: Some(falcon().1.clone()),
        ..pins()
    };

    for (chain, wrap) in [
        (Chain::Bitcoin, btc as fn(Transaction) -> Tx),
        (Chain::Litecoin, ltc as fn(Transaction) -> Tx),
    ] {
        let source = proven_for(
            bitcoin_tx(vec![spending(&utxo(&funding(0xaa), 0))], vec![plain(5_000)]),
            &token_spell(&[1000]),
            &SELF_VK,
            chain,
        );
        let host = bitcoin_tx(
            vec![spending(&utxo(&source, 0))],
            vec![plain(2_000), plain(2_000)],
        );
        let spell = committed(&with_spell(host.clone(), &carried, &[]));
        let stdout = check(&prover_input(spell.clone(), vec![wrap(source)])).unwrap();

        let host = with_spell(host, &carried, &sign(&stdout));
        assert_eq!(
            wrap(host.clone())
                .extract_and_verify_spell_with_pins(&SELF_VK, &verifying)
                .unwrap(),
            spell
        );
        let other = if chain == Chain::Bitcoin {
            ltc(host)
        } else {
            btc(host)
        };
        assert!(
            other
                .extract_and_verify_spell_with_pins(&SELF_VK, &verifying)
                .is_err(),
            "proof for {chain:?} must fail verification on the other chain"
        );
    }
}

/// A spell VK whose bytes take both one- and two-byte CBOR encodings.
fn vector_vk() -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(9))
}

enum Case {
    /// Run through the guest, which must output its public values.
    Checked(Chain, SpellProverInput),
    /// A spell shape the guest does not prove, encoded only.
    Encoded(Chain, NormalizedSpell),
}

fn placeholder() -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell.tx.ins = Some(vec![]);
    spell.tx.outs = vec![NormalizedCharms::new()];
    spell.tx.coins = Some(vec![NativeOutput {
        amount: 0,
        dest: vec![0x11; 20],
        content: None,
    }]);
    spell
}

fn coinbase_hosted() -> NormalizedSpell {
    let mut spell = NormalizedSpell::default();
    spell.tx.ins = Some(vec![coinbase_utxo_id(840_000)]);
    spell.tx.outs = vec![NormalizedCharms::new()];
    spell.tx.coins = Some(vec![NativeOutput {
        amount: 312_500_000,
        dest: vec![0x51],
        content: None,
    }]);
    spell
}

fn multi_app_versioned() -> NormalizedSpell {
    let nft = App {
        tag: NFT,
        identity: B32([0x41; 32]),
        vk: B32([0x42; 32]),
    };
    let scroll = scroll_app(0x61);
    let custom = App {
        tag: 'x',
        identity: B32([0x71; 32]),
        vk: B32([0x72; 32]),
    };
    let mut spell = NormalizedSpell::default();
    spell.app_public_inputs = [
        (token(), Data::empty()),
        (nft.clone(), Data::from(&"collection")),
        (scroll.clone(), Data::empty()),
        (custom.clone(), Data::from(&vec![1u64, 24, 256, 65536])),
    ]
    .into_iter()
    .collect();
    spell.versioned_apps = [
        (
            nft.vk.clone(),
            VersionedApp {
                version: 3,
                wasm_hash: B32([0x21; 32]),
            },
        ),
        (
            custom.vk.clone(),
            VersionedApp {
                version: 24,
                wasm_hash: B32([0x22; 32]),
            },
        ),
    ]
    .into_iter()
    .collect();
    let apps = apps(&spell);
    let index = |app: &App| apps.iter().position(|a| a == app).unwrap() as u32;
    spell.tx.ins = Some(vec![
        UtxoId(TxId([0x80; 32]), 0),
        UtxoId(TxId([0x90; 32]), 24),
    ]);
    spell.tx.refs = Some(vec![UtxoId(TxId([0xa0; 32]), 1)]);
    spell.tx.outs = vec![
        NormalizedCharms::from([
            (index(&token()), Data::from(&1000u64)),
            (index(&nft), Data::from(&"one")),
        ]),
        NormalizedCharms::from([(index(&scroll), Data::from(&"state"))]),
        NormalizedCharms::from([
            (index(&token()), Data::from(&24u64)),
            (index(&custom), Data::from(&-1i64)),
        ]),
    ];
    spell.tx.beamed_outs = Some([(2, B32([0x08; 32]))].into_iter().collect());
    spell.tx.coins = Some(
        [546, 330, 0]
            .into_iter()
            .map(|amount| NativeOutput {
                amount,
                dest: vec![0x51],
                content: None,
            })
            .collect(),
    );
    spell.tx.scrolls = Some(BTreeSet::from([1]));
    spell
}

fn cases() -> Vec<(&'static str, Case)> {
    let as_vector_vk = |input: SpellProverInput| SpellProverInput {
        self_spell_vk: vector_vk(),
        v16_pubkey_attestation: Some(attest(&vector_vk(), &[0; 32], falcon_keys())),
        ..input
    };
    let source = v12_source();
    let simple_transfer = prover_input(transfer_of_output_0(&source), vec![btc(source)]);
    let key = scrolls_key(0x42);
    let mut scrolls = scroll_input(&key, btc);
    let first_input = scrolls.spell.tx.ins.as_ref().unwrap()[0].clone();
    let keys = BTreeMap::from([(SignatureScheme::Schnorr_Secp256k1, key.serialize().to_vec())]);
    let nonce = scrolls_signing_nonce(&first_input, 1);
    scrolls.scroll_attestations = Some(BTreeMap::from([(
        1,
        attest(&SCROLLS_BITCOIN_VK, &nonce, keys),
    )]));
    let mut coinbase = prover_input(coinbase_hosted(), vec![]);
    coinbase.scroll_chain = Some(Chain::Bitcoin);
    vec![
        ("placeholder", Case::Encoded(Chain::Ethereum, placeholder())),
        (
            "simple-transfer",
            Case::Checked(Chain::Bitcoin, as_vector_vk(simple_transfer)),
        ),
        (
            "coinbase-hosted",
            Case::Checked(Chain::Bitcoin, as_vector_vk(coinbase)),
        ),
        ("scrolls", Case::Checked(Chain::Bitcoin, as_vector_vk(scrolls))),
        (
            "multi-app-versioned",
            Case::Encoded(Chain::Ethereum, multi_app_versioned()),
        ),
    ]
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Regenerate with `CHARMS_REGENERATE_VECTORS=1`.
#[test]
fn the_shared_cbor_vectors_are_the_guest_public_values() {
    let vk = vector_vk();
    let rendered: Vec<Value> = (cases().into_iter())
        .map(|(name, case)| {
            let (chain, spell, public_values) = match case {
                Case::Checked(chain, input) => (chain, input.spell.clone(), check(&input).unwrap()),
                Case::Encoded(chain, spell) => {
                    let public_values = to_serialized_pv(CURRENT_VERSION, &vk, chain, &spell);
                    (chain, spell, public_values)
                }
            };
            let spell_cbor = util::write(&spell).unwrap();
            let spliced = [
                &[0x83][..],
                &util::write(&vk).unwrap(),
                &util::write(&chain).unwrap(),
                &spell_cbor,
            ]
            .concat();
            assert_eq!(public_values, spliced, "{name}");
            json!({
                "name": name,
                "hostChain": chain.as_ref(),
                "spellVk": hex0x(&vk),
                "spellCbor": hex0x(&spell_cbor),
                "publicValues": hex0x(&public_values),
            })
        })
        .collect();
    let expected = serde_json::to_string_pretty(&json!({ "cases": rendered })).unwrap() + "\n";
    let path = repo_path(VECTORS);
    if std::env::var_os("CHARMS_REGENERATE_VECTORS").is_some() {
        std::fs::write(&path, &expected).unwrap();
    }
    let actual = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert!(actual == expected, "{VECTORS} is stale");
}

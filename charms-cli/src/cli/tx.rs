//! `charms tx show-spell` and `charms tx build`.

use crate::{
    cli,
    cli::{ShowSpellParams, TxBuildParams},
};
use anyhow::{Result, bail, ensure};
use charms::{
    blobs::BlobsClient,
    ic::{BlobHttpTransport, CanisterTransport},
};
use charms_client::{
    bitcoin_tx::{Bitcoin, Dogecoin, Litecoin, UtxoChain, UtxoTx},
    cardano_tx::CardanoTx,
    ethereum_tx::ENVELOPE_PREFIX,
    tx::{Chain, Tx},
};

/// Named by the error a build without `charms-client/pre-v16-groth16` returns for a v0 to v15
/// proof.
const PRE_V16_GROTH16_DISABLED: &str = "pre-v16-groth16";

trait TaggedUtxoChain: UtxoChain {
    fn from_tagged_tx(tx: Tx) -> Option<UtxoTx<Self>>;
}

impl TaggedUtxoChain for Bitcoin {
    fn from_tagged_tx(tx: Tx) -> Option<UtxoTx<Self>> {
        match tx {
            Tx::Bitcoin(tx) => Some(tx),
            _ => None,
        }
    }
}

impl TaggedUtxoChain for Litecoin {
    fn from_tagged_tx(tx: Tx) -> Option<UtxoTx<Self>> {
        match tx {
            Tx::Litecoin(tx) => Some(tx),
            _ => None,
        }
    }
}

impl TaggedUtxoChain for Dogecoin {
    fn from_tagged_tx(tx: Tx) -> Option<UtxoTx<Self>> {
        match tx {
            Tx::Dogecoin(tx) => Some(tx),
            _ => None,
        }
    }
}

fn unwrap_tagged_tx<C: TaggedUtxoChain>(tagged: Tx) -> Result<UtxoTx<C>> {
    let actual = Chain::from(&tagged);
    C::from_tagged_tx(tagged).ok_or_else(|| {
        anyhow::anyhow!(
            "transaction is for chain {}, expected {}",
            actual.as_ref(),
            C::CHAIN.as_ref()
        )
    })
}

fn parse_utxo_tx<C: TaggedUtxoChain>(raw: &str) -> Result<UtxoTx<C>> {
    let trimmed = raw.trim();
    if let Ok(tx) = UtxoTx::<C>::from_hex(trimmed) {
        return Ok(tx);
    }
    if let Ok(tx) = serde_json::from_str::<UtxoTx<C>>(trimmed) {
        return Ok(tx);
    }
    if let Ok(tagged) =
        serde_json::from_str::<Tx>(trimmed).or_else(|_| serde_yaml::from_str::<Tx>(trimmed))
    {
        return unwrap_tagged_tx::<C>(tagged);
    }
    if let Ok(mut txs) = serde_json::from_str::<Vec<Tx>>(trimmed)
        && txs.len() == 1
    {
        return unwrap_tagged_tx::<C>(txs.pop().expect("len checked"));
    }
    if let Ok(tx) = serde_yaml::from_str::<UtxoTx<C>>(trimmed) {
        return Ok(tx);
    }
    bail!(
        "invalid {} transaction: expected consensus hex, JSON, or YAML",
        C::CHAIN.as_ref()
    )
}

/// Parses a transaction string for `chain` (consensus hex, JSON, or YAML).
pub(crate) fn parse_tx_for_chain(chain: Chain, raw: &str) -> Result<Tx> {
    match chain {
        Chain::Bitcoin => Ok(Tx::Bitcoin(parse_utxo_tx::<Bitcoin>(raw)?)),
        Chain::Litecoin => Ok(Tx::Litecoin(parse_utxo_tx::<Litecoin>(raw)?)),
        Chain::Dogecoin => Ok(Tx::Dogecoin(parse_utxo_tx::<Dogecoin>(raw)?)),
        Chain::Cardano => Ok(Tx::Cardano(CardanoTx::from_hex(raw)?)),
        Chain::Ethereum => {
            let hex_str = raw.trim();
            let hex_str = hex_str
                .strip_prefix("0x")
                .or_else(|| hex_str.strip_prefix("0X"))
                .unwrap_or(hex_str);
            let Some(eth) = charms_client::ethereum_tx::from_envelope_hex(hex_str)? else {
                bail!("expected an Ethereum CHET record hex");
            };
            Ok(Tx::Ethereum(eth))
        }
    }
}

/// Returns true when `tx` is a UTXO transaction with a 32-byte BLAKE3 commitment and no
/// attached off-chain spell bytes yet.
pub(crate) fn needs_offchain_spell(tx: &Tx) -> bool {
    tx.utxo_spell_bytes().is_none() && tx.utxo_spell_commitment().is_some()
}

/// Extracts the spell from `params.tx` and prints it (offline path).
pub fn tx_show_spell(params: ShowSpellParams) -> Result<()> {
    let ShowSpellParams {
        chain, tx, json, ..
    } = params;
    match chain {
        Chain::Ethereum => show_ethereum_spell(&tx, json),
        other => show_verified_spell(&parse_tx_for_chain(other, &tx)?, json),
    }
}

/// Extracts the spell from `params.tx`, hydrating missing off-chain UTXO spell bytes from
/// `blobs` when needed, and prints it.
pub async fn tx_show_spell_with_blobs<T: CanisterTransport + BlobHttpTransport>(
    params: ShowSpellParams,
    blobs: Option<&BlobsClient<T>>,
) -> Result<()> {
    let ShowSpellParams {
        chain, tx, json, ..
    } = params;
    if chain == Chain::Ethereum {
        return show_ethereum_spell(&tx, json);
    }
    let mut parsed = parse_tx_for_chain(chain, &tx)?;
    if needs_offchain_spell(&parsed)
        && let Some(blobs) = blobs
        && blobs.config().is_read_configured()
    {
        parsed = blobs.fetch_utxo_spell(parsed).await?;
    }
    show_verified_spell(&parsed, json)
}

/// Prints the verified spell. A pre-v16 Groth16 proof, which this build cannot check, prints
/// the spell unverified with a warning.
fn show_verified_spell(tx: &Tx, json: bool) -> Result<()> {
    let deployment = charms::spell::deployment_pins()?;
    let spell_vk = deployment.spell_vk.unwrap_or_default();
    let pins = charms_client::VerificationPins::from_deployment_pins(&deployment);
    match charms_verifier::extract_and_verify_spell_with_pins(tx, &spell_vk, &pins) {
        Ok(spell) => cli::print_output(&spell, json)?,
        Err(e) if e.contains(PRE_V16_GROTH16_DISABLED) => {
            match charms_client::tx::extract_spell_for_display(tx) {
                Ok(spell) => {
                    eprintln!("warning: {e}; the spell below is NOT verified");
                    cli::print_output(&spell, json)?
                }
                Err(_) => print_no_spell(),
            }
        }
        Err(e) => {
            tracing::debug!("spell verification failed: {e}");
            print_no_spell()
        }
    }
    Ok(())
}

fn print_no_spell() {
    eprintln!("No spell found in the transaction");
}

/// CHET records keep the proof check. A raw `transact` prints the spell in its calldata.
/// Any other raw transaction has no spell.
fn show_ethereum_spell(tx: &str, json: bool) -> Result<()> {
    let hex_str = tx.trim();
    let hex_str = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    let bytes = hex::decode(hex_str).map_err(|_| anyhow::anyhow!("invalid hex"))?;
    if bytes.starts_with(ENVELOPE_PREFIX) {
        let Some(eth) = charms_client::ethereum_tx::from_envelope_hex(hex_str)? else {
            bail!("invalid hex");
        };
        return show_verified_spell(&Tx::Ethereum(eth), json);
    }
    match charms::ethereum_raw::spell_from_raw_transaction(&bytes)? {
        Some(spell) => cli::print_output(&spell, json)?,
        None => print_no_spell(),
    }
    Ok(())
}

/// Encodes an Ethereum Charms record as `transact` calldata JSON.
pub fn tx_build(params: TxBuildParams) -> Result<()> {
    ensure!(
        params.chain == Chain::Ethereum,
        "tx build is implemented for ethereum"
    );
    println!("{}", ethereum_transact_json(&params.tx)?);
    Ok(())
}

pub(crate) fn ethereum_transact_json(tx_hex: &str) -> Result<String> {
    let Some(record) = charms_client::ethereum_tx::from_envelope_hex(tx_hex)? else {
        bail!("expected the Ethereum record hex");
    };
    let call = charms_client::ethereum_tx::transact_call(&record)?;
    Ok(serde_json::to_string(&call)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
        absolute::LockTime,
        consensus::encode::serialize_hex,
        hashes::Hash,
        secp256k1::rand::{SeedableRng, rngs::StdRng},
        transaction::Version,
    };
    use charms::tx::bitcoin_tx::spell_op_return;
    use charms_client::{
        CURRENT_VERSION, NormalizedCharms, NormalizedSpell, VerificationPins,
        attestation::test_support::{keygen_falcon_1024, sign_falcon_1024},
        bitcoin_tx::{BitcoinTx, DogecoinTx, LitecoinTx, spell_commitment_op_return},
        tx::{EnchantedTx, extract_spell_for_display, to_serialized_pv},
    };
    use charms_data::{App, B32, Data, TOKEN, util};

    const SPELL_VK: [u8; 32] = [0x16; 32];

    fn sample_spell() -> NormalizedSpell {
        let app = App {
            tag: TOKEN,
            identity: B32([0x22; 32]),
            vk: B32([0x33; 32]),
        };
        let mut spell = NormalizedSpell::default();
        spell.app_public_inputs.insert(app, Data::empty());
        spell.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&42u64))])];
        spell
    }

    fn base_tx(op_return: ScriptBuf) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([0x11; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: op_return,
                },
            ],
        }
    }

    fn prove_fixtures(host_chain: charms_client::tx::Chain) -> (
        Transaction,
        Transaction,
        Vec<u8>,
        NormalizedSpell,
        VerificationPins,
    ) {
        let mut rng = StdRng::seed_from_u64(42);
        let (sk, pk) = keygen_falcon_1024(&mut rng);
        let carried = sample_spell();

        let dummy_inline =
            base_tx(spell_op_return(&util::write(&(&carried, Vec::<u8>::new())).unwrap()).unwrap());
        let committed = BitcoinTx::Simple(dummy_inline).spell_for_display().unwrap();
        let pv = to_serialized_pv(CURRENT_VERSION, &SPELL_VK, host_chain, &committed);
        let proof = sign_falcon_1024(&sk, &pv, &mut rng).unwrap();
        let spell_cbor = util::write(&(&carried, proof)).unwrap();

        let inline_tx = base_tx(spell_op_return(&spell_cbor).unwrap());
        let commitment_tx = base_tx(spell_commitment_op_return(&spell_cbor));
        let pins = VerificationPins {
            v16_falcon_pubkey: Some(pk),
            ..Default::default()
        };
        (inline_tx, commitment_tx, spell_cbor, committed, pins)
    }

    fn assert_chain_formats<C: TaggedUtxoChain>(
        wrap: fn(UtxoTx<C>) -> Tx,
        inline_tx: &Transaction,
        commitment_tx: &Transaction,
        spell_cbor: &[u8],
        committed: &NormalizedSpell,
        pins: &VerificationPins,
    ) {
        // 1. Raw hex inline spell.
        let raw_hex = format!("  {}\n", serialize_hex(inline_tx));
        let parsed_inline = parse_utxo_tx::<C>(&raw_hex).unwrap();
        assert_eq!(parsed_inline.spell_for_display().unwrap(), *committed);
        assert_eq!(
            wrap(parsed_inline)
                .extract_and_verify_spell_with_pins(&SPELL_VK, pins)
                .unwrap(),
            *committed
        );

        // 2. Untagged JSON and YAML Extended commitment-backed spell.
        let ext = UtxoTx::<C>::extended(commitment_tx.clone(), Some(spell_cbor.to_vec()), None);
        let ext_json = serde_json::to_string(&ext).unwrap();
        let ext_yaml = serde_yaml::to_string(&ext).unwrap();
        for encoded in [ext_json, ext_yaml] {
            let parsed = parse_utxo_tx::<C>(&encoded).unwrap();
            assert_eq!(parsed, ext);
            assert_eq!(
                extract_spell_for_display(&wrap(parsed.clone())).unwrap(),
                *committed
            );
            assert_eq!(
                wrap(parsed)
                    .extract_and_verify_spell_with_pins(&SPELL_VK, pins)
                    .unwrap(),
                *committed
            );
        }

        // 3. Tagged Tx JSON, tagged Tx YAML, and single-element JSON array from `spell prove`.
        let tagged = wrap(ext.clone());
        let tagged_json = serde_json::to_string(&tagged).unwrap();
        let tagged_yaml = serde_yaml::to_string(&tagged).unwrap();
        let prove_array_json = serde_json::to_string(&vec![tagged]).unwrap();
        for encoded in [tagged_json, tagged_yaml, prove_array_json] {
            let parsed = parse_utxo_tx::<C>(&encoded).unwrap();
            assert_eq!(parsed, ext);
            assert_eq!(
                wrap(parsed)
                    .extract_and_verify_spell_with_pins(&SPELL_VK, pins)
                    .unwrap(),
                *committed
            );
        }

        // 4. Commitment-backed tx with missing or mismatched spell bytes fails extraction/verification.
        let bare_commitment_hex = serialize_hex(commitment_tx);
        let missing = parse_utxo_tx::<C>(&bare_commitment_hex).unwrap();
        assert!(missing.spell_for_display().is_err());
        assert!(
            wrap(missing)
                .extract_and_verify_spell_with_pins(&SPELL_VK, pins)
                .is_err()
        );

        let mut wrong_spell = spell_cbor.to_vec();
        wrong_spell[0] ^= 0xff;
        let mismatched_json = serde_json::to_string(&UtxoTx::<C>::extended(
            commitment_tx.clone(),
            Some(wrong_spell),
            None,
        ))
        .unwrap();
        let mismatched = parse_utxo_tx::<C>(&mismatched_json).unwrap();
        assert!(mismatched.spell_for_display().is_err());
        assert!(
            wrap(mismatched)
                .extract_and_verify_spell_with_pins(&SPELL_VK, pins)
                .is_err()
        );
    }

    #[test]
    fn parse_utxo_tx_supports_inline_hex_and_extended_commitments_on_all_utxo_chains() {
        let (btc_inline, btc_commit, btc_cbor, btc_committed, btc_pins) =
            prove_fixtures(charms_client::tx::Chain::Bitcoin);
        assert_chain_formats::<Bitcoin>(
            Tx::Bitcoin,
            &btc_inline,
            &btc_commit,
            &btc_cbor,
            &btc_committed,
            &btc_pins,
        );
        let (ltc_inline, ltc_commit, ltc_cbor, ltc_committed, ltc_pins) =
            prove_fixtures(charms_client::tx::Chain::Litecoin);
        assert_chain_formats::<Litecoin>(
            Tx::Litecoin,
            &ltc_inline,
            &ltc_commit,
            &ltc_cbor,
            &ltc_committed,
            &ltc_pins,
        );
        let (doge_inline, doge_commit, doge_cbor, doge_committed, doge_pins) =
            prove_fixtures(charms_client::tx::Chain::Dogecoin);
        assert_chain_formats::<Dogecoin>(
            Tx::Dogecoin,
            &doge_inline,
            &doge_commit,
            &doge_cbor,
            &doge_committed,
            &doge_pins,
        );
    }

    #[test]
    fn parse_utxo_tx_rejects_mismatched_chain_tags_and_invalid_inputs() {
        let (_, commitment_tx, spell_cbor, _, _) =
            prove_fixtures(charms_client::tx::Chain::Bitcoin);

        let ltc_tagged = Tx::Litecoin(LitecoinTx::extended(
            commitment_tx.clone(),
            Some(spell_cbor.clone()),
            None,
        ));
        let doge_tagged = Tx::Dogecoin(DogecoinTx::extended(
            commitment_tx.clone(),
            Some(spell_cbor.clone()),
            None,
        ));
        let btc_tagged = Tx::Bitcoin(BitcoinTx::extended(commitment_tx, Some(spell_cbor), None));

        for encoded in [
            serde_json::to_string(&ltc_tagged).unwrap(),
            serde_yaml::to_string(&ltc_tagged).unwrap(),
            serde_json::to_string(&vec![ltc_tagged]).unwrap(),
            serde_json::to_string(&doge_tagged).unwrap(),
            serde_yaml::to_string(&doge_tagged).unwrap(),
        ] {
            let err = parse_utxo_tx::<Bitcoin>(&encoded).unwrap_err();
            assert!(err.to_string().contains("expected bitcoin"), "{err}");
        }

        let err =
            parse_utxo_tx::<Litecoin>(&serde_json::to_string(&btc_tagged).unwrap()).unwrap_err();
        assert!(err.to_string().contains("expected litecoin"), "{err}");

        assert!(parse_utxo_tx::<Bitcoin>("not-a-tx").is_err());
        assert!(parse_utxo_tx::<Dogecoin>(r#"{"tx":"00","unknown":1}"#).is_err());
    }

    #[tokio::test]
    async fn show_spell_with_blobs_hydrates_commitment_backed_tx_on_all_three_utxo_chains() {
        struct SingleBlobTransport {
            expected: [u8; 32],
            blob: Vec<u8>,
        }

        impl CanisterTransport for SingleBlobTransport {
            async fn query(
                &self,
                _: candid::Principal,
                method: &str,
                args: &[u8],
            ) -> Result<Vec<u8>> {
                ensure!(method == "get");
                let h: serde_bytes::ByteArray<32> = candid::decode_one(args)?;
                let found = (h.into_array() == self.expected)
                    .then(|| serde_bytes::ByteBuf::from(self.blob.clone()));
                Ok(candid::encode_one(found)?)
            }

            async fn update(&self, _: candid::Principal, _: &str, _: &[u8]) -> Result<Vec<u8>> {
                bail!("unexpected update")
            }
        }

        impl BlobHttpTransport for SingleBlobTransport {
            async fn get(&self, _: &str) -> Result<(u16, Vec<u8>)> {
                bail!("unexpected http get")
            }
        }

        let canister = candid::Principal::from_slice(&[0x55; 10]);

        for chain in [Chain::Bitcoin, Chain::Litecoin, Chain::Dogecoin] {
            let (_, commitment_tx, spell_cbor, committed, pins) = prove_fixtures(chain);
            let hash = *blake3::hash(&spell_cbor).as_bytes();
            let raw_hex = serialize_hex(&commitment_tx);
            let transport = SingleBlobTransport {
                expected: hash,
                blob: spell_cbor,
            };
            let client = BlobsClient::new(
                &transport,
                charms::blobs::BlobsConfig::default().with_canister_id(Some(canister)),
            );

            let bare = parse_tx_for_chain(chain, &raw_hex).unwrap();
            assert!(needs_offchain_spell(&bare));
            let hydrated = client.fetch_utxo_spell(bare).await.unwrap();
            assert!(!needs_offchain_spell(&hydrated));
            assert_eq!(
                hydrated
                    .extract_and_verify_spell_with_pins(&SPELL_VK, &pins)
                    .unwrap(),
                committed
            );
        }
    }
}

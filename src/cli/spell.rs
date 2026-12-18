#[cfg(feature = "native")]
use crate::spell::{ProveSpellTxImpl, TeeVmSpellProver, deployment_pins, prove::connect};
use crate::{
    cli,
    cli::{Output, SpellCheckParams, SpellProveParams, TeeVmParams},
    ethereum_raw::Eip1559Fee,
    spell::{
        NormalizedSpell, ProveRequest, adjust_coin_contents, ensure_all_prev_txs_are_present,
        ensure_exact_app_binaries, ensure_no_orphan_versioned_apps,
        ensure_versioned_apps_have_signatures, from_strings, read_private_inputs,
    },
};
use anyhow::{Context, Result, bail, ensure};
use charms_app_runner::AppRunner;
use charms_client::{
    CURRENT_VERSION,
    tx::{Chain, Tx, by_txid},
};
use charms_data::{AppSignature, B32, UtxoId, util};
use charms_lib::SPELL_VK;
#[cfg(feature = "native")]
use charms_teevm::client::TeeVmClient;
#[cfg(feature = "native")]
use ic_agent::export::Principal;
use serde_json::json;
use std::{collections::BTreeMap, io::Write, str::FromStr};

pub trait Check {
    fn check(&self, params: SpellCheckParams) -> Result<()>;
}

#[cfg(feature = "native")]
pub trait Prove {
    fn prove(&self, params: SpellProveParams) -> impl Future<Output = Result<()>>;
}

pub struct SpellCli {
    pub app_runner: AppRunner,
}

/// A `spell prove` request that only teeVM can finish.
pub struct PendingProof {
    pub request: ProveRequest,
    pub fee: Option<Eip1559Fee>,
    pub teevm: TeeVmParams,
}

impl SpellCli {
    pub(crate) fn print_vk(&self) -> Result<()> {
        let json = json!({
            "version": CURRENT_VERSION,
            "vk": charms_client::tx::vk_hex(&SPELL_VK),
        });
        println!("{}", json);
        Ok(())
    }

    /// `spell prove` up to the teeVM call. Prints the result and returns `None` when no proof
    /// is needed: an Ethereum placeholder or native spell, or `--payload`.
    pub(crate) fn prove_offline(&self, params: SpellProveParams) -> Result<Option<PendingProof>> {
        // Resolve the unsigned-tx fee before any prove work. A missing nonce
        // must not call the prover.
        let fee = if params.chain == Chain::Ethereum {
            ethereum_unsigned_fees(&params)?
        } else {
            None
        };
        if params.chain == Chain::Ethereum {
            let spell: NormalizedSpell = serde_yaml::from_slice(&std::fs::read(&params.spell)?)?;
            if spell.tx.ins.as_ref().is_none_or(|ins| ins.is_empty()) {
                println!("{}", ethereum_placeholder_json(&params)?);
                return Ok(None);
            }
            ensure!(
                params.change_address.is_none(),
                "--change-address is not used for an Ethereum spell"
            );
            ensure!(
                params.caller.is_none() && params.salt.is_none(),
                "--caller and --salt are only for an empty Ethereum UTXO"
            );
            ensure!(
                params.chain_id.is_none() && params.charms.is_none(),
                "chain id and contract come from the Ethereum record in --prev-txs"
            );
            ensure!(
                params.collateral_utxo.is_none(),
                "--collateral-utxo is not used on Ethereum"
            );
            let prev = from_strings(&params.prev_txs)?;
            match charms_client::ethereum_tx::plan_native(&spell, &prev) {
                Ok(plan) => {
                    ensure!(!params.payload, "a native Ethereum spell is built locally");
                    ensure!(
                        params.app_bins.is_empty(),
                        "a native Ethereum spell has no app binaries"
                    );
                    ensure!(
                        params.private_inputs.is_none(),
                        "a native Ethereum spell has no private inputs"
                    );
                    ensure!(
                        params.app_signatures.is_none(),
                        "a native Ethereum spell has no app signatures"
                    );
                    ensure!(
                        params.beamed_from.is_none(),
                        "--beamed-from is the claim side, not the Ethereum beam-out"
                    );
                    println!(
                        "{}",
                        format_ethereum_txs(&[Tx::Ethereum(plan.record)], fee.as_ref())?
                    );
                    return Ok(None);
                }
                Err(err) => {
                    if let Some(failure) =
                        err.downcast_ref::<charms_client::ethereum_tx::NativeFailure>()
                    {
                        if failure.blocks_prove() {
                            return Err(err);
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
        } else {
            reject_ethereum_only_options(&params)?;
            ensure!(params.fee_rate >= 1.0, "fee rate must be >= 1.0");
        }

        let SpellProveParams {
            spell,
            payload,
            output: format,
            private_inputs,
            beamed_from,
            prev_txs,
            app_bins,
            app_signatures,
            change_address,
            fee_rate,
            chain,
            collateral_utxo,
            teevm,
            ..
        } = params;
        let change_address = if chain == Chain::Ethereum {
            String::new()
        } else {
            change_address.context("--change-address is required for this chain")?
        };

        let collateral_utxo = collateral_utxo
            .map(|utxo| UtxoId::from_str(&utxo))
            .transpose()?;

        let norm_spell: NormalizedSpell = serde_yaml::from_slice(&std::fs::read(spell)?)?;

        let app_private_inputs = private_inputs
            .map(|p| read_private_inputs(&p))
            .transpose()?
            .unwrap_or_default();

        let tx_ins_beamed_source_utxos = beamed_from
            .map(|s| serde_yaml::from_str(&s))
            .transpose()?
            .unwrap_or_default();

        let prev_txs = from_strings(&prev_txs)?;

        let binaries = cli::app::binaries_by_vk(&self.app_runner, app_bins)?;
        let app_signatures: BTreeMap<B32, AppSignature> = app_signatures
            .map(|p| cli::app::read_app_signatures(&p))
            .transpose()?
            .unwrap_or_default();
        ensure_no_orphan_versioned_apps(&norm_spell)?;

        let mut request = ProveRequest {
            spell: norm_spell,
            app_private_inputs,
            tx_ins_beamed_source_utxos,
            binaries,
            app_signatures,
            prev_txs,
            change_address,
            fee_rate,
            chain,
            collateral_utxo,
        };

        if payload {
            // The emitted payload matches what `charms server` proves. Scrolls outputs keep an
            // empty `dest` until the prover fills it from teeVM.
            adjust_coin_contents(&mut request.spell, chain)?;
            match format {
                Output::Json => println!("{}", serde_json::to_string(&request)?),
                Output::Cbor => {
                    let bytes = util::write(&request)?;
                    std::io::stdout().write_all(&bytes)?;
                }
            }
            return Ok(None);
        }

        Ok(Some(PendingProof {
            request,
            fee,
            teevm,
        }))
    }
}

#[cfg(feature = "native")]
impl Prove for SpellCli {
    async fn prove(&self, params: SpellProveParams) -> Result<()> {
        let Some(PendingProof {
            request,
            fee,
            teevm,
        }) = self.prove_offline(params)?
        else {
            return Ok(());
        };
        let chain = request.chain;
        let transactions = teevm.prover()?.prove_spell_tx(request).await?;
        println!(
            "{}",
            format_transactions(chain, &transactions, fee.as_ref())?
        );
        Ok(())
    }
}

/// Bitcoin and Litecoin: a JSON array of transaction hexes. Cardano: a Ledger CDDL envelope.
#[cfg(feature = "native")]
fn format_transactions(
    chain: Chain,
    transactions: &[Tx],
    fee: Option<&Eip1559Fee>,
) -> Result<String> {
    match chain {
        Chain::Bitcoin | Chain::Litecoin => Ok(serde_json::to_string(transactions)?),
        Chain::Cardano => {
            let [tx] = transactions else {
                bail!("a Cardano spell is one transaction");
            };
            Ok(json!({
                "type": "Witnessed Tx ConwayEra",
                "description": "Ledger Cddl Format",
                "cborHex": tx.hex(),
            })
            .to_string())
        }
        Chain::Ethereum => format_ethereum_txs(transactions, fee),
    }
}

#[cfg(feature = "native")]
impl TeeVmParams {
    /// A prover calling teeVM as `--identity`. Refuses to run without one: teeVM refuses the
    /// anonymous principal.
    pub(crate) fn prover(&self) -> Result<ProveSpellTxImpl<TeeVmClient>> {
        let identity = self.identity.as_deref().context(
            "--identity or CHARMS_ICP_IDENTITY is required: teeVM refuses the anonymous principal",
        )?;
        let mut pins = deployment_pins()?;
        let canister = match &self.teevm_canister {
            Some(text) => Principal::from_text(text)
                .with_context(|| format!("--teevm-canister {text} is not a principal"))?,
            None => Principal::from_slice(pins.teevm_canister_id()),
        };
        pins.teevm_canister_id = Some(canister.as_slice().to_vec());
        let transport = connect(identity, canister)?;
        Ok(ProveSpellTxImpl::new(TeeVmSpellProver::new(
            transport, pins,
        )))
    }
}

impl Check for SpellCli {
    #[tracing::instrument(level = "debug", skip(self, spell, app_bins))]
    fn check(
        &self,
        SpellCheckParams {
            spell,
            private_inputs,
            beamed_from,
            app_bins,
            app_signatures,
            prev_txs,
            chain,
        }: SpellCheckParams,
    ) -> Result<()> {
        let mut norm_spell: NormalizedSpell = serde_yaml::from_slice(&std::fs::read(spell)?)?;

        let app_private_inputs = private_inputs
            .map(|p| read_private_inputs(&p))
            .transpose()?
            .unwrap_or_default();

        let tx_ins_beamed_source_utxos = beamed_from
            .map(|s| serde_yaml::from_str(&s))
            .transpose()?
            .unwrap_or_default();

        let prev_txs = prev_txs.unwrap_or_else(|| vec![]);

        let prev_txs = from_strings(&prev_txs)?;
        adjust_coin_contents(&mut norm_spell, chain)?;
        let prev_txs =
            charms_client::bind_prev_txs(&norm_spell, &tx_ins_beamed_source_utxos, &prev_txs)?;

        ensure_all_prev_txs_are_present(
            &norm_spell,
            &tx_ins_beamed_source_utxos,
            &by_txid(&prev_txs),
        )?;

        let binaries = cli::app::binaries_by_vk(&self.app_runner, app_bins)?;
        let app_signatures: BTreeMap<B32, AppSignature> = app_signatures
            .map(|p| cli::app::read_app_signatures(&p))
            .transpose()?
            .unwrap_or_default();
        ensure_no_orphan_versioned_apps(&norm_spell)?;

        let pins = charms_lib::compiled_pins();
        let prev_spells = charms_client::prev_spells(&prev_txs, &SPELL_VK, &norm_spell, &pins)?;

        let charms_tx = charms_client::to_tx(
            &norm_spell,
            &prev_spells,
            &tx_ins_beamed_source_utxos,
            &prev_txs,
        );

        ensure_exact_app_binaries(&norm_spell, &app_private_inputs, &charms_tx, &binaries)?;
        ensure_versioned_apps_have_signatures(
            &norm_spell,
            &app_private_inputs,
            &charms_tx,
            &app_signatures,
        )?;

        let app_input = match binaries.is_empty() && app_signatures.is_empty() {
            true => None,
            false => Some(charms_data::AppInput {
                app_binaries: binaries.clone(),
                app_private_inputs: app_private_inputs.clone(),
                app_signatures: app_signatures.clone(),
            }),
        };

        // `spell check` makes no teeVM call, so Scrolls outputs have no key attestations yet.
        // `spell prove` fetches them.
        let input = charms_client::SpellProverInput {
            self_spell_vk: SPELL_VK,
            prev_txs: prev_txs.clone(),
            spell: norm_spell.clone(),
            tx_ins_beamed_source_utxos: tx_ins_beamed_source_utxos.clone(),
            app_input,
            v16_pubkey_attestation: None,
            scroll_attestations: None,
            scroll_chain: None,
        };
        if !charms_client::is_correct_with_pins(&input, &pins)? {
            eprintln!(
                "warning: spell has Scrolls outputs whose keys are not yet attested; \
                 spell prove binds them through teeVM"
            );
        }

        let version_changed_apps = charms_client::collect_version_changed_apps(
            &norm_spell,
            &prev_spells,
            &tx_ins_beamed_source_utxos,
        );
        let cycles_spent = self.app_runner.run_all(
            &binaries,
            &norm_spell.versioned_apps,
            &app_signatures,
            &charms_tx,
            &norm_spell.app_public_inputs,
            &app_private_inputs,
            &version_changed_apps,
        )?;

        eprintln!("cycles spent: {:?}", cycles_spent);

        Ok(())
    }
}

fn reject_ethereum_only_options(params: &SpellProveParams) -> Result<()> {
    ensure!(
        params.caller.is_none(),
        "--caller requires --chain ethereum"
    );
    ensure!(params.salt.is_none(), "--salt requires --chain ethereum");
    ensure!(
        params.chain_id.is_none(),
        "--chain-id requires --chain ethereum"
    );
    ensure!(
        params.charms.is_none(),
        "--charms requires --chain ethereum"
    );
    ensure!(
        params.tx_format == super::EthereumTxFormat::Record,
        "--tx-format unsigned-tx requires --chain ethereum"
    );
    ensure!(params.nonce.is_none(), "--nonce requires --chain ethereum");
    ensure!(
        params.gas_limit.is_none(),
        "--gas-limit requires --chain ethereum"
    );
    ensure!(
        params.max_fee_per_gas.is_none(),
        "--max-fee-per-gas requires --chain ethereum"
    );
    ensure!(
        params.max_priority_fee_per_gas.is_none(),
        "--max-priority-fee-per-gas requires --chain ethereum"
    );
    Ok(())
}

/// Fee fields for `--tx-format unsigned-tx`. `None` keeps the CHET record.
///
/// Clap requires the four fee flags when the format is `unsigned-tx` and rejects
/// them together with `--payload`. A fee flag on the record format is still rejected
/// here: clap has no "forbidden unless this value" rule.
fn ethereum_unsigned_fees(params: &SpellProveParams) -> Result<Option<Eip1559Fee>> {
    if params.tx_format != super::EthereumTxFormat::UnsignedTx {
        for (flag, set) in [
            ("--nonce", params.nonce.is_some()),
            ("--gas-limit", params.gas_limit.is_some()),
            ("--max-fee-per-gas", params.max_fee_per_gas.is_some()),
            (
                "--max-priority-fee-per-gas",
                params.max_priority_fee_per_gas.is_some(),
            ),
        ] {
            ensure!(!set, "{flag} requires --tx-format unsigned-tx");
        }
        return Ok(None);
    }
    ensure!(
        !params.payload,
        "--payload is the prover API. --tx-format unsigned-tx prints a transaction"
    );
    Ok(Some(Eip1559Fee {
        nonce: params
            .nonce
            .context("--nonce is required for --tx-format unsigned-tx")?,
        max_priority_fee_per_gas: params
            .max_priority_fee_per_gas
            .context("--max-priority-fee-per-gas is required for --tx-format unsigned-tx")?,
        max_fee_per_gas: params
            .max_fee_per_gas
            .context("--max-fee-per-gas is required for --tx-format unsigned-tx")?,
        gas_limit: params
            .gas_limit
            .context("--gas-limit is required for --tx-format unsigned-tx")?,
    }))
}

fn format_ethereum_txs(txs: &[Tx], fee: Option<&Eip1559Fee>) -> Result<String> {
    let Some(fee) = fee else {
        let hexes: Vec<String> = txs.iter().map(Tx::hex).collect();
        return Ok(serde_json::to_string(&hexes)?);
    };
    ensure!(
        txs.len() == 1,
        "--tx-format unsigned-tx prints one transaction"
    );
    let Tx::Ethereum(record) = &txs[0] else {
        bail!("--tx-format unsigned-tx is an Ethereum encoding");
    };
    let raw = crate::ethereum_raw::unsigned_transact_eip1559(record, fee)?;
    Ok(format!("0x{}", hex::encode(raw)))
}

pub(crate) fn ethereum_placeholder_json(params: &SpellProveParams) -> Result<String> {
    ensure!(
        params.change_address.is_none(),
        "--change-address is not used for an Ethereum placeholder"
    );
    ensure!(
        !params.payload,
        "--payload is the prover API. An Ethereum placeholder is built locally"
    );
    ensure!(
        params.prev_txs.is_empty(),
        "--prev-txs is not used for an Ethereum placeholder"
    );
    ensure!(
        params.beamed_from.is_none(),
        "--beamed-from is the claim side, not the placeholder"
    );
    ensure!(
        params.app_bins.is_empty(),
        "a placeholder has no app binaries"
    );
    ensure!(
        params.private_inputs.is_none(),
        "a placeholder has no private inputs"
    );
    ensure!(
        params.app_signatures.is_none(),
        "a placeholder has no app signatures"
    );
    ensure!(
        params.collateral_utxo.is_none(),
        "--collateral-utxo is not used on Ethereum"
    );
    let fee = ethereum_unsigned_fees(params)?;

    let caller = parse_fixed(
        params
            .caller
            .as_deref()
            .context("--caller is required for --chain ethereum")?,
    )?;
    let salt = parse_fixed(
        params
            .salt
            .as_deref()
            .context("--salt is required for --chain ethereum")?,
    )?;
    let chain_id = params
        .chain_id
        .context("--chain-id is required for --chain ethereum")?;
    let charms = parse_fixed(
        params
            .charms
            .as_deref()
            .context("--charms is required for --chain ethereum")?,
    )?;
    let spell: NormalizedSpell = serde_yaml::from_slice(&std::fs::read(&params.spell)?)?;
    let plan = charms_client::ethereum_tx::plan_placeholder(
        &spell,
        &charms_client::ethereum_tx::PlaceholderRequest {
            chain_id,
            charms,
            caller,
            salt,
            nonce: None,
        },
    )?;
    format_ethereum_txs(&[Tx::Ethereum(plan.record)], fee.as_ref())
}

fn parse_fixed<const N: usize>(text: &str) -> Result<[u8; N]> {
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let bytes = hex::decode(text).context("expected hex")?;
    ensure!(bytes.len() == N, "expected {N} bytes, got {}", bytes.len());
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected {N} bytes"))
}

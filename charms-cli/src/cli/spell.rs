//! `charms spell check`, `spell prove`, and `spell vk`.

use crate::{
    cli,
    cli::{
        BlobsParams, FinalityCanisterParams, IcEndpointParams, Output, SpellCheckParams,
        SpellProveParams, TeeVmParams, tx::needs_offchain_spell,
    },
};
use anyhow::{Context, Result, bail, ensure};
#[cfg(feature = "component")]
use candid::Principal;
use charms::{
    blobs::BlobsClient,
    ethereum_raw::Eip1559Fee,
    finality::{PowFinalityBundle, PowFinalityClient, read_finality_proofs},
    ic::{BlobHttpTransport, CanisterTransport},
    spell::{
        NormalizedSpell, ProveRequest, adjust_coin_contents, deployment_pins,
        ensure_all_prev_txs_are_present, ensure_exact_app_binaries,
        ensure_no_orphan_versioned_apps, ensure_versioned_apps_have_signatures, from_strings,
        host_prev_spells, hydrate_prev_txs, read_private_inputs,
    },
};
#[cfg(feature = "component")]
use charms::{
    session::SessionTransport,
    spell::{ProveSpellTxImpl, UtxoServices},
};
use charms_app_runner::AppRunner;
use charms_client::{
    CURRENT_VERSION, VerificationPins, collect_version_changed_apps_with_plain_cardano,
    pins::V16DeploymentPins,
    tx::{Chain, Tx, by_txid},
};
use charms_data::{AppSignature, B32, TxId, UtxoId, util};
use charms_verifier::SPELL_VK;
use serde_json::json;
use std::{collections::BTreeMap, io::Write, str::FromStr};

/// Runs `spell check`.
pub trait Check {
    /// Checks `params` locally and prints the result.
    fn check(&self, params: SpellCheckParams) -> Result<()>;
}

#[cfg(feature = "component")]
/// Runs `spell prove`, including the teeVM call.
pub trait Prove {
    /// Proves `params` and prints the chain result.
    fn prove(&self, params: SpellProveParams) -> impl Future<Output = Result<()>>;
}

/// Local spell checker and prover.
pub struct SpellCli {
    /// WASM runner used by `spell check`.
    pub app_runner: AppRunner,
}

/// A `spell prove` request that only teeVM can finish.
#[derive(Debug)]
pub struct PendingProof {
    /// Prove request to send to teeVM.
    pub request: ProveRequest,
    /// Unsigned EIP-1559 fees when `--tx-format unsigned-tx`.
    pub fee: Option<Eip1559Fee>,
    /// Identity and canister used for the teeVM call.
    pub teevm: TeeVmParams,
    /// `charms_blobs` canister and gateway overrides.
    pub blobs: BlobsParams,
    /// PoW finality canister overrides.
    pub finality: FinalityCanisterParams,
    /// Shared IC endpoint and cycles-wallet overrides.
    pub ic: IcEndpointParams,
    /// Per-`TxId` PoW finality proofs (and optional headers) to fetch before proving.
    pub finality_proofs: BTreeMap<TxId, PowFinalityBundle>,
    /// Whether to upload newly built UTXO off-chain spell blobs to `charms_blobs`.
    pub publish_blobs: bool,
}

/// `--spell` defaults to `/dev/stdin`. The component's stdin is a WASI stream, not that path.
fn read_spell(path: &std::path::Path) -> Result<Vec<u8>> {
    if path == std::path::Path::new("-") || path == std::path::Path::new("/dev/stdin") {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut bytes)
            .context("reading the spell from stdin")?;
        return Ok(bytes);
    }
    std::fs::read(charms::utils::open_path(path))
        .with_context(|| format!("reading {}", path.display()))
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
        // Ethereum reads the spell twice. Stdin can only be read once, so keep those bytes.
        // Other chains still reject flags before opening the spell file.
        let ethereum_spell = if params.chain == Chain::Ethereum {
            Some(read_spell(&params.spell)?)
        } else {
            reject_ethereum_only_options(&params)?;
            ensure!(params.fee_rate >= 1.0, "fee rate must be >= 1.0");
            None
        };
        if params.chain == Chain::Ethereum {
            let spell_bytes = ethereum_spell.as_deref().expect("ethereum spell bytes");
            let spell: NormalizedSpell = serde_yaml::from_slice(spell_bytes)?;
            if spell.tx.ins.as_ref().is_none_or(|ins| ins.is_empty()) {
                println!("{}", ethereum_placeholder_from(&params, &spell_bytes)?);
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
            blobs,
            finality,
            ic,
            finality_proofs,
            publish_blobs,
            ..
        } = params;
        if publish_blobs {
            ensure!(
                matches!(chain, Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin),
                "--publish-blobs is only supported on UTXO chains"
            );
            let blobs_cfg = blobs.to_config(&ic)?;
            ensure!(
                blobs_cfg.is_write_configured(),
                "--publish-blobs requires CHARMS_BLOBS_CANISTER or --blobs-canister"
            );
        }
        let finality_proofs = finality_proofs
            .as_deref()
            .map(read_finality_proofs)
            .transpose()?
            .unwrap_or_default();
        let change_address = if chain == Chain::Ethereum {
            String::new()
        } else {
            change_address.context("--change-address is required for this chain")?
        };

        let collateral_utxo = collateral_utxo
            .map(|utxo| UtxoId::from_str(&utxo))
            .transpose()?;

        let spell_bytes = match ethereum_spell {
            Some(bytes) => bytes,
            None => read_spell(&spell)?,
        };
        let norm_spell: NormalizedSpell = serde_yaml::from_slice(&spell_bytes)?;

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
            blobs,
            finality,
            ic,
            finality_proofs,
            publish_blobs,
        }))
    }
}

#[cfg(feature = "component")]
impl Prove for SpellCli {
    async fn prove(&self, params: SpellProveParams) -> Result<()> {
        let Some(PendingProof {
            request,
            fee,
            teevm,
            blobs,
            finality,
            ic,
            finality_proofs,
            publish_blobs,
        }) = self.prove_offline(params)?
        else {
            return Ok(());
        };
        let chain = request.chain;
        let blobs_cfg = blobs.to_config(&ic)?;
        let default_pow_chain =
            matches!(chain, Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin).then_some(chain);
        let finality_cfg = finality.to_config(&ic, default_pow_chain)?;
        let prover = teevm.prover(ic.ic_url.as_deref())?;
        let needs_blob_read =
            blobs_cfg.is_read_configured() && request.prev_txs.iter().any(needs_offchain_spell);
        let needs_services = needs_blob_read || publish_blobs || !finality_proofs.is_empty();
        let transactions = if needs_services {
            let identity = crate::teevm_session::identity_from_pem_file(teevm.identity_path()?)?;
            let transport = crate::teevm_session::wasi_ic_transport(&blobs_cfg.ic, identity)?;
            let blobs_client = BlobsClient::new(&transport, blobs_cfg);
            let finality_client = PowFinalityClient::new(&transport, finality_cfg);
            let services = UtxoServices {
                blobs: Some(&blobs_client),
                finality: Some(&finality_client),
                finality_proofs,
                publish_blobs,
            };
            prover
                .prove_spell_tx_with_services(request, &services)
                .await?
        } else {
            prover.prove_spell_tx(request).await?
        };
        println!(
            "{}",
            format_transactions(chain, &transactions, fee.as_ref())?
        );
        Ok(())
    }
}

/// Bitcoin, Litecoin, and Dogecoin: a JSON array of transaction hexes. Cardano: a Ledger CDDL
/// envelope.
#[cfg(feature = "component")]
fn format_transactions(
    chain: Chain,
    transactions: &[Tx],
    fee: Option<&Eip1559Fee>,
) -> Result<String> {
    match chain {
        Chain::Bitcoin | Chain::Litecoin | Chain::Dogecoin => {
            Ok(serde_json::to_string(transactions)?)
        }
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

#[cfg(any(test, feature = "component"))]
impl TeeVmParams {
    /// `--identity`. teeVM refuses the anonymous principal, so proving needs one.
    pub(crate) fn identity_path(&self) -> Result<&std::path::Path> {
        self.identity.as_deref().context(
            "--identity or CHARMS_ICP_IDENTITY is required: teeVM refuses the anonymous principal",
        )
    }
}

#[cfg(feature = "component")]
impl TeeVmParams {
    /// `--teevm-canister`, if set.
    fn canister_override(&self) -> Result<Option<Principal>> {
        (self.teevm_canister.as_deref())
            .map(|text| {
                Principal::from_text(text)
                    .with_context(|| format!("--teevm-canister {text} is not a principal"))
            })
            .transpose()
    }

    /// A prover calling teeVM as `--identity`.
    pub(crate) fn prover(
        &self,
        ic_url: Option<&str>,
    ) -> Result<ProveSpellTxImpl<SessionTransport>> {
        let identity = crate::teevm_session::identity_from_pem_file(self.identity_path()?)?;
        if let Some(canister) = self.canister_override()? {
            #[cfg(feature = "test-overrides")]
            {
                let config =
                    crate::teevm_session::test_config(identity, canister.to_text(), ic_url)?;
                return crate::teevm_session::prover_open(config);
            }
            #[cfg(not(feature = "test-overrides"))]
            {
                let _ = (canister, ic_url);
                bail!("--teevm-canister needs a test-overrides build");
            }
        }
        let _ = ic_url;
        crate::teevm_session::prover(identity)
    }
}

impl Check for SpellCli {
    fn check(&self, params: SpellCheckParams) -> Result<()> {
        self.check_with_pins(params, &deployment_pins()?)
    }
}

impl SpellCli {
    /// Returns true when `spell check` needs IC canister calls to hydrate missing off-chain
    /// UTXO spell blobs or fetch PoW finality certificates.
    pub(crate) fn check_needs_ic(params: &SpellCheckParams) -> Result<bool> {
        if params.finality_proofs.is_some() {
            return Ok(true);
        }
        let blobs_cfg = params.blobs.to_config(&params.ic)?;
        if !blobs_cfg.is_read_configured() {
            return Ok(false);
        }
        let prev_txs = from_strings(params.prev_txs.as_deref().unwrap_or(&[]))?;
        Ok(prev_txs.iter().any(needs_offchain_spell))
    }

    /// `spell check` with optional off-chain blob hydration and PoW finality certificate fetching.
    pub async fn check_with_services<B, F>(
        &self,
        params: SpellCheckParams,
        deployment: &V16DeploymentPins,
        blobs: Option<&BlobsClient<B>>,
        finality: Option<&PowFinalityClient<F>>,
    ) -> Result<()>
    where
        B: CanisterTransport + BlobHttpTransport,
        F: CanisterTransport,
    {
        let pins = VerificationPins::from_deployment_pins(deployment);
        let finality_proofs = params
            .finality_proofs
            .as_deref()
            .map(read_finality_proofs)
            .transpose()?
            .unwrap_or_default();
        let raw_prev_txs = from_strings(params.prev_txs.as_deref().unwrap_or(&[]))?;
        let hydrated_prev_txs =
            hydrate_prev_txs(raw_prev_txs, blobs, finality, &finality_proofs, Some(&pins)).await?;
        self.check_prepared(params, deployment, hydrated_prev_txs)
    }

    /// `spell check` under `deployment`. Offline, with no teeVM attestation, v16 previous
    /// proofs verify under its pinned `V16_FALCON_PUBKEY`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn check_with_pins(
        &self,
        params: SpellCheckParams,
        deployment: &V16DeploymentPins,
    ) -> Result<()> {
        ensure!(
            params.finality_proofs.is_none(),
            "--finality-proofs requires the wasip3 charms CLI component"
        );
        let prev_txs = from_strings(params.prev_txs.as_deref().unwrap_or(&[]))?;
        self.check_prepared(params, deployment, prev_txs)
    }

    fn check_prepared(
        &self,
        SpellCheckParams {
            spell,
            private_inputs,
            beamed_from,
            app_bins,
            app_signatures,
            chain,
            ..
        }: SpellCheckParams,
        deployment: &V16DeploymentPins,
        prev_txs: Vec<Tx>,
    ) -> Result<()> {
        let spell_vk = deployment.spell_vk.unwrap_or_default();
        let pins = VerificationPins::from_deployment_pins(deployment);
        let mut norm_spell: NormalizedSpell = serde_yaml::from_slice(&read_spell(&spell)?)?;

        let app_private_inputs = private_inputs
            .map(|p| read_private_inputs(&p))
            .transpose()?
            .unwrap_or_default();

        let tx_ins_beamed_source_utxos = beamed_from
            .map(|s| serde_yaml::from_str(&s))
            .transpose()?
            .unwrap_or_default();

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

        let (prev_spells, plain_cardano) =
            host_prev_spells(&prev_txs, &spell_vk, &norm_spell, &pins)?;
        let charms_tx = charms_client::to_tx(
            &norm_spell,
            &prev_spells,
            &tx_ins_beamed_source_utxos,
            &prev_txs,
        )?;
        let version_changed_apps = collect_version_changed_apps_with_plain_cardano(
            &norm_spell,
            &prev_spells,
            &tx_ins_beamed_source_utxos,
            &plain_cardano,
        );

        ensure_exact_app_binaries(
            &norm_spell,
            &app_private_inputs,
            &charms_tx,
            &version_changed_apps,
            &binaries,
        )?;
        ensure_versioned_apps_have_signatures(
            &norm_spell,
            &app_private_inputs,
            &charms_tx,
            &version_changed_apps,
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

        let input = charms_client::SpellProverInput {
            self_spell_vk: spell_vk,
            prev_txs: prev_txs.clone(),
            spell: norm_spell.clone(),
            tx_ins_beamed_source_utxos: tx_ins_beamed_source_utxos.clone(),
            app_input,
            v16_pubkey_attestation: None,
            scroll_attestations: None,
            scroll_chain: charms_client::scrolls::is_coinbase_hosted_spell(&norm_spell)
                .then_some(chain),
        };
        if !charms_client::is_correct_with_trusted_pins(&input, &pins)? {
            eprintln!(
                "warning: spell has Scrolls outputs whose keys are not yet attested; \
                 spell prove binds them through teeVM"
            );
        }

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
        "--payload prints the prove request. --tx-format unsigned-tx prints a transaction"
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
    let raw = charms::ethereum_raw::unsigned_transact_eip1559(record, fee)?;
    Ok(format!("0x{}", hex::encode(raw)))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn ethereum_placeholder_json(params: &SpellProveParams) -> Result<String> {
    ethereum_placeholder_from(params, &read_spell(&params.spell)?)
}

fn ethereum_placeholder_from(params: &SpellProveParams, spell_bytes: &[u8]) -> Result<String> {
    ensure!(
        params.change_address.is_none(),
        "--change-address is not used for an Ethereum placeholder"
    );
    ensure!(
        !params.payload,
        "--payload prints the prove request. An Ethereum placeholder is built locally"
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
    ensure!(
        !params.publish_blobs,
        "--publish-blobs is only supported on UTXO chains"
    );
    ensure!(
        params.finality_proofs.is_none(),
        "--finality-proofs is not used for an Ethereum placeholder"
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
    let spell: NormalizedSpell = serde_yaml::from_slice(spell_bytes)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        Amount, ScriptBuf, TxOut, WPubkeyHash,
        hashes::Hash,
        secp256k1::rand::{SeedableRng, rngs::StdRng},
    };
    use charms::blobs::BlobsConfig;
    use charms::finality::PowFinalityConfig;
    use charms::spell::{
        prove::test_transport::{falcon_keypair, pins},
        test_support::{ethereum_hosted, prove_spell_tx, request},
    };
    use charms::tx::bitcoin_tx::{spell_op_return, tx_input};
    use charms_client::{
        NormalizedCharms,
        attestation::test_support::sign_falcon_1024,
        bitcoin_tx::{BitcoinTx, spell_commitment_op_return},
        tx::{EnchantedTx, extract_spell_for_display, to_serialized_pv},
    };
    use charms_data::{App, Data, NativeOutput, TOKEN, TxId};
    use std::path::PathBuf;

    fn p2wpkh(byte: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([byte; 20]))
    }

    fn token() -> App {
        App {
            tag: TOKEN,
            identity: B32([0x41; 32]),
            vk: B32([0x42; 32]),
        }
    }

    /// A v16 Bitcoin transaction whose output 0 holds `amount` [`token`]s, proven under the
    /// test pins.
    fn v16_bitcoin_tokens(amount: u64) -> Tx {
        let mut carried = NormalizedSpell::default();
        carried.app_public_inputs.insert(token(), Data::empty());
        carried.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&amount))])];
        let enchanted = |proof: Vec<u8>| {
            let op_return = spell_op_return(&util::write(&(&carried, proof)).unwrap()).unwrap();
            let tx = bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: tx_input(&[UtxoId(TxId([0x61; 32]), 0)]),
                output: vec![
                    TxOut {
                        value: Amount::from_sat(10_000),
                        script_pubkey: p2wpkh(1),
                    },
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: op_return,
                    },
                ],
            };
            Tx::Bitcoin(BitcoinTx::Simple(tx))
        };
        let committed = extract_spell_for_display(&enchanted(vec![])).unwrap();
        let public_values = to_serialized_pv(
            CURRENT_VERSION,
            &pins().spell_vk.unwrap(),
            Chain::Bitcoin,
            &committed,
        );
        let proof = sign_falcon_1024(
            &falcon_keypair().0,
            &public_values,
            &mut StdRng::seed_from_u64(5),
        )
        .unwrap();
        enchanted(proof)
    }

    fn write_spell(name: &str, spell: &NormalizedSpell) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("charms-check-{}-{name}.yaml", std::process::id()));
        std::fs::write(&path, serde_yaml::to_string(spell).unwrap()).unwrap();
        path
    }

    fn check(
        name: &str,
        spell: &NormalizedSpell,
        prev_txs: &[Tx],
        chain: Chain,
        deployment: &V16DeploymentPins,
    ) -> Result<()> {
        let params = SpellCheckParams {
            spell: write_spell(name, spell),
            private_inputs: None,
            beamed_from: None,
            app_bins: vec![],
            app_signatures: None,
            prev_txs: Some(
                prev_txs
                    .iter()
                    .map(|tx| serde_json::to_string(tx).unwrap())
                    .collect(),
            ),
            chain,
            finality_proofs: None,
            blobs: Default::default(),
            finality: Default::default(),
            ic: Default::default(),
            identity: Default::default(),
        };
        cli::spell_cli().check_with_pins(params, deployment)
    }

    #[test]
    fn offline_check_reads_v16_bitcoin_charms_under_the_deployment_pins() {
        let prev = v16_bitcoin_tokens(1000);
        let mut transfer = NormalizedSpell::default();
        transfer.app_public_inputs.insert(token(), Data::empty());
        transfer.tx.ins = Some(vec![UtxoId(prev.tx_id(), 0)]);
        transfer.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&1000u64))])];
        transfer.tx.coins = Some(vec![NativeOutput {
            amount: 9_000,
            dest: p2wpkh(2).to_bytes(),
            content: None,
        }]);
        let prev = [prev];

        check("v16-bitcoin", &transfer, &prev, Chain::Bitcoin, &pins()).unwrap();
        let unpinned = V16DeploymentPins {
            v16_falcon_pubkey: None,
            ..pins()
        };
        let err = check("v16-bitcoin", &transfer, &prev, Chain::Bitcoin, &unpinned).unwrap_err();
        assert!(
            err.to_string()
                .contains("no v16 Falcon public key is pinned or attested"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn offline_check_accepts_a_spell_spending_a_proven_v16_ethereum_record() {
        let (spell, prev_txs) = ethereum_hosted(0);
        let txs = prove_spell_tx()
            .prove_spell_tx(request(spell, prev_txs, Chain::Ethereum))
            .await
            .unwrap();
        let [Tx::Ethereum(record)] = txs.as_slice() else {
            panic!("one Ethereum record: {txs:?}");
        };
        let mut next = NormalizedSpell::default();
        next.tx.ins = Some(vec![UtxoId(record.tx_id(), 0)]);
        next.tx.outs = vec![NormalizedCharms::new()];
        next.tx.coins = Some(vec![NativeOutput {
            amount: 0,
            dest: vec![2; 20],
            content: None,
        }]);
        let prev = [Tx::Ethereum(record.clone())];

        check("v16-ethereum", &next, &prev, Chain::Ethereum, &pins()).unwrap();
        let unpinned = V16DeploymentPins {
            v16_falcon_pubkey: None,
            ..pins()
        };
        assert!(check("v16-ethereum", &next, &prev, Chain::Ethereum, &unpinned).is_err());
    }

    #[tokio::test]
    async fn spell_check_with_services_hydrates_offchain_blob_for_v16_commitment_prev_tx() {
        struct OneBlob {
            hash: [u8; 32],
            blob: Vec<u8>,
        }

        impl CanisterTransport for OneBlob {
            async fn query(
                &self,
                _: candid::Principal,
                method: &str,
                args: &[u8],
            ) -> Result<Vec<u8>> {
                ensure!(method == "get");
                let h: serde_bytes::ByteArray<32> = candid::decode_one(args)?;
                let found = (h.into_array() == self.hash)
                    .then(|| serde_bytes::ByteBuf::from(self.blob.clone()));
                Ok(candid::encode_one(found)?)
            }

            async fn update(&self, _: candid::Principal, _: &str, _: &[u8]) -> Result<Vec<u8>> {
                bail!("unexpected update")
            }
        }

        impl BlobHttpTransport for OneBlob {
            async fn get(&self, _: &str) -> Result<(u16, Vec<u8>)> {
                bail!("unexpected http get")
            }
        }

        // Build a proven v16 Bitcoin commitment tx and strip off its off-chain spell bytes.
        let mut carried = NormalizedSpell::default();
        carried.app_public_inputs.insert(token(), Data::empty());
        carried.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&1000u64))])];
        let dummy = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: tx_input(&[UtxoId(TxId([0x62; 32]), 0)]),
            output: vec![
                TxOut {
                    value: Amount::from_sat(10_000),
                    script_pubkey: p2wpkh(1),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: spell_op_return(
                        &util::write(&(&carried, Vec::<u8>::new())).unwrap(),
                    )
                    .unwrap(),
                },
            ],
        };
        let committed =
            extract_spell_for_display(&Tx::Bitcoin(BitcoinTx::Simple(dummy.clone()))).unwrap();
        let pv = to_serialized_pv(
            CURRENT_VERSION,
            &pins().spell_vk.unwrap(),
            Chain::Bitcoin,
            &committed,
        );
        let proof =
            sign_falcon_1024(&falcon_keypair().0, &pv, &mut StdRng::seed_from_u64(8)).unwrap();
        let spell_cbor = util::write(&(&carried, proof)).unwrap();
        let mut commitment_tx = dummy;
        commitment_tx.output[1].script_pubkey = spell_commitment_op_return(&spell_cbor);
        let bare_prev = Tx::Bitcoin(BitcoinTx::Simple(commitment_tx));

        let mut transfer = NormalizedSpell::default();
        transfer.app_public_inputs.insert(token(), Data::empty());
        transfer.tx.ins = Some(vec![UtxoId(bare_prev.tx_id(), 0)]);
        transfer.tx.outs = vec![NormalizedCharms::from([(0, Data::from(&1000u64))])];
        transfer.tx.coins = Some(vec![NativeOutput {
            amount: 9_000,
            dest: p2wpkh(2).to_bytes(),
            content: None,
        }]);

        let transport = OneBlob {
            hash: *blake3::hash(&spell_cbor).as_bytes(),
            blob: spell_cbor,
        };
        let canister = candid::Principal::from_slice(&[0x77; 10]);
        let blobs = BlobsClient::new(
            &transport,
            BlobsConfig::default().with_canister_id(Some(canister)),
        );
        let finality = PowFinalityClient::new(&transport, PowFinalityConfig::default());

        let params = SpellCheckParams {
            spell: write_spell("v16-hydrated-check", &transfer),
            private_inputs: None,
            beamed_from: None,
            app_bins: vec![],
            app_signatures: None,
            prev_txs: Some(vec![serde_json::to_string(&bare_prev).unwrap()]),
            chain: Chain::Bitcoin,
            finality_proofs: None,
            blobs: Default::default(),
            finality: Default::default(),
            ic: Default::default(),
            identity: Default::default(),
        };

        cli::spell_cli()
            .check_with_services(params, &pins(), Some(&blobs), Some(&finality))
            .await
            .unwrap();
    }
}

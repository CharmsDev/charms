#[cfg(feature = "cli")]
pub mod cli;
pub mod ethereum_raw;
pub mod script;
pub mod spell;
#[cfg(any(feature = "wasi-http", test))]
pub mod teevm_wasi;
pub mod tx;
pub mod utils;

#[cfg(feature = "wasm")]
use crate::spell::prove::{ProverAuth, ProverOptions, prover_for};
use crate::spell::{ProveRequest, ProveSpellTxImpl, TeeVmTransport};
use charms_client::tx::Tx;
pub use charms_lib::SPELL_VK;
#[cfg(feature = "wasm")]
pub use charms_lib::extract_and_verify_spell_js;
#[cfg(feature = "wasm")]
use wasm_bindgen::{JsValue, prelude::wasm_bindgen};

/// Prove a spell in teeVM and return the chain-specific transactions, ready to sign and
/// broadcast.
///
/// - Bitcoin and Litecoin: `[spell_tx]` with spell and Falcon-1024 proof in an `OP_RETURN`
///   output and teeVM witnesses on its Scrolls inputs.
/// - Cardano: `[spell_tx]` with the spell datum and, when scripts run, the `CARDANO_VKEY`
///   witness. Requires `collateral_utxo` for scripted transactions.
/// - Ethereum: `[record]` carrying `schnorr_sig || falcon_proof`.
pub async fn prove<T: TeeVmTransport>(
    prover: &ProveSpellTxImpl<T>,
    req: ProveRequest,
) -> anyhow::Result<Vec<Tx>> {
    prover.prove_spell_tx(req).await
}

/// [`prove`] from JavaScript, calling teeVM directly through `ic-agent`.
///
/// - `request`: a [`ProveRequest`].
/// - `auth`: `{ pem }`, or `{ sessionKeyPem, delegationChain }` with an `@dfinity/identity`
///   `DelegationChain.toJSON()`.
/// - `options`: `{ teevmCanisterId?, icUrl?, pins? }`.
///
/// Returns the transactions [`prove`] returns.
#[cfg(feature = "wasm")]
#[wasm_bindgen(js_name = "proveSpell")]
pub async fn prove_spell_js(
    request: JsValue,
    auth: JsValue,
    options: JsValue,
) -> Result<JsValue, JsValue> {
    let request: ProveRequest = serde_wasm_bindgen::from_value(request)?;
    let auth: ProverAuth = serde_wasm_bindgen::from_value(auth)?;
    let options: Option<ProverOptions> = serde_wasm_bindgen::from_value(options)?;
    let js_error = |e: anyhow::Error| JsValue::from_str(&format!("{e:#}"));
    let prover = prover_for(auth, options.unwrap_or_default()).map_err(js_error)?;
    let transactions = prove(&prover, request).await.map_err(js_error)?;
    Ok(serde_wasm_bindgen::to_value(&transactions)?)
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;
    use charms_client::{
        NormalizedCharms, NormalizedSpell, NormalizedTransaction, ethereum_tx::EthereumTx,
        tx::EnchantedTx,
    };
    use charms_data::{NativeOutput, UtxoId, util};

    #[test]
    fn spell_vk_is_the_charms_lib_spell_vk() {
        assert_eq!(SPELL_VK, charms_lib::SPELL_VK);
        let pins = crate::spell::deployment_pins().unwrap();
        assert_eq!(pins.spell_vk.unwrap_or_default(), SPELL_VK);
    }

    pub(crate) fn v16_deploy_claim() -> (NormalizedSpell, EthereumTx) {
        let caller = [0x11; 20];
        let reference = [0x22; 20];
        let next = [0x33; 20];
        let charms = [
            0x72, 0x69, 0xcc, 0x77, 0x8b, 0x9b, 0x90, 0xee, 0xe6, 0x71, 0x7b, 0x3d, 0x30, 0x50,
            0xe3, 0x72, 0xe3, 0x99, 0xd8, 0xe7,
        ];
        let mut salt = [0u8; 32];
        salt[31] = 1;
        let carried = NormalizedSpell {
            version: 16,
            tx: NormalizedTransaction {
                outs: vec![NormalizedCharms::new(), NormalizedCharms::new()],
                coins: Some(vec![
                    NativeOutput {
                        amount: 0,
                        dest: caller.to_vec(),
                        content: None,
                    },
                    NativeOutput {
                        amount: 0,
                        dest: reference.to_vec(),
                        content: None,
                    },
                ]),
                ..Default::default()
            },
            ..Default::default()
        };
        let plan = charms_client::ethereum_tx::plan_placeholder(
            &carried,
            &charms_client::ethereum_tx::PlaceholderRequest {
                chain_id: 31_337,
                charms,
                caller,
                salt,
                nonce: None,
            },
        )
        .unwrap();
        let tx_id = plan.record.tx_id();
        let claim = NormalizedSpell {
            version: 16,
            tx: NormalizedTransaction {
                ins: Some(vec![UtxoId(tx_id, 0)]),
                refs: Some(vec![UtxoId(tx_id, 1)]),
                outs: vec![NormalizedCharms::new()],
                coins: Some(vec![NativeOutput {
                    amount: 0,
                    dest: next.to_vec(),
                    content: None,
                }]),
                ..Default::default()
            },
            ..Default::default()
        };
        let expected = hex::decode(include_str!(
            "../ethereum/test/vectors/v16-deploy-claim.hex"
        ))
        .unwrap();
        assert_eq!(util::write(&claim).unwrap(), expected);
        (claim, plan.record)
    }

    #[test]
    fn the_v16_deploy_claim_matches_the_solidity_vector() {
        let (claim, record) = v16_deploy_claim();
        assert_eq!(claim.version, charms_client::CURRENT_VERSION);
        assert!(record.anchor.is_some());
        assert!(record.proof.is_empty());
    }
}

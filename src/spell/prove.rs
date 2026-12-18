//! v16 spell proving: teeVM runs the `SPELL_VK` spell checker on the sealed
//! [`SpellProverInput`] and signs `(SPELL_VK, spell)` with Falcon-1024.

use anyhow::{anyhow, ensure};
use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr};
use charms_client::{
    CURRENT_VERSION, NormalizedSpell, SpellProverInput, VerificationPins, attested_pins,
    ethereum_tx::eth_verifier_digest,
    is_correct_with_pins,
    tx::{Tx, extract_spell_for_display, to_serialized_pv},
};
use charms_data::util;
use charms_teevm::{
    SignatureScheme, crypto::verify_falcon_1024, pins::V16DeploymentPins,
    types::PublicKeyAttestation,
};
#[cfg(any(feature = "native", feature = "wasm", feature = "wasi-http"))]
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_with::{Bytes, serde_as};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
};

/// Context of every error a teeVM call returns.
pub const TEEVM_CALL_FAILED: &str = "teeVM call failed";

/// `signing_nonce` of module keys that are not scoped to an output.
pub const NO_SIGNING_NONCE: [u8; 32] = [0; 32];

/// What teeVM returned from `run`: the module's committed output and its signatures over it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealedRun {
    pub committed: Vec<u8>,
    pub signatures: BTreeMap<SignatureScheme, Vec<u8>>,
}

impl SealedRun {
    pub fn signature(&self, scheme: SignatureScheme) -> anyhow::Result<&[u8]> {
        let signature = (self.signatures.get(&scheme))
            .ok_or_else(|| anyhow!("teeVM returned no {} signature", scheme.id()))?;
        ensure!(
            signature.len() == scheme.signature_len(),
            "teeVM returned a {}-byte {} signature",
            signature.len(),
            scheme.id()
        );
        Ok(signature)
    }
}

/// The ICP API boundary nodes.
pub const IC_URL: &str = "https://icp-api.io";

/// `Send` off Wasm. Wasm teeVM futures hold JavaScript or WASI handles.
#[cfg(not(target_family = "wasm"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_family = "wasm"))]
impl<T: Send + ?Sized> MaybeSend for T {}
#[cfg(target_family = "wasm")]
pub trait MaybeSend {}
#[cfg(target_family = "wasm")]
impl<T: ?Sized> MaybeSend for T {}

/// `Sync` off Wasm.
#[cfg(not(target_family = "wasm"))]
pub trait MaybeSync: Sync {}
#[cfg(not(target_family = "wasm"))]
impl<T: Sync + ?Sized> MaybeSync for T {}
#[cfg(target_family = "wasm")]
pub trait MaybeSync {}
#[cfg(target_family = "wasm")]
impl<T: ?Sized> MaybeSync for T {}

/// The teeVM calls a Charms client makes. [`charms_teevm::client::TeeVmClient`] implements it
/// over `ic-agent`, and `teevm_wasi::WasiTeeVmClient` over `wasi:http`.
pub trait TeeVmTransport: MaybeSend + MaybeSync {
    fn public_keys(
        &self,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        schemes: BTreeSet<SignatureScheme>,
    ) -> impl Future<Output = anyhow::Result<PublicKeyAttestation>> + MaybeSend;

    /// `prepare`, seal `private_input` to the caller, then `run`.
    fn run_sealed(
        &self,
        vk: &[u8; 32],
        private_input: &[u8],
        schemes: BTreeSet<SignatureScheme>,
        signing_nonce: &[u8; 32],
        committed: Option<Vec<u8>>,
    ) -> impl Future<Output = anyhow::Result<SealedRun>> + MaybeSend;
}

/// A ChaCha20 RNG seeded from the platform's randomness.
#[cfg(any(feature = "native", feature = "wasm", feature = "wasi-http"))]
pub fn seeded_rng() -> anyhow::Result<ChaCha20Rng> {
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).map_err(|e| anyhow!("no platform randomness: {e}"))?;
    Ok(ChaCha20Rng::from_seed(seed))
}

#[cfg(any(feature = "native", feature = "wasm"))]
mod client {
    use super::{
        IC_URL, SealedRun, TEEVM_CALL_FAILED, TeeVmTransport, deployment_pins,
        deployment_pins_overridden_by, seeded_rng,
    };
    use crate::spell::{ProveSpellTxImpl, TeeVmSpellProver};
    use anyhow::{Context, anyhow, bail};
    use charms_teevm::{
        SignatureScheme, client::TeeVmClient, pins::V16DeploymentPins, types::PublicKeyAttestation,
    };
    use ic_agent::{
        Agent, Identity,
        export::Principal,
        identity::{
            BasicIdentity, DelegatedIdentity, Delegation, Prime256v1Identity, Secp256k1Identity,
            SignedDelegation,
        },
    };
    use serde::Deserialize;
    use serde_json::Value;
    use std::collections::BTreeSet;
    #[cfg(feature = "native")]
    use std::path::Path;

    impl TeeVmTransport for TeeVmClient {
        async fn public_keys(
            &self,
            vk: &[u8; 32],
            signing_nonce: &[u8; 32],
            schemes: BTreeSet<SignatureScheme>,
        ) -> anyhow::Result<PublicKeyAttestation> {
            TeeVmClient::public_keys(self, vk, signing_nonce, schemes)
                .await
                .context(TEEVM_CALL_FAILED)
        }

        async fn run_sealed(
            &self,
            vk: &[u8; 32],
            private_input: &[u8],
            schemes: BTreeSet<SignatureScheme>,
            signing_nonce: &[u8; 32],
            committed: Option<Vec<u8>>,
        ) -> anyhow::Result<SealedRun> {
            let mut rng = seeded_rng()?;
            let response = TeeVmClient::run_sealed(
                self,
                vk,
                private_input,
                schemes,
                signing_nonce,
                committed,
                &mut rng,
            )
            .await
            .context(TEEVM_CALL_FAILED)?;
            Ok(SealedRun {
                committed: response.committed.into_vec(),
                signatures: (response.signatures.into_iter())
                    .map(|(scheme, signature)| (scheme, signature.into_vec()))
                    .collect(),
            })
        }
    }

    /// An ICP identity from a PEM file: secp256k1 (`dfx` default), Ed25519 or P-256.
    #[cfg(feature = "native")]
    pub fn load_identity(pem_path: &Path) -> anyhow::Result<Box<dyn Identity>> {
        let pem = std::fs::read(pem_path)
            .with_context(|| format!("reading ICP identity {}", pem_path.display()))?;
        load_identity_from_pem_bytes(&pem).map_err(|e| anyhow!("{}: {e}", pem_path.display()))
    }

    /// An ICP identity from PEM bytes: secp256k1 (`dfx` default), Ed25519 or P-256.
    pub fn load_identity_from_pem_bytes(pem: &[u8]) -> anyhow::Result<Box<dyn Identity>> {
        if let Ok(identity) = Secp256k1Identity::from_pem(pem) {
            return Ok(Box::new(identity));
        }
        if let Ok(identity) = BasicIdentity::from_pem(pem) {
            return Ok(Box::new(identity));
        }
        if let Ok(identity) = Prime256v1Identity::from_pem(pem) {
            return Ok(Box::new(identity));
        }
        bail!("not a secp256k1, Ed25519 or P-256 PEM identity")
    }

    /// `@dfinity/identity` `DelegationChain.toJSON()`: hex keys, signatures and targets, and a
    /// hex nanosecond expiration.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DelegationChainJson {
        delegations: Vec<SignedDelegationJson>,
        public_key: String,
    }

    #[derive(Deserialize)]
    struct SignedDelegationJson {
        delegation: DelegationJson,
        signature: String,
    }

    #[derive(Deserialize)]
    struct DelegationJson {
        pubkey: String,
        expiration: String,
        #[serde(default)]
        targets: Option<Vec<String>>,
    }

    fn signed_delegation(json: SignedDelegationJson) -> anyhow::Result<SignedDelegation> {
        let targets = (json.delegation.targets)
            .map(|targets| {
                (targets.iter())
                    .map(|target| Ok(Principal::try_from_slice(&hex::decode(target)?)?))
                    .collect::<anyhow::Result<Vec<_>>>()
            })
            .transpose()?;
        Ok(SignedDelegation {
            delegation: Delegation {
                pubkey: hex::decode(&json.delegation.pubkey)?,
                expiration: u64::from_str_radix(&json.delegation.expiration, 16)
                    .context("delegation expiration is not hex")?,
                targets,
                permissions: None,
            },
            signature: hex::decode(&json.signature)?,
        })
    }

    /// The session key in `session_key_pem`, acting for the principal that `delegation_chain`
    /// (`DelegationChain.toJSON()` of `@dfinity/identity`) delegates from. Refuses a chain whose
    /// signatures do not link that principal to the session key.
    pub fn load_delegated_identity(
        session_key_pem: &[u8],
        delegation_chain: &str,
    ) -> anyhow::Result<Box<dyn Identity>> {
        let chain: DelegationChainJson =
            serde_json::from_str(delegation_chain).context("parsing the delegation chain")?;
        let delegations = (chain.delegations.into_iter())
            .map(signed_delegation)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let identity = DelegatedIdentity::new(
            hex::decode(&chain.public_key)?,
            load_identity_from_pem_bytes(session_key_pem)?,
            delegations,
        )
        .map_err(|e| anyhow!("the delegation chain does not reach the session key: {e}"))?;
        Ok(Box::new(identity))
    }

    /// A prover calling teeVM at `ic_url` as `identity`. `canister_id` overrides the pinned
    /// canister. Refuses the anonymous principal.
    pub fn teevm_prover(
        identity: Box<dyn Identity>,
        ic_url: &str,
        canister_id: Option<Principal>,
        mut pins: V16DeploymentPins,
    ) -> anyhow::Result<ProveSpellTxImpl<TeeVmClient>> {
        let canister_id =
            canister_id.unwrap_or_else(|| Principal::from_slice(pins.teevm_canister_id()));
        pins.teevm_canister_id = Some(canister_id.as_slice().to_vec());
        let agent = Agent::builder()
            .with_url(ic_url)
            .with_boxed_identity(identity)
            .build()
            .context("building the ICP agent")?;
        let transport = TeeVmClient::new(agent, canister_id)?;
        Ok(ProveSpellTxImpl::new(TeeVmSpellProver::new(
            transport, pins,
        )))
    }

    /// How `proveSpell` authenticates to teeVM.
    #[derive(Deserialize)]
    #[serde(untagged)]
    pub enum ProverAuth {
        Pem {
            pem: String,
        },
        /// `delegationChain` is `DelegationChain.toJSON()`, or that JSON as a string.
        #[serde(rename_all = "camelCase")]
        Delegation {
            session_key_pem: String,
            delegation_chain: Value,
        },
    }

    /// Where `proveSpell` reaches teeVM. `pins` overrides the compiled deployment pins,
    /// field by field, in the `CHARMS_V16_PINS_FILE` format.
    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct ProverOptions {
        pub teevm_canister_id: Option<String>,
        pub ic_url: Option<String>,
        pub pins: Option<Value>,
    }

    pub fn prover_for(
        auth: ProverAuth,
        options: ProverOptions,
    ) -> anyhow::Result<ProveSpellTxImpl<TeeVmClient>> {
        let identity = match auth {
            ProverAuth::Pem { pem } => load_identity_from_pem_bytes(pem.as_bytes())?,
            ProverAuth::Delegation {
                session_key_pem,
                delegation_chain,
            } => {
                let chain = match delegation_chain {
                    Value::String(json) => json,
                    chain => chain.to_string(),
                };
                load_delegated_identity(session_key_pem.as_bytes(), &chain)?
            }
        };
        let pins = match &options.pins {
            Some(pins) => deployment_pins_overridden_by(&pins.to_string())?,
            None => deployment_pins()?,
        };
        let canister_id = (options.teevm_canister_id.as_deref())
            .map(|text| {
                Principal::from_text(text)
                    .with_context(|| format!("teevmCanisterId {text} is not a principal"))
            })
            .transpose()?;
        teevm_prover(
            identity,
            options.ic_url.as_deref().unwrap_or(IC_URL),
            canister_id,
            pins,
        )
    }
}

#[cfg(feature = "native")]
pub use client::load_identity;
#[cfg(any(feature = "native", feature = "wasm"))]
pub use client::{
    ProverAuth, ProverOptions, load_delegated_identity, load_identity_from_pem_bytes, prover_for,
    teevm_prover,
};

/// Clears the inputs and coins a chain fills back in from the hosting transaction.
pub fn clear_inputs_and_coins(mut norm_spell: NormalizedSpell) -> NormalizedSpell {
    norm_spell.tx.ins = None;
    norm_spell.tx.coins = None;
    norm_spell
}

/// The pins this build was compiled with, overridden by `CHARMS_V16_PINS_FILE` and
/// `CHARMS_V16_<FIELD>` at run time.
pub fn deployment_pins() -> anyhow::Result<V16DeploymentPins> {
    deployment_pins_from(|name| std::env::var(name).ok())
}

pub fn deployment_pins_from(
    env: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<V16DeploymentPins> {
    overridden_pins(charms_lib::compiled_deployment_pins(), env)
}

/// The compiled pins, with every pin set in `overrides` (`CHARMS_V16_PINS_FILE` JSON) replaced.
pub fn deployment_pins_overridden_by(overrides: &str) -> anyhow::Result<V16DeploymentPins> {
    merged_pins(
        charms_lib::compiled_deployment_pins(),
        &V16DeploymentPins::from_json(overrides)?,
    )
}

/// `compiled`, with every pin `env` sets replaced.
fn overridden_pins(
    compiled: V16DeploymentPins,
    env: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<V16DeploymentPins> {
    merged_pins(compiled, &V16DeploymentPins::from_env(env)?)
}

/// `base`, with every pin set in `overrides` replaced.
fn merged_pins(
    base: V16DeploymentPins,
    overrides: &V16DeploymentPins,
) -> anyhow::Result<V16DeploymentPins> {
    let mut fields = json_fields(&base)?;
    for (name, value) in json_fields(overrides)? {
        if !value.is_null() {
            fields.insert(name, value);
        }
    }
    Ok(V16DeploymentPins::from_json(
        &Value::Object(fields).to_string(),
    )?)
}

fn json_fields(pins: &V16DeploymentPins) -> anyhow::Result<serde_json::Map<String, Value>> {
    match serde_json::to_value(pins)? {
        Value::Object(fields) => Ok(fields),
        _ => unreachable!("pins serialize to a JSON object"),
    }
}

/// `pins.<name>`, or an error naming the unpinned key.
pub fn pinned<T: Copy>(pin: Option<T>, name: &str) -> anyhow::Result<T> {
    pin.ok_or_else(|| anyhow!("{name} is not pinned"))
}

fn carries_v16_spell(tx: &Tx) -> bool {
    extract_spell_for_display(tx).is_ok_and(|spell| spell.version >= CURRENT_VERSION)
}

/// `ETH_VERIFIER_VK` input: the spell's public values and Falcon proof for `CharmsApply`.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct EthVerifierInput {
    chain_id: u64,
    charms_proxy: [u8; 20],
    spell_vk: [u8; 32],
    #[serde_as(as = "Bytes")]
    spell_cbor: Vec<u8>,
    #[serde_as(as = "Bytes")]
    falcon_proof: Vec<u8>,
}

/// `SpellCodec.publicValues(spellVk, spellCbor)`.
fn eth_public_values(spell_vk: &[u8; 32], spell_cbor: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut public_values = vec![0x82];
    public_values.extend(util::write(spell_vk)?);
    public_values.extend_from_slice(spell_cbor);
    Ok(public_values)
}

/// Proves v16 spells directly on teeVM.
pub struct TeeVmSpellProver<T> {
    pub transport: T,
    pub pins: V16DeploymentPins,
}

impl<T: TeeVmTransport> TeeVmSpellProver<T> {
    pub fn new(transport: T, pins: V16DeploymentPins) -> Self {
        Self { transport, pins }
    }

    pub fn spell_vk(&self) -> anyhow::Result<[u8; 32]> {
        pinned(self.pins.spell_vk, "SPELL_VK")
    }

    pub fn verification_pins(&self) -> VerificationPins {
        VerificationPins::from_deployment_pins(&self.pins)
    }

    /// teeVM `public_keys(SPELL_VK, [0; 32], {Fn_Dsa_1024_V0_4_0})` when a previous
    /// transaction carries a v16 spell, whose proof only verifies under the attested key.
    pub async fn v16_pubkey_attestation(
        &self,
        prev_txs: &[Tx],
    ) -> anyhow::Result<Option<PublicKeyAttestation>> {
        if !prev_txs.iter().any(carries_v16_spell) {
            return Ok(None);
        }
        let attestation = (self.transport)
            .public_keys(
                &self.spell_vk()?,
                &NO_SIGNING_NONCE,
                BTreeSet::from([SignatureScheme::Fn_Dsa_1024_V0_4_0]),
            )
            .await?;
        Ok(Some(attestation))
    }

    /// The 1280-B Falcon-1024 proof of `input.spell` under `SPELL_VK`. Checks the spell
    /// locally first, so an incorrect spell never reaches teeVM.
    pub async fn prove(&self, mut input: SpellProverInput) -> anyhow::Result<Vec<u8>> {
        let spell_vk = self.spell_vk()?;
        input.self_spell_vk = spell_vk;
        if input.v16_pubkey_attestation.is_none() {
            input.v16_pubkey_attestation = self.v16_pubkey_attestation(&input.prev_txs).await?;
        }
        let pins = self.verification_pins();
        ensure!(
            is_correct_with_pins(&input, &pins)?,
            "the spell's Scrolls outputs have no key attestations"
        );
        let falcon_pubkey = attested_pins(&pins, &spell_vk, input.v16_pubkey_attestation.as_ref())?
            .v16_falcon_pubkey
            .or(pins.v16_falcon_pubkey);

        let public_values = to_serialized_pv(CURRENT_VERSION, &spell_vk, &input.spell);
        let run = (self.transport)
            .run_sealed(
                &spell_vk,
                &util::write(&input)?,
                BTreeSet::from([SignatureScheme::Fn_Dsa_1024_V0_4_0]),
                &NO_SIGNING_NONCE,
                None,
            )
            .await?;
        ensure!(
            run.committed == public_values,
            "SPELL_VK committed other public values than (SPELL_VK, spell)"
        );
        let proof = run.signature(SignatureScheme::Fn_Dsa_1024_V0_4_0)?.to_vec();
        if let Some(pubkey) = falcon_pubkey {
            ensure!(
                verify_falcon_1024(&pubkey, &public_values, &proof),
                "the spell proof does not verify under V16_FALCON_PUBKEY"
            );
        }
        Ok(proof)
    }

    /// `ETH_VERIFIER_VK`'s 64-B BIP-340 signature over the Ethereum verifier digest of
    /// `spell` and its Falcon proof.
    pub async fn sign_eth_proof(
        &self,
        chain_id: u64,
        charms_proxy: [u8; 20],
        spell: &NormalizedSpell,
        falcon_proof: &[u8],
    ) -> anyhow::Result<[u8; 64]> {
        let vk = pinned(self.pins.eth_verifier_vk, "ETH_VERIFIER_VK")?;
        let spell_vk = self.spell_vk()?;
        let spell_cbor = util::write(spell)?;
        let digest = eth_verifier_digest(
            chain_id,
            &charms_proxy,
            &eth_public_values(&spell_vk, &spell_cbor)?,
            falcon_proof,
        );
        let input = EthVerifierInput {
            chain_id,
            charms_proxy,
            spell_vk,
            spell_cbor,
            falcon_proof: falcon_proof.to_vec(),
        };
        let run = (self.transport)
            .run_sealed(
                &vk,
                &util::write(&input)?,
                BTreeSet::from([SignatureScheme::Schnorr_Secp256k1]),
                &NO_SIGNING_NONCE,
                Some(digest.to_vec()),
            )
            .await?;
        let signature: [u8; 64] = run
            .signature(SignatureScheme::Schnorr_Secp256k1)?
            .try_into()
            .expect("signature_len checked");
        if let Some(pubkey) = self.pins.eth_verifier_pubkey {
            ensure!(
                verify_bip340(&pubkey, &digest, &signature),
                "the ETH_VERIFIER_VK signature does not verify under ETH_VERIFIER_PUBKEY"
            );
        }
        Ok(signature)
    }
}

pub fn verify_bip340(pubkey: &[u8; 32], digest: &[u8; 32], signature: &[u8; 64]) -> bool {
    let (Ok(pubkey), Ok(signature)) = (
        XOnlyPublicKey::from_slice(pubkey),
        schnorr::Signature::from_slice(signature),
    ) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &Message::from_digest(*digest), &pubkey)
        .is_ok()
}

/// A fixed `signing_nonce` and committed output the transport expects, with the signatures it
/// returns.
#[cfg(test)]
pub(crate) mod test_transport {
    use super::*;
    use bitcoin::secp256k1::{Keypair, rand::SeedableRng, rand::rngs::StdRng};
    use charms_teevm::crypto::{
        keygen_falcon_1024, public_keys_attestation_message, sign_falcon_1024,
        sign_public_keys_attestation,
    };
    use ed25519_dalek::Signer;
    use sha2::Digest;
    use std::sync::{Mutex, OnceLock};

    pub fn falcon_keypair() -> &'static (Vec<u8>, Vec<u8>) {
        static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        KEY.get_or_init(|| {
            let (sk, pk) = keygen_falcon_1024(&mut StdRng::seed_from_u64(16));
            (sk.to_vec(), pk)
        })
    }

    /// Derives each module key from `(vk, signing_nonce)` and attests with the Falcon key. `run`
    /// signs `outputs[vk]`, else `committed`, else, like the spell checker, `(vk, spell)` of a
    /// sealed [`SpellProverInput`].
    pub struct FakeTeeVm {
        pub canister_id: Vec<u8>,
        pub calls: Mutex<Vec<(String, [u8; 32], [u8; 32], Option<Vec<u8>>)>>,
        /// Committed output of each `run`, by module VK.
        pub outputs: Mutex<BTreeMap<[u8; 32], Vec<u8>>>,
    }

    impl FakeTeeVm {
        pub fn new(canister_id: &[u8]) -> Self {
            Self {
                canister_id: canister_id.to_vec(),
                calls: Mutex::new(vec![]),
                outputs: Mutex::new(BTreeMap::new()),
            }
        }

        pub fn schnorr_keypair(vk: &[u8; 32], signing_nonce: &[u8; 32]) -> Keypair {
            let seed = sha2::Sha256::digest([vk.as_slice(), signing_nonce].concat());
            Keypair::from_seckey_slice(&Secp256k1::new(), &seed).unwrap()
        }

        pub fn ed25519_key(vk: &[u8; 32]) -> ed25519_dalek::SigningKey {
            ed25519_dalek::SigningKey::from_bytes(&sha2::Sha256::digest(vk).into())
        }

        fn key(scheme: SignatureScheme, vk: &[u8; 32], signing_nonce: &[u8; 32]) -> Vec<u8> {
            match scheme {
                SignatureScheme::Schnorr_Secp256k1 => Self::schnorr_keypair(vk, signing_nonce)
                    .x_only_public_key()
                    .0
                    .serialize()
                    .to_vec(),
                SignatureScheme::Ed25519 => {
                    Self::ed25519_key(vk).verifying_key().to_bytes().to_vec()
                }
                SignatureScheme::Fn_Dsa_1024_V0_4_0 => falcon_keypair().1.clone(),
                SignatureScheme::Ecdsa_Secp256k1 => unimplemented!(),
            }
        }

        fn sign(
            scheme: SignatureScheme,
            vk: &[u8; 32],
            signing_nonce: &[u8; 32],
            message: &[u8],
        ) -> Vec<u8> {
            match scheme {
                SignatureScheme::Schnorr_Secp256k1 => {
                    let digest: [u8; 32] = message.try_into().unwrap();
                    Secp256k1::new()
                        .sign_schnorr_no_aux_rand(
                            &Message::from_digest(digest),
                            &Self::schnorr_keypair(vk, signing_nonce),
                        )
                        .serialize()
                        .to_vec()
                }
                SignatureScheme::Ed25519 => Self::ed25519_key(vk).sign(message).to_bytes().to_vec(),
                SignatureScheme::Fn_Dsa_1024_V0_4_0 => {
                    sign_falcon_1024(&falcon_keypair().0, message, &mut StdRng::seed_from_u64(1))
                        .unwrap()
                }
                SignatureScheme::Ecdsa_Secp256k1 => unimplemented!(),
            }
        }
    }

    impl TeeVmTransport for FakeTeeVm {
        async fn public_keys(
            &self,
            vk: &[u8; 32],
            signing_nonce: &[u8; 32],
            schemes: BTreeSet<SignatureScheme>,
        ) -> anyhow::Result<PublicKeyAttestation> {
            self.calls
                .lock()
                .unwrap()
                .push(("public_keys".into(), *vk, *signing_nonce, None));
            let keys: BTreeMap<SignatureScheme, Vec<u8>> = (schemes.into_iter())
                .map(|scheme| (scheme, Self::key(scheme, vk, signing_nonce)))
                .collect();
            let message =
                public_keys_attestation_message(vk, signing_nonce, &self.canister_id, &keys)
                    .unwrap();
            let attestation = sign_public_keys_attestation(
                &falcon_keypair().0,
                &message,
                &mut StdRng::seed_from_u64(2),
            )
            .unwrap();
            Ok(PublicKeyAttestation { keys, attestation })
        }

        async fn run_sealed(
            &self,
            vk: &[u8; 32],
            private_input: &[u8],
            schemes: BTreeSet<SignatureScheme>,
            signing_nonce: &[u8; 32],
            committed: Option<Vec<u8>>,
        ) -> anyhow::Result<SealedRun> {
            self.calls
                .lock()
                .unwrap()
                .push(("run".into(), *vk, *signing_nonce, committed.clone()));
            let checked_spell = || {
                let input: SpellProverInput = util::read(private_input).ok()?;
                Some(to_serialized_pv(CURRENT_VERSION, vk, &input.spell))
            };
            let output = (self.outputs.lock().unwrap().get(vk).cloned())
                .or(committed)
                .or_else(checked_spell)
                .ok_or_else(|| anyhow!("no output for module {}", hex::encode(vk)))?;
            Ok(SealedRun {
                signatures: (schemes.into_iter())
                    .map(|scheme| (scheme, Self::sign(scheme, vk, signing_nonce, &output)))
                    .collect(),
                committed: output,
            })
        }
    }

    /// Compiled `v16_charms` Plutus V3 validator built with a zero `cardano_vkey_hash`.
    pub fn v16_cardano_script() -> Vec<u8> {
        hex::decode(
            "590110010100229800aba2aba1aab9faab9eaab9dab9a9bae002488888896600264646530013006\
             37540032232330010010032259800800c528456600266e3cdd71806800801c528c4cc008008c038\
             00500920189180518059805980598059805980598059805800cc02400e6012004911112cc004cdc\
             3a400000b1323300537586008601a6ea800d2211c00000000000000000000000000000000000000\
             00000000000000000000375c601c60186ea801a2b30013370e9001002c4c8cc88cc01cdd6180318\
             079baa00548811c0000000000000000000000000000000000000000000000000000000000300f00\
             1300f3010001300c375400d164028805060106012002601000260086ea802229344d95900201",
        )
        .unwrap()
    }

    /// Pins under which [`FakeTeeVm`] attestations and proofs verify.
    pub fn pins() -> V16DeploymentPins {
        let cardano_vkey = FakeTeeVm::ed25519_key(&[0x54; 32])
            .verifying_key()
            .to_bytes();
        V16DeploymentPins {
            attestation_key: Some(falcon_keypair().1.clone()),
            spell_vk: Some([0x51; 32]),
            v16_falcon_pubkey: Some(falcon_keypair().1.clone()),
            scrolls_bitcoin_vk: Some([0x52; 32]),
            scrolls_litecoin_vk: Some([0x53; 32]),
            cardano_vk: Some([0x54; 32]),
            cardano_vkey: Some(cardano_vkey),
            cardano_vkey_hash: Some(*pallas_crypto::hash::Hasher::<224>::hash(&cardano_vkey)),
            v16_cardano_script: Some(v16_cardano_script()),
            eth_verifier_vk: Some([0x55; 32]),
            eth_verifier_pubkey: Some(
                FakeTeeVm::schnorr_keypair(&[0x55; 32], &NO_SIGNING_NONCE)
                    .x_only_public_key()
                    .0
                    .serialize(),
            ),
            ..Default::default()
        }
    }

    pub fn prover() -> TeeVmSpellProver<FakeTeeVm> {
        let pins = pins();
        TeeVmSpellProver::new(FakeTeeVm::new(pins.teevm_canister_id()), pins)
    }
}

#[cfg(test)]
mod tests {
    use super::{test_transport::*, *};
    use charms_client::{NormalizedCharms, bitcoin_tx::BitcoinTx, tx::EnchantedTx};
    use charms_data::{NativeOutput, TxId, UtxoId};
    use charms_teevm::types::PRODUCTION_TEEVM_CANISTER_ID_BYTES;

    fn input(spell: NormalizedSpell, prev_txs: Vec<Tx>) -> SpellProverInput {
        SpellProverInput {
            self_spell_vk: [0; 32],
            prev_txs,
            spell,
            tx_ins_beamed_source_utxos: Default::default(),
            app_input: None,
            v16_pubkey_attestation: None,
            scroll_attestations: None,
            scroll_chain: None,
        }
    }

    fn funding_tx() -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(10_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        }
    }

    fn plain_spell(prev: &Tx) -> NormalizedSpell {
        let mut spell = NormalizedSpell::default();
        spell.tx.ins = Some(vec![UtxoId(prev.tx_id(), 0)]);
        spell.tx.outs = vec![NormalizedCharms::new()];
        spell.tx.coins = Some(vec![NativeOutput {
            amount: 9_000,
            dest: vec![0x51, 0x20],
            content: None,
        }]);
        spell
    }

    #[tokio::test]
    async fn the_spell_runs_sealed_under_spell_vk_and_returns_the_falcon_signature() {
        let prover = prover();
        let prev = Tx::Bitcoin(BitcoinTx::Simple(funding_tx()));
        let spell = plain_spell(&prev);
        let public_values = to_serialized_pv(CURRENT_VERSION, &[0x51; 32], &spell);
        prover
            .transport
            .outputs
            .lock()
            .unwrap()
            .insert([0x51; 32], public_values.clone());

        let proof = prover.prove(input(spell, vec![prev])).await.unwrap();
        assert_eq!(proof.len(), 1280);
        assert!(verify_falcon_1024(
            &falcon_keypair().1,
            &public_values,
            &proof
        ));
        let calls = prover.transport.calls.lock().unwrap();
        assert_eq!(
            calls.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(),
            vec!["run"],
            "no v16 previous transaction, so no public_keys call"
        );
        assert_eq!(calls[0].1, [0x51; 32]);
        assert_eq!(calls[0].2, [0; 32]);
        assert_eq!(calls[0].3, None);
    }

    #[tokio::test]
    async fn a_run_committing_other_public_values_is_rejected() {
        let prover = prover();
        let prev = Tx::Bitcoin(BitcoinTx::Simple(funding_tx()));
        prover
            .transport
            .outputs
            .lock()
            .unwrap()
            .insert([0x51; 32], vec![1, 2, 3]);
        let err = prover
            .prove(input(plain_spell(&prev), vec![prev]))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("other public values"), "{err}");
    }

    #[tokio::test]
    async fn an_incorrect_spell_never_reaches_teevm() {
        let prover = prover();
        let prev = Tx::Bitcoin(BitcoinTx::Simple(funding_tx()));
        let mut spell = plain_spell(&prev);
        spell.tx.ins = Some(vec![UtxoId(TxId([7; 32]), 0)]);
        prover.prove(input(spell, vec![prev])).await.unwrap_err();
        assert!(prover.transport.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn unpinned_keys_are_named() {
        let prover = TeeVmSpellProver::new(
            FakeTeeVm::new(PRODUCTION_TEEVM_CANISTER_ID_BYTES),
            V16DeploymentPins::default(),
        );
        assert_eq!(
            prover.spell_vk().unwrap_err().to_string(),
            "SPELL_VK is not pinned"
        );
    }

    #[test]
    fn env_pins_override_the_compiled_pins() {
        let pins = deployment_pins_from(|name| match name {
            "CHARMS_V16_CARDANO_VK" => Some("44".repeat(32)),
            _ => None,
        })
        .unwrap();
        assert_eq!(pins.cardano_vk, Some([0x44; 32]));
        assert_eq!(pins.spell_vk.unwrap_or([0; 32]), charms_lib::SPELL_VK);
        assert_eq!(
            VerificationPins::from_deployment_pins(&pins),
            charms_lib::compiled_pins()
        );
    }

    #[test]
    fn without_env_overrides_every_compiled_pin_is_kept() {
        assert_eq!(
            deployment_pins_from(|_| None).unwrap(),
            charms_lib::compiled_deployment_pins()
        );
    }

    #[test]
    fn env_overrides_keep_the_compiled_signing_pins() {
        let compiled = V16DeploymentPins {
            metadata_vk: Some([0x56; 32]),
            metadata_signer_v16_pubkey: Some([0x57; 32]),
            ..pins()
        };
        let pins = overridden_pins(compiled.clone(), |name| {
            (name == "CHARMS_V16_SPELL_VK").then(|| "44".repeat(32))
        })
        .unwrap();
        assert_eq!(
            pins,
            V16DeploymentPins {
                spell_vk: Some([0x44; 32]),
                ..compiled.clone()
            }
        );
        assert!(
            [
                pins.cardano_vk,
                pins.cardano_vkey,
                pins.eth_verifier_vk,
                pins.eth_verifier_pubkey,
                pins.metadata_vk,
                pins.metadata_signer_v16_pubkey,
            ]
            .iter()
            .all(Option::is_some)
        );
    }

    #[tokio::test]
    async fn the_eth_verifier_signs_the_digest_of_the_proven_spell() {
        let prover = prover();
        let spell = NormalizedSpell::default();
        let falcon_proof = vec![7; 1280];
        let signature = prover
            .sign_eth_proof(1, [0x33; 20], &spell, &falcon_proof)
            .await
            .unwrap();
        let public_values = to_serialized_pv(CURRENT_VERSION, &[0x51; 32], &spell);
        let digest = eth_verifier_digest(1, &[0x33; 20], &public_values, &falcon_proof);
        let pubkey = FakeTeeVm::schnorr_keypair(&[0x55; 32], &[0; 32])
            .x_only_public_key()
            .0
            .serialize();
        assert!(verify_bip340(&pubkey, &digest, &signature));
        let calls = prover.transport.calls.lock().unwrap();
        assert_eq!(calls[0].1, [0x55; 32]);
        assert_eq!(calls[0].3, Some(digest.to_vec()));
    }
}

#[cfg(all(test, feature = "native"))]
mod client_tests {
    use super::*;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, spki::der::pem::LineEnding};
    use ic_agent::{
        Identity,
        export::Principal,
        identity::{BasicIdentity, Delegation},
    };
    use serde_json::json;

    const OTHER_CANISTER: &str = "rrkah-fqaaa-aaaaa-aaaaq-cai";

    fn ed25519_pem(seed: u8) -> String {
        (ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
            .to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .to_string()
    }

    fn basic_identity(seed: u8) -> BasicIdentity {
        BasicIdentity::from_pem(ed25519_pem(seed).as_bytes()).unwrap()
    }

    /// `DelegationChain.toJSON()` from the key of `root_seed` to the key of `session_seed`.
    fn delegation_chain(root_seed: u8, session_seed: u8, tampered: bool) -> Value {
        let root = basic_identity(root_seed);
        let target = Principal::from_text(OTHER_CANISTER).unwrap();
        let delegation = Delegation {
            pubkey: basic_identity(session_seed).public_key().unwrap(),
            expiration: 0x1800_0000_0000_0000,
            targets: Some(vec![target]),
            permissions: None,
        };
        let mut signature = (root.sign_delegation(&delegation).unwrap().signature).unwrap();
        if tampered {
            signature[0] ^= 1;
        }
        json!({
            "delegations": [{
                "delegation": {
                    "expiration": format!("{:x}", delegation.expiration),
                    "pubkey": hex::encode(&delegation.pubkey),
                    "targets": [hex::encode_upper(target.as_slice())],
                },
                "signature": hex::encode(signature),
            }],
            "publicKey": hex::encode(root.public_key().unwrap()),
        })
    }

    #[test]
    fn pem_identities_of_each_supported_curve_load() {
        let secp256k1 = k256::SecretKey::from_slice(&[7; 32]).unwrap();
        let p256 = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        for pem in [
            ed25519_pem(7),
            secp256k1.to_sec1_pem(LineEnding::LF).unwrap().to_string(),
            p256.to_sec1_pem(LineEnding::LF).unwrap().to_string(),
        ] {
            let identity = load_identity_from_pem_bytes(pem.as_bytes()).unwrap();
            assert_ne!(identity.sender().unwrap(), Principal::anonymous());
        }
        assert_eq!(
            load_identity_from_pem_bytes(b"not a key")
                .err()
                .unwrap()
                .to_string(),
            "not a secp256k1, Ed25519 or P-256 PEM identity"
        );
    }

    #[test]
    fn a_session_key_acts_for_the_principal_its_delegation_chain_starts_from() {
        let root = basic_identity(1).sender().unwrap();
        let chain = delegation_chain(1, 2, false);
        let identity = load_delegated_identity(ed25519_pem(2).as_bytes(), &chain.to_string());
        assert_eq!(identity.unwrap().sender().unwrap(), root);

        for chain in [Value::String(chain.to_string()), chain] {
            let auth: ProverAuth = serde_json::from_value(json!({
                "sessionKeyPem": ed25519_pem(2),
                "delegationChain": chain,
            }))
            .unwrap();
            let prover = prover_for(auth, ProverOptions::default()).unwrap();
            assert_eq!(prover.prover.transport.caller(), root);
        }
    }

    #[test]
    fn a_delegation_chain_that_does_not_reach_the_session_key_is_refused() {
        for (chain, session_seed) in [
            (delegation_chain(1, 2, true), 2),
            (delegation_chain(1, 2, false), 3),
        ] {
            let err =
                load_delegated_identity(ed25519_pem(session_seed).as_bytes(), &chain.to_string())
                    .err()
                    .unwrap();
            assert!(
                err.to_string()
                    .starts_with("the delegation chain does not reach the session key"),
                "{err}"
            );
        }
    }

    #[test]
    fn prover_options_override_the_canister_and_the_pins() {
        let auth: ProverAuth = serde_json::from_value(json!({ "pem": ed25519_pem(1) })).unwrap();
        let options: ProverOptions = serde_json::from_value(json!({
            "teevmCanisterId": OTHER_CANISTER,
            "icUrl": "http://127.0.0.1:4943",
            "pins": { "cardano_vk": "44".repeat(32) },
        }))
        .unwrap();
        let prover = prover_for(auth, options).unwrap();
        let canister = Principal::from_text(OTHER_CANISTER).unwrap();
        assert_eq!(prover.prover.transport.canister_id(), canister);
        assert_eq!(
            prover.prover.pins,
            V16DeploymentPins {
                teevm_canister_id: Some(canister.as_slice().to_vec()),
                cardano_vk: Some([0x44; 32]),
                ..charms_lib::compiled_deployment_pins()
            }
        );
        assert!(
            serde_json::from_value::<ProverOptions>(json!({ "canisterId": OTHER_CANISTER }))
                .is_err()
        );
    }

    #[test]
    fn official_32_byte_bip340_vectors_match_rust_secp256k1() {
        let json: Value =
            serde_json::from_str(include_str!("../../test-vectors/bip340-vectors.json")).unwrap();
        let vectors = json["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 19);
        let unhex = |s: &str| hex::decode(s.strip_prefix("0x").unwrap()).unwrap();
        let mut checked = 0usize;
        let mut valid = 0usize;
        for v in vectors {
            let msg = unhex(v["message"].as_str().unwrap());
            if msg.len() != 32 {
                continue;
            }
            let pk: [u8; 32] = unhex(v["publicKey"].as_str().unwrap()).try_into().unwrap();
            let sig: [u8; 64] = unhex(v["signature"].as_str().unwrap()).try_into().unwrap();
            let expected = v["valid"].as_bool().unwrap();
            let ok = verify_bip340(&pk, &msg.try_into().unwrap(), &sig);
            assert_eq!(ok, expected, "vector {}", v["index"]);
            if ok {
                valid += 1;
            }
            checked += 1;
        }
        assert_eq!(checked, 15);
        assert_eq!(valid, 5);
    }
}

//! v16 spell proving: teeVM runs the `SPELL_VK` spell checker on the sealed
//! [`SpellProverInput`] and signs `(SPELL_VK, spell)` with Falcon-1024.

use anyhow::{anyhow, ensure};
use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr};
use charms_client::{
    CURRENT_VERSION, NormalizedSpell, SpellProverInput, VerificationPins, attested_pins,
    attestation::PublicKeyAttestation,
    ethereum_tx::eth_verifier_digest,
    host_chain, is_correct_with_pins, is_correct_with_trusted_pins,
    pins::V16DeploymentPins,
    tx::{Chain, to_serialized_pv},
};
use charms_data::util;
#[cfg(any(feature = "teevm", test))]
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use serde::{Deserialize, Serialize};
#[cfg(any(test, feature = "test-overrides"))]
use serde_json::Value;
use serde_with::{Bytes, serde_as};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
};
use teevm_core::{SignatureScheme, signature_len, verify_stdout};

/// Context of every error a teeVM call returns.
pub const TEEVM_CALL_FAILED: &str = "teeVM call failed";

/// `signing_nonce` of module keys that are not scoped to an output.
pub const NO_SIGNING_NONCE: [u8; 32] = [0; 32];

/// What teeVM returned from `run`: the module's committed output and its signatures over it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SealedRun {
    /// Bytes the module printed.
    pub committed: Vec<u8>,
    /// Signatures over [`Self::committed`], keyed by scheme.
    pub signatures: BTreeMap<SignatureScheme, Vec<u8>>,
}

impl SealedRun {
    /// The signature for `scheme`, or an error if it is missing or the wrong length.
    pub fn signature(&self, scheme: SignatureScheme) -> anyhow::Result<&[u8]> {
        let signature = (self.signatures.get(&scheme))
            .ok_or_else(|| anyhow!("teeVM returned no {} signature", scheme.id()))?;
        ensure!(
            signature.len() == signature_len(scheme),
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
/// Wasm stand-in for `Send`. Wasm teeVM futures hold JavaScript or WASI handles.
#[cfg(target_family = "wasm")]
pub trait MaybeSend {}
#[cfg(target_family = "wasm")]
impl<T: ?Sized> MaybeSend for T {}

/// `Sync` off Wasm.
#[cfg(not(target_family = "wasm"))]
pub trait MaybeSync: Sync {}
#[cfg(not(target_family = "wasm"))]
impl<T: Sync + ?Sized> MaybeSync for T {}
/// Wasm stand-in for `Sync`.
#[cfg(target_family = "wasm")]
pub trait MaybeSync {}
#[cfg(target_family = "wasm")]
impl<T: ?Sized> MaybeSync for T {}

/// The teeVM calls a Charms client makes. Tests use a fake transport.
/// The WASI component implements it with `teevm-wasi-p3`.
pub trait TeeVmTransport: MaybeSend + MaybeSync {
    /// teeVM `public_keys` for `vk` and `signing_nonce`.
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
#[cfg(any(feature = "teevm", test))]
pub fn seeded_rng() -> anyhow::Result<ChaCha20Rng> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow!("no platform randomness: {e}"))?;
    Ok(ChaCha20Rng::from_seed(seed))
}

/// Clears the inputs and coins a chain fills back in from the hosting transaction.
pub fn clear_inputs_and_coins(mut norm_spell: NormalizedSpell) -> NormalizedSpell {
    norm_spell.tx.ins = None;
    norm_spell.tx.coins = None;
    norm_spell
}

/// The pins this build was compiled with.
///
/// With the `test-overrides` feature enabled, `CHARMS_V16_PINS_FILE` and
/// `CHARMS_V16_<FIELD>` override the compiled pins at run time.
pub fn deployment_pins() -> anyhow::Result<V16DeploymentPins> {
    #[cfg(feature = "test-overrides")]
    {
        deployment_pins_from(|name| std::env::var(name).ok())
    }
    #[cfg(not(feature = "test-overrides"))]
    {
        Ok(charms_verifier::compiled_deployment_pins())
    }
}

/// Compiled pins, with every pin `env` sets replaced.
#[cfg(any(test, feature = "test-overrides"))]
pub fn deployment_pins_from(
    env: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<V16DeploymentPins> {
    overridden_pins(charms_verifier::compiled_deployment_pins(), env)
}

/// The compiled pins, with every pin set in `overrides` (`CHARMS_V16_PINS_FILE` JSON) replaced.
#[cfg(any(test, feature = "test-overrides"))]
pub fn deployment_pins_overridden_by(overrides: &str) -> anyhow::Result<V16DeploymentPins> {
    merged_pins(
        charms_verifier::compiled_deployment_pins(),
        &V16DeploymentPins::from_json(overrides)?,
    )
}

/// `compiled`, with every pin `env` sets replaced.
#[cfg(any(test, feature = "test-overrides"))]
fn overridden_pins(
    compiled: V16DeploymentPins,
    env: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<V16DeploymentPins> {
    merged_pins(compiled, &V16DeploymentPins::from_env(env)?)
}

/// `base`, with every pin set in `overrides` replaced.
#[cfg(any(test, feature = "test-overrides"))]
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

#[cfg(any(test, feature = "test-overrides"))]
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
    let mut public_values = vec![0x83];
    public_values.extend(util::write(spell_vk)?);
    public_values.extend(util::write(&Chain::Ethereum)?);
    public_values.extend_from_slice(spell_cbor);
    Ok(public_values)
}

/// Proves v16 spells directly on teeVM.
pub struct TeeVmSpellProver<T> {
    /// teeVM client used for `public_keys` and `run`.
    pub transport: T,
    /// Deployment pins this prover trusts.
    pub pins: V16DeploymentPins,
    #[cfg(any(test, feature = "test-helpers"))]
    test_attestation_key: Option<Vec<u8>>,
}

impl<T: TeeVmTransport> TeeVmSpellProver<T> {
    /// A prover that calls `transport` under `pins`.
    pub fn new(transport: T, pins: V16DeploymentPins) -> Self {
        Self {
            transport,
            pins,
            #[cfg(any(test, feature = "test-helpers"))]
            test_attestation_key: None,
        }
    }

    /// Sets a runtime test attestation key for host tests using [`test_transport::FakeTeeVm`].
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn with_test_attestation_key(mut self, key: Vec<u8>) -> Self {
        self.test_attestation_key = Some(key);
        self
    }

    /// The pinned [`SPELL_VK`](crate::SPELL_VK), or an error if it is unset.
    pub fn spell_vk(&self) -> anyhow::Result<[u8; 32]> {
        pinned(self.pins.spell_vk, "SPELL_VK")
    }

    /// Verification pins derived from [`Self::pins`].
    pub fn verification_pins(&self) -> VerificationPins {
        #[allow(unused_mut)]
        let mut pins = VerificationPins::from_deployment_pins(&self.pins);
        #[cfg(any(test, feature = "test-helpers"))]
        {
            pins.test_attestation_key = self.test_attestation_key.clone();
        }
        pins
    }

    /// teeVM `public_keys(SPELL_VK, [0; 32], {Fn_Dsa_1024_V0_4_0})` carrying `V16_FALCON_PUBKEY`.
    pub async fn v16_pubkey_attestation(&self) -> anyhow::Result<PublicKeyAttestation> {
        self.transport
            .public_keys(
                &self.spell_vk()?,
                &NO_SIGNING_NONCE,
                BTreeSet::from([SignatureScheme::Fn_Dsa_1024_V0_4_0]),
            )
            .await
    }

    /// The 1280-B Falcon-1024 proof of `input.spell` under `SPELL_VK`. Checks the spell
    /// locally first, so an incorrect spell never reaches teeVM.
    pub async fn prove(&self, mut input: SpellProverInput) -> anyhow::Result<Vec<u8>> {
        let spell_vk = self.spell_vk()?;
        input.self_spell_vk = spell_vk;
        let pins = self.verification_pins();
        if input.v16_pubkey_attestation.is_none() && pins.v16_falcon_pubkey.is_some() {
            ensure!(
                is_correct_with_trusted_pins(&input, &pins)?,
                "the spell's Scrolls outputs have no key attestations"
            );
            input.v16_pubkey_attestation = Some(self.v16_pubkey_attestation().await?);
        } else {
            if input.v16_pubkey_attestation.is_none() {
                input.v16_pubkey_attestation = Some(self.v16_pubkey_attestation().await?);
            }
            ensure!(
                is_correct_with_pins(&input, &pins)?,
                "the spell's Scrolls outputs have no key attestations"
            );
        }
        let falcon_pubkey = attested_pins(&pins, &spell_vk, input.v16_pubkey_attestation.as_ref())?
            .v16_falcon_pubkey;

        let chain = host_chain(&input.spell, &input.prev_txs, input.scroll_chain)?;
        let public_values = to_serialized_pv(CURRENT_VERSION, &spell_vk, chain, &input.spell);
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
            "SPELL_VK committed other public values than (SPELL_VK, host_chain, spell)"
        );
        let proof = run.signature(SignatureScheme::Fn_Dsa_1024_V0_4_0)?.to_vec();
        if let Some(pubkey) = falcon_pubkey {
            ensure!(
                verify_stdout(
                    SignatureScheme::Fn_Dsa_1024_V0_4_0,
                    &pubkey,
                    &public_values,
                    &proof
                ),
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

/// True when `signature` is a BIP-340 signature of `digest` under the x-only `pubkey`.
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
#[cfg(any(test, feature = "test-helpers"))]
/// Fake teeVM transport used by host tests.
#[allow(missing_docs)]
pub mod test_transport {
    use super::*;
    use bitcoin::secp256k1::{Keypair, rand::SeedableRng, rand::rngs::StdRng};
    use charms_client::attestation::test_support::{
        keygen_falcon_1024, sign_falcon_1024, sign_public_keys_attestation,
    };
    use ed25519_dalek::Signer;
    use sha2::Digest;
    use std::sync::{Mutex, OnceLock};
    use teevm_core::{SigningNonce, Vk, public_keys_message};

    pub fn falcon_keypair() -> &'static (Vec<u8>, Vec<u8>) {
        static KEY: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        KEY.get_or_init(|| keygen_falcon_1024(&mut StdRng::seed_from_u64(16)))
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

        pub fn ecdsa_secret_key(
            vk: &[u8; 32],
            signing_nonce: &[u8; 32],
        ) -> bitcoin::secp256k1::SecretKey {
            let seed = sha2::Sha256::digest([vk.as_slice(), signing_nonce].concat());
            bitcoin::secp256k1::SecretKey::from_slice(&seed).unwrap()
        }

        pub fn ecdsa_pubkey(
            vk: &[u8; 32],
            signing_nonce: &[u8; 32],
        ) -> bitcoin::CompressedPublicKey {
            let sk = Self::ecdsa_secret_key(vk, signing_nonce);
            bitcoin::CompressedPublicKey(bitcoin::secp256k1::PublicKey::from_secret_key(
                &Secp256k1::new(),
                &sk,
            ))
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
                SignatureScheme::Ecdsa_Secp256k1 => {
                    Self::ecdsa_pubkey(vk, signing_nonce).to_bytes().to_vec()
                }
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
                SignatureScheme::Ecdsa_Secp256k1 => {
                    let digest: [u8; 32] = message.try_into().unwrap();
                    assert!(
                        !teevm_core::ecdsa_prehash_is_zero(&digest),
                        "ECDSA prehash must not be zero"
                    );
                    Secp256k1::new()
                        .sign_ecdsa(
                            &Message::from_digest(digest),
                            &Self::ecdsa_secret_key(vk, signing_nonce),
                        )
                        .serialize_compact()
                        .to_vec()
                }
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
            let message = public_keys_message(
                &Vk::new(*vk),
                &SigningNonce::new(*signing_nonce),
                &self.canister_id,
                &keys,
            )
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
                let chain = host_chain(&input.spell, &input.prev_txs, input.scroll_chain).ok()?;
                Some(to_serialized_pv(CURRENT_VERSION, vk, chain, &input.spell))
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
            spell_vk: Some([0x51; 32]),
            v16_falcon_pubkey: Some(falcon_keypair().1.clone()),
            scrolls_bitcoin_vk: Some([0x52; 32]),
            scrolls_litecoin_vk: Some([0x53; 32]),
            scrolls_dogecoin_vk: Some([0x58; 32]),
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
            .with_test_attestation_key(falcon_keypair().1.clone())
    }
}

#[cfg(test)]
mod tests {
    use charms_client::tx::Tx;

    use super::{test_transport::*, *};
    use charms_client::{NormalizedCharms, bitcoin_tx::BitcoinTx, tx::EnchantedTx};
    use charms_data::{NativeOutput, TxId, UtxoId};
    use teevm_core::MAINNET_TEEVM_PRINCIPAL;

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
        let public_values = to_serialized_pv(CURRENT_VERSION, &[0x51; 32], Chain::Bitcoin, &spell);
        prover
            .transport
            .outputs
            .lock()
            .unwrap()
            .insert([0x51; 32], public_values.clone());

        let proof = prover.prove(input(spell, vec![prev])).await.unwrap();
        assert_eq!(proof.len(), 1280);
        assert!(teevm_core::verify_stdout(
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            &falcon_keypair().1,
            &public_values,
            &proof
        ));
        let calls = prover.transport.calls.lock().unwrap();
        assert_eq!(
            calls.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(),
            vec!["public_keys", "run"],
            "v16_pubkey_attestation is always fetched for SPELL_VK before run"
        );
        assert_eq!(calls[0].1, [0x51; 32]);
        assert_eq!(calls[0].2, [0; 32]);
        assert_eq!(calls[0].3, None);
        assert_eq!(calls[1].1, [0x51; 32]);
        assert_eq!(calls[1].2, [0; 32]);
        assert_eq!(calls[1].3, None);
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

    #[tokio::test]
    async fn pinned_preflight_still_rejects_mismatched_or_invalid_attestation_before_run() {
        let prev = Tx::Bitcoin(BitcoinTx::Simple(funding_tx()));

        let mismatched_pins = V16DeploymentPins {
            v16_falcon_pubkey: Some(vec![0xaa; falcon_keypair().1.len()]),
            ..pins()
        };
        let mismatched = TeeVmSpellProver::new(
            FakeTeeVm::new(mismatched_pins.teevm_canister_id()),
            mismatched_pins,
        )
        .with_test_attestation_key(falcon_keypair().1.clone());
        let err = mismatched
            .prove(input(plain_spell(&prev), vec![prev.clone()]))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("attested V16_FALCON_PUBKEY differs from the pinned key"),
            "{err}"
        );
        assert_eq!(
            mismatched
                .transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.0.as_str())
                .collect::<Vec<_>>(),
            vec!["public_keys"]
        );

        let wrong_att_key = TeeVmSpellProver::new(
            FakeTeeVm::new(pins().teevm_canister_id()),
            pins(),
        )
        .with_test_attestation_key(vec![0xbb; falcon_keypair().1.len()]);
        let err = wrong_att_key
            .prove(input(plain_spell(&prev), vec![prev]))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid V16_FALCON_PUBKEY attestation"),
            "{err}"
        );
        assert_eq!(
            wrong_att_key
                .transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.0.as_str())
                .collect::<Vec<_>>(),
            vec!["public_keys"]
        );
    }

    #[test]
    fn unpinned_keys_are_named() {
        let prover = TeeVmSpellProver::new(
            FakeTeeVm::new(MAINNET_TEEVM_PRINCIPAL.as_slice()),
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
        assert_eq!(pins.spell_vk.unwrap_or([0; 32]), charms_verifier::SPELL_VK);
        assert_eq!(
            VerificationPins::from_deployment_pins(&pins),
            charms_verifier::compiled_pins()
        );
    }

    #[test]
    fn without_env_overrides_every_compiled_pin_is_kept() {
        assert_eq!(
            deployment_pins_from(|_| None).unwrap(),
            charms_verifier::compiled_deployment_pins()
        );
    }

    fn run_test_in_child(test_fn: &str, child_env: &str, envs: &[(&str, Option<&str>)]) {
        let test_name = format!("{}::{test_fn}", module_path!());
        let test_name = test_name.strip_prefix("charms::").unwrap_or(&test_name);
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", test_name, "--nocapture"])
            .env(child_env, "1");
        for (key, value) in envs {
            match value {
                Some(v) => cmd.env(key, v),
                None => cmd.env_remove(key),
            };
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "child test failed:\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stdout.contains("1 passed"),
            "child did not execute the target test:\n{stdout}"
        );
    }

    #[cfg(not(feature = "test-overrides"))]
    #[test]
    fn deployment_pins_ignores_ambient_env_without_test_overrides() {
        const CHILD_ENV: &str = "CHARMS_TEST_DEPLOYMENT_PINS_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            assert_eq!(
                deployment_pins().unwrap(),
                charms_verifier::compiled_deployment_pins()
            );
            return;
        }
        let spell_vk = "44".repeat(32);
        let cardano_vk = "55".repeat(32);
        run_test_in_child(
            "deployment_pins_ignores_ambient_env_without_test_overrides",
            CHILD_ENV,
            &[
                (
                    "CHARMS_V16_PINS_FILE",
                    Some("/nonexistent/charms-v16-pins.json"),
                ),
                ("CHARMS_V16_SPELL_VK", Some(&spell_vk)),
                ("CHARMS_V16_CARDANO_VK", Some(&cardano_vk)),
            ],
        );
    }

    #[cfg(feature = "test-overrides")]
    #[test]
    fn deployment_pins_applies_ambient_env_with_test_overrides() {
        const CHILD_ENV: &str = "CHARMS_TEST_DEPLOYMENT_PINS_OVERRIDE_CHILD";
        if std::env::var_os(CHILD_ENV).is_some() {
            let pins = deployment_pins().unwrap();
            assert_eq!(pins.cardano_vk, Some([0x44; 32]));
            return;
        }
        let cardano_vk = "44".repeat(32);
        run_test_in_child(
            "deployment_pins_applies_ambient_env_with_test_overrides",
            CHILD_ENV,
            &[
                ("CHARMS_V16_PINS_FILE", None),
                ("CHARMS_V16_CARDANO_VK", Some(&cardano_vk)),
            ],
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
        let public_values = to_serialized_pv(CURRENT_VERSION, &[0x51; 32], Chain::Ethereum, &spell);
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

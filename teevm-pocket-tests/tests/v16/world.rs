//! One teeVM canister with every v16 module deployed the way production deploys them (U4), built
//! once per test binary and shared by the tests.

use std::{
    collections::BTreeSet,
    fmt::Debug,
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
};

use candid::Principal;
use charms_client::{
    SpellProverInput,
    attestation::{
        PublicKeyAttestation,
        test_support::{keygen_falcon_1024, sign_falcon_1024},
    },
    is_correct_with_pins,
    pins::V16DeploymentPins,
    tx::{VerificationPins, to_serialized_pv},
};
use charms_data::util;
use pallas_crypto::hash::Hasher;
use rand_chacha_03::{ChaCha20Rng, rand_core::SeedableRng};
use serde_bytes::ByteBuf;
use teevm_core::{
    AttestationKeyResponse, Error as CanisterError, SignatureScheme, Signed, module_hash,
    signed_message, updatable_vk, verify_stdout,
};
use teevm_pocket_tests::{
    guests::{CardanoScripts, GuestBuilder, compile_cardano_validators, guests_target_dir},
    teevm::{HedgeStatus, Run, TeeVm, principal, wasm_from_env},
};

use crate::fixtures::{
    BITCOIN_FINALITY, CARDANO_FINALITY, DOGECOIN_FINALITY, ETHEREUM_FINALITY, LITECOIN_FINALITY,
    finality_keypair,
};

pub const HEDGE_SECRET: [u8; 32] = [0x11; 32];
pub const FALCON: SignatureScheme = SignatureScheme::Fn_Dsa_1024_V0_4_0;

/// A developer Falcon-1024 key behind an updatable module.
pub struct DevKey {
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
}

impl DevKey {
    pub fn generate(seed: u64) -> Self {
        let (secret, public) = keygen_falcon_1024(&mut ChaCha20Rng::seed_from_u64(seed));
        Self { secret, public }
    }

    pub fn vk(&self) -> [u8; 32] {
        updatable_vk(FALCON, &self.public)
    }

    pub fn sign(&self, version: u32, wasm: &[u8], previous_hash: Option<[u8; 32]>) -> Signed {
        let mut rng = ChaCha20Rng::seed_from_u64(u64::from(version));
        let digest = signed_message(version, &module_hash(wasm), previous_hash.as_ref());
        let signature = sign_falcon_1024(&self.secret, &digest, &mut rng).expect("the dev key signs");
        Signed {
            version,
            signature_scheme: FALCON,
            public_key: ByteBuf::from(self.public.clone()),
            previous_hash: previous_hash.map(|h| ByteBuf::from(h.to_vec())),
            signature: ByteBuf::from(signature),
        }
    }
}

pub struct DevKeys {
    pub scrolls_bitcoin: DevKey,
    pub scrolls_litecoin: DevKey,
    pub scrolls_dogecoin: DevKey,
    pub cardano: DevKey,
    pub eth_verifier: DevKey,
    pub metadata: DevKey,
}

/// The compiled guests, as first deployed.
pub struct Guests {
    pub spell_checker: Vec<u8>,
    pub scrolls_bitcoin: Vec<u8>,
    pub scrolls_litecoin: Vec<u8>,
    pub scrolls_dogecoin: Vec<u8>,
    pub cardano_stub: Vec<u8>,
    pub cardano: Vec<u8>,
    pub eth_verifier: Vec<u8>,
    pub metadata: Vec<u8>,
}

pub struct World {
    teevm: Mutex<TeeVm>,
    /// Pays for deploys and runs.
    pub user: Principal,
    /// Holds credit only for checking that a refused deploy charges nothing.
    pub probe: Principal,
    pub provisioned: HedgeStatus,
    pub attestation_key: AttestationKeyResponse,
    pub dev: DevKeys,
    pub guests: Guests,
    /// The stub's run under `CARDANO_VK` before the real guest replaced it.
    pub stub_run: Run,
    pub cardano_vkey: [u8; 32],
    pub cardano_vkey_hash: [u8; 28],
    pub scripts: CardanoScripts,
    pub spell_vk: [u8; 32],
    /// `public_keys(SPELL_VK, [0; 32], {fn-dsa})`, carrying `V16_FALCON_PUBKEY`.
    pub v16_key: PublicKeyAttestation,
    pub eth_verifier_pubkey: [u8; 32],
    pub metadata_pubkey: [u8; 32],
    /// The pins the chain guests were built with.
    pub pins: V16DeploymentPins,
    pub verification: VerificationPins,
}

pub fn world() -> &'static World {
    static WORLD: OnceLock<Result<World, String>> = OnceLock::new();
    once(&WORLD, World::build)
}

/// Initializes `cell` once. A failed initialization fails every caller instead of being retried
/// by the next test.
pub fn once<T>(cell: &'static OnceLock<Result<T, String>>, init: fn() -> T) -> &'static T {
    let result = cell.get_or_init(|| {
        std::panic::catch_unwind(init).map_err(|panic| {
            (panic.downcast_ref::<String>().cloned())
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default()
        })
    });
    result.as_ref().unwrap_or_else(|reason| panic!("setup failed: {reason}"))
}

impl World {
    pub fn teevm(&self) -> MutexGuard<'_, TeeVm> {
        self.teevm.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn falcon_pubkey(&self) -> &[u8] {
        self.v16_key.key(FALCON).expect("the attestation carries the Falcon key")
    }

    fn build() -> Self {
        let teevm = TeeVm::install(wasm_from_env("TEEVM_WASM"), wasm_from_env("TEEVM_LEDGER_WASM"));
        let canister_id = teevm.id;
        let user = principal(0x05);
        let probe = principal(0x06);
        teevm.grant(user, 10_000);
        teevm.grant(probe, 100);
        teevm.grant(teevm.relay, 1_000);
        let provisioned = teevm.provision_hedge(&HEDGE_SECRET).expect("teeVM takes S");
        teevm.wait_until_ready(user);
        let attestation_key = teevm.attestation_key();
        let attested = |teevm: &TeeVm, vk: &[u8; 32], nonce: &[u8; 32], scheme| {
            attested_key(teevm, user, &attestation_key.public_key, vk, nonce, scheme)
        };

        let dev = DevKeys {
            scrolls_bitcoin: DevKey::generate(101),
            scrolls_litecoin: DevKey::generate(102),
            scrolls_dogecoin: DevKey::generate(108),
            cardano: DevKey::generate(103),
            eth_verifier: DevKey::generate(104),
            metadata: DevKey::generate(105),
        };
        let target = guests_target_dir();
        let keepalive = || {
            teevm.pic.get_time();
        };

        // CARDANO_VKEY must exist before the guests that pin its hash, so CARDANO_VK starts as a
        // stub that cannot sign.
        let cardano_stub = GuestBuilder::new(target.join("stub"))
            .build("charms-cardano-guest", "charms-cardano-guest-stub", None, None, keepalive)
            .expect("the Cardano stub builds");
        let cardano_vk = dev.cardano.vk();
        let signed = dev.cardano.sign(1, &cardano_stub, None);
        let deployed = teevm.deploy(user, &cardano_stub, &cardano_vk, Some(signed));
        assert_eq!(deployed.expect("the stub deploys").vk.as_slice(), cardano_vk);
        let ed25519 = BTreeSet::from([SignatureScheme::Ed25519]);
        let stub_run = teevm.run(user, &cardano_vk, b"", ed25519, [0; 32], None);
        let (cardano_vkey, _) = attested(&teevm, &cardano_vk, &[0; 32], SignatureScheme::Ed25519);
        let cardano_vkey: [u8; 32] = cardano_vkey.try_into().expect("an Ed25519 key");
        let cardano_vkey_hash = *Hasher::<224>::hash(&cardano_vkey);
        let scripts = compile_cardano_validators(&cardano_vkey_hash).expect("cardano/ compiles");

        let mut pins = V16DeploymentPins {
            teevm_canister_id: Some(canister_id.as_slice().to_vec()),
            scrolls_bitcoin_vk: Some(dev.scrolls_bitcoin.vk()),
            scrolls_litecoin_vk: Some(dev.scrolls_litecoin.vk()),
            scrolls_dogecoin_vk: Some(dev.scrolls_dogecoin.vk()),
            cardano_vk: Some(cardano_vk),
            cardano_vkey: Some(cardano_vkey),
            cardano_vkey_hash: Some(cardano_vkey_hash),
            v16_cardano_script: Some(scripts.v16_charms.clone()),
            pre_v16_burn_script_hash: Some(scripts.pre_v16_burn_hash),
            eth_verifier_vk: Some(dev.eth_verifier.vk()),
            metadata_vk: Some(dev.metadata.vk()),
            bitcoin_finality_vkey: Some(finality_vkey(BITCOIN_FINALITY)),
            litecoin_finality_vkey: Some(finality_vkey(LITECOIN_FINALITY)),
            dogecoin_finality_vkey: Some(finality_vkey(DOGECOIN_FINALITY)),
            cardano_finality_vkey: Some(finality_vkey(CARDANO_FINALITY)),
            ethereum_finality_vkey: Some(finality_vkey(ETHEREUM_FINALITY)),
            ..Default::default()
        };
        let builder = GuestBuilder::new(target);
        let spell_checker_pins = builder.write_pins("spell-checker", &pins).unwrap();
        let spell_checker = builder
            .build(
                "charms-spell-checker",
                "charms-spell-checker",
                Some(&spell_checker_pins),
                Some(attestation_key.public_key.as_slice()),
                keepalive,
            )
            .expect("the spell checker builds");
        let spell_vk = module_hash(&spell_checker);
        let deployed = teevm.deploy_via_relay(&spell_checker, &spell_vk, None);
        assert_eq!(deployed.expect("the spell checker deploys").vk.as_slice(), spell_vk);
        let (falcon_pubkey, v16_key) = attested(&teevm, &spell_vk, &[0; 32], FALCON);

        pins.spell_vk = Some(spell_vk);
        pins.v16_falcon_pubkey = Some(falcon_pubkey);
        let pins_file = builder.write_pins("chain-guests", &pins).unwrap();
        let build = |crate_name: &str| {
            (builder.build(crate_name, crate_name, Some(&pins_file), None, keepalive))
                .unwrap_or_else(|e| panic!("{crate_name}: {e:#}"))
        };
        let guests = Guests {
            scrolls_bitcoin: build("charms-scrolls-bitcoin-guest"),
            scrolls_litecoin: build("charms-scrolls-litecoin-guest"),
            scrolls_dogecoin: build("charms-scrolls-dogecoin-guest"),
            cardano: build("charms-cardano-guest"),
            eth_verifier: build("charms-eth-verifier-guest"),
            metadata: build("charms-metadata-guest"),
            cardano_stub,
            spell_checker,
        };

        let stub_hash = module_hash(&guests.cardano_stub);
        let replacement = dev.cardano.sign(2, &guests.cardano, Some(stub_hash));
        let replaced = teevm.deploy(user, &guests.cardano, &cardano_vk, Some(replacement));
        assert_eq!(replaced.expect("the Cardano guest replaces the stub").vk.as_slice(), cardano_vk);
        for (key, wasm) in [
            (&dev.scrolls_bitcoin, &guests.scrolls_bitcoin),
            (&dev.scrolls_litecoin, &guests.scrolls_litecoin),
            (&dev.scrolls_dogecoin, &guests.scrolls_dogecoin),
            (&dev.eth_verifier, &guests.eth_verifier),
            (&dev.metadata, &guests.metadata),
        ] {
            let deployed = teevm.deploy(user, wasm, &key.vk(), Some(key.sign(1, wasm, None)));
            assert_eq!(deployed.expect("a chain guest deploys").vk.as_slice(), key.vk());
        }
        let schnorr = SignatureScheme::Schnorr_Secp256k1;
        let (eth_verifier_pubkey, _) = attested(&teevm, &dev.eth_verifier.vk(), &[0; 32], schnorr);
        let (metadata_pubkey, _) = attested(&teevm, &dev.metadata.vk(), &[0; 32], schnorr);
        let eth_verifier_pubkey: [u8; 32] = eth_verifier_pubkey.try_into().unwrap();
        let metadata_pubkey: [u8; 32] = metadata_pubkey.try_into().unwrap();
        pins.eth_verifier_pubkey = Some(eth_verifier_pubkey);
        pins.metadata_signer_v16_pubkey = Some(metadata_pubkey);
        let mut verification = VerificationPins::from_deployment_pins(&pins);
        verification.test_attestation_key = Some(attestation_key.public_key.to_vec());

        Self {
            teevm: Mutex::new(teevm),
            user,
            probe,
            provisioned,
            attestation_key,
            dev,
            guests,
            stub_run,
            cardano_vkey,
            cardano_vkey_hash,
            scripts,
            spell_vk,
            v16_key,
            eth_verifier_pubkey,
            metadata_pubkey,
            pins,
            verification,
        }
    }

    /// `public_keys(vk, signing_nonce, {scheme})` as [`Self::user`], with the attestation
    /// verified under the canister attestation key.
    pub fn attested_key(
        &self,
        teevm: &TeeVm,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        scheme: SignatureScheme,
    ) -> (Vec<u8>, PublicKeyAttestation) {
        attested_key(teevm, self.user, &self.attestation_key.public_key, vk, signing_nonce, scheme)
    }

    /// Runs `SPELL_VK` on `input` under `{fn-dsa}` and `signing_nonce = [0; 32]`.
    pub fn spell_check(&self, teevm: &TeeVm, input: &SpellProverInput) -> Run {
        let stdin = util::write(input).unwrap();
        teevm.run(self.user, &self.spell_vk, &stdin, BTreeSet::from([FALCON]), [0; 32], None)
    }

    /// Proves `input` with the spell checker on teeVM and returns the proof and the run. The
    /// input is first checked natively with the same pins, so a rejected input fails with the
    /// verifier's reason instead of an opaque guest trap.
    pub fn prove(&self, teevm: &TeeVm, input: &SpellProverInput) -> (Vec<u8>, Run) {
        let native = is_correct_with_pins(input, &self.verification);
        assert!(
            matches!(native, Ok(true)),
            "the spell does not verify natively: {native:?}"
        );
        let run = self.spell_check(teevm, input);
        let response = (run.result.clone()).unwrap_or_else(|e| panic!("SPELL_VK run failed: {e:?}"));
        let chain = charms_client::host_chain(&input.spell, &input.prev_txs, input.scroll_chain)
            .expect("proven spell has a host chain");
        let public_values = to_serialized_pv(16, &input.self_spell_vk, chain, &input.spell);
        assert_eq!(response.committed.as_slice(), public_values, "stdout is the public values");
        let proof = response.signatures[&FALCON].to_vec();
        assert!(verify_stdout(FALCON, self.falcon_pubkey(), &public_values, &proof));
        (proof, run)
    }
}

fn attested_key(
    teevm: &TeeVm,
    caller: Principal,
    attestation_key: &[u8],
    vk: &[u8; 32],
    signing_nonce: &[u8; 32],
    scheme: SignatureScheme,
) -> (Vec<u8>, PublicKeyAttestation) {
    let response = (teevm.public_keys(caller, vk, signing_nonce, BTreeSet::from([scheme])))
        .unwrap_or_else(|e| panic!("public_keys failed: {e:?}"));
    let attestation = PublicKeyAttestation {
        keys: response
            .keys
            .into_iter()
            .map(|(scheme, key)| (scheme, key.into_vec()))
            .collect(),
        attestation: response.attestation.into_vec(),
    };
    assert!(
        attestation.verify_with_key(attestation_key, vk, signing_nonce, teevm.id.as_slice()),
        "the public_keys attestation verifies under the canister attestation key"
    );
    let key = attestation.key(scheme).expect("the requested key").to_vec();
    (key, attestation)
}

fn finality_vkey(seed: u8) -> Vec<u8> {
    finality_keypair(seed).1
}

/// Fails unless the guest refused its input by trapping or exiting non-zero, so teeVM signed
/// nothing.
#[track_caller]
pub fn assert_refused(result: &Result<impl Debug, CanisterError>) {
    match result {
        Err(CanisterError::GuestFailed(_)) => {}
        other => panic!("expected the guest to refuse, got {other:?}"),
    }
}

/// `Ok(..)`, or the error chain, of a native check.
pub fn outcome<T: Debug>(result: anyhow::Result<T>) -> String {
    match result {
        Ok(value) => format!("Ok({value:?})"),
        Err(error) => format!("{error:#}"),
    }
}

/// Fails unless the guest refused on teeVM, where a refusal reaches the caller as a bare trap,
/// and the native build of the same guest refuses the same input with `reason`.
#[track_caller]
pub fn assert_refused_because(on_teevm: &Result<impl Debug, CanisterError>, native: &str, reason: &str) {
    assert_refused(on_teevm);
    assert!(native.contains(reason), "expected the refusal {reason:?}, got {native:?}");
}

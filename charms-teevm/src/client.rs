//! Authenticated teeVM canister client. teeVM refuses the anonymous principal on paid methods and
//! binds sealed inputs to the calling principal, so the client refuses it up front.

use std::collections::BTreeSet;

use candid::{CandidType, Principal, decode_one, encode_args, encode_one};
use hpke::rand_core::CryptoRng;
use ic_agent::Agent;
use serde::de::DeserializeOwned;
use serde_bytes::ByteBuf;

use crate::{
    SignatureScheme, TeeVmError,
    crypto::SignedDeploy,
    envelope::seal_private_input,
    types::{
        AttestationKeyResponse, AttestationKeyResult, DeployRequest, DeployResponse, DeployResult,
        ModuleMetadata, ModuleMetadataRequest, ModuleMetadataResult, PrepareRequest, PrepareResult,
        PublicKeyAttestation, PublicKeyRequest, PublicKeyResult, RunRequest, RunResponse,
        RunResult,
    },
};

/// Rejects [`Principal::anonymous`]. teeVM paid methods refuse that principal.
pub fn ensure_authenticated_principal(principal: Principal) -> Result<(), TeeVmError> {
    if principal == Principal::anonymous() {
        Err(TeeVmError::AnonymousCallerNotAllowed)
    } else {
        Ok(())
    }
}

/// Authenticated ICP client for one teeVM canister.
pub struct TeeVmClient {
    agent: Agent,
    canister_id: Principal,
    caller: Principal,
}

impl TeeVmClient {
    /// Builds a client for `canister_id`. Fails if `agent` is anonymous or cannot report a
    /// principal.
    pub fn new(agent: Agent, canister_id: Principal) -> Result<Self, TeeVmError> {
        let caller = agent
            .get_principal()
            .map_err(|e| TeeVmError::InvalidArgument(format!("agent identity: {e}")))?;
        ensure_authenticated_principal(caller)?;
        Ok(Self {
            agent,
            canister_id,
            caller,
        })
    }

    /// Canister this client calls.
    pub fn canister_id(&self) -> Principal {
        self.canister_id
    }

    /// Principal of the agent's identity. Sealed inputs bind to this principal.
    pub fn caller(&self) -> Principal {
        self.caller
    }

    /// The canister attestation key and its unverified IC certificate.
    pub async fn attestation_key(&self) -> Result<AttestationKeyResponse, TeeVmError> {
        self.query::<AttestationKeyResult>("attestation_key", encode_args(())?)
            .await?
            .map_err(TeeVmError::Canister)
    }

    /// Uncertified query for whether `vk` is immutable or updatable.
    pub async fn module_metadata(&self, vk: &[u8; 32]) -> Result<ModuleMetadata, TeeVmError> {
        let request = ModuleMetadataRequest { vk: bytes(vk) };
        self.query::<ModuleMetadataResult>("module_metadata", encode_one(request)?)
            .await?
            .map_err(TeeVmError::Canister)
    }

    /// Derives the requested scheme keys for `(vk, signing_nonce)`. This method does not verify
    /// the returned attestation.
    pub async fn public_keys(
        &self,
        vk: &[u8; 32],
        signing_nonce: &[u8; 32],
        schemes: BTreeSet<SignatureScheme>,
    ) -> Result<PublicKeyAttestation, TeeVmError> {
        let request = PublicKeyRequest {
            vk: bytes(vk),
            signing_nonce: bytes(signing_nonce),
            schemes,
        };
        let response = self
            .update::<PublicKeyResult>("public_keys", encode_one(request)?)
            .await?
            .map_err(TeeVmError::Canister)?;
        Ok(response.into())
    }

    /// Returns the HPKE encryption key for `(vk, nonce)`.
    pub async fn prepare(&self, vk: &[u8; 32], nonce: &[u8; 32]) -> Result<Vec<u8>, TeeVmError> {
        let request = PrepareRequest {
            vk: bytes(vk),
            nonce: bytes(nonce),
        };
        let response = self
            .update::<PrepareResult>("prepare", encode_one(request)?)
            .await?
            .map_err(|e| TeeVmError::Canister(e.error))?;
        Ok(response.encryption_key.into_vec())
    }

    /// Calls `run` with an already-built [`RunRequest`].
    pub async fn run_raw(&self, request: &RunRequest) -> Result<RunResponse, TeeVmError> {
        self.update::<RunResult>("run", encode_one(request)?)
            .await?
            .map_err(TeeVmError::Canister)
    }

    /// Prepares a fresh nonce, seals `private_input` to this client's principal, and runs `vk`.
    pub async fn run_sealed<R: CryptoRng>(
        &self,
        vk: &[u8; 32],
        private_input: &[u8],
        schemes: BTreeSet<SignatureScheme>,
        signing_nonce: &[u8; 32],
        committed: Option<Vec<u8>>,
        rng: &mut R,
    ) -> Result<RunResponse, TeeVmError> {
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);
        let encryption_key = self.prepare(vk, &nonce).await?;
        let encrypted_input = seal_private_input(
            &encryption_key,
            vk,
            &nonce,
            self.caller.as_slice(),
            private_input,
            rng,
        )?;
        self.run_raw(&RunRequest {
            vk: bytes(vk),
            nonce: bytes(&nonce),
            encrypted_input: ByteBuf::from(encrypted_input),
            schemes,
            signing_nonce: bytes(signing_nonce),
            committed: committed.map(ByteBuf::from),
        })
        .await
    }

    /// Deploys `wasm_module` (raw or gzipped) at `vk`, immutable when `signed` is `None`.
    pub async fn deploy(
        &self,
        wasm_module: Vec<u8>,
        vk: &[u8; 32],
        signed: Option<SignedDeploy>,
    ) -> Result<DeployResponse, TeeVmError> {
        let request = DeployRequest {
            wasm_module: ByteBuf::from(wasm_module),
            vk: bytes(vk),
            signed: signed.map(Into::into),
        };
        self.update::<DeployResult>("deploy", encode_one(request)?)
            .await?
            .map_err(TeeVmError::Canister)
    }

    async fn update<T: CandidType + DeserializeOwned>(
        &self,
        method: &str,
        arg: Vec<u8>,
    ) -> Result<T, TeeVmError> {
        let reply = self
            .agent
            .update(&self.canister_id, method)
            .with_arg(arg)
            .call_and_wait()
            .await?;
        Ok(decode_one(&reply)?)
    }

    async fn query<T: CandidType + DeserializeOwned>(
        &self,
        method: &str,
        arg: Vec<u8>,
    ) -> Result<T, TeeVmError> {
        let reply = self
            .agent
            .query(&self.canister_id, method)
            .with_arg(arg)
            .call()
            .await?;
        Ok(decode_one(&reply)?)
    }
}

fn bytes(value: &[u8; 32]) -> ByteBuf {
    ByteBuf::from(value.to_vec())
}

#[cfg(test)]
mod tests {
    use ic_agent::{
        Identity,
        identity::{AnonymousIdentity, BasicIdentity},
    };

    use super::*;
    use crate::types::PRODUCTION_TEEVM_CANISTER_ID;

    fn agent(identity: impl Identity + 'static) -> Agent {
        Agent::builder()
            .with_url("http://127.0.0.1:1")
            .with_identity(identity)
            .build()
            .unwrap()
    }

    #[test]
    fn anonymous_principal_is_refused() {
        assert!(matches!(
            ensure_authenticated_principal(Principal::anonymous()),
            Err(TeeVmError::AnonymousCallerNotAllowed)
        ));
        ensure_authenticated_principal(Principal::self_authenticating([1; 44])).unwrap();
        ensure_authenticated_principal(Principal::management_canister()).unwrap();
    }

    #[test]
    fn client_requires_an_authenticated_agent() {
        let canister_id = Principal::from_text(PRODUCTION_TEEVM_CANISTER_ID).unwrap();
        assert!(matches!(
            TeeVmClient::new(agent(AnonymousIdentity), canister_id),
            Err(TeeVmError::AnonymousCallerNotAllowed)
        ));

        let identity = BasicIdentity::from_raw_key(&[7; 32]);
        let sender = identity.sender().unwrap();
        let client = TeeVmClient::new(agent(identity), canister_id).unwrap();
        assert_eq!(client.caller(), sender);
        assert_eq!(client.canister_id(), canister_id);
    }
}

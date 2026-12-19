use crate::SignatureScheme;
#[cfg(feature = "candid")]
use crate::types::CanisterError;

/// Errors from teeVM cryptography, deploy checks, pins, HPKE, Candid, and the ICP client.
#[derive(Debug, thiserror::Error)]
pub enum TeeVmError {
    /// Falcon-1024 secret key bytes did not decode.
    #[error("malformed Falcon-1024 secret key")]
    InvalidSecretKey,
    /// Falcon-1024 public key bytes did not decode.
    #[error("malformed Falcon-1024 public key")]
    InvalidPublicKey,
    /// The supplied public key is not the verifying key of the secret key.
    #[error("public key does not match the secret key")]
    KeyPairMismatch,
    /// Falcon-1024 signing failed, or the new signature did not verify.
    #[error("Falcon-1024 signing failed")]
    SigningFailed,
    /// Developer deploys support only [`SignatureScheme::Fn_Dsa_1024_V0_4_0`].
    #[error("developer deploys support only fn-dsa-1024-v0-4-0, got {}", .0.id())]
    UnsupportedScheme(SignatureScheme),
    /// `version` is below the required `minimum`.
    #[error("version must be at least {minimum}, got {version}")]
    InvalidVersion {
        /// Version that was supplied.
        version: u32,
        /// Lowest version this check accepts.
        minimum: u32,
    },
    /// The stored module version is [`crate::crypto::FROZEN_VERSION`].
    #[error("updatable module is frozen")]
    Frozen,
    /// A first deploy included `previous_hash`.
    #[error("previous_hash is not allowed on a first deploy")]
    UnexpectedPreviousHash,
    /// A replacement omitted `previous_hash`.
    #[error("previous_hash is required to replace a deployed module")]
    MissingPreviousHash,
    /// `previous_hash` is not the [`crate::crypto::wasm_hash`] of the stored Wasm.
    #[error("previous_hash does not match the deployed module")]
    PreviousHashMismatch,
    /// The expected VK is not [`crate::crypto::updatable_vk`] of the signing key.
    #[error("vk does not match the signing key")]
    VkMismatch,
    /// The developer deploy signature did not verify.
    #[error("deploy signature did not verify")]
    InvalidSignature,
    /// An argument was rejected. The string names the reason.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// Deployment pins JSON or an override was rejected. The string names the reason.
    #[error("invalid v16 deployment pins: {0}")]
    InvalidPins(String),
    /// teeVM paid methods refuse the anonymous principal.
    #[error("teeVM paid methods refuse the anonymous principal")]
    AnonymousCallerNotAllowed,
    /// HPKE rejected a key or a seal operation.
    #[cfg(feature = "hpke")]
    #[error("HPKE: {0}")]
    Hpke(#[from] hpke::HpkeError),
    /// Candid encoding or decoding failed.
    #[cfg(feature = "candid")]
    #[error("Candid: {0}")]
    Candid(#[from] candid::Error),
    /// The teeVM canister returned this [`CanisterError`].
    #[cfg(feature = "candid")]
    #[error("teeVM canister error: {0:?}")]
    Canister(CanisterError),
    /// The ICP agent failed a query or update.
    #[cfg(feature = "client")]
    #[error("ICP agent: {0}")]
    Agent(#[from] ic_agent::AgentError),
}

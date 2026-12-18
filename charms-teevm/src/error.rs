use crate::SignatureScheme;
#[cfg(feature = "candid")]
use crate::types::CanisterError;

#[derive(Debug, thiserror::Error)]
pub enum TeeVmError {
    #[error("malformed Falcon-1024 secret key")]
    InvalidSecretKey,
    #[error("malformed Falcon-1024 public key")]
    InvalidPublicKey,
    #[error("public key does not match the secret key")]
    KeyPairMismatch,
    #[error("Falcon-1024 signing failed")]
    SigningFailed,
    #[error("developer deploys support only fn-dsa-1024-v0-4-0, got {}", .0.id())]
    UnsupportedScheme(SignatureScheme),
    #[error("version must be at least {minimum}, got {version}")]
    InvalidVersion { version: u32, minimum: u32 },
    #[error("updatable module is frozen")]
    Frozen,
    #[error("previous_hash is not allowed on a first deploy")]
    UnexpectedPreviousHash,
    #[error("previous_hash is required to replace a deployed module")]
    MissingPreviousHash,
    #[error("previous_hash does not match the deployed module")]
    PreviousHashMismatch,
    #[error("vk does not match the signing key")]
    VkMismatch,
    #[error("deploy signature did not verify")]
    InvalidSignature,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("invalid v16 deployment pins: {0}")]
    InvalidPins(String),
    #[error("teeVM paid methods refuse the anonymous principal")]
    AnonymousCallerNotAllowed,
    #[cfg(feature = "hpke")]
    #[error("HPKE: {0}")]
    Hpke(#[from] hpke::HpkeError),
    #[cfg(feature = "candid")]
    #[error("Candid: {0}")]
    Candid(#[from] candid::Error),
    #[cfg(feature = "candid")]
    #[error("teeVM canister error: {0:?}")]
    Canister(CanisterError),
    #[cfg(feature = "client")]
    #[error("ICP agent: {0}")]
    Agent(#[from] ic_agent::AgentError),
}

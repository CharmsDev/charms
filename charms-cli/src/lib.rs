//! Command-line types and dispatch for the `charms` program.

#![warn(missing_docs)]

/// Command-line types and dispatch for the `charms` program.
pub mod cli;
#[cfg(all(feature = "component", target_os = "wasi", target_env = "p3"))]
mod component;
mod logger;
/// PEM identities and the teeVM session used by `spell prove`.
#[cfg(any(
    test,
    all(feature = "component", target_os = "wasi", target_env = "p3")
))]
pub mod teevm_session;

pub use cli::run;

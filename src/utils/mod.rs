#[cfg(feature = "cli")]
pub(crate) mod logger;

/// Bytes from `getrandom` 0.4. On `wasm32-wasip3` that is `wasi:random/random@0.3.0`.
/// `rand` 0.8's `thread_rng` uses `getrandom` 0.2, which the component linker adapts to
/// WASI 0.2.
#[cfg(feature = "cli")]
pub(crate) fn random_bytes<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("no platform randomness: {error}"))?;
    Ok(bytes)
}

/// A userspace RNG seeded from [`random_bytes`].
#[cfg(feature = "cli")]
pub(crate) fn os_rng() -> anyhow::Result<bitcoin::secp256k1::rand::rngs::StdRng> {
    use bitcoin::secp256k1::rand::{SeedableRng, rngs::StdRng};

    Ok(StdRng::from_seed(random_bytes()?))
}

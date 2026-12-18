#[cfg(feature = "cli")]
pub(crate) mod logger;

use std::path::{Component, Path, PathBuf};

/// Path the component opens. A relative path that stays inside the working
/// directory is unchanged. A symlink is followed before `..`, and that result
/// is absolute so the host can preopen its real directory.
pub fn open_path(path: &Path) -> PathBuf {
    if path == Path::new("-") || path == Path::new("/dev/stdin") {
        return path.to_path_buf();
    }
    let resolved = resolve_user_path(path);
    if path_stays_in_workdir(path, &resolved) {
        path.to_path_buf()
    } else {
        resolved
    }
}

pub fn resolve_user_path(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut resolved = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => {
                let next = resolved.join(part);
                resolved = next
                    .symlink_metadata()
                    .ok()
                    .and_then(|_| next.canonicalize().ok())
                    .unwrap_or(next);
            }
        }
    }
    resolved
}

fn path_stays_in_workdir(original: &Path, resolved: &Path) -> bool {
    if original.is_absolute() || has_parent_dir(original) {
        return false;
    }
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    let cwd = resolve_user_path(&cwd);
    resolved.starts_with(&cwd) && resolved == &resolve_user_path(&lexical_absolute(original))
}

fn has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

pub fn lexical_absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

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

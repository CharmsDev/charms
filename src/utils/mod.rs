#[cfg(feature = "cli")]
pub(crate) mod logger;

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

/// Environment map from the path the user typed to the file the component opens.
pub const OPEN_MAP_ENV: &str = "CHARMS_OPEN_MAP";

/// Path the component opens. The host map wins, so a symlink outside the
/// sandbox is opened at its target. The typed path is left unchanged for
/// format detection. A relative path inside the working directory stays as typed.
pub fn open_path(path: &Path) -> PathBuf {
    let map = std::env::var(OPEN_MAP_ENV)
        .ok()
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, String>>(&raw).ok());
    open_path_with(path, map.as_ref())
}

/// Like [`open_path`], using `map` instead of [`OPEN_MAP_ENV`].
pub fn open_path_with(path: &Path, map: Option<&BTreeMap<String, String>>) -> PathBuf {
    if path == Path::new("-") || path == Path::new("/dev/stdin") {
        return path.to_path_buf();
    }
    if let Some(target) = map.and_then(|map| map.get(&path.display().to_string())) {
        return PathBuf::from(target);
    }
    let resolved = resolve_user_path(path);
    if path_stays_in_workdir(path, &resolved) {
        path.to_path_buf()
    } else {
        resolved
    }
}

/// Absolute path of `path`, following each existing symlink.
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

/// Absolute path of `path` without following symlinks.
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

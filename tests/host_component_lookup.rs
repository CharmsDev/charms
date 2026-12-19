//! Wrapper lookup of the wasip3 component: override, sibling file, then Cargo layout.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

fn wrapper() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bin/charms")
}

fn temp_root() -> TempDir {
    tempfile::Builder::new()
        .prefix("charms-host-lookup-")
        .tempdir()
        .unwrap()
}

fn write_fake_wasmtime(dir: &Path) -> PathBuf {
    let path = dir.join("fake-wasmtime");
    fs::write(
        &path,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CHARMS_TEST_WASMTIME_LOG\"\nexit 0\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
    path
}

fn copy_wrapper(dest: &Path) {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::copy(wrapper(), dest).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(dest).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(dest, perms).unwrap();
    }
}

fn selected_component(
    host: &Path,
    wasmtime: &Path,
    log: &Path,
    extra_env: &[(&str, &Path)],
) -> PathBuf {
    let output = {
        let mut cmd = Command::new(host);
        cmd.arg("--help")
            .env("WASMTIME", wasmtime)
            .env("CHARMS_TEST_WASMTIME_LOG", log)
            .env_remove("CHARMS_COMPONENT");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        cmd.output().expect("run charms wrapper")
    };
    assert!(
        output.status.success(),
        "wrapper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let recorded = fs::read_to_string(log).expect("fake wasmtime log");
    recorded
        .lines()
        .find(|line| line.ends_with(".wasm"))
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("no component path in wasmtime args:\n{recorded}"))
}

#[test]
fn sibling_component_is_used_when_override_is_unset() {
    let root = temp_root();
    let host = root.path().join("charms");
    let sibling = root.path().join("charms.wasm");
    copy_wrapper(&host);
    fs::write(&sibling, b"sibling").unwrap();
    let wasmtime = write_fake_wasmtime(root.path());
    let log = root.path().join("wasmtime.log");
    let selected = selected_component(&host, &wasmtime, &log, &[]);
    assert_eq!(selected, sibling);
}

#[test]
fn explicit_override_wins_over_the_sibling_component() {
    let root = temp_root();
    let host = root.path().join("charms");
    let sibling = root.path().join("charms.wasm");
    let override_path = root.path().join("override.wasm");
    copy_wrapper(&host);
    fs::write(&sibling, b"sibling").unwrap();
    fs::write(&override_path, b"override").unwrap();
    let wasmtime = write_fake_wasmtime(root.path());
    let log = root.path().join("wasmtime.log");
    let selected = selected_component(
        &host,
        &wasmtime,
        &log,
        &[("CHARMS_COMPONENT", override_path.as_path())],
    );
    assert_eq!(selected, override_path);
}

#[test]
fn cargo_layout_is_used_when_no_sibling_component_exists() {
    let root = temp_root();
    let host = root.path().join("debug/charms");
    let cargo_component = root.path().join("wasm32-wasip3/debug/examples/charms.wasm");
    copy_wrapper(&host);
    fs::create_dir_all(cargo_component.parent().unwrap()).unwrap();
    fs::write(&cargo_component, b"cargo").unwrap();
    let wasmtime = write_fake_wasmtime(root.path());
    let log = root.path().join("wasmtime.log");
    let selected = selected_component(&host, &wasmtime, &log, &[]);
    assert_eq!(selected, cargo_component);
}

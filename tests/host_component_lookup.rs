//! Host lookup of the wasip3 component: override, sibling file, then Cargo layout.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn host_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_charms"))
}

fn temp_root(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "charms-host-lookup-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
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

fn copy_host(dest: &Path) {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::copy(host_bin(), dest).unwrap();
}

fn selected_component(host: &Path, wasmtime: &Path, log: &Path, extra_env: &[(&str, &Path)]) -> PathBuf {
    let output = {
        let mut cmd = Command::new(host);
        cmd.arg("--help")
            .env("WASMTIME", wasmtime)
            .env("CHARMS_TEST_WASMTIME_LOG", log)
            .env_remove("CHARMS_COMPONENT");
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        cmd.output().expect("run host charms")
    };
    assert!(
        output.status.success(),
        "host failed: {}",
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
    let root = temp_root("sibling");
    let host = root.join("charms");
    let sibling = root.join("charms.wasm");
    copy_host(&host);
    fs::write(&sibling, b"sibling").unwrap();
    let wasmtime = write_fake_wasmtime(&root);
    let log = root.join("wasmtime.log");
    let selected = selected_component(&host, &wasmtime, &log, &[]);
    assert_eq!(selected, sibling);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn explicit_override_wins_over_the_sibling_component() {
    let root = temp_root("override");
    let host = root.join("charms");
    let sibling = root.join("charms.wasm");
    let override_path = root.join("override.wasm");
    copy_host(&host);
    fs::write(&sibling, b"sibling").unwrap();
    fs::write(&override_path, b"override").unwrap();
    let wasmtime = write_fake_wasmtime(&root);
    let log = root.join("wasmtime.log");
    let selected = selected_component(
        &host,
        &wasmtime,
        &log,
        &[("CHARMS_COMPONENT", override_path.as_path())],
    );
    assert_eq!(selected, override_path);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cargo_layout_is_used_when_no_sibling_component_exists() {
    let root = temp_root("cargo");
    let host = root.join("debug/charms");
    let cargo_component = root.join("wasm32-wasip3/debug/examples/charms.wasm");
    copy_host(&host);
    fs::create_dir_all(cargo_component.parent().unwrap()).unwrap();
    fs::write(&cargo_component, b"cargo").unwrap();
    let wasmtime = write_fake_wasmtime(&root);
    let log = root.join("wasmtime.log");
    let selected = selected_component(&host, &wasmtime, &log, &[]);
    assert_eq!(selected, cargo_component);
    let _ = fs::remove_dir_all(&root);
}

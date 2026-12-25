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
    let cargo_component = root.path().join("wasm32-wasip3/debug/charms_cli.wasm");
    copy_wrapper(&host);
    fs::create_dir_all(cargo_component.parent().unwrap()).unwrap();
    fs::write(&cargo_component, b"cargo").unwrap();
    let wasmtime = write_fake_wasmtime(root.path());
    let log = root.path().join("wasmtime.log");
    let selected = selected_component(&host, &wasmtime, &log, &[]);
    assert_eq!(selected, cargo_component);
}

#[cfg(unix)]
#[test]
fn wrapper_rejects_hard_linked_teevm_outputs_before_launching_wasmtime() {
    let root = temp_root();
    let host = root.path().join("charms");
    let component = root.path().join("charms.wasm");
    copy_wrapper(&host);
    fs::write(&component, b"component").unwrap();
    let wasmtime = write_fake_wasmtime(root.path());
    let log = root.path().join("wasmtime.log");

    let work = root.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let wasm = work.join("guest.wasm");
    let id_pem = work.join("id.pem");
    let key_json = work.join("dev.json");
    let distinct_out = work.join("distinct.deploy.bin");
    let distinct_pubkey_out = work.join("distinct.pub");
    fs::write(&wasm, b"\0asm\x01\0\0\0").unwrap();
    fs::write(&id_pem, b"secret-id").unwrap();
    fs::write(&key_json, b"secret-key").unwrap();
    fs::write(&distinct_out, b"old-deploy").unwrap();
    fs::write(&distinct_pubkey_out, b"old-pubkey").unwrap();

    let id_hardlink = work.join("id-hardlink.bin");
    let key_hardlink = work.join("key-hardlink.bin");
    let default_out_hardlink = work.join("guest.deploy.bin");
    let out_a = work.join("out-a.bin");
    let out_b = work.join("out-b.bin");
    fs::hard_link(&id_pem, &id_hardlink).unwrap();
    fs::hard_link(&key_json, &key_hardlink).unwrap();
    fs::hard_link(&id_pem, &default_out_hardlink).unwrap();
    fs::write(&out_a, b"existing").unwrap();
    fs::hard_link(&out_a, &out_b).unwrap();

    let run = |args: &[&str], env_id: Option<&Path>| {
        let _ = fs::remove_file(&log);
        let mut cmd = Command::new(&host);
        cmd.args(args)
            .env("WASMTIME", &wasmtime)
            .env("CHARMS_TEST_WASMTIME_LOG", &log)
            .env_remove("CHARMS_COMPONENT")
            .env_remove("CHARMS_ICP_IDENTITY");
        if let Some(id) = env_id {
            cmd.env("CHARMS_ICP_IDENTITY", id);
        }
        cmd.output().expect("run charms wrapper")
    };

    let wasm_s = wasm.to_str().unwrap();
    let id_s = id_pem.to_str().unwrap();
    let key_s = key_json.to_str().unwrap();
    let id_hl_s = id_hardlink.to_str().unwrap();
    let key_hl_s = key_hardlink.to_str().unwrap();
    let distinct_s = distinct_out.to_str().unwrap();
    let distinct_pk_s = distinct_pubkey_out.to_str().unwrap();
    let out_a_s = out_a.to_str().unwrap();
    let out_b_s = out_b.to_str().unwrap();
    let out_eq = format!("--out={id_hl_s}");

    let rejected_cases: &[(&[&str], Option<&Path>, &str)] = &[
        (
            &[
                "teevm",
                "sign",
                "--wasm",
                wasm_s,
                "--remote-signer",
                "charms/v16/cardano",
                "--version",
                "1",
                "--identity",
                id_s,
                "--out",
                id_hl_s,
            ],
            None,
            "would overwrite --identity",
        ),
        (
            &[
                "teevm",
                "sign-deploy",
                "--wasm",
                wasm_s,
                "--remote-signer",
                "charms/v16/cardano",
                "--version",
                "1",
                &out_eq,
            ],
            Some(id_pem.as_path()),
            "would overwrite --identity",
        ),
        (
            &[
                "teevm",
                "sign",
                "--wasm",
                wasm_s,
                "--remote-signer",
                "charms/v16/cardano",
                "--version",
                "1",
                "--identity",
                id_s,
                "--out",
                distinct_s,
                "--pubkey-out",
                id_hl_s,
            ],
            None,
            "would overwrite --identity",
        ),
        (
            &[
                "teevm",
                "sign",
                "--wasm",
                wasm_s,
                "--remote-signer",
                "charms/v16/cardano",
                "--version",
                "1",
            ],
            Some(id_pem.as_path()),
            "would overwrite --identity",
        ),
        (
            &[
                "teevm",
                "sign",
                "--wasm",
                wasm_s,
                "--key",
                key_s,
                "--version",
                "1",
                "--out",
                key_hl_s,
            ],
            None,
            "would overwrite --key",
        ),
        (
            &[
                "teevm",
                "sign",
                "--wasm",
                wasm_s,
                "--key",
                key_s,
                "--version",
                "1",
                "--out",
                distinct_s,
                "--pubkey-out",
                key_hl_s,
            ],
            None,
            "would overwrite --key",
        ),
        (
            &[
                "teevm",
                "sign",
                "--wasm",
                wasm_s,
                "--key",
                key_s,
                "--version",
                "1",
                "--out",
                out_a_s,
                "--pubkey-out",
                out_b_s,
            ],
            None,
            "--out and --pubkey-out must not refer to the same path",
        ),
        (
            &[
                "teevm",
                "signer",
                "public-key",
                "--identifier",
                "charms/v16/cardano",
                "--out",
                id_hl_s,
            ],
            Some(id_pem.as_path()),
            "would overwrite --identity",
        ),
    ];

    for (args, env_id, expected) in rejected_cases {
        let output = run(args, *env_id);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "expected failure for {args:?}, got success"
        );
        assert!(
            stderr.contains(expected),
            "expected stderr containing {expected:?} for {args:?}, got: {stderr}"
        );
        assert!(
            !log.exists(),
            "wasmtime must not launch when hard-linked output is rejected ({args:?})"
        );
    }

    let ok = run(
        &[
            "teevm",
            "sign",
            "--wasm",
            wasm_s,
            "--remote-signer",
            "charms/v16/cardano",
            "--version",
            "1",
            "--identity",
            id_s,
            "--out",
            distinct_s,
            "--pubkey-out",
            distinct_pk_s,
        ],
        None,
    );
    assert!(
        ok.status.success(),
        "distinct existing --out and --pubkey-out should reach wasmtime: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(
        log.exists(),
        "distinct existing --out and --pubkey-out should launch wasmtime"
    );
}

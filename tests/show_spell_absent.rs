//! CLI check that a transaction without a spell reports that no spell was found.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const NO_SPELL: &str = "No spell found in the transaction";

const BITCOIN_TX: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";

fn component() -> PathBuf {
    if let Ok(path) = std::env::var("CHARMS_COMPONENT") {
        return PathBuf::from(path);
    }
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"));
    target.join("wasm32-wasip3/debug/charms_cli.wasm")
}

fn wasmtime(args: &[&str]) -> Command {
    let component = component();
    assert!(
        component.is_file(),
        "missing {}: cargo build --target wasm32-wasip3 -p charms-cli --features component",
        component.display()
    );
    let wasmtime = std::env::var("WASMTIME").unwrap_or_else(|_| "wasmtime".to_string());
    let mut cmd = Command::new(wasmtime);
    cmd.arg("run").arg("-S").arg("cli,http,p3").arg(&component);
    cmd.args(args);
    // A runner proxy would send the loopback probe somewhere else.
    for name in [
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(name);
    }
    cmd.env("NO_PROXY", "127.0.0.1,localhost");
    cmd
}

fn show_spell(chain: &str, tx: &str, json: bool) -> Output {
    let mut args = vec!["tx", "show-spell", "--chain", chain, "--tx", tx];
    if json {
        args.push("--json");
    }
    wasmtime(&args).output().expect("run charms")
}

fn wrapper() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bin/charms")
}

fn charms(args: &[&str]) -> Command {
    let component = component();
    assert!(
        component.is_file(),
        "missing {}: cargo build --target wasm32-wasip3 -p charms-cli --features component",
        component.display()
    );
    let mut cmd = Command::new(wrapper());
    cmd.env("CHARMS_COMPONENT", &component);
    cmd.args(args);
    cmd
}

#[cfg(unix)]
#[test]
#[ignore = "needs the wasip3 component and wasmtime"]
fn the_wrapper_writes_a_private_app_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("charms-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("key.json");
    let out = charms(&["app", "keygen", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "mode {mode:o}");
    let again = charms(&["app", "keygen", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!again.status.success());
    assert!(
        String::from_utf8_lossy(&again.stderr).contains("refusing to overwrite"),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
#[ignore = "needs the wasip3 component and wasmtime"]
fn the_wrapper_writes_a_private_teevm_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("charms-teevm-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("teevm-key.json");
    let out = charms(&["teevm", "keygen", "--out"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "mode {mode:o}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs the wasip3 component and wasmtime"]
fn static_completions_print_from_the_component() {
    let out = charms(&["completions", "bash"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("charms"), "{stdout}");
}

fn charm_token_transfer() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/ethereum/0xddbd6e2afd317aff3a761c273c0d7b0b7c33af23538dab5d5cc97e4e41f0999d.raw.txt"
    ))
    .expect("transfer fixture")
}

/// The CLI is the wasip3 component, not a Cargo bin. `cargo test --workspace` skips this.
/// CI builds the CLI component, then runs `cargo test --test show_spell_absent -- --ignored`.
#[test]
#[ignore = "needs target/wasm32-wasip3/debug/charms_cli.wasm"]
fn a_charm_token_transfer_matches_a_bitcoin_transaction_with_no_spell() {
    let transfer = charm_token_transfer();
    for json in [false, true] {
        let bitcoin = show_spell("bitcoin", BITCOIN_TX, json);
        let ethereum = show_spell("ethereum", transfer.trim(), json);
        assert!(
            bitcoin.status.success(),
            "bitcoin exit {json}: {}",
            String::from_utf8_lossy(&bitcoin.stderr)
        );
        assert!(
            ethereum.status.success(),
            "ethereum exit {json}: {}",
            String::from_utf8_lossy(&ethereum.stderr)
        );
        let ethereum_stderr = String::from_utf8_lossy(&ethereum.stderr);
        assert!(
            !ethereum_stderr.to_ascii_lowercase().contains("panic"),
            "{ethereum_stderr}"
        );
        assert_eq!(bitcoin.stdout, b"", "bitcoin stdout {json}");
        assert_eq!(ethereum.stdout, b"", "ethereum stdout {json}");
        assert_eq!(
            String::from_utf8_lossy(&bitcoin.stderr).trim(),
            NO_SPELL,
            "bitcoin stderr {json}"
        );
        assert_eq!(bitcoin.stderr, ethereum.stderr, "stderr {json}");
    }
}

/// The CLI is the wasip3 component. `cargo test --workspace` skips these.
/// CI builds the CLI component, then runs `cargo test --test show_spell_absent -- --ignored`.
#[test]
#[ignore = "needs the wasip3 component"]
fn a_piped_spell_is_read_from_stdin() {
    let mut child = wasmtime(&["spell", "check"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"version: 16\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("/dev/stdin"), "{err}");
    assert!(!err.to_ascii_lowercase().contains("no such file"), "{err}");
}

#[cfg(unix)]
#[test]
fn the_wrapper_forwards_identity_only_for_remote_signer_teevm_commands() {
    let base = std::env::temp_dir().join(format!("charms-wrapper-id-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let id_dir = base.join("env-identity");
    let cli_id_dir = base.join("cli-identity");
    let work_dir = base.join("work");
    let pubkey_dir = base.join("pubkeys");
    std::fs::create_dir_all(&id_dir).unwrap();
    std::fs::create_dir_all(&cli_id_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();

    let env_pem = id_dir.join("env.pem");
    let cli_pem = cli_id_dir.join("cli.pem");
    let fake_component = base.join("fake.wasm");
    let fake_wasmtime = base.join("fake-wasmtime");
    std::fs::write(&env_pem, "env-pem").unwrap();
    std::fs::write(&cli_pem, "cli-pem").unwrap();
    std::fs::write(&fake_component, "wasm").unwrap();
    std::fs::write(
        &fake_wasmtime,
        "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\"; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake_wasmtime, std::fs::Permissions::from_mode(0o755)).unwrap();

    let run_wrapper = |args: &[&str]| -> Vec<String> {
        let out = Command::new(wrapper())
            .current_dir(&work_dir)
            .env("CHARMS_COMPONENT", &fake_component)
            .env("WASMTIME", &fake_wasmtime)
            .env("CHARMS_ICP_IDENTITY", &env_pem)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "wrapper failed for {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    };

    let preopened_dirs = |argv: &[String]| -> Vec<String> {
        argv.windows(2)
            .filter_map(|w| (w[0] == "--dir").then(|| w[1].clone()))
            .collect()
    };

    let id_dir_str = id_dir.to_str().unwrap().to_string();
    let cli_id_dir_str = cli_id_dir.to_str().unwrap().to_string();
    let pubkey_out = pubkey_dir.join("cardano.pub");
    let pubkey_out_str = pubkey_out.to_str().unwrap();

    for args in [
        vec![
            "teevm",
            "sign",
            "--wasm",
            "m.wasm",
            "--remote-signer",
            "charms/v16/cardano",
            "--version",
            "1",
            "--pubkey-out",
            pubkey_out_str,
        ],
        vec![
            "teevm",
            "sign",
            "--wasm",
            "m.wasm",
            "--remote-signer-hex",
            "deadbeef",
            "--version",
            "1",
        ],
        vec![
            "teevm",
            "sign-deploy",
            "--wasm",
            "m.wasm",
            "--remote-signer=charms/v16/cardano",
            "--version",
            "1",
        ],
        vec![
            "teevm",
            "signer",
            "public-key",
            "--identifier",
            "charms/v16/cardano",
        ],
        vec![
            "teevm",
            "signer",
            "sign",
            "--identifier",
            "charms/v16/cardano",
            "--digest",
            "00",
        ],
        vec!["teevm", "balance"],
    ] {
        let argv = run_wrapper(&args);
        let dirs = preopened_dirs(&argv);
        assert!(
            dirs.contains(&id_dir_str),
            "expected CHARMS_ICP_IDENTITY dir {id_dir_str} to be preopened for {args:?}, got {dirs:?}"
        );
    }
    assert!(
        pubkey_dir.is_dir(),
        "--pubkey-out parent directory should be created"
    );

    let explicit_argv = run_wrapper(&[
        "teevm",
        "sign",
        "--wasm",
        "m.wasm",
        "--remote-signer",
        "charms/v16/cardano",
        "--version",
        "1",
        "--identity",
        cli_pem.to_str().unwrap(),
    ]);
    let explicit_dirs = preopened_dirs(&explicit_argv);
    assert!(explicit_dirs.contains(&cli_id_dir_str), "{explicit_dirs:?}");
    assert!(!explicit_dirs.contains(&id_dir_str), "{explicit_dirs:?}");

    for args in [
        vec!["teevm", "vk", "--wasm", "m.wasm"],
        vec!["teevm", "sign", "--wasm", "m.wasm"],
        vec![
            "teevm",
            "sign",
            "--wasm",
            "m.wasm",
            "--key",
            "k.json",
            "--version",
            "1",
        ],
        vec!["teevm", "sign", "--wasm", "--remote-signer"],
        vec!["teevm", "signer", "help"],
        vec!["teevm", "signer", "public-key", "--help"],
        vec!["teevm", "balance", "--help"],
    ] {
        let argv = run_wrapper(&args);
        let dirs = preopened_dirs(&argv);
        assert!(
            !dirs.contains(&id_dir_str),
            "offline/help command {args:?} must not preopen CHARMS_ICP_IDENTITY dir {id_dir_str}, got {dirs:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}

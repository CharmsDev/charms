//! Host program for commands WASI cannot run.
//!
//! `app new`, `app build`, and `wallet` start `cargo` or `bitcoin-cli`.
//! `app keygen` and `teevm keygen` write a private key with mode `0600`.
//! A `wasm32-wasip3` component cannot start a host program or set that mode.
//! Every other command runs in the component under Wasmtime.

use anyhow::{Context, Result, bail};
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn main() {
    let code = match dispatch() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Error: {error:#}");
            1
        }
    };
    std::process::exit(code);
}

fn dispatch() -> Result<i32> {
    let args: Vec<String> = env::args().skip(1).collect();
    if runs_on_the_host(&args) {
        return match charms::cli::run() {
            Ok(()) => Ok(0),
            Err(error) => {
                eprintln!("Error: {error:#}");
                Ok(1)
            }
        };
    }
    let mut command = Command::new(wasmtime());
    command.arg("run").arg("-S").arg("cli,http,p3");
    command.args(guest_env());
    for dir in preopen_dirs(&args) {
        command.arg("--dir").arg(dir);
    }
    let status = command
        .arg(component()?)
        .args(&args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .context("running the charms component under wasmtime")?;
    Ok(status.code().unwrap_or(1))
}

/// Commands that start another program, or write a private key.
fn runs_on_the_host(args: &[String]) -> bool {
    match (
        args.first().map(String::as_str),
        args.get(1).map(String::as_str),
    ) {
        (Some("app"), Some("new" | "build" | "keygen")) => true,
        (Some("teevm"), Some("keygen")) => true,
        (Some("wallet"), _) => true,
        _ => false,
    }
}

/// The working directory, plus the parent of each absolute path argument.
/// The component does not receive the rest of the filesystem.
fn preopen_dirs(args: &[String]) -> Vec<PathBuf> {
    let mut dirs = vec![env::current_dir().unwrap_or_else(|_| PathBuf::from("."))];
    for arg in args {
        let path = Path::new(arg);
        if !path.is_absolute() {
            continue;
        }
        let dir = if path.is_dir() {
            path.to_path_buf()
        } else {
            path.parent().unwrap_or(Path::new("")).to_path_buf()
        };
        if dir.as_os_str().is_empty() || dir == Path::new("/") {
            continue;
        }
        if dir.is_dir() {
            dirs.push(dir);
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

/// Environment the component reads. Other host variables stay outside the sandbox.
fn guest_env() -> Vec<OsString> {
    const NAMES: &[&str] = &["CHARMS_ICP_IDENTITY", "RUST_LOG", "RUST_LOGGER"];
    let mut args = Vec::new();
    for (key, value) in env::vars() {
        if NAMES.contains(&key.as_str()) || key.starts_with("CHARMS_V16_") {
            args.push(OsString::from("--env"));
            let mut pair = OsString::from(key);
            pair.push("=");
            pair.push(value);
            args.push(pair);
        }
    }
    args
}

fn wasmtime() -> String {
    env::var("WASMTIME").unwrap_or_else(|_| "wasmtime".to_string())
}

fn component() -> Result<PathBuf> {
    if let Ok(path) = env::var("CHARMS_COMPONENT") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        bail!("CHARMS_COMPONENT={} is not a file", path.display());
    }
    let exe = env::current_exe().context("finding this program")?;
    let profile = exe.parent().context("program directory")?;
    let target = profile.parent().context("target directory")?;
    let profile_name = profile.file_name().context("profile name")?;
    let path = target
        .join("wasm32-wasip3")
        .join(profile_name)
        .join("examples/charms.wasm");
    if path.is_file() {
        return Ok(path);
    }
    bail!(
        "the charms component is not at {}.\n\
         Build it with:\n\
         cargo build --target wasm32-wasip3 --no-default-features --features component --example charms\n\
         or set CHARMS_COMPONENT to that file",
        path.display()
    )
}

//! Host program for commands WASI cannot run.
//!
//! `app new`, `app build`, and `wallet` start `cargo` or `bitcoin-cli`.
//! `app keygen` and `teevm keygen` write a private key with mode `0600`.
//! A `wasm32-wasip3` component cannot start a host program or set that mode.
//! Every other command runs in the component under Wasmtime.

use anyhow::{Context, Result, bail};
use clap::CommandFactory;
use clap_complete::CompleteEnv;
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

fn main() {
    // Dynamic completion runs in this program so the script calls the installed binary.
    // The component's argv0 is its wasm file.
    CompleteEnv::with_factory(charms::cli::Cli::command).complete();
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
    let guest = guest_command(&args, &env::vars().collect::<Vec<_>>());
    let mut command = Command::new(wasmtime());
    command.arg("run").arg("-S").arg("cli,http,p3");
    command.args(guest.env);
    for dir in &guest.dirs {
        command.arg("--dir").arg(dir);
    }
    let status = command
        .arg(component()?)
        .args(&guest.args)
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

struct GuestCommand {
    args: Vec<String>,
    /// `.` plus the directory of each file the guest opens outside that tree.
    dirs: Vec<PathBuf>,
    env: Vec<OsString>,
}

/// Arguments, preopened directories, and environment for one component run.
///
/// File arguments are resolved before the directory list is chosen. A relative
/// path that stays inside the working directory is opened there. Every other
/// file path is made absolute, and only that file's directory is exposed.
/// The component does not receive the rest of the filesystem.
fn guest_command(args: &[String], env: &[(String, String)]) -> GuestCommand {
    let mut args = args.to_vec();
    let mut dirs = file_directories(&mut args);
    for (key, value) in env {
        if !is_file_env(key) {
            continue;
        }
        let Some(guest_path) = guest_file_path(Path::new(value)) else {
            continue;
        };
        if let Some(dir) = directory_to_expose(&guest_path) {
            dirs.push(dir);
        }
    }
    let dirs = preopen_dirs(dirs);
    GuestCommand {
        args,
        dirs,
        env: guest_env(env),
    }
}

fn file_directories(args: &mut [String]) -> Vec<PathBuf> {
    let paths = command_line_files(args).unwrap_or_else(|| flag_files(args));
    let mut dirs = Vec::new();
    for original in paths {
        let Some(guest_path) = guest_file_path(&original) else {
            continue;
        };
        rewrite_file_arg(args, &original, &guest_path);
        if let Some(dir) = directory_to_expose(&guest_path) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Path arguments clap accepted. `None` when the command line is not a full command.
fn command_line_files(args: &[String]) -> Option<Vec<PathBuf>> {
    let mut argv = vec!["charms".to_string()];
    argv.extend(args.iter().cloned());
    let mut cmd = charms::cli::Cli::command();
    let matches = cmd.try_get_matches_from_mut(argv).ok()?;
    let mut paths = Vec::new();
    collect_command_line_files(&cmd, &matches, &mut paths);
    Some(paths)
}

fn collect_command_line_files(
    cmd: &clap::Command,
    matches: &clap::ArgMatches,
    paths: &mut Vec<PathBuf>,
) {
    for arg in cmd.get_arguments() {
        if !is_path_arg(arg) {
            continue;
        }
        let id = arg.get_id().as_str();
        if matches.indices_of(id).is_none() {
            continue;
        }
        if let Some(values) = matches.get_many::<PathBuf>(id) {
            paths.extend(values.cloned());
        }
    }
    if let Some((name, sub_matches)) = matches.subcommand() {
        if let Some(sub) = cmd.find_subcommand(name) {
            collect_command_line_files(sub, sub_matches, paths);
        }
    }
}

/// `--spell=/tmp/spell.yaml` and `--spell ../spell.yaml` when clap did not accept the command.
fn flag_files(args: &[String]) -> Vec<PathBuf> {
    let names = path_flag_names();
    let mut paths = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].clone();
        let Some(body) = arg.strip_prefix("--") else {
            index += 1;
            continue;
        };
        if let Some((name, value)) = body.split_once('=') {
            if names.contains(name) && !value.is_empty() {
                paths.push(PathBuf::from(value));
            }
            index += 1;
            continue;
        }
        if names.contains(body)
            && args
                .get(index + 1)
                .is_some_and(|value| !value.starts_with("--"))
        {
            paths.push(PathBuf::from(&args[index + 1]));
            index += 2;
            continue;
        }
        index += 1;
    }
    paths
}

fn path_flag_names() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut cmd = charms::cli::Cli::command();
    cmd.build();
    collect_path_flag_names(&cmd, &mut names);
    names
}

fn collect_path_flag_names(cmd: &clap::Command, names: &mut BTreeSet<String>) {
    for arg in cmd.get_arguments() {
        if !is_path_arg(arg) {
            continue;
        }
        if let Some(longs) = arg.get_long_and_visible_aliases() {
            names.extend(longs.into_iter().map(str::to_string));
        }
        if let Some(aliases) = arg.get_aliases() {
            names.extend(aliases.into_iter().map(str::to_string));
        }
    }
    for sub in cmd.get_subcommands() {
        collect_path_flag_names(sub, names);
    }
}

fn is_path_arg(arg: &clap::Arg) -> bool {
    arg.get_value_parser().type_id() == std::any::TypeId::of::<PathBuf>()
}

fn is_file_env(key: &str) -> bool {
    key == "CHARMS_ICP_IDENTITY" || key == "CHARMS_V16_PINS_FILE"
}

/// `None` for stdin. A relative path inside the working directory stays relative.
/// Any other file is the absolute path the guest opens.
fn guest_file_path(original: &Path) -> Option<PathBuf> {
    if original == Path::new("-") || original == Path::new("/dev/stdin") {
        return None;
    }
    let absolute = absolute_path(original);
    let inside = env::current_dir()
        .ok()
        .is_some_and(|cwd| absolute.starts_with(absolute_path(&cwd)));
    if original.is_absolute() || !inside || has_parent_dir(original) {
        Some(absolute)
    } else {
        Some(original.to_path_buf())
    }
}

fn has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|component| matches!(component, Component::ParentDir))
}

fn absolute_path(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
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

fn rewrite_file_arg(args: &mut [String], original: &Path, guest_path: &Path) {
    let original = original.to_string_lossy();
    let guest_path = guest_path.to_string_lossy();
    if original == guest_path {
        return;
    }
    for slot in args {
        if slot.as_str() == original {
            *slot = guest_path.to_string();
            continue;
        }
        if let Some((flag, value)) = slot.split_once('=') {
            if flag.starts_with("--") && value == original {
                *slot = format!("{flag}={guest_path}");
            }
        }
    }
}

/// Directory Wasmtime must expose for an absolute guest path. `.` covers the rest.
fn directory_to_expose(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let dir = if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent()?.to_path_buf()
    };
    if dir.as_os_str().is_empty() || dir == Path::new("/") || !dir.is_dir() {
        None
    } else {
        Some(dir)
    }
}

fn preopen_dirs(mut extra: Vec<PathBuf>) -> Vec<PathBuf> {
    extra.sort();
    extra.dedup();
    extra.retain(|dir| dir != Path::new(".") && dir != Path::new("/"));
    let mut dirs = vec![PathBuf::from(".")];
    dirs.extend(extra);
    dirs
}

/// Environment the component reads. Other host variables stay outside the sandbox.
fn guest_env(env: &[(String, String)]) -> Vec<OsString> {
    const NAMES: &[&str] = &[
        "CHARMS_ICP_IDENTITY",
        "RUST_LOG",
        "RUST_LOGGER",
        "COMPLETE",
        "_CLAP_COMPLETE_INDEX",
        "_CLAP_COMPLETE_COMP_TYPE",
        "_CLAP_COMPLETE_SPACE",
        "_CLAP_IFS",
    ];
    let mut args = Vec::new();
    for (key, value) in env {
        let forward = NAMES.contains(&key.as_str()) || key.starts_with("CHARMS_V16_");
        if !forward {
            continue;
        }
        let value = if is_file_env(key) {
            guest_file_path(Path::new(value))
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| value.clone())
        } else {
            value.clone()
        };
        args.push(OsString::from("--env"));
        let mut pair = OsString::from(key);
        pair.push("=");
        pair.push(value);
        args.push(pair);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn outside_file(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("charms-guest-files-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("spell.yaml");
        std::fs::write(&file, b"spell").unwrap();
        file
    }

    fn relative_outside(path: &Path) -> PathBuf {
        let cwd = absolute_path(&env::current_dir().unwrap());
        let path = absolute_path(path);
        let cwd_parts: Vec<_> = cwd.components().collect();
        let path_parts: Vec<_> = path.components().collect();
        let mut shared = 0;
        while shared < cwd_parts.len()
            && shared < path_parts.len()
            && cwd_parts[shared] == path_parts[shared]
        {
            shared += 1;
        }
        let mut relative = PathBuf::new();
        for _ in shared..cwd_parts.len() {
            relative.push("..");
        }
        for part in &path_parts[shared..] {
            relative.push(part);
        }
        relative
    }

    fn env_pairs(guest: &GuestCommand) -> Vec<(String, String)> {
        guest
            .env
            .chunks(2)
            .map(|chunk| {
                let pair = chunk[1].to_string_lossy();
                let (key, value) = pair.split_once('=').unwrap();
                (key.to_string(), value.to_string())
            })
            .collect()
    }

    #[test]
    fn an_equals_path_and_a_relative_path_outside_the_working_directory_are_exposed() {
        let file = outside_file("equals");
        let relative = relative_outside(&file);
        let equals = guest_command(
            &[
                "spell".to_string(),
                "check".to_string(),
                format!("--spell={}", relative.display()),
            ],
            &[],
        );
        let separate = guest_command(
            &[
                "spell".to_string(),
                "check".to_string(),
                "--spell".to_string(),
                relative.display().to_string(),
            ],
            &[],
        );
        let absolute = absolute_path(&file);
        assert_eq!(
            equals.args,
            vec![
                "spell".to_string(),
                "check".to_string(),
                format!("--spell={}", absolute.display())
            ]
        );
        assert_eq!(
            separate.args[3],
            absolute.display().to_string(),
            "{:?}",
            separate.args
        );
        assert!(equals.dirs.contains(&PathBuf::from(".")));
        assert!(equals.dirs.contains(&file.parent().unwrap().to_path_buf()));
        assert!(
            separate
                .dirs
                .contains(&file.parent().unwrap().to_path_buf())
        );
        assert!(!equals.dirs.iter().any(|dir| dir == Path::new("/")));
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[test]
    fn a_positional_path_outside_the_working_directory_is_exposed() {
        let file = outside_file("positional");
        let relative = relative_outside(&file);
        let guest = guest_command(
            &[
                "app".to_string(),
                "vk".to_string(),
                relative.display().to_string(),
            ],
            &[],
        );
        assert_eq!(guest.args[2], absolute_path(&file).display().to_string());
        assert!(guest.dirs.contains(&file.parent().unwrap().to_path_buf()));
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[test]
    fn an_incomplete_command_still_resolves_an_equals_path() {
        let file = outside_file("fallback");
        let guest = guest_command(
            &[
                "spell".to_string(),
                "check".to_string(),
                format!("--spell={}", file.display()),
                "--not-a-flag".to_string(),
            ],
            &[],
        );
        assert_eq!(
            guest.args[2],
            format!("--spell={}", absolute_path(&file).display())
        );
        assert!(guest.dirs.contains(&file.parent().unwrap().to_path_buf()));
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[test]
    fn a_file_inside_the_working_directory_stays_relative() {
        let guest = guest_command(
            &[
                "spell".to_string(),
                "check".to_string(),
                "--spell".to_string(),
                "spell.yaml".to_string(),
            ],
            &[],
        );
        assert_eq!(guest.args[3], "spell.yaml");
        assert_eq!(guest.dirs, vec![PathBuf::from(".")]);
    }

    #[test]
    fn stdin_and_a_non_file_argument_add_no_directory() {
        let stdin = guest_command(
            &[
                "spell".to_string(),
                "check".to_string(),
                "--spell=/dev/stdin".to_string(),
            ],
            &[],
        );
        let tx = guest_command(
            &[
                "tx".to_string(),
                "show-spell".to_string(),
                "--tx".to_string(),
                "/tmp/not-a-spell-file".to_string(),
            ],
            &[],
        );
        assert_eq!(stdin.dirs, vec![PathBuf::from(".")]);
        assert_eq!(stdin.args[2], "--spell=/dev/stdin");
        assert_eq!(tx.dirs, vec![PathBuf::from(".")]);
        assert_eq!(tx.args[3], "/tmp/not-a-spell-file");
    }

    #[test]
    fn identity_and_pins_files_are_exposed_and_completion_env_is_forwarded() {
        let identity = outside_file("identity");
        let pins = outside_file("pins");
        let relative_identity = relative_outside(&identity);
        let guest = guest_command(
            &["spell".to_string(), "vk".to_string()],
            &[
                (
                    "CHARMS_ICP_IDENTITY".to_string(),
                    relative_identity.display().to_string(),
                ),
                (
                    "CHARMS_V16_PINS_FILE".to_string(),
                    pins.display().to_string(),
                ),
                ("CHARMS_V16_SPELL_VK".to_string(), "aa".to_string()),
                ("COMPLETE".to_string(), "bash".to_string()),
                ("_CLAP_COMPLETE_INDEX".to_string(), "2".to_string()),
                ("_CLAP_COMPLETE_COMP_TYPE".to_string(), "9".to_string()),
                ("_CLAP_COMPLETE_SPACE".to_string(), "true".to_string()),
                ("_CLAP_IFS".to_string(), "\n".to_string()),
                ("RUST_LOG".to_string(), "info".to_string()),
                ("SECRET".to_string(), "no".to_string()),
            ],
        );
        let env = env_pairs(&guest);
        assert!(env.contains(&(
            "CHARMS_ICP_IDENTITY".to_string(),
            absolute_path(&identity).display().to_string()
        )));
        assert!(env.contains(&(
            "CHARMS_V16_PINS_FILE".to_string(),
            absolute_path(&pins).display().to_string()
        )));
        assert!(env.contains(&("COMPLETE".to_string(), "bash".to_string())));
        assert!(env.contains(&("_CLAP_COMPLETE_INDEX".to_string(), "2".to_string())));
        assert!(env.contains(&("CHARMS_V16_SPELL_VK".to_string(), "aa".to_string())));
        assert!(env.contains(&("RUST_LOG".to_string(), "info".to_string())));
        assert!(!env.iter().any(|(key, _)| key == "SECRET"));
        assert!(
            guest
                .dirs
                .contains(&identity.parent().unwrap().to_path_buf())
        );
        assert!(guest.dirs.contains(&pins.parent().unwrap().to_path_buf()));
        assert!(!guest.dirs.iter().any(|dir| dir == Path::new("/")));
        let _ = std::fs::remove_dir_all(identity.parent().unwrap());
        let _ = std::fs::remove_dir_all(pins.parent().unwrap());
    }
}

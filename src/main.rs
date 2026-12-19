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
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    path::{Path, PathBuf},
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
/// Each file path is resolved through the filesystem before its directory is
/// chosen. A path inside the working directory stays relative. Every other file
/// is absolute, and only that file's directory is exposed. The identity and pins
/// files are exposed only to commands that open them.
fn guest_command(args: &[String], env: &[(String, String)]) -> GuestCommand {
    let args = args.to_vec();
    let parsed = parse_cli(&args);
    let matches = parsed.as_ref().map(|(_, matches)| matches);
    let open_env = file_env_opened(matches);
    let mut dirs = file_directories(&args, parsed.as_ref());
    for (key, value) in env {
        if !open_env.contains(key.as_str()) {
            continue;
        }
        let Some(guest_path) = guest_file_path(Path::new(value)) else {
            continue;
        };
        if let Some(dir) = directory_to_expose(&guest_path) {
            dirs.push(dir);
        }
    }
    let files = listed_files(&args, parsed.as_ref());
    let open_map = open_map(&files);
    let workspace = app_needs_workspace(matches);
    let wasm_path = if workspace {
        env::current_dir()
            .ok()
            .and_then(|cwd| charms::cli::app::component_wasm_path(&cwd))
    } else {
        None
    };
    if workspace {
        if let Ok(cwd) = env::current_dir() {
            if let Some(dir) = charms::cli::app::workspace_target_dir(&cwd) {
                dirs.push(dir);
            }
        }
    }
    GuestCommand {
        args,
        dirs: preopen_dirs(dirs),
        env: guest_env(env, &open_env, &open_map, wasm_path.as_deref()),
    }
}

fn app_needs_workspace(matches: Option<&clap::ArgMatches>) -> bool {
    let Some(matches) = matches else {
        return false;
    };
    let Some(("app", app)) = matches.subcommand() else {
        return false;
    };
    let Some((name, sub)) = app.subcommand() else {
        return false;
    };
    (name == "sign" || name == "verify") && sub.indices_of("bin").is_none()
}

fn parse_cli(args: &[String]) -> Option<(clap::Command, clap::ArgMatches)> {
    let mut argv = vec!["charms".to_string()];
    argv.extend(args.iter().cloned());
    let mut cmd = charms::cli::Cli::command();
    let matches = cmd.try_get_matches_from_mut(argv).ok()?;
    Some((cmd, matches))
}

fn listed_files(
    args: &[String],
    parsed: Option<&(clap::Command, clap::ArgMatches)>,
) -> Vec<(PathBuf, bool)> {
    match parsed {
        Some((cmd, matches)) => {
            let mut files = Vec::new();
            collect_command_line_files(cmd, matches, &mut files);
            files
        }
        None => flag_files(args),
    }
}

fn file_directories(
    args: &[String],
    parsed: Option<&(clap::Command, clap::ArgMatches)>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for (path, output) in listed_files(args, parsed) {
        if let Some(dir) = directory_for(&path, output) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Typed path to the file the component opens. Argument strings stay as typed.
fn open_map(files: &[(PathBuf, bool)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (path, _) in files {
        if path == Path::new("-") || path == Path::new("/dev/stdin") {
            continue;
        }
        let opened = charms::utils::open_path(path);
        if opened.as_path() != path.as_path() {
            map.insert(path.display().to_string(), opened.display().to_string());
        }
    }
    map
}

/// The directory that holds `path` after symlinks are followed. An output whose
/// parent does not exist is created here, and only that directory is returned.
fn directory_for(path: &Path, output: bool) -> Option<PathBuf> {
    if path == Path::new("-") || path == Path::new("/dev/stdin") {
        return None;
    }
    let resolved = charms::utils::resolve_user_path(path);
    let parent = if resolved.is_dir() {
        resolved
    } else {
        resolved.parent()?.to_path_buf()
    };
    if parent.as_os_str().is_empty() || parent == Path::new("/") {
        return None;
    }
    if output && !parent.exists() {
        std::fs::create_dir_all(&parent).ok()?;
    }
    let opened = charms::utils::open_path(path);
    if output {
        return parent.is_dir().then_some(parent);
    }
    if opened.is_absolute() && parent.is_dir() {
        Some(parent)
    } else {
        None
    }
}

/// `spell prove` reads the identity unless `--identity` names a different file.
/// `spell check`, `spell prove`, and `util dest --apps` read the pins file.
fn file_env_opened(matches: Option<&clap::ArgMatches>) -> BTreeSet<&'static str> {
    let mut keys = BTreeSet::new();
    let Some(matches) = matches else {
        return keys;
    };
    if let Some(prove) = spell_prove(matches) {
        if !prove.get_flag("payload") {
            if prove.indices_of("identity").is_none() {
                keys.insert("CHARMS_ICP_IDENTITY");
            }
            keys.insert("CHARMS_V16_PINS_FILE");
        }
    } else if is_spell_check(matches) || dest_reads_pins(matches) {
        keys.insert("CHARMS_V16_PINS_FILE");
    }
    keys
}

fn spell_prove(matches: &clap::ArgMatches) -> Option<&clap::ArgMatches> {
    let ("spell", spell) = matches.subcommand()? else {
        return None;
    };
    let ("prove", prove) = spell.subcommand()? else {
        return None;
    };
    Some(prove)
}

fn is_spell_check(matches: &clap::ArgMatches) -> bool {
    let Some(("spell", spell)) = matches.subcommand() else {
        return false;
    };
    spell.subcommand().is_some_and(|(name, _)| name == "check")
}

fn dest_reads_pins(matches: &clap::ArgMatches) -> bool {
    let Some(("util", util)) = matches.subcommand() else {
        return false;
    };
    let Some(("dest", dest)) = util.subcommand() else {
        return false;
    };
    dest.get_raw("apps")
        .is_some_and(|mut values| values.next().is_some())
}

fn collect_command_line_files(
    cmd: &clap::Command,
    matches: &clap::ArgMatches,
    files: &mut Vec<(PathBuf, bool)>,
) {
    for arg in cmd.get_arguments() {
        if !is_path_arg(arg) {
            continue;
        }
        let id = arg.get_id().as_str();
        if matches.indices_of(id).is_none() {
            continue;
        }
        let output = id == "out";
        if let Some(values) = matches.get_many::<PathBuf>(id) {
            files.extend(values.cloned().map(|path| (path, output)));
        }
    }
    if let Some((name, sub_matches)) = matches.subcommand() {
        if let Some(sub) = cmd.find_subcommand(name) {
            collect_command_line_files(sub, sub_matches, files);
        }
    }
}

/// `--spell=/tmp/spell.yaml` and `--spell ../spell.yaml` when clap did not accept the command.
fn flag_files(args: &[String]) -> Vec<(PathBuf, bool)> {
    let names = path_flag_names();
    let mut files = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].clone();
        let Some(body) = arg.strip_prefix("--") else {
            index += 1;
            continue;
        };
        if let Some((name, value)) = body.split_once('=') {
            if names.contains(name) && !value.is_empty() {
                files.push((PathBuf::from(value), name == "out"));
            }
            index += 1;
            continue;
        }
        if names.contains(body)
            && args
                .get(index + 1)
                .is_some_and(|value| !value.starts_with("--"))
        {
            files.push((PathBuf::from(&args[index + 1]), body == "out"));
            index += 2;
            continue;
        }
        index += 1;
    }
    files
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

fn guest_file_path(original: &Path) -> Option<PathBuf> {
    if original == Path::new("-") || original == Path::new("/dev/stdin") {
        None
    } else {
        Some(charms::utils::open_path(original))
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
fn guest_env(
    env: &[(String, String)],
    open_files: &BTreeSet<&str>,
    open_map: &BTreeMap<String, String>,
    wasm_path: Option<&Path>,
) -> Vec<OsString> {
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
        let value = if open_files.contains(key.as_str()) {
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
    if !open_map.is_empty() {
        if let Ok(encoded) = serde_json::to_string(open_map) {
            push_env(&mut args, charms::utils::OPEN_MAP_ENV, &encoded);
        }
    }
    if let Some(path) = wasm_path {
        push_env(&mut args, "CHARMS_WASM_PATH", &path.display().to_string());
    }
    args
}

fn push_env(args: &mut Vec<OsString>, key: &str, value: &str) {
    args.push(OsString::from("--env"));
    let mut pair = OsString::from(key);
    pair.push("=");
    pair.push(value);
    args.push(pair);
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
    let beside = exe.with_extension("wasm");
    if beside.is_file() {
        return Ok(beside);
    }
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
        "the charms component is not at {} or {}.\n\
         Build it with:\n\
         cargo build --target wasm32-wasip3 --no-default-features --features component --example charms\n\
         or set CHARMS_COMPONENT to that file",
        beside.display(),
        path.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Component;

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

    fn canonical_temp_dir() -> PathBuf {
        env::temp_dir().canonicalize().unwrap()
    }

    fn outside_file(name: &str) -> PathBuf {
        let dir = canonical_temp_dir().join(format!("charms-guest-files-{name}"));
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
        assert_eq!(
            equals.args,
            vec![
                "spell".to_string(),
                "check".to_string(),
                format!("--spell={}", relative.display())
            ]
        );
        assert_eq!(separate.args[3], relative.display().to_string());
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
        assert_eq!(guest.args[2], relative.display().to_string());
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
        assert_eq!(guest.args[2], format!("--spell={}", file.display()));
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

    fn file_env(identity: &Path, pins: &Path) -> Vec<(String, String)> {
        vec![
            (
                "CHARMS_ICP_IDENTITY".to_string(),
                relative_outside(identity).display().to_string(),
            ),
            (
                "CHARMS_V16_PINS_FILE".to_string(),
                pins.display().to_string(),
            ),
            ("CHARMS_V16_SPELL_VK".to_string(), "aa".to_string()),
            ("COMPLETE".to_string(), "bash".to_string()),
            ("SECRET".to_string(), "no".to_string()),
        ]
    }

    #[test]
    fn spell_prove_opens_the_identity_and_pins_directories() {
        let identity = outside_file("identity");
        let pins = outside_file("pins");
        let guest = guest_command(
            &["spell".to_string(), "prove".to_string()],
            &file_env(&identity, &pins),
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
        assert!(env.contains(&("CHARMS_V16_SPELL_VK".to_string(), "aa".to_string())));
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

    #[test]
    fn spell_check_opens_the_pins_directory_and_not_the_identity() {
        let identity = outside_file("check-identity");
        let pins = outside_file("check-pins");
        let guest = guest_command(
            &["spell".to_string(), "check".to_string()],
            &file_env(&identity, &pins),
        );
        assert!(guest.dirs.contains(&pins.parent().unwrap().to_path_buf()));
        assert!(
            !guest
                .dirs
                .contains(&identity.parent().unwrap().to_path_buf())
        );
        let env = env_pairs(&guest);
        assert!(env.iter().any(|(key, value)| {
            key == "CHARMS_ICP_IDENTITY"
                && value == &relative_outside(&identity).display().to_string()
        }));
        let _ = std::fs::remove_dir_all(identity.parent().unwrap());
        let _ = std::fs::remove_dir_all(pins.parent().unwrap());
    }

    #[test]
    fn show_spell_opens_neither_env_file_directory() {
        let identity = outside_file("show-identity");
        let pins = outside_file("show-pins");
        let guest = guest_command(
            &[
                "tx".to_string(),
                "show-spell".to_string(),
                "--tx".to_string(),
                "00".to_string(),
            ],
            &file_env(&identity, &pins),
        );
        assert!(
            !guest
                .dirs
                .contains(&identity.parent().unwrap().to_path_buf())
        );
        assert!(!guest.dirs.contains(&pins.parent().unwrap().to_path_buf()));
        assert_eq!(guest.dirs, vec![PathBuf::from(".")]);
        let _ = std::fs::remove_dir_all(identity.parent().unwrap());
        let _ = std::fs::remove_dir_all(pins.parent().unwrap());
    }

    #[test]
    fn an_explicit_identity_argument_does_not_expose_the_env_file() {
        let identity = outside_file("env-identity");
        let named = outside_file("cli-identity");
        let pins = outside_file("prove-pins");
        let guest = guest_command(
            &[
                "spell".to_string(),
                "prove".to_string(),
                "--identity".to_string(),
                named.display().to_string(),
            ],
            &file_env(&identity, &pins),
        );
        assert!(guest.dirs.contains(&named.parent().unwrap().to_path_buf()));
        assert!(guest.dirs.contains(&pins.parent().unwrap().to_path_buf()));
        assert!(
            !guest
                .dirs
                .contains(&identity.parent().unwrap().to_path_buf())
        );
        let _ = std::fs::remove_dir_all(identity.parent().unwrap());
        let _ = std::fs::remove_dir_all(named.parent().unwrap());
        let _ = std::fs::remove_dir_all(pins.parent().unwrap());
    }

    #[test]
    fn dest_from_apps_opens_the_pins_directory_and_not_the_identity() {
        let identity = outside_file("dest-identity");
        let pins = outside_file("dest-pins");
        let app = format!("t/{}/{}", "00".repeat(32), "11".repeat(32));
        let guest = guest_command(
            &[
                "util".to_string(),
                "dest".to_string(),
                "--apps".to_string(),
                app,
            ],
            &file_env(&identity, &pins),
        );
        assert!(guest.dirs.contains(&pins.parent().unwrap().to_path_buf()));
        assert!(
            !guest
                .dirs
                .contains(&identity.parent().unwrap().to_path_buf())
        );
        let _ = std::fs::remove_dir_all(identity.parent().unwrap());
        let _ = std::fs::remove_dir_all(pins.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn dotdot_follows_the_symlink_before_choosing_the_directory() {
        let root = canonical_temp_dir().join(format!("charms-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let current = root.join("releases/current");
        std::fs::create_dir_all(&current).unwrap();
        let spell = root.join("releases/spell.yaml");
        std::fs::write(&spell, b"real").unwrap();
        let link_dir = root.join("work");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::os::unix::fs::symlink(&current, link_dir.join("link")).unwrap();
        let relative = relative_outside(&link_dir.join("link")).join("../spell.yaml");
        let guest = guest_command(
            &[
                "spell".to_string(),
                "check".to_string(),
                format!("--spell={}", relative.display()),
            ],
            &[],
        );
        assert!(
            guest
                .args
                .iter()
                .any(|arg| arg.ends_with(&relative.display().to_string())),
            "{:?}",
            guest.args
        );
        assert!(guest.dirs.contains(&spell.parent().unwrap().to_path_buf()));
        assert!(!guest.dirs.iter().any(|dir| dir == Path::new("/")));
        assert_eq!(charms::utils::open_path(&relative), absolute_path(&spell));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_file_uses_the_resolved_parent_directory() {
        let root = canonical_temp_dir().join(format!("charms-newfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let current = root.join("releases/current");
        std::fs::create_dir_all(&current).unwrap();
        let link_dir = root.join("work");
        std::fs::create_dir_all(&link_dir).unwrap();
        std::os::unix::fs::symlink(&current, link_dir.join("link")).unwrap();
        let relative = relative_outside(&link_dir.join("link")).join("fresh.yaml");
        let guest = guest_command(
            &[
                "app".to_string(),
                "sign".to_string(),
                "--out".to_string(),
                relative.display().to_string(),
            ],
            &[],
        );
        assert!(
            guest
                .args
                .iter()
                .any(|arg| arg == &relative.display().to_string()),
            "{:?}",
            guest.args
        );
        assert!(guest.dirs.contains(&current));
        assert!(!guest.dirs.iter().any(|dir| dir == Path::new("/")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_output_directory_is_created_and_preopened() {
        let root = canonical_temp_dir().join(format!("charms-outdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let signatures = root.join("signatures");
        std::fs::create_dir_all(&signatures).unwrap();
        let out = signatures.join("new/result.yaml");
        let guest = guest_command(
            &[
                "app".to_string(),
                "sign".to_string(),
                "--out".to_string(),
                out.display().to_string(),
            ],
            &[],
        );
        assert!(out.parent().unwrap().is_dir());
        assert!(guest.dirs.contains(&out.parent().unwrap().to_path_buf()));
        assert!(!guest.dirs.iter().any(|dir| dir == &signatures));
        assert!(
            guest
                .args
                .iter()
                .any(|arg| arg == &out.display().to_string())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_yaml_symlink_keeps_its_name() {
        let root = canonical_temp_dir().join(format!("charms-yaml-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let bare = root.join("bare");
        std::fs::write(&bare, b"target").unwrap();
        let link = root.join("result.yaml");
        std::os::unix::fs::symlink(&bare, &link).unwrap();
        let guest = guest_command(
            &[
                "app".to_string(),
                "sign".to_string(),
                "--out".to_string(),
                link.display().to_string(),
            ],
            &[],
        );
        assert!(guest.args.iter().any(|arg| arg.ends_with("result.yaml")));
        assert!(!guest.args.iter().any(|arg| arg.ends_with("/bare")));
        assert_eq!(link.extension(), Some(std::ffi::OsStr::new("yaml")));
        assert_eq!(
            open_map_of(&guest).get(&link.display().to_string()),
            Some(&bare.display().to_string())
        );
        assert_eq!(
            charms::utils::open_path_with(&link, Some(&open_map_of(&guest))),
            bare
        );
        assert!(guest.dirs.contains(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn an_external_symlink_opens_its_target() {
        let root = canonical_temp_dir().join(format!("charms-extlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let links = root.join("links");
        let spells = root.join("data/spells");
        std::fs::create_dir_all(&links).unwrap();
        std::fs::create_dir_all(&spells).unwrap();
        let target = spells.join("spell.yaml");
        std::fs::write(&target, b"spell").unwrap();
        let link = links.join("spell.yaml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let guest = guest_command(
            &[
                "spell".to_string(),
                "check".to_string(),
                "--spell".to_string(),
                link.display().to_string(),
            ],
            &[],
        );
        assert!(
            guest
                .args
                .iter()
                .any(|arg| arg == &link.display().to_string())
        );
        assert_eq!(guest.args[1], "check");
        assert!(guest.dirs.contains(&spells));
        assert!(!guest.dirs.iter().any(|dir| dir == &links));
        assert_eq!(
            charms::utils::open_path_with(&link, Some(&open_map_of(&guest))),
            target
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_named_vk_does_not_replace_the_subcommand() {
        let root = canonical_temp_dir().join(format!("charms-vk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let real = root.join("real.wasm");
        std::fs::write(&real, b"wasm").unwrap();
        let link = root.join("vk");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let guest = guest_command(
            &[
                "app".to_string(),
                "vk".to_string(),
                link.display().to_string(),
            ],
            &[],
        );
        assert_eq!(guest.args[1], "vk");
        assert_eq!(guest.args[2], link.display().to_string());
        assert_eq!(
            charms::utils::open_path_with(Path::new(&guest.args[2]), Some(&open_map_of(&guest))),
            real
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn app_sign_without_bin_preopens_the_target_directory() {
        let root = canonical_temp_dir().join(format!("charms-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let member = root.join("member");
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::create_dir_all(&member).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\n",
        )
        .unwrap();
        std::fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"member\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let dir = charms::cli::app::workspace_target_dir_with(&member, None).unwrap();
        assert_eq!(dir, absolute_path(&root.join("target")));
        assert_ne!(dir, absolute_path(&root));
        let wasm = charms::cli::app::component_wasm_path_with(&member, None).unwrap();
        assert_eq!(
            wasm,
            absolute_path(&root.join("target/wasm32-wasip1/release/member.wasm"))
        );
        let external = root.join("cargo-target");
        std::fs::create_dir_all(&external).unwrap();
        let dir = charms::cli::app::workspace_target_dir_with(&member, Some(external.as_os_str()))
            .unwrap();
        assert_eq!(dir, absolute_path(&external));
        let wasm = charms::cli::app::component_wasm_path_with(&member, Some(external.as_os_str()))
            .unwrap();
        assert_eq!(
            wasm,
            absolute_path(&external.join("wasm32-wasip1/release/member.wasm"))
        );
        let guest = guest_command(&["app".to_string(), "sign".to_string()], &[]);
        if let Some(here) = charms::cli::app::workspace_target_dir(&env::current_dir().unwrap()) {
            assert!(guest.dirs.contains(&here));
            if let Some(parent) = here.parent() {
                assert!(!guest.dirs.contains(&parent.to_path_buf()));
            }
        }
        assert!(
            env_pairs(&guest)
                .iter()
                .any(|(key, _)| key == "CHARMS_WASM_PATH")
        );
        let verify = guest_command(&["app".to_string(), "verify".to_string()], &[]);
        if let Some(here) = charms::cli::app::workspace_target_dir(&env::current_dir().unwrap()) {
            assert!(verify.dirs.contains(&here));
        }
        let with_bin = guest_command(
            &[
                "app".to_string(),
                "sign".to_string(),
                "--bin".to_string(),
                "app.wasm".to_string(),
            ],
            &[],
        );
        assert!(
            !env_pairs(&with_bin)
                .iter()
                .any(|(key, _)| key == "CHARMS_WASM_PATH")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn open_map_of(guest: &GuestCommand) -> BTreeMap<String, String> {
        env_pairs(guest)
            .into_iter()
            .find(|(key, _)| key == charms::utils::OPEN_MAP_ENV)
            .map(|(_, value)| serde_json::from_str(&value).unwrap())
            .unwrap_or_default()
    }
}

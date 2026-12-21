use std::path::{Path, PathBuf};

pub const MAIN_USAGE: &str = "\
Usage: sing-box <COMMAND> [OPTIONS]

Commands:
  run       Start the proxy core in the foreground
  check     Validate a sing-box JSON configuration file
  version   Print version and build metadata
  format    Format a sing-box JSON configuration file

Options:
  -V, --version   Print version and build metadata
  -h, --help      Print help
";

pub const RUN_USAGE: &str = "\
Usage: sing-box run [OPTIONS]

Options:
  -c, --config <FILE>              Path to sing-box JSON config file [default: config.json]
  -D, --directory <DIR>            Working directory for cache/state/UI/relative paths [default: .]
      --memory-watchdog            Enable Concord process memory watchdog
      --memory-limit <BYTES>       Process memory limit in bytes for watchdog
      --memory-safety-margin <B>   Safety margin in bytes for watchdog
      --memory-report-only         Log memory pressure without closing connections
  -h, --help                       Print help
";

pub const CHECK_USAGE: &str = "\
Usage: sing-box check [OPTIONS]

Options:
  -c, --config <FILE>              Path to sing-box JSON config file [default: config.json]
  -D, --directory <DIR>            Working directory for resolving local rule_set/cert paths [default: .]
      --json                       Emit structured JSON validation report on stdout
  -h, --help                       Print help
";

pub const FORMAT_USAGE: &str = "\
Usage: sing-box format [OPTIONS]

Options:
  -c, --config <FILE>              Path to JSON config file [default: config.json]
  -w, --write                      Atomically rewrite file in place (temp file + rename)
      --check                      Exit 1 if file is not already canonically formatted
  -h, --help                       Print help
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(&'static str),
    Version,
    Run(RunOptions),
    Check(CheckOptions),
    Format(FormatOptions),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    pub config: PathBuf,
    pub directory: PathBuf,
    pub memory_watchdog: Option<bool>,
    pub memory_limit: Option<u64>,
    pub memory_safety_margin: Option<u64>,
    pub memory_report_only: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOptions {
    pub config: PathBuf,
    pub directory: PathBuf,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormatOptions {
    pub config: PathBuf,
    pub write: bool,
    pub check: bool,
}

/// Resolves `-c` against `-D` if `-c` is relative; absolute `-c` is preserved as-is.
pub fn resolve_config_path(config: &Path, directory: &Path) -> PathBuf {
    if config.is_absolute() {
        config.to_path_buf()
    } else {
        directory.join(config)
    }
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Err("missing subcommand".to_owned());
    };
    let rest = &args[1..];
    match first.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help(MAIN_USAGE)),
        "-V" | "--version" | "version" => {
            if !rest.is_empty() {
                for a in rest {
                    if a == "-h" || a == "--help" {
                        return Ok(Command::Help(MAIN_USAGE));
                    }
                    return Err(format!("unexpected argument \"{a}\" for version"));
                }
            }
            Ok(Command::Version)
        }
        "run" => parse_run(rest),
        "check" => parse_check(rest),
        "format" => parse_format(rest),
        other => Err(format!("unknown subcommand \"{other}\"")),
    }
}

fn take_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u64_flag(val: &str, flag: &str) -> Result<u64, String> {
    val.parse::<u64>()
        .map_err(|_| format!("invalid integer value \"{val}\" for {flag}"))
}

fn parse_run(args: &[String]) -> Result<Command, String> {
    let mut config = PathBuf::from("config.json");
    let mut directory = PathBuf::from(".");
    let mut memory_watchdog = None;
    let mut memory_limit = None;
    let mut memory_safety_margin = None;
    let mut memory_report_only = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(Command::Help(RUN_USAGE)),
            "-c" | "--config" => {
                config = PathBuf::from(take_value(args, &mut i, arg)?);
            }
            "-D" | "--directory" => {
                directory = PathBuf::from(take_value(args, &mut i, arg)?);
            }
            "--memory-watchdog" => {
                memory_watchdog = Some(true);
            }
            "--memory-limit" => {
                let v = take_value(args, &mut i, arg)?;
                memory_limit = Some(parse_u64_flag(&v, arg)?);
            }
            "--memory-safety-margin" => {
                let v = take_value(args, &mut i, arg)?;
                memory_safety_margin = Some(parse_u64_flag(&v, arg)?);
            }
            "--memory-report-only" => {
                memory_report_only = Some(true);
            }
            _ if arg.starts_with("--config=") => {
                config = PathBuf::from(&arg["--config=".len()..]);
            }
            _ if arg.starts_with("--directory=") => {
                directory = PathBuf::from(&arg["--directory=".len()..]);
            }
            _ if arg.starts_with("--memory-limit=") => {
                memory_limit = Some(parse_u64_flag(
                    &arg["--memory-limit=".len()..],
                    "--memory-limit",
                )?);
            }
            _ if arg.starts_with("--memory-safety-margin=") => {
                memory_safety_margin = Some(parse_u64_flag(
                    &arg["--memory-safety-margin=".len()..],
                    "--memory-safety-margin",
                )?);
            }
            other => return Err(format!("unknown option \"{other}\" for run")),
        }
        i += 1;
    }

    Ok(Command::Run(RunOptions {
        config,
        directory,
        memory_watchdog,
        memory_limit,
        memory_safety_margin,
        memory_report_only,
    }))
}

fn parse_check(args: &[String]) -> Result<Command, String> {
    let mut config = PathBuf::from("config.json");
    let mut directory = PathBuf::from(".");
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(Command::Help(CHECK_USAGE)),
            "-c" | "--config" => {
                config = PathBuf::from(take_value(args, &mut i, arg)?);
            }
            "-D" | "--directory" => {
                directory = PathBuf::from(take_value(args, &mut i, arg)?);
            }
            "--json" => {
                json = true;
            }
            _ if arg.starts_with("--config=") => {
                config = PathBuf::from(&arg["--config=".len()..]);
            }
            _ if arg.starts_with("--directory=") => {
                directory = PathBuf::from(&arg["--directory=".len()..]);
            }
            other => return Err(format!("unknown option \"{other}\" for check")),
        }
        i += 1;
    }

    Ok(Command::Check(CheckOptions {
        config,
        directory,
        json,
    }))
}

fn parse_format(args: &[String]) -> Result<Command, String> {
    let mut config = PathBuf::from("config.json");
    let mut write = false;
    let mut check = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(Command::Help(FORMAT_USAGE)),
            "-c" | "--config" => {
                config = PathBuf::from(take_value(args, &mut i, arg)?);
            }
            "-w" | "--write" => {
                write = true;
            }
            "--check" => {
                check = true;
            }
            _ if arg.starts_with("--config=") => {
                config = PathBuf::from(&arg["--config=".len()..]);
            }
            other => return Err(format!("unknown option \"{other}\" for format")),
        }
        i += 1;
    }

    if write && check {
        return Err("--write and --check cannot be used together".to_owned());
    }

    Ok(Command::Format(FormatOptions {
        config,
        write,
        check,
    }))
}

pub fn version_text() -> String {
    let target = env!("SINGBOX_TARGET");
    let rustc = env!("SINGBOX_RUSTC_VERSION");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let libc = if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "gnu") {
        "glibc"
    } else {
        "unknown"
    };
    let allocator = if cfg!(all(
        feature = "jemalloc",
        target_os = "linux",
        target_env = "musl"
    )) {
        "jemalloc"
    } else {
        "system"
    };
    format!(
        "sing-box version 0.2.2-rust\n\n\
         Environment: rust {rustc} linux/{arch} ({target}, {libc}, {allocator})\n\
         Engine: concord 0.1.0\n\
         Tags: with_utls,with_reality,with_xhttp,with_vless_encryption,with_clash_api,with_tun,with_wireguard,with_hysteria2,with_tuic,with_mux,with_anytls,with_naive,with_shadowtls,with_mieru,with_snell,with_masque,with_openvpn,with_srs,with_server_inbounds\n"
    )
}

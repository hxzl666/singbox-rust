use anyhow::{anyhow, Result};
use serde_json::Value;
use singbox_native::config_util::{
    expand_config_sources, load_merged_configs, parse_json_with_comments, ConfigSource,
};
use singbox_native::engine::{check, Engine};
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::Mutex;

struct LogOpts {
    disabled: bool,
    level: String,
    output: Option<String>,
    timestamp: bool,
}

impl Default for LogOpts {
    fn default() -> Self {
        Self {
            disabled: false,
            level: "info".to_string(),
            output: None,
            timestamp: true,
        }
    }
}

fn parse_log_opts(cfg: Option<&Value>) -> LogOpts {
    let mut opts = LogOpts::default();
    let Some(log) = cfg.and_then(|c| c.get("log")).and_then(|l| l.as_object()) else {
        return opts;
    };
    if let Some(d) = log.get("disabled").and_then(|v| v.as_bool()) {
        opts.disabled = d;
    }
    if let Some(lvl) = log
        .get("level")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        opts.level = match lvl.to_ascii_lowercase().as_str() {
            "trace" => "trace".into(),
            "debug" => "debug".into(),
            "info" => "info".into(),
            "warn" => "warn".into(),
            "error" | "fatal" | "panic" => "error".into(),
            _ => "info".into(),
        };
    }
    if let Some(out) = log
        .get("output")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        opts.output = Some(out.to_string());
    }
    if let Some(ts) = log.get("timestamp").and_then(|v| v.as_bool()) {
        opts.timestamp = ts;
    }
    opts
}

fn init_tracing(opts: &LogOpts, open_output_file: bool, disable_color: bool) -> Result<()> {
    let filter = if opts.disabled {
        tracing_subscriber::EnvFilter::new("off")
    } else {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(opts.level.clone()))
    };

    if !opts.disabled {
        if let Some(ref out) = opts.output {
            match out.as_str() {
                "stdout" => {
                    let b = tracing_subscriber::fmt()
                        .with_env_filter(filter)
                        .with_writer(std::io::stdout)
                        .with_ansi(!disable_color);
                    if opts.timestamp {
                        b.init();
                    } else {
                        b.without_time().init();
                    }
                    return Ok(());
                }
                "stderr" => {
                    let b = tracing_subscriber::fmt()
                        .with_env_filter(filter)
                        .with_writer(std::io::stderr)
                        .with_ansi(!disable_color);
                    if opts.timestamp {
                        b.init();
                    } else {
                        b.without_time().init();
                    }
                    return Ok(());
                }
                path if open_output_file => {
                    let file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .map_err(|e| anyhow!("log.output '{path}': {e}"))?;
                    let writer = Mutex::new(file);
                    let b = tracing_subscriber::fmt()
                        .with_env_filter(filter)
                        .with_writer(writer)
                        .with_ansi(false);
                    if opts.timestamp {
                        b.init();
                    } else {
                        b.without_time().init();
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
    }

    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(!disable_color);
    if opts.timestamp {
        b.init();
    } else {
        b.without_time().init();
    }
    Ok(())
}

#[derive(Default)]
struct GlobalOpts {
    sources: Vec<ConfigSource>,
    work_dir: Option<String>,
    disable_color: bool,
}

fn try_parse_global_flag(args: &[String], i: &mut usize, opts: &mut GlobalOpts) -> Result<bool> {
    match args[*i].as_str() {
        "-c" | "--config" => {
            let p = args
                .get(*i + 1)
                .cloned()
                .ok_or_else(|| anyhow!("{} needs path", args[*i]))?;
            opts.sources.push(ConfigSource::File(PathBuf::from(p)));
            *i += 2;
            Ok(true)
        }
        "-C" | "--config-directory" => {
            let d = args
                .get(*i + 1)
                .cloned()
                .ok_or_else(|| anyhow!("{} needs dir", args[*i]))?;
            opts.sources.push(ConfigSource::Dir(PathBuf::from(d)));
            *i += 2;
            Ok(true)
        }
        "-D" | "--directory" => {
            let d = args
                .get(*i + 1)
                .cloned()
                .ok_or_else(|| anyhow!("{} needs dir", args[*i]))?;
            opts.work_dir = Some(d);
            *i += 2;
            Ok(true)
        }
        "--disable-color" => {
            opts.disable_color = true;
            *i += 1;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn apply_work_dir(opts: &GlobalOpts) -> Result<()> {
    if let Some(ref d) = opts.work_dir {
        std::env::set_current_dir(d)
            .map_err(|e| anyhow!("failed to set working directory '{d}': {e}"))?;
    }
    Ok(())
}

fn default_sources(opts: &GlobalOpts) -> Vec<ConfigSource> {
    if opts.sources.is_empty() {
        vec![ConfigSource::File(PathBuf::from("config.json"))]
    } else {
        opts.sources.clone()
    }
}

/// Low-RSS allocator tuning (glibc only): cap arenas, return freed
/// top-of-heap pages aggressively, and mmap large allocations so
/// they are returned to the OS on free instead of pinning peak RSS
/// after connection bursts close. No-op on musl/other platforms.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn tune_allocator() {
    // SAFETY: mallopt is thread-safe; called once at startup.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 64 * 1024);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 64 * 1024);
    }
}
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn tune_allocator() {}

#[tokio::main]
async fn main() -> Result<()> {
    tune_allocator();
    let args: Vec<String> = std::env::args().collect();
    let mut opts = GlobalOpts::default();
    let mut i = 1;

    // Parse any global flags placed before the subcommand.
    while i < args.len() {
        if try_parse_global_flag(&args, &mut i, &mut opts)? {
            continue;
        }
        break;
    }

    let cmd = if i < args.len() {
        let tok = args[i].as_str();
        if tok.starts_with('-') && !matches!(tok, "--version" | "-v") {
            return Err(anyhow!("unknown argument: {tok}"));
        }
        i += 1;
        tok
    } else {
        "run"
    };

    match cmd {
        "generate" => {
            init_tracing(&LogOpts::default(), false, opts.disable_color)?;
            return singbox_native::generate::run(&args[i..]);
        }
        "warp" => {
            init_tracing(&LogOpts::default(), false, opts.disable_color)?;
            return singbox_native::warp::run_cli(&args[i..]).await;
        }
        "rule-set" | "tools" | "geoip" | "geosite" => {
            return Err(anyhow!("command '{cmd}' is not implemented in this kernel"));
        }
        "version" | "--version" | "-v" => {
            while i < args.len() {
                if !try_parse_global_flag(&args, &mut i, &mut opts)? {
                    return Err(anyhow!("unknown argument: {}", args[i]));
                }
            }
            println!("sing-box native {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "format" => {
            let mut write_in_place = false;
            while i < args.len() {
                if try_parse_global_flag(&args, &mut i, &mut opts)? {
                    continue;
                }
                match args[i].as_str() {
                    "-w" | "--write" => {
                        write_in_place = true;
                        i += 1;
                    }
                    other => return Err(anyhow!("unknown argument: {other}")),
                }
            }
            apply_work_dir(&opts)?;
            let sources = default_sources(&opts);
            let paths = expand_config_sources(&sources)?;
            for path in paths {
                let raw = std::fs::read_to_string(&path)
                    .map_err(|e| anyhow!("failed to read config '{}': {e}", path.display()))?;
                let val = parse_json_with_comments(&raw)
                    .map_err(|e| anyhow!("failed to parse config '{}': {e}", path.display()))?;
                let formatted = format!("{}\n", serde_json::to_string_pretty(&val)?);
                if write_in_place {
                    if formatted != raw {
                        std::fs::write(&path, formatted)
                            .map_err(|e| anyhow!("failed to write '{}': {e}", path.display()))?;
                    }
                } else {
                    print!("{formatted}");
                }
            }
            return Ok(());
        }
        "merge" => {
            let mut output: Option<String> = None;
            while i < args.len() {
                if try_parse_global_flag(&args, &mut i, &mut opts)? {
                    continue;
                }
                let tok = &args[i];
                if tok.starts_with('-') && tok != "-" {
                    return Err(anyhow!("unknown argument: {tok}"));
                }
                if output.is_some() {
                    return Err(anyhow!("merge: unexpected extra argument '{tok}'"));
                }
                output = Some(tok.clone());
                i += 1;
            }
            let out_path = output.ok_or_else(|| {
                anyhow!("merge: missing <output> path (usage: sing-box merge <output> -c a.json -c b.json)")
            })?;
            if opts.sources.is_empty() {
                return Err(anyhow!(
                    "merge: at least one -c/--config or -C/--config-directory input is required"
                ));
            }
            apply_work_dir(&opts)?;
            let merged = load_merged_configs(&opts.sources)?;
            let formatted = format!("{}\n", serde_json::to_string_pretty(&merged)?);
            if out_path == "-" {
                print!("{formatted}");
            } else {
                std::fs::write(&out_path, formatted)
                    .map_err(|e| anyhow!("merge: failed to write '{out_path}': {e}"))?;
            }
            return Ok(());
        }
        "check" | "run" => {
            while i < args.len() {
                if !try_parse_global_flag(&args, &mut i, &mut opts)? {
                    return Err(anyhow!("unknown argument: {}", args[i]));
                }
            }
            apply_work_dir(&opts)?;
            let sources = default_sources(&opts);
            // Peek config before initializing tracing so `log` options take effect.
            let peeked = load_merged_configs(&sources).ok();
            let log_opts = parse_log_opts(peeked.as_ref());
            init_tracing(&log_opts, cmd == "run", opts.disable_color)?;

            let cfg = match peeked {
                Some(c) => c,
                None => load_merged_configs(&sources)?,
            };
            if cmd == "check" {
                for line in check(&cfg)? {
                    println!("{line}");
                }
                println!("configuration OK");
                Ok(())
            } else {
                let engine = Engine::new(&cfg)?;
                let api = engine.clash_api();
                let run = engine.run();
                tokio::pin!(run);
                let result = tokio::select! {
                    result = &mut run => result,
                    _ = shutdown_signal() => Ok(()),
                };
                if let Some(api) = api {
                    api.flush_persisted_cache();
                }
                result
            }
        }
        other => Err(anyhow!(
            "unknown command: {other} (run|check|format|merge|version|generate)"
        )),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let (mut terminate, mut interrupt) = match (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) {
            (Ok(t), Ok(i)) => (t, i),
            _ => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

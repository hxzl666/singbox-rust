use anyhow::{anyhow, Result};
use serde_json::Value;
use singbox_native::engine::{check, Engine};
use std::fs::OpenOptions;
use std::sync::Mutex;

fn load(path: &str) -> Result<Value> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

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
    if let Some(lvl) = log.get("level").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        opts.level = match lvl.to_ascii_lowercase().as_str() {
            "trace" => "trace".into(),
            "debug" => "debug".into(),
            "info" => "info".into(),
            "warn" => "warn".into(),
            "error" | "fatal" | "panic" => "error".into(),
            _ => "info".into(),
        };
    }
    if let Some(out) = log.get("output").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        opts.output = Some(out.to_string());
    }
    if let Some(ts) = log.get("timestamp").and_then(|v| v.as_bool()) {
        opts.timestamp = ts;
    }
    opts
}

fn init_tracing(opts: &LogOpts, open_output_file: bool) -> Result<()> {
    let filter = if opts.disabled {
        tracing_subscriber::EnvFilter::new("off")
    } else {
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(opts.level.clone()))
    };

    if open_output_file && !opts.disabled {
        if let Some(ref out) = opts.output {
            match out.as_str() {
                "stdout" => {
                    if opts.timestamp {
                        tracing_subscriber::fmt()
                            .with_env_filter(filter)
                            .with_writer(std::io::stdout)
                            .init();
                    } else {
                        tracing_subscriber::fmt()
                            .with_env_filter(filter)
                            .with_writer(std::io::stdout)
                            .without_time()
                            .init();
                    }
                    return Ok(());
                }
                "stderr" => {}
                path => {
                    let file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .map_err(|e| anyhow!("log.output '{path}': {e}"))?;
                    let writer = Mutex::new(file);
                    if opts.timestamp {
                        tracing_subscriber::fmt()
                            .with_env_filter(filter)
                            .with_writer(writer)
                            .with_ansi(false)
                            .init();
                    } else {
                        tracing_subscriber::fmt()
                            .with_env_filter(filter)
                            .with_writer(writer)
                            .with_ansi(false)
                            .without_time()
                            .init();
                    }
                    return Ok(());
                }
            }
        }
    }

    if opts.timestamp {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .without_time()
            .init();
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("run");
    if cmd == "generate" {
        init_tracing(&LogOpts::default(), false)?;
        return singbox_native::generate::run(&args[2..]);
    }
    let mut config = "config.json".to_string();
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" => {
                config = args.get(i + 1).cloned().ok_or_else(|| anyhow!("-c needs path"))?;
                i += 2;
            }
            "-D" | "--directory" => {
                let d = args.get(i + 1).cloned().ok_or_else(|| anyhow!("-D needs dir"))?;
                std::env::set_current_dir(d)?;
                i += 2;
            }
            other => return Err(anyhow!("unknown argument: {other}")),
        }
    }

    // Peek config before initializing tracing so `log` options take effect.
    let peeked = if matches!(cmd, "run" | "check") {
        load(&config).ok()
    } else {
        None
    };
    let log_opts = parse_log_opts(peeked.as_ref());
    init_tracing(&log_opts, cmd == "run")?;

    match cmd {
        "version" | "--version" | "-v" => {
            println!("sing-box native {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "check" => {
            let cfg = match peeked {
                Some(c) => c,
                None => load(&config)?,
            };
            for line in check(&cfg)? {
                println!("{line}");
            }
            println!("configuration OK");
            Ok(())
        }
        "run" => {
            let cfg = match peeked {
                Some(c) => c,
                None => load(&config)?,
            };
            Engine::new(&cfg)?.run().await
        }
        other => Err(anyhow!("unknown command: {other} (run|check|version|generate)")),
    }
}

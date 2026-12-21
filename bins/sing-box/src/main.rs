mod cli;
mod rule_set_sync;
mod runner;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use concord_api::{Control, ControlOptions, EventBus, LogBridge};
use concord_engine::{Engine, EngineConfig};
use serde_json::json;
use singbox_config::{format_json, translate_and_validate};
use tokio::runtime::Builder;
use tracing_subscriber::layer::SubscriberExt;

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
#[allow(unsafe_code)]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: Option<&'static libc::c_char> = Some({
    // SAFETY: `CStr::as_ptr` returns a valid pointer to a `'static` NUL-terminated C string.
    unsafe { &*c"narenas:1,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false".as_ptr() }
});

fn main() -> ExitCode {
    #[cfg(unix)]
    concord_platform::unblock_control_signals();

    if concord_platform::is_setuid_elevated() {
        eprintln!(
            "[ERROR] security at $: sing-box refuses to run with elevated setuid/setgid privileges"
        );
        return ExitCode::FAILURE;
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    match cli::parse_args(&args) {
        Ok(cli::Command::Help(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(cli::Command::Version) => {
            print!("{}", cli::version_text());
            ExitCode::SUCCESS
        }
        Ok(cli::Command::Check(opts)) => run_check(opts),
        Ok(cli::Command::Format(opts)) => run_format(opts),
        Ok(cli::Command::Run(opts)) => block_on(|| async move {
            let control = build_control();
            runner::run(control, opts).await
        }),
        Err(msg) => {
            eprintln!("[ERROR] cli at $: {msg}\n\n{}", cli::MAIN_USAGE);
            ExitCode::FAILURE
        }
    }
}

fn run_check(opts: cli::CheckOptions) -> ExitCode {
    let base_dir = match std::path::absolute(&opts.directory) {
        Ok(d) => d,
        Err(err) => {
            emit_check_io_error(opts.json, &format!("{}: {err}", opts.directory.display()));
            return ExitCode::FAILURE;
        }
    };
    let config_path = cli::resolve_config_path(&opts.config, &base_dir);
    let text = match std::fs::read_to_string(&config_path) {
        Ok(t) => t,
        Err(err) => {
            emit_check_io_error(
                opts.json,
                &format!("failed to read {}: {err}", config_path.display()),
            );
            return ExitCode::FAILURE;
        }
    };

    match translate_and_validate(&text, &base_dir) {
        Ok(translated) => {
            // P1-R1: frontend security notices are non-silent. They never
            // change the exit code; text mode prints them to stderr and
            // JSON mode carries them in `warnings` (alias `notices`).
            if opts.json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "errors": [],
                        "warnings": translated.notices,
                        "notices": translated.notices,
                    })
                );
            } else {
                for notice in &translated.notices {
                    eprintln!("[NOTICE] {notice}");
                }
                eprintln!("OK");
            }
            ExitCode::SUCCESS
        }
        Err(errors) => {
            if opts.json {
                println!(
                    "{}",
                    json!({ "ok": false, "errors": errors, "warnings": [], "notices": [] })
                );
            } else {
                for err in errors {
                    eprintln!("{err}");
                }
            }
            ExitCode::FAILURE
        }
    }
}

fn emit_check_io_error(json_mode: bool, msg: &str) {
    if json_mode {
        println!(
            "{}",
            json!({
                "ok": false,
                "errors": [{
                    "path": "$",
                    "code": "invalid_value",
                    "message": msg,
                }],
                "warnings": [],
                "notices": []
            })
        );
    } else {
        eprintln!("[ERROR] io at $: {msg}");
    }
}

fn run_format(opts: cli::FormatOptions) -> ExitCode {
    let input = match std::fs::read_to_string(&opts.config) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "[ERROR] io at $: failed to read {}: {err}",
                opts.config.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let formatted = match format_json(&input) {
        Ok(s) => s,
        Err(diag) => {
            eprintln!("{diag}");
            return ExitCode::FAILURE;
        }
    };

    if opts.check {
        return if input == formatted {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    if opts.write {
        if let Err(err) = atomic_write(&opts.config, formatted.as_bytes()) {
            eprintln!(
                "[ERROR] io at $: failed to write {}: {err}",
                opts.config.display()
            );
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    print!("{formatted}");
    ExitCode::SUCCESS
}

fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|err| err.error)?;
    Ok(())
}

fn block_on<F: Future<Output = ExitCode>>(work: impl FnOnce() -> F) -> ExitCode {
    concord_platform::disable_thp();
    concord_platform::raise_fd_limit();
    let workers = concord_platform::available_cpus().map_or(1, |count| count.get());
    let mut builder = Builder::new_multi_thread();
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none() {
        builder.worker_threads(workers);
    }
    let runtime = match builder.enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("[ERROR] runtime at $: failed to start tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(work());
    runtime.shutdown_timeout(runner::EXIT_CLEANUP_TIMEOUT);
    code
}

fn build_control() -> Arc<Control> {
    let bus = EventBus::new();
    let bridge = LogBridge::new(bus.gate().clone(), bus.clone(), false);
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(bridge));

    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::new()),
    });
    Control::new(
        engine,
        bus,
        ControlOptions {
            privileged: is_privileged(),
            capabilities: Vec::new(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
            profile_controller: true,
        },
    )
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn is_privileged() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn is_privileged() -> bool {
    false
}

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_api::{Control, ControlService, Delivery, EventStream, Origin, Reload};
use concord_proto::ApiError;
use concord_proto::types::{CoreInitParams, Empty, LogEntry, LogLevel, LogWatchParams};
use futures_util::StreamExt;
use singbox_config::log::LogRuntimeConfig;
use singbox_config::{
    RemoteRuleSetSpec, TranslateMode, TranslatedConfig, translate_and_validate_with_mode,
};
use tokio_util::sync::CancellationToken;

use crate::cli::{RunOptions, resolve_config_path};
use crate::rule_set_sync::{
    DetourProxyEndpoint, prepare_runtime_yaml_with_detours, seed_remote_ruleset_placeholders,
    spawn_remote_ruleset_sync,
};

pub const EXIT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(3);

pub struct LogSink {
    disabled: bool,
    timestamp: bool,
    target: LogTarget,
}

enum LogTarget {
    Stderr,
    Stdout,
    File(std::fs::File),
}

impl LogSink {
    fn from_config(cfg: &LogRuntimeConfig, base_dir: &Path) -> Result<Self, String> {
        let target = match cfg.output.as_str() {
            "" | "stderr" => LogTarget::Stderr,
            "stdout" => LogTarget::Stdout,
            other => {
                let path = if Path::new(other).is_absolute() {
                    PathBuf::from(other)
                } else {
                    base_dir.join(other)
                };
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        format!("failed to create log directory {}: {err}", parent.display())
                    })?;
                }
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(|err| {
                        format!("failed to open log output {}: {err}", path.display())
                    })?;
                LogTarget::File(file)
            }
        };
        Ok(Self {
            disabled: cfg.disabled,
            timestamp: cfg.timestamp,
            target,
        })
    }

    fn write_line(&mut self, millis: i64, level: LogLevel, text: &str) {
        if self.disabled {
            return;
        }
        let line = format_log_line(millis, level, text, self.timestamp);
        match &mut self.target {
            LogTarget::Stderr => {
                eprintln!("{line}");
            }
            LogTarget::Stdout => {
                println!("{line}");
            }
            LogTarget::File(file) => {
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
        }
    }
}

fn load_and_translate(
    config_path: &Path,
    base_dir: &Path,
) -> Result<TranslatedConfig, Vec<String>> {
    let text = std::fs::read_to_string(config_path).map_err(|err| {
        vec![format!(
            "[ERROR] io at $: failed to read {}: {err}",
            config_path.display()
        )]
    })?;
    translate_and_validate_with_mode(&text, base_dir, TranslateMode::Run)
        .map_err(|diags| diags.into_iter().map(|d| d.to_string()).collect())
}

pub async fn run(control: Arc<Control>, options: RunOptions) -> ExitCode {
    let base_dir = match std::path::absolute(&options.directory) {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("[ERROR] io at $: {}: {err}", options.directory.display());
            return ExitCode::FAILURE;
        }
    };
    let config_path = resolve_config_path(&options.config, &base_dir);

    // Pre-validate before spawning controller or binding anything
    let initial = match load_and_translate(&config_path, &base_dir) {
        Ok(t) => t,
        Err(lines) => {
            for line in lines {
                eprintln!("{line}");
            }
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = std::fs::create_dir_all(&base_dir) {
        eprintln!(
            "[ERROR] io at $: failed to create directory {}: {err}",
            base_dir.display()
        );
        return ExitCode::FAILURE;
    }

    if let Err(err) = seed_remote_ruleset_placeholders(&base_dir, &initial.remote_rule_sets) {
        eprintln!("[ERROR] io at $.route.rule_set: {err}");
        return ExitCode::FAILURE;
    }

    let (initial_yaml, initial_detours) = match prepare_runtime_yaml_with_detours(&initial) {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("[ERROR] runtime at $.route.rule_set: {err}");
            return ExitCode::FAILURE;
        }
    };
    // P1-R1: surface frontend security notices at startup (stderr, like
    // `check`), before the engine starts; exit behaviour unchanged.
    for notice in &initial.notices {
        eprintln!("[NOTICE] {notice}");
    }
    let initial_remote_sets = initial.remote_rule_sets.clone();

    let sink = match LogSink::from_config(&initial.log, &base_dir) {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(err) => {
            eprintln!("[ERROR] log at $.log.output: {err}");
            return ExitCode::FAILURE;
        }
    };

    let controller_stop = CancellationToken::new();
    let controller = tokio::spawn(concord_controller::serve(
        Arc::clone(&control),
        controller_stop.clone(),
    ));

    let terminated = termination();
    tokio::pin!(terminated);
    let mut hangup = Hangup::new();

    let started = tokio::select! {
        biased;
        () = &mut terminated => None,
        () = hangup.recv() => Some(Err(vec!["[ERROR] signal at $: SIGHUP before startup completed".to_owned()])),
        res = start_engine(&control, &options, &base_dir, initial_yaml, Arc::clone(&sink)) => Some(res),
    };

    let code = match started {
        None => ExitCode::SUCCESS,
        Some(Ok(())) => {
            log_write(&sink, LogLevel::Info, "sing-box started");
            serve_loop(
                &control,
                &config_path,
                &base_dir,
                &sink,
                initial_remote_sets,
                initial_detours,
                terminated,
                hangup,
            )
            .await;
            ExitCode::SUCCESS
        }
        Some(Err(lines)) => {
            for line in lines {
                eprintln!("{line}");
            }
            ExitCode::FAILURE
        }
    };

    controller_stop.cancel();
    let _ = controller.await;
    shut_down(&control).await;
    code
}

async fn start_engine(
    control: &Arc<Control>,
    options: &RunOptions,
    base_dir: &Path,
    yaml: String,
    sink: Arc<Mutex<LogSink>>,
) -> Result<(), Vec<String>> {
    let logs = watch_logs(control)
        .await
        .map_err(|err| vec![format!("[ERROR] runtime at $: {err}")])?;
    tokio::spawn(print_logs(Arc::clone(control), logs, Arc::clone(&sink)));

    control
        .core_init(CoreInitParams {
            home: base_dir.to_string_lossy().into_owned(),
            sdk_int: None,
        })
        .await
        .map_err(|err| vec![format!("[ERROR] runtime at $: core_init failed: {err}")])?;

    control.set_cli_watchdog_options(concord_proto::types::Options {
        memory_watchdog: options.memory_watchdog,
        memory_limit: options.memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
        ..Default::default()
    });

    control
        .reload_profile_as(Origin::Host, Reload::Text(yaml))
        .await
        .map_err(|err| vec![format!("[ERROR] runtime at $: config apply failed: {err}")])?;

    control
        .engine_start(Empty {})
        .await
        .map_err(|err| vec![format!("[ERROR] runtime at $: engine_start failed: {err}")])?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_loop(
    control: &Arc<Control>,
    config_path: &Path,
    base_dir: &Path,
    sink: &Arc<Mutex<LogSink>>,
    initial_remote_sets: Vec<RemoteRuleSetSpec>,
    initial_detours: HashMap<String, DetourProxyEndpoint>,
    mut terminated: Pin<&mut impl Future<Output = ()>>,
    mut hangup: Hangup,
) {
    let mut sync_stop = CancellationToken::new();
    spawn_remote_ruleset_sync(
        Arc::clone(control),
        base_dir.to_path_buf(),
        initial_remote_sets,
        initial_detours,
        Arc::clone(sink),
        sync_stop.clone(),
    );

    loop {
        tokio::select! {
            () = &mut terminated => {
                sync_stop.cancel();
                return;
            }
            () = hangup.recv() => {}
        }

        let translated = match load_and_translate(config_path, base_dir) {
            Ok(t) => t,
            Err(lines) => {
                for line in lines {
                    log_write(sink, LogLevel::Error, &format!("reload rejected: {line}"));
                }
                continue;
            }
        };

        if let Err(err) = seed_remote_ruleset_placeholders(base_dir, &translated.remote_rule_sets) {
            log_write(
                sink,
                LogLevel::Error,
                &format!("reload rule_set cache error: {err}"),
            );
            continue;
        }

        let (reload_yaml, reload_detours) = match prepare_runtime_yaml_with_detours(&translated) {
            Ok(pair) => pair,
            Err(err) => {
                log_write(
                    sink,
                    LogLevel::Error,
                    &format!("reload rule_set detour error: {err}"),
                );
                continue;
            }
        };

        let new_sink = match LogSink::from_config(&translated.log, base_dir) {
            Ok(s) => Some(s),
            Err(err) => {
                log_write(
                    sink,
                    LogLevel::Error,
                    &format!("reload log sink error: {err}"),
                );
                None
            }
        };

        let reloaded = tokio::select! {
            () = &mut terminated => {
                sync_stop.cancel();
                return;
            }
            res = control.reload_profile_as(Origin::Host, Reload::Text(reload_yaml)) => res,
        };

        match reloaded {
            Ok(_) => {
                for notice in &translated.notices {
                    eprintln!("[NOTICE] {notice}");
                }
                if let Some(fresh) = new_sink
                    && let Ok(mut guard) = sink.lock()
                {
                    *guard = fresh;
                }
                sync_stop.cancel();
                sync_stop = CancellationToken::new();
                spawn_remote_ruleset_sync(
                    Arc::clone(control),
                    base_dir.to_path_buf(),
                    translated.remote_rule_sets,
                    reload_detours,
                    Arc::clone(sink),
                    sync_stop.clone(),
                );
                log_write(sink, LogLevel::Info, "reloaded configuration");
            }
            Err(err) => {
                log_write(
                    sink,
                    LogLevel::Error,
                    &format!("reload apply failed (keeping previous configuration): {err}"),
                );
            }
        }
    }
}

async fn watch_logs(control: &Control) -> Result<EventStream<LogEntry>, ApiError> {
    let sub = control
        .log_watch(LogWatchParams {
            level: Some(LogLevel::Debug),
            ..Default::default()
        })
        .await?;
    Ok(sub.events)
}

async fn print_logs(
    control: Arc<Control>,
    mut events: EventStream<LogEntry>,
    sink: Arc<Mutex<LogSink>>,
) {
    while let Some(delivery) = events.next().await {
        match delivery {
            Delivery::Event { data, .. } => {
                if let Ok(mut guard) = sink.lock() {
                    guard.write_line(data.time, data.level, &data.text);
                }
            }
            Delivery::Resync => match watch_logs(&control).await {
                Ok(fresh) => events = fresh,
                Err(_) => return,
            },
        }
    }
}

pub fn log_write(sink: &Arc<Mutex<LogSink>>, level: LogLevel, text: &str) {
    if let Ok(mut guard) = sink.lock() {
        guard.write_line(now_millis(), level, text);
    }
}

async fn shut_down(control: &Control) {
    if tokio::time::timeout(EXIT_CLEANUP_TIMEOUT, control.shutdown())
        .await
        .is_err()
    {
        eprintln!("[ERROR] shutdown at $: core cleanup did not finish within 3s");
    }
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn format_log_line(millis: i64, level: LogLevel, text: &str, with_timestamp: bool) -> String {
    let tag = match level {
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warning => "WARNING",
        LogLevel::Error | LogLevel::Silent => "ERROR",
    };
    if !with_timestamp {
        return format!("[{tag}] {text}");
    }
    let secs = millis.div_euclid(1000);
    let offset_secs = concord_platform::local_utc_offset(secs);
    let offset = time::UtcOffset::from_whole_seconds(offset_secs).unwrap_or(time::UtcOffset::UTC);
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} [{tag}] {text}",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    )
}

#[cfg(unix)]
async fn termination() {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut terminate) = signal(SignalKind::terminate()) else {
        std::future::pending::<()>().await;
        return;
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(not(unix))]
async fn termination() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(unix)]
struct Hangup(Option<tokio::signal::unix::Signal>);

#[cfg(unix)]
impl Hangup {
    fn new() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        Hangup(signal(SignalKind::hangup()).ok())
    }

    async fn recv(&mut self) {
        if let Some(signal) = &mut self.0
            && signal.recv().await.is_some()
        {
            return;
        }
        std::future::pending().await
    }
}

#[cfg(not(unix))]
struct Hangup;

#[cfg(not(unix))]
impl Hangup {
    fn new() -> Self {
        Hangup
    }

    async fn recv(&mut self) {
        std::future::pending().await
    }
}

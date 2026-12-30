//! Embedded pure-Rust Tor outbound (`type: "tor"`) backed by `arti-client`.
//!
//! Architecture & invariants (batch1 spec §0 & §3):
//! - TCP-only: `dial_udp` / `dial_udp_ctx` always return an explicit loud error
//!   (no silent drop, no fake session, no fallback to `direct`).
//! - Remote DNS & `.onion` protection: `Addr::Domain` (including `.onion`) is passed
//!   verbatim into `arti_client::TorAddr` without ever invoking local `DnsClient` or
//!   system `lookup_host`. When `dest` is `Addr::Socket` but `ctx.original_domain` is
//!   present, the original domain is restored so Tor exit / onion-service-client
//!   performs remote resolution.
//! - Single shared `TorClient` per `TorOutbound` instance with single-flight async
//!   bootstrap (`Uninitialized -> Bootstrapping -> Ready | Failed` with 5s failure
//!   cooldown and degraded-state rebootstrap).
//! - Fail-closed: `EgressConstraint::check_tunnel(&self.tag)` enforced on every dial;
//!   bootstrap or connection errors never fall back to `direct`.
//! - Upstream sing-box v1.14 four-field mapping:
//!   - `data_directory` -> `state_dir = <dir>/state`, `cache_dir = <dir>/cache`
//!     (mutually exclusive with explicit `state_dir` / `cache_dir`).
//!   - `executable_path`, `extra_args`, `torrc`: absent/null/empty accepted; any
//!     non-empty value or wrong JSON type loud-fails.

use crate::core::{
    b_strict, parse_go_duration, s_strict, wrap_timed, Addr, BoxStream, DialContext, Outbound,
    OutboundRef, UdpSession,
};
use anyhow::{anyhow, Result};
use arti_client::config::TorClientConfigBuilder;
use arti_client::{
    BootstrapBehavior, DangerouslyIntoTorAddr, IntoTorAddr, IsolationToken, StreamPrefs, TorAddr,
    TorClient, TorClientConfig,
};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
#[cfg(test)]
use std::future::Future;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tor_rtcompat::PreferredRuntime;

/// Minimum allowed `bootstrap_timeout` (5s).
pub const MIN_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum allowed `bootstrap_timeout` (600s).
pub const MAX_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(600);
/// Default `bootstrap_timeout` (120s).
pub const DEFAULT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(120);
/// Cooldown after a failed bootstrap before allowing a retry attempt.
pub const BOOTSTRAP_FAILURE_COOLDOWN: Duration = Duration::from_secs(5);
/// Minimum interval between successful bootstrap/rebootstrap transitions to prevent thrashing.
pub const REBOOTSTRAP_MIN_INTERVAL: Duration = Duration::from_secs(5);
/// Extra headroom added to `bootstrap_timeout` for `Outbound::dial_timeout()`.
const DIAL_TIMEOUT_HEADROOM: Duration = Duration::from_secs(30);
/// Minimum `Outbound::dial_timeout()` so short `bootstrap_timeout` (e.g. `5s`) still leaves
/// sufficient budget for initial v3 `.onion` HSDir + rendezvous circuit establishment.
const MIN_DIAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum cached entries for `per_domain` circuit isolation tokens.
const MAX_PER_DOMAIN_ISOLATION_ENTRIES: usize = 4096;

/// Allowed schema keys for `outbounds[type="tor"]`. Any other key loud-fails.
const ALLOWED_TOR_KEYS: &[&str] = &[
    "type",
    "tag",
    "data_directory",
    "state_dir",
    "cache_dir",
    "bootstrap_timeout",
    "circuit_isolation",
    "prewarm",
    "executable_path",
    "extra_args",
    "torrc",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CircuitIsolation {
    Shared,
    PerConnection,
    PerInbound,
    PerDomain,
}

impl CircuitIsolation {
    pub fn parse(raw: &str, ctx: &str) -> Result<Self> {
        match raw {
            "shared" => Ok(Self::Shared),
            "per_connection" => Ok(Self::PerConnection),
            "per_inbound" => Ok(Self::PerInbound),
            "per_domain" => Ok(Self::PerDomain),
            other => Err(anyhow!(
                "{ctx}: invalid circuit_isolation '{other}' (expected one of: shared, per_connection, per_inbound, per_domain)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::PerConnection => "per_connection",
            Self::PerInbound => "per_inbound",
            Self::PerDomain => "per_domain",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorConfig {
    pub tag: String,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub data_directory: Option<PathBuf>,
    pub bootstrap_timeout: Duration,
    pub circuit_isolation: CircuitIsolation,
    /// When `false` (default), `start()` stays `Uninitialized` with zero Tor client/RSS
    /// allocation and bootstrap triggers lazily on the first TCP dial.
    /// When `true`, `start()` schedules a non-blocking background prewarm bootstrap.
    pub prewarm: bool,
}

/// Returns true if `host` is a `.onion` hostname (case-insensitive, ignoring trailing dot).
pub fn is_onion_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.len() <= ".onion".len() {
        return false;
    }
    trimmed
        .get(trimmed.len() - ".onion".len()..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".onion"))
}

fn normalize_domain_key(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn check_non_empty_path(val: Option<&Value>, key: &str, ctx: &str) -> Result<Option<PathBuf>> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                return Err(anyhow!("{ctx}: {key} must not be empty"));
            }
            if s.contains('\0') {
                return Err(anyhow!("{ctx}: {key} must not contain NUL bytes"));
            }
            Ok(Some(PathBuf::from(s)))
        }
        Some(other) => Err(anyhow!("{ctx}: {key} must be a string, got {other}")),
    }
}

/// Validate the three unsupported upstream process-wrapper fields on `type: "tor"`:
/// `executable_path`, `extra_args`, and `torrc`.
/// Absent / `null` / Go zero-value (`""` / `[]` / `{}`) are accepted; any non-empty
/// value or wrong JSON type fails loudly.
pub(crate) fn validate_unsupported_tor_fields(v: &Value, ctx: &str) -> Result<()> {
    let Some(obj) = v.as_object() else {
        return Err(anyhow!("{ctx} must be a JSON object"));
    };

    match obj.get("executable_path") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if s.is_empty() => {}
        Some(Value::String(_)) => {
            return Err(anyhow!(
                "{ctx}: executable_path is unsupported (embedded pure-Rust arti-client does not spawn external tor binary)"
            ));
        }
        Some(other) => {
            return Err(anyhow!(
                "{ctx}: executable_path must be a string, got {other}"
            ));
        }
    }

    match obj.get("extra_args") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) if a.is_empty() => {}
        Some(Value::Array(_)) => {
            return Err(anyhow!(
                "{ctx}: extra_args is unsupported (arti-client does not accept tor CLI flags)"
            ));
        }
        Some(other) => {
            return Err(anyhow!("{ctx}: extra_args must be an array, got {other}"));
        }
    }

    match obj.get("torrc") {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) if m.is_empty() => {}
        Some(Value::Object(_)) => {
            return Err(anyhow!(
                "{ctx}: torrc is unsupported (arti-client does not parse torrc directives)"
            ));
        }
        Some(other) => {
            return Err(anyhow!("{ctx}: torrc must be a JSON object, got {other}"));
        }
    }

    Ok(())
}

/// Strict schema + semantic parser shared by `validate_config`, `check`, and `build_outbound`.
pub fn parse_tor_config(v: &Value) -> Result<TorConfig> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("tor outbound must be a JSON object"))?;
    let tag = match obj.get("tag") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        None | Some(Value::Null) | Some(Value::String(_)) => {
            return Err(anyhow!("tor outbound missing tag"));
        }
        Some(other) => return Err(anyhow!("tor outbound tag must be a string, got {other}")),
    };
    let ctx = format!("outbound '{tag}' (tor)");

    let kind = s_strict(v, "type", &ctx)?.unwrap_or("");
    if kind != "tor" {
        return Err(anyhow!("{ctx}: expected type 'tor', got '{kind}'"));
    }

    for k in obj.keys() {
        if !ALLOWED_TOR_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
    }

    validate_unsupported_tor_fields(v, &ctx)?;

    let data_directory = check_non_empty_path(obj.get("data_directory"), "data_directory", &ctx)?;
    let state_dir_raw = check_non_empty_path(obj.get("state_dir"), "state_dir", &ctx)?;
    let cache_dir_raw = check_non_empty_path(obj.get("cache_dir"), "cache_dir", &ctx)?;

    let (state_dir, cache_dir) = match (&data_directory, state_dir_raw, cache_dir_raw) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            return Err(anyhow!(
                "{ctx}: data_directory cannot be combined with state_dir or cache_dir"
            ));
        }
        (Some(base), None, None) => (base.join("state"), base.join("cache")),
        (None, Some(sdir), Some(cdir)) => (sdir, cdir),
        (None, Some(_), None) | (None, None, Some(_)) => {
            return Err(anyhow!(
                "{ctx}: state_dir and cache_dir must be configured together"
            ));
        }
        (None, None, None) => {
            return Err(anyhow!(
                "{ctx}: must configure data_directory (or both state_dir and cache_dir)"
            ));
        }
    };

    let bootstrap_timeout = match s_strict(v, "bootstrap_timeout", &ctx)? {
        None => DEFAULT_BOOTSTRAP_TIMEOUT,
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(anyhow!("{ctx}: bootstrap_timeout must not be empty"));
            }
            let d = parse_go_duration(raw)
                .map_err(|e| anyhow!("{ctx}: invalid bootstrap_timeout '{raw}': {e}"))?;
            if d < MIN_BOOTSTRAP_TIMEOUT || d > MAX_BOOTSTRAP_TIMEOUT {
                return Err(anyhow!(
                    "{ctx}: bootstrap_timeout '{raw}' out of allowed range (5s..=600s)"
                ));
            }
            d
        }
    };

    let circuit_isolation = match s_strict(v, "circuit_isolation", &ctx)? {
        None => CircuitIsolation::PerConnection,
        Some(raw) => CircuitIsolation::parse(raw, &ctx)?,
    };

    let prewarm = b_strict(v, "prewarm", &ctx)?;

    Ok(TorConfig {
        tag,
        state_dir,
        cache_dir,
        data_directory,
        bootstrap_timeout,
        circuit_isolation,
        prewarm,
    })
}

pub fn validate_tor_outbound(v: &Value, _ctx: &str) -> Result<()> {
    let _ = parse_tor_config(v)?;
    Ok(())
}

pub fn validate_outbound_semantics(v: &Value) -> Result<()> {
    let _ = parse_tor_config(v)?;
    Ok(())
}

/// Build the `arti_client::TorClientConfig` for a `TorConfig` with `.onion` addresses enabled.
pub(crate) fn build_tor_client_config(cfg: &TorConfig) -> Result<TorClientConfig> {
    let mut cfg_builder = TorClientConfigBuilder::from_directories(&cfg.state_dir, &cfg.cache_dir);
    cfg_builder.address_filter().allow_onion_addrs(true);
    cfg_builder
        .build()
        .map_err(|e| anyhow!("invalid arti TorClientConfig: {e}"))
}

/// Create `state_dir` / `cache_dir` (and `data_directory` if present) and enforce `0700`
/// permissions on Unix so `arti-client`'s `fs-mistrust` permission checks are satisfied.
/// Refuses symlinks and non-directory entries so `chmod 0700` can never follow a symlink.
pub(crate) fn ensure_tor_directories(cfg: &TorConfig) -> Result<()> {
    if let Some(ref base) = cfg.data_directory {
        create_dir_0700(base)?;
    }
    create_dir_0700(&cfg.state_dir)?;
    create_dir_0700(&cfg.cache_dir)?;
    Ok(())
}

fn check_not_symlink_or_non_dir(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "tor directory '{}' must not be a symlink",
                    path.display()
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(anyhow!(
                    "tor directory '{}' exists and is not a directory",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!(
            "failed to inspect tor directory '{}': {e}",
            path.display()
        )),
    }
}

fn create_dir_0700(path: &Path) -> Result<()> {
    check_not_symlink_or_non_dir(path)?;
    std::fs::create_dir_all(path)
        .map_err(|e| anyhow!("failed to create tor directory '{}': {e}", path.display()))?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| anyhow!("failed to inspect tor directory '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(anyhow!(
            "tor directory '{}' must not be a symlink",
            path.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(anyhow!(
            "tor directory '{}' exists and is not a directory",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Open with O_NOFOLLOW | O_DIRECTORY and apply fchmod on the verified fd
        // so chmod 0700 can never follow a symlink swapped in after metadata check.
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(path)
            .map_err(|e| {
                anyhow!(
                    "failed to open tor directory '{}' without following symlinks: {e}",
                    path.display()
                )
            })?;
        dir_file
            .set_permissions(std::fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                anyhow!(
                    "failed to chmod 0700 on tor directory '{}': {e}",
                    path.display()
                )
            })?;
    }
    Ok(())
}

/// Convert a target [`Addr`] + [`DialContext`] into an [`arti_client::TorAddr`] and
/// normalized isolation key without ever triggering local DNS resolution.
pub(crate) fn target_to_tor_addr(dest: &Addr, ctx: &DialContext) -> Result<(TorAddr, String)> {
    match dest {
        Addr::Domain(host, port) => {
            let trimmed = host.trim().trim_end_matches('.');
            let tor_addr = (trimmed, *port)
                .into_tor_addr()
                .map_err(|e| anyhow!("invalid tor destination '{host}:{port}': {e}"))?;
            Ok((tor_addr, normalize_domain_key(trimmed)))
        }
        Addr::Socket(sa) => {
            if let Some(orig) = ctx
                .original_domain
                .as_deref()
                .map(|s| s.trim().trim_end_matches('.'))
                .filter(|s| !s.is_empty())
            {
                let tor_addr = (orig, sa.port()).into_tor_addr().map_err(|e| {
                    anyhow!(
                        "invalid tor original_domain '{orig}:{}': {e}",
                        sa.port()
                    )
                })?;
                Ok((tor_addr, normalize_domain_key(orig)))
            } else {
                let tor_addr = (*sa)
                    .into_tor_addr_dangerously()
                    .map_err(|e| anyhow!("invalid tor socket destination '{sa}': {e}"))?;
                Ok((tor_addr, sa.ip().to_string()))
            }
        }
    }
}

/// Bounded map for `per_domain` circuit isolation tokens (FIFO eviction at capacity).
struct BoundedTokenMap {
    cap: usize,
    map: HashMap<String, IsolationToken>,
    order: VecDeque<String>,
}

impl BoundedTokenMap {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get_or_insert(&mut self, key: &str) -> IsolationToken {
        if let Some(&tok) = self.map.get(key) {
            return tok;
        }
        while self.map.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        let tok = IsolationToken::new();
        let owned = key.to_string();
        self.map.insert(owned.clone(), tok);
        self.order.push_back(owned);
        tok
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map.len()
    }
}

pub(crate) struct IsolationManager {
    mode: CircuitIsolation,
    shared_token: IsolationToken,
    per_inbound: Mutex<HashMap<String, IsolationToken>>,
    per_domain: Mutex<BoundedTokenMap>,
}

impl IsolationManager {
    pub(crate) fn new(mode: CircuitIsolation) -> Self {
        Self::with_domain_cap(mode, MAX_PER_DOMAIN_ISOLATION_ENTRIES)
    }

    pub(crate) fn with_domain_cap(mode: CircuitIsolation, domain_cap: usize) -> Self {
        Self {
            mode,
            shared_token: IsolationToken::new(),
            per_inbound: Mutex::new(HashMap::new()),
            per_domain: Mutex::new(BoundedTokenMap::new(domain_cap)),
        }
    }

    pub(crate) fn token_for(&self, inbound_tag: Option<&str>, domain_key: &str) -> IsolationToken {
        match self.mode {
            CircuitIsolation::Shared => self.shared_token,
            CircuitIsolation::PerConnection => IsolationToken::new(),
            CircuitIsolation::PerInbound => {
                let key = inbound_tag.unwrap_or("");
                let mut guard = self.per_inbound.lock().unwrap();
                *guard
                    .entry(key.to_string())
                    .or_insert_with(IsolationToken::new)
            }
            CircuitIsolation::PerDomain => {
                let key = normalize_domain_key(domain_key);
                let mut guard = self.per_domain.lock().unwrap();
                guard.get_or_insert(&key)
            }
        }
    }
}

/// Lifecycle states of [`TorOutbound`]'s embedded Tor client.
#[derive(Clone, Debug)]
pub enum TorLifecycleState {
    Uninitialized,
    Bootstrapping,
    Ready,
    Failed { message: String, failed_at: Instant },
}

#[cfg(test)]
type MockBootstrapFn =
    Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

struct InFlightGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
struct BootstrapInner {
    tag: String,
    cfg: TorConfig,
    client: Arc<RwLock<Option<Arc<TorClient<PreferredRuntime>>>>>,
    state_tx: watch::Sender<TorLifecycleState>,
    _state_rx: watch::Receiver<TorLifecycleState>,
    bootstrap_lock: Arc<AsyncMutex<()>>,
    in_flight: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    last_ready_at: Arc<Mutex<Option<Instant>>>,
    cooldown: Duration,
    rebootstrap_backoff: Duration,
    #[cfg(test)]
    mock_bootstrap: Option<MockBootstrapFn>,
    #[cfg(test)]
    mock_ready_for_traffic: Option<Arc<AtomicBool>>,
}

impl BootstrapInner {
    fn new(cfg: TorConfig) -> Self {
        let tag = cfg.tag.clone();
        let (state_tx, state_rx) = watch::channel(TorLifecycleState::Uninitialized);
        Self {
            tag,
            cfg,
            client: Arc::new(RwLock::new(None)),
            state_tx,
            _state_rx: state_rx,
            bootstrap_lock: Arc::new(AsyncMutex::new(())),
            in_flight: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU64::new(0)),
            last_ready_at: Arc::new(Mutex::new(None)),
            cooldown: BOOTSTRAP_FAILURE_COOLDOWN,
            rebootstrap_backoff: REBOOTSTRAP_MIN_INTERVAL,
            #[cfg(test)]
            mock_bootstrap: None,
            #[cfg(test)]
            mock_ready_for_traffic: None,
        }
    }

    fn current_state(&self) -> TorLifecycleState {
        self.state_tx.borrow().clone()
    }

    fn has_client(&self) -> bool {
        self.client.read().unwrap().is_some()
    }

    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn ready_client(&self) -> Option<(Arc<TorClient<PreferredRuntime>>, u64)> {
        if matches!(self.current_state(), TorLifecycleState::Ready) {
            let gen = self.current_generation();
            self.client.read().unwrap().clone().map(|c| (c, gen))
        } else {
            None
        }
    }

    fn client_is_ready_for_traffic(&self) -> bool {
        #[cfg(test)]
        if let Some(ref flag) = self.mock_ready_for_traffic {
            return flag.load(Ordering::Acquire);
        }
        self.client
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.bootstrap_status().ready_for_traffic())
    }

    /// Spawn a non-blocking single-flight bootstrap task if not already in flight or `Ready`.
    /// Returns `true` if a new background task was spawned, `false` if deduplicated / unneeded.
    fn trigger_bootstrap_background(&self) -> bool {
        if matches!(self.current_state(), TorLifecycleState::Ready) {
            return false;
        }
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let guard = InFlightGuard {
            flag: self.in_flight.clone(),
        };
        let inner = self.clone();
        tokio::spawn(async move {
            let _ = inner.run_bootstrap_singleflight(None, guard).await;
        });
        true
    }

    /// Spawn a non-blocking single-flight rebootstrap task for a degraded client observed at
    /// `observed_generation`. Deduplicates concurrent triggers via `in_flight` (preventing
    /// unbounded task pileup), suppresses stale triggers once `generation > observed_generation`,
    /// and enforces `rebootstrap_backoff` so `Ready` cannot thrash back to `Bootstrapping`.
    /// Returns `true` if a new background task was spawned, `false` if deduplicated / suppressed.
    fn trigger_rebootstrap_background(&self, observed_generation: u64) -> bool {
        if self.generation.load(Ordering::Acquire) > observed_generation {
            return false;
        }
        if let Some(last_ready) = *self.last_ready_at.lock().unwrap() {
            if last_ready.elapsed() < self.rebootstrap_backoff {
                return false;
            }
        }
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let guard = InFlightGuard {
            flag: self.in_flight.clone(),
        };
        let inner = self.clone();
        tokio::spawn(async move {
            let _ = inner
                .run_bootstrap_singleflight(Some(observed_generation), guard)
                .await;
        });
        true
    }

    async fn run_bootstrap_singleflight(
        &self,
        rebootstrap_from_gen: Option<u64>,
        in_flight_guard: InFlightGuard,
    ) -> Result<()> {
        let _guard = self.bootstrap_lock.lock().await;

        match self.current_state() {
            TorLifecycleState::Ready => match rebootstrap_from_gen {
                None => return Ok(()),
                Some(obs_gen) => {
                    if self.generation.load(Ordering::Acquire) > obs_gen {
                        return Ok(());
                    }
                    if let Some(last_ready) = *self.last_ready_at.lock().unwrap() {
                        if last_ready.elapsed() < self.rebootstrap_backoff {
                            return Ok(());
                        }
                    }
                    if self.client_is_ready_for_traffic() {
                        return Ok(());
                    }
                }
            },
            TorLifecycleState::Failed {
                ref message,
                failed_at,
            } if failed_at.elapsed() < self.cooldown => {
                return Err(anyhow!(
                    "tor outbound '{}' bootstrap failed (cooldown active): {message}",
                    self.tag
                ));
            }
            _ => {}
        }

        self.state_tx.send_replace(TorLifecycleState::Bootstrapping);
        tracing::info!(
            tag = %self.tag,
            state_dir = %self.cfg.state_dir.display(),
            cache_dir = %self.cfg.cache_dir.display(),
            timeout_secs = self.cfg.bootstrap_timeout.as_secs(),
            rebootstrap = rebootstrap_from_gen.is_some(),
            "starting embedded arti Tor bootstrap"
        );

        let started = Instant::now();
        // Enforce `bootstrap_timeout` across the ENTIRE bootstrap pipeline (directory setup,
        // `TorClient::create_unbootstrapped_async`, and `client.bootstrap()`) so pre-bootstrap
        // stalls can never hold `bootstrap_lock` or `in_flight` indefinitely.
        let res = match tokio::time::timeout(
            self.cfg.bootstrap_timeout,
            self.bootstrap_client_impl(),
        )
        .await
        {
            Ok(inner_res) => inner_res,
            Err(_) => Err(anyhow!(
                "tor bootstrap timed out after {}s",
                self.cfg.bootstrap_timeout.as_secs()
            )),
        };

        let result = match res {
            Ok(()) => {
                let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
                *self.last_ready_at.lock().unwrap() = Some(Instant::now());
                self.state_tx.send_replace(TorLifecycleState::Ready);
                tracing::info!(
                    tag = %self.tag,
                    generation = next_gen,
                    elapsed_ms = started.elapsed().as_millis(),
                    "embedded arti Tor client bootstrapped and ready"
                );
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                self.state_tx.send_replace(TorLifecycleState::Failed {
                    message: msg.clone(),
                    failed_at: Instant::now(),
                });
                tracing::warn!(
                    tag = %self.tag,
                    elapsed_ms = started.elapsed().as_millis(),
                    error = %msg,
                    "embedded arti Tor bootstrap failed"
                );
                Err(anyhow!("tor outbound '{}' bootstrap failed: {msg}", self.tag))
            }
        };

        // Release `in_flight` right after publishing the terminal state transition.
        drop(in_flight_guard);
        result
    }

    async fn bootstrap_client_impl(&self) -> Result<()> {
        #[cfg(test)]
        if let Some(ref hook) = self.mock_bootstrap {
            let cur_gen = self.generation.load(Ordering::Acquire);
            return hook(cur_gen).await;
        }

        let existing = self.client.read().unwrap().clone();
        let client = if let Some(c) = existing {
            c
        } else {
            let cfg_clone = self.cfg.clone();
            tokio::task::spawn_blocking(move || ensure_tor_directories(&cfg_clone))
                .await
                .map_err(|e| anyhow!("tor directory initialization task failed: {e}"))??;
            let tor_cfg = build_tor_client_config(&self.cfg)?;
            let created = TorClient::builder()
                .config(tor_cfg)
                .bootstrap_behavior(BootstrapBehavior::Manual)
                .create_unbootstrapped_async()
                .await
                .map_err(|e| anyhow!("failed to initialize arti TorClient: {e}"))?;
            *self.client.write().unwrap() = Some(created.clone());
            created
        };

        client.bootstrap().await.map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    async fn wait_until_ready(&self) -> Result<u64> {
        if matches!(self.current_state(), TorLifecycleState::Ready) {
            return Ok(self.current_generation());
        }

        let mut rx = self.state_tx.subscribe();
        match rx.borrow().clone() {
            TorLifecycleState::Ready => return Ok(self.current_generation()),
            TorLifecycleState::Uninitialized => {
                self.trigger_bootstrap_background();
            }
            TorLifecycleState::Bootstrapping => {}
            TorLifecycleState::Failed {
                message,
                failed_at,
            } => {
                if failed_at.elapsed() < self.cooldown {
                    return Err(anyhow!(
                        "tor outbound '{}' bootstrap failed (cooldown): {message}",
                        self.tag
                    ));
                }
                self.trigger_bootstrap_background();
            }
        }

        let deadline = tokio::time::Instant::now() + self.cfg.bootstrap_timeout;
        loop {
            match rx.borrow_and_update().clone() {
                TorLifecycleState::Ready => return Ok(self.current_generation()),
                TorLifecycleState::Failed {
                    message,
                    failed_at,
                } => {
                    if failed_at.elapsed() < self.cooldown {
                        return Err(anyhow!(
                            "tor outbound '{}' bootstrap failed: {message}",
                            self.tag
                        ));
                    }
                    // Cooldown has expired; ensure a single-flight retry is in flight.
                    self.trigger_bootstrap_background();
                }
                TorLifecycleState::Uninitialized => {
                    self.trigger_bootstrap_background();
                }
                TorLifecycleState::Bootstrapping => {}
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!(
                    "tor outbound '{}' timed out waiting for bootstrap ({}s)",
                    self.tag,
                    self.cfg.bootstrap_timeout.as_secs()
                ));
            }
            tokio::time::timeout(remaining, rx.changed())
                .await
                .map_err(|_| {
                    anyhow!(
                        "tor outbound '{}' timed out waiting for bootstrap ({}s)",
                        self.tag,
                        self.cfg.bootstrap_timeout.as_secs()
                    )
                })?
                .map_err(|_| anyhow!("tor outbound '{}' bootstrap channel closed", self.tag))?;
        }
    }

    async fn wait_for_ready_client(&self) -> Result<(Arc<TorClient<PreferredRuntime>>, u64)> {
        if let Some(pair) = self.ready_client() {
            return Ok(pair);
        }

        let gen = self.wait_until_ready().await?;
        let client = self.client.read().unwrap().clone().ok_or_else(|| {
            anyhow!(
                "tor outbound '{}' in Ready state without initialized client",
                self.tag
            )
        })?;
        Ok((client, gen))
    }
}

pub struct TorOutbound {
    cfg: TorConfig,
    isolation: IsolationManager,
    inner: BootstrapInner,
}

impl TorOutbound {
    pub fn from_config(cfg: TorConfig) -> Self {
        let isolation = IsolationManager::new(cfg.circuit_isolation);
        let inner = BootstrapInner::new(cfg.clone());
        Self {
            cfg,
            isolation,
            inner,
        }
    }

    pub fn config(&self) -> &TorConfig {
        &self.cfg
    }

    pub fn lifecycle_state(&self) -> TorLifecycleState {
        self.inner.current_state()
    }

    pub fn has_client(&self) -> bool {
        self.inner.has_client()
    }

    #[cfg(test)]
    pub(crate) fn isolation_token_for(
        &self,
        dest: &Addr,
        ctx: &DialContext,
    ) -> Result<IsolationToken> {
        let (_tor_addr, domain_key) = target_to_tor_addr(dest, ctx)?;
        Ok(self
            .isolation
            .token_for(ctx.inbound_tag.as_deref(), &domain_key))
    }
}

#[async_trait]
impl Outbound for TorOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> &str {
        "tor"
    }

    fn dial_timeout(&self) -> Option<Duration> {
        Some((self.cfg.bootstrap_timeout + DIAL_TIMEOUT_HEADROOM).max(MIN_DIAL_TIMEOUT))
    }

    fn check_summary(&self) -> Option<String> {
        Some(format!(
            "outbound {} (tor: state_dir={} cache_dir={} isolation={} timeout={}s prewarm={})",
            self.cfg.tag,
            self.cfg.state_dir.display(),
            self.cfg.cache_dir.display(),
            self.cfg.circuit_isolation.as_str(),
            self.cfg.bootstrap_timeout.as_secs(),
            self.cfg.prewarm,
        ))
    }

    async fn start(&self) -> Result<()> {
        // Lazy bootstrap by default: do NOT allocate/bootstrap `TorClient` on startup so
        // configuring `tor` without sending traffic adds zero arti/SQLite RSS overhead.
        // Only trigger background bootstrap on start when `prewarm: true` is explicitly set.
        if self.cfg.prewarm {
            let _ = self.inner.trigger_bootstrap_background();
        } else {
            tracing::info!(
                tag = %self.cfg.tag,
                "tor outbound configured in lazy bootstrap mode (prewarm=false); client initializes on first TCP dial"
            );
        }
        Ok(())
    }

    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        self.dial_tcp_ctx(dest, &DialContext::default()).await
    }

    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        ctx.constraint.check_tunnel(&self.cfg.tag)?;

        let (tor_addr, domain_key) = target_to_tor_addr(dest, ctx)?;
        let token = self
            .isolation
            .token_for(ctx.inbound_tag.as_deref(), &domain_key);
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(token);

        let (client, client_gen) = self.inner.wait_for_ready_client().await?;
        match client.connect_with_prefs(tor_addr, &prefs).await {
            Ok(stream) => Ok(Box::pin(stream)),
            Err(e) => {
                if !client.bootstrap_status().ready_for_traffic() {
                    tracing::warn!(
                        tag = %self.cfg.tag,
                        generation = client_gen,
                        error = %e,
                        "tor client degraded during connect; scheduling single-flight rebootstrap"
                    );
                    self.inner.trigger_rebootstrap_background(client_gen);
                }
                Err(anyhow!(
                    "tor outbound '{}' connect to {dest} failed (no fallback): {e}",
                    self.cfg.tag
                ))
            }
        }
    }

    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        self.dial_udp_ctx(dest, &DialContext::default()).await
    }

    async fn dial_udp_ctx(&self, dest: &Addr, _ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        Err(anyhow!(
            "tor outbound '{}' is TCP-only; UDP to {dest} is not supported (no fallback)",
            self.cfg.tag
        ))
    }
}

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    if s_strict(v, "type", "outbound")?.unwrap_or("") != "tor" {
        return Ok(None);
    }
    let cfg = parse_tor_config(v)?;
    Ok(Some(wrap_timed(Arc::new(TorOutbound::from_config(cfg)))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::EgressConstraint;
    use crate::engine::check;
    use serde_json::json;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn l0_tor_schema_four_upstream_fields_and_loud_fail() {
        // 1. Valid minimal config using `data_directory` + empty upstream zero-values
        let valid_data_dir = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/singbox-tor-test",
                "executable_path": "",
                "extra_args": [],
                "torrc": {}
            }]
        });
        let lines = check(&valid_data_dir).expect("valid tor data_directory config should pass");
        assert!(
            lines.iter().any(|l| l.contains("outbound tor-out (tor: state_dir=/tmp/singbox-tor-test/state cache_dir=/tmp/singbox-tor-test/cache isolation=per_connection timeout=120s prewarm=false)")),
            "unexpected check lines: {lines:?}"
        );

        // 2. Valid explicit `state_dir` + `cache_dir` + custom timeout & isolation
        let valid_split_dirs = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-split",
                "state_dir": "/tmp/tor-s",
                "cache_dir": "/tmp/tor-c",
                "bootstrap_timeout": "90s",
                "circuit_isolation": "per_domain"
            }]
        });
        let lines = check(&valid_split_dirs).expect("valid split state_dir+cache_dir should pass");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("state_dir=/tmp/tor-s cache_dir=/tmp/tor-c isolation=per_domain timeout=90s")),
            "unexpected check lines: {lines:?}"
        );

        // 3. Upstream unsupported non-empty fields MUST loud-fail
        let bad_exec = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "executable_path": "/usr/bin/tor"
            }]
        });
        let err = check(&bad_exec).unwrap_err().to_string();
        assert!(err.contains("executable_path is unsupported"), "{err}");

        let bad_exec_type = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "executable_path": 123
            }]
        });
        assert!(check(&bad_exec_type).is_err());

        let bad_args = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "extra_args": ["--SocksPort", "0"]
            }]
        });
        let err = check(&bad_args).unwrap_err().to_string();
        assert!(err.contains("extra_args is unsupported"), "{err}");

        let bad_args_type = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "extra_args": "--SocksPort"
            }]
        });
        assert!(check(&bad_args_type).is_err());

        let bad_torrc = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "torrc": {"ExitNodes": "{us}"}
            }]
        });
        let err = check(&bad_torrc).unwrap_err().to_string();
        assert!(err.contains("torrc is unsupported"), "{err}");

        let bad_torrc_type = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "torrc": "ExitNodes {us}"
            }]
        });
        assert!(check(&bad_torrc_type).is_err());

        // 4. Directory mutual-exclusion & required-pair checks
        let conflict_dir = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "state_dir": "/tmp/tor-state"
            }]
        });
        let err = check(&conflict_dir).unwrap_err().to_string();
        assert!(
            err.contains("data_directory cannot be combined with state_dir or cache_dir"),
            "{err}"
        );

        let missing_all_dirs = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out"
            }]
        });
        assert!(check(&missing_all_dirs).is_err());

        let only_state_dir = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "state_dir": "/tmp/tor-state"
            }]
        });
        assert!(check(&only_state_dir).is_err());

        let only_cache_dir = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "cache_dir": "/tmp/tor-cache"
            }]
        });
        assert!(check(&only_cache_dir).is_err());

        // 5. Disallowed / unknown fields (no exit policy, bridges, detour, etc. in batch1)
        for bad_key in [
            "exit_country",
            "exit_nodes",
            "exclude_nodes",
            "strict_nodes",
            "bridges",
            "use_bridges",
            "detour",
            "domain_strategy",
            "udp_over_tcp",
        ] {
            let mut ob = json!({
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor"
            });
            ob[bad_key] = json!("x");
            let err = check(&json!({"outbounds": [ob]})).unwrap_err().to_string();
            assert!(
                err.contains("unknown field") || err.contains("detour unsupported"),
                "key={bad_key} err={err}"
            );
        }

        // 6. Timeout bounds & invalid circuit_isolation
        for bad_timeout in ["4s", "601s", "-5s", "0s", "bogus", ""] {
            let cfg = json!({
                "outbounds": [{
                    "type": "tor",
                    "tag": "tor-out",
                    "data_directory": "/tmp/tor",
                    "bootstrap_timeout": bad_timeout
                }]
            });
            assert!(check(&cfg).is_err(), "timeout '{bad_timeout}' should fail");
        }
        let bad_iso = json!({
            "outbounds": [{
                "type": "tor",
                "tag": "tor-out",
                "data_directory": "/tmp/tor",
                "circuit_isolation": "per_user"
            }]
        });
        assert!(check(&bad_iso).is_err());

        // 7. `type: "tor"` rejected in `endpoints[]` and `inbounds[]`
        let in_endpoints = json!({
            "endpoints": [{
                "type": "tor",
                "tag": "tor-ep",
                "data_directory": "/tmp/tor"
            }]
        });
        assert!(check(&in_endpoints).is_err());

        let in_inbounds = json!({
            "inbounds": [{
                "type": "tor",
                "tag": "tor-in",
                "data_directory": "/tmp/tor"
            }]
        });
        assert!(check(&in_inbounds).is_err());
    }

    #[tokio::test]
    async fn tor_udp_loud_error_and_direct_only_constraint_rejected() {
        let cfg = parse_tor_config(&json!({
            "type": "tor",
            "tag": "tor-out",
            "data_directory": "/tmp/singbox-tor-udp-test",
            "bootstrap_timeout": "10s"
        }))
        .unwrap();
        let ob = TorOutbound::from_config(cfg);

        // dial_timeout respects max(60s, bootstrap_timeout + 30s) headroom
        assert_eq!(ob.dial_timeout(), Some(Duration::from_secs(60)));

        // UDP must loud-fail immediately without bootstrapping or falling back
        let dest = Addr::Domain("dns.google".into(), 53);
        let err = ob
            .dial_udp_ctx(&dest, &DialContext::default())
            .await
            .err()
            .expect("UDP to tor must fail")
            .to_string();
        assert!(err.contains("TCP-only"), "{err}");
        assert!(err.contains("not supported"), "{err}");
        assert!(
            matches!(ob.lifecycle_state(), TorLifecycleState::Uninitialized),
            "UDP rejection must not trigger bootstrap"
        );

        // DirectOnly egress constraint must fail closed immediately
        let direct_ctx = DialContext {
            constraint: EgressConstraint::DirectOnly {
                tag: "direct".into(),
            },
            inbound_tag: Some("socks-in".into()),
            original_domain: Some("example.com".into()),
            is_bootstrap: false,
        };
        let err = ob
            .dial_tcp_ctx(&Addr::Domain("example.com".into(), 443), &direct_ctx)
            .await
            .err()
            .expect("DirectOnly constraint must fail on tor outbound")
            .to_string();
        assert!(err.contains("egress constraint violation"), "{err}");
        assert!(matches!(
            ob.lifecycle_state(),
            TorLifecycleState::Uninitialized
        ));
    }

    #[test]
    fn tor_target_addr_preserves_onion_and_restores_original_domain() {
        assert!(is_onion_host(
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
        ));
        assert!(is_onion_host("EXAMPLE.ONION."));
        assert!(!is_onion_host(".onion"));
        assert!(!is_onion_host("onion"));
        assert!(!is_onion_host("example.onion.com"));

        // Direct Domain (.onion) builds TorAddr with zero local DNS
        let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        let (addr, key) = target_to_tor_addr(
            &Addr::Domain(onion.into(), 80),
            &DialContext::default(),
        )
        .expect(".onion domain should convert to TorAddr");
        assert_eq!(key, onion);
        assert_eq!(addr, (onion, 80).into_tor_addr().unwrap());

        // Addr::Socket with original_domain restores domain so Tor resolves remotely
        let sa: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let ctx = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "tor-out".into(),
            },
            inbound_tag: Some("mixed-in".into()),
            original_domain: Some("Check.TorProject.Org.".into()),
            is_bootstrap: false,
        };
        let (addr, key) = target_to_tor_addr(&Addr::Socket(sa), &ctx).unwrap();
        assert_eq!(key, "check.torproject.org");
        assert_eq!(addr, ("Check.TorProject.Org", 443).into_tor_addr().unwrap());

        // Addr::Socket without original_domain uses socket address directly
        let (addr, key) = target_to_tor_addr(&Addr::Socket(sa), &DialContext::default()).unwrap();
        assert_eq!(key, "93.184.216.34");
        assert_eq!(addr, sa.into_tor_addr_dangerously().unwrap());
    }

    #[test]
    fn tor_circuit_isolation_modes_and_per_domain_cap() {
        // shared: always same token
        let shared = IsolationManager::new(CircuitIsolation::Shared);
        assert_eq!(
            shared.token_for(Some("in-a"), "a.example"),
            shared.token_for(Some("in-b"), "b.example")
        );

        // per_connection: always distinct tokens
        let per_conn = IsolationManager::new(CircuitIsolation::PerConnection);
        assert_ne!(
            per_conn.token_for(Some("in-a"), "a.example"),
            per_conn.token_for(Some("in-a"), "a.example")
        );

        // per_inbound: stable per inbound tag, distinct across inbounds
        let per_in = IsolationManager::new(CircuitIsolation::PerInbound);
        let t_a1 = per_in.token_for(Some("socks-1"), "a.example");
        let t_a2 = per_in.token_for(Some("socks-1"), "b.example");
        let t_b1 = per_in.token_for(Some("socks-2"), "a.example");
        assert_eq!(t_a1, t_a2);
        assert_ne!(t_a1, t_b1);

        // per_domain: normalized & bounded at cap
        let per_dom = IsolationManager::with_domain_cap(CircuitIsolation::PerDomain, 2);
        let d1 = per_dom.token_for(Some("in-1"), "Example.COM.");
        let d1_again = per_dom.token_for(Some("in-2"), "example.com");
        let d2 = per_dom.token_for(Some("in-1"), "other.org");
        assert_eq!(d1, d1_again);
        assert_ne!(d1, d2);
        // Inserting 3rd evicts oldest (example.com) so len stays <= 2
        let _d3 = per_dom.token_for(Some("in-1"), "third.net");
        assert_eq!(per_dom.per_domain.lock().unwrap().len(), 2);
        let d1_recreated = per_dom.token_for(Some("in-1"), "example.com");
        assert_ne!(d1, d1_recreated);
    }

    #[tokio::test]
    async fn route_resolve_skips_onion_domains_without_local_dns_query() {
        // Bind a local UDP socket as a canary DNS server; if ANY DNS packet arrives for
        // a .onion domain during `route_decision` with `action: "resolve"`, fail the test!
        let canary = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let canary_addr = canary.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let bg = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if canary.recv_from(&mut buf).await.is_ok() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let cfg = json!({
            "dns": {
                "servers": [{
                    "type": "udp",
                    "tag": "canary",
                    "server": "127.0.0.1",
                    "server_port": canary_addr.port()
                }],
                "final": "canary"
            },
            "outbounds": [
                {"type": "tor", "tag": "tor-out", "data_directory": "/tmp/singbox-tor-onion-route"}
            ],
            "route": {
                "rules": [
                    {"action": "resolve", "server": "canary"},
                    {"domain_suffix": [".onion"], "outbound": "tor-out"}
                ],
                "final": "tor-out"
            }
        });

        let eng = crate::engine::Engine::new(&cfg).expect("engine should build");
        let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        let decision = eng
            .router
            .route_decision(
                "mixed-in",
                &Addr::Domain(onion.into(), 80),
                &crate::route::RouteContext::default(),
            )
            .await
            .expect("route_decision for .onion should succeed without local DNS");

        match decision {
            crate::route::RouteDecision::Outbound {
                outbound,
                dest,
                dial_ctx,
            } => {
                assert_eq!(outbound.tag(), "tor-out");
                assert_eq!(outbound.kind(), "tor");
                assert_eq!(dest, Addr::Domain(onion.into(), 80));
                assert_eq!(
                    dial_ctx.constraint,
                    EgressConstraint::TunnelOnly {
                        tag: "tor-out".into()
                    }
                );
                assert_eq!(dial_ctx.original_domain.as_deref(), Some(onion));
            }
            other => panic!("expected Outbound decision, got {other:?}"),
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        bg.abort();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            ".onion domain must NEVER trigger local DNS query"
        );
    }

    #[tokio::test]
    async fn bootstrap_state_machine_failure_cooldown_enforced() {
        let dir = std::env::temp_dir().join(format!(
            "singbox-tor-cooldown-{}",
            std::process::id()
        ));
        let cfg = TorConfig {
            tag: "tor-sm".into(),
            state_dir: dir.join("state"),
            cache_dir: dir.join("cache"),
            data_directory: Some(dir.clone()),
            bootstrap_timeout: Duration::from_secs(10),
            circuit_isolation: CircuitIsolation::PerConnection,
            prewarm: false,
        };
        let ob = TorOutbound::from_config(cfg);
        assert!(matches!(
            ob.lifecycle_state(),
            TorLifecycleState::Uninitialized
        ));

        // Simulate a recent bootstrap failure and verify immediate fail-closed during cooldown
        ob.inner.state_tx.send_replace(TorLifecycleState::Failed {
            message: "simulated guard unreachable".into(),
            failed_at: Instant::now(),
        });
        let t0 = Instant::now();
        let err = ob
            .dial_tcp_ctx(
                &Addr::Domain("check.torproject.org".into(), 443),
                &DialContext::default(),
            )
            .await
            .err()
            .expect("must fail closed during bootstrap cooldown")
            .to_string();
        assert!(err.contains("cooldown"), "{err}");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "cooldown rejection must return immediately"
        );

        // Verify directory creation sets 0700 on Unix
        ensure_tor_directories(ob.config()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let s_mode = std::fs::metadata(&ob.config().state_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let c_mode = std::fs::metadata(&ob.config().cache_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(s_mode, 0o700);
            assert_eq!(c_mode, 0o700);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

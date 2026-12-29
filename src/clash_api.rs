//! Minimal Clash-compatible REST HTTP/1.1 API (`experimental.clash_api`).
//!
//! Implemented endpoints:
//! - `GET /` — hello JSON
//! - `GET /version` — `{"version": ..., "premium": true}`
//! - `GET /configs` — inbound ports (`port`, `socks-port`, `redir-port`, `tproxy-port`, `mixed-port`),
//!   `allow-lan`, `bind-address`, live `mode`, `log-level`, `ipv6`
//! - `PATCH /configs` — validates and updates live `mode` (`rule` | `global` | `direct`), shared
//!   with `Router` so mode changes actively affect routing decisions
//! - `GET /proxies` & `GET /proxies/{name}` — live registry view (`all`/`now` read from real
//!   `selector`/`urltest` accessors; `now` omitted when inaccessible, never fabricated)
//! - `PUT /proxies/{name}` — switches active outbound on `selector` groups (400 for non-selectors)
//! - `GET /rules` — rules reflected from `route.rules` (or `[]`)
//! - `GET /group`, `GET|PUT /group/{name}` — selector/urltest groups
//! - `GET /proxies/{name}/delay`, `GET /group/{name}/delay` — real HTTP
//!   probe through the outbound (dial + optional TLS + HTTP GET, status
//!   line read); never a TCP-only number reported as HTTP delay
//! - `GET /providers/proxies`, `GET /providers/rules` — empty (no provider
//!   concept in this kernel's config model; truthful empty, not faked data)
//! - `GET /dns/query?name=&type=` — real DNS exchange via the router's
//!   DNS client
//! - `GET /ui/*` — static `external_ui` directory (traversal-guarded,
//!   served without auth like mihomo; download is not implemented and
//!   `external_ui_download_url` is rejected at config time)
//! - `OPTIONS *` — CORS preflight honoring `access_control_allow_origin` and
//!   `access_control_allow_private_network`
//!
//! Cache file (`experimental.cache_file`, incl. legacy `clash_api`
//! store_*/cache_file/cache_id migration via `crate::compat`): atomic
//! JSON store namespaced by `cache_id`, persisting mode, selector choices
//! and FakeIP mappings. Corrupt files are moved aside, never silently
//! discarded. On-disk format is this kernel's JSON, not upstream bbolt.
//!
//! Explicitly unimplemented (`501 Not Implemented` JSON, never fake success):
//! - `PUT /configs` — config reload not implemented (API-01; was unconditional 204)
//! - `GET /connections` — live connection tracking not implemented
//! - `GET /traffic`, `GET /logs`, `GET /memory` — WebSocket streaming not
//!   implemented (API-04; 501 also when `Upgrade: websocket` is sent, no
//!   write-only socket pretending to be a stream)

use crate::compat::ClashApiConfig as CompatClashConfig;
use crate::core::{arr, is_valid_bare_host, kind_of, s, u, Addr, Registry};
use crate::route::Router;
use anyhow::{anyhow, Result};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Cache store
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
pub struct CacheNamespace {
    pub mode: Option<String>,
    pub selected: HashMap<String, String>,
    pub fakeip: HashMap<String, String>,
}

pub struct CacheStore {
    path: PathBuf,
    cache_id: String,
    inner: Mutex<HashMap<String, CacheNamespace>>,
    /// Serializes flush(): concurrent flushes sharing one .tmp path
    /// would otherwise interleave writes / rename a torn file.
    flush_lock: Mutex<()>,
}

impl CacheStore {
    pub fn open(path: &str, cache_id: &str) -> Result<Arc<Self>> {
        let p = PathBuf::from(path);
        let mut namespaces: HashMap<String, CacheNamespace> = HashMap::new();
        if p.exists() {
            match std::fs::read(&p) {
                Ok(raw) if !raw.is_empty() => match parse_cache(&raw) {
                    Ok(ns) => namespaces = ns,
                    Err(e) => {
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let aside = format!("{}.corrupt-{ts}", p.display());
                        let _ = std::fs::rename(&p, &aside);
                        tracing::warn!(
                            "cache_file {} corrupt ({e}); moved to {aside}, starting empty",
                            p.display()
                        );
                    }
                },
                Ok(_) => {}
                Err(e) => return Err(anyhow!("cache_file {} unreadable: {e}", p.display())),
            }
        }
        Ok(Arc::new(Self {
            path: p,
            cache_id: cache_id.to_string(),
            inner: Mutex::new(namespaces),
            flush_lock: Mutex::new(()),
        }))
    }

    pub fn namespace(&self) -> CacheNamespace {
        self.inner
            .lock()
            .unwrap()
            .get(&self.cache_id)
            .cloned()
            .unwrap_or_default()
    }

    fn update<F: FnOnce(&mut CacheNamespace)>(&self, f: F) -> Result<()> {
        {
            let mut g = self.inner.lock().unwrap();
            f(g.entry(self.cache_id.clone()).or_default());
        }
        self.flush()
    }

    pub fn set_mode(&self, mode: &str) -> Result<()> {
        self.update(|ns| ns.mode = Some(mode.to_string()))
    }
    pub fn set_selected(&self, selector: &str, member: &str) -> Result<()> {
        self.update(|ns| {
            ns.selected.insert(selector.to_string(), member.to_string());
        })
    }
    pub fn set_fakeip(&self, map: HashMap<String, String>) -> Result<()> {
        self.update(|ns| ns.fakeip = map)
    }

    /// Atomic write: serialize all namespaces to `<path>.tmp`, fsync,
    /// rename over `<path>`.
    pub fn flush(&self) -> Result<()> {
        let _flush_guard = self.flush_lock.lock().unwrap();
        let data = {
            let g = self.inner.lock().unwrap();
            let mut root = Map::new();
            root.insert("version".into(), json!(1));
            let mut nss = Map::new();
            for (id, ns) in g.iter() {
                nss.insert(
                    id.clone(),
                    json!({
                        "mode": ns.mode,
                        "selected": ns.selected,
                        "fakeip": ns.fakeip,
                    }),
                );
            }
            root.insert("namespaces".into(), Value::Object(nss));
            serde_json::to_vec(&Value::Object(root))?
        };
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp = format!("{}.tmp", self.path.display());
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

fn parse_cache(raw: &[u8]) -> Result<HashMap<String, CacheNamespace>> {
    let v: Value = serde_json::from_slice(raw)?;
    let mut out = HashMap::new();
    if let Some(nss) = v.get("namespaces").and_then(|x| x.as_object()) {
        for (id, ns) in nss {
            let mut entry = CacheNamespace {
                mode: ns
                    .get("mode")
                    .and_then(|x| x.as_str())
                    .map(|x| x.to_string()),
                ..Default::default()
            };
            for (field, target) in [
                ("selected", &mut entry.selected),
                ("fakeip", &mut entry.fakeip),
            ] {
                if let Some(m) = ns.get(field).and_then(|x| x.as_object()) {
                    for (k, val) in m {
                        if let Some(val) = val.as_str() {
                            target.insert(k.clone(), val.to_string());
                        }
                    }
                }
            }
            out.insert(id.clone(), entry);
        }
    }
    Ok(out)
}

pub const CLASH_API_KEYS: &[&str] = &[
    "external_controller",
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
    "external_ui_http_client",
    "secret",
    "default_mode",
    "access_control_allow_origin",
    "access_control_allow_private_network",
    "store_mode",
    "store_selected",
    "store_fakeip",
    "cache_file",
    "cache_id",
];

#[derive(Clone, Debug)]
pub struct ClashApiConfig {
    pub external_controller: Option<String>,
    pub secret: Option<String>,
    pub default_mode: String,
    pub allow_origin: Vec<String>,
    pub allow_private_network: bool,
}

fn is_non_default(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u != 0
            } else if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(f) = n.as_f64() {
                f != 0.0
            } else {
                true
            }
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn normalize_mode(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "rule" => Some("rule"),
        "global" => Some("global"),
        "direct" => Some("direct"),
        _ => None,
    }
}

fn normalize_controller_addr(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let normalized = if let Some(port_part) = trimmed.strip_prefix(':') {
        format!("0.0.0.0:{port_part}")
    } else {
        trimmed.to_string()
    };
    if normalized.parse::<SocketAddr>().is_ok() {
        return Ok(normalized);
    }
    // Also permit host:port (e.g. localhost:9090) with a valid numeric u16 port.
    let (host, port_s) = normalized.rsplit_once(':').ok_or_else(|| {
        anyhow!("experimental.clash_api.external_controller: invalid address '{raw}'")
    })?;
    // Unbracketed IPv6 (`::1:9090`) leaves a bare-IPv6 host part
    // after the port split; only `[v6]:port` (SocketAddr above)
    // or domain/IPv4 `host:port` is a controller address.
    if !is_valid_bare_host(host) || host.contains(':') {
        return Err(anyhow!(
            "experimental.clash_api.external_controller: invalid host in '{raw}'"
        ));
    }
    let _port: u16 = port_s.parse().map_err(|_| {
        anyhow!("experimental.clash_api.external_controller: invalid port in '{raw}'")
    })?;
    Ok(normalized)
}

/// Strictly validate `experimental.clash_api` and parse its runtime configuration.
pub fn parse_and_validate(v: &Value) -> Result<ClashApiConfig> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("experimental.clash_api must be a JSON object"))?;

    for (k, val) in obj {
        let ks = k.as_str();
        if !CLASH_API_KEYS.contains(&ks) {
            return Err(anyhow!("experimental.clash_api: unknown field '{k}'"));
        }
        // Declared-type check first: default-like wrong-typed values
        // (external_ui_download_url: false, store_mode: 0) must not
        // slip past the gates below as "unset".
        let ty = match ks {
            "access_control_allow_private_network"
            | "store_mode"
            | "store_selected"
            | "store_fakeip" => crate::validate::FieldType::Bool,
            "access_control_allow_origin" => crate::validate::FieldType::StrOrList,
            "external_ui_http_client" => crate::validate::FieldType::StrOrObject,
            _ => crate::validate::FieldType::Str,
        };
        crate::validate::check_field_type("experimental.clash_api", ks, val, ty)?;
        // external_ui static serving and cache persistence are wired;
        // only UI auto-download remains unimplemented (loud, not faked).
        if matches!(
            ks,
            "external_ui_download_url" | "external_ui_download_detour" | "external_ui_http_client"
        ) && is_non_default(val)
        {
            return Err(anyhow!(
                "experimental.clash_api.{k} is not implemented in this kernel (UI auto-download; pre-populate external_ui directory)"
            ));
        }
    }

    let external_controller = match obj.get("external_controller") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(normalize_controller_addr(s)?),
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.external_controller must be a string"
            ))
        }
    };

    let secret = match obj.get("secret") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(anyhow!("experimental.clash_api.secret must be a string")),
    };

    let default_mode = match obj.get("default_mode") {
        None | Some(Value::Null) => "rule".to_string(),
        Some(Value::String(s)) if s.trim().is_empty() => "rule".to_string(),
        Some(Value::String(s)) => normalize_mode(s)
            .ok_or_else(|| {
                anyhow!(
                    "experimental.clash_api.default_mode: invalid mode '{s}' (expected rule|global|direct)"
                )
            })?
            .to_string(),
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.default_mode must be a string"
            ))
        }
    };

    let allow_origin = match obj.get("access_control_allow_origin") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => {
            if s.is_empty() {
                Vec::new()
            } else {
                vec![s.clone()]
            }
        }
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    anyhow!(
                        "experimental.clash_api.access_control_allow_origin entries must be strings"
                    )
                })?;
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
            out
        }
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.access_control_allow_origin must be a string or array of strings"
            ))
        }
    };

    let allow_private_network = match obj.get("access_control_allow_private_network") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(anyhow!(
                "experimental.clash_api.access_control_allow_private_network must be a boolean"
            ))
        }
    };

    Ok(ClashApiConfig {
        external_controller,
        secret,
        default_mode,
        allow_origin,
        allow_private_network,
    })
}

#[derive(Clone, Debug)]
struct ConfigSnapshot {
    port: u64,
    socks_port: u64,
    redir_port: u64,
    tproxy_port: u64,
    mixed_port: u64,
    allow_lan: bool,
    bind_address: String,
    log_level: String,
    ipv6: bool,
}

impl ConfigSnapshot {
    fn from_config(cfg: &Value) -> Self {
        let mut snap = Self {
            port: 0,
            socks_port: 0,
            redir_port: 0,
            tproxy_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind_address: "*".to_string(),
            log_level: cfg
                .get("log")
                .and_then(|l| l.get("level"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("info")
                .to_string(),
            ipv6: false,
        };
        for inb in arr(cfg, "inbounds") {
            let lp = u(inb, "listen_port").unwrap_or(0);
            match kind_of(inb).as_str() {
                "http" if snap.port == 0 => snap.port = lp,
                "socks" if snap.socks_port == 0 => snap.socks_port = lp,
                "redirect" if snap.redir_port == 0 => snap.redir_port = lp,
                "tproxy" if snap.tproxy_port == 0 => snap.tproxy_port = lp,
                "mixed" if snap.mixed_port == 0 => snap.mixed_port = lp,
                _ => {}
            }
            if let Some(listen) = s(inb, "listen") {
                if listen == "0.0.0.0" || listen == "::" {
                    snap.allow_lan = true;
                }
                if listen.contains(':') {
                    snap.ipv6 = true;
                }
            }
        }
        snap
    }
}

pub(crate) fn has_direct_outbound(reg: &Registry) -> bool {
    if reg.outbounds.contains_key("direct") {
        return true;
    }
    reg.order.iter().any(|tag| {
        reg.outbounds
            .get(tag)
            .is_some_and(|ob| ob.kind() == "direct")
    })
}

pub struct ClashApi {
    cfg: ClashApiConfig,
    /// Typed experimental config (cache_file/external_ui/store_*) from compat.
    compat: CompatClashConfig,
    store: Option<Arc<CacheStore>>,
    router: Option<Arc<Router>>,
    registry: Registry,
    mode: Arc<RwLock<String>>,
    snapshot: ConfigSnapshot,
    rules: Vec<Value>,
    final_outbound: String,
}

impl ClashApi {
    /// Build a `ClashApi` instance if `experimental.clash_api` is present in `cfg`.
    /// Validates all `clash_api` fields eagerly even when `external_controller` is omitted.
    pub fn from_config(cfg: &Value, registry: Registry) -> Result<Option<Arc<Self>>> {
        let mode = Arc::new(RwLock::new("rule".to_string()));
        Self::from_config_with_mode(cfg, registry, mode)
    }

    /// Build a `ClashApi` instance sharing `mode` with `Router` so `PATCH /configs`
    /// mode updates immediately affect live routing decisions.
    pub fn from_config_with_mode(
        cfg: &Value,
        registry: Registry,
        mode: Arc<RwLock<String>>,
    ) -> Result<Option<Arc<Self>>> {
        Self::build(cfg, registry, mode, None)
    }

    /// Engine entry point: also wires the router (DNS query endpoint,
    /// FakeIP cache restore/persistence).
    pub fn from_config_with_router(
        cfg: &Value,
        registry: Registry,
        router: Arc<Router>,
    ) -> Result<Option<Arc<Self>>> {
        let mode = router.clash_mode();
        Self::build(cfg, registry, mode, Some(router))
    }

    fn build(
        cfg: &Value,
        registry: Registry,
        mode: Arc<RwLock<String>>,
        router: Option<Arc<Router>>,
    ) -> Result<Option<Arc<Self>>> {
        // Typed experimental AST: clash_api + cache_file + legacy migration.
        // Present when either section exists (cache-only mode included).
        let Some(compat) = crate::compat::parse_experimental(cfg)? else {
            return Ok(None);
        };
        let parsed = match cfg
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .filter(|v| !v.is_null())
        {
            Some(raw) => parse_and_validate(raw)?,
            None => ClashApiConfig {
                external_controller: None,
                secret: None,
                default_mode: "rule".to_string(),
                allow_origin: Vec::new(),
                allow_private_network: false,
            },
        };
        let store = if compat.cache.enabled {
            Some(CacheStore::open(
                &compat.cache.path,
                &compat.cache.cache_id,
            )?)
        } else {
            None
        };
        // Restore persisted state (mode/selector/fakeip); mismatches warn,
        // never fatal and never silent.
        let mut initial_mode = parsed.default_mode.clone();
        if let Some(store) = &store {
            let ns = store.namespace();
            if compat.store_mode {
                if let Some(m) = ns.mode.as_deref().and_then(normalize_mode) {
                    initial_mode = m.to_string();
                } else if let Some(m) = &ns.mode {
                    tracing::warn!("cache_file: stored mode '{m}' invalid, using default");
                }
            }
            if compat.store_selected {
                for (sel, member) in &ns.selected {
                    let restored = registry
                        .outbounds
                        .get(sel)
                        .and_then(|ob| ob.group_select(member));
                    match restored {
                        Some(Ok(())) => {}
                        Some(Err(e)) => {
                            tracing::warn!("cache_file: restore selector {sel}={member}: {e}")
                        }
                        None => tracing::warn!(
                            "cache_file: restore selector {sel}={member}: not a selector"
                        ),
                    }
                }
            }
            if compat.cache.store_fakeip && !ns.fakeip.is_empty() {
                match &router {
                    Some(r) => {
                        if r.dns_client().restore_fakeip(&ns.fakeip) == 0 {
                            tracing::warn!(
                                "cache_file: stored fakeip mappings did not match any fakeip pool"
                            );
                        }
                    }
                    None => tracing::warn!(
                        "cache_file: store_fakeip set but no router wired; mappings not restored"
                    ),
                }
            }
        }
        *mode.write().unwrap() = initial_mode;
        let snapshot = ConfigSnapshot::from_config(cfg);
        let rules = build_rules_list(cfg);
        let final_outbound = cfg
            .get("route")
            .and_then(|r| s(r, "final"))
            .unwrap_or("")
            .to_string();
        Ok(Some(Arc::new(Self {
            cfg: parsed,
            compat,
            store,
            router,
            registry,
            mode,
            snapshot,
            rules,
            final_outbound,
        })))
    }

    /// True when `serve()` has work: a controller listener and/or the
    /// periodic FakeIP cache saver.
    pub fn needs_serve(&self) -> bool {
        self.listen_addr().is_some()
            || (self.compat.cache.store_fakeip && self.store.is_some() && self.router.is_some())
    }

    fn spawn_fakeip_saver(self: &Arc<Self>) {
        if !(self.compat.cache.store_fakeip && self.store.is_some() && self.router.is_some()) {
            return;
        }
        let store = self.store.clone().unwrap();
        let router = self.router.clone().unwrap();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                let snap = router.dns_client().fakeip_snapshot();
                if !snap.is_empty() {
                    let _ = store.set_fakeip(snap);
                }
            }
        });
    }

    pub fn listen_addr(&self) -> Option<&str> {
        self.cfg.external_controller.as_deref()
    }

    pub fn mode(&self) -> String {
        self.mode.read().unwrap().clone()
    }

    /// Bind the configured `external_controller` address and serve HTTP/1.1 requests.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        self.spawn_fakeip_saver();
        let Some(addr) = self.cfg.external_controller.as_deref() else {
            // Cache-only mode: keep the saver alive, nothing to listen on.
            std::future::pending::<()>().await;
            return Ok(());
        };
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| anyhow!("clash_api: bind '{addr}': {e}"))?;
        let local = listener.local_addr()?;
        tracing::info!("clash_api listening on {local}");
        self.serve_listener(listener).await
    }

    /// Bind `external_controller` and spawn the accept loop on Tokio, returning
    /// the bound local `SocketAddr` (useful with port `0` in tests) and task handle.
    pub async fn spawn(self: Arc<Self>) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
        self.spawn_fakeip_saver();
        let addr = self
            .cfg
            .external_controller
            .as_deref()
            .ok_or_else(|| anyhow!("clash_api: external_controller not configured"))?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| anyhow!("clash_api: bind '{addr}': {e}"))?;
        let local = listener.local_addr()?;
        let handle = tokio::spawn(async move { self.serve_listener(listener).await });
        Ok((local, handle))
    }

    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        loop {
            let (stream, _peer) = listener.accept().await?;
            let api = self.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, api).await {
                    tracing::debug!("clash_api connection error: {e}");
                }
            });
        }
    }

    fn cors_headers(&self, req_origin: Option<&str>, is_preflight: bool) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if !self.cfg.allow_origin.is_empty() {
            if self.cfg.allow_origin.iter().any(|o| o == "*") {
                headers.push(("Access-Control-Allow-Origin".to_string(), "*".to_string()));
            } else if let Some(origin) = req_origin {
                if self.cfg.allow_origin.iter().any(|o| o == origin) {
                    headers.push((
                        "Access-Control-Allow-Origin".to_string(),
                        origin.to_string(),
                    ));
                    headers.push(("Vary".to_string(), "Origin".to_string()));
                }
            } else if self.cfg.allow_origin.len() == 1 {
                headers.push((
                    "Access-Control-Allow-Origin".to_string(),
                    self.cfg.allow_origin[0].clone(),
                ));
            }
        }
        if self.cfg.allow_private_network {
            headers.push((
                "Access-Control-Allow-Private-Network".to_string(),
                "true".to_string(),
            ));
        }
        if is_preflight {
            headers.push((
                "Access-Control-Allow-Methods".to_string(),
                "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_string(),
            ));
            headers.push((
                "Access-Control-Allow-Headers".to_string(),
                "Content-Type, Authorization".to_string(),
            ));
            headers.push(("Access-Control-Max-Age".to_string(), "86400".to_string()));
        }
        headers
    }

    fn check_auth(&self, headers: &HashMap<String, String>) -> bool {
        let Some(expected) = self.cfg.secret.as_deref() else {
            return true;
        };
        let Some(auth) = headers.get("authorization") else {
            return false;
        };
        auth.strip_prefix("Bearer ") == Some(expected)
    }

    fn dispatch(&self, req: &HttpRequest) -> HttpResponse {
        let origin = req.headers.get("origin").map(|s| s.as_str());

        if req.method == "OPTIONS" {
            let mut resp = HttpResponse::no_content();
            resp.extra_headers = self.cors_headers(origin, true);
            return resp;
        }

        let cors = self.cors_headers(origin, false);

        // Static UI is served without auth (mihomo behaviour); API is not.
        let ui_path = req.target.split('?').next().unwrap_or(&req.target);
        if ui_path == "/ui" || ui_path.starts_with("/ui/") {
            let mut resp = if req.method == "GET" {
                self.serve_ui(ui_path)
            } else {
                HttpResponse::method_not_allowed()
            };
            resp.extra_headers.extend(cors);
            return resp;
        }

        if !self.check_auth(&req.headers) {
            let mut resp =
                HttpResponse::json(401, "Unauthorized", &json!({"message": "Unauthorized"}));
            resp.extra_headers = cors;
            resp.extra_headers
                .push(("WWW-Authenticate".to_string(), "Bearer".to_string()));
            return resp;
        }

        let path = req.target.split('?').next().unwrap_or(&req.target);
        let mut resp = match path {
            "/" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"hello": "sing-box"})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/version" => match req.method.as_str() {
                "GET" => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "premium": true,
                        "meta": true
                    }),
                ),
                _ => HttpResponse::method_not_allowed(),
            },
            "/configs" => match req.method.as_str() {
                "GET" => self.handle_get_configs(),
                "PATCH" => self.handle_patch_configs(&req.body),
                // API-01: reload is not implemented; never fake 204.
                "PUT" => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": "config reload (PUT /configs) is not implemented in this kernel"
                    }),
                ),
                _ => HttpResponse::method_not_allowed(),
            },
            "/proxies" => match req.method.as_str() {
                "GET" => self.handle_get_proxies(),
                _ => HttpResponse::method_not_allowed(),
            },
            "/group" => match req.method.as_str() {
                "GET" => self.handle_get_groups(),
                _ => HttpResponse::method_not_allowed(),
            },
            "/providers/proxies" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"providers": {}})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/providers/rules" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"providers": []})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/rules" => match req.method.as_str() {
                "GET" => HttpResponse::json(200, "OK", &json!({"rules": self.rules})),
                _ => HttpResponse::method_not_allowed(),
            },
            "/connections" => match req.method.as_str() {
                "GET" | "DELETE" => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": "connection tracking is not implemented in this kernel"
                    }),
                ),
                _ => HttpResponse::method_not_allowed(),
            },
            "/traffic" | "/logs" | "/memory" => match req.method.as_str() {
                "GET" => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": format!(
                            "endpoint {path} requires WebSocket streaming which is not implemented in this kernel"
                        )
                    }),
                ),
                _ => HttpResponse::method_not_allowed(),
            },
            _ => {
                if let Some(rest) = path.strip_prefix("/group/") {
                    // Delay is probed asynchronously in handle_connection;
                    // sync dispatch only validates name/method here.
                    if let Some(encoded) = rest.strip_suffix("/delay") {
                        if encoded.is_empty() || encoded.contains('/') {
                            HttpResponse::not_found("not found")
                        } else if req.method != "GET" {
                            HttpResponse::method_not_allowed()
                        } else {
                            match percent_decode(encoded) {
                                Err(e) => HttpResponse::bad_request(&format!(
                                    "invalid group name encoding: {e}"
                                )),
                                Ok(name) if !self.registry.outbounds.contains_key(&name) => {
                                    HttpResponse::not_found(&format!("group not found: {name}"))
                                }
                                Ok(_) => HttpResponse::json(
                                    501,
                                    "Not Implemented",
                                    &json!({
                                        "message": "delay probe requires the async server path"
                                    }),
                                ),
                            }
                        }
                    } else {
                        self.handle_proxy_subroute(&req.method, rest, &req.body)
                    }
                } else if let Some(rest) = path.strip_prefix("/connections/") {
                    // DELETE /connections/{id}: same explicit 501 as the list.
                    if !rest.is_empty() && !rest.contains('/') {
                        match req.method.as_str() {
                            "DELETE" | "GET" => HttpResponse::json(
                                501,
                                "Not Implemented",
                                &json!({
                                    "message": "connection tracking is not implemented in this kernel"
                                }),
                            ),
                            _ => HttpResponse::method_not_allowed(),
                        }
                    } else {
                        HttpResponse::not_found("not found")
                    }
                } else if let Some(rest) = path.strip_prefix("/proxies/") {
                    self.handle_proxy_subroute(&req.method, rest, &req.body)
                } else {
                    HttpResponse::not_found("not found")
                }
            }
        };

        resp.extra_headers.extend(cors);
        resp
    }

    fn handle_get_configs(&self) -> HttpResponse {
        let mode = self.mode.read().unwrap().clone();
        HttpResponse::json(
            200,
            "OK",
            &json!({
                "port": self.snapshot.port,
                "socks-port": self.snapshot.socks_port,
                "redir-port": self.snapshot.redir_port,
                "tproxy-port": self.snapshot.tproxy_port,
                "mixed-port": self.snapshot.mixed_port,
                "allow-lan": self.snapshot.allow_lan,
                "bind-address": self.snapshot.bind_address,
                "mode": mode,
                "mode-list": ["rule", "global", "direct"],
                "log-level": self.snapshot.log_level,
                "ipv6": self.snapshot.ipv6
            }),
        )
    }

    fn handle_patch_configs(&self, body: &[u8]) -> HttpResponse {
        let parsed: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return HttpResponse::bad_request(&format!("invalid JSON body: {e}"));
            }
        };
        let Some(obj) = parsed.as_object() else {
            return HttpResponse::bad_request("request body must be a JSON object");
        };
        // Only `mode` is live-updatable; any other field must not be
        // silently ignored behind a 204 (API-01 class).
        let unsupported: Vec<&str> = obj
            .keys()
            .map(|k| k.as_str())
            .filter(|k| *k != "mode")
            .collect();
        if !unsupported.is_empty() {
            return HttpResponse::json(
                501,
                "Not Implemented",
                &json!({
                    "message": format!(
                        "PATCH /configs fields not implemented in this kernel: {}",
                        unsupported.join(", ")
                    )
                }),
            );
        }
        if let Some(mode_val) = obj.get("mode") {
            let Some(mode_str) = mode_val.as_str() else {
                return HttpResponse::bad_request("mode must be a string (rule|global|direct)");
            };
            let Some(norm) = normalize_mode(mode_str) else {
                return HttpResponse::bad_request(&format!(
                    "invalid mode '{mode_str}' (expected rule|global|direct)"
                ));
            };
            if norm == "direct" && !has_direct_outbound(&self.registry) {
                return HttpResponse::bad_request(
                    "cannot switch to direct mode: no direct outbound configured",
                );
            }
            *self.mode.write().unwrap() = norm.to_string();
            if self.compat.store_mode {
                if let Some(store) = &self.store {
                    if let Err(e) = store.set_mode(norm) {
                        tracing::warn!("cache_file: persist mode: {e}");
                    }
                }
            }
        }
        HttpResponse::no_content()
    }

    fn proxy_object(&self, tag: &str) -> Option<Value> {
        let ob = self.registry.outbounds.get(tag)?;
        let mut obj = Map::new();
        obj.insert("name".to_string(), json!(ob.tag()));
        obj.insert("type".to_string(), json!(clash_proxy_type(ob.kind())));
        if let Some(all) = ob.group_all() {
            obj.insert("all".to_string(), json!(all));
        }
        if let Some(now) = ob.group_now() {
            obj.insert("now".to_string(), json!(now));
        }
        obj.insert("history".to_string(), json!([]));
        Some(Value::Object(obj))
    }

    fn handle_get_proxies(&self) -> HttpResponse {
        let mut map = Map::new();
        for tag in &self.registry.order {
            if let Some(obj) = self.proxy_object(tag) {
                map.insert(tag.clone(), obj);
            }
        }
        // GLOBAL mirrors upstream dashboards: Fallback over the groups,
        // now = route final when it is a group. Never overwrites a real
        // outbound literally tagged GLOBAL.
        if !map.contains_key("GLOBAL") {
            let groups: Vec<String> = self
                .registry
                .order
                .iter()
                .filter(|tag| {
                    self.registry
                        .outbounds
                        .get(*tag)
                        .is_some_and(|ob| matches!(ob.kind(), "selector" | "urltest"))
                })
                .cloned()
                .collect();
            if !groups.is_empty() {
                let now = if groups.contains(&self.final_outbound) {
                    self.final_outbound.clone()
                } else {
                    groups[0].clone()
                };
                map.insert(
                    "GLOBAL".to_string(),
                    json!({"all": groups, "history": [], "name": "GLOBAL", "now": now,
                           "type": "Fallback", "udp": true}),
                );
            }
        }
        HttpResponse::json(200, "OK", &json!({ "proxies": Value::Object(map) }))
    }

    fn handle_get_groups(&self) -> HttpResponse {
        let groups: Vec<Value> = self
            .registry
            .order
            .iter()
            .filter(|tag| {
                self.registry
                    .outbounds
                    .get(*tag)
                    .is_some_and(|ob| matches!(ob.kind(), "selector" | "urltest"))
            })
            .filter_map(|tag| self.proxy_object(tag))
            .collect();
        HttpResponse::json(200, "OK", &json!({ "proxies": groups }))
    }

    fn serve_ui(&self, path: &str) -> HttpResponse {
        if self.compat.external_ui.is_empty() {
            return HttpResponse::not_found("external_ui not configured");
        }
        let rel = path
            .strip_prefix("/ui")
            .unwrap_or("")
            .trim_start_matches('/');
        let rel = match percent_decode(rel) {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(&format!("invalid ui path: {e}")),
        };
        let rel = if rel.is_empty() {
            "index.html".to_string()
        } else {
            rel
        };
        let root = Path::new(&self.compat.external_ui);
        let file = root.join(&rel);
        // Path traversal guard: canonical target must stay under root.
        let (Ok(root_c), Ok(file_c)) = (root.canonicalize(), file.canonicalize()) else {
            return HttpResponse::not_found("not found");
        };
        if !file_c.starts_with(&root_c) || !file_c.is_file() {
            return HttpResponse::not_found("not found");
        }
        let body = match std::fs::read(&file_c) {
            Ok(b) => b,
            Err(e) => return HttpResponse::bad_request(&format!("external_ui read: {e}")),
        };
        let ctype: &'static str = match file_c.extension().and_then(|e| e.to_str()).unwrap_or("") {
            "html" => "text/html; charset=utf-8",
            "js" => "application/javascript",
            "css" => "text/css",
            "json" => "application/json",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "ico" => "image/x-icon",
            _ => "application/octet-stream",
        };
        HttpResponse {
            status: 200,
            reason: "OK",
            body: Some(body),
            content_type: Some(ctype),
            extra_headers: Vec::new(),
        }
    }

    /// Async endpoints (real delay probe, DNS query). Returns None for
    /// paths handled by sync dispatch. Auth/CORS mirror dispatch.
    async fn dispatch_async(&self, req: &HttpRequest) -> Option<HttpResponse> {
        let path = req.target.split('?').next().unwrap_or(&req.target);
        let is_delay = (path.starts_with("/proxies/") || path.starts_with("/group/"))
            && path.ends_with("/delay");
        if !is_delay && path != "/dns/query" {
            return None;
        }
        let origin = req.headers.get("origin").map(|s| s.as_str());
        let cors = self.cors_headers(origin, false);
        let mut resp = if req.method == "OPTIONS" {
            let mut r = HttpResponse::no_content();
            r.extra_headers = self.cors_headers(origin, true);
            return Some(r);
        } else if !self.check_auth(&req.headers) {
            let mut r =
                HttpResponse::json(401, "Unauthorized", &json!({"message": "Unauthorized"}));
            r.extra_headers
                .push(("WWW-Authenticate".to_string(), "Bearer".to_string()));
            r
        } else if path == "/dns/query" {
            if req.method != "GET" {
                HttpResponse::method_not_allowed()
            } else {
                self.handle_dns_query(req).await
            }
        } else {
            self.handle_delay(req, path).await
        };
        resp.extra_headers.extend(cors);
        Some(resp)
    }

    async fn handle_delay(&self, req: &HttpRequest, path: &str) -> HttpResponse {
        if req.method != "GET" {
            return HttpResponse::method_not_allowed();
        }
        let rest = path
            .strip_prefix("/proxies/")
            .or_else(|| path.strip_prefix("/group/"))
            .unwrap_or("");
        let Some(encoded) = rest.strip_suffix("/delay") else {
            return HttpResponse::not_found("not found");
        };
        if encoded.is_empty() || encoded.contains('/') {
            return HttpResponse::not_found("not found");
        }
        let name = match percent_decode(encoded) {
            Ok(n) => n,
            Err(e) => {
                return HttpResponse::bad_request(&format!("invalid proxy name encoding: {e}"))
            }
        };
        let Some(ob) = self.registry.outbounds.get(&name).cloned() else {
            return HttpResponse::not_found(&format!("proxy not found: {name}"));
        };
        let query = parse_query_string(&req.target);
        let url = query
            .get("url")
            .cloned()
            .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
        let timeout_ms: u64 = query
            .get("timeout")
            .and_then(|v| v.parse().ok())
            .unwrap_or(5000)
            .clamp(1, 60_000);
        match probe_http_delay(&ob, &url, timeout_ms).await {
            Ok(ms) => HttpResponse::json(200, "OK", &json!({ "delay": ms })),
            Err(e) => HttpResponse::json(
                400,
                "Bad Request",
                &json!({ "message": format!("delay probe failed: {e}") }),
            ),
        }
    }

    async fn handle_dns_query(&self, req: &HttpRequest) -> HttpResponse {
        let Some(router) = &self.router else {
            return HttpResponse::json(
                501,
                "Not Implemented",
                &json!({"message": "dns query endpoint requires router wiring"}),
            );
        };
        let query = parse_query_string(&req.target);
        let name = query.get("name").cloned().unwrap_or_default();
        if name.is_empty() {
            return HttpResponse::bad_request("missing name");
        }
        let qtype = match query.get("type").map(|v| v.to_ascii_uppercase()).as_deref() {
            Some("AAAA") => 28,
            Some("CNAME") => 5,
            Some("TXT") => 16,
            Some("MX") => 15,
            _ => 1,
        };
        let wire = match crate::dns::build_query_pub(0, &name, qtype) {
            Ok(q) => q,
            Err(e) => return HttpResponse::bad_request(&e.to_string()),
        };
        match router.dns_client().exchange(&wire).await {
            Ok(resp) => {
                let answers = crate::dns::parse_answers_pub(&resp);
                HttpResponse::json(
                    200,
                    "OK",
                    &json!({"Status": 0, "TC": false, "RD": true, "RA": true, "AD": false,
                            "CD": false, "Question": [{"name": name, "type": qtype}],
                            "Answer": answers}),
                )
            }
            Err(e) => HttpResponse::bad_request(&e.to_string()),
        }
    }

    fn handle_proxy_subroute(&self, method: &str, rest: &str, body: &[u8]) -> HttpResponse {
        if let Some(encoded_name) = rest.strip_suffix("/delay") {
            if encoded_name.is_empty() || encoded_name.contains('/') {
                return HttpResponse::not_found("not found");
            }
            if method != "GET" {
                return HttpResponse::method_not_allowed();
            }
            let name = match percent_decode(encoded_name) {
                Ok(n) => n,
                Err(e) => {
                    return HttpResponse::bad_request(&format!("invalid proxy name encoding: {e}"))
                }
            };
            if !self.registry.outbounds.contains_key(&name) {
                return HttpResponse::not_found(&format!("proxy not found: {name}"));
            }
            return HttpResponse::json(
                501,
                "Not Implemented",
                &json!({
                    "message": "delay probe requires the async server path"
                }),
            );
        }

        if rest.is_empty() || rest.contains('/') {
            return HttpResponse::not_found("not found");
        }

        let name = match percent_decode(rest) {
            Ok(n) => n,
            Err(e) => {
                return HttpResponse::bad_request(&format!("invalid proxy name encoding: {e}"))
            }
        };

        match method {
            "GET" => match self.proxy_object(&name) {
                Some(obj) => HttpResponse::json(200, "OK", &obj),
                None => HttpResponse::not_found(&format!("proxy not found: {name}")),
            },
            "PUT" => {
                let Some(ob) = self.registry.outbounds.get(&name) else {
                    return HttpResponse::not_found(&format!("proxy not found: {name}"));
                };
                let parsed: Value = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => {
                        return HttpResponse::bad_request(&format!("invalid JSON body: {e}"));
                    }
                };
                let Some(target) = parsed.get("name").and_then(|v| v.as_str()) else {
                    return HttpResponse::bad_request("missing string field 'name' in body");
                };
                match ob.group_select(target) {
                    None => HttpResponse::bad_request(&format!(
                        "proxy '{name}' (type '{}') does not support manual selection",
                        ob.kind()
                    )),
                    Some(Ok(())) => {
                        if self.compat.store_selected {
                            if let Some(store) = &self.store {
                                if let Err(e) = store.set_selected(&name, target) {
                                    tracing::warn!("cache_file: persist selector: {e}");
                                }
                            }
                        }
                        HttpResponse::no_content()
                    }
                    Some(Err(e)) => HttpResponse::bad_request(&e.to_string()),
                }
            }
            _ => HttpResponse::method_not_allowed(),
        }
    }
}

fn parse_query_string(target: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some((_, q)) = target.split_once('?') {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let dec = |s: &str| {
                    percent_decode(&s.replace('+', " ")).unwrap_or_else(|_| s.to_string())
                };
                out.insert(dec(k), dec(v));
            }
        }
    }
    out
}

/// Real HTTP delay probe: dial through the outbound, wrap TLS for
/// https, send an HTTP/1.1 GET and read the status line. A TCP-only
/// connect time is never reported as HTTP delay (API-02).
async fn probe_http_delay(
    ob: &crate::core::OutboundRef,
    url: &str,
    timeout_ms: u64,
) -> Result<u64> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(anyhow!("delay url must be http:// or https://: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains(['\r', '\n', ' ']) {
        return Err(anyhow!("invalid delay url {url}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse::<u16>().unwrap(),
        ),
        _ => (
            authority.trim_matches(['[', ']']).to_string(),
            if is_https { 443 } else { 80 },
        ),
    };
    let probe = async {
        let start = std::time::Instant::now();
        let dest = Addr::Domain(host.clone(), port);
        let stream = crate::core::dial_tcp_timed(ob, &dest).await?;
        let mut stream = if is_https {
            let tls_cfg = json!({"enabled": true, "server_name": host});
            crate::tls_util::tls_client(stream, &tls_cfg, &host).await?
        } else {
            stream
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: singbox-rust-clash-delay\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        loop {
            if buf.windows(2).any(|w| w == b"\r\n") || buf.len() > 8192 {
                break;
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let head = String::from_utf8_lossy(&buf);
        let status_line = head.lines().next().unwrap_or("");
        if !status_line.starts_with("HTTP/") {
            return Err(anyhow!("delay probe: non-HTTP response '{status_line}'"));
        }
        Ok(start.elapsed().as_millis() as u64)
    };
    tokio::time::timeout(Duration::from_millis(timeout_ms), probe)
        .await
        .map_err(|_| anyhow!("delay probe timeout after {timeout_ms}ms"))?
}

fn clash_proxy_type(kind: &str) -> &str {
    match kind {
        "direct" => "Direct",
        "block" => "Reject",
        "dns" => "DNS",
        "selector" => "Selector",
        "urltest" => "URLTest",
        "socks" => "Socks5",
        "http" => "Http",
        "shadowsocks" => "Shadowsocks",
        "shadowtls" => "ShadowTLS",
        "vmess" => "VMess",
        "vless" => "VLESS",
        "trojan" => "Trojan",
        "hysteria" => "Hysteria",
        "hysteria2" => "Hysteria2",
        "tuic" => "TUIC",
        "wireguard" => "WireGuard",
        other => other,
    }
}

fn build_rules_list(cfg: &Value) -> Vec<Value> {
    let Some(rules_arr) = cfg
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|r| r.as_array())
    else {
        return Vec::new();
    };
    const MATCHER_KEYS: &[&str] = &[
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "ip_cidr",
        "ip_is_private",
        "source_ip_cidr",
        "source_ip_is_private",
        "port",
        "port_range",
        "source_port",
        "source_port_range",
        "inbound",
        "protocol",
        "network",
        "query_type",
        "rule_set",
        "clash_mode",
    ];
    let mut out = Vec::with_capacity(rules_arr.len());
    for r in rules_arr {
        let Some(obj) = r.as_object() else {
            continue;
        };
        let proxy = obj
            .get("outbound")
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("action").and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string();

        let (rule_type, payload) = if obj.get("type").and_then(|v| v.as_str()) == Some("logical") {
            let mode = obj.get("mode").and_then(|v| v.as_str()).unwrap_or("and");
            ("Logical".to_string(), format!("mode={mode}"))
        } else {
            let mut matched: Vec<(&str, String)> = Vec::new();
            for &k in MATCHER_KEYS {
                if let Some(v) = obj.get(k) {
                    matched.push((k, format_rule_value(v)));
                }
            }
            match matched.len() {
                0 => ("Match".to_string(), String::new()),
                1 => (matched[0].0.to_string(), matched[0].1.clone()),
                _ => (
                    "Rule".to_string(),
                    matched
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            }
        };

        out.push(json!({
            "type": rule_type,
            "payload": payload,
            "proxy": proxy
        }));
    }
    out
}

fn format_rule_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(format_rule_value)
            .collect::<Vec<_>>()
            .join(","),
        other => other.to_string(),
    }
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(anyhow!("truncated percent escape"));
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| anyhow!("invalid utf-8 in percent escape"))?;
            let val = u8::from_str_radix(hex_str, 16)
                .map_err(|_| anyhow!("invalid hex escape '%{hex_str}'"))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| anyhow!("invalid utf-8 after percent decode: {e}"))
}

// ============================================================================
// Hand-rolled HTTP/1.1 parser & writer
// ============================================================================

struct HttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    body: Option<Vec<u8>>,
    content_type: Option<&'static str>,
    extra_headers: Vec<(String, String)>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        Self {
            status,
            reason,
            body: Some(serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec())),
            content_type: Some("application/json; charset=utf-8"),
            extra_headers: Vec::new(),
        }
    }

    fn no_content() -> Self {
        Self {
            status: 204,
            reason: "No Content",
            body: None,
            content_type: None,
            extra_headers: Vec::new(),
        }
    }

    fn bad_request(msg: &str) -> Self {
        Self::json(400, "Bad Request", &json!({ "message": msg }))
    }

    fn not_found(msg: &str) -> Self {
        Self::json(404, "Not Found", &json!({ "message": msg }))
    }

    fn method_not_allowed() -> Self {
        Self::json(
            405,
            "Method Not Allowed",
            &json!({ "message": "method not allowed" }),
        )
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", self.status, self.reason).as_bytes());
        if let Some(ct) = self.content_type {
            out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
        }
        if let Some(ref body) = self.body {
            out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        for (k, v) in &self.extra_headers {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        if let Some(ref body) = self.body {
            out.extend_from_slice(body);
        }
        out
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(anyhow!(
                "http request header exceeds {MAX_HEADER_BYTES} bytes"
            ));
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("http header read timeout"))??;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(anyhow!("unexpected EOF reading http headers"));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let body_start = header_end + 4;
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| anyhow!("http headers are not valid UTF-8"))?;

    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing http request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing http method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| anyhow!("missing http target"))?
        .to_string();
    let _version = parts
        .next()
        .ok_or_else(|| anyhow!("missing http version"))?;

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length: usize = match headers.get("content-length") {
        None => 0,
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| anyhow!("invalid Content-Length '{v}'"))?,
    };
    if content_length > MAX_BODY_BYTES {
        return Err(anyhow!(
            "http request body {content_length} exceeds {MAX_BODY_BYTES} bytes"
        ));
    }

    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp[..to_read]))
            .await
            .map_err(|_| anyhow!("http body read timeout"))??;
        if n == 0 {
            return Err(anyhow!("unexpected EOF reading http body"));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Ok(Some(HttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn handle_connection(mut stream: TcpStream, api: Arc<ClashApi>) -> Result<()> {
    let resp = match read_http_request(&mut stream).await {
        Ok(Some(req)) => match api.dispatch_async(&req).await {
            Some(resp) => resp,
            None => api.dispatch(&req),
        },
        Ok(None) => return Ok(()),
        Err(e) => HttpResponse::bad_request(&e.to_string()),
    };
    let encoded = resp.encode();
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&encoded))
        .await
        .map_err(|_| anyhow!("http write timeout"))??;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Registry;

    fn test_api(with_direct: bool) -> Arc<ClashApi> {
        let cfg = json!({
            "experimental": { "clash_api": { "external_controller": "127.0.0.1:0" } },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        let mut registry = Registry::default();
        if with_direct {
            let ob = crate::outbound_basic::build(
                &json!({ "type": "direct", "tag": "direct" }),
                &registry,
            )
            .expect("direct build")
            .expect("direct outbound");
            registry.order.push("direct".to_string());
            registry.outbounds.insert("direct".to_string(), ob);
        }
        ClashApi::from_config(&cfg, registry)
            .expect("clash api config")
            .expect("clash api present")
    }

    fn req(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            target: target.to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect(),
            body: body.to_vec(),
        }
    }

    #[test]
    fn api01_put_configs_is_501_not_fake_204() {
        let api = test_api(false);
        let resp = api.dispatch(&req("PUT", "/configs", &[], b"{\"path\":\"x.json\"}"));
        assert_eq!(resp.status, 501);
        // PATCH mode update remains implemented (regression).
        let resp = api.dispatch(&req("PATCH", "/configs", &[], b"{\"mode\":\"rule\"}"));
        assert_eq!(resp.status, 204);
        let resp = api.dispatch(&req("GET", "/configs", &[], b""));
        assert_eq!(resp.status, 200);
        // PATCH with non-mode fields: explicit 501, never silent 204.
        let resp = api.dispatch(&req(
            "PATCH",
            "/configs",
            &[],
            b"{\"mode\":\"rule\",\"port\":7890}",
        ));
        assert_eq!(resp.status, 501);
        // DELETE /connections/{id}: explicit 501, not 404.
        let resp = api.dispatch(&req("DELETE", "/connections/abc-123", &[], b""));
        assert_eq!(resp.status, 501);
    }

    #[test]
    fn api02_delay_sync_dispatch_never_fakes_tcp_delay() {
        let api = test_api(true);
        // Sync dispatch cannot probe: explicit 501, never a TCP-only "delay"
        // number. The real HTTP probe runs on the async server path
        // (covered by clash_api_cli integration test).
        let resp = api.dispatch(&req(
            "GET",
            "/proxies/direct/delay?url=https://www.gstatic.com/generate_204&timeout=5000",
            &[],
            b"",
        ));
        assert_eq!(resp.status, 501);
        // Missing proxy: 404 first.
        let resp = api.dispatch(&req("GET", "/proxies/nope/delay", &[], b""));
        assert_eq!(resp.status, 404);
        // Group delay: explicit 501, not 404.
        let resp = api.dispatch(&req("GET", "/group/direct/delay", &[], b""));
        assert_eq!(resp.status, 501);
        let resp = api.dispatch(&req("POST", "/group/direct/delay", &[], b""));
        assert_eq!(resp.status, 405);
        // Missing group: 404 first, like /proxies/{name}/delay.
        let resp = api.dispatch(&req("GET", "/group/nope/delay", &[], b""));
        assert_eq!(resp.status, 404);
        let resp = api.dispatch(&req("GET", "/group/%ZZ/delay", &[], b""));
        assert_eq!(resp.status, 400);
    }

    #[test]
    fn cache_roundtrip_namespace_isolation_and_corrupt_recovery() {
        let dir = std::env::temp_dir().join(format!("sb-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.db");
        let path_s = path.to_string_lossy().to_string();
        {
            let store = CacheStore::open(&path_s, "a").unwrap();
            store.set_mode("global").unwrap();
            store.set_selected("proxy", "node1").unwrap();
        }
        {
            let store = CacheStore::open(&path_s, "a").unwrap();
            let ns = store.namespace();
            assert_eq!(ns.mode.as_deref(), Some("global"));
            assert_eq!(ns.selected.get("proxy").map(|x| x.as_str()), Some("node1"));
            let other = CacheStore::open(&path_s, "b").unwrap();
            assert!(
                other.namespace().mode.is_none(),
                "cache_id namespaces must isolate"
            );
        }
        std::fs::write(&path, b"not json{{{").unwrap();
        let store = CacheStore::open(&path_s, "a").unwrap();
        assert!(store.namespace().mode.is_none());
        assert!(
            std::fs::read_dir(&dir).unwrap().any(|e| e
                .map(|e| e.file_name().to_string_lossy().contains("corrupt"))
                .unwrap_or(false)),
            "corrupt file must be moved aside, not silently deleted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api04_websocket_endpoints_are_501_even_with_upgrade() {
        let api = test_api(false);
        for path in ["/traffic", "/logs", "/memory", "/connections"] {
            let resp = api.dispatch(&req(
                "GET",
                path,
                &[
                    ("upgrade", "websocket"),
                    ("connection", "Upgrade"),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                    ("sec-websocket-version", "13"),
                ],
                b"",
            ));
            assert_eq!(resp.status, 501, "{path} must not fake a WS stream");
        }
    }
}

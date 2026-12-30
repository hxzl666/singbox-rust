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
//! - `GET /traffic` — real measured upload/download rate (`{"up", "down"}`
//!   in bytes/sec) from metered TCP relay totals; supports both plain HTTP
//!   (sampled delta since previous call, first call `0/0`) and RFC6455
//!   WebSocket streaming (1s interval, per-WS-connection delta)
//! - `GET /connections` — live connection snapshot + cumulative global
//!   `uploadTotal`/`downloadTotal`; supports both plain HTTP and RFC6455
//!   WebSocket streaming (1s interval)
//! - `GET /connections/{id}` — single live connection snapshot (or 404)
//! - `DELETE /connections` — closes all live metered relays (204)
//! - `DELETE /connections/{id}` — closes a single live metered relay (204,
//!   or 404 if not found)
//! - `GET /ui/*` — static `external_ui` directory (traversal-guarded,
//!   served without auth like mihomo; download is not implemented and
//!   `external_ui_download_url` is rejected at config time)
//! - `OPTIONS *` — CORS preflight honoring `access_control_allow_origin` and
//!   `access_control_allow_private_network`
//!
//! Traffic & connection tracking approximations (explicit, never fabricated):
//! - Counted bytes come from metered TCP relays (`a -> b` upload, `b -> a`
//!   download), including QUIC/Hysteria2/TUIC TCP streams via
//!   `relay_split_counted`.
//! - NOT counted: UDP datagram paths, protocol-internal unmetered pumps
//!   (`relay_split_unmetered`, by design to avoid double counting),
//!   handshake/leftover bytes written before a relay starts, and DNS hijack.
//! - ShadowTLS unauthenticated probe splice is metered, so its bytes count
//!   as traffic.
//! - `/connections` metadata is approximate: the relay layer has no
//!   destination/inbound/outbound metadata, so `network` is `"tcp"` and
//!   unavailable metadata fields are empty strings (never fabricated).
//! - Plain `GET /traffic` returns a sampled delta rate over elapsed time
//!   since the prior call (first call returns `0/0`).
//!
//! Cache file (`experimental.cache_file`, incl. legacy `clash_api`
//! store_*/cache_file/cache_id migration via `crate::compat`): atomic
//! JSON store namespaced by `cache_id`, persisting mode, selector choices
//! and FakeIP mappings. Corrupt files are moved aside, never silently
//! discarded. On-disk format is this kernel's JSON, not upstream bbolt.
//!
//! Explicitly unimplemented (`501 Not Implemented` JSON, never fake success):
//! - `PUT /configs` — config reload not implemented (API-01; was unconditional 204)
//! - `GET /logs`, `GET /memory` — WebSocket streaming not implemented
//!   (API-04; 501 also when `Upgrade: websocket` is sent, no write-only
//!   socket pretending to be a stream)

use crate::compat::ClashApiConfig as CompatClashConfig;
use crate::core::{
    arr_strict, is_valid_bare_host, parse_listen_ip, s_strict, u16_strict, Addr, Registry,
};
use crate::route::Router;
use anyhow::{anyhow, Result};
use base64::Engine as _;
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_WS_CLIENT_FRAME: usize = 64 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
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
    fn from_config(cfg: &Value) -> Result<Self> {
        if !cfg.is_object() {
            return Err(anyhow!("config must be a JSON object"));
        }
        let log_level = match cfg.get("log").filter(|v| !v.is_null()) {
            Some(log) => {
                crate::validate::validate_log(log)?;
                s_strict(log, "level", "log")?
                    .filter(|s| !s.is_empty())
                    .unwrap_or("info")
                    .to_string()
            }
            None => "info".to_string(),
        };
        let mut snap = Self {
            port: 0,
            socks_port: 0,
            redir_port: 0,
            tproxy_port: 0,
            mixed_port: 0,
            allow_lan: false,
            bind_address: "*".to_string(),
            log_level,
            ipv6: false,
        };
        for (idx, inb) in arr_strict(cfg, "inbounds", "config")?
            .into_iter()
            .enumerate()
        {
            let ctx = format!("inbounds[{idx}]");
            if !inb.is_object() {
                return Err(anyhow!("{ctx} must be a JSON object, got {inb}"));
            }
            let kind = s_strict(inb, "type", &ctx)?.unwrap_or("");
            if kind == "tun" {
                if inb.get("listen").is_some_and(|v| !v.is_null()) {
                    let _ = s_strict(inb, "listen", &ctx)?;
                    return Err(anyhow!("{ctx}: field 'listen' is not a tun field"));
                }
                if inb.get("listen_port").is_some_and(|v| !v.is_null()) {
                    let _ = u16_strict(inb, "listen_port", &ctx)?;
                    return Err(anyhow!("{ctx}: field 'listen_port' is not a tun field"));
                }
            }
            let lp = u16_strict(inb, "listen_port", &ctx)?.unwrap_or(0) as u64;
            match kind {
                "http" if snap.port == 0 => snap.port = lp,
                "socks" if snap.socks_port == 0 => snap.socks_port = lp,
                "redirect" if snap.redir_port == 0 => snap.redir_port = lp,
                "tproxy" if snap.tproxy_port == 0 => snap.tproxy_port = lp,
                "mixed" if snap.mixed_port == 0 => snap.mixed_port = lp,
                _ => {}
            }
            if s_strict(inb, "listen", &ctx)?.is_some_and(|x| !x.is_empty()) {
                let ip = parse_listen_ip(inb, &ctx, "0.0.0.0")?;
                if ip.is_unspecified() {
                    snap.allow_lan = true;
                }
                if ip.is_ipv6() {
                    snap.ipv6 = true;
                }
            }
        }
        Ok(snap)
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
    rate_sampler: crate::traffic::RateSampler,
}

impl ClashApi {
    /// Build a `ClashApi` instance if `experimental.clash_api` (or
    /// `experimental.cache_file`) is present in `cfg`.
    /// Validates `clash_api`, `cache_file`, and all `inbounds`/`log`/`route`
    /// fields read by Clash API strictly even when constructed directly outside
    /// `Engine::new`.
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
        if !cfg.is_object() {
            return Err(anyhow!("config must be a JSON object"));
        }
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
        // Parse snapshot, rules, and route.final strictly before opening any
        // cache file or mutating shared `mode` so malformed config fails cleanly
        // without side effects.
        let snapshot = ConfigSnapshot::from_config(cfg)?;
        let (rules, final_outbound) = match cfg.get("route").filter(|v| !v.is_null()) {
            Some(route) => {
                if !route.is_object() {
                    return Err(anyhow!("route must be a JSON object, got {route}"));
                }
                let rules = build_rules_list(route)?;
                let final_outbound = s_strict(route, "final", "route")?.unwrap_or("").to_string();
                (rules, final_outbound)
            }
            None => (Vec::new(), String::new()),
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
            rate_sampler: crate::traffic::RateSampler::new(),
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

    /// Auth for WebSocket upgrades: accepts `Authorization: Bearer <secret>`
    /// or `?token=<secret>` query fallback (browsers cannot set custom headers
    /// on WebSocket handshakes; mihomo behaviour). Open when no secret is set.
    fn check_ws_auth(&self, req: &HttpRequest) -> bool {
        let Some(expected) = self.cfg.secret.as_deref() else {
            return true;
        };
        if self.check_auth(&req.headers) {
            return true;
        }
        let query = parse_query_string(&req.target);
        query.get("token").map(|s| s.as_str()) == Some(expected)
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
                "GET" if is_ws_upgrade_attempt(req) => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": "WebSocket streaming for /connections requires the async server path"
                    }),
                ),
                "GET" => HttpResponse::json(200, "OK", &connections_snapshot_json()),
                "DELETE" => {
                    let _ = crate::traffic::close_all();
                    HttpResponse::no_content()
                }
                _ => HttpResponse::method_not_allowed(),
            },
            "/traffic" => match req.method.as_str() {
                "GET" if is_ws_upgrade_attempt(req) => HttpResponse::json(
                    501,
                    "Not Implemented",
                    &json!({
                        "message": "WebSocket streaming for /traffic requires the async server path"
                    }),
                ),
                "GET" => {
                    let (up, down) = self.rate_sampler.sample();
                    HttpResponse::json(200, "OK", &json!({ "up": up, "down": down }))
                }
                _ => HttpResponse::method_not_allowed(),
            },
            "/logs" | "/memory" => match req.method.as_str() {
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
                    if !rest.is_empty() && !rest.contains('/') {
                        match percent_decode(rest) {
                            Err(e) => HttpResponse::bad_request(&format!(
                                "invalid connection id encoding: {e}"
                            )),
                            Ok(id) => match req.method.as_str() {
                                "GET" => match crate::traffic::get(&id) {
                                    Some(c) => HttpResponse::json(200, "OK", &connection_json(&c)),
                                    None => HttpResponse::not_found(&format!(
                                        "connection not found: {id}"
                                    )),
                                },
                                "DELETE" => {
                                    if crate::traffic::close(&id) {
                                        HttpResponse::no_content()
                                    } else {
                                        HttpResponse::not_found(&format!(
                                            "connection not found: {id}"
                                        ))
                                    }
                                }
                                _ => HttpResponse::method_not_allowed(),
                            },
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

fn build_rules_list(route: &Value) -> Result<Vec<Value>> {
    let rules_arr = arr_strict(route, "rules", "route")?;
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
        "process_name",
        "process_path",
        "process_path_regex",
        "rule_set",
        "clash_mode",
    ];
    let mut out = Vec::with_capacity(rules_arr.len());
    for (idx, r) in rules_arr.into_iter().enumerate() {
        let rctx = format!("route.rules[{idx}]");
        let obj = r
            .as_object()
            .ok_or_else(|| anyhow!("{rctx} must be a JSON object, got {r}"))?;
        let outbound = s_strict(r, "outbound", &rctx)?;
        let action = s_strict(r, "action", &rctx)?;
        let proxy = outbound.or(action).unwrap_or("").to_string();

        let rule_kind = s_strict(r, "type", &rctx)?;
        let (rule_type, payload) = if rule_kind == Some("logical") {
            let mode = s_strict(r, "mode", &rctx)?.unwrap_or("and");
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
    Ok(out)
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

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<(HttpRequest, Vec<u8>)>> {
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
    let leftover = body.split_off(content_length);

    Ok(Some((
        HttpRequest {
            method,
            target,
            headers,
            body,
        },
        leftover,
    )))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Build mihomo-compatible single connection JSON.
/// Metadata is approximate (`network: "tcp"`, unavailable fields left empty).
fn connection_json(c: &crate::traffic::ConnSnapshot) -> Value {
    json!({
        "id": c.id,
        "metadata": {
            "network": "tcp",
            "type": "",
            "sourceIP": "",
            "destinationIP": "",
            "sourcePort": "",
            "destinationPort": "",
            "inboundIP": "",
            "inboundPort": "",
            "inboundName": "",
            "inboundUser": "",
            "host": "",
            "dnsMode": "",
            "uid": 0,
            "process": "",
            "processPath": "",
            "specialProxy": "",
            "specialRules": "",
            "remoteDestination": "",
            "sniffHost": ""
        },
        "upload": c.upload,
        "download": c.download,
        "start": crate::traffic::format_rfc3339_utc(c.start),
        "chains": [],
        "rule": "",
        "rulePayload": ""
    })
}

fn connections_snapshot_json() -> Value {
    let (upload_total, download_total) = crate::traffic::totals();
    let conns: Vec<Value> = crate::traffic::snapshot()
        .iter()
        .map(connection_json)
        .collect();
    json!({
        "downloadTotal": download_total,
        "uploadTotal": upload_total,
        "connections": conns
    })
}

fn is_ws_upgrade_attempt(req: &HttpRequest) -> bool {
    req.headers.contains_key("upgrade")
        || req.headers.contains_key("sec-websocket-key")
        || req.headers.get("connection").is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
}

fn ws_accept_key(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Encode a single unmasked RFC6455 server->client frame (FIN=1).
fn encode_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let hdr_len = if len < 126 {
        2
    } else if len <= u16::MAX as usize {
        4
    } else {
        10
    };
    let mut out = Vec::with_capacity(hdr_len + len);
    out.push(0x80 | (opcode & 0x0F));
    if len < 126 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Parse one RFC6455 frame from `buf` if complete; returns `Ok(None)` when
/// more bytes are needed. Drains consumed bytes on success.
fn try_parse_ws_frame(buf: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let len7 = (buf[1] & 0x7F) as usize;
    let (hdr_len, payload_len): (usize, u64) = if len7 < 126 {
        (2, len7 as u64)
    } else if len7 == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        (4, u16::from_be_bytes([buf[2], buf[3]]) as u64)
    } else {
        if buf.len() < 10 {
            return Ok(None);
        }
        let n = u64::from_be_bytes(buf[2..10].try_into().unwrap());
        if (n & (1 << 63)) != 0 {
            return Err(anyhow!("ws frame length has MSB set"));
        }
        (10, n)
    };

    // RFC6455 §5.5: control frames (opcodes 0x8..=0xF) must have payload <= 125.
    if (opcode & 0x08) != 0 && payload_len > 125 {
        return Err(anyhow!("ws control frame payload exceeds 125 bytes"));
    }
    if payload_len > MAX_WS_CLIENT_FRAME as u64 {
        return Err(anyhow!("ws client frame payload exceeds limit"));
    }

    let mask_len = if masked { 4 } else { 0 };
    let total_len = hdr_len + mask_len + payload_len as usize;
    if buf.len() < total_len {
        return Ok(None);
    }

    let mut payload = buf[hdr_len + mask_len..total_len].to_vec();
    if masked {
        let mask = [
            buf[hdr_len],
            buf[hdr_len + 1],
            buf[hdr_len + 2],
            buf[hdr_len + 3],
        ];
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
    }
    buf.drain(..total_len);
    Ok(Some((opcode, payload)))
}

/// Cancel-safe RFC6455 frame reader over an `AsyncRead`.
struct WsFrameReader<R> {
    reader: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> WsFrameReader<R> {
    fn new(reader: R, leftover: Vec<u8>) -> Self {
        Self {
            reader,
            buf: leftover,
        }
    }

    async fn next_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>> {
        loop {
            if let Some(frame) = try_parse_ws_frame(&mut self.buf)? {
                return Ok(Some(frame));
            }
            if self.buf.len() > MAX_WS_CLIENT_FRAME + 14 {
                return Err(anyhow!("ws client frame buffer exceeded limit"));
            }
            let mut tmp = [0u8; 1024];
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

async fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> Result<()> {
    let encoded = resp.encode();
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&encoded))
        .await
        .map_err(|_| anyhow!("http write timeout"))??;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn handle_ws_upgrade(
    mut stream: TcpStream,
    api: &ClashApi,
    req: &HttpRequest,
    path: &str,
    leftover: Vec<u8>,
) -> Result<()> {
    let origin = req.headers.get("origin").map(|s| s.as_str());
    let cors = api.cors_headers(origin, false);

    // Auth BEFORE upgrade (Bearer header or ?token=<secret> fallback for WS).
    if !api.check_ws_auth(req) {
        let mut resp = HttpResponse::json(401, "Unauthorized", &json!({"message": "Unauthorized"}));
        resp.extra_headers = cors;
        resp.extra_headers
            .push(("WWW-Authenticate".to_string(), "Bearer".to_string()));
        return write_http_response(&mut stream, &resp).await;
    }

    // Validate RFC6455 upgrade handshake.
    let valid_method = req.method == "GET";
    let valid_upgrade = req
        .headers
        .get("upgrade")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let valid_conn = req.headers.get("connection").is_some_and(|v| {
        v.split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
    });
    let ws_key = req
        .headers
        .get("sec-websocket-key")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let Some(key) = ws_key.filter(|_| valid_method && valid_upgrade && valid_conn) else {
        let mut resp = HttpResponse::bad_request("invalid WebSocket upgrade request");
        resp.extra_headers = cors;
        return write_http_response(&mut stream, &resp).await;
    };

    let accept = ws_accept_key(key);
    let mut head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n"
    );
    for (k, v) in &cors {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");

    tokio::time::timeout(IO_TIMEOUT, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_| anyhow!("ws handshake write timeout"))??;
    tokio::time::timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| anyhow!("ws handshake flush timeout"))??;

    let (read_half, mut write_half) = stream.into_split();
    let mut ws_reader = WsFrameReader::new(read_half, leftover);
    let ws_sampler = crate::traffic::RateSampler::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let payload = if path == "/traffic" {
                    let (up, down) = ws_sampler.sample();
                    serde_json::to_vec(&json!({ "up": up, "down": down }))
                        .unwrap_or_else(|_| b"{\"up\":0,\"down\":0}".to_vec())
                } else {
                    serde_json::to_vec(&connections_snapshot_json())
                        .unwrap_or_else(|_| b"{}".to_vec())
                };
                let frame = encode_ws_frame(0x1, &payload);
                if tokio::time::timeout(IO_TIMEOUT, write_half.write_all(&frame))
                    .await
                    .map_err(|_| anyhow!("ws write timeout"))
                    .and_then(|r| r.map_err(Into::into))
                    .is_err()
                {
                    break;
                }
                if tokio::time::timeout(IO_TIMEOUT, write_half.flush())
                    .await
                    .map_err(|_| anyhow!("ws flush timeout"))
                    .and_then(|r| r.map_err(Into::into))
                    .is_err()
                {
                    break;
                }
            }
            frame = ws_reader.next_frame() => {
                match frame {
                    Ok(Some((0x9, payload))) => {
                        // Ping -> Pong with identical payload.
                        let pong = encode_ws_frame(0xA, &payload);
                        if tokio::time::timeout(IO_TIMEOUT, write_half.write_all(&pong))
                            .await
                            .map_err(|_| anyhow!("ws pong write timeout"))
                            .and_then(|r| r.map_err(Into::into))
                            .is_err()
                        {
                            break;
                        }
                        if tokio::time::timeout(IO_TIMEOUT, write_half.flush())
                            .await
                            .map_err(|_| anyhow!("ws pong flush timeout"))
                            .and_then(|r| r.map_err(Into::into))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Some((0x8, payload))) => {
                        // Close -> echo status code if present and exit cleanly.
                        let close_payload = if payload.len() >= 2 { &payload[..2] } else { &[] };
                        let close = encode_ws_frame(0x8, close_payload);
                        let _ = tokio::time::timeout(IO_TIMEOUT, write_half.write_all(&close)).await;
                        let _ = tokio::time::timeout(IO_TIMEOUT, write_half.flush()).await;
                        break;
                    }
                    Ok(Some(_)) => {
                        // Ignore Pong and client data frames.
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }

    let _ = write_half.shutdown().await;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, api: Arc<ClashApi>) -> Result<()> {
    let (req, leftover) = match read_http_request(&mut stream).await {
        Ok(Some(v)) => v,
        Ok(None) => return Ok(()),
        Err(e) => {
            let resp = HttpResponse::bad_request(&e.to_string());
            return write_http_response(&mut stream, &resp).await;
        }
    };

    let path = req.target.split('?').next().unwrap_or(&req.target);
    if (path == "/traffic" || path == "/connections")
        && req.method != "OPTIONS"
        && is_ws_upgrade_attempt(&req)
    {
        return handle_ws_upgrade(stream, &api, &req, path, leftover).await;
    }

    let resp = match api.dispatch_async(&req).await {
        Some(resp) => resp,
        None => api.dispatch(&req),
    };
    write_http_response(&mut stream, &resp).await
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
        // DELETE /connections/{id}: implemented; unknown id returns 404.
        let resp = api.dispatch(&req("DELETE", "/connections/abc-123", &[], b""));
        assert_eq!(resp.status, 404);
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
    fn api04_websocket_endpoints_are_501_in_sync_dispatch() {
        let api = test_api(false);
        // /logs and /memory remain unimplemented everywhere (501);
        // /traffic and /connections WS upgrades require the async server path
        // (501 in sync dispatch, real RFC6455 101 in handle_connection).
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
            assert_eq!(
                resp.status, 501,
                "{path} must not fake a WS stream in sync dispatch"
            );
        }
        // Non-WS /logs and /memory stay 501 as well.
        for path in ["/logs", "/memory"] {
            let resp = api.dispatch(&req("GET", path, &[], b""));
            assert_eq!(resp.status, 501, "{path} must remain 501");
        }
    }

    fn test_api_with_secret(secret: &str) -> Arc<ClashApi> {
        let cfg = json!({
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:0",
                    "secret": secret
                }
            },
            "outbounds": [{ "type": "direct", "tag": "direct" }]
        });
        ClashApi::from_config(&cfg, Registry::default())
            .expect("clash api config")
            .expect("clash api present")
    }

    #[test]
    fn ws_frame_encoding_and_parsing_all_length_tiers() {
        for len in [0usize, 1, 125, 126, 1024, 65_535, 65_536] {
            let payload = vec![0x5Au8; len];
            let frame = encode_ws_frame(0x1, &payload);
            assert_eq!(frame[0], 0x81);
            if len < 126 {
                assert_eq!(frame[1], len as u8);
                assert_eq!(frame.len(), 2 + len);
            } else if len <= 65_535 {
                assert_eq!(frame[1], 126);
                assert_eq!(u16::from_be_bytes([frame[2], frame[3]]) as usize, len);
                assert_eq!(frame.len(), 4 + len);
            } else {
                assert_eq!(frame[1], 127);
                assert_eq!(
                    u64::from_be_bytes(frame[2..10].try_into().unwrap()) as usize,
                    len
                );
                assert_eq!(frame.len(), 10 + len);
            }
        }
        // RFC6455 section 1.3 test vector for Sec-WebSocket-Accept.
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn connections_snapshot_and_delete_via_dispatch() {
        let api = test_api(false);
        let before_ids: std::collections::HashSet<String> = crate::traffic::snapshot()
            .into_iter()
            .map(|c| c.id)
            .collect();

        // Spawn a live counted relay.
        let permit = crate::relay::try_acquire_established().expect("established permit");
        let (mut ca, mut ra) = tokio::io::duplex(65_536);
        let (mut cb, mut rb) = tokio::io::duplex(65_536);
        let task = tokio::spawn(async move {
            crate::relay::relay_bidirectional_with_permit(&mut ra, &mut rb, permit).await
        });

        // Transfer distinct upload (a->b) and download (b->a) byte counts.
        ca.write_all(&vec![b'a'; 777]).await.unwrap();
        let mut buf_up = vec![0u8; 777];
        cb.read_exact(&mut buf_up).await.unwrap();
        cb.write_all(&vec![b'b'; 1234]).await.unwrap();
        let mut buf_dn = vec![0u8; 1234];
        ca.read_exact(&mut buf_dn).await.unwrap();

        // Find our connection via GET /connections.
        let mut conn_id = None;
        for _ in 0..50 {
            let resp = api.dispatch(&req("GET", "/connections", &[], b""));
            assert_eq!(resp.status, 200);
            let body: Value = serde_json::from_slice(resp.body.as_ref().unwrap()).unwrap();
            assert!(body["uploadTotal"].is_u64());
            assert!(body["downloadTotal"].is_u64());
            if let Some(arr) = body["connections"].as_array() {
                if let Some(found) = arr.iter().find(|c| {
                    let id = c["id"].as_str().unwrap_or("");
                    !before_ids.contains(id) && c["upload"] == 777 && c["download"] == 1234
                }) {
                    assert_eq!(found["metadata"]["network"], "tcp");
                    assert_eq!(found["metadata"]["host"], "");
                    assert!(found["start"].as_str().unwrap_or("").ends_with('Z'));
                    conn_id = Some(found["id"].as_str().unwrap().to_string());
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let id = conn_id.expect("live relay must appear in GET /connections");

        // GET /connections/{id} returns single connection JSON.
        let single = api.dispatch(&req("GET", &format!("/connections/{id}"), &[], b""));
        assert_eq!(single.status, 200);
        let sj: Value = serde_json::from_slice(single.body.as_ref().unwrap()).unwrap();
        assert_eq!(sj["id"], id);
        assert_eq!(sj["upload"], 777);
        assert_eq!(sj["download"], 1234);

        // DELETE /connections/{id} terminates the idle relay promptly.
        let del = api.dispatch(&req("DELETE", &format!("/connections/{id}"), &[], b""));
        assert_eq!(del.status, 204);
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("DELETE /connections/{id} must terminate idle relay promptly")
            .unwrap()
            .unwrap();
        assert_eq!(res, (777, 1234));

        // After relay ends, connection disappears and GET/DELETE return 404.
        let gone = api.dispatch(&req("GET", &format!("/connections/{id}"), &[], b""));
        assert_eq!(gone.status, 404);
        let del_again = api.dispatch(&req("DELETE", &format!("/connections/{id}"), &[], b""));
        assert_eq!(del_again.status, 404);
        drop((ca, cb));
    }

    #[test]
    fn get_traffic_reports_real_directional_rate() {
        let api = test_api(false);
        // First call initializes baseline and returns numeric up/down.
        let r0 = api.dispatch(&req("GET", "/traffic", &[], b""));
        assert_eq!(r0.status, 200);
        let j0: Value = serde_json::from_slice(r0.body.as_ref().unwrap()).unwrap();
        assert!(j0["up"].is_u64());
        assert!(j0["down"].is_u64());

        // Inject upload bytes and set last sample 1 second earlier deterministically.
        let (up0, down0) = crate::traffic::totals();
        let guard = crate::traffic::register_guard();
        crate::traffic::add(guard.entry(), 50_000, 0);
        api.rate_sampler.set_last_for_test(
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(std::time::Instant::now),
            up0,
            down0,
        );
        let r1 = api.dispatch(&req("GET", "/traffic", &[], b""));
        assert_eq!(r1.status, 200);
        let j1: Value = serde_json::from_slice(r1.body.as_ref().unwrap()).unwrap();
        assert!(
            j1["up"].as_u64().unwrap() >= 40_000,
            "expected upload rate > 0, got {j1}"
        );

        // Now inject download bytes and sample again.
        let (up1, down1) = crate::traffic::totals();
        crate::traffic::add(guard.entry(), 0, 80_000);
        api.rate_sampler.set_last_for_test(
            std::time::Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(std::time::Instant::now),
            up1,
            down1,
        );
        let r2 = api.dispatch(&req("GET", "/traffic", &[], b""));
        assert_eq!(r2.status, 200);
        let j2: Value = serde_json::from_slice(r2.body.as_ref().unwrap()).unwrap();
        assert!(
            j2["down"].as_u64().unwrap() >= 60_000,
            "expected download rate > 0, got {j2}"
        );
        drop(guard);
    }

    async fn read_ws_http_head(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        loop {
            if let Some(pos) = find_header_end(&buf) {
                let head = String::from_utf8(buf[..pos].to_vec()).unwrap();
                let rest = buf[pos + 4..].to_vec();
                return (head, rest);
            }
            let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
                .await
                .expect("read ws head timeout")
                .unwrap();
            assert!(n > 0, "unexpected EOF reading ws head");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn build_masked_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = Vec::with_capacity(6 + payload.len());
        out.push(0x80 | (opcode & 0x0F));
        assert!(payload.len() < 126);
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    #[tokio::test]
    async fn websocket_traffic_and_connections_stream_and_control_frames() {
        let api = test_api(false);
        let (addr, handle) = api.spawn().await.expect("spawn clash api");

        // 1. /traffic WS upgrade + RFC6455 accept key + first text frame + ping/pong + close.
        let mut s = TcpStream::connect(addr).await.unwrap();
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        let req_str = format!(
            "GET /traffic HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req_str.as_bytes()).await.unwrap();
        let (head, leftover) = read_ws_http_head(&mut s).await;
        assert!(
            head.starts_with("HTTP/1.1 101 "),
            "expected 101 Switching Protocols, got: {head}"
        );
        assert!(
            head.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")),
            "missing/wrong Sec-WebSocket-Accept: {head}"
        );

        let (read_half, mut write_half) = s.into_split();
        let mut reader = WsFrameReader::new(read_half, leftover);
        let (op, payload) = tokio::time::timeout(Duration::from_secs(3), reader.next_frame())
            .await
            .expect("first /traffic ws frame timeout")
            .unwrap()
            .expect("expected ws text frame");
        assert_eq!(op, 0x1, "expected text frame");
        let j: Value = serde_json::from_slice(&payload).unwrap();
        assert!(j["up"].is_u64(), "up must be numeric: {j}");
        assert!(j["down"].is_u64(), "down must be numeric: {j}");

        // Send masked Ping -> expect Pong with identical payload.
        let ping = build_masked_client_frame(0x9, b"ping-data");
        write_half.write_all(&ping).await.unwrap();
        loop {
            let (op, p) = tokio::time::timeout(Duration::from_secs(3), reader.next_frame())
                .await
                .expect("pong timeout")
                .unwrap()
                .expect("expected pong frame");
            if op == 0xA {
                assert_eq!(p, b"ping-data");
                break;
            }
        }

        // Send masked Close -> expect Close reply and clean EOF.
        let close = build_masked_client_frame(0x8, &1000u16.to_be_bytes());
        write_half.write_all(&close).await.unwrap();
        loop {
            let (op, p) = tokio::time::timeout(Duration::from_secs(3), reader.next_frame())
                .await
                .expect("close reply timeout")
                .unwrap()
                .expect("expected close frame");
            if op == 0x8 {
                assert_eq!(p, 1000u16.to_be_bytes());
                break;
            }
        }

        // 2. /connections WS upgrade + first text frame has downloadTotal/uploadTotal/connections.
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let req2 = format!(
            "GET /connections HTTP/1.1\r\nHost: {addr}\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let (head2, leftover2) = read_ws_http_head(&mut s2).await;
        assert!(head2.starts_with("HTTP/1.1 101 "));
        let (r2, _w2) = s2.into_split();
        let mut reader2 = WsFrameReader::new(r2, leftover2);
        let (op2, payload2) = tokio::time::timeout(Duration::from_secs(3), reader2.next_frame())
            .await
            .expect("first /connections ws frame timeout")
            .unwrap()
            .expect("expected /connections text frame");
        assert_eq!(op2, 0x1);
        let cj: Value = serde_json::from_slice(&payload2).unwrap();
        assert!(cj["downloadTotal"].is_u64());
        assert!(cj["uploadTotal"].is_u64());
        assert!(cj["connections"].is_array());

        // 3. Malformed WS upgrade (missing Sec-WebSocket-Key) -> 400.
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        let bad_req = format!(
            "GET /traffic HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
        );
        s3.write_all(bad_req.as_bytes()).await.unwrap();
        let (head3, _) = read_ws_http_head(&mut s3).await;
        assert!(
            head3.starts_with("HTTP/1.1 400 "),
            "expected 400 for missing key, got: {head3}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn traffic_and_connections_auth_enforcement_rest_and_ws() {
        let api = test_api_with_secret("s3cr3t");
        let (addr, handle) = api
            .clone()
            .spawn()
            .await
            .expect("spawn clash api with secret");

        // Plain GET without auth -> 401.
        for ep in ["/traffic", "/connections", "/traffic?token=s3cr3t"] {
            let resp = api.dispatch(&req("GET", ep, &[], b""));
            assert_eq!(
                resp.status, 401,
                "{ep} must require Bearer auth on plain REST"
            );
        }

        // WS upgrade without auth -> 401 BEFORE 101.
        for ep in ["/traffic", "/connections"] {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let raw = format!(
                "GET {ep} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(raw.as_bytes()).await.unwrap();
            let (head, _) = read_ws_http_head(&mut s).await;
            assert!(
                head.starts_with("HTTP/1.1 401 "),
                "WS {ep} without auth must return 401, got: {head}"
            );
        }

        // WS upgrade with ?token=s3cr3t -> 101 + valid first frame.
        let mut s_tok = TcpStream::connect(addr).await.unwrap();
        let raw_tok = format!(
            "GET /traffic?token=s3cr3t HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s_tok.write_all(raw_tok.as_bytes()).await.unwrap();
        let (head_tok, leftover_tok) = read_ws_http_head(&mut s_tok).await;
        assert!(
            head_tok.starts_with("HTTP/1.1 101 "),
            "WS ?token= auth must upgrade, got: {head_tok}"
        );
        let (rt, _wt) = s_tok.into_split();
        let mut reader_t = WsFrameReader::new(rt, leftover_tok);
        let (op, payload) = tokio::time::timeout(Duration::from_secs(3), reader_t.next_frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(op, 0x1);
        let j: Value = serde_json::from_slice(&payload).unwrap();
        assert!(j["up"].is_u64() && j["down"].is_u64());

        // WS upgrade with Authorization: Bearer s3cr3t -> 101.
        let mut s_hdr = TcpStream::connect(addr).await.unwrap();
        let raw_hdr = format!(
            "GET /connections HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer s3cr3t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s_hdr.write_all(raw_hdr.as_bytes()).await.unwrap();
        let (head_hdr, _) = read_ws_http_head(&mut s_hdr).await;
        assert!(
            head_hdr.starts_with("HTTP/1.1 101 "),
            "WS Bearer auth must upgrade, got: {head_hdr}"
        );

        handle.abort();
    }

    #[test]
    fn from_config_and_snapshot_reject_malformed_types_and_ranges() {
        let with_clash = |extra: Value| -> Value {
            let mut obj = json!({
                "experimental": { "clash_api": { "external_controller": "127.0.0.1:0" } }
            });
            if let (Some(dst), Some(src)) = (obj.as_object_mut(), extra.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
            obj
        };

        // Non-object top-level config rejects on both ConfigSnapshot and ClashApi.
        for bad_root in [json!(null), json!([]), json!("cfg"), json!(42)] {
            assert!(
                ConfigSnapshot::from_config(&bad_root).is_err(),
                "ConfigSnapshot must reject non-object root {bad_root}"
            );
            assert!(
                ClashApi::from_config(&bad_root, Registry::default()).is_err(),
                "ClashApi::from_config must reject non-object root {bad_root}"
            );
        }

        // Malformed inbounds / listen_port / type / listen / log / route must all
        // fail loud on direct ClashApi::from_config (matching Engine::new).
        let bad_cases: &[(&str, Value)] = &[
            ("inbounds object", json!({ "inbounds": {} })),
            ("inbounds string", json!({ "inbounds": "socks" })),
            ("inbounds int", json!({ "inbounds": 123 })),
            ("inbounds item int", json!({ "inbounds": [123] })),
            ("inbounds item string", json!({ "inbounds": ["socks"] })),
            ("inbounds item null", json!({ "inbounds": [null] })),
            (
                "listen_port string",
                json!({ "inbounds": [{ "type": "socks", "listen_port": "1080" }] }),
            ),
            (
                "listen_port negative",
                json!({ "inbounds": [{ "type": "socks", "listen_port": -1 }] }),
            ),
            (
                "listen_port bool",
                json!({ "inbounds": [{ "type": "http", "listen_port": true }] }),
            ),
            (
                "listen_port overflow u16",
                json!({ "inbounds": [{ "type": "mixed", "listen_port": 70000 }] }),
            ),
            (
                "listen_port 65536",
                json!({ "inbounds": [{ "type": "socks", "listen_port": 65536 }] }),
            ),
            (
                "inbound type int",
                json!({ "inbounds": [{ "type": 123, "listen_port": 1080 }] }),
            ),
            (
                "inbound listen int",
                json!({ "inbounds": [{ "type": "socks", "listen": 123, "listen_port": 1080 }] }),
            ),
            (
                "inbound listen bad ip",
                json!({ "inbounds": [{ "type": "socks", "listen": "not-an-ip", "listen_port": 1080 }] }),
            ),
            (
                "tun with listen_port",
                json!({ "inbounds": [{ "type": "tun", "listen_port": 1080 }] }),
            ),
            (
                "tun with listen",
                json!({ "inbounds": [{ "type": "tun", "listen": "127.0.0.1" }] }),
            ),
            ("log non-object", json!({ "log": "info" })),
            ("log.level non-string", json!({ "log": { "level": 123 } })),
            (
                "log.level unknown",
                json!({ "log": { "level": "verbose" } }),
            ),
            ("route non-object", json!({ "route": [] })),
            ("route.final non-string", json!({ "route": { "final": 1 } })),
            ("route.rules non-array", json!({ "route": { "rules": {} } })),
            (
                "route.rules item non-object",
                json!({ "route": { "rules": [123] } }),
            ),
            (
                "route.rules outbound non-string",
                json!({ "route": { "rules": [{ "outbound": 123 }] } }),
            ),
            (
                "route.rules action non-string",
                json!({ "route": { "rules": [{ "action": true }] } }),
            ),
            (
                "route.rules type non-string",
                json!({ "route": { "rules": [{ "type": 99 }] } }),
            ),
            (
                "route.rules mode non-string",
                json!({ "route": { "rules": [{ "type": "logical", "mode": 1 }] } }),
            ),
        ];

        for (label, extra) in bad_cases {
            let cfg = with_clash(extra.clone());
            // Verify shared `mode` is not mutated on failure.
            let mode = Arc::new(RwLock::new("direct".to_string()));
            let res = ClashApi::from_config_with_mode(&cfg, Registry::default(), mode.clone());
            assert!(
                res.is_err(),
                "ClashApi::from_config_with_mode must reject {label}: {cfg}"
            );
            assert_eq!(
                *mode.read().unwrap(),
                "direct",
                "failed ClashApi build must not mutate shared mode ({label})"
            );
            // Engine::new must also reject the exact same malformed config.
            assert!(
                crate::engine::Engine::new(&cfg).is_err(),
                "Engine::new must reject {label}: {cfg}"
            );
        }

        // Valid direct construction populates ConfigSnapshot & /configs & /rules accurately.
        let good = json!({
            "log": { "level": "debug" },
            "experimental": {
                "clash_api": { "external_controller": "127.0.0.1:0", "default_mode": "global" }
            },
            "inbounds": [
                { "type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 8080 },
                { "type": "socks", "tag": "socks-in", "listen": "::", "listen_port": 1080 },
                { "type": "mixed", "tag": "mixed-in", "listen": "", "listen_port": 7890 },
                { "type": "tun", "tag": "tun-in" }
            ],
            "route": {
                "final": "direct",
                "rules": [
                    { "domain_suffix": ["example.com"], "outbound": "direct" }
                ]
            }
        });
        let snap = ConfigSnapshot::from_config(&good).expect("valid snapshot");
        assert_eq!(snap.port, 8080);
        assert_eq!(snap.socks_port, 1080);
        assert_eq!(snap.mixed_port, 7890);
        assert!(snap.allow_lan);
        assert!(snap.ipv6);
        assert_eq!(snap.log_level, "debug");

        let api = ClashApi::from_config(&good, Registry::default())
            .expect("valid clash api")
            .expect("clash api present");
        let resp = api.dispatch(&req("GET", "/configs", &[], b""));
        assert_eq!(resp.status, 200);
        let body: Value = serde_json::from_slice(resp.body.as_ref().unwrap()).unwrap();
        assert_eq!(body["port"], 8080);
        assert_eq!(body["socks-port"], 1080);
        assert_eq!(body["mixed-port"], 7890);
        assert_eq!(body["allow-lan"], true);
        assert_eq!(body["ipv6"], true);
        assert_eq!(body["log-level"], "debug");
        assert_eq!(body["mode"], "global");

        let rules_resp = api.dispatch(&req("GET", "/rules", &[], b""));
        assert_eq!(rules_resp.status, 200);
        let rules_body: Value = serde_json::from_slice(rules_resp.body.as_ref().unwrap()).unwrap();
        assert_eq!(rules_body["rules"].as_array().unwrap().len(), 1);
    }
}

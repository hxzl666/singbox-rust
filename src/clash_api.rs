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
//! - `OPTIONS *` — CORS preflight honoring `access_control_allow_origin` and
//!   `access_control_allow_private_network`
//!
//! Explicitly unimplemented (`501 Not Implemented` JSON, never fake success):
//! - `PUT /configs` — config reload not implemented (API-01; was unconditional 204)
//! - `GET /connections` — live connection tracking not implemented
//! - `GET /proxies/{name}/delay`, `GET /group/{name}/delay` — active latency
//!   probing not implemented (API-02; proxy delay returns 404 first if the
//!   proxy does not exist). No TCP-only probe is reported as HTTP delay.
//! - `GET /traffic`, `GET /logs`, `GET /memory` — WebSocket streaming not
//!   implemented (API-04; 501 also when `Upgrade: websocket` is sent, no
//!   write-only socket pretending to be a stream)

use crate::core::{arr, kind_of, s, u, Registry};
use anyhow::{anyhow, Result};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub const CLASH_API_KEYS: &[&str] = &[
    "external_controller",
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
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

const CLASH_API_UNSUPPORTED_KEYS: &[&str] = &[
    "external_ui",
    "external_ui_download_url",
    "external_ui_download_detour",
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
    if host.is_empty() {
        return Err(anyhow!(
            "experimental.clash_api.external_controller: missing host in '{raw}'"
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
        if CLASH_API_UNSUPPORTED_KEYS.contains(&ks) && is_non_default(val) {
            return Err(anyhow!(
                "experimental.clash_api.{k} is not implemented in this kernel"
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
    registry: Registry,
    mode: Arc<RwLock<String>>,
    snapshot: ConfigSnapshot,
    rules: Vec<Value>,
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
        let Some(raw) = cfg
            .get("experimental")
            .and_then(|e| e.get("clash_api"))
            .filter(|v| !v.is_null())
        else {
            return Ok(None);
        };
        let parsed = parse_and_validate(raw)?;
        *mode.write().unwrap() = parsed.default_mode.clone();
        let snapshot = ConfigSnapshot::from_config(cfg);
        let rules = build_rules_list(cfg);
        Ok(Some(Arc::new(Self {
            cfg: parsed,
            registry,
            mode,
            snapshot,
            rules,
        })))
    }

    pub fn listen_addr(&self) -> Option<&str> {
        self.cfg.external_controller.as_deref()
    }

    pub fn mode(&self) -> String {
        self.mode.read().unwrap().clone()
    }

    /// Bind the configured `external_controller` address and serve HTTP/1.1 requests.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let addr = self
            .cfg
            .external_controller
            .as_deref()
            .ok_or_else(|| anyhow!("clash_api: external_controller not configured"))?;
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
                        "premium": true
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
                    // API-02: mihomo group delay endpoint; explicit 501
                    // instead of a misleading 404 or TCP-only probe.
                    match rest.strip_suffix("/delay") {
                        Some(encoded) if !encoded.is_empty() && !encoded.contains('/') => {
                            if req.method != "GET" {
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
                                            "message": "group delay test is not implemented in this kernel"
                                        }),
                                    ),
                                }
                            }
                        }
                        _ => HttpResponse::not_found("not found"),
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
        HttpResponse::json(200, "OK", &json!({ "proxies": Value::Object(map) }))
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
                    "message": "proxy delay test is not implemented in this kernel"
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
                    Some(Ok(())) => HttpResponse::no_content(),
                    Some(Err(e)) => HttpResponse::bad_request(&e.to_string()),
                }
            }
            _ => HttpResponse::method_not_allowed(),
        }
    }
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
        Ok(Some(req)) => api.dispatch(&req),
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
    fn api02_delay_endpoints_are_explicit_501() {
        let api = test_api(true);
        // Existing proxy: 501, never a TCP-only "delay" number.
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

//! Clash API + cache_file (P0 of the 2026-12-28 feature-gap assessment).
//!
//! Implemented against sing-box v1.14.11 / mihomo REST shapes:
//! `GET /`, `/version`, `/configs` (+`PATCH` mode), `/proxies`,
//! `/proxies/{name}` (+`PUT` selector switch, `/delay`), `/group`,
//! `/rules`, `/connections` (+`DELETE`), `/traffic`, `/logs`,
//! `/dns/query`, `/providers/proxies`, `/providers/rules`, static
//! `external_ui` under `/ui/`, Bearer-secret auth, CORS allowlist, and
//! WebSocket upgrade for `/traffic`/`/logs`/`/connections`.
//!
//! Cache file: atomic JSON store (tmp + rename) namespaced by `cache_id`,
//! persisting clash mode, selector choices and FakeIP mappings. A corrupt
//! file is moved aside (`<path>.corrupt-<ts>`) and the kernel starts with
//! an empty cache instead of crashing or silently discarding it.
//!
//! Honest limits (documented in docs/FEATURE-GAP.md): the kernel has no
//! per-connection traffic accounting yet, so `/traffic` and `/connections`
//! report real zeroes/empty lists rather than fabricated numbers; the
//! on-disk format is this kernel's JSON, not upstream's bbolt `cache.db`
//! (point `path` at a dedicated file, default name kept for config compat).

use crate::compat::{clash_mode, set_clash_mode, ClashApiConfig};
use crate::core::{arr, kind_of, s, tag_of, Addr};
use crate::route::Router;
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
                mode: ns.get("mode").and_then(|x| x.as_str()).map(|x| x.to_string()),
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

// ---------------------------------------------------------------------------
// Runtime state handed to the API server
// ---------------------------------------------------------------------------

pub struct ClashState {
    pub cfg: ClashApiConfig,
    pub store: Option<Arc<CacheStore>>,
    pub router: Arc<Router>,
    /// (tag, kind, members) for every outbound/endpoint, config order.
    pub outbounds: Vec<(String, String, Vec<String>)>,
    pub rules: Vec<Value>,
    pub mode_list: Vec<String>,
    pub final_outbound: String,
    pub mixed_port: u16,
    pub socks_port: u16,
    pub http_port: u16,
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub log_level: String,
}

impl ClashState {
    pub fn from_config(
        cfg: &Value,
        api: ClashApiConfig,
        store: Option<Arc<CacheStore>>,
        router: Arc<Router>,
    ) -> Self {
        let mut outbounds = Vec::new();
        for v in arr(cfg, "outbounds").into_iter().chain(arr(cfg, "endpoints")) {
            let members = arr(v, "outbounds")
                .iter()
                .filter_map(|m| m.as_str().map(|x| x.to_string()))
                .collect();
            outbounds.push((tag_of(v), kind_of(v), members));
        }
        let rules = cfg
            .get("route")
            .map(|r| arr(r, "rules").into_iter().cloned().collect())
            .unwrap_or_default();
        let (mut mixed, mut socks, mut http, mut redir, mut tproxy) = (0, 0, 0, 0, 0);
        for v in arr(cfg, "inbounds") {
            let port = crate::core::u(v, "listen_port").unwrap_or(0) as u16;
            match kind_of(v).as_str() {
                "mixed" => mixed = port,
                "socks" => socks = port,
                "http" => http = port,
                "redirect" => redir = port,
                "tproxy" => tproxy = port,
                _ => {}
            }
        }
        let mut mode_list = vec!["Rule".to_string()];
        for r in &rules {
            if let Some(m) = s(r, "clash_mode") {
                if !mode_list.iter().any(|x| x.eq_ignore_ascii_case(m)) {
                    mode_list.push(m.to_string());
                }
            }
        }
        let final_outbound = cfg
            .get("route")
            .and_then(|r| s(r, "final"))
            .unwrap_or("")
            .to_string();
        let log_level = cfg
            .get("log")
            .and_then(|l| s(l, "level"))
            .unwrap_or("info")
            .to_string();
        Self {
            cfg: api,
            store,
            router,
            outbounds,
            rules,
            mode_list,
            final_outbound,
            mixed_port: mixed,
            socks_port: socks,
            http_port: http,
            redir_port: redir,
            tproxy_port: tproxy,
            log_level,
        }
    }

    fn proxy_json(&self, tag: &str, kind: &str, members: &[String]) -> Value {
        // Upstream 1.14 shape: groups carry now/all, leaves do not.
        if kind == "selector" || kind == "urltest" {
            let now = crate::outbound_basic::selector_selected(tag)
                .or_else(|| members.first().cloned())
                .unwrap_or_default();
            json!({
                "type": clash_type(kind),
                "name": tag,
                "udp": true,
                "history": [],
                "now": now,
                "all": members,
            })
        } else {
            json!({
                "type": clash_type(kind),
                "name": tag,
                "udp": true,
                "history": [],
            })
        }
    }

    fn mode_display(&self) -> String {
        let mode = clash_mode();
        if let Some(m) = self.mode_list.iter().find(|x| x.eq_ignore_ascii_case(&mode)) {
            return m.clone();
        }
        let mut c = mode.chars();
        match c.next() {
            Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            None => mode,
        }
    }
}

fn clash_type(kind: &str) -> String {
    match kind {
        "selector" => "Selector".into(),
        "urltest" => "URLTest".into(),
        "direct" => "Direct".into(),
        "block" => "Reject".into(),
        "dns" => "Dns".into(),
        other => {
            let mut c = other.chars();
            match c.next() {
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
                None => other.to_string(),
            }
        }
    }
}

/// Apply persisted mode/selector/fakeip at startup. Returns warnings for
/// entries that no longer match the config (never fatal, never silent).
pub fn restore(state: &ClashState) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut mode = state.cfg.default_mode.clone();
    if let Some(store) = &state.store {
        let ns = store.namespace();
        if state.cfg.store_mode {
            if let Some(m) = ns.mode {
                mode = m;
            }
        }
        if state.cfg.store_selected {
            for (sel, member) in &ns.selected {
                if let Err(e) = crate::outbound_basic::select_selector(sel, member) {
                    warnings.push(format!("cache_file: restore selector {sel}={member}: {e}"));
                }
            }
        }
        if state.cfg.cache.store_fakeip && !ns.fakeip.is_empty() {
            let restored = state.router.dns_client().restore_fakeip(&ns.fakeip);
            if restored == 0 {
                warnings.push(
                    "cache_file: stored fakeip mappings did not match any fakeip pool".into(),
                );
            }
        }
    }
    if let Err(e) = set_clash_mode(&mode) {
        warnings.push(format!("clash mode '{mode}': {e}"));
        let _ = set_clash_mode("rule");
    }
    warnings
}

// ---------------------------------------------------------------------------
// HTTP / WebSocket server
// ---------------------------------------------------------------------------

pub async fn serve(state: Arc<ClashState>) -> Result<()> {
    // Periodic FakeIP persistence (allocation has no callback into here).
    if state.cfg.cache.store_fakeip {
        if let Some(store) = state.store.clone() {
            let router = state.router.clone();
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
    }
    if state.cfg.external_controller.is_empty() {
        // Cache-only mode: nothing to listen on, keep the saver alive.
        std::future::pending::<()>().await;
        return Ok(());
    }
    let listener = TcpListener::bind(&state.cfg.external_controller)
        .await
        .map_err(|e| anyhow!("clash_api external_controller {}: {e}", state.cfg.external_controller))?;
    tracing::info!("clash api listening on {}", state.cfg.external_controller);
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // Transient accept errors (EMFILE/ECONNABORTED) must not
                // permanently down the API server.
                tracing::warn!("clash api accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_conn(stream, st).await;
        });
    }
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> Result<Option<Request>> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > 65536 {
            return Err(anyhow!("clash api: request header too large"));
        }
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp)).await??;
        if n == 0 {
            return Ok(None);
        }
        raw.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            // Bare CR/LF inside a value would allow response splitting
            // when echoed (e.g. Origin -> Access-Control-Allow-Origin).
            if v.contains('\r') || v.contains('\n') {
                continue;
            }
            headers.insert(k.trim().to_ascii_lowercase(), v.to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > 1_048_576 {
        return Err(anyhow!("clash api: request body too large"));
    }
    let mut body = raw[hdr_end + 4..].to_vec();
    while body.len() < content_length {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp)).await??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (target, HashMap::new()),
    };
    Ok(Some(Request {
        method,
        // Keep the path percent-encoded; decode per segment so tags
        // containing %2F survive routing.
        path,
        query,
        headers,
        body,
    }))
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((percent_decode(k), percent_decode(&v.replace('+', " "))))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            // Byte-based hex decode: slicing &s[i+1..i+3] can split a
            // multi-byte char after '%' and panic on untrusted input.
            let hex = |c: u8| -> Option<u8> {
                match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let b = (hi << 4) | lo;
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn authorized(state: &ClashState, req: &Request) -> bool {
    if state.cfg.secret.is_empty() {
        return true;
    }
    if let Some(auth) = req.headers.get("authorization") {
        if auth == &format!("Bearer {}", state.cfg.secret) {
            return true;
        }
    }
    // WebSocket clients cannot set headers; mihomo accepts ?token=.
    req.query.get("token").map(|t| t == &state.cfg.secret).unwrap_or(false)
}

async fn respond(
    stream: &mut TcpStream,
    state: &ClashState,
    req: &Request,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(origin) = req.headers.get("origin") {
        let allowed = &state.cfg.access_control_allow_origin;
        if allowed.is_empty() || allowed.iter().any(|o| o == "*" || o == origin) {
            head.push_str(&format!("Access-Control-Allow-Origin: {origin}\r\n"));
            head.push_str("Access-Control-Allow-Methods: GET, PUT, PATCH, DELETE, OPTIONS\r\n");
            head.push_str("Access-Control-Allow-Headers: Content-Type, Authorization\r\n");
            if state.cfg.access_control_allow_private_network {
                head.push_str("Access-Control-Allow-Private-Network: true\r\n");
            }
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn respond_json(
    stream: &mut TcpStream,
    state: &ClashState,
    req: &Request,
    status: u16,
    v: &Value,
) -> Result<()> {
    respond(stream, state, req, status, "application/json", v.to_string().as_bytes()).await
}

async fn handle_conn(mut stream: TcpStream, state: Arc<ClashState>) -> Result<()> {
    let Some(req) = read_request(&mut stream).await? else {
        return Ok(());
    };
    if req.method == "OPTIONS" {
        return respond(&mut stream, &state, &req, 204, "text/plain", b"").await;
    }
    // Static UI is served without auth (mihomo behaviour); API is not.
    if req.path == "/ui" || req.path.starts_with("/ui/") {
        return serve_ui(&mut stream, &state, &req).await;
    }
    if !authorized(&state, &req) {
        return respond_json(
            &mut stream,
            &state,
            &req,
            401,
            &json!({"message": "Unauthorized"}),
        )
        .await;
    }
    let is_ws = req
        .headers
        .get("upgrade")
        .map(|u| u.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if is_ws && matches!(req.path.as_str(), "/traffic" | "/logs" | "/connections") {
        return serve_ws(&mut stream, &state, &req).await;
    }
    route(&mut stream, &state, &req).await
}

async fn route(stream: &mut TcpStream, state: &ClashState, req: &Request) -> Result<()> {
    let path = req.path.as_str();
    match (req.method.as_str(), path) {
        ("GET", "/") => respond_json(stream, state, req, 200, &json!({"hello": "clash"})).await,
        ("GET", "/version") => {
            respond_json(
                stream,
                state,
                req,
                200,
                &json!({"meta": true, "premium": true, "version": format!("singbox-rust {}", env!("CARGO_PKG_VERSION"))}),
            )
            .await
        }
        ("GET", "/configs") => {
            // Upstream 1.14 shape (ports are reported as 0 upstream;
            // dashboards key off mode/mode-list/log-level).
            respond_json(
                stream,
                state,
                req,
                200,
                &json!({
                    "port": 0,
                    "socks-port": 0,
                    "redir-port": 0,
                    "tproxy-port": 0,
                    "mixed-port": 0,
                    "allow-lan": false,
                    "bind-address": "*",
                    "mode": state.mode_display(),
                    "mode-list": state.mode_list,
                    "log-level": state.log_level,
                    "ipv6": false,
                    "tun": null,
                }),
            )
            .await
        }
        ("PATCH", "/configs") => {
            let body: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    return respond_json(stream, state, req, 400, &json!({"message": "invalid json"})).await
                }
            };
            let Some(obj) = body.as_object() else {
                return respond_json(stream, state, req, 400, &json!({"message": "invalid json"})).await;
            };
            for k in obj.keys() {
                if k != "mode" {
                    return respond_json(
                        stream,
                        state,
                        req,
                        400,
                        &json!({"message": format!("PATCH /configs field '{k}' unsupported in this kernel (only mode is wired)")}),
                    )
                    .await;
                }
            }
            if let Some(mode) = obj.get("mode").and_then(|m| m.as_str()) {
                if let Err(e) = set_clash_mode(mode) {
                    return respond_json(stream, state, req, 400, &json!({"message": e.to_string()})).await;
                }
                if state.cfg.store_mode {
                    if let Some(store) = &state.store {
                        let _ = store.set_mode(&clash_mode());
                    }
                }
            }
            respond(stream, state, req, 204, "text/plain", b"").await
        }
        ("GET", "/proxies") => {
            let mut proxies = Map::new();
            for (tag, kind, members) in &state.outbounds {
                proxies.insert(tag.clone(), state.proxy_json(tag, kind, members));
            }
            // GLOBAL mirrors upstream: Fallback over the groups,
            // now = route final when it is a group.
            let groups: Vec<String> = state
                .outbounds
                .iter()
                .filter(|(_, k, _)| k == "selector" || k == "urltest")
                .map(|(t, _, _)| t.clone())
                .collect();
            let now = if groups.contains(&state.final_outbound) {
                state.final_outbound.clone()
            } else {
                groups.first().cloned().unwrap_or_default()
            };
            proxies.insert(
                "GLOBAL".into(),
                json!({"all": groups, "history": [], "name": "GLOBAL", "now": now,
                       "type": "Fallback", "udp": true}),
            );
            respond_json(stream, state, req, 200, &json!({"proxies": proxies})).await
        }
        ("GET", "/group") => {
            let groups: Vec<Value> = state
                .outbounds
                .iter()
                .filter(|(_, k, _)| k == "selector" || k == "urltest")
                .map(|(t, k, m)| state.proxy_json(t, k, m))
                .collect();
            respond_json(stream, state, req, 200, &json!({"proxies": groups})).await
        }
        ("GET", "/rules") => {
            // Upstream 1.14 shape: type "default", payload
            // "field=value", proxy "route(<outbound>)".
            let rules: Vec<Value> = state
                .rules
                .iter()
                .map(|r| {
                    let proxy = match s(r, "outbound") {
                        Some(o) => format!("route({o})"),
                        None => s(r, "action").unwrap_or("").to_string(),
                    };
                    json!({
                        "type": "default",
                        "payload": rule_payload(r),
                        "proxy": proxy,
                    })
                })
                .collect();
            respond_json(stream, state, req, 200, &json!({"rules": rules})).await
        }
        ("GET", "/connections") => {
            respond_json(
                stream,
                state,
                req,
                200,
                &json!({"downloadTotal": 0, "uploadTotal": 0, "connections": [], "memory": 0}),
            )
            .await
        }
        ("DELETE", "/connections") => respond(stream, state, req, 204, "text/plain", b"").await,
        ("GET", "/traffic") => stream_json_lines(stream, state, req, || json!({"up": 0, "down": 0})).await,
        ("GET", "/logs") => {
            stream_json_lines(stream, state, req, || {
                json!({"type": "info", "payload": "clash api log stream (kernel log forwarding not wired)"})
            })
            .await
        }
        ("GET", "/providers/proxies") => {
            respond_json(stream, state, req, 200, &json!({"providers": {}})).await
        }
        ("GET", "/providers/rules") => {
            respond_json(stream, state, req, 200, &json!({"providers": []})).await
        }
        ("GET", "/dns/query") => dns_query(stream, state, req).await,
        _ => {
            if let Some(name) = path.strip_prefix("/proxies/") {
                return proxy_route(stream, state, req, name).await;
            }
            if let Some(name) = path.strip_prefix("/group/") {
                return proxy_route(stream, state, req, name).await;
            }
            if req.method == "DELETE" && path.starts_with("/connections/") {
                return respond(stream, state, req, 204, "text/plain", b"").await;
            }
            respond_json(stream, state, req, 404, &json!({"message": "404 Not Found"})).await
        }
    }
}

fn rule_payload(r: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(obj) = r.as_object() {
        for (k, v) in obj {
            if matches!(k.as_str(), "outbound" | "action" | "type" | "invert" | "mode") {
                continue;
            }
            let val = match v {
                Value::String(x) => x.clone(),
                Value::Array(items) => items
                    .iter()
                    .map(|i| i.as_str().map(|x| x.to_string()).unwrap_or_else(|| i.to_string()))
                    .collect::<Vec<_>>()
                    .join(","),
                other => other.to_string(),
            };
            parts.push(format!("{k}={val}"));
        }
    }
    parts.join(", ")
}

async fn proxy_route(
    stream: &mut TcpStream,
    state: &ClashState,
    req: &Request,
    rest: &str,
) -> Result<()> {
    let (name_raw, sub) = match rest.split_once('/') {
        Some((n, s)) => (n, Some(s)),
        None => (rest, None),
    };
    let name = percent_decode(name_raw);
    let name = name.as_str();
    let found = state.outbounds.iter().find(|(t, _, _)| t == name);
    match (req.method.as_str(), sub) {
        ("GET", None) => match found {
            Some((t, k, m)) => {
                let v = state.proxy_json(t, k, m);
                respond_json(stream, state, req, 200, &v).await
            }
            None => respond_json(stream, state, req, 404, &json!({"message": "proxy not found"})).await,
        },
        ("PUT", None) => {
            let body: Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    return respond_json(stream, state, req, 400, &json!({"message": "invalid json"})).await
                }
            };
            let Some(member) = body.get("name").and_then(|n| n.as_str()) else {
                return respond_json(stream, state, req, 400, &json!({"message": "missing name"})).await;
            };
            match crate::outbound_basic::select_selector(name, member) {
                Ok(()) => {
                    if state.cfg.store_selected {
                        if let Some(store) = &state.store {
                            let _ = store.set_selected(name, member);
                        }
                    }
                    respond(stream, state, req, 204, "text/plain", b"").await
                }
                Err(e) => {
                    respond_json(stream, state, req, 400, &json!({"message": e.to_string()})).await
                }
            }
        }
        ("GET", Some("delay")) => {
            let Some((tag, _, _)) = found else {
                return respond_json(stream, state, req, 404, &json!({"message": "proxy not found"})).await;
            };
            let url = req
                .query
                .get("url")
                .cloned()
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
            let timeout_ms: u64 = req
                .query
                .get("timeout")
                .and_then(|t| t.parse().ok())
                .unwrap_or(5000);
            match probe_delay(state, tag, &url, timeout_ms).await {
                Ok(ms) => respond_json(stream, state, req, 200, &json!({"delay": ms})).await,
                Err(e) => {
                    respond_json(stream, state, req, 400, &json!({"message": e.to_string()})).await
                }
            }
        }
        _ => respond_json(stream, state, req, 404, &json!({"message": "404 Not Found"})).await,
    }
}

async fn probe_delay(state: &ClashState, tag: &str, url: &str, timeout_ms: u64) -> Result<u64> {
    let (host, port) = parse_url_host_port(url)?;
    let ob = state.router.registry_get(tag)?;
    let start = std::time::Instant::now();
    let dest = Addr::Domain(host, port);
    tokio::time::timeout(Duration::from_millis(timeout_ms.max(1)), ob.dial_tcp(&dest))
        .await
        .map_err(|_| anyhow!("delay probe timeout"))??;
    Ok(start.elapsed().as_millis() as u64)
}

fn parse_url_host_port(url: &str) -> Result<(String, u16)> {
    let (default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (443, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (80, r)
    } else {
        (80, url)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(anyhow!("invalid url {url}"));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Ok((h.trim_matches(['[', ']']).to_string(), port));
        }
    }
    Ok((authority.trim_matches(['[', ']']).to_string(), default_port))
}

async fn dns_query(stream: &mut TcpStream, state: &ClashState, req: &Request) -> Result<()> {
    let name = req.query.get("name").cloned().unwrap_or_default();
    if name.is_empty() {
        return respond_json(stream, state, req, 400, &json!({"message": "missing name"})).await;
    }
    let qtype = match req.query.get("type").map(|t| t.to_ascii_uppercase()).as_deref() {
        Some("AAAA") => 28,
        Some("CNAME") => 5,
        Some("TXT") => 16,
        Some("MX") => 15,
        _ => 1,
    };
    let query = crate::dns::build_query_pub(0, &name, qtype);
    let query = match query {
        Ok(q) => q,
        Err(e) => {
            return respond_json(stream, state, req, 400, &json!({"message": e.to_string()})).await
        }
    };
    match state.router.dns_client().exchange(&query).await {
        Ok(resp) => {
            let answers = crate::dns::parse_answers_pub(&resp);
            respond_json(
                stream,
                state,
                req,
                200,
                &json!({"Status": 0, "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
                        "Question": [{"name": name, "type": qtype}], "Answer": answers}),
            )
            .await
        }
        Err(e) => respond_json(stream, state, req, 400, &json!({"message": e.to_string()})).await,
    }
}

/// Chunked JSON-lines stream (mihomo `/traffic`, `/logs` without WS).
async fn stream_json_lines<F: Fn() -> Value>(
    stream: &mut TcpStream,
    state: &ClashState,
    req: &Request,
    make: F,
) -> Result<()> {
    let mut head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n".to_string();
    if let Some(origin) = req.headers.get("origin") {
        let allowed = &state.cfg.access_control_allow_origin;
        if allowed.is_empty() || allowed.iter().any(|o| o == "*" || o == origin) {
            head.push_str(&format!("Access-Control-Allow-Origin: {origin}\r\n"));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    loop {
        let line = format!("{}\n", make());
        let chunk = format!("{:x}\r\n{}\r\n", line.len(), line);
        if stream.write_all(chunk.as_bytes()).await.is_err() {
            break;
        }
        if stream.flush().await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

async fn serve_ws(stream: &mut TcpStream, state: &ClashState, req: &Request) -> Result<()> {
    let Some(key) = req.headers.get("sec-websocket-key") else {
        return respond_json(stream, state, req, 400, &json!({"message": "missing websocket key"})).await;
    };
    let mut hasher = Sha1::new();
    hasher.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    let accept = STANDARD.encode(hasher.finalize());
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    let payload_for = |path: &str| -> Value {
        match path {
            "/connections" => {
                json!({"downloadTotal": 0, "uploadTotal": 0, "connections": [], "memory": 0})
            }
            "/logs" => json!({"type": "info", "payload": "clash api log stream (kernel log forwarding not wired)"}),
            _ => json!({"up": 0, "down": 0}),
        }
    };
    let _ = state;
    loop {
        let text = payload_for(&req.path).to_string();
        let frame = ws_text_frame(text.as_bytes());
        if stream.write_all(&frame).await.is_err() {
            break;
        }
        if stream.flush().await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

fn ws_text_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x81u8];
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= 65535 {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

async fn serve_ui(stream: &mut TcpStream, state: &ClashState, req: &Request) -> Result<()> {
    if state.cfg.external_ui.is_empty() {
        return respond_json(stream, state, req, 404, &json!({"message": "external_ui not configured"})).await;
    }
    let rel = req.path.strip_prefix("/ui").unwrap_or("").trim_start_matches('/');
    let rel = percent_decode(rel);
    let rel = if rel.is_empty() { "index.html".to_string() } else { rel };
    let rel = rel.as_str();
    let root = Path::new(&state.cfg.external_ui);
    let file = root.join(rel);
    // Path traversal guard: canonical target must stay under root.
    let (Ok(root_c), Ok(file_c)) = (root.canonicalize(), file.canonicalize()) else {
        return respond_json(stream, state, req, 404, &json!({"message": "404 Not Found"})).await;
    };
    if !file_c.starts_with(&root_c) || !file_c.is_file() {
        return respond_json(stream, state, req, 404, &json!({"message": "404 Not Found"})).await;
    }
    let body = std::fs::read(&file_c)?;
    let ctype = match file_c.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "application/javascript",
        "css" => "text/css",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        _ => "application/octet-stream",
    };
    respond(stream, state, req, 200, ctype, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert!(other.namespace().mode.is_none(), "cache_id namespaces must isolate");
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
}

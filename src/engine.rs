use crate::core::*;
use crate::route::Router;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

pub struct Engine {
    pub router: Arc<Router>,
    pub registry: Registry,
    inbounds: Vec<Value>,
    clash_api: Option<Arc<crate::clash_api::ClashApi>>,
}

const GROUP_KINDS: &[&str] = &["selector", "urltest"];
/// Outbound types that honour the sing-box `detour` dial field in this
/// kernel. `detour` on any other type is an explicit error, never ignored.
const DETOUR_KINDS: &[&str] = &[
    "shadowsocks",
    "shadowtls",
    "snell",
    "mieru",
    "naive",
    "ssh",
    "sstp",
];
/// Inbound types handled by [`serve_inbound`]. Validated eagerly in
/// [`Engine::new`] so `check` and `run` reject unknown inbound types
/// identically.
const KNOWN_INBOUND_KINDS: &[&str] = &[
    "socks",
    "http",
    "mixed",
    "shadowsocks",
    "shadowtls",
    "snell",
    "mieru",
    "vmess",
    "tun",
    "tproxy",
    "redirect",
    "hysteria",
    "hysteria2",
    "tuic",
    "vless",
    "trojan",
    "anytls",
    "naive",
    "sstp",
];

impl Engine {
    pub fn new(cfg: &Value) -> Result<Self> {
        Self::new_with_cache_mode(cfg, false)
    }

    fn new_with_cache_mode(cfg: &Value, readonly_cache: bool) -> Result<Self> {
        crate::validate::validate_config(cfg)?;
        // Explicit rejection of assessed-but-unsupported features
        // (tailscale/gVisor/Chrome parrot/v2ray_api/...) so check==run.
        crate::compat::validate_unsupported(cfg)?;
        let mut reg = Registry::default();
        let outbounds = arr_strict(cfg, "outbounds", "config")?;
        let endpoints = arr_strict(cfg, "endpoints", "config")?;
        let inbounds_arr = arr_strict(cfg, "inbounds", "config")?;
        let mut all: Vec<&Value> = outbounds.clone();
        all.extend(endpoints.iter().copied());
        // Validate uTLS and REALITY eagerly so `check` and `run` agree.
        for v in &all {
            if !v.is_object() {
                return Err(anyhow!("outbound must be an object, got {v}"));
            }
            let kind = s_strict(v, "type", "outbound")?.unwrap_or("");
            let _tag = s_strict(v, "tag", "outbound")?;
            let _detour = s_strict(v, "detour", "outbound")?;
            if let Some(tls) = v.get("tls").filter(|x| !x.is_null()) {
                if !tls.is_object() {
                    return Err(anyhow!("outbound tls must be an object, got {tls}"));
                }
                crate::tls_util::validate_utls(tls)?;
            }
            if kind != "naive" {
                crate::reality::validate_outbound(v)?;
            }
            // mieru/openvpn/warp `transport` is a string enum, not a
            // transport object; their builders parse it.
            if !matches!(kind, "mieru" | "openvpn" | "warp") {
                if let Some(tr) = v.get("transport").filter(|x| !x.is_null()) {
                    if !tr.is_object() {
                        return Err(anyhow!("outbound transport must be an object, got {tr}"));
                    }
                    if crate::xhttp::is_xhttp_transport(tr) {
                        crate::xhttp::validate(tr, &v.get("tls").cloned().unwrap_or(Value::Null))?;
                    }
                }
            }
        }
        let mut inbound_tags = Vec::with_capacity(inbounds_arr.len());
        for v in &inbounds_arr {
            if !v.is_object() {
                return Err(anyhow!("inbound must be an object, got {v}"));
            }
            inbound_tags.push(s_strict(v, "tag", "inbound")?.unwrap_or("").to_string());
        }
        for v in &inbounds_arr {
            let kind = s_strict(v, "type", "inbound")?.unwrap_or("");
            let tag = s_strict(v, "tag", "inbound")?.unwrap_or("");
            let _detour = s_strict(v, "detour", "inbound")?;
            let _listen_port = u16_strict(v, "listen_port", "inbound")?;
            if !KNOWN_INBOUND_KINDS.contains(&kind) {
                return Err(anyhow!("unsupported inbound type: {kind}"));
            }
            if let Some(tls) = v.get("tls").filter(|x| !x.is_null()) {
                if !tls.is_object() {
                    return Err(anyhow!("inbound tls must be an object, got {tls}"));
                }
                crate::tls_util::validate_utls(tls)?;
                if crate::tls_util::utls_enabled(tls) {
                    return Err(anyhow!(
                        "inbound {tag} ({kind}): tls.utls is client-only and not supported on inbounds"
                    ));
                }
            }
            crate::reality::validate_inbound(v)?;
            // mieru inbound `transport` is a string enum.
            if kind != "mieru" {
                if let Some(tr) = v.get("transport").filter(|x| !x.is_null()) {
                    if !tr.is_object() {
                        return Err(anyhow!("inbound transport must be an object, got {tr}"));
                    }
                    if crate::xhttp::is_xhttp_transport(tr) {
                        crate::xhttp::validate_inbound(
                            tr,
                            &v.get("tls").cloned().unwrap_or(Value::Null),
                        )?;
                    }
                }
            }
            match kind {
                "socks" | "http" | "mixed" => crate::inbound_local::validate_inbound(v)?,
                "tproxy" => crate::tun_in::validate_transparent_inbound(v, true)?,
                "redirect" => crate::tun_in::validate_transparent_inbound(v, false)?,
                "hysteria" => crate::proto_hysteria::validate_inbound(v)?,
                "hysteria2" | "tuic" => crate::quic_proto::validate_inbound(v)?,
                "shadowtls" => {
                    crate::proto_shadowtls::validate_inbound(v)?;
                    let detour = s_strict(v, "detour", "shadowtls inbound")?.unwrap_or("");
                    if !inbound_tags.iter().any(|t| t == detour) {
                        return Err(anyhow!(
                            "shadowtls inbound {tag}: detour inbound not found: {detour}"
                        ));
                    }
                }
                "snell" => crate::proto_snell::validate_inbound(v)?,
                "mieru" => crate::proto_mieru::validate_inbound(v)?,
                "naive" => crate::proto_naive::validate_inbound(v)?,
                "shadowsocks" => crate::proto_ss::validate_inbound(v)?,
                "anytls" => crate::proto_vless_trojan::validate_anytls_inbound(v)?,
                "tun" => crate::tun_in::validate_tun_inbound(v)?,
                "sstp" => crate::proto_sstp::validate_inbound_value(v)?,
                "vmess" | "vless" | "trojan" => {}
                other => return Err(anyhow!("unsupported inbound type: {other}")),
            }
        }
        if all.is_empty() {
            let v = serde_json::json!({"type":"direct","tag":"direct"});
            let ob = crate::outbound_basic::build(&v, &reg)?
                .ok_or_else(|| anyhow!("direct build failed"))?;
            reg.order.push("direct".into());
            reg.outbounds.insert("direct".into(), ob);
        }
        // Reject duplicate outbound/endpoint tags before dependency ordering.
        {
            let mut seen = std::collections::HashSet::new();
            for v in &all {
                let tag = s_strict(v, "tag", "outbound")?.unwrap_or("").to_string();
                if tag.is_empty() {
                    return Err(anyhow!("outbound missing tag: {v}"));
                }
                if !seen.insert(tag.clone()) {
                    return Err(anyhow!("duplicate outbound/endpoint tag '{tag}'"));
                }
            }
        }
        // Build in dependency order: a detour target (or group member)
        // must exist before the outbound that references it. sing-box
        // configs commonly list the inner outbound before its shadowtls
        // detour, so config order alone is not enough.
        let mut pending: Vec<&Value> = all.clone();
        loop {
            let mut progressed = false;
            let mut next: Vec<&Value> = Vec::new();
            for v in pending {
                let tag = s_strict(v, "tag", "outbound")?.unwrap_or("").to_string();
                let deps_ready = outbound_deps(v)?
                    .iter()
                    .all(|d| reg.outbounds.contains_key(d));
                if !deps_ready {
                    next.push(v);
                    continue;
                }
                let ob = build_outbound(v, &reg)?;
                reg.order.push(tag.clone());
                reg.outbounds.insert(tag, ob);
                progressed = true;
            }
            if next.is_empty() {
                break;
            }
            if !progressed {
                let mut tags = Vec::with_capacity(next.len());
                for v in &next {
                    tags.push(s_strict(v, "tag", "outbound")?.unwrap_or("").to_string());
                }
                return Err(anyhow!(
                    "outbound dependency cycle or missing detour/group member: {}",
                    tags.join(", ")
                ));
            }
            pending = next;
        }
        // Surface the one-time uTLS warning during config check as well as
        // run/dial (only after outbound build succeeds so protocols like naive
        // that forbid uTLS error out without emitting a shaping warn).
        for v in &all {
            if let Some(tls) = v.get("tls").filter(|x| !x.is_null()) {
                match s_strict(v, "type", "outbound")?.unwrap_or("") {
                    "hysteria" | "hysteria2" | "tuic" | "masque" => {
                        crate::tls_util::warn_utls_quic_if_enabled(tls);
                    }
                    "shadowtls" => {
                        crate::tls_util::warn_utls_shadowtls_if_enabled(tls);
                    }
                    _ => {
                        crate::tls_util::warn_utls_if_enabled(tls);
                    }
                }
            }
        }
        let cache_store = if let Some(compat) = crate::compat::parse_experimental(cfg)? {
            if compat.cache.enabled {
                Some(if readonly_cache {
                    crate::clash_api::CacheStore::open_readonly(
                        &compat.cache.path,
                        &compat.cache.cache_id,
                    )?
                } else {
                    crate::clash_api::CacheStore::open(
                        &compat.cache.path,
                        &compat.cache.cache_id,
                    )?
                })
            } else {
                None
            }
        } else {
            None
        };
        let router = Arc::new(Router::new_with_cache(
            cfg,
            reg.clone(),
            cache_store.clone(),
        )?);
        let dns_client = router.dns_client();
        dns_client.attach_registry(reg.clone());
        for tag in &reg.order {
            if let Some(ob) = reg.outbounds.get(tag) {
                ob.attach_router(router.clone());
                ob.attach_dns(dns_client.clone());
            }
        }
        let inbounds = inbounds_arr.into_iter().cloned().collect();
        // Single Clash API: dns-branch server + vmess cache_file/
        // external_ui/providers/dns-query grafted in clash_api.rs.
        let clash_api = crate::clash_api::ClashApi::from_config_with_router_and_store(
            cfg,
            reg.clone(),
            router.clone(),
            cache_store,
            readonly_cache,
        )?;
        Ok(Self {
            router,
            registry: reg,
            inbounds,
            clash_api,
        })
    }

    pub fn clash_api(&self) -> Option<Arc<crate::clash_api::ClashApi>> {
        self.clash_api.clone()
    }

    pub async fn run(self) -> Result<()> {
        if let Some(ref api) = self.clash_api {
            api.acquire_cache_lock()?;
        }
        // Endpoint-only configs (e.g. WireGuard server) have no
        // inbounds: start endpoints and serve until killed.
        let mut started_endpoint = false;
        for tag in &self.registry.order {
            if let Some(ob) = self.registry.outbounds.get(tag) {
                ob.start().await?;
                if ob.is_endpoint_server() {
                    started_endpoint = true;
                }
            }
        }
        let has_clash = self
            .clash_api
            .as_ref()
            .and_then(|a| a.listen_addr())
            .is_some();
        if self.inbounds.is_empty() && !has_clash {
            if started_endpoint {
                std::future::pending::<()>().await;
                return Ok(());
            }
            return Err(anyhow!("no inbounds configured"));
        }
        // Inbounds that are only a shadowtls detour target and carry no
        // listen_port of their own are not spawned as listeners; the
        // shadowtls inbound injects extracted streams into them.
        let mut detour_targets: Vec<String> = Vec::new();
        for v in &self.inbounds {
            if s_strict(v, "type", "inbound")?.unwrap_or("") == "shadowtls" {
                if let Some(d) = s_strict(v, "detour", "shadowtls inbound")? {
                    detour_targets.push(d.to_string());
                }
            }
        }
        let mut by_tag_map = HashMap::with_capacity(self.inbounds.len());
        for v in &self.inbounds {
            let tag = s_strict(v, "tag", "inbound")?.unwrap_or("").to_string();
            by_tag_map.insert(tag, v.clone());
        }
        let inbounds_by_tag: Arc<HashMap<String, Value>> = Arc::new(by_tag_map);
        let mut handles = tokio::task::JoinSet::new();
        if let Some(api) = self.clash_api {
            if api.needs_serve() {
                handles.spawn(async move { api.serve().await });
            }
        }
        for v in self.inbounds.clone() {
            let tag = s_strict(&v, "tag", "inbound")?.unwrap_or("");
            let has_listen_port = u16_strict(&v, "listen_port", "inbound")?.is_some();
            if detour_targets.iter().any(|t| t == tag) && !has_listen_port {
                continue;
            }
            let router = self.router.clone();
            let by_tag = inbounds_by_tag.clone();
            handles.spawn(async move { serve_inbound(v, router, by_tag).await });
        }
        if handles.is_empty() {
            return Err(anyhow!("no listenable inbounds configured"));
        }
        // First inbound to exit (error or clean) ends run(): a partial
        // config must never serve silently while a sibling failed to bind.
        let first = handles.join_next().await;
        handles.abort_all();
        match first {
            Some(Ok(Ok(()))) => Err(anyhow!("an inbound exited unexpectedly")),
            Some(Ok(Err(e))) => Err(e),
            Some(Err(e)) => Err(anyhow!("inbound task failed: {e}")),
            None => Ok(()),
        }
    }
}

/// Tags an outbound needs built before itself: its `detour` target and,
/// for selector/urltest groups, its members.
fn outbound_deps(v: &Value) -> Result<Vec<String>> {
    let mut deps = Vec::new();
    let kind = s_strict(v, "type", "outbound")?.unwrap_or("");
    if let Some(d) = s_strict(v, "detour", "outbound")?.filter(|x| !x.is_empty()) {
        deps.push(d.to_string());
    }
    if GROUP_KINDS.contains(&kind) {
        for (idx, m) in arr_strict(v, "outbounds", "outbound")?
            .into_iter()
            .enumerate()
        {
            let t = m
                .as_str()
                .ok_or_else(|| anyhow!("outbound outbounds[{idx}] must be a string, got {m}"))?;
            deps.push(t.to_string());
        }
    }
    if kind == "warp" {
        deps.extend(crate::warp::warp_outbound_deps(v)?);
    }
    Ok(deps)
}

fn build_outbound(v: &Value, reg: &Registry) -> Result<OutboundRef> {
    let kind = s_strict(v, "type", "outbound")?.unwrap_or("");
    if s_strict(v, "detour", "outbound")?
        .filter(|x| !x.is_empty())
        .is_some()
        && !DETOUR_KINDS.contains(&kind)
    {
        return Err(anyhow!(
            "detour unsupported for outbound type {kind} in this kernel"
        ));
    }
    if let Some(o) = crate::outbound_basic::build(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_ss::build_outbound(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_shadowtls::build_outbound(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_snell::build_outbound(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_mieru::build_outbound(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_naive::build_outbound(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_ssh::build_outbound(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_vless_trojan::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_vmess::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_hysteria::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::quic_proto::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::vpn::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::warp::build_outbound(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_tor::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_sstp::build_outbound(v, reg)? {
        return Ok(o);
    }
    Err(anyhow!("unsupported outbound type: {kind}"))
}

/// Inject an extracted stream into an inner inbound (shadowtls detour).
fn inject_stream(
    v: Value,
    stream: BoxStream,
    router: Arc<Router>,
) -> futures::future::BoxFuture<'static, Result<()>> {
    Box::pin(async move {
        match s_strict(&v, "type", "inbound")?.unwrap_or("") {
            "shadowsocks" => crate::proto_ss::handle_stream(&v, stream, router).await,
            "vmess" => crate::proto_vmess::handle_stream(&v, stream, router).await,
            "vless" | "trojan" | "anytls" => {
                crate::proto_vless_trojan::handle_stream(&v, stream, router).await
            }
            "snell" => crate::proto_snell::handle_stream(&v, stream, router).await,
            "mieru" => crate::proto_mieru::handle_stream(&v, stream, router).await,
            other => Err(anyhow!(
                "shadowtls detour into inbound type {other} unsupported in this kernel"
            )),
        }
    })
}

async fn serve_inbound(
    v: Value,
    router: Arc<Router>,
    inbounds_by_tag: Arc<HashMap<String, Value>>,
) -> Result<()> {
    let kind = s_strict(&v, "type", "inbound")?.unwrap_or("");
    match kind {
        "socks" | "http" | "mixed" => crate::inbound_local::serve(v, router).await,
        "shadowsocks" => crate::proto_ss::serve_inbound(v, router).await,
        "shadowtls" => {
            let inject: crate::proto_shadowtls::InjectFn =
                Arc::new(|v, stream, router| inject_stream(v, stream, router));
            crate::proto_shadowtls::serve_inbound(v, router, inbounds_by_tag, inject).await
        }
        "snell" => crate::proto_snell::serve_inbound(v, router).await,
        "mieru" => crate::proto_mieru::serve_inbound(v, router).await,
        "naive" => crate::proto_naive::serve_inbound(v, router).await,
        "vmess" => crate::proto_vmess::serve_inbound(v, router)
            .await
            .map(|_| ()),
        "tun" | "tproxy" | "redirect" => crate::tun_in::serve_inbound(v, router).await.map(|_| ()),
        "hysteria" => crate::proto_hysteria::serve_inbound(v, router).await,
        "hysteria2" | "tuic" => crate::quic_proto::serve_inbound(v, router)
            .await
            .map(|_| ()),
        "sstp" => crate::proto_sstp::serve_inbound(v, router).await,
        _ => {
            if crate::proto_vless_trojan::serve_inbound(v.clone(), router)
                .await?
                .is_some()
            {
                Ok(())
            } else {
                Err(anyhow!("unsupported inbound type: {kind}"))
            }
        }
    }
}

pub fn check(cfg: &Value) -> Result<Vec<String>> {
    let eng = Engine::new_with_cache_mode(cfg, true)?;
    let mut lines = Vec::new();
    for tag in &eng.registry.order {
        let ob = eng.registry.get(tag)?;
        if let Some(summary) = ob.check_summary() {
            lines.push(summary);
        } else {
            lines.push(format!("outbound {} ({})", ob.tag(), ob.kind()));
        }
    }
    for v in arr_strict(cfg, "inbounds", "config")? {
        let kind = s_strict(v, "type", "inbound")?.unwrap_or("");
        let tag = s_strict(v, "tag", "inbound")?.unwrap_or("");
        lines.push(format!("inbound {tag} ({kind})"));
    }
    if let Some(api) = crate::compat::parse_experimental(cfg)? {
        if !api.external_controller.is_empty() {
            lines.push(format!(
                "clash_api {} (cache_file {})",
                api.external_controller,
                if api.cache.enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            ));
        } else if api.cache.enabled {
            lines.push(format!("cache_file {} enabled", api.cache.path));
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use serde_json::json;
    use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

    #[test]
    fn check_naive_outbound_valid_and_bogus_congestion() {
        let valid = json!({
            "inbounds": [
                {"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}
            ],
            "outbounds": [
                {
                    "type": "naive",
                    "tag": "naive-out",
                    "server": "example.com",
                    "server_port": 443,
                    "quic_congestion_control": "bbr",
                    "tls": {"enabled": true}
                }
            ]
        });
        assert!(check(&valid).is_ok());

        let bogus = json!({
            "inbounds": [
                {"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}
            ],
            "outbounds": [
                {
                    "type": "naive",
                    "tag": "naive-out",
                    "server": "example.com",
                    "server_port": 443,
                    "quic_congestion_control": "bogus",
                    "tls": {"enabled": true}
                }
            ]
        });
        let err = check(&bogus).unwrap_err().to_string();
        assert!(
            err.contains("unknown quic congestion control: bogus"),
            "{err}"
        );
    }

    #[test]
    fn check_utls_unknown_fingerprint_and_reality_compat() {
        for kind in ["trojan", "vless"] {
            let mut ob = json!({
                "type": kind,
                "tag": "out",
                "server": "example.com",
                "server_port": 443,
                "tls": {
                    "enabled": true,
                    "utls": {"enabled": true, "fingerprint": "bogus-fp"}
                }
            });
            if kind == "trojan" {
                ob["password"] = json!("pw");
            } else {
                ob["uuid"] = json!("00000000-0000-0000-0000-000000000001");
            }
            let err = check(&json!({"outbounds": [ob]})).unwrap_err().to_string();
            assert_eq!(err, "unknown uTLS fingerprint: bogus-fp");
        }

        // Disabled uTLS with non-empty unknown fingerprint also fails check.
        let disabled_unknown = json!({
            "outbounds": [{
                "type": "trojan",
                "tag": "out",
                "server": "example.com",
                "server_port": 443,
                "password": "pw",
                "tls": {
                    "enabled": true,
                    "utls": {"enabled": false, "fingerprint": "unknown-disabled"}
                }
            }]
        });
        let err = check(&disabled_unknown).unwrap_err().to_string();
        assert_eq!(err, "unknown uTLS fingerprint: unknown-disabled");

        // Inbound with tls.utls.enabled = true fails check (client-only).
        let inbound_utls = json!({
            "inbounds": [{
                "type": "trojan",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": 8443,
                "users": [{"password": "pw"}],
                "tls": {
                    "enabled": true,
                    "utls": {"enabled": true, "fingerprint": "chrome"}
                }
            }]
        });
        assert!(check(&inbound_utls).is_err());

        // VLESS + REALITY + valid uTLS (chrome) passes check.
        let pub_key = x25519([9u8; 32], X25519_BASEPOINT_BYTES);
        let reality_vless = json!({
            "inbounds": [
                {"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}
            ],
            "outbounds": [{
                "type": "vless",
                "tag": "vless-reality",
                "server": "example.com",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"},
                    "reality": {
                        "enabled": true,
                        "public_key": URL_SAFE_NO_PAD.encode(pub_key),
                        "short_id": "0123456789abcdef"
                    }
                }
            }]
        });
        assert!(check(&reality_vless).is_ok());
    }

    #[test]
    fn check_rejects_unknown_inbound_types_and_accepts_naive() {
        let naive_in = json!({
            "inbounds": [{
                "type": "naive",
                "tag": "naive-in",
                "listen": "127.0.0.1",
                "listen_port": 8443, "network": "tcp",
                "users": [{"username": "u", "password": "p"}]
            }]
        });
        assert!(check(&naive_in).is_ok(), "naive inbound must be accepted");

        let unknown_in = json!({
            "inbounds": [{
                "type": "nonexistent-proto",
                "tag": "bad-in",
                "listen": "127.0.0.1",
                "listen_port": 8443, "network": "tcp",
                "users": [{"username": "u", "password": "p"}]
            }]
        });
        let err = check(&unknown_in).unwrap_err().to_string();
        assert_eq!(err, "unsupported inbound type: nonexistent-proto");
    }

    #[test]
    fn engine_strict_detour_tag_type_and_listen_port() {
        let reg = Registry::default();

        // Direct build_outbound & outbound_deps reject wrong-typed detour (incl. false/0/[])
        for bad_detour in [json!(false), json!(123), json!([]), json!({})] {
            let ob = json!({"type": "direct", "tag": "d", "detour": bad_detour});
            let err = outbound_deps(&ob).unwrap_err().to_string();
            assert!(
                err.contains("detour"),
                "outbound_deps expected detour: {err}"
            );
            let err = build_outbound(&ob, &reg)
                .err()
                .expect("build_outbound must fail")
                .to_string();
            assert!(
                err.contains("detour"),
                "build_outbound expected detour: {err}"
            );
        }

        // Wrong-typed detour on Engine::new / check (both outbound & inbound)
        let err = check(&json!({
            "outbounds": [{"type": "direct", "tag": "d", "detour": false}]
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("detour"), "expected detour in: {err}");

        let err = check(&json!({
            "inbounds": [{
                "type": "socks",
                "tag": "s",
                "listen": "127.0.0.1",
                "listen_port": 65537
            }],
            "outbounds": [{"type": "direct", "tag": "d"}]
        }))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("listen_port"),
            "expected listen_port in: {err}"
        );

        // Non-object tls / transport rejected
        let err = Engine::new(&json!({
            "outbounds": [{"type": "direct", "tag": "d", "tls": []}]
        }))
        .err()
        .expect("must fail")
        .to_string();
        assert!(err.contains("tls"), "expected tls in: {err}");

        // Wrong-typed type / tag
        let err = build_outbound(&json!({"type": 123, "tag": "d"}), &reg)
            .err()
            .expect("must fail")
            .to_string();
        assert!(err.contains("type"), "expected type in: {err}");

        let err = Engine::new(&json!({
            "outbounds": [{"type": "direct", "tag": 123}]
        }))
        .err()
        .expect("must fail")
        .to_string();
        assert!(err.contains("tag"), "expected tag in: {err}");
    }
}

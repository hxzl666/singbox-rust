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
const DETOUR_KINDS: &[&str] = &["shadowsocks", "shadowtls", "snell", "mieru"];

impl Engine {
    pub fn new(cfg: &Value) -> Result<Self> {
        crate::validate::validate_config(cfg)?;
        let mut reg = Registry::default();
        let outbounds = arr(cfg, "outbounds");
        let endpoints = arr(cfg, "endpoints");
        let mut all: Vec<&Value> = outbounds.clone();
        all.extend(endpoints.iter().copied());
        // REALITY config is validated eagerly so `run` fails fast too, not
        // only `check` (unsupported kinds/transports are explicit errors).
        for v in &all {
            crate::reality::validate_outbound(v)?;
        }
        for v in arr(cfg, "inbounds") {
            crate::reality::validate_inbound(v)?;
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
                let tag = tag_of(v);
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
                let tag = tag_of(v);
                let deps_ready = outbound_deps(v)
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
                let tags: Vec<String> = next.iter().map(|v| tag_of(v)).collect();
                return Err(anyhow!(
                    "outbound dependency cycle or missing detour/group member: {}",
                    tags.join(", ")
                ));
            }
            pending = next;
        }
        let router = Arc::new(Router::new(cfg, reg.clone())?);
        let inbounds = arr(cfg, "inbounds").into_iter().cloned().collect();
        let clash_api = crate::clash_api::ClashApi::from_config_with_mode(
            cfg,
            reg.clone(),
            router.clash_mode(),
        )?;
        Ok(Self { router, registry: reg, inbounds, clash_api })
    }

    pub fn clash_api(&self) -> Option<Arc<crate::clash_api::ClashApi>> {
        self.clash_api.clone()
    }

    pub async fn run(self) -> Result<()> {
        let has_clash = self
            .clash_api
            .as_ref()
            .and_then(|a| a.listen_addr())
            .is_some();
        if self.inbounds.is_empty() && !has_clash {
            return Err(anyhow!("no inbounds configured"));
        }
        // Inbounds that are only a shadowtls detour target and carry no
        // listen_port of their own are not spawned as listeners; the
        // shadowtls inbound injects extracted streams into them.
        let detour_targets: Vec<String> = self
            .inbounds
            .iter()
            .filter(|v| kind_of(v) == "shadowtls")
            .filter_map(|v| s(v, "detour").map(|x| x.to_string()))
            .collect();
        let inbounds_by_tag: Arc<HashMap<String, Value>> = Arc::new(
            self.inbounds
                .iter()
                .map(|v| (tag_of(v), v.clone()))
                .collect(),
        );
        let mut handles = Vec::new();
        if let Some(api) = self.clash_api {
            if api.listen_addr().is_some() {
                handles.push(tokio::spawn(async move { api.serve().await }));
            }
        }
        for v in self.inbounds.clone() {
            if detour_targets.contains(&tag_of(&v)) && u(&v, "listen_port").is_none() {
                continue;
            }
            let router = self.router.clone();
            let by_tag = inbounds_by_tag.clone();
            handles.push(tokio::spawn(async move {
                serve_inbound(v, router, by_tag).await
            }));
        }
        if handles.is_empty() {
            return Err(anyhow!("no listenable inbounds configured"));
        }
        for h in handles {
            h.await??;
        }
        Ok(())
    }
}

/// Tags an outbound needs built before itself: its `detour` target and,
/// for selector/urltest groups, its members.
fn outbound_deps(v: &Value) -> Vec<String> {
    let mut deps = Vec::new();
    if let Some(d) = s(v, "detour").filter(|x| !x.is_empty()) {
        deps.push(d.to_string());
    }
    if GROUP_KINDS.contains(&kind_of(v).as_str()) {
        for m in arr(v, "outbounds") {
            if let Some(t) = m.as_str() {
                deps.push(t.to_string());
            }
        }
    }
    deps
}

fn build_outbound(v: &Value, reg: &Registry) -> Result<OutboundRef> {
    let kind = kind_of(v);
    if s(v, "detour").filter(|x| !x.is_empty()).is_some()
        && !DETOUR_KINDS.contains(&kind.as_str())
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
    if let Some(o) = crate::proto_vless_trojan::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_vmess::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::quic_proto::build_outbound(v)? {
        return Ok(o);
    }
    if let Some(o) = crate::vpn::build_outbound(v)? {
        return Ok(o);
    }
    Err(anyhow!("unsupported outbound type: {}", kind_of(v)))
}

/// Inject an extracted stream into an inner inbound (shadowtls detour).
fn inject_stream(
    v: Value,
    stream: BoxStream,
    router: Arc<Router>,
) -> futures::future::BoxFuture<'static, Result<()>> {
    Box::pin(async move {
        match kind_of(&v).as_str() {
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
    match kind_of(&v).as_str() {
        "socks" | "http" | "mixed" => crate::inbound_local::serve(v, router).await,
        "shadowsocks" => crate::proto_ss::serve_inbound(v, router).await,
        "shadowtls" => {
            let inject: crate::proto_shadowtls::InjectFn =
                Arc::new(|v, stream, router| inject_stream(v, stream, router));
            crate::proto_shadowtls::serve_inbound(v, router, inbounds_by_tag, inject).await
        }
        "snell" => crate::proto_snell::serve_inbound(v, router).await,
        "mieru" => crate::proto_mieru::serve_inbound(v, router).await,
        "vmess" => crate::proto_vmess::serve_inbound(v, router).await.map(|_| ()),
        "tun" | "tproxy" | "redirect" => {
            crate::tun_in::serve_inbound(v, router).await.map(|_| ())
        }
        "hysteria2" | "tuic" => crate::quic_proto::serve_inbound(v, router).await.map(|_| ()),
        _ => {
            if crate::proto_vless_trojan::serve_inbound(v.clone(), router).await?.is_some() {
                Ok(())
            } else {
                Err(anyhow!("unsupported inbound type: {}", kind_of(&v)))
            }
        }
    }
}

pub fn check(cfg: &Value) -> Result<Vec<String>> {
    let eng = Engine::new(cfg)?;
    let mut lines = Vec::new();
    for tag in &eng.registry.order {
        let ob = eng.registry.get(tag)?;
        lines.push(format!("outbound {} ({})", ob.tag(), ob.kind()));
    }
    for v in arr(cfg, "outbounds").into_iter().chain(arr(cfg, "endpoints")) {
        crate::reality::validate_outbound(v)?;
    }
    let inbound_tags: Vec<String> = arr(cfg, "inbounds").iter().map(|v| tag_of(v)).collect();
    for v in arr(cfg, "inbounds") {
        crate::reality::validate_inbound(v)?;
        match kind_of(v).as_str() {
            "shadowtls" => {
                crate::proto_shadowtls::validate_inbound(v)?;
                let detour = s(v, "detour").unwrap_or("");
                if !inbound_tags.iter().any(|t| t == detour) {
                    return Err(anyhow!(
                        "shadowtls inbound {}: detour inbound not found: {detour}",
                        tag_of(v)
                    ));
                }
            }
            "snell" => crate::proto_snell::validate_inbound(v)?,
            "mieru" => crate::proto_mieru::validate_inbound(v)?,
            _ => {}
        }
        lines.push(format!("inbound {} ({})", tag_of(v), kind_of(v)));
    }
    if let Some(api) = &eng.clash_api {
        if let Some(addr) = api.listen_addr() {
            lines.push(format!("clash_api ({addr})"));
        }
    }
    Ok(lines)
}

use crate::core::*;
use crate::route::Router;
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::sync::Arc;

pub struct Engine {
    pub router: Arc<Router>,
    pub registry: Registry,
    inbounds: Vec<Value>,
}

const GROUP_KINDS: &[&str] = &["selector", "urltest"];

impl Engine {
    pub fn new(cfg: &Value) -> Result<Self> {
        let mut reg = Registry::default();
        let outbounds = arr(cfg, "outbounds");
        let endpoints = arr(cfg, "endpoints");
        let mut all: Vec<&Value> = outbounds.clone();
        all.extend(endpoints.iter().copied());
        if all.is_empty() {
            let v = serde_json::json!({"type":"direct","tag":"direct"});
            let ob = crate::outbound_basic::build(&v, &reg)?
                .ok_or_else(|| anyhow!("direct build failed"))?;
            reg.order.push("direct".into());
            reg.outbounds.insert("direct".into(), ob);
        }
        for pass in 0..2 {
            for v in &all {
                let kind = kind_of(v);
                let is_group = GROUP_KINDS.contains(&kind.as_str());
                if (pass == 0) == is_group {
                    continue;
                }
                let tag = tag_of(v);
                if tag.is_empty() {
                    return Err(anyhow!("outbound missing tag: {v}"));
                }
                if reg.outbounds.contains_key(&tag) {
                    continue;
                }
                let ob = build_outbound(v, &reg)?;
                reg.order.push(tag.clone());
                reg.outbounds.insert(tag, ob);
            }
        }
        let router = Arc::new(Router::new(cfg, reg.clone())?);
        let inbounds = arr(cfg, "inbounds").into_iter().cloned().collect();
        Ok(Self { router, registry: reg, inbounds })
    }

    pub async fn run(self) -> Result<()> {
        if self.inbounds.is_empty() {
            return Err(anyhow!("no inbounds configured"));
        }
        let mut handles = Vec::new();
        for v in self.inbounds.clone() {
            let router = self.router.clone();
            handles.push(tokio::spawn(async move { serve_inbound(v, router).await }));
        }
        for h in handles {
            h.await??;
        }
        Ok(())
    }
}

fn build_outbound(v: &Value, reg: &Registry) -> Result<OutboundRef> {
    if let Some(o) = crate::outbound_basic::build(v, reg)? {
        return Ok(o);
    }
    if let Some(o) = crate::proto_ss::build_outbound(v)? {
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

async fn serve_inbound(v: Value, router: Arc<Router>) -> Result<()> {
    match kind_of(&v).as_str() {
        "socks" | "http" | "mixed" => crate::inbound_local::serve(v, router).await,
        "shadowsocks" => crate::proto_ss::serve_inbound(v, router).await,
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
    for v in arr(cfg, "inbounds") {
        lines.push(format!("inbound {} ({})", tag_of(v), kind_of(v)));
    }
    Ok(lines)
}

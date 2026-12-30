//! Basic sing-box compatible outbounds:
//! `direct`, `block`, `dns`, `selector`, `urltest`, `socks` (SOCKS5 RFC 1928/1929),
//! and `http` (HTTP CONNECT).

use crate::core::*;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use futures::future::join_all;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// RFC 1929 length-prefixed credentials: username/password are
/// each at most 255 *bytes* (UTF-8). Checked at build/validate
/// time, not after the server picks username/password auth
/// (SOCKS-AUTH-LEN-01). Only applies when a non-empty username
/// makes the credentials live; an empty/absent username leaves
/// `password` inert exactly like the builder.
fn check_socks_auth_len(username: Option<&str>, password: Option<&str>, ctx: &str) -> Result<()> {
    if let Some(user) = username.filter(|u| !u.is_empty()) {
        if user.len() > 255 {
            return Err(anyhow!(
                "{ctx}: username exceeds 255 bytes ({} bytes)",
                user.len()
            ));
        }
        if let Some(pass) = password {
            if pass.len() > 255 {
                return Err(anyhow!(
                    "{ctx}: password exceeds 255 bytes ({} bytes)",
                    pass.len()
                ));
            }
        }
    }
    Ok(())
}

/// `validate_config` entry point: enum/format value semantics of
/// the basic outbounds via the builders' own rules (socks
/// `version` must be "5" when present, socks credentials within
/// the RFC 1929 255-byte limit, urltest `url` must parse when
/// present). Completeness stays with the builders.
pub(crate) fn validate_semantics(kind: &str, v: &Value) -> Result<()> {
    match kind {
        "socks" => {
            if let Some(ver) = s_strict(v, "version", "socks outbound")? {
                if ver != "5" {
                    return Err(anyhow!(
                        "socks outbound: unsupported socks version '{ver}' (only version 5 is supported)"
                    ));
                }
            }
            check_socks_auth_len(
                s_strict(v, "username", "socks outbound")?,
                s_strict(v, "password", "socks outbound")?,
                "socks outbound",
            )?;
            Ok(())
        }
        "urltest" => {
            if let Some(url) = s_strict(v, "url", "urltest outbound")? {
                parse_url_addr(url)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Build one of the basic outbounds (`direct`, `block`, `dns`, `selector`,
/// `urltest`, `socks`, `http`). Returns `Ok(None)` for other outbound types.
pub fn build(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if !v.is_object() {
        return Err(anyhow!("outbound must be an object, got {v}"));
    }
    let kind = s_strict(v, "type", "outbound")?.unwrap_or("");
    if !matches!(
        kind,
        "direct" | "block" | "dns" | "selector" | "urltest" | "socks" | "http"
    ) {
        return Ok(None);
    }
    let tag = s_strict(v, "tag", "outbound")?.unwrap_or("").to_string();
    let ctx = if tag.is_empty() {
        format!("{kind} outbound")
    } else {
        format!("outbound '{tag}' ({kind})")
    };
    crate::validate::validate_outbound_item_fields(v, kind, &ctx)?;
    match kind {
        "direct" => Ok(Some(Arc::new(Direct {
            tag,
            dns: Mutex::new(None),
        }))),
        "block" => Ok(Some(Arc::new(Block { tag }))),
        "dns" => Ok(Some(Arc::new(DnsOutbound { tag }))),
        "selector" => {
            let sel = Arc::new(Selector::from_config(v, reg)?);
            register_selector(&sel);
            Ok(Some(sel))
        }
        "urltest" => Ok(Some(Arc::new(UrlTest::from_config(v, reg)?))),
        "socks" => Ok(Some(Arc::new(SocksOutbound::from_config(v)?))),
        "http" => Ok(Some(Arc::new(HttpOutbound::from_config(v)?))),
        _ => unreachable!(),
    }
}

// ============================================================================
// Direct
// ============================================================================

struct Direct {
    tag: String,
    dns: Mutex<Option<Arc<crate::dns::DnsClient>>>,
}

fn family_strategy(fam: Option<IpFamily>) -> &'static str {
    match fam {
        Some(IpFamily::V4) => "ipv4_only",
        Some(IpFamily::V6) => "ipv6_only",
        None => "",
    }
}

async fn resolve_direct_targets(
    dns: Option<Arc<crate::dns::DnsClient>>,
    dest: &Addr,
    ctx: &DialContext,
) -> Result<Vec<SocketAddr>> {
    match dest {
        Addr::Socket(sa) => {
            ctx.constraint.check_ip(sa.ip())?;
            Ok(vec![*sa])
        }
        Addr::Domain(host, port) => {
            let ips: Vec<IpAddr> = if let Some(dns_client) = dns {
                let strat = family_strategy(ctx.constraint.required_family());
                dns_client
                    .lookup_with_constraint(host, None, strat, ctx)
                    .await?
            } else if ctx.constraint != EgressConstraint::Unconstrained {
                // Fail-closed (C6): never fall back to OS `lookup_host` when an egress
                // constraint is active and no controlled DnsClient is attached.
                return Err(anyhow!(
                    "direct outbound: cannot fall back to system DNS for '{host}' under constrained DialContext ({:?}) without attached DnsClient (fail-closed)",
                    ctx.constraint
                ));
            } else {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::net::lookup_host((host.as_str(), *port)),
                )
                .await
                .map_err(|_| anyhow!("dns resolve timeout: {host}"))??
                .map(|sa| sa.ip())
                .collect()
            };
            let mut filtered = Vec::new();
            for ip in ips {
                if ctx.constraint.check_ip(ip).is_ok() {
                    let sa = SocketAddr::new(ip, *port);
                    if !filtered.contains(&sa) {
                        filtered.push(sa);
                    }
                }
            }
            if filtered.is_empty() {
                return Err(anyhow!(
                    "direct resolve returned no addresses matching egress constraint for {host}"
                ));
            }
            Ok(filtered)
        }
    }
}

struct DirectUdpSession {
    tag: String,
    sock: UdpSocket,
    dns: Option<Arc<crate::dns::DnsClient>>,
    ctx: DialContext,
}

#[async_trait]
impl UdpSession for DirectUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        self.ctx.constraint.check_direct(&self.tag)?;
        let targets = resolve_direct_targets(self.dns.clone(), dest, &self.ctx).await?;
        let target = targets[0];
        self.sock.send_to(data, target).await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        let (n, src) = self.sock.recv_from(&mut buf).await?;
        buf.truncate(n);
        Ok((Addr::Socket(src), buf))
    }
}

#[async_trait]
impl Outbound for Direct {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "direct"
    }
    fn attach_dns(&self, dns: Arc<crate::dns::DnsClient>) {
        *self.dns.lock().unwrap() = Some(dns);
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        self.dial_tcp_ctx(dest, &DialContext::default()).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        ctx.constraint.check_direct(&self.tag)?;
        let dns = self.dns.lock().unwrap().clone();
        let targets = resolve_direct_targets(dns, dest, ctx).await?;
        let mut last_err = None;
        for addr in targets {
            match connect_tcp(addr).await {
                Ok(stream) => return Ok(Box::pin(stream)),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("direct dial_tcp failed for {dest}")))
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        self.dial_udp_ctx(dest, &DialContext::default()).await
    }
    async fn dial_udp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        ctx.constraint.check_direct(&self.tag)?;
        let dns = self.dns.lock().unwrap().clone();
        let targets = resolve_direct_targets(dns.clone(), dest, ctx).await?;
        let target = targets[0];
        let bind_addr = match target {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(DirectUdpSession {
            tag: self.tag.clone(),
            sock,
            dns,
            ctx: ctx.clone(),
        }))
    }
}

// ============================================================================
// Block
// ============================================================================

struct Block {
    tag: String,
}

#[async_trait]
impl Outbound for Block {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "block"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        Err(anyhow!(
            "blocked by outbound '{}' (tcp -> {dest})",
            self.tag
        ))
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, _ctx: &DialContext) -> Result<BoxStream> {
        self.dial_tcp(dest).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        Err(anyhow!(
            "blocked by outbound '{}' (udp -> {dest})",
            self.tag
        ))
    }
    async fn dial_udp_ctx(&self, dest: &Addr, _ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        self.dial_udp(dest).await
    }
}

// ============================================================================
// DNS outbound
// ============================================================================

struct DnsOutbound {
    tag: String,
}

#[async_trait]
impl Outbound for DnsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "dns"
    }
    async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
        Err(anyhow!(
            "dns outbound '{}' requires DNS hijack context and does not support direct TCP dialing",
            self.tag
        ))
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, _ctx: &DialContext) -> Result<BoxStream> {
        self.dial_tcp(dest).await
    }
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        Err(anyhow!(
            "dns outbound '{}' requires DNS hijack context and does not support direct UDP dialing",
            self.tag
        ))
    }
    async fn dial_udp_ctx(&self, dest: &Addr, _ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        self.dial_udp(dest).await
    }
}

// ============================================================================
// Selector
// ============================================================================

pub struct Selector {
    tag: String,
    members: Vec<(String, OutboundRef)>,
    selected: Mutex<usize>,
}

impl Selector {
    fn from_config(v: &Value, reg: &Registry) -> Result<Self> {
        let tag = s_strict(v, "tag", "selector outbound")?
            .unwrap_or("")
            .to_string();
        let ctx = if tag.is_empty() {
            "selector outbound".to_string()
        } else {
            format!("selector outbound '{tag}'")
        };
        let _ = b_strict(v, "interrupt_exist_connections", &ctx)?;
        let members = resolve_group_members(v, reg, &tag)?;
        let default_idx = if let Some(def) = s_strict(v, "default", &ctx)?.filter(|d| !d.is_empty())
        {
            members.iter().position(|(t, _)| t == def).ok_or_else(|| {
                anyhow!("selector '{tag}': default outbound '{def}' not in outbounds")
            })?
        } else {
            0
        };
        Ok(Self {
            tag,
            members,
            selected: Mutex::new(default_idx),
        })
    }

    pub fn select(&self, tag: &str) -> Result<()> {
        let idx = self
            .members
            .iter()
            .position(|(t, _)| t == tag)
            .ok_or_else(|| anyhow!("selector '{}': outbound '{tag}' not found", self.tag))?;
        *self.selected.lock().unwrap() = idx;
        Ok(())
    }

    pub fn member_tags(&self) -> Vec<String> {
        self.members.iter().map(|(t, _)| t.clone()).collect()
    }

    pub fn selected_tag(&self) -> String {
        let idx = *self.selected.lock().unwrap();
        self.members[idx].0.clone()
    }

    fn current(&self) -> OutboundRef {
        let idx = *self.selected.lock().unwrap();
        self.members[idx].1.clone()
    }
}

fn is_concrete_tunnel_kind(kind: &str) -> bool {
    matches!(kind, "warp" | "wireguard" | "openvpn" | "psiphon" | "tor")
}

fn is_constrained_tunnel_kind(kind: &str) -> bool {
    is_concrete_tunnel_kind(kind) || matches!(kind, "selector" | "urltest")
}

fn remap_group_constraint(
    group_tag: &str,
    selected: &OutboundRef,
    constraint: &EgressConstraint,
) -> Result<EgressConstraint> {
    match constraint {
        EgressConstraint::Unconstrained => {
            if selected.kind() == "direct" {
                Ok(EgressConstraint::DirectOnly {
                    tag: selected.tag().to_string(),
                })
            } else if is_concrete_tunnel_kind(selected.kind()) {
                Ok(EgressConstraint::TunnelOnly {
                    tag: selected.tag().to_string(),
                })
            } else {
                // Nested selector/urltest keeps Unconstrained so it derives its own
                // DirectOnly / TunnelOnly constraint once its leaf member is selected.
                Ok(EgressConstraint::Unconstrained)
            }
        }
        EgressConstraint::DirectOnly { tag } => {
            if selected.kind() == "direct" {
                if tag.is_empty() || tag == group_tag || tag == selected.tag() {
                    Ok(EgressConstraint::DirectOnly {
                        tag: selected.tag().to_string(),
                    })
                } else {
                    Err(anyhow!(
                        "egress constraint violation: DirectOnly('{tag}') forbids direct outbound '{}' selected in group '{group_tag}'",
                        selected.tag()
                    ))
                }
            } else if matches!(selected.kind(), "selector" | "urltest") {
                let next_tag = if tag == group_tag {
                    selected.tag().to_string()
                } else {
                    tag.clone()
                };
                Ok(EgressConstraint::DirectOnly { tag: next_tag })
            } else {
                Err(anyhow!(
                    "egress constraint violation: DirectOnly('{tag}') forbids non-direct outbound '{}' (type '{}') selected in group '{group_tag}'",
                    selected.tag(),
                    selected.kind()
                ))
            }
        }
        EgressConstraint::TunnelOnly { tag } => {
            if selected.kind() == "direct" {
                return Err(anyhow!(
                    "egress constraint violation: TunnelOnly('{tag}') forbids direct outbound '{}' selected in group '{group_tag}'",
                    selected.tag()
                ));
            }
            if tag.is_empty() || tag == group_tag {
                if is_constrained_tunnel_kind(selected.kind()) {
                    Ok(EgressConstraint::TunnelOnly {
                        tag: selected.tag().to_string(),
                    })
                } else {
                    // Selected member is a regular non-direct proxy (e.g. vless/trojan/ss/socks).
                    // Non-directness was enforced above; clear group-level tag so C3 default dial
                    // does not reject proxy outbounds that lack family-bound ctx overrides.
                    Ok(EgressConstraint::Unconstrained)
                }
            } else {
                // Caller pinned a specific tunnel tag (not this group); propagate unchanged so
                // only that specific tunnel (or a nested group selecting it) can satisfy it.
                Ok(EgressConstraint::TunnelOnly { tag: tag.clone() })
            }
        }
        EgressConstraint::FamilyBound { family, target } => {
            let remapped = remap_group_constraint(group_tag, selected, target)?;
            Ok(EgressConstraint::FamilyBound {
                family: *family,
                target: Box::new(remapped),
            })
        }
    }
}

fn delegate_group_ctx(
    group_tag: &str,
    selected: &OutboundRef,
    ctx: &DialContext,
) -> Result<DialContext> {
    let constraint = remap_group_constraint(group_tag, selected, &ctx.constraint)?;
    Ok(DialContext {
        constraint,
        inbound_tag: ctx.inbound_tag.clone(),
        original_domain: ctx.original_domain.clone(),
        is_bootstrap: ctx.is_bootstrap,
    })
}

#[async_trait]
impl Outbound for Selector {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "selector"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let ob = self.current();
        ob.dial_tcp(dest).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        let ob = self.current();
        let child_ctx = delegate_group_ctx(&self.tag, &ob, ctx)?;
        ob.dial_tcp_ctx(dest, &child_ctx).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let ob = self.current();
        ob.dial_udp(dest).await
    }
    async fn dial_udp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        let ob = self.current();
        let child_ctx = delegate_group_ctx(&self.tag, &ob, ctx)?;
        ob.dial_udp_ctx(dest, &child_ctx).await
    }
    fn group_all(&self) -> Option<Vec<String>> {
        Some(self.members.iter().map(|(t, _)| t.clone()).collect())
    }
    fn group_now(&self) -> Option<String> {
        Some(self.selected_tag())
    }
    fn group_select(&self, tag: &str) -> Option<Result<()>> {
        Some(self.select(tag))
    }
    fn dial_timeout(&self) -> Option<Duration> {
        self.current().dial_timeout()
    }
}

// Selector registry for Clash API / cache restore: Registry holds trait
// objects without downcast, so selectors register a weak handle here.
static SELECTORS: Mutex<Option<HashMap<String, std::sync::Weak<Selector>>>> = Mutex::new(None);

fn register_selector(sel: &Arc<Selector>) {
    let mut g = SELECTORS.lock().unwrap();
    g.get_or_insert_with(HashMap::new)
        .insert(sel.tag.clone(), Arc::downgrade(sel));
}

pub fn selector_selected(tag: &str) -> Option<String> {
    let g = SELECTORS.lock().unwrap();
    g.as_ref()?.get(tag)?.upgrade().map(|s| s.selected_tag())
}

pub fn select_selector(tag: &str, member: &str) -> Result<()> {
    let sel = {
        let g = SELECTORS.lock().unwrap();
        g.as_ref()
            .and_then(|m| m.get(tag))
            .and_then(|w| w.upgrade())
    };
    match sel {
        Some(sel) => sel.select(member),
        None => Err(anyhow!("selector '{tag}' not found")),
    }
}

// ============================================================================
// URLTest
// ============================================================================

struct UrlTest {
    tag: String,
    members: Vec<(String, OutboundRef)>,
    probe_addr: Addr,
    interval: Duration,
    tolerance: Duration,
    state: Mutex<(Option<Instant>, usize)>,
}

impl UrlTest {
    fn from_config(v: &Value, reg: &Registry) -> Result<Self> {
        let tag = s_strict(v, "tag", "urltest outbound")?
            .unwrap_or("")
            .to_string();
        let ctx = if tag.is_empty() {
            "urltest outbound".to_string()
        } else {
            format!("urltest outbound '{tag}'")
        };
        let _ = b_strict(v, "interrupt_exist_connections", &ctx)?;
        let _ = s_strict(v, "idle_timeout", &ctx)?;
        let members = resolve_group_members(v, reg, &tag)?;
        let url = s_strict(v, "url", &ctx)?.unwrap_or("https://www.gstatic.com/generate_204");
        let probe_addr = parse_url_addr(url)?;
        let interval = match s_strict(v, "interval", &ctx)? {
            Some(dur_s) if !dur_s.is_empty() => parse_duration(dur_s)?,
            _ => Duration::from_secs(180),
        };
        // Upstream sing-box URLTestOutboundOptions.Tolerance is uint16 (0..=65535 ms).
        let tolerance_ms = u16_strict(v, "tolerance", &ctx)?.unwrap_or(50) as u64;
        Ok(Self {
            tag,
            members,
            probe_addr,
            interval,
            tolerance: Duration::from_millis(tolerance_ms),
            state: Mutex::new((None, 0)),
        })
    }

    async fn pick(&self) -> OutboundRef {
        let (was_probed, need_probe, cur_idx) = {
            let g = self.state.lock().unwrap();
            let need = match g.0 {
                None => true,
                Some(t) => t.elapsed() >= self.interval,
            };
            (g.0.is_some(), need, g.1)
        };
        if !need_probe {
            return self.members[cur_idx].1.clone();
        }

        // Probe all members concurrently without holding the mutex across await.
        let probe_futs: Vec<_> = self
            .members
            .iter()
            .enumerate()
            .map(|(i, (_, ob))| {
                let ob = ob.clone();
                let target = self.probe_addr.clone();
                async move {
                    let start = Instant::now();
                    let res =
                        tokio::time::timeout(Duration::from_secs(5), ob.dial_tcp(&target)).await;
                    match res {
                        Ok(Ok(_stream)) => Some((i, start.elapsed())),
                        _ => None,
                    }
                }
            })
            .collect();

        let results = join_all(probe_futs).await;
        let mut best: Option<(usize, Duration)> = None;
        let mut cur_lat: Option<Duration> = None;

        for item in results.into_iter().flatten() {
            if item.0 == cur_idx {
                cur_lat = Some(item.1);
            }
            match best {
                None => best = Some(item),
                Some((_, best_d)) if item.1 < best_d => best = Some(item),
                _ => {}
            }
        }

        let chosen = match best {
            None => cur_idx,
            Some((best_idx, best_lat)) => {
                if was_probed {
                    if let Some(cl) = cur_lat {
                        if cl.saturating_sub(best_lat) <= self.tolerance {
                            cur_idx
                        } else {
                            best_idx
                        }
                    } else {
                        best_idx
                    }
                } else {
                    best_idx
                }
            }
        };

        {
            let mut g = self.state.lock().unwrap();
            *g = (Some(Instant::now()), chosen);
        }
        self.members[chosen].1.clone()
    }
}

#[async_trait]
impl Outbound for UrlTest {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "urltest"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let ob = self.pick().await;
        ob.dial_tcp(dest).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        let ob = self.pick().await;
        let child_ctx = delegate_group_ctx(&self.tag, &ob, ctx)?;
        ob.dial_tcp_ctx(dest, &child_ctx).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let ob = self.pick().await;
        ob.dial_udp(dest).await
    }
    async fn dial_udp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        let ob = self.pick().await;
        let child_ctx = delegate_group_ctx(&self.tag, &ob, ctx)?;
        ob.dial_udp_ctx(dest, &child_ctx).await
    }
    fn group_all(&self) -> Option<Vec<String>> {
        Some(self.members.iter().map(|(t, _)| t.clone()).collect())
    }
    fn group_now(&self) -> Option<String> {
        let g = self.state.lock().unwrap();
        self.members.get(g.1).map(|(t, _)| t.clone())
    }
    fn dial_timeout(&self) -> Option<Duration> {
        self.members
            .iter()
            .filter_map(|(_, ob)| ob.dial_timeout())
            .max()
    }
}

// ============================================================================
// SOCKS5 Outbound (RFC 1928 / RFC 1929)
// ============================================================================

struct SocksOutbound {
    tag: String,
    server: Addr,
    auth: Option<(String, String)>,
}

impl SocksOutbound {
    fn from_config(v: &Value) -> Result<Self> {
        let tag = s_strict(v, "tag", "socks outbound")?
            .unwrap_or("")
            .to_string();
        let ctx = if tag.is_empty() {
            "socks outbound".to_string()
        } else {
            format!("socks outbound '{tag}'")
        };
        let server = server_addr(v)?;
        if server.port() == 0 {
            return Err(anyhow!("{ctx} server_port must be in 1..=65535, got 0"));
        }
        if let Some(ver) = s_strict(v, "version", &ctx)? {
            if ver != "5" {
                return Err(anyhow!(
                    "{ctx}: unsupported socks version '{ver}' (only version 5 is supported)"
                ));
            }
        }
        let username = s_strict(v, "username", &ctx)?;
        let password = s_strict(v, "password", &ctx)?;
        check_socks_auth_len(username, password, &ctx)?;
        let auth = username
            .filter(|u| !u.is_empty())
            .map(|u| (u.to_string(), password.unwrap_or("").to_string()));
        Ok(Self { tag, server, auth })
    }

    async fn handshake(&self, stream: &mut TcpStream) -> Result<()> {
        if self.auth.is_some() {
            // Offer no-auth first, then RFC 1929 username/password.
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            return Err(anyhow!(
                "socks5 server returned invalid version {}",
                resp[0]
            ));
        }
        match resp[1] {
            0x00 => Ok(()),
            0x02 => {
                let (user, pass) = self
                    .auth
                    .as_ref()
                    .ok_or_else(|| anyhow!("socks5 server required auth but none configured"))?;
                if user.len() > 255 || pass.len() > 255 {
                    return Err(anyhow!("socks5 username/password exceeds 255 bytes"));
                }
                let mut buf = Vec::with_capacity(3 + user.len() + pass.len());
                buf.push(0x01); // RFC 1929 version
                buf.push(user.len() as u8);
                buf.extend_from_slice(user.as_bytes());
                buf.push(pass.len() as u8);
                buf.extend_from_slice(pass.as_bytes());
                stream.write_all(&buf).await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[0] != 0x01 || auth_resp[1] != 0x00 {
                    return Err(anyhow!(
                        "socks5 username/password auth failed (ver={}, status={})",
                        auth_resp[0],
                        auth_resp[1]
                    ));
                }
                Ok(())
            }
            0xFF => Err(anyhow!("socks5 server rejected all offered auth methods")),
            other => Err(anyhow!(
                "socks5 server chose unsupported auth method 0x{other:02x}"
            )),
        }
    }
}

struct SocksUdpSession {
    sock: UdpSocket,
    relay: SocketAddr,
    _ctrl: TcpStream, // Kept alive for the lifetime of the UDP association.
}

#[async_trait]
impl UdpSession for SocksUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let addr_bytes = dest.encode_socks();
        let mut pkt = Vec::with_capacity(3 + addr_bytes.len() + data.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1=0)
        pkt.extend_from_slice(&addr_bytes);
        pkt.extend_from_slice(data);
        self.sock.send_to(&pkt, self.relay).await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, _from) = self.sock.recv_from(&mut buf).await?;
            if n < 4 {
                continue;
            }
            if buf[2] != 0x00 {
                // Fragmented SOCKS5 UDP datagrams are not supported; skip.
                continue;
            }
            let (src, consumed) = match parse_socks_addr_slice(&buf[3..n]) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let payload = buf[3 + consumed..n].to_vec();
            return Ok((src, payload));
        }
    }
}

#[async_trait]
impl Outbound for SocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "socks"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let srv = self.server.resolve().await?;
        let mut stream = connect_tcp(srv).await?;
        self.handshake(&mut stream).await?;

        let mut req = Vec::with_capacity(3 + 32);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        req.extend_from_slice(&dest.encode_socks());
        stream.write_all(&req).await?;

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            return Err(anyhow!("socks5 reply invalid version {}", hdr[0]));
        }
        if hdr[1] != 0x00 {
            return Err(anyhow!("socks5 CONNECT failed with REP=0x{:02x}", hdr[1]));
        }
        let _bnd = read_socks_addr(&mut stream).await?;
        Ok(Box::pin(stream))
    }

    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let srv = self.server.resolve().await?;
        let mut ctrl = connect_tcp(srv).await?;
        self.handshake(&mut ctrl).await?;

        // VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1, 0.0.0.0:0
        let req = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        ctrl.write_all(&req).await?;

        let mut hdr = [0u8; 3];
        ctrl.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 {
            return Err(anyhow!(
                "socks5 UDP ASSOCIATE reply invalid version {}",
                hdr[0]
            ));
        }
        if hdr[1] != 0x00 {
            return Err(anyhow!(
                "socks5 UDP ASSOCIATE failed with REP=0x{:02x}",
                hdr[1]
            ));
        }
        let bnd = read_socks_addr(&mut ctrl).await?;
        let mut relay = bnd.resolve().await?;
        if relay.ip().is_unspecified() {
            relay.set_ip(srv.ip());
        }
        let bind_addr = match relay {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(SocksUdpSession {
            sock,
            relay,
            _ctrl: ctrl,
        }))
    }
}

// ============================================================================
// HTTP CONNECT Outbound
// ============================================================================

struct HttpOutbound {
    tag: String,
    server: Addr,
    auth: Option<(String, String)>,
}

impl HttpOutbound {
    fn from_config(v: &Value) -> Result<Self> {
        let tag = s_strict(v, "tag", "http outbound")?
            .unwrap_or("")
            .to_string();
        let ctx = if tag.is_empty() {
            "http outbound".to_string()
        } else {
            format!("http outbound '{tag}'")
        };
        let server = server_addr(v)?;
        if server.port() == 0 {
            return Err(anyhow!("{ctx} server_port must be in 1..=65535, got 0"));
        }
        let username = s_strict(v, "username", &ctx)?;
        let password = s_strict(v, "password", &ctx)?;
        let auth = username
            .filter(|u| !u.is_empty())
            .map(|u| (u.to_string(), password.unwrap_or("").to_string()));
        Ok(Self { tag, server, auth })
    }
}

#[async_trait]
impl Outbound for HttpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "http"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let srv = self.server.resolve().await?;
        let mut stream = connect_tcp(srv).await?;

        let authority = format_authority(dest);
        let mut req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let Some((user, pass)) = &self.auth {
            let token = STANDARD.encode(format!("{user}:{pass}"));
            req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        // Read response header byte-by-byte until "\r\n\r\n" so we never
        // consume tunnelled body bytes.
        let mut hdr = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        const MAX_HDR: usize = 65536;
        loop {
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Err(anyhow!(
                    "http CONNECT: unexpected EOF reading response header"
                ));
            }
            hdr.push(byte[0]);
            if hdr.len() >= 4 && &hdr[hdr.len() - 4..] == b"\r\n\r\n" {
                break;
            }
            if hdr.len() >= MAX_HDR {
                return Err(anyhow!("http CONNECT: response header too large"));
            }
        }

        let text = String::from_utf8_lossy(&hdr);
        let status_line = text.split("\r\n").next().unwrap_or("").trim();
        let code = status_line.split_whitespace().nth(1).unwrap_or("");
        if code != "200" {
            return Err(anyhow!("http CONNECT failed: {status_line}"));
        }
        Ok(Box::pin(stream))
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn resolve_group_members(
    v: &Value,
    reg: &Registry,
    group_tag: &str,
) -> Result<Vec<(String, OutboundRef)>> {
    let ctx = format!("group outbound '{group_tag}'");
    let items = arr_strict(v, "outbounds", &ctx)?;
    if items.is_empty() {
        return Err(anyhow!("{ctx}: missing outbounds"));
    }
    let mut members = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let t = item
            .as_str()
            .ok_or_else(|| anyhow!("{ctx}: outbounds[{idx}] must be a string, got {item}"))?;
        let ob = reg.get(t)?;
        members.push((t.to_string(), ob));
    }
    Ok(members)
}

fn format_authority(dest: &Addr) -> String {
    match dest {
        Addr::Socket(SocketAddr::V6(s)) => format!("[{}]:{}", s.ip(), s.port()),
        Addr::Socket(SocketAddr::V4(s)) => format!("{}:{}", s.ip(), s.port()),
        Addr::Domain(h, p) => {
            if h.contains(':') && !h.starts_with('[') {
                format!("[{h}]:{p}")
            } else {
                format!("{h}:{p}")
            }
        }
    }
}

fn parse_socks_addr_slice(buf: &[u8]) -> Result<(Addr, usize)> {
    if buf.is_empty() {
        return Err(anyhow!("empty socks address"));
    }
    match buf[0] {
        1 => {
            if buf.len() < 1 + 4 + 2 {
                return Err(anyhow!("truncated ipv4 socks address"));
            }
            let ip: [u8; 4] = buf[1..5].try_into().unwrap();
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Addr::Socket(SocketAddr::from((ip, port))), 7))
        }
        3 => {
            if buf.len() < 2 {
                return Err(anyhow!("truncated domain socks address"));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(anyhow!("truncated domain socks address body"));
            }
            let host = String::from_utf8(buf[2..2 + len].to_vec())?;
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((Addr::Domain(host, port), 2 + len + 2))
        }
        4 => {
            if buf.len() < 1 + 16 + 2 {
                return Err(anyhow!("truncated ipv6 socks address"));
            }
            let ip: [u8; 16] = buf[1..17].try_into().unwrap();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Addr::Socket(SocketAddr::from((ip, port))), 19))
        }
        atyp => Err(anyhow!("unknown socks atyp {atyp}")),
    }
}

/// Probe target from a urltest `url`: URL authority rules --
/// optional userinfo, non-empty host, bracketed host must be a
/// valid IPv6 address, unbracketed host carries no brackets or
/// extra colons, port 1..=65535. Empty-host forms (`:443`,
/// `http://:80/`, `http://[]/`) reject here instead of failing
/// at probe time (ENUM-URLTEST-URL-HOST-01). Shared by the
/// builder and `validate_config`.
fn parse_url_addr(url: &str) -> Result<Addr> {
    let (default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (80u16, r)
    } else {
        (80u16, url)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    // Strip userinfo (`user[:pass]@host`): the probe dials the
    // host only, exactly like Go's url.Parse + Hostname().
    let authority = match authority.rsplit_once('@') {
        Some((_, host_port)) => host_port,
        None => authority,
    };
    if authority.is_empty() {
        return Err(anyhow!("invalid probe url: {url}"));
    }
    let (host, port, bracketed) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("invalid ipv6 in url: {url}"))?;
        let host = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid port in url: {url}"))?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(anyhow!("invalid ipv6 authority in url: {url}"));
        };
        (host, port, true)
    } else if let Some(colon) = authority.rfind(':') {
        let host = &authority[..colon];
        let port = authority[colon + 1..]
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid port in url: {url}"))?;
        (host, port, false)
    } else {
        (authority, default_port, false)
    };
    if port == 0 {
        return Err(anyhow!("invalid port 0 in url: {url}"));
    }
    if bracketed {
        let ip: std::net::Ipv6Addr = host
            .parse()
            .map_err(|_| anyhow!("invalid ipv6 in url: {url}"))?;
        return Ok(Addr::Socket(SocketAddr::new(IpAddr::V6(ip), port)));
    }
    if !is_valid_bare_host(host) || host.contains(':') {
        return Err(anyhow!("invalid host in url: {url}"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(Addr::Socket(SocketAddr::new(ip, port)))
    } else {
        Ok(Addr::Domain(host.to_string(), port))
    }
}

/// Parse Go/sing-box style duration strings like `"3m"`, `"10s"`, `"1h30m"`, `"500ms"`.
/// Shared with `validate::validate_config` (urltest interval
/// format) so validate and build agree.
pub(crate) fn parse_duration(input: &str) -> Result<Duration> {
    let s = input.trim();
    if s.is_empty() {
        return Err(anyhow!("empty duration"));
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_ms: u64 = 0;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(anyhow!("invalid duration '{input}'"));
        }
        let val: u64 = s[num_start..i].parse()?;
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ms: u64 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return Err(anyhow!("unknown duration unit '{unit}' in '{input}'")),
        };
        let part = val
            .checked_mul(mult_ms)
            .ok_or_else(|| anyhow!("duration overflow '{input}'"))?;
        total_ms = total_ms
            .checked_add(part)
            .ok_or_else(|| anyhow!("duration overflow '{input}'"))?;
    }
    Ok(Duration::from_millis(total_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Router;
    use serde_json::json;
    use tokio::net::TcpListener;

    #[test]
    fn test_parse_duration_and_url() {
        assert_eq!(parse_duration("3m").unwrap(), Duration::from_secs(180));
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(
            parse_url_addr("https://www.gstatic.com/generate_204").unwrap(),
            Addr::Domain("www.gstatic.com".into(), 443)
        );
        assert_eq!(
            parse_url_addr("http://[::1]:8080/test").unwrap(),
            Addr::Socket("[::1]:8080".parse().unwrap())
        );
        assert_eq!(
            parse_url_addr("https://user:pass@example.com/generate_204").unwrap(),
            Addr::Domain("example.com".into(), 443)
        );
        for bad in [
            ":443",
            "http://:80/",
            "https://[]/",
            "http://[not-v6]/",
            "http://[127.0.0.1]/",
            "http://host:0/",
            "http://::1:8080/",
        ] {
            assert!(parse_url_addr(bad).is_err(), "url {bad:?} must reject");
        }
    }

    #[tokio::test]
    async fn test_selector_default_and_switch() {
        let mut reg = Registry::default();
        let d = build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        let b = build(&json!({"type": "block", "tag": "block"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), d);
        reg.order.push("block".into());
        reg.outbounds.insert("block".into(), b);

        let sel_cfg = json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["direct", "block"],
            "default": "block"
        });
        let sel = Selector::from_config(&sel_cfg, &reg).unwrap();
        assert_eq!(sel.selected_tag(), "block");
        // Currently selected is block -> dial should fail.
        let dest = Addr::Socket("127.0.0.1:9".parse().unwrap());
        assert!(sel.dial_tcp(&dest).await.is_err());

        sel.select("direct").unwrap();
        assert_eq!(sel.selected_tag(), "direct");
        assert!(sel.select("nonexistent").is_err());
    }

    #[tokio::test]
    async fn test_socks_and_http_outbound_loopback() {
        // Start a TCP echo server.
        let echo_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_ln.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        // Reserve a free port for mixed inbound.
        let tmp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = tmp_ln.local_addr().unwrap().port();
        drop(tmp_ln);

        let mut reg = Registry::default();
        let direct = build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct);
        let router = Arc::new(Router::new(&json!({}), reg.clone()).unwrap());

        let inbound_cfg = json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": proxy_port,
            "users": [{"username": "u1", "password": "p1"}]
        });
        tokio::spawn(async move {
            let _ = crate::inbound_local::serve(inbound_cfg, router).await;
        });

        // Wait briefly for listener startup.
        tokio::time::sleep(Duration::from_millis(80)).await;

        let socks_ob = build(
            &json!({
                "type": "socks",
                "tag": "s-out",
                "server": "127.0.0.1",
                "server_port": proxy_port,
                "version": "5",
                "username": "u1",
                "password": "p1"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let mut s_stream = socks_ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s_stream.write_all(b"hello socks").await.unwrap();
        let mut buf = [0u8; 11];
        s_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello socks");

        let http_ob = build(
            &json!({
                "type": "http",
                "tag": "h-out",
                "server": "127.0.0.1",
                "server_port": proxy_port,
                "username": "u1",
                "password": "p1"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let mut h_stream = http_ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        h_stream.write_all(b"hello http!").await.unwrap();
        let mut buf2 = [0u8; 11];
        h_stream.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"hello http!");
    }

    #[test]
    fn test_outbound_basic_strict_config_validation() {
        let mut reg = Registry::default();
        let d = build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), d);

        // Selector: wrong types for default, outbounds, interrupt_exist_connections
        for bad_default in [json!(false), json!(0), json!([]), json!({})] {
            let err = build(
                &json!({"type": "selector", "tag": "sel", "outbounds": ["direct"], "default": bad_default}),
                &reg,
            )
            .err()
            .expect("must fail")
            .to_string();
            assert!(err.contains("default"), "expected default in: {err}");
        }
        let err = build(
            &json!({"type": "selector", "tag": "sel", "outbounds": {}}),
            &reg,
        )
        .err()
        .expect("must fail")
        .to_string();
        assert!(err.contains("outbounds"), "expected outbounds in: {err}");

        let err = build(
            &json!({"type": "selector", "tag": "sel", "outbounds": ["direct"], "interrupt_exist_connections": 0}),
            &reg,
        )
        .err()
        .expect("must fail")
        .to_string();
        assert!(
            err.contains("interrupt_exist_connections"),
            "expected interrupt_exist_connections in: {err}"
        );

        // URLTest: wrong types for url, interval, tolerance, tolerance wrap (>65535), interrupt_exist_connections
        let err = build(
            &json!({"type": "urltest", "tag": "ut", "outbounds": ["direct"], "url": false}),
            &reg,
        )
        .err()
        .expect("must fail")
        .to_string();
        assert!(err.contains("url"), "expected url in: {err}");

        let err = build(
            &json!({"type": "urltest", "tag": "ut", "outbounds": ["direct"], "interval": 180}),
            &reg,
        )
        .err()
        .expect("must fail")
        .to_string();
        assert!(err.contains("interval"), "expected interval in: {err}");

        for bad_tol in [
            json!(65536),
            json!(65537),
            json!("50"),
            json!(""),
            json!(false),
            json!(-1),
        ] {
            let err = build(
                &json!({"type": "urltest", "tag": "ut", "outbounds": ["direct"], "tolerance": bad_tol}),
                &reg,
            )
            .err()
            .expect("must fail")
            .to_string();
            assert!(err.contains("tolerance"), "expected tolerance in: {err}");
        }

        // SOCKS / HTTP outbounds: username, password, server_port=0 and >65535
        for kind in ["socks", "http"] {
            let err = build(
                &json!({"type": kind, "tag": "o", "server": "127.0.0.1", "server_port": 1080, "username": 123}),
                &reg,
            )
            .err()
            .expect("must fail")
            .to_string();
            assert!(err.contains("username"), "expected username in: {err}");

            let err = build(
                &json!({"type": kind, "tag": "o", "server": "127.0.0.1", "server_port": 1080, "password": false}),
                &reg,
            )
            .err()
            .expect("must fail")
            .to_string();
            assert!(err.contains("password"), "expected password in: {err}");

            for bad_port in [json!(0), json!(65537), json!("1080")] {
                let err = build(
                    &json!({"type": kind, "tag": "o", "server": "127.0.0.1", "server_port": bad_port}),
                    &reg,
                )
                .err()
                .expect("must fail")
                .to_string();
                assert!(
                    err.contains("server_port"),
                    "expected server_port in: {err}"
                );
            }
        }

        // SOCKS version must be string "5" (wrong types such as numeric 5 or false fail).
        for bad_ver in [json!(5), json!(false), json!([]), json!("4"), json!("")] {
            let err = build(
                &json!({"type": "socks", "tag": "s", "server": "127.0.0.1", "server_port": 1080, "version": bad_ver}),
                &reg,
            )
            .err()
            .expect("must fail")
            .to_string();
            assert!(err.contains("version"), "expected version in: {err}");
        }
    }
}

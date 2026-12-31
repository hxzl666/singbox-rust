//! sing-box compatible router: rule evaluation, actions (`route`, `reject`,
//! `sniff`, `resolve`, `hijack-dns`), logical rules, protocol sniffers, and
//! `inline` / `local` / `remote` (`http`/`https`) `source` JSON & binary `.srs`
//! rule_sets.
//!
//! Implemented:
//! - `RouteContext`, `RouteDecision`, `Router::route_decision()`, `Router::needs_sniff()`,
//!   `Router::dns_client()`, and backward-compatible `Router::route()` (returns explicit
//!   error on `HijackDns` rather than faking).
//! - Actions: `route` (default), `reject`, `sniff` (`sniffer`, `override_destination`),
//!   `resolve` (`server`, `strategy`, `disable_cache`), `hijack-dns`, unknown -> explicit error.
//! - Protocol sniffers: TLS ClientHello SNI, HTTP request Host header, DNS query
//!   qname + qtype, QUIC Initial long-header recognition (`protocol="quic"` only).
//! - Matchers: `inbound`, `protocol`, `domain`, `domain_suffix`, `domain_keyword`,
//!   `domain_regex`, `ip_cidr`, `ip_is_private`, `source_ip_cidr`, `source_ip_is_private`,
//!   `port`, `port_range`, `source_port`, `source_port_range`, `network`, `query_type`,
//!   `process_name`, `process_path`, `process_path_regex` (Linux procfs lookup, see
//!   [`crate::process`]; JSON and `.srs` item types 11/12/17), `rule_set`, `invert`,
//!   recursive `logical` (`and`/`or`) rules in both route & rule_set.
//! - Binary `.srs` (v1..=4, zlib, uvarint, IPSet, succinct domain trie with 12-candidate
//!   layout backtracking, logical rules, bounds/count limits).
//! - Remote `http://` & `https://` (rustls + webpki-roots, optional `tls.insecure`
//!   extension for self-signed tests), redirects (301/302/307/308, max 5), chunked,
//!   Content-Length, gzip, background `update_interval` refresh.
//!
//! NOT implemented / unverified (explicit errors or documented limitations, never faked):
//! - Binary `.srs` domain succinct trie serialization layout (slice order / u64 endianness)
//!   uses 12-candidate structural backtracking and has NOT been cross-verified against
//!   official `sing-box` generated `.srs` files.
//! - Binary `.srs` item 16 (`adguard_domain`) and item 21 (`network_interface_address`):
//!   wire format unverified -> explicit parse error.
//! - QUIC Initial packet decryption / SNI extraction from CRYPTO frames is NOT implemented
//!   (QUIC sniffer only identifies long-header `protocol="quic"` with no domain).
//! - `resolve`: `disable_cache` is accepted as a no-op (DnsClient has no cache layer);
//!   on DNS resolution failure we log a warning and retain the original domain rather than
//!   failing the route (minor divergence from official sing-box depending on error policy).
//! - `remote` rule_set: `download_detour` returns an explicit unsupported error; ETag /
//!   on-disk cache file is not implemented.
//! - Process rules require Linux procfs access to the source socket and process
//!   (`/proc/net/*` + `/proc/<pid>/fd` + `/proc/<pid>/exe`, offloaded via
//!   `spawn_blocking` with a bounded short-TTL inode cache and a global concurrency cap
//!   of 4 in-flight scans); lookup failures or over-cap saturation fast-degrade to
//!   unmatched without blocking connections. On non-Linux platforms the lookup warns once
//!   and returns `None`. Process
//!   lookup runs automatically when any route rule or rule_set references a process field,
//!   or unconditionally when `route.find_process: true` (matching upstream sing-box).
//!   Approximation: uses procfs scan rather than netlink `SOCK_DIAG`.
//! - Other OS/device metadata matchers (`package_name`, `wifi_ssid`, `wifi_bssid`,
//!   `network_type`, `network_is_expensive`, `network_is_constrained`,
//!   `default_interface_address`, `auth_user`, `source_mac_address`,
//!   `source_hostname`, `preferred_by`, etc.) return explicit errors.

use crate::core::*;
use crate::dns::DnsClient;
use anyhow::{anyhow, bail, Result};
use flate2::read::{GzDecoder, ZlibDecoder};
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream as StdTcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const MAX_SRS_COUNT: usize = 4_000_000;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_REDIRECTS: usize = 5;

/// Global cap on concurrent blocking procfs process lookups across all routers.
/// Cache misses may scan `/proc/<pid>/fd`, so bounding in-flight `spawn_blocking`
/// scans prevents blocking-pool saturation during connection bursts. When all
/// permits are busy, additional connections fast-degrade to unmatched (`None`)
/// without stalling.
const MAX_CONCURRENT_PROCESS_LOOKUPS: usize = 4;
/// Minimum interval between repeated saturation warnings so burst traffic does
/// not flood logs.
const PROCESS_LOOKUP_WARN_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug)]
struct ProcessLookupLimiter {
    inflight: Arc<AtomicUsize>,
    limit: usize,
}

struct ProcessLookupPermit {
    inflight: Arc<AtomicUsize>,
}

impl ProcessLookupLimiter {
    #[cfg(test)]
    fn new(limit: usize) -> Self {
        Self {
            inflight: Arc::new(AtomicUsize::new(0)),
            limit,
        }
    }

    fn global() -> Self {
        static GLOBAL_INFLIGHT: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
        Self {
            inflight: Arc::clone(GLOBAL_INFLIGHT.get_or_init(|| Arc::new(AtomicUsize::new(0)))),
            limit: MAX_CONCURRENT_PROCESS_LOOKUPS,
        }
    }

    #[cfg(test)]
    fn inflight(&self) -> usize {
        self.inflight.load(Ordering::Acquire)
    }

    fn try_acquire(&self) -> Option<ProcessLookupPermit> {
        let mut cur = self.inflight.load(Ordering::Acquire);
        loop {
            if cur >= self.limit {
                return None;
            }
            match self.inflight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ProcessLookupPermit {
                        inflight: Arc::clone(&self.inflight),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ProcessLookupPermit {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::Release);
    }
}

struct WarnRateState {
    last_warn: Option<Instant>,
    suppressed: u64,
}

struct WarnRateLimiter {
    state: Mutex<WarnRateState>,
    interval: Duration,
}

impl WarnRateLimiter {
    fn new(interval: Duration) -> Self {
        Self {
            state: Mutex::new(WarnRateState {
                last_warn: None,
                suppressed: 0,
            }),
            interval,
        }
    }

    /// Returns `Some(suppressed_since_last)` when a warning should be emitted,
    /// or `None` when suppressed inside `interval`.
    fn check(&self, now: Instant) -> Option<u64> {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let allow = match guard.last_warn {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= self.interval,
        };
        if allow {
            let suppressed = guard.suppressed;
            guard.suppressed = 0;
            guard.last_warn = Some(now);
            Some(suppressed)
        } else {
            guard.suppressed = guard.suppressed.saturating_add(1);
            None
        }
    }
}

fn warn_process_lookup_saturated(limit: usize) {
    static WARN_LIMITER: OnceLock<WarnRateLimiter> = OnceLock::new();
    let limiter = WARN_LIMITER.get_or_init(|| WarnRateLimiter::new(PROCESS_LOOKUP_WARN_INTERVAL));
    if let Some(suppressed) = limiter.check(Instant::now()) {
        tracing::warn!(
            limit,
            suppressed,
            "process lookup concurrency cap reached; skipping procfs scan so connection degrades to unmatched without blocking"
        );
    }
}

/// Run a blocking process lookup under `limiter`.
///
/// Acquires a permit *before* spawning onto Tokio's blocking pool and moves the
/// RAII permit into the `spawn_blocking` closure so the permit covers the entire
/// procfs scan (and stays held until the blocking scan returns even if the
/// awaiting future is cancelled). When permits are exhausted, fast-degrades to
/// `None` without blocking the connection.
async fn run_bounded_process_lookup<F>(
    limiter: &ProcessLookupLimiter,
    lookup: F,
) -> Option<crate::process::ProcessInfo>
where
    F: FnOnce() -> Option<crate::process::ProcessInfo> + Send + 'static,
{
    let Some(permit) = limiter.try_acquire() else {
        warn_process_lookup_saturated(limiter.limit);
        return None;
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        lookup()
    })
    .await
    .ok()
    .flatten()
}

// ============================================================================
// Public Routing Types
// ============================================================================

#[derive(Clone, Debug)]
pub struct RouteContext {
    pub network: String,
    pub source: Option<SocketAddr>,
    pub sniff_payload: Option<Vec<u8>>,
    pub dns_query_type: Option<u16>,
    /// Optional pre-resolved process metadata. When both are `None` and the
    /// route needs process data, the router resolves them from `source` on
    /// Linux (see [`crate::process`]).
    pub process_name: Option<String>,
    pub process_path: Option<String>,
}

impl Default for RouteContext {
    fn default() -> Self {
        Self {
            network: "tcp".to_string(),
            source: None,
            sniff_payload: None,
            dns_query_type: None,
            process_name: None,
            process_path: None,
        }
    }
}

#[derive(Clone)]
pub enum RouteDecision {
    Outbound {
        outbound: OutboundRef,
        dest: Addr,
        dial_ctx: DialContext,
    },
    HijackDns {
        dest: Addr,
    },
}

impl fmt::Debug for RouteDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteDecision::Outbound {
                outbound,
                dest,
                dial_ctx,
            } => f
                .debug_struct("Outbound")
                .field("tag", &outbound.tag())
                .field("kind", &outbound.kind())
                .field("dest", dest)
                .field("constraint", &dial_ctx.constraint)
                .finish(),
            RouteDecision::HijackDns { dest } => {
                f.debug_struct("HijackDns").field("dest", dest).finish()
            }
        }
    }
}

fn is_tunnel_outbound_kind(kind: &str) -> bool {
    matches!(kind, "warp" | "wireguard" | "openvpn" | "psiphon" | "tor")
}

fn resolve_active_group_leaf(
    reg: &Registry,
    outbound: &OutboundRef,
    visited: &mut HashSet<String>,
) -> Option<OutboundRef> {
    // UrlTest switches members dynamically inside `pick()` (first probe and periodic
    // re-probes), so never lock its pre-probe `group_now()` into a static constraint.
    if outbound.kind() == "urltest" {
        return None;
    }
    if outbound.kind() != "selector" {
        return Some(outbound.clone());
    }
    if !visited.insert(outbound.tag().to_string()) {
        return None;
    }
    let now_tag = outbound.group_now()?;
    let member = reg.get(&now_tag).ok()?;
    resolve_active_group_leaf(reg, &member, visited)
}

fn group_contains_tunnel(
    reg: &Registry,
    outbound: &OutboundRef,
    visited: &mut HashSet<String>,
) -> bool {
    if is_tunnel_outbound_kind(outbound.kind()) {
        return true;
    }
    if !matches!(outbound.kind(), "selector" | "urltest") {
        return false;
    }
    if !visited.insert(outbound.tag().to_string()) {
        return false;
    }
    if let Some(members) = outbound.group_all() {
        for m in members {
            if let Ok(ob) = reg.get(&m) {
                if group_contains_tunnel(reg, &ob, visited) {
                    return true;
                }
            }
        }
    }
    false
}

fn build_dial_context(
    reg: &Registry,
    outbound: &OutboundRef,
    inbound: &str,
    domain_hint: Option<String>,
) -> DialContext {
    let constraint = match outbound.kind() {
        "direct" => EgressConstraint::DirectOnly {
            tag: outbound.tag().to_string(),
        },
        k if is_tunnel_outbound_kind(k) => EgressConstraint::TunnelOnly {
            tag: outbound.tag().to_string(),
        },
        // UrlTest selects dynamically inside `pick()`; leave Unconstrained here so
        // `UrlTest::dial_*_ctx` derives the exact `DirectOnly` / `TunnelOnly` constraint
        // for the actually chosen member after probing via `delegate_group_ctx`.
        "urltest" => EgressConstraint::Unconstrained,
        "selector" => {
            let mut visited = HashSet::new();
            match resolve_active_group_leaf(reg, outbound, &mut visited) {
                Some(leaf) if leaf.kind() == "direct" => EgressConstraint::DirectOnly {
                    tag: outbound.tag().to_string(),
                },
                Some(leaf) if is_tunnel_outbound_kind(leaf.kind()) => {
                    EgressConstraint::TunnelOnly {
                        tag: outbound.tag().to_string(),
                    }
                }
                _ => EgressConstraint::Unconstrained,
            }
        }
        _ => EgressConstraint::Unconstrained,
    };
    DialContext {
        constraint,
        inbound_tag: Some(inbound.to_string()),
        original_domain: domain_hint,
        is_bootstrap: false,
    }
}

pub struct Router {
    reg: Registry,
    dns: Arc<DnsClient>,
    final_tag: Option<String>,
    rules: Vec<Rule>,
    rule_sets: Arc<RwLock<HashMap<String, Vec<HeadlessRule>>>>,
    clash_mode: Arc<RwLock<String>>,
    /// Upstream `route.find_process`: force process lookup even when no
    /// process rule exists (used there for logging). Process rules enable the
    /// lookup automatically.
    find_process: bool,
    process_lookup_limiter: ProcessLookupLimiter,
    bg_stop: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for Router {
    fn drop(&mut self) {
        let (lock, cv) = &*self.bg_stop;
        if let Ok(mut stopped) = lock.lock() {
            *stopped = true;
            cv.notify_all();
        }
    }
}

struct Rule {
    matcher: HeadlessRule,
    action: RuleAction,
}

enum RuleAction {
    Route(String),
    Reject,
    HijackDns,
    Sniff {
        sniffers: Vec<String>,
        override_destination: bool,
    },
    Resolve {
        server: Option<String>,
        strategy: Option<String>,
        #[allow(dead_code)]
        disable_cache: bool,
    },
}

// ============================================================================
// HeadlessRule & Matchers
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogicalMode {
    And,
    Or,
}

#[derive(Clone, Debug)]
pub(crate) enum HeadlessRule {
    Default(Box<DefaultRuleMatcher>),
    Logical {
        mode: LogicalMode,
        rules: Vec<HeadlessRule>,
        invert: bool,
    },
}

#[derive(Clone, Default, Debug)]
pub(crate) struct IpRangeList {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeList {
    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub(crate) fn push_cidr(&mut self, s: &str) -> Result<()> {
        let s = s.trim();
        if let Some((ip_s, pfx_s)) = s.split_once('/') {
            let ip: IpAddr = ip_s
                .parse()
                .map_err(|e| anyhow!("invalid ip in cidr '{s}': {e}"))?;
            let pfx: u32 = pfx_s
                .parse()
                .map_err(|e| anyhow!("invalid prefix in cidr '{s}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if pfx > 32 {
                        return Err(anyhow!("ipv4 cidr prefix > 32: '{s}'"));
                    }
                    let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                    let net = u32::from(v4) & mask;
                    let end = net | !mask;
                    self.v4.push((net, end));
                }
                IpAddr::V6(v6) => {
                    if pfx > 128 {
                        return Err(anyhow!("ipv6 cidr prefix > 128: '{s}'"));
                    }
                    let mask = if pfx == 0 { 0 } else { !0u128 << (128 - pfx) };
                    let net = u128::from(v6) & mask;
                    let end = net | !mask;
                    self.v6.push((net, end));
                }
            }
        } else {
            let ip: IpAddr = s
                .parse()
                .map_err(|e| anyhow!("invalid cidr/ip '{s}': {e}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    let v = u32::from(v4);
                    self.v4.push((v, v));
                }
                IpAddr::V6(v6) => {
                    let v = u128::from(v6);
                    self.v6.push((v, v));
                }
            }
        }
        Ok(())
    }

    fn extend(&mut self, other: IpRangeList) {
        self.v4.extend(other.v4);
        self.v6.extend(other.v6);
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                self.v4.iter().any(|&(lo, hi)| n >= lo && n <= hi)
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                self.v6.iter().any(|&(lo, hi)| n >= lo && n <= hi)
            }
        }
    }
}

#[derive(Clone, Default, Debug)]
pub(crate) struct DefaultRuleMatcher {
    inbound: Vec<String>,
    protocol: Vec<String>,
    domain: Vec<String>,
    /// Normalized lowercase; leading `.` preserved if present (strict subdomain match).
    domain_suffix: Vec<String>,
    domain_keyword: Vec<String>,
    domain_regex: Vec<Regex>,
    domain_matcher: Option<DomainMatcher>,
    ip_cidr: IpRangeList,
    source_ip_cidr: IpRangeList,
    ip_is_private: bool,
    source_ip_is_private: bool,
    ip_version: Option<u8>,
    port: Vec<u16>,
    port_range: Vec<(u16, u16)>,
    source_port: Vec<u16>,
    source_port_range: Vec<(u16, u16)>,
    network: Vec<String>,
    query_type: Vec<u16>,
    /// Exact executable basenames.
    process_name: Vec<String>,
    /// Exact executable paths.
    process_path: Vec<String>,
    process_path_regex: Vec<Regex>,
    clash_mode: Vec<String>,
    rule_set: Vec<String>,
    /// True when any unsupported OS/device metadata filter is specified
    /// (`package_name`, `wifi_ssid`, `wifi_bssid`, `network_type`,
    /// `network_is_expensive`, `network_is_constrained`, etc.).
    /// Because this router has no OS metadata, such rules never match.
    has_unmatchable_filter: bool,
    invert: bool,
}

struct EvalState<'a> {
    inbound: &'a str,
    network: String,
    source: Option<SocketAddr>,
    dest: Addr,
    /// Preserved domain for matching even if `dest` is resolved to IP or DNS qname is sniffed.
    domain_hint: Option<String>,
    protocol: Option<String>,
    dns_query_type: Option<u16>,
    process_name: Option<String>,
    process_path: Option<String>,
    clash_mode: &'a str,
    /// Recorded error if an explicit-server `resolve` rule failed (fail-closed when
    /// subsequent route selects a TunnelOnly outbound).
    resolve_server_error: Option<String>,
}

impl EvalState<'_> {
    fn match_domain(&self) -> Option<String> {
        match &self.dest {
            Addr::Domain(h, _) => Some(h.trim_end_matches('.').to_ascii_lowercase()),
            Addr::Socket(_) => self
                .domain_hint
                .as_ref()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase()),
        }
    }

    fn match_ip(&self) -> Option<IpAddr> {
        match &self.dest {
            Addr::Socket(sa) => Some(sa.ip()),
            Addr::Domain(_, _) => None,
        }
    }
}

impl HeadlessRule {
    fn from_value(v: &Value) -> Result<Self> {
        if !v.is_object() {
            return Err(anyhow!("route rule must be a JSON object, got {v}"));
        }
        match s_strict(v, "type", "route rule")? {
            Some("logical") => {
                let mode = match s_strict(v, "mode", "route rule")? {
                    Some("and") => LogicalMode::And,
                    Some("or") => LogicalMode::Or,
                    Some(other) => return Err(anyhow!("invalid logical rule mode '{other}'")),
                    None => return Err(anyhow!("logical rule missing mode")),
                };
                let sub_arr = v
                    .get("rules")
                    .and_then(|x| x.as_array())
                    .ok_or_else(|| anyhow!("logical rule missing 'rules' array"))?;
                let mut rules = Vec::with_capacity(sub_arr.len());
                for sub in sub_arr {
                    rules.push(HeadlessRule::from_value(sub)?);
                }
                let invert = b_strict(v, "invert", "route rule")?;
                Ok(HeadlessRule::Logical {
                    mode,
                    rules,
                    invert,
                })
            }
            None | Some("default") | Some("") => Ok(HeadlessRule::Default(Box::new(
                DefaultRuleMatcher::from_value(v)?,
            ))),
            Some(other) => Err(anyhow!("unsupported rule type '{other}'")),
        }
    }

    fn collect_rule_sets<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            HeadlessRule::Default(m) => {
                for rs in &m.rule_set {
                    out.push(rs.as_str());
                }
            }
            HeadlessRule::Logical { rules, .. } => {
                for r in rules {
                    r.collect_rule_sets(out);
                }
            }
        }
    }

    fn uses_clash_mode(&self) -> bool {
        match self {
            HeadlessRule::Default(m) => !m.clash_mode.is_empty(),
            HeadlessRule::Logical { rules, .. } => rules.iter().any(|r| r.uses_clash_mode()),
        }
    }

    fn needs_process(&self) -> bool {
        match self {
            HeadlessRule::Default(m) => m.needs_process(),
            HeadlessRule::Logical { rules, .. } => rules.iter().any(|r| r.needs_process()),
        }
    }

    fn matches(
        &self,
        eval: &EvalState<'_>,
        rule_sets: &HashMap<String, Vec<HeadlessRule>>,
    ) -> bool {
        match self {
            HeadlessRule::Default(m) => m.matches(eval, rule_sets),
            HeadlessRule::Logical {
                mode,
                rules,
                invert,
            } => {
                let m = match mode {
                    LogicalMode::And => rules.iter().all(|r| r.matches(eval, rule_sets)),
                    LogicalMode::Or => rules.iter().any(|r| r.matches(eval, rule_sets)),
                };
                if *invert {
                    !m
                } else {
                    m
                }
            }
        }
    }

    pub(crate) fn has_ip_matcher(&self) -> bool {
        match self {
            HeadlessRule::Default(m) => !m.ip_cidr.is_empty() || m.ip_is_private,
            HeadlessRule::Logical { rules, .. } => rules.iter().any(|r| r.has_ip_matcher()),
        }
    }

    pub(crate) fn has_domain_matcher(&self) -> bool {
        match self {
            HeadlessRule::Default(m) => {
                !m.domain.is_empty()
                    || !m.domain_suffix.is_empty()
                    || !m.domain_keyword.is_empty()
                    || !m.domain_regex.is_empty()
                    || m.domain_matcher.is_some()
            }
            HeadlessRule::Logical { rules, .. } => rules.iter().any(|r| r.has_domain_matcher()),
        }
    }

    pub(crate) fn matches_dns_domain(&self, domain: &str) -> bool {
        match self {
            HeadlessRule::Default(m) => {
                let has_dom = !m.domain.is_empty()
                    || !m.domain_suffix.is_empty()
                    || !m.domain_keyword.is_empty()
                    || !m.domain_regex.is_empty()
                    || m.domain_matcher.is_some();
                if !has_dom {
                    return false;
                }
                let mut hit = m.domain.iter().any(|d| d == domain)
                    || m.domain_suffix.iter().any(|suf| match_suffix(domain, suf))
                    || m.domain_keyword.iter().any(|kw| domain.contains(kw.as_str()))
                    || m.domain_regex.iter().any(|re| re.is_match(domain));
                if !hit {
                    if let Some(dm) = &m.domain_matcher {
                        if dm.matches(domain) {
                            hit = true;
                        }
                    }
                }
                if m.invert {
                    !hit
                } else {
                    hit
                }
            }
            HeadlessRule::Logical {
                mode,
                rules,
                invert,
            } => {
                let res = match mode {
                    LogicalMode::And => rules.iter().all(|r| r.matches_dns_domain(domain)),
                    LogicalMode::Or => rules.iter().any(|r| r.matches_dns_domain(domain)),
                };
                if *invert {
                    !res
                } else {
                    res
                }
            }
        }
    }

    pub(crate) fn matches_dns_ip(&self, ip: IpAddr) -> bool {
        match self {
            HeadlessRule::Default(m) => {
                let has_ip = !m.ip_cidr.is_empty() || m.ip_is_private;
                if !has_ip {
                    return false;
                }
                let hit = (!m.ip_cidr.is_empty() && m.ip_cidr.contains(ip))
                    || (m.ip_is_private && is_private_ip(ip));
                if m.invert {
                    !hit
                } else {
                    hit
                }
            }
            HeadlessRule::Logical {
                mode,
                rules,
                invert,
            } => {
                let res = match mode {
                    LogicalMode::And => rules.iter().all(|r| r.matches_dns_ip(ip)),
                    LogicalMode::Or => rules.iter().any(|r| r.matches_dns_ip(ip)),
                };
                if *invert {
                    !res
                } else {
                    res
                }
            }
        }
    }
}

impl DefaultRuleMatcher {
    fn needs_process(&self) -> bool {
        !self.process_name.is_empty()
            || !self.process_path.is_empty()
            || !self.process_path_regex.is_empty()
    }

    fn from_value(v: &Value) -> Result<Self> {
        let inbound = str_list(v, "inbound")?;
        let protocol = str_list(v, "protocol")?
            .into_iter()
            .map(|p| p.to_ascii_lowercase())
            .collect();
        let domain = str_list(v, "domain")?
            .into_iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let domain_suffix = str_list(v, "domain_suffix")?
            .into_iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty() && d != ".")
            .collect();
        let domain_keyword = str_list(v, "domain_keyword")?
            .into_iter()
            .map(|k| k.to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();

        let mut domain_regex = Vec::new();
        for pat in str_list(v, "domain_regex")? {
            let re = Regex::new(&pat).map_err(|e| anyhow!("invalid domain_regex '{pat}': {e}"))?;
            domain_regex.push(re);
        }

        let mut ip_cidr = IpRangeList::default();
        for c in str_list(v, "ip_cidr")? {
            ip_cidr.push_cidr(&c)?;
        }

        let mut source_ip_cidr = IpRangeList::default();
        for c in str_list(v, "source_ip_cidr")? {
            source_ip_cidr.push_cidr(&c)?;
        }

        let ip_is_private = b_strict(v, "ip_is_private", "route rule")?;
        let source_ip_is_private = b_strict(v, "source_ip_is_private", "route rule")?;
        let ip_version = match v.get("ip_version") {
            None | Some(Value::Null) => None,
            Some(val) => match val.as_u64() {
                Some(4) => Some(4u8),
                Some(6) => Some(6u8),
                _ => {
                    return Err(anyhow!(
                        "route rule ip_version must be integer 4 or 6, got {val}"
                    ));
                }
            },
        };

        let port = u16_list(v, "port")?;
        let mut port_range = Vec::new();
        for pr in str_list(v, "port_range")? {
            port_range.push(parse_port_range(&pr)?);
        }

        let source_port = u16_list(v, "source_port")?;
        let mut source_port_range = Vec::new();
        for pr in str_list(v, "source_port_range")? {
            source_port_range.push(parse_port_range(&pr)?);
        }

        let network = str_list(v, "network")?
            .into_iter()
            .map(|n| n.to_ascii_lowercase())
            .collect();

        let query_type = parse_query_type_list(v, "query_type")?;
        let process_name = str_list(v, "process_name")?
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let process_path = str_list(v, "process_path")?
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        let mut process_path_regex = Vec::new();
        for pat in str_list(v, "process_path_regex")? {
            let re =
                Regex::new(&pat).map_err(|e| anyhow!("invalid process_path_regex '{pat}': {e}"))?;
            process_path_regex.push(re);
        }
        let clash_mode = match s_strict(v, "clash_mode", "route rule")? {
            Some(m) if !m.is_empty() => vec![m.to_ascii_lowercase()],
            _ => Vec::new(),
        };
        let rule_set = str_list(v, "rule_set")?;

        for field in crate::validate::ROUTE_UNSUPPORTED_METADATA_MATCHERS {
            if let Some(fv) = v.get(*field) {
                if crate::validate::typed_is_non_default(
                    "route rule",
                    field,
                    fv,
                    crate::validate::metadata_matcher_type(field),
                )? {
                    return Err(anyhow!(
                        "route rule: unsupported metadata matcher '{field}' is not implemented"
                    ));
                }
            }
        }
        let has_unmatchable_filter = false;

        let invert = b_strict(v, "invert", "route rule")?;

        Ok(Self {
            inbound,
            protocol,
            domain,
            domain_suffix,
            domain_keyword,
            domain_regex,
            domain_matcher: None,
            ip_cidr,
            source_ip_cidr,
            ip_is_private,
            source_ip_is_private,
            ip_version,
            port,
            port_range,
            source_port,
            source_port_range,
            network,
            query_type,
            process_name,
            process_path,
            process_path_regex,
            clash_mode,
            rule_set,
            has_unmatchable_filter,
            invert,
        })
    }

    fn matches(
        &self,
        eval: &EvalState<'_>,
        rule_sets: &HashMap<String, Vec<HeadlessRule>>,
    ) -> bool {
        // No OS/device metadata available; rules filtering on these fields never match.
        if self.has_unmatchable_filter {
            return false;
        }

        let mut matched = true;

        if !self.inbound.is_empty() && !self.inbound.iter().any(|x| x == eval.inbound) {
            matched = false;
        }

        if matched && !self.network.is_empty() && !self.network.iter().any(|n| n == &eval.network) {
            matched = false;
        }

        if matched && !self.protocol.is_empty() {
            match eval.protocol.as_deref() {
                Some(p) if self.protocol.iter().any(|x| x == p) => {}
                _ => matched = false,
            }
        }

        if matched
            && !self.clash_mode.is_empty()
            && !self.clash_mode.iter().any(|m| m == eval.clash_mode)
        {
            matched = false;
        }

        if matched && !self.query_type.is_empty() {
            match eval.dns_query_type {
                Some(qt) if self.query_type.contains(&qt) => {}
                _ => matched = false,
            }
        }

        // Process fields are independent AND conditions (each list is OR
        // within itself), matching sing-box DefaultRule behavior.
        if matched && !self.process_name.is_empty() {
            match eval.process_name.as_deref() {
                Some(name) if self.process_name.iter().any(|x| x == name) => {}
                _ => matched = false,
            }
        }

        if matched && !self.process_path.is_empty() {
            match eval.process_path.as_deref() {
                Some(path) if self.process_path.iter().any(|x| x == path) => {}
                _ => matched = false,
            }
        }

        if matched && !self.process_path_regex.is_empty() {
            match eval.process_path.as_deref() {
                Some(path) if self.process_path_regex.iter().any(|re| re.is_match(path)) => {}
                _ => matched = false,
            }
        }

        // Destination address group (domain / domain_suffix / domain_keyword /
        // domain_regex / succinct domain_matcher / ip_cidr / ip_is_private):
        // ORed within the destination-address group per sing-box DefaultRule semantics.
        let has_dest_addr_filter = !self.domain.is_empty()
            || !self.domain_suffix.is_empty()
            || !self.domain_keyword.is_empty()
            || !self.domain_regex.is_empty()
            || self.domain_matcher.is_some()
            || !self.ip_cidr.is_empty()
            || self.ip_is_private;
        if matched && has_dest_addr_filter {
            let mut addr_hit = false;
            if let Some(h) = eval.match_domain() {
                if self.domain.iter().any(|d| d == &h) {
                    addr_hit = true;
                }
                if !addr_hit && self.domain_suffix.iter().any(|suf| match_suffix(&h, suf)) {
                    addr_hit = true;
                }
                if !addr_hit && self.domain_keyword.iter().any(|kw| h.contains(kw.as_str())) {
                    addr_hit = true;
                }
                if !addr_hit && self.domain_regex.iter().any(|re| re.is_match(&h)) {
                    addr_hit = true;
                }
                if !addr_hit {
                    if let Some(dm) = &self.domain_matcher {
                        if dm.matches(&h) {
                            addr_hit = true;
                        }
                    }
                }
            }
            if !addr_hit {
                if let Some(ip) = eval.match_ip() {
                    if !self.ip_cidr.is_empty() && self.ip_cidr.contains(ip) {
                        addr_hit = true;
                    }
                    if !addr_hit && self.ip_is_private && is_private_ip(ip) {
                        addr_hit = true;
                    }
                }
            }
            if !addr_hit {
                matched = false;
            }
        }

        if matched {
            if let Some(iv) = self.ip_version {
                let iv_hit = match eval.match_ip() {
                    Some(IpAddr::V4(_)) => iv == 4,
                    Some(IpAddr::V6(_)) => iv == 6,
                    None => false,
                };
                if !iv_hit {
                    matched = false;
                }
            }
        }

        // Source IP group (source_ip_cidr || source_ip_is_private)
        let has_src_ip_filter = !self.source_ip_cidr.is_empty() || self.source_ip_is_private;
        if matched && has_src_ip_filter {
            let src_hit = match eval.source {
                Some(sa) => {
                    let ip = sa.ip();
                    (!self.source_ip_cidr.is_empty() && self.source_ip_cidr.contains(ip))
                        || (self.source_ip_is_private && is_private_ip(ip))
                }
                None => false,
            };
            if !src_hit {
                matched = false;
            }
        }

        // Destination port group (port || port_range)
        let has_port_filter = !self.port.is_empty() || !self.port_range.is_empty();
        if matched && has_port_filter {
            let p = eval.dest.port();
            let port_hit = self.port.contains(&p)
                || self.port_range.iter().any(|&(lo, hi)| p >= lo && p <= hi);
            if !port_hit {
                matched = false;
            }
        }

        // Source port group (source_port || source_port_range)
        let has_src_port_filter =
            !self.source_port.is_empty() || !self.source_port_range.is_empty();
        if matched && has_src_port_filter {
            let sport_hit = match eval.source {
                Some(sa) => {
                    let sp = sa.port();
                    self.source_port.contains(&sp)
                        || self
                            .source_port_range
                            .iter()
                            .any(|&(lo, hi)| sp >= lo && sp <= hi)
                }
                None => false,
            };
            if !sport_hit {
                matched = false;
            }
        }

        if matched && !self.rule_set.is_empty() {
            let rs_hit = self.rule_set.iter().any(|rs_tag| {
                rule_sets
                    .get(rs_tag)
                    .map(|list| list.iter().any(|r| r.matches(eval, rule_sets)))
                    .unwrap_or(false)
            });
            if !rs_hit {
                matched = false;
            }
        }

        if self.invert {
            !matched
        } else {
            matched
        }
    }
}

fn match_suffix(host: &str, suf: &str) -> bool {
    if suf.starts_with('.') {
        // Strict subdomain suffix (e.g. ".example.com" matches "a.example.com", not "example.com")
        host.ends_with(suf)
    } else {
        host == suf
            || (host.len() > suf.len()
                && host.ends_with(suf)
                && host.as_bytes()[host.len() - suf.len() - 1] == b'.')
    }
}

pub(crate) fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

fn is_private_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking/fakeip
}

// ============================================================================
// Router Implementation
// ============================================================================

impl Router {
    pub fn new(cfg: &Value, reg: Registry) -> Result<Self> {
        Self::new_with_cache(cfg, reg, None)
    }

    pub(crate) fn new_with_cache(
        cfg: &Value,
        reg: Registry,
        cache: Option<Arc<crate::clash_api::CacheStore>>,
    ) -> Result<Self> {
        let dns = Arc::new(DnsClient::new(cfg)?);
        let bg_stop = Arc::new((Mutex::new(false), Condvar::new()));
        let initial_mode = {
            let clash = cfg
                .get("experimental")
                .filter(|e| !e.is_null())
                .map(|e| {
                    if !e.is_object() {
                        return Err(anyhow!("experimental must be a JSON object"));
                    }
                    Ok(e.get("clash_api").filter(|c| !c.is_null()))
                })
                .transpose()?
                .flatten();
            match clash {
                Some(c) => {
                    if !c.is_object() {
                        return Err(anyhow!("experimental.clash_api must be a JSON object"));
                    }
                    match s_strict(c, "default_mode", "experimental.clash_api")? {
                        Some(m) if !m.trim().is_empty() => {
                            let low = m.trim().to_ascii_lowercase();
                            if matches!(low.as_str(), "rule" | "global" | "direct") {
                                low
                            } else {
                                return Err(anyhow!(
                                    "experimental.clash_api.default_mode: invalid mode '{m}' (expected rule|global|direct)"
                                ));
                            }
                        }
                        _ => "rule".to_string(),
                    }
                }
                None => "rule".to_string(),
            }
        };
        let clash_mode = Arc::new(RwLock::new(initial_mode));

        let Some(route_cfg) = cfg.get("route").filter(|v| !v.is_null()) else {
            let empty_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
            dns.validate_rule_set_refs(&empty_tags)?;
            let rule_sets = Arc::new(RwLock::new(HashMap::new()));
            dns.attach_rule_sets(rule_sets.clone());
            return Ok(Self {
                reg,
                dns,
                final_tag: None,
                rules: Vec::new(),
                rule_sets,
                clash_mode,
                find_process: false,
                process_lookup_limiter: ProcessLookupLimiter::global(),
                bg_stop,
            });
        };

        crate::validate::validate_route_section(route_cfg)?;
        let find_process = b_strict(route_cfg, "find_process", "route")?;

        let final_tag = s_strict(route_cfg, "final", "route")?
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        if let Some(ref ft) = final_tag {
            if !reg.outbounds.contains_key(ft) {
                return Err(anyhow!("route.final: outbound not found: '{ft}'"));
            }
        }

        // Load rule_sets first so rules can validate references.
        let mut initial_sets: HashMap<String, Vec<HeadlessRule>> = HashMap::new();
        let mut remote_jobs: Vec<RemoteRefreshJob> = Vec::new();
        for rs in arr_strict(route_cfg, "rule_set", "route")? {
            if !rs.is_object() {
                return Err(anyhow!("route.rule_set entry must be a JSON object"));
            }
            let tag = s_strict(rs, "tag", "route.rule_set")?
                .filter(|t| !t.is_empty())
                .ok_or_else(|| anyhow!("rule_set missing tag"))?;
            let rs_type = match rs.get("type") {
                Some(Value::String(t)) if !t.is_empty() => t.as_str(),
                None | Some(Value::Null)
                    if rs.get("rules").and_then(|x| x.as_array()).is_some() =>
                {
                    "inline"
                }
                Some(Value::String(_)) | None | Some(Value::Null) => {
                    return Err(anyhow!("rule_set '{tag}': missing type"));
                }
                Some(_) => return Err(anyhow!("rule_set '{tag}': type must be a string")),
            };
            let (loaded, refresh) = load_rule_set(tag, rs_type, rs, cache.as_ref())?;
            initial_sets.insert(tag.to_string(), loaded);
            if let Some(job) = refresh {
                remote_jobs.push(job);
            }
        }

        let mut rules = Vec::new();
        for r in arr_strict(route_cfg, "rules", "route")? {
            let matcher = HeadlessRule::from_value(r)?;
            let mut refs = Vec::new();
            matcher.collect_rule_sets(&mut refs);
            for rs_tag in refs {
                if !initial_sets.contains_key(rs_tag) {
                    return Err(anyhow!(
                        "route rule references undefined rule_set '{rs_tag}'"
                    ));
                }
            }
            let action = parse_rule_action(r)?;
            rules.push(Rule { matcher, action });
        }

        let known_rs_tags: std::collections::HashSet<String> =
            initial_sets.keys().cloned().collect();
        dns.validate_rule_set_refs(&known_rs_tags)?;
        let rule_sets = Arc::new(RwLock::new(initial_sets));
        dns.attach_rule_sets(rule_sets.clone());

        // Spawn background refresh threads for remote rule_sets with update_interval > 0.
        for job in remote_jobs {
            spawn_remote_refresh(job, Arc::downgrade(&rule_sets), bg_stop.clone());
        }

        Ok(Self {
            reg,
            dns,
            final_tag,
            rules,
            rule_sets,
            clash_mode,
            find_process,
            process_lookup_limiter: ProcessLookupLimiter::global(),
            bg_stop,
        })
    }

    #[cfg(test)]
    fn with_process_lookup_limiter(mut self, limiter: ProcessLookupLimiter) -> Self {
        self.process_lookup_limiter = limiter;
        self
    }

    /// Process lookup runs automatically when any route/rule_set matcher
    /// references process fields, or when `route.find_process` is enabled.
    pub fn needs_process(&self) -> bool {
        if self.find_process {
            return true;
        }
        if self.rules.iter().any(|r| r.matcher.needs_process()) {
            return true;
        }
        let sets = self.rule_sets.read().unwrap();
        sets.values()
            .any(|list| list.iter().any(|r| r.needs_process()))
    }

    pub fn clash_mode(&self) -> Arc<RwLock<String>> {
        self.clash_mode.clone()
    }

    pub fn needs_sniff(&self) -> bool {
        self.rules
            .iter()
            .any(|r| matches!(r.action, RuleAction::Sniff { .. }))
    }

    pub fn dns_client(&self) -> Arc<DnsClient> {
        self.dns.clone()
    }

    fn find_direct_outbound(&self) -> Result<OutboundRef> {
        if self.reg.outbounds.contains_key("direct") {
            return self.reg.get("direct");
        }
        for tag in &self.reg.order {
            if let Some(ob) = self.reg.outbounds.get(tag) {
                if ob.kind() == "direct" {
                    return self.reg.get(tag);
                }
            }
        }
        Err(anyhow!("clash_mode 'direct' requires a direct outbound"))
    }

    fn find_global_outbound(&self) -> Result<OutboundRef> {
        if self.reg.outbounds.contains_key("GLOBAL") {
            return self.reg.get("GLOBAL");
        }
        if let Some(tag) = &self.final_tag {
            return self.reg.get(tag);
        }
        self.reg.first()
    }

    pub fn registry_get(&self, tag: &str) -> Result<OutboundRef> {
        self.reg.get(tag)
    }

    pub async fn route_decision(
        &self,
        inbound: &str,
        dest: &Addr,
        ctx: &RouteContext,
    ) -> Result<RouteDecision> {
        let current_mode = self.clash_mode.read().unwrap().clone();
        let network = if ctx.network.is_empty() {
            "tcp".to_string()
        } else {
            ctx.network.to_ascii_lowercase()
        };
        let mut process_name = ctx.process_name.clone();
        let mut process_path = ctx.process_path.clone();
        if (process_name.is_none() || process_path.is_none()) && self.needs_process() {
            if let Some(source) = ctx.source {
                if !source.ip().is_unspecified() && source.port() != 0 {
                    let net_owned = network.clone();
                    let dest_owned = dest.clone();
                    let found =
                        run_bounded_process_lookup(&self.process_lookup_limiter, move || {
                            crate::process::find_process_info(&net_owned, source, Some(&dest_owned))
                        })
                        .await;
                    if let Some(info) = found {
                        if self.find_process {
                            tracing::debug!(
                                inbound = %inbound,
                                network = %network,
                                source = %source,
                                process_name = %info.name,
                                process_path = %info.path,
                                "resolved connection process"
                            );
                        }
                        if process_name.is_none() {
                            process_name = Some(info.name);
                        }
                        if process_path.is_none() {
                            process_path = Some(info.path);
                        }
                    }
                }
            }
        }
        let mut eval = EvalState {
            inbound,
            network,
            source: ctx.source,
            dest: dest.clone(),
            domain_hint: match dest {
                Addr::Domain(h, _) => Some(h.clone()),
                Addr::Socket(_) => None,
            },
            protocol: None,
            dns_query_type: ctx.dns_query_type,
            process_name,
            process_path,
            clash_mode: current_mode.as_str(),
            resolve_server_error: None,
        };

        let mode_override = matches!(current_mode.as_str(), "direct" | "global");

        for rule in &self.rules {
            // In `direct` or `global` mode, still honour explicit `clash_mode` rules
            // (and non-terminal sniff/resolve rules when clash_mode rules exist),
            // while bypassing normal terminal rules so global/direct mode takes effect.
            if mode_override
                && !rule.matcher.uses_clash_mode()
                && !matches!(
                    rule.action,
                    RuleAction::Sniff { .. } | RuleAction::Resolve { .. }
                )
            {
                continue;
            }
            let hit = {
                let rs_guard = self.rule_sets.read().unwrap();
                rule.matcher.matches(&eval, &rs_guard)
            };
            if !hit {
                continue;
            }
            match &rule.action {
                RuleAction::Route(ob_tag) => {
                    let outbound = self.reg.get(ob_tag)?;
                    let dial_ctx = build_dial_context(
                        &self.reg,
                        &outbound,
                        eval.inbound,
                        eval.domain_hint.clone(),
                    );
                    let mut visited = HashSet::new();
                    if dial_ctx.constraint.is_tunnel_only()
                        || group_contains_tunnel(&self.reg, &outbound, &mut visited)
                    {
                        if let Some(ref rerr) = eval.resolve_server_error {
                            return Err(anyhow!(
                                "route resolve failed (fail-closed for tunnel outbound '{}'): {rerr}",
                                outbound.tag()
                            ));
                        }
                    }
                    return Ok(RouteDecision::Outbound {
                        outbound,
                        dest: eval.dest,
                        dial_ctx,
                    });
                }
                RuleAction::Reject => {
                    return Err(anyhow!(
                        "route reject: inbound={inbound} dest={}",
                        eval.dest
                    ));
                }
                RuleAction::HijackDns => {
                    return Ok(RouteDecision::HijackDns { dest: eval.dest });
                }
                RuleAction::Sniff {
                    sniffers,
                    override_destination,
                } => {
                    if let Some(payload) = ctx.sniff_payload.as_deref() {
                        if !payload.is_empty() {
                            if let Some(sr) = sniff_payload(payload, &eval.network, sniffers) {
                                eval.protocol = Some(sr.protocol.clone());
                                if let Some(qt) = sr.dns_query_type {
                                    eval.dns_query_type = Some(qt);
                                }
                                if let Some(dom) = sr.domain {
                                    eval.domain_hint = Some(dom.clone());
                                    // For DNS queries, qname is the queried domain rather than the
                                    // DNS server target; keep destination IP intact so hijacked
                                    // replies and non-hijacked DNS forwarding still target the
                                    // DNS server, while TLS/HTTP override IP destinations.
                                    if *override_destination && sr.protocol != "dns" {
                                        if let Addr::Socket(sa) = eval.dest {
                                            eval.dest = Addr::Domain(dom, sa.port());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                RuleAction::Resolve {
                    server,
                    strategy,
                    disable_cache,
                } => {
                    if let Addr::Domain(host, port) = eval.dest.clone() {
                        if crate::proto_tor::is_onion_host(&host) {
                            tracing::debug!(
                                host = %host,
                                "route resolve skipped for .onion domain to prevent local DNS leak"
                            );
                            continue;
                        }
                        let strat = strategy.as_deref().unwrap_or("");
                        let resolve_ctx = DialContext {
                            constraint: EgressConstraint::Unconstrained,
                            inbound_tag: Some(eval.inbound.to_string()),
                            original_domain: Some(host.clone()),
                            is_bootstrap: false,
                        };
                        match self
                            .dns
                            .lookup_with_constraint_opts(
                                &host,
                                server.as_deref(),
                                strat,
                                &resolve_ctx,
                                *disable_cache,
                            )
                            .await
                        {
                            Ok(ips) if !ips.is_empty() => {
                                eval.dest = Addr::Socket(SocketAddr::new(ips[0], port));
                                eval.resolve_server_error = None;
                            }
                            Ok(_) => {
                                let msg = format!("route resolve returned no IPs for {host}");
                                tracing::warn!(
                                    host = %host,
                                    "route resolve returned no IPs, keeping original domain"
                                );
                                if server.is_some() {
                                    eval.resolve_server_error = Some(msg);
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    host = %host,
                                    error = %e,
                                    "route resolve failed, keeping original domain"
                                );
                                if server.is_some() {
                                    eval.resolve_server_error = Some(e.to_string());
                                }
                            }
                        }
                    }
                    continue;
                }
            }
        }

        let outbound = match current_mode.as_str() {
            "direct" => self.find_direct_outbound()?,
            "global" => self.find_global_outbound()?,
            _ => {
                if let Some(tag) = &self.final_tag {
                    self.reg.get(tag)?
                } else {
                    self.reg.first()?
                }
            }
        };
        let dial_ctx = build_dial_context(
            &self.reg,
            &outbound,
            eval.inbound,
            eval.domain_hint.clone(),
        );
        let mut visited = HashSet::new();
        if dial_ctx.constraint.is_tunnel_only()
            || group_contains_tunnel(&self.reg, &outbound, &mut visited)
        {
            if let Some(ref rerr) = eval.resolve_server_error {
                return Err(anyhow!(
                    "route resolve failed (fail-closed for tunnel outbound '{}'): {rerr}",
                    outbound.tag()
                ));
            }
        }
        Ok(RouteDecision::Outbound {
            outbound,
            dest: eval.dest,
            dial_ctx,
        })
    }

    /// Route with full [`DialContext`] and `RuleAction::Resolve` destination preserved.
    /// Remote proxy inbounds use this instead of `route()` so `EgressConstraint`, `inbound_tag`,
    /// `original_domain`, and resolved target addresses are never dropped.
    pub async fn route_with_ctx(
        &self,
        inbound: &str,
        dest: &Addr,
        network: &str,
    ) -> Result<(OutboundRef, Addr, DialContext)> {
        let rctx = RouteContext {
            network: network.to_string(),
            ..Default::default()
        };
        match self.route_decision(inbound, dest, &rctx).await? {
            RouteDecision::Outbound {
                outbound,
                dest,
                dial_ctx,
            } => Ok((outbound, dest, dial_ctx)),
            RouteDecision::HijackDns { dest } => Err(anyhow!(
                "route matched hijack-dns for {dest}; caller must use route_decision() and DNS hijack path"
            )),
        }
    }

    pub async fn route(&self, inbound: &str, dest: &Addr) -> Result<OutboundRef> {
        match self
            .route_decision(inbound, dest, &RouteContext::default())
            .await?
        {
            RouteDecision::Outbound { outbound, .. } => Ok(outbound),
            RouteDecision::HijackDns { dest } => Err(anyhow!(
                "route matched hijack-dns for {dest}; caller must use route_decision() and DNS hijack path"
            )),
        }
    }
}

// ============================================================================
// Protocol Sniffers (TLS SNI, HTTP Host, DNS qname+qtype, QUIC long header)
// ============================================================================

struct SniffResult {
    protocol: String,
    domain: Option<String>,
    dns_query_type: Option<u16>,
}

fn sniff_payload(payload: &[u8], network: &str, enabled: &[String]) -> Option<SniffResult> {
    for sniffer in enabled {
        match sniffer.as_str() {
            "tls" => {
                if let Some(res) = sniff_tls(payload) {
                    return Some(res);
                }
            }
            "http" => {
                if let Some(res) = sniff_http(payload) {
                    return Some(res);
                }
            }
            "dns" => {
                if let Some(res) = sniff_dns(payload, network) {
                    return Some(res);
                }
            }
            "quic" => {
                if let Some(res) = sniff_quic(payload, network) {
                    return Some(res);
                }
            }
            _ => {}
        }
    }
    None
}

/// TLS ClientHello SNI parser (RFC 5246 / RFC 8446). Bounds-checked for any
/// arbitrary or truncated input (never panics).
fn sniff_tls(data: &[u8]) -> Option<SniffResult> {
    // TLS record header: type(1)=0x16, version(2)=0x03 0x00..0x04, len(2)
    if data.len() < 9 {
        return None;
    }
    if data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let rec_end = data.len().min(5usize.saturating_add(rec_len));
    let hs = &data[5..rec_end];

    // Handshake header: msg_type(1)=0x01 (ClientHello), len(3)
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = hs.len().min(4usize.saturating_add(hs_len));
    let body = &hs[4..body_end];

    // ClientVersion(2) + Random(32)
    if body.len() < 34 {
        return Some(SniffResult {
            protocol: "tls".into(),
            domain: None,
            dns_query_type: None,
        });
    }
    if body[0] != 0x03 || body[1] > 0x04 {
        return None;
    }

    let mut pos = 34usize;
    let mut sni: Option<String> = None;

    // Parse remaining fields best-effort (even if ClientHello is truncated, we already know it's TLS).
    'parse: {
        // Session ID
        if pos >= body.len() {
            break 'parse;
        }
        let sid_len = body[pos] as usize;
        pos = pos.saturating_add(1 + sid_len);
        if pos + 2 > body.len() {
            break 'parse;
        }

        // Cipher suites
        let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos = pos.saturating_add(2 + cs_len);
        if pos >= body.len() {
            break 'parse;
        }

        // Compression methods
        let comp_len = body[pos] as usize;
        pos = pos.saturating_add(1 + comp_len);
        if pos + 2 > body.len() {
            break 'parse;
        }

        // Extensions
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let ext_end = body.len().min(pos.saturating_add(ext_total));

        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > ext_end {
                break;
            }
            if ext_type == 0x0000 {
                // server_name extension
                let ext = &body[pos..pos + ext_len];
                if ext.len() >= 2 {
                    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
                    let list_end = ext.len().min(2usize.saturating_add(list_len));
                    let mut p = 2usize;
                    while p + 3 <= list_end {
                        let name_type = ext[p];
                        let name_len = u16::from_be_bytes([ext[p + 1], ext[p + 2]]) as usize;
                        p += 3;
                        if p + name_len > list_end {
                            break;
                        }
                        if name_type == 0x00 {
                            if let Ok(host) = std::str::from_utf8(&ext[p..p + name_len]) {
                                let host = host.trim().trim_end_matches('.');
                                if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                                    sni = Some(host.to_ascii_lowercase());
                                    break 'parse;
                                }
                            }
                        }
                        p += name_len;
                    }
                }
            }
            pos += ext_len;
        }
    }

    Some(SniffResult {
        protocol: "tls".into(),
        domain: sni,
        dns_query_type: None,
    })
}

/// HTTP/1.x request Host header sniffer. Bounds-checked and panic-safe.
fn sniff_http(data: &[u8]) -> Option<SniffResult> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let hdr_bytes = match data.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => &data[..pos],
        None => &data[..data.len().min(8192)],
    };
    let text = std::str::from_utf8(hdr_bytes).ok()?;
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let req_line = lines.next()?;
    if !req_line.contains("HTTP/") {
        return None;
    }

    let mut host_domain: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = strip_host_port(raw);
                if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                    host_domain = Some(host.trim_end_matches('.').to_ascii_lowercase());
                }
                break;
            }
        }
    }

    Some(SniffResult {
        protocol: "http".into(),
        domain: host_domain,
        dns_query_type: None,
    })
}

fn strip_host_port(raw: &str) -> &str {
    if let Some(after_open) = raw.strip_prefix('[') {
        if let Some(close) = after_open.find(']') {
            return &after_open[..close];
        }
        return raw;
    }
    if let Some((h, p)) = raw.rsplit_once(':') {
        if p.parse::<u16>().is_ok() {
            return h;
        }
    }
    raw
}

/// DNS query sniffer: extracts `protocol = "dns"`, `qname`, and `qtype` using
/// `crate::dns::parse_dns_query_details`. Supports raw UDP DNS and 2-byte
/// length-prefixed TCP DNS.
fn sniff_dns(data: &[u8], network: &str) -> Option<SniffResult> {
    let msg = if network == "tcp" {
        if data.len() < 14 {
            return None;
        }
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        if !(12..=4096).contains(&len) || data.len() < 2 + len {
            return None;
        }
        &data[2..2 + len]
    } else {
        if data.len() < 12 {
            return None;
        }
        data
    };

    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    let nscount = u16::from_be_bytes([msg[8], msg[9]]);
    if qdcount == 0 || qdcount > 10 || ancount != 0 || nscount != 0 {
        return None;
    }
    let (qname, qtype, qclass, _q_end) = crate::dns::parse_dns_query_details(msg).ok()?;
    if qtype == 0 || (qclass != 1 && qclass != 255) || qname.is_empty() {
        return None;
    }
    // Reject non-hostname bytes to avoid false positives on random binary payloads.
    if !qname
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(SniffResult {
        protocol: "dns".into(),
        domain: Some(qname),
        dns_query_type: Some(qtype),
    })
}

/// QUIC Initial long-header recognition ONLY.
/// NOT implemented: QUIC Initial packet decryption and TLS ClientHello SNI
/// extraction from CRYPTO frames; therefore `domain` is always `None`.
fn sniff_quic(data: &[u8], network: &str) -> Option<SniffResult> {
    if network != "udp" || data.len() < 12 {
        return None;
    }
    let b0 = data[0];
    // Long header (bit 7 = 1) and Fixed bit (bit 6 = 1).
    if (b0 & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    let pkt_type = (b0 & 0x30) >> 4;
    let is_initial = match version {
        0x0000_0001 => pkt_type == 0x00, // QUIC v1 (RFC 9000)
        0x6b33_43cf => pkt_type == 0x01, // QUIC v2 (RFC 9369)
        v if (v & 0xffff_ff00) == 0xff00_0000 => pkt_type == 0x00, // draft-29..34
        _ => false,
    };
    if !is_initial {
        return None;
    }
    let dcid_len = data[5] as usize;
    if dcid_len > 20 || 6 + dcid_len >= data.len() {
        return None;
    }
    let scid_len = data[6 + dcid_len] as usize;
    if scid_len > 20 || 7 + dcid_len + scid_len > data.len() {
        return None;
    }
    Some(SniffResult {
        protocol: "quic".into(),
        domain: None,
        dns_query_type: None,
    })
}

// ============================================================================
// Succinct Domain Matcher (sing/common/domain, openacid/succinct)
// ============================================================================

#[derive(Clone, Debug)]
struct DomainMatcher {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
}

impl DomainMatcher {
    #[inline]
    fn bit(words: &[u64], idx: usize) -> bool {
        let w = idx >> 6;
        if w >= words.len() {
            return false;
        }
        ((words[w] >> (idx & 63)) & 1) != 0
    }

    /// Out-of-bounds bits in `label_bitmap` are treated as `1` (end-of-node) so
    /// lookup loops always terminate safely.
    #[inline]
    fn bm_bit(&self, idx: usize) -> bool {
        let w = idx >> 6;
        if w >= self.label_bitmap.len() {
            return true;
        }
        ((self.label_bitmap[w] >> (idx & 63)) & 1) != 0
    }

    fn matches(&self, domain: &str) -> bool {
        if self.label_bitmap.is_empty() {
            return false;
        }
        let norm = domain.trim_end_matches('.').to_ascii_lowercase();
        let bytes = norm.as_bytes();
        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;

        for &c in bytes.iter().rev() {
            loop {
                if self.bm_bit(bm_idx) {
                    return false;
                }
                let Some(label_idx) = bm_idx.checked_sub(node_id) else {
                    return false;
                };
                let Some(&label) = self.labels.get(label_idx) else {
                    return false;
                };
                if label == b'\r' {
                    return true;
                }
                if label == b'\n' {
                    let next_node = count_zeros(&self.label_bitmap, bm_idx + 1);
                    if c == b'.' && Self::bit(&self.leaves, next_node) {
                        return true;
                    }
                }
                if label == c {
                    break;
                }
                bm_idx += 1;
            }
            node_id = count_zeros(&self.label_bitmap, bm_idx + 1);
            if node_id == 0 {
                return false;
            }
            let Some(one_pos) = select_ith_one(&self.label_bitmap, node_id - 1) else {
                return false;
            };
            bm_idx = one_pos + 1;
        }

        if Self::bit(&self.leaves, node_id) {
            return true;
        }
        loop {
            if self.bm_bit(bm_idx) {
                return false;
            }
            let Some(label_idx) = bm_idx.checked_sub(node_id) else {
                return false;
            };
            let Some(&label) = self.labels.get(label_idx) else {
                return false;
            };
            if label == b'\r' || label == b'\n' {
                return true;
            }
            bm_idx += 1;
        }
    }

    /// Structural consistency check used during 12-candidate binary `.srs` layout
    /// backtracking.
    fn is_structurally_valid(&self) -> bool {
        if self.leaves.is_empty() && self.label_bitmap.is_empty() && self.labels.is_empty() {
            return true;
        }
        let Some(last_one) = highest_set_bit(&self.label_bitmap) else {
            return false;
        };
        // Last word of label_bitmap must contain the trailing 1 bit (no empty trailing words).
        if self.label_bitmap.last().copied().unwrap_or(0) == 0 {
            return false;
        }
        let num_ones: usize = self
            .label_bitmap
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum();
        let num_zeros_before_last_one = (last_one + 1).saturating_sub(num_ones);
        if num_zeros_before_last_one != self.labels.len() {
            return false;
        }
        // In any rooted tree, num_nodes (ones) == num_edges (labels) + 1.
        if num_ones != self.labels.len() + 1 {
            return false;
        }
        if let Some(max_leaf) = highest_set_bit(&self.leaves) {
            if max_leaf >= num_ones {
                return false;
            }
        } else if !self.labels.is_empty() {
            // A non-empty domain trie must have at least one leaf node.
            return false;
        }
        // leaves word count should not wildly exceed ceil(num_ones / 64).
        let max_leaf_words = num_ones.div_ceil(64) + 1;
        self.leaves.len() <= max_leaf_words
    }
}

fn count_zeros(words: &[u64], limit_bits: usize) -> usize {
    let full_words = limit_bits >> 6;
    let rem_bits = limit_bits & 63;
    let mut zeros = 0usize;
    for i in 0..full_words {
        let w = words.get(i).copied().unwrap_or(0);
        zeros += w.count_zeros() as usize;
    }
    if rem_bits > 0 {
        let w = words.get(full_words).copied().unwrap_or(0);
        let mask = (1u64 << rem_bits) - 1;
        let ones = (w & mask).count_ones() as usize;
        zeros += rem_bits - ones;
    }
    zeros
}

fn select_ith_one(words: &[u64], mut ith: usize) -> Option<usize> {
    for (wi, &w) in words.iter().enumerate() {
        let ones = w.count_ones() as usize;
        if ith < ones {
            let mut v = w;
            for _ in 0..ith {
                v &= v - 1;
            }
            return Some((wi << 6) + (v.trailing_zeros() as usize));
        }
        ith -= ones;
    }
    None
}

fn highest_set_bit(words: &[u64]) -> Option<usize> {
    for (wi, &w) in words.iter().enumerate().rev() {
        if w != 0 {
            return Some((wi << 6) + (63 - w.leading_zeros() as usize));
        }
    }
    None
}

// ============================================================================
// Binary .srs Rule-Set Parser
// ============================================================================

#[derive(Clone)]
struct SrsReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SrsReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| anyhow!("srs: unexpected EOF reading u8"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(anyhow!(
                "srs: unexpected EOF reading {n} bytes (remaining {})",
                self.remaining()
            ));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u16_be(&mut self) -> Result<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }

    fn read_u64_le(&mut self) -> Result<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn read_uvarint(&mut self) -> Result<u64> {
        let mut x: u64 = 0;
        let mut shift: u32 = 0;
        for i in 0..10 {
            let b = self.read_u8()?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    return Err(anyhow!("srs: uvarint overflow"));
                }
                return Ok(x | ((b as u64) << shift));
            }
            x |= ((b & 0x7f) as u64) << shift;
            shift += 7;
        }
        Err(anyhow!("srs: uvarint exceeds 10 bytes"))
    }

    fn read_count(&mut self, elem_min_bytes: usize) -> Result<usize> {
        let c = self.read_uvarint()?;
        let count = usize::try_from(c).map_err(|_| anyhow!("srs: count overflow"))?;
        if count > MAX_SRS_COUNT {
            return Err(anyhow!("srs: count {count} exceeds limit {MAX_SRS_COUNT}"));
        }
        if elem_min_bytes > 0 && count.saturating_mul(elem_min_bytes) > self.remaining() {
            return Err(anyhow!(
                "srs: count {count} exceeds remaining {} bytes",
                self.remaining()
            ));
        }
        Ok(count)
    }

    fn read_string(&mut self) -> Result<String> {
        let len = self.read_count(1)?;
        let bytes = self.read_exact(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|e| anyhow!("srs: invalid utf-8 string: {e}"))
    }

    fn read_string_slice(&mut self) -> Result<Vec<String>> {
        let count = self.read_count(1)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_string()?);
        }
        Ok(out)
    }

    fn read_u16_slice(&mut self) -> Result<Vec<u16>> {
        let count = self.read_count(2)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_u16_be()?);
        }
        Ok(out)
    }

    fn read_u8_slice(&mut self) -> Result<Vec<u8>> {
        let count = self.read_count(1)?;
        Ok(self.read_exact(count)?.to_vec())
    }

    fn read_u64_slice(&mut self, big_endian: bool) -> Result<Vec<u64>> {
        let count = self.read_count(8)?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let v = if big_endian {
                self.read_u64_be()?
            } else {
                self.read_u64_le()?
            };
            out.push(v);
        }
        Ok(out)
    }

    fn read_ip_set(&mut self) -> Result<IpRangeList> {
        let ver = self.read_u8()?;
        if ver != 1 {
            return Err(anyhow!("srs: unsupported IPSet version {ver} (expected 1)"));
        }
        let raw_count = self.read_u64_be()?;
        let count = usize::try_from(raw_count).map_err(|_| anyhow!("srs: IPSet count overflow"))?;
        if count > MAX_SRS_COUNT {
            return Err(anyhow!("srs: IPSet range_count {count} exceeds limit"));
        }
        // Minimum per range: 1 (from_len) + 4 + 1 (to_len) + 4 = 10 bytes
        if count.saturating_mul(10) > self.remaining() {
            return Err(anyhow!(
                "srs: IPSet range_count {count} exceeds remaining bytes"
            ));
        }
        let mut list = IpRangeList::default();
        for _ in 0..count {
            let from_len = self.read_count(1)?;
            let from_b = self.read_exact(from_len)?;
            let to_len = self.read_count(1)?;
            let to_b = self.read_exact(to_len)?;
            match (from_b.len(), to_b.len()) {
                (4, 4) => {
                    let lo = u32::from_be_bytes(from_b.try_into().unwrap());
                    let hi = u32::from_be_bytes(to_b.try_into().unwrap());
                    if lo > hi {
                        return Err(anyhow!("srs: invalid IPv4 range in IPSet (from > to)"));
                    }
                    list.v4.push((lo, hi));
                }
                (16, 16) => {
                    let lo = u128::from_be_bytes(from_b.try_into().unwrap());
                    let hi = u128::from_be_bytes(to_b.try_into().unwrap());
                    if lo > hi {
                        return Err(anyhow!("srs: invalid IPv6 range in IPSet (from > to)"));
                    }
                    list.v6.push((lo, hi));
                }
                (fl, tl) => {
                    return Err(anyhow!(
                        "srs: invalid IPSet address lengths ({fl}, {tl}); expected (4,4) or (16,16)"
                    ));
                }
            }
        }
        Ok(list)
    }

    fn read_prefix_slice(&mut self) -> Result<usize> {
        let count = self.read_count(6)?;
        for _ in 0..count {
            let addr_len = self.read_count(1)?;
            if addr_len != 4 && addr_len != 16 {
                return Err(anyhow!("srs: invalid prefix addr_len {addr_len}"));
            }
            let _addr = self.read_exact(addr_len)?;
            let _bits = self.read_u8()?;
        }
        Ok(count)
    }
}

fn parse_srs_binary(tag: &str, bytes: &[u8]) -> Result<Vec<HeadlessRule>> {
    if bytes.len() < 4 {
        return Err(anyhow!("rule_set '{tag}': binary .srs too short"));
    }
    if &bytes[0..3] != b"SRS" {
        return Err(anyhow!(
            "rule_set '{tag}': invalid .srs magic (expected 'SRS')"
        ));
    }
    let version = bytes[3];
    if version == 0 || version > 4 {
        return Err(anyhow!(
            "rule_set '{tag}': unsupported .srs version {version} (supported 1..=4)"
        ));
    }

    let mut decoder = ZlibDecoder::new(&bytes[4..]).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut raw = Vec::new();
    decoder
        .read_to_end(&mut raw)
        .map_err(|e| anyhow!("rule_set '{tag}': .srs zlib decompression failed: {e}"))?;
    if raw.len() > MAX_DECOMPRESSED_BYTES {
        return Err(anyhow!(
            "rule_set '{tag}': decompressed .srs exceeds {} bytes limit",
            MAX_DECOMPRESSED_BYTES
        ));
    }

    let mut r = SrsReader::new(&raw);
    let rule_count = r.read_count(1)?;
    let mut rules = Vec::with_capacity(rule_count);
    for _ in 0..rule_count {
        rules.push(parse_srs_rule(&mut r, 0).map_err(|e| anyhow!("rule_set '{tag}': {e}"))?);
    }
    Ok(rules)
}

fn parse_srs_rule(r: &mut SrsReader<'_>, depth: usize) -> Result<HeadlessRule> {
    if depth > 64 {
        return Err(anyhow!("srs: logical rule nesting too deep"));
    }
    let rtype = r.read_u8()?;
    match rtype {
        0 => parse_srs_default_rule(r),
        1 => {
            let mode = match r.read_u8()? {
                0 => LogicalMode::And,
                1 => LogicalMode::Or,
                other => return Err(anyhow!("srs: invalid logical mode {other}")),
            };
            let sub_count = r.read_count(1)?;
            let mut rules = Vec::with_capacity(sub_count);
            for _ in 0..sub_count {
                rules.push(parse_srs_rule(r, depth + 1)?);
            }
            let invert = match r.read_u8()? {
                0 => false,
                1 => true,
                other => return Err(anyhow!("srs: invalid logical invert byte {other}")),
            };
            Ok(HeadlessRule::Logical {
                mode,
                rules,
                invert,
            })
        }
        other => Err(anyhow!("srs: unknown rule type {other}")),
    }
}

#[derive(Clone, Copy)]
enum SliceField {
    Leaves,
    LabelBitmap,
    Labels,
}

const DOMAIN_PERMS: [[SliceField; 3]; 6] = [
    [
        SliceField::Leaves,
        SliceField::LabelBitmap,
        SliceField::Labels,
    ],
    [
        SliceField::Leaves,
        SliceField::Labels,
        SliceField::LabelBitmap,
    ],
    [
        SliceField::LabelBitmap,
        SliceField::Leaves,
        SliceField::Labels,
    ],
    [
        SliceField::LabelBitmap,
        SliceField::Labels,
        SliceField::Leaves,
    ],
    [
        SliceField::Labels,
        SliceField::Leaves,
        SliceField::LabelBitmap,
    ],
    [
        SliceField::Labels,
        SliceField::LabelBitmap,
        SliceField::Leaves,
    ],
];

fn read_domain_candidate(
    r: &mut SrsReader<'_>,
    order: [SliceField; 3],
    big_endian: bool,
) -> Result<DomainMatcher> {
    let mut leaves = Vec::new();
    let mut label_bitmap = Vec::new();
    let mut labels = Vec::new();
    for field in order {
        match field {
            SliceField::Leaves => leaves = r.read_u64_slice(big_endian)?,
            SliceField::LabelBitmap => label_bitmap = r.read_u64_slice(big_endian)?,
            SliceField::Labels => labels = r.read_u8_slice()?,
        }
    }
    Ok(DomainMatcher {
        leaves,
        label_bitmap,
        labels,
    })
}

/// Parse a default `.srs` rule. Item 2 (`domain` succinct trie) uses 12-candidate
/// layout backtracking (6 slice permutations × BE/LE u64) because the exact Go
/// varbin field serialization order has NOT been cross-verified against official
/// `.srs` files.
fn parse_srs_default_rule(r: &mut SrsReader<'_>) -> Result<HeadlessRule> {
    let mut m = DefaultRuleMatcher::default();
    parse_srs_default_items(r, &mut m, true)?;
    Ok(HeadlessRule::Default(Box::new(m)))
}

fn parse_srs_default_items(
    r: &mut SrsReader<'_>,
    m: &mut DefaultRuleMatcher,
    allow_domain_backtrack: bool,
) -> Result<()> {
    loop {
        let item_type = r.read_u8()?;
        match item_type {
            0xFF => {
                m.invert = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    other => return Err(anyhow!("srs: invalid default rule invert byte {other}")),
                };
                return Ok(());
            }
            0 => {
                m.query_type.extend(r.read_u16_slice()?);
            }
            1 => {
                for n in r.read_string_slice()? {
                    m.network.push(n.to_ascii_lowercase());
                }
            }
            2 => {
                if !allow_domain_backtrack {
                    return Err(anyhow!("srs: unexpected second domain item during dry-run"));
                }
                // Try all 12 candidate layouts (6 permutations x BE/LE).
                let start_pos = r.pos;
                let mut passing: Vec<(DomainMatcher, usize)> = Vec::new();
                for perm in DOMAIN_PERMS {
                    for big_endian in [true, false] {
                        let mut cand_r = SrsReader {
                            data: r.data,
                            pos: start_pos,
                        };
                        let Ok(dm) = read_domain_candidate(&mut cand_r, perm, big_endian) else {
                            continue;
                        };
                        if !dm.is_structurally_valid() {
                            continue;
                        }
                        let after_domain_pos = cand_r.pos;
                        // Verify remaining items of this default rule parse cleanly up to 0xFF + invert.
                        let mut dry_m = DefaultRuleMatcher::default();
                        if parse_srs_default_items(&mut cand_r, &mut dry_m, false).is_ok() {
                            passing.push((dm, after_domain_pos));
                        }
                    }
                }
                match passing.len() {
                    1 => {
                        let (dm, next_pos) = passing.into_iter().next().unwrap();
                        m.domain_matcher = Some(dm);
                        r.pos = next_pos;
                    }
                    0 => {
                        return Err(anyhow!(
                            "srs: binary domain succinct matcher failed all 12 candidate layouts"
                        ));
                    }
                    n => {
                        return Err(anyhow!(
                            "srs: ambiguous binary domain succinct matcher ({n} candidate layouts passed)"
                        ));
                    }
                }
            }
            3 => {
                for kw in r.read_string_slice()? {
                    m.domain_keyword.push(kw.to_ascii_lowercase());
                }
            }
            4 => {
                for pat in r.read_string_slice()? {
                    let re = Regex::new(&pat)
                        .map_err(|e| anyhow!("srs: invalid domain_regex '{pat}': {e}"))?;
                    m.domain_regex.push(re);
                }
            }
            5 => {
                m.source_ip_cidr.extend(r.read_ip_set()?);
            }
            6 => {
                m.ip_cidr.extend(r.read_ip_set()?);
            }
            7 => {
                m.source_port.extend(r.read_u16_slice()?);
            }
            8 => {
                for pr in r.read_string_slice()? {
                    m.source_port_range.push(parse_port_range(&pr)?);
                }
            }
            9 => {
                m.port.extend(r.read_u16_slice()?);
            }
            10 => {
                for pr in r.read_string_slice()? {
                    m.port_range.push(parse_port_range(&pr)?);
                }
            }
            11 => {
                for name in r.read_string_slice()? {
                    if !name.is_empty() {
                        m.process_name.push(name);
                    }
                }
            }
            12 => {
                for path in r.read_string_slice()? {
                    if !path.is_empty() {
                        m.process_path.push(path);
                    }
                }
            }
            17 => {
                for pat in r.read_string_slice()? {
                    let re = Regex::new(&pat)
                        .map_err(|e| anyhow!("srs: invalid process_path_regex '{pat}': {e}"))?;
                    m.process_path_regex.push(re);
                }
            }
            13..=15 => {
                // package_name, wifi_ssid, wifi_bssid
                let items = r.read_string_slice()?;
                if !items.is_empty() {
                    m.has_unmatchable_filter = true;
                }
            }
            16 => {
                return Err(anyhow!("adguard_domain in binary rule_set not supported"));
            }
            18 => {
                // network_type ([]u8)
                let items = r.read_u8_slice()?;
                if !items.is_empty() {
                    m.has_unmatchable_filter = true;
                }
            }
            19 | 20 => {
                // network_is_expensive, network_is_constrained (no payload)
                m.has_unmatchable_filter = true;
            }
            21 => {
                return Err(anyhow!(
                    "network_interface_address in binary rule_set not supported"
                ));
            }
            22 => {
                // default_interface_address ([]Prefix)
                let count = r.read_prefix_slice()?;
                if count > 0 {
                    m.has_unmatchable_filter = true;
                }
            }
            other => {
                return Err(anyhow!("srs: unsupported rule item type {other}"));
            }
        }
    }
}

// ============================================================================
// Rule-Set Loading (inline / local / remote http+https + background refresh)
// ============================================================================

struct RemoteRefreshJob {
    tag: String,
    url: String,
    format: String,
    tls_insecure: bool,
    interval: Duration,
    etag: String,
    cache: Option<Weak<crate::clash_api::CacheStore>>,
}

fn infer_format(v: &Value, loc: &str) -> Result<String> {
    if let Some(f) = s_strict(v, "format", "rule_set")?.filter(|x| !x.is_empty()) {
        return Ok(f.to_ascii_lowercase());
    }
    let path_only = loc.split(['?', '#']).next().unwrap_or(loc);
    if path_only.to_ascii_lowercase().ends_with(".srs") {
        Ok("binary".to_string())
    } else {
        Ok("source".to_string())
    }
}

fn wrap_local_rule_set_err(tag: &str, path: &str, e: anyhow::Error) -> anyhow::Error {
    let msg = e.to_string();
    let prefix = format!("rule_set '{tag}': ");
    if let Some(rest) = msg.strip_prefix(&prefix) {
        anyhow!("rule_set '{tag}' ('{path}'): {rest}")
    } else {
        anyhow!("rule_set '{tag}' ('{path}'): {msg}")
    }
}

/// Load and parse a `local` rule_set file (`source` JSON or `binary` `.srs`).
/// Shared with `validate::validate_rule_set_entry` so `validate_config`,
/// `Engine::new`, and `check` enforce identical existence, readability, and
/// content checks.
fn load_local_rule_set(tag: &str, v: &Value) -> Result<Vec<HeadlessRule>> {
    let path = s_strict(v, "path", "rule_set")?
        .filter(|p| !p.is_empty())
        .ok_or_else(|| anyhow!("rule_set '{tag}': missing path"))?;
    let fmt = infer_format(v, path)?;
    match fmt.as_str() {
        "binary" => {
            let bytes = std::fs::read(path)
                .map_err(|e| anyhow!("rule_set '{tag}': read '{path}' failed: {e}"))?;
            parse_srs_binary(tag, &bytes).map_err(|e| wrap_local_rule_set_err(tag, path, e))
        }
        "source" => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| anyhow!("rule_set '{tag}': read '{path}' failed: {e}"))?;
            parse_source_rule_set(tag, &text).map_err(|e| wrap_local_rule_set_err(tag, path, e))
        }
        other => Err(anyhow!("rule_set '{tag}': unsupported format '{other}'")),
    }
}

/// `validate_config` entry point: read and parse a `local` rule_set using the
/// builder's loader so nonexistent, unreadable, or invalid-content files fail
/// `validate_config` with a clear error naming the tag and path.
pub(crate) fn validate_local_rule_set(tag: &str, v: &Value) -> Result<()> {
    load_local_rule_set(tag, v).map(|_| ())
}

/// Upstream `sing-box 1.14.11` bbolt `rule_set` bucket binary layout:
/// - v2: `0x02 || uvarint(len(body)) || body || i64_be(last_updated) ||
///        uvarint(len(etag)) || etag || uvarint(32) || sha256(url)`
/// - v1 (read compat): `0x01 || uvarint(len(body)) || body ||
///        i64_be(last_updated) || uvarint(len(etag)) || etag`
#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedRuleSet {
    body: Vec<u8>,
    last_updated: i64,
    etag: String,
    url_sha256: Option<[u8; 32]>,
}

fn encode_uvarint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push(((n as u8) & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn decode_uvarint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut x: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        if *pos >= data.len() {
            return Err(anyhow!("rule_set cache: truncated uvarint"));
        }
        let b = data[*pos];
        *pos += 1;
        if b < 0x80 {
            if shift == 63 && b > 1 {
                return Err(anyhow!("rule_set cache: uvarint overflow"));
            }
            return Ok(x | ((b as u64) << shift));
        }
        x |= ((b & 0x7f) as u64) << shift;
        shift += 7;
    }
    Err(anyhow!("rule_set cache: uvarint too long"))
}

fn sha256_url(url: &str) -> [u8; 32] {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(url.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

impl SavedRuleSet {
    fn encode_v2(body: &[u8], last_updated: i64, etag: &str, url: &str) -> Vec<u8> {
        let hash = sha256_url(url);
        let mut out = Vec::with_capacity(1 + 10 + body.len() + 8 + 10 + etag.len() + 1 + 32);
        out.push(0x02);
        encode_uvarint(body.len() as u64, &mut out);
        out.extend_from_slice(body);
        out.extend_from_slice(&last_updated.to_be_bytes());
        encode_uvarint(etag.len() as u64, &mut out);
        out.extend_from_slice(etag.as_bytes());
        encode_uvarint(32, &mut out);
        out.extend_from_slice(&hash);
        out
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() {
            return Err(anyhow!("rule_set cache: empty entry"));
        }
        let ver = raw[0];
        if ver != 0x01 && ver != 0x02 {
            return Err(anyhow!("rule_set cache: unsupported version {ver}"));
        }
        let mut pos = 1usize;
        let body_len = usize::try_from(decode_uvarint(raw, &mut pos)?)
            .map_err(|_| anyhow!("rule_set cache: body len overflow"))?;
        let body_end = pos
            .checked_add(body_len)
            .ok_or_else(|| anyhow!("rule_set cache: body end overflow"))?;
        let body = raw
            .get(pos..body_end)
            .ok_or_else(|| anyhow!("rule_set cache: truncated body"))?
            .to_vec();
        pos = body_end;

        let ts_end = pos
            .checked_add(8)
            .ok_or_else(|| anyhow!("rule_set cache: ts end overflow"))?;
        let ts_slice = raw
            .get(pos..ts_end)
            .ok_or_else(|| anyhow!("rule_set cache: truncated timestamp"))?;
        let last_updated = i64::from_be_bytes(ts_slice.try_into().unwrap());
        pos = ts_end;

        let etag_len = usize::try_from(decode_uvarint(raw, &mut pos)?)
            .map_err(|_| anyhow!("rule_set cache: etag len overflow"))?;
        let etag_end = pos
            .checked_add(etag_len)
            .ok_or_else(|| anyhow!("rule_set cache: etag end overflow"))?;
        let etag_bytes = raw
            .get(pos..etag_end)
            .ok_or_else(|| anyhow!("rule_set cache: truncated etag"))?;
        let etag = std::str::from_utf8(etag_bytes)
            .map_err(|e| anyhow!("rule_set cache: invalid etag utf-8: {e}"))?
            .to_string();
        pos = etag_end;

        let url_sha256 = if ver == 0x02 {
            let hash_len = usize::try_from(decode_uvarint(raw, &mut pos)?)
                .map_err(|_| anyhow!("rule_set cache: hash len overflow"))?;
            if hash_len != 32 {
                return Err(anyhow!("rule_set cache: expected 32B url sha256, got {hash_len}"));
            }
            let hash_end = pos
                .checked_add(32)
                .ok_or_else(|| anyhow!("rule_set cache: hash end overflow"))?;
            let hash_slice = raw
                .get(pos..hash_end)
                .ok_or_else(|| anyhow!("rule_set cache: truncated url sha256"))?;
            let mut h = [0u8; 32];
            h.copy_from_slice(hash_slice);
            Some(h)
        } else {
            None
        };

        Ok(Self {
            body,
            last_updated,
            etag,
            url_sha256,
        })
    }

    fn matches_url(&self, url: &str) -> bool {
        match self.url_sha256 {
            Some(h) => h == sha256_url(url),
            None => true, // v1 entry has no URL hash
        }
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

enum ConditionalFetch {
    NotModified { etag: Option<String> },
    Modified { body: Vec<u8>, etag: Option<String> },
}

fn load_rule_set(
    tag: &str,
    rs_type: &str,
    v: &Value,
    cache: Option<&Arc<crate::clash_api::CacheStore>>,
) -> Result<(Vec<HeadlessRule>, Option<RemoteRefreshJob>)> {
    match rs_type {
        "inline" => {
            let mut rules = Vec::new();
            for r in arr_strict(v, "rules", "rule_set")? {
                rules.push(HeadlessRule::from_value(r)?);
            }
            Ok((rules, None))
        }
        "local" => Ok((load_local_rule_set(tag, v)?, None)),
        "remote" => {
            if let Some(detour) =
                s_strict(v, "download_detour", "rule_set")?.filter(|d| !d.is_empty())
            {
                return Err(anyhow!(
                    "rule_set '{tag}': download_detour '{detour}' is not supported"
                ));
            }
            let url = s_strict(v, "url", "rule_set")?
                .filter(|u| !u.is_empty())
                .ok_or_else(|| anyhow!("rule_set '{tag}': missing url"))?;
            let fmt = infer_format(v, url)?;
            if fmt != "binary" && fmt != "source" {
                return Err(anyhow!("rule_set '{tag}': unsupported format '{fmt}'"));
            }
            let interval = match s_strict(v, "update_interval", "rule_set")? {
                None | Some("") => Duration::from_secs(24 * 3600),
                Some(dur_s) => parse_duration(dur_s).map_err(|e| {
                    anyhow!("rule_set '{tag}': invalid update_interval '{dur_s}': {e}")
                })?,
            };
            // Non-official extension: `tls.insecure: true` for self-signed HTTPS tests.
            let tls_insecure = parse_remote_rule_set_tls(v, url, &format!("rule_set '{tag}'"))?;

            // Try loading cached bbolt `rule_set[tag]` first (validating URL sha256 on v2).
            let cached: Option<(SavedRuleSet, Vec<HeadlessRule>)> = cache
                .and_then(|st| st.load_rule_set_raw(tag))
                .and_then(|raw| match SavedRuleSet::decode(&raw) {
                    Ok(saved) if saved.matches_url(url) => {
                        match parse_rule_set_bytes(tag, &fmt, &saved.body) {
                            Ok(rules) => Some((saved, rules)),
                            Err(e) => {
                                tracing::warn!(
                                    tag = %tag,
                                    "cached rule_set corrupt ({e}); redownloading"
                                );
                                None
                            }
                        }
                    }
                    Ok(_) => {
                        tracing::debug!(
                            tag = %tag,
                            "cached rule_set URL changed; invalidating cache"
                        );
                        None
                    }
                    Err(e) => {
                        tracing::warn!(tag = %tag, "cached rule_set decode failed ({e}); redownloading");
                        None
                    }
                });

            let is_readonly = cache.is_some_and(|st| st.is_readonly());
            let (rules, active_etag) = if let Some((saved, cached_rules)) = cached {
                if is_readonly {
                    // `check` mode: validate cached rules with zero network/disk writes.
                    (cached_rules, saved.etag)
                } else {
                    let inm = (!saved.etag.is_empty()).then_some(saved.etag.as_str());
                    match fetch_url_conditional(url, tls_insecure, MAX_HTTP_BODY_BYTES, inm) {
                        Ok(ConditionalFetch::NotModified { etag }) => {
                            let eff_etag = etag.unwrap_or(saved.etag);
                            if let Some(st) = cache {
                                let encoded = SavedRuleSet::encode_v2(
                                    &saved.body,
                                    unix_now_secs(),
                                    &eff_etag,
                                    url,
                                );
                                let _ = st.save_rule_set_raw(tag, encoded);
                            }
                            (cached_rules, eff_etag)
                        }
                        Ok(ConditionalFetch::Modified { body, etag }) => {
                            let new_rules = parse_rule_set_bytes(tag, &fmt, &body)?;
                            let eff_etag = etag.unwrap_or_default();
                            if let Some(st) = cache {
                                let encoded = SavedRuleSet::encode_v2(
                                    &body,
                                    unix_now_secs(),
                                    &eff_etag,
                                    url,
                                );
                                let _ = st.save_rule_set_raw(tag, encoded);
                            }
                            (new_rules, eff_etag)
                        }
                        Err(e) => {
                            tracing::warn!(
                                tag = %tag,
                                url = %url,
                                error = %e,
                                "remote rule_set fetch failed; starting offline from bbolt cache"
                            );
                            (cached_rules, saved.etag)
                        }
                    }
                }
            } else {
                match fetch_url_conditional(url, tls_insecure, MAX_HTTP_BODY_BYTES, None)
                    .map_err(|e| anyhow!("rule_set '{tag}': failed to fetch '{url}': {e}"))?
                {
                    ConditionalFetch::Modified { body, etag } => {
                        let new_rules = parse_rule_set_bytes(tag, &fmt, &body)?;
                        let eff_etag = etag.unwrap_or_default();
                        if let Some(st) = cache {
                            if !st.is_readonly() {
                                let encoded = SavedRuleSet::encode_v2(
                                    &body,
                                    unix_now_secs(),
                                    &eff_etag,
                                    url,
                                );
                                let _ = st.save_rule_set_raw(tag, encoded);
                            }
                        }
                        (new_rules, eff_etag)
                    }
                    ConditionalFetch::NotModified { .. } => {
                        return Err(anyhow!(
                            "rule_set '{tag}': unexpected 304 without If-None-Match"
                        ));
                    }
                }
            };

            let refresh = if interval > Duration::ZERO && !is_readonly {
                Some(RemoteRefreshJob {
                    tag: tag.to_string(),
                    url: url.to_string(),
                    format: fmt,
                    tls_insecure,
                    interval,
                    etag: active_etag,
                    cache: cache.map(Arc::downgrade),
                })
            } else {
                None
            };
            Ok((rules, refresh))
        }
        other => Err(anyhow!("rule_set '{tag}': unsupported type '{other}'")),
    }
}

fn parse_rule_set_bytes(tag: &str, fmt: &str, bytes: &[u8]) -> Result<Vec<HeadlessRule>> {
    match fmt {
        "binary" => parse_srs_binary(tag, bytes),
        "source" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| anyhow!("rule_set '{tag}': source JSON not utf-8: {e}"))?;
            parse_source_rule_set(tag, text)
        }
        other => Err(anyhow!("rule_set '{tag}': unsupported format '{other}'")),
    }
}

fn parse_source_rule_set(tag: &str, text: &str) -> Result<Vec<HeadlessRule>> {
    let val: Value =
        serde_json::from_str(text).map_err(|e| anyhow!("rule_set '{tag}': invalid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow!("rule_set '{tag}': source JSON must be an object"))?;
    for (k, v) in obj {
        match k.as_str() {
            "version" => {
                if !v.is_null() {
                    let ver = v.as_u64().ok_or_else(|| {
                        anyhow!("rule_set '{tag}': version must be an integer (1..=4)")
                    })?;
                    if ver == 0 || ver > 4 {
                        return Err(anyhow!(
                            "rule_set '{tag}': unsupported source version {ver} (supported 1..=4)"
                        ));
                    }
                }
            }
            "rules" => {
                if !v.is_null() && !v.is_array() {
                    return Err(anyhow!("rule_set '{tag}': 'rules' must be a JSON array"));
                }
            }
            other => {
                return Err(anyhow!(
                    "rule_set '{tag}': unknown top-level field '{other}' in source rule_set"
                ));
            }
        }
    }
    let mut rules = Vec::new();
    for (ri, r) in arr_strict(&val, "rules", "rule_set")?
        .into_iter()
        .enumerate()
    {
        crate::validate::validate_route_rule(r, false, &format!("rule_set '{tag}'.rules[{ri}]"))?;
        rules.push(HeadlessRule::from_value(r)?);
    }
    Ok(rules)
}

fn spawn_remote_refresh(
    mut job: RemoteRefreshJob,
    rule_sets: Weak<RwLock<HashMap<String, Vec<HeadlessRule>>>>,
    stop: Arc<(Mutex<bool>, Condvar)>,
) {
    let _ = std::thread::Builder::new()
        .name(format!("rs-refresh-{}", job.tag))
        .spawn(move || loop {
            {
                let (lock, cv) = &*stop;
                let guard = lock.lock().unwrap();
                if *guard {
                    break;
                }
                let (guard, _) = cv.wait_timeout(guard, job.interval).unwrap();
                if *guard {
                    break;
                }
            }
            let Some(sets) = rule_sets.upgrade() else {
                break;
            };
            let inm = (!job.etag.is_empty()).then_some(job.etag.as_str());
            match fetch_url_conditional(&job.url, job.tls_insecure, MAX_HTTP_BODY_BYTES, inm) {
                Ok(ConditionalFetch::NotModified { etag }) => {
                    if let Some(et) = etag {
                        job.etag = et;
                    }
                    tracing::debug!(tag = %job.tag, "remote rule_set 304 Not Modified");
                }
                Ok(ConditionalFetch::Modified { body, etag }) => {
                    match parse_rule_set_bytes(&job.tag, &job.format, &body) {
                        Ok(new_rules) => {
                            if let Ok(mut map) = sets.write() {
                                map.insert(job.tag.clone(), new_rules);
                            }
                            if let Some(et) = etag {
                                job.etag = et;
                            }
                            if let Some(st) = job.cache.as_ref().and_then(|w| w.upgrade()) {
                                let encoded = SavedRuleSet::encode_v2(
                                    &body,
                                    unix_now_secs(),
                                    &job.etag,
                                    &job.url,
                                );
                                let _ = st.save_rule_set_raw(&job.tag, encoded);
                            }
                            tracing::debug!(tag = %job.tag, "remote rule_set refreshed");
                        }
                        Err(e) => {
                            tracing::warn!(
                                tag = %job.tag,
                                url = %job.url,
                                error = %e,
                                "remote rule_set parse failed; keeping previous rules"
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        tag = %job.tag,
                        url = %job.url,
                        error = %e,
                        "remote rule_set refresh failed; keeping previous rules"
                    );
                }
            }
        });
}

// ============================================================================
// Blocking HTTP / HTTPS Fetcher (redirects, chunked, gzip, rustls)
// ============================================================================

#[derive(Debug)]
struct InsecureCertVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct ParsedUrl {
    scheme: String,
    authority: String,
    host: String,
    port: u16,
    path: String,
}

/// Shared route rule action parser used by both `Router::new` and
/// `validate::validate_route_rule`.
fn parse_rule_action(r: &Value) -> Result<RuleAction> {
    let action_str = s_strict(r, "action", "route rule")?
        .filter(|a| !a.is_empty())
        .unwrap_or("route");
    match action_str {
        "route" => {
            let ob_tag = s_strict(r, "outbound", "route rule")?
                .filter(|t| !t.is_empty())
                .ok_or_else(|| anyhow!("route rule with action=route missing outbound"))?;
            Ok(RuleAction::Route(ob_tag.to_string()))
        }
        "reject" => Ok(RuleAction::Reject),
        "hijack-dns" => Ok(RuleAction::HijackDns),
        "sniff" => {
            let mut sniffers: Vec<String> = str_list(r, "sniffer")?
                .into_iter()
                .map(|x| x.to_ascii_lowercase())
                .collect();
            for sn in &sniffers {
                if !matches!(sn.as_str(), "tls" | "http" | "dns" | "quic") {
                    return Err(anyhow!(
                        "route sniff rule unsupported sniffer '{sn}' (supported: tls, http, dns, quic)"
                    ));
                }
            }
            if sniffers.is_empty() {
                sniffers = vec!["tls".into(), "http".into(), "dns".into(), "quic".into()];
            }
            let override_destination = match r.get("override_destination") {
                None | Some(Value::Null) => true,
                Some(Value::Bool(x)) => *x,
                Some(other) => {
                    return Err(anyhow!(
                        "route rule override_destination must be a boolean, got {other}"
                    ))
                }
            };
            Ok(RuleAction::Sniff {
                sniffers,
                override_destination,
            })
        }
        "resolve" => {
            let server = s_strict(r, "server", "route rule")?
                .filter(|x| !x.is_empty())
                .map(str::to_string);
            let strategy = s_strict(r, "strategy", "route rule")?
                .filter(|x| !x.is_empty())
                .map(|x| x.to_ascii_lowercase());
            if let Some(st) = &strategy {
                match st.as_str() {
                    "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only" => {}
                    other => {
                        return Err(anyhow!("route resolve rule unsupported strategy '{other}'"));
                    }
                }
            }
            let disable_cache = b_strict(r, "disable_cache", "route rule")?;
            Ok(RuleAction::Resolve {
                server,
                strategy,
                disable_cache,
            })
        }
        other => Err(anyhow!("route rule: unsupported action '{other}'")),
    }
}

/// Shared value-semantics check for `validate::validate_route_rule` and
/// `validate::validate_route_section`: runs the builder's own matcher and
/// action parsers so regex, CIDR, port_range, query_type, sniffer,
/// resolve strategy, required `outbound`, and `rule_set` references cannot
/// drift between validate and build.
pub(crate) fn validate_route_rule_semantics(
    r: &Value,
    allow_action: bool,
    known_rule_sets: Option<&std::collections::HashSet<String>>,
) -> Result<()> {
    let matcher = HeadlessRule::from_value(r)?;
    if let Some(known) = known_rule_sets {
        let mut refs = Vec::new();
        matcher.collect_rule_sets(&mut refs);
        for rs_tag in refs {
            if !known.contains(rs_tag) {
                return Err(anyhow!(
                    "route rule references undefined rule_set '{rs_tag}'"
                ));
            }
        }
    }
    if allow_action {
        parse_rule_action(r)?;
    }
    Ok(())
}

/// Shared TLS parser/validator for `remote` rule_set entries.
/// Only `tls.insecure` (plus `tls.enabled` consistent with URL scheme) is
/// wired in `fetch_url_blocking`; other TLS fields are rejected explicitly
/// instead of being silently ignored.
pub(crate) fn parse_remote_rule_set_tls(v: &Value, url: &str, ctx: &str) -> Result<bool> {
    let Some(tls) = v.get("tls").filter(|t| !t.is_null()) else {
        return Ok(false);
    };
    let tls_ctx = format!("{ctx}.tls");
    crate::validate::validate_tls(tls, &tls_ctx, false)?;
    let obj = tls
        .as_object()
        .ok_or_else(|| anyhow!("{tls_ctx} must be a JSON object"))?;
    let is_https = url.starts_with("https://");
    if let Some(en) = obj.get("enabled").filter(|x| !x.is_null()) {
        let enabled = en
            .as_bool()
            .ok_or_else(|| anyhow!("{tls_ctx}.enabled must be a boolean"))?;
        if is_https && !enabled {
            return Err(anyhow!(
                "{tls_ctx}.enabled=false is invalid for https:// remote rule_set"
            ));
        }
        if !is_https && enabled {
            return Err(anyhow!(
                "{tls_ctx}.enabled=true is not supported for http:// remote rule_set"
            ));
        }
    }
    for (k, val) in obj {
        if matches!(k.as_str(), "enabled" | "insecure") || val.is_null() {
            continue;
        }
        let non_default = match val {
            Value::Bool(b) => *b,
            Value::String(s) => !s.is_empty(),
            Value::Array(a) => !a.is_empty(),
            Value::Object(m) => {
                !m.is_empty() && !(m.len() == 1 && m.get("enabled") == Some(&Value::Bool(false)))
            }
            Value::Number(n) => n.as_u64() != Some(0),
            Value::Null => false,
        };
        if non_default {
            return Err(anyhow!(
                "{tls_ctx}.{k} is not implemented for remote rule_set (only tls.insecure is supported)"
            ));
        }
    }
    b_strict(tls, "insecure", &tls_ctx)
}

/// `validate_config` entry point: remote rule_set `url` syntax
/// (scheme/authority/host/port) without fetching, mirroring the
/// builder's `fetch_url_blocking` parse so a garbage host
/// rejects on all three paths instead of at fetch time.
pub(crate) fn validate_http_url(url: &str) -> Result<()> {
    parse_http_url(url).map(|_| ())
}

fn parse_http_url(url: &str) -> Result<ParsedUrl> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(anyhow!("invalid whitespace or control character in url"));
    }
    let (scheme, default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", 443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", 80u16, r)
    } else {
        return Err(anyhow!(
            "only http:// and https:// URLs are supported: {url}"
        ));
    };
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    // URL authority: split userinfo (`user[:pass]@host`) first,
    // then brackets/port, and validate only the host part
    // (HOST-FORMAT-01). The stored authority (Host header,
    // redirect base) is the host[:port] part, never userinfo.
    let authority = match rest[..split].rsplit_once('@') {
        Some((_, host_port)) => host_port,
        None => &rest[..split],
    };
    let tail = &rest[split..];
    let path = if tail.is_empty() || tail.starts_with('#') {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.split('#').next().unwrap_or("/").to_string()
    };

    let (host, port, bracketed) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("invalid ipv6 host in url: {url}"))?;
        let host = &after_open[..close];
        let port_tail = &after_open[close + 1..];
        let port = if let Some(p) = port_tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| anyhow!("invalid port in url: {url}"))?
        } else if port_tail.is_empty() {
            default_port
        } else {
            return Err(anyhow!("invalid ipv6 authority in url: {url}"));
        };
        (host.to_string(), port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid port in url: {url}"))?;
        (h.to_string(), port, false)
    } else {
        (authority.to_string(), default_port, false)
    };
    if port == 0 {
        return Err(anyhow!("invalid port 0 in url: {url}"));
    }
    if bracketed {
        // Bracketed authority must hold a valid IPv6 address.
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| anyhow!("invalid ipv6 host in url: {url}"))?;
    } else if !is_valid_bare_host(&host) || host.contains(':') {
        // Unbracketed IPv6 leaves a bare-IPv6 host part after the
        // port split; URL form requires `[v6]`.
        return Err(anyhow!("invalid host in url: {url}"));
    }

    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        authority: authority.to_string(),
        host,
        port,
        path,
    })
}

fn resolve_redirect_url(base: &ParsedUrl, location: &str) -> String {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        loc.to_string()
    } else if loc.starts_with("//") {
        format!("{}:{loc}", base.scheme)
    } else if loc.starts_with('/') {
        format!("{}://{}{loc}", base.scheme, base.authority)
    } else {
        let dir = match base.path.rfind('/') {
            Some(i) => &base.path[..=i],
            None => "/",
        };
        format!("{}://{}{dir}{loc}", base.scheme, base.authority)
    }
}

fn read_all_bounded<R: Read>(reader: &mut R, limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > limit {
                    return Err(anyhow!("HTTP response exceeds {limit} bytes limit"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                // Some TLS servers close TCP without close_notify on Connection: close.
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

/// Blocking HTTP/HTTPS GET with redirect, chunked, and gzip support,
/// bounded to `max_body_bytes`. Used by `clash_api` external UI auto-download.
pub(crate) fn fetch_http_url_blocking(url: &str, max_body_bytes: usize) -> Result<Vec<u8>> {
    fetch_url_blocking_bounded(url, false, max_body_bytes)
}

fn fetch_url_blocking(url: &str, tls_insecure: bool) -> Result<Vec<u8>> {
    fetch_url_blocking_bounded(url, tls_insecure, MAX_HTTP_BODY_BYTES)
}

fn fetch_url_blocking_bounded(
    url: &str,
    tls_insecure: bool,
    max_body_bytes: usize,
) -> Result<Vec<u8>> {
    match fetch_url_conditional(url, tls_insecure, max_body_bytes, None)? {
        ConditionalFetch::Modified { body, .. } => Ok(body),
        ConditionalFetch::NotModified { .. } => {
            Err(anyhow!("unexpected HTTP 304 without If-None-Match"))
        }
    }
}

fn fetch_url_conditional(
    url: &str,
    tls_insecure: bool,
    max_body_bytes: usize,
    if_none_match: Option<&str>,
) -> Result<ConditionalFetch> {
    let mut current = url.to_string();
    for redirect in 0..=MAX_HTTP_REDIRECTS {
        let parsed = parse_http_url(&current)?;
        let addr = (parsed.host.as_str(), parsed.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| anyhow!("failed to resolve {}:{}", parsed.host, parsed.port))?;
        let mut tcp = StdTcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let inm_hdr = match if_none_match {
            Some(etag) if !etag.is_empty() && !etag.contains('\r') && !etag.contains('\n') => {
                format!("If-None-Match: {etag}\r\n")
            }
            _ => String::new(),
        };
        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: sing-box\r\n\
             Accept-Encoding: gzip\r\n\
             {}\
             Connection: close\r\n\r\n",
            parsed.path, parsed.authority, inm_hdr
        );

        let raw = if parsed.scheme == "https" {
            #[allow(deprecated)]
            let provider = Arc::new(crate::tls_util::ring_provider());
            let builder = ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .map_err(|e| anyhow!("https tls versions: {e}"))?;
            let config = if tls_insecure {
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier(provider)))
                    .with_no_client_auth()
            } else {
                let mut roots = RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                builder.with_root_certificates(roots).with_no_client_auth()
            };
            let sni = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow!("https: invalid server name '{}'", parsed.host))?;
            let conn = ClientConnection::new(Arc::new(config), sni)?;
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            tls.write_all(req.as_bytes())?;
            tls.flush()?;
            read_all_bounded(&mut tls, max_body_bytes.saturating_add(65536))?
        } else {
            tcp.write_all(req.as_bytes())?;
            tcp.flush()?;
            read_all_bounded(&mut tcp, max_body_bytes.saturating_add(65536))?
        };

        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("malformed HTTP response from {current}"))?;
        let hdr_str = std::str::from_utf8(&raw[..sep])?;
        let status_line = hdr_str.split("\r\n").next().unwrap_or("");
        let code = status_line.split_whitespace().nth(1).unwrap_or("");

        let mut location: Option<String> = None;
        let mut content_length: Option<usize> = None;
        let mut etag: Option<String> = None;
        let mut is_chunked = false;
        let mut is_gzip = false;
        for line in hdr_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("location") {
                    location = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.parse::<usize>().ok();
                } else if k.eq_ignore_ascii_case("etag") {
                    etag = Some(v.to_string());
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if k.eq_ignore_ascii_case("content-encoding")
                    && v.to_ascii_lowercase().contains("gzip")
                {
                    is_gzip = true;
                }
            }
        }

        if matches!(code, "301" | "302" | "307" | "308") {
            if redirect >= MAX_HTTP_REDIRECTS {
                bail!("HTTP redirect limit ({MAX_HTTP_REDIRECTS}) exceeded for {url}");
            }
            let loc =
                location.ok_or_else(|| anyhow!("HTTP {code} redirect missing Location header"))?;
            current = resolve_redirect_url(&parsed, &loc);
            continue;
        }

        if code == "304" {
            return Ok(ConditionalFetch::NotModified { etag });
        }

        if code != "200" {
            return Err(anyhow!("HTTP GET failed: {status_line}"));
        }

        let raw_body = &raw[sep + 4..];
        let body = if is_chunked {
            decode_chunked_bounded(raw_body, max_body_bytes)?
        } else if let Some(cl) = content_length {
            if cl > max_body_bytes {
                return Err(anyhow!(
                    "HTTP response Content-Length ({cl}) exceeds {max_body_bytes} bytes limit"
                ));
            }
            if raw_body.len() < cl {
                return Err(anyhow!(
                    "HTTP response truncated (got {} of {cl} bytes)",
                    raw_body.len()
                ));
            }
            raw_body[..cl].to_vec()
        } else {
            if raw_body.len() > max_body_bytes {
                return Err(anyhow!(
                    "HTTP response exceeds {max_body_bytes} bytes limit"
                ));
            }
            raw_body.to_vec()
        };

        let final_body = if is_gzip {
            let gzip_limit = MAX_DECOMPRESSED_BYTES.min(max_body_bytes);
            let mut gz = GzDecoder::new(&body[..]).take((gzip_limit + 1) as u64);
            let mut out = Vec::new();
            gz.read_to_end(&mut out)
                .map_err(|e| anyhow!("gzip decompression failed: {e}"))?;
            if out.len() > gzip_limit {
                return Err(anyhow!("gzip response exceeds limit"));
            }
            out
        } else {
            body
        };
        return Ok(ConditionalFetch::Modified {
            body: final_body,
            etag,
        });
    }
    Err(anyhow!("HTTP redirect limit exceeded"))
}

fn decode_chunked_bounded(mut data: &[u8], max_body_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(anyhow!("truncated chunked encoding"));
        };
        let size_str = std::str::from_utf8(&data[..pos])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(anyhow!("truncated chunk body"));
        }
        if out.len() + size > max_body_bytes {
            return Err(anyhow!("chunked body exceeds limit"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

// ============================================================================
// Parsing Helpers
// ============================================================================

/// Strict string-or-list config read: absent/null is empty, a
/// present wrong-typed value (or non-string array item) is a loud
/// error instead of silently reading as no matcher values.
fn str_list(v: &Value, k: &str) -> Result<Vec<String>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(x)) => Ok(vec![x.clone()]),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                let x = item
                    .as_str()
                    .ok_or_else(|| anyhow!("route rule {k} entries must be strings, got {item}"))?;
                out.push(x.to_string());
            }
            Ok(out)
        }
        Some(other) => Err(anyhow!(
            "route rule {k} must be a string or array of strings, got {other}"
        )),
    }
}

fn u16_list(v: &Value, k: &str) -> Result<Vec<u16>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Number(n)) => {
            let p = n
                .as_u64()
                .ok_or_else(|| anyhow!("invalid port number: {n}"))?;
            Ok(vec![u16::try_from(p)?])
        }
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for x in a {
                let p = x
                    .as_u64()
                    .ok_or_else(|| anyhow!("invalid port number in array: {x}"))?;
                out.push(u16::try_from(p)?);
            }
            Ok(out)
        }
        Some(other) => Err(anyhow!("invalid port field '{k}': {other}")),
    }
}

fn parse_query_type_one(v: &Value) -> Result<u16> {
    match v {
        Value::Number(n) => {
            let x = n
                .as_u64()
                .ok_or_else(|| anyhow!("invalid query_type number: {n}"))?;
            Ok(u16::try_from(x)?)
        }
        Value::String(s) => {
            let up = s.trim().to_ascii_uppercase();
            if let Ok(num) = up.parse::<u16>() {
                return Ok(num);
            }
            match up.as_str() {
                "A" => Ok(1),
                "NS" => Ok(2),
                "CNAME" => Ok(5),
                "SOA" => Ok(6),
                "PTR" => Ok(12),
                "MX" => Ok(15),
                "TXT" => Ok(16),
                "AAAA" => Ok(28),
                "SRV" => Ok(33),
                "NAPTR" => Ok(35),
                "OPT" => Ok(41),
                "DS" => Ok(43),
                "RRSIG" => Ok(46),
                "NSEC" => Ok(47),
                "DNSKEY" => Ok(48),
                "SVCB" => Ok(64),
                "HTTPS" => Ok(65),
                "SPF" => Ok(99),
                "AXFR" => Ok(252),
                "ANY" | "*" => Ok(255),
                "CAA" => Ok(257),
                _ => Err(anyhow!("unknown DNS query_type '{s}'")),
            }
        }
        other => Err(anyhow!("invalid query_type value: {other}")),
    }
}

fn parse_query_type_list(v: &Value, k: &str) -> Result<Vec<u16>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                out.push(parse_query_type_one(item)?);
            }
            Ok(out)
        }
        Some(single) => Ok(vec![parse_query_type_one(single)?]),
    }
}

fn parse_port_range(s: &str) -> Result<(u16, u16)> {
    let (a, b) = s
        .split_once(':')
        .ok_or_else(|| anyhow!("invalid port_range '{s}' (expected a:b)"))?;
    let lo = if a.is_empty() { 0 } else { a.parse::<u16>()? };
    let hi = if b.is_empty() {
        65535
    } else {
        b.parse::<u16>()?
    };
    if lo > hi {
        return Err(anyhow!("invalid port_range '{s}': start > end"));
    }
    Ok((lo, hi))
}

/// Parse rule_set `update_interval` duration strings (`"0"`, `"3m"`, `"1h30m"`, `"1d"`, `"500ms"`).
/// Shared with `validate::validate_rule_set_entry` so validate and build agree.
pub(crate) fn parse_duration(input: &str) -> Result<Duration> {
    let s = input.trim();
    if s.is_empty() {
        return Err(anyhow!("empty duration"));
    }
    if s == "0" {
        return Ok(Duration::ZERO);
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

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_rule_set_bbolt_v2_encode_decode_url_hash() {
        let body = br#"{"version":2,"rules":[{"domain":["cached.test"]}]}"#;
        let url = "http://127.0.0.1:8080/rs.json";
        let etag = "\"abc-123\"";
        let ts = 1_798_700_000i64;

        let encoded = SavedRuleSet::encode_v2(body, ts, etag, url);
        // Exact v2 wire header & trailing 0x20 || sha256(url) check.
        assert_eq!(encoded[0], 0x02);
        assert_eq!(encoded[encoded.len() - 33], 0x20);
        assert_eq!(&encoded[encoded.len() - 32..], &sha256_url(url));

        let decoded = SavedRuleSet::decode(&encoded).unwrap();
        assert_eq!(decoded.body, body);
        assert_eq!(decoded.last_updated, ts);
        assert_eq!(decoded.etag, etag);
        assert!(decoded.matches_url(url));
        assert!(!decoded.matches_url("http://127.0.0.1:8080/other.json"));

        // v1 format compatibility (no trailing url hash).
        let mut v1 = vec![0x01];
        encode_uvarint(body.len() as u64, &mut v1);
        v1.extend_from_slice(body);
        v1.extend_from_slice(&ts.to_be_bytes());
        encode_uvarint(etag.len() as u64, &mut v1);
        v1.extend_from_slice(etag.as_bytes());
        let dec1 = SavedRuleSet::decode(&v1).unwrap();
        assert_eq!(dec1.body, body);
        assert_eq!(dec1.etag, etag);
        assert!(dec1.url_sha256.is_none());
        assert!(dec1.matches_url("http://any-url.test/rs.json"));
    }

    #[test]
    fn remote_rule_set_etag_304_and_offline_fallback() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();
        let body = br#"{"version":2,"rules":[{"domain":["offline-ok.test"]}]}"#.to_vec();
        let stop = Arc::new(AtomicBool::new(false));
        let got_304 = Arc::new(AtomicUsize::new(0));
        let got_200 = Arc::new(AtomicUsize::new(0));

        let stop_c = stop.clone();
        let got_304_c = got_304.clone();
        let got_200_c = got_200.clone();
        let body_c = body.clone();
        ln.set_nonblocking(true).unwrap();
        let srv = std::thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match ln.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.contains("If-None-Match: \"v1\"") {
                            got_304_c.fetch_add(1, Ordering::SeqCst);
                            let _ = s.write_all(
                                b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n",
                            );
                        } else {
                            got_200_c.fetch_add(1, Ordering::SeqCst);
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body_c.len()
                            );
                            let _ = s.write_all(hdr.as_bytes());
                            let _ = s.write_all(&body_c);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "sb-rs-cache-etag-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cache_path = dir.join("cache.db");
        let url = format!("http://127.0.0.1:{port}/rules.json");

        let cfg = serde_json::json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "rule_set": [{
                    "type": "remote",
                    "tag": "rs-net",
                    "format": "source",
                    "url": url,
                    "update_interval": "0"
                }],
                "rules": [{"rule_set": ["rs-net"], "outbound": "block"}],
                "final": "direct"
            },
            "experimental": {
                "cache_file": {
                    "enabled": true,
                    "path": cache_path.to_str().unwrap()
                }
            }
        });

        // 1. Cold start: 200 OK, written to bbolt `rule_set` bucket.
        let eng1 = crate::engine::Engine::new(&cfg).unwrap();
        assert_eq!(got_200.load(Ordering::SeqCst), 1);
        assert_eq!(got_304.load(Ordering::SeqCst), 0);
        drop(eng1);

        // 2. Warm start: sends If-None-Match: "v1" and receives 304 Not Modified.
        let eng2 = crate::engine::Engine::new(&cfg).unwrap();
        assert_eq!(got_200.load(Ordering::SeqCst), 1);
        assert_eq!(got_304.load(Ordering::SeqCst), 1);
        drop(eng2);

        // 3. Stop HTTP server completely -> offline start succeeds from bbolt cache!
        stop.store(true, Ordering::SeqCst);
        srv.join().unwrap();
        let eng3 = crate::engine::Engine::new(&cfg).unwrap();
        assert!(eng3.router.rule_sets.read().unwrap().contains_key("rs-net"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_rule_set_url_change_invalidates_cache() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ln.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        ln.set_nonblocking(true).unwrap();
        let srv = std::thread::spawn(move || {
            while !stop_c.load(Ordering::SeqCst) {
                match ln.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let body = if req.contains("GET /v2.json") {
                            br#"{"version":2,"rules":[{"domain":["new-url.test"]}]}"#.as_slice()
                        } else {
                            br#"{"version":2,"rules":[{"domain":["old-url.test"]}]}"#.as_slice()
                        };
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nETag: \"same\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(hdr.as_bytes());
                        let _ = s.write_all(body);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "sb-rs-url-inval-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cache_path = dir.join("cache.db");

        let make_cfg = |path: &str| {
            serde_json::json!({
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {
                    "rule_set": [{
                        "type": "remote",
                        "tag": "rs-tag",
                        "format": "source",
                        "url": format!("http://127.0.0.1:{port}{path}"),
                        "update_interval": "0"
                    }],
                    "final": "direct"
                },
                "experimental": {
                    "cache_file": {
                        "enabled": true,
                        "path": cache_path.to_str().unwrap()
                    }
                }
            })
        };

        let eng1 = crate::engine::Engine::new(&make_cfg("/v1.json")).unwrap();
        assert!(eng1.router.rule_sets.read().unwrap()["rs-tag"][0].matches_dns_domain("old-url.test"));
        drop(eng1);

        // Changing URL must invalidate the v2 sha256(url) entry and fetch /v2.json.
        let eng2 = crate::engine::Engine::new(&make_cfg("/v2.json")).unwrap();
        assert!(eng2.router.rule_sets.read().unwrap()["rs-tag"][0].matches_dns_domain("new-url.test"));
        assert!(!eng2.router.rule_sets.read().unwrap()["rs-tag"][0].matches_dns_domain("old-url.test"));

        stop.store(true, Ordering::SeqCst);
        srv.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
    use crate::outbound_basic;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use serde_json::json;
    use std::collections::VecDeque;
    use std::net::TcpListener as StdTcpListener;
    use tokio::net::UdpSocket;

    fn make_reg() -> Registry {
        let mut reg = Registry::default();
        for (kind, tag) in [("direct", "direct"), ("block", "block"), ("dns", "dns-out")] {
            let ob = outbound_basic::build(&json!({"type": kind, "tag": tag}), &reg)
                .unwrap()
                .unwrap();
            reg.order.push(tag.into());
            reg.outbounds.insert(tag.into(), ob);
        }
        reg
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        // ServerName extension (0x0000)
        let mut sni_ext = Vec::new();
        let list_len = (3 + sni.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xAA; 32]); // Random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hl = body.len();
        hs.push(((hl >> 16) & 0xff) as u8);
        hs.push(((hl >> 8) & 0xff) as u8);
        hs.push((hl & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    // ---- Test-only .srs encoder (with succinct trie builder) ----

    fn put_uvarint(out: &mut Vec<u8>, mut x: u64) {
        while x >= 0x80 {
            out.push((x as u8) | 0x80);
            x >>= 7;
        }
        out.push(x as u8);
    }

    fn put_str_slice(out: &mut Vec<u8>, items: &[&str]) {
        put_uvarint(out, items.len() as u64);
        for s in items {
            put_uvarint(out, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
    }

    fn put_u16_slice(out: &mut Vec<u8>, items: &[u16]) {
        put_uvarint(out, items.len() as u64);
        for &v in items {
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn set_bit(words: &mut Vec<u64>, idx: usize) {
        let w = idx >> 6;
        if words.len() <= w {
            words.resize(w + 1, 0);
        }
        words[w] |= 1u64 << (idx & 63);
    }

    /// Build succinct trie matching openacid/succinct & sing/common/domain layout.
    fn build_succinct_domain_matcher(
        domains: &[&str],
        domain_suffixes: &[&str],
        legacy_suffix: bool,
    ) -> DomainMatcher {
        let mut keys: Vec<Vec<u8>> = Vec::new();
        for &d in domains {
            let mut k: Vec<u8> = d.to_ascii_lowercase().into_bytes();
            k.reverse();
            keys.push(k);
        }
        for &s in domain_suffixes {
            let sl = s.to_ascii_lowercase();
            if sl.starts_with('.') {
                let mut k = format!("\r{sl}").into_bytes();
                k.reverse();
                keys.push(k);
            } else if legacy_suffix {
                let mut k1 = sl.clone().into_bytes();
                k1.reverse();
                keys.push(k1);
                let mut k2 = format!("\r.{sl}").into_bytes();
                k2.reverse();
                keys.push(k2);
            } else {
                let mut k = format!("\n{sl}").into_bytes();
                k.reverse();
                keys.push(k);
            }
        }
        keys.sort();
        keys.dedup();

        if keys.is_empty() {
            return DomainMatcher {
                leaves: Vec::new(),
                label_bitmap: Vec::new(),
                labels: Vec::new(),
            };
        }

        let mut leaves: Vec<u64> = Vec::new();
        let mut label_bitmap: Vec<u64> = Vec::new();
        let mut labels: Vec<u8> = Vec::new();
        let mut bm_bit_pos: usize = 0;

        let mut queue: VecDeque<(usize, usize, usize)> = VecDeque::new();
        queue.push_back((0, keys.len(), 0));
        let mut node_id: usize = 0;

        while let Some((mut start, end, depth)) = queue.pop_front() {
            if start < end && keys[start].len() == depth {
                set_bit(&mut leaves, node_id);
                start += 1;
            }
            let mut i = start;
            while i < end {
                let b = keys[i][depth];
                let mut j = i + 1;
                while j < end && keys[j][depth] == b {
                    j += 1;
                }
                // 0 bit in label_bitmap for child edge
                bm_bit_pos += 1;
                labels.push(b);
                queue.push_back((i, j, depth + 1));
                i = j;
            }
            // 1 bit in label_bitmap terminating this node's outgoing edges
            set_bit(&mut label_bitmap, bm_bit_pos);
            bm_bit_pos += 1;
            node_id += 1;
        }

        // Ensure leaves has at least ceil(node_id / 64) words
        let leaf_words = node_id.div_ceil(64);
        if leaves.len() < leaf_words {
            leaves.resize(leaf_words, 0);
        }

        DomainMatcher {
            leaves,
            label_bitmap,
            labels,
        }
    }

    fn encode_domain_item(out: &mut Vec<u8>, dm: &DomainMatcher) {
        out.push(2); // item_type = domain
                     // Layout: leaves ([]u64 BE), labelBitmap ([]u64 BE), labels ([]u8)
        put_uvarint(out, dm.leaves.len() as u64);
        for &w in &dm.leaves {
            out.extend_from_slice(&w.to_be_bytes());
        }
        put_uvarint(out, dm.label_bitmap.len() as u64);
        for &w in &dm.label_bitmap {
            out.extend_from_slice(&w.to_be_bytes());
        }
        put_uvarint(out, dm.labels.len() as u64);
        out.extend_from_slice(&dm.labels);
    }

    fn encode_ipset(out: &mut Vec<u8>, v4_ranges: &[(Ipv4Addr, Ipv4Addr)]) {
        out.push(1); // version = 1
        out.extend_from_slice(&(v4_ranges.len() as u64).to_be_bytes());
        for &(from, to) in v4_ranges {
            put_uvarint(out, 4);
            out.extend_from_slice(&from.octets());
            put_uvarint(out, 4);
            out.extend_from_slice(&to.octets());
        }
    }

    fn wrap_srs(version: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"SRS");
        out.push(version);
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload).unwrap();
        let compressed = enc.finish().unwrap();
        out.extend_from_slice(&compressed);
        out
    }

    #[tokio::test]
    async fn test_route_rules_and_final() {
        let reg = make_reg();
        let cfg = json!({
            "route": {
                "final": "direct",
                "rules": [
                    { "domain_suffix": "ads.example.com", "action": "reject" },
                    { "inbound": "special-in", "port": 443, "outbound": "block" },
                    { "ip_cidr": ["10.0.0.0/8", "fc00::/7"], "outbound": "block" },
                    { "port_range": "8000:8100", "outbound": "block" },
                    { "action": "sniff" }
                ]
            }
        });

        let router = Router::new(&cfg, reg).unwrap();
        assert!(router.needs_sniff());

        let res = router
            .route("socks-in", &Addr::Domain("sub.ads.example.com".into(), 443))
            .await;
        assert!(res.is_err());
        assert!(res.err().unwrap().to_string().contains("reject"));

        let ob = router
            .route("special-in", &Addr::Domain("ok.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        let ob = router
            .route(
                "socks-in",
                &Addr::Socket("10.1.2.3:80".parse::<SocketAddr>().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        let ob = router
            .route(
                "socks-in",
                &Addr::Socket("[fd12::1]:80".parse::<SocketAddr>().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        let ob = router
            .route("socks-in", &Addr::Domain("any.org".into(), 8080))
            .await
            .unwrap();
        assert_eq!(ob.tag(), "block");

        let ob = router
            .route("socks-in", &Addr::Domain("example.org".into(), 80))
            .await
            .unwrap();
        assert_eq!(ob.tag(), "direct");
    }

    #[test]
    fn test_undefined_rule_set_errors() {
        let reg = make_reg();
        let cfg = json!({
            "route": {
                "rules": [
                    { "rule_set": "missing-rs", "outbound": "direct" }
                ]
            }
        });
        assert!(Router::new(&cfg, reg).is_err());
    }

    #[tokio::test]
    async fn test_sniff_tls_http_dns_quic_and_truncation_safety() {
        let reg = make_reg();
        let cfg = json!({
            "route": {
                "final": "direct",
                "rules": [
                    { "action": "sniff" },
                    { "protocol": "dns", "query_type": ["A", "HTTPS"], "action": "hijack-dns" },
                    { "protocol": "tls", "domain_suffix": "blocked.example", "outbound": "block" },
                    { "protocol": "http", "domain": "api.http.test", "outbound": "block" },
                    { "protocol": "quic", "outbound": "block" }
                ]
            }
        });
        let router = Router::new(&cfg, reg).unwrap();

        // 1. TLS ClientHello SNI overrides IP dest and hits domain_suffix rule
        let ch = build_tls_client_hello("sub.blocked.example");
        let ctx = RouteContext {
            network: "tcp".into(),
            source: Some("192.168.1.10:50000".parse().unwrap()),
            sniff_payload: Some(ch.clone()),
            dns_query_type: None,
            process_name: None,
            process_path: None,
        };
        let dec = router
            .route_decision(
                "socks-in",
                &Addr::Socket("1.2.3.4:443".parse().unwrap()),
                &ctx,
            )
            .await
            .unwrap();
        match dec {
            RouteDecision::Outbound { outbound, dest, .. } => {
                assert_eq!(outbound.tag(), "block");
                assert_eq!(dest, Addr::Domain("sub.blocked.example".into(), 443));
            }
            _ => panic!("expected Outbound"),
        }

        // Arbitrary truncated TLS ClientHello never panics
        for cut in 0..ch.len() {
            let _ = sniff_tls(&ch[..cut]);
        }

        // 2. HTTP Host header overrides IP dest and hits domain rule
        let http_req = b"GET /index.html HTTP/1.1\r\nHost: api.http.test:8080\r\n\r\n".to_vec();
        let ctx_http = RouteContext {
            network: "tcp".into(),
            source: None,
            sniff_payload: Some(http_req.clone()),
            dns_query_type: None,
            process_name: None,
            process_path: None,
        };
        let dec = router
            .route_decision(
                "socks-in",
                &Addr::Socket("5.6.7.8:80".parse().unwrap()),
                &ctx_http,
            )
            .await
            .unwrap();
        match dec {
            RouteDecision::Outbound { outbound, dest, .. } => {
                assert_eq!(outbound.tag(), "block");
                assert_eq!(dest, Addr::Domain("api.http.test".into(), 80));
            }
            _ => panic!("expected Outbound"),
        }
        for cut in 0..http_req.len() {
            let _ = sniff_http(&http_req[..cut]);
        }

        // 3. DNS UDP sniff hits protocol=dns + query_type=A -> HijackDns (preserving server IP dest)
        let dns_q = crate::dns::build_query(0x1234, "www.example.com", 1).unwrap();
        let ctx_dns = RouteContext {
            network: "udp".into(),
            source: Some("127.0.0.1:45678".parse().unwrap()),
            sniff_payload: Some(dns_q.clone()),
            dns_query_type: None,
            process_name: None,
            process_path: None,
        };
        let dec = router
            .route_decision(
                "socks-in",
                &Addr::Socket("8.8.8.8:53".parse().unwrap()),
                &ctx_dns,
            )
            .await
            .unwrap();
        match dec {
            RouteDecision::HijackDns { dest } => {
                assert_eq!(dest, Addr::Socket("8.8.8.8:53".parse().unwrap()));
            }
            _ => panic!("expected HijackDns"),
        }
        for cut in 0..dns_q.len() {
            let _ = sniff_dns(&dns_q[..cut], "udp");
        }

        // 4. QUIC v1 Initial long header -> protocol="quic" (no domain)
        let quic_pkt = vec![
            0xC3, // Long header + Fixed bit + Initial (00)
            0x00, 0x00, 0x00, 0x01, // QUIC v1
            0x04, 1, 2, 3, 4, // DCID
            0x02, 5, 6, // SCID
            0x00, 0x10, 0x00, // token + len
        ];
        let ctx_quic = RouteContext {
            network: "udp".into(),
            source: None,
            sniff_payload: Some(quic_pkt.clone()),
            dns_query_type: None,
            process_name: None,
            process_path: None,
        };
        let dec = router
            .route_decision(
                "socks-in",
                &Addr::Socket("1.1.1.1:443".parse().unwrap()),
                &ctx_quic,
            )
            .await
            .unwrap();
        match dec {
            RouteDecision::Outbound { outbound, dest, .. } => {
                assert_eq!(outbound.tag(), "block");
                assert_eq!(dest, Addr::Socket("1.1.1.1:443".parse().unwrap()));
            }
            _ => panic!("expected Outbound"),
        }
        for cut in 0..quic_pkt.len() {
            let _ = sniff_quic(&quic_pkt[..cut], "udp");
        }
    }

    #[cfg(unix)]
    fn bind_reuse_udp_v4(addr: SocketAddr, peer: Option<SocketAddr>) -> std::io::Result<UdpSocket> {
        use std::os::unix::io::FromRawFd;
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let SocketAddr::V4(v4) = addr else {
            unsafe { libc::close(fd) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "v4 only",
            ));
        };
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = v4.port().to_be();
        sa.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
        let rc = unsafe {
            libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        std_sock.set_nonblocking(true)?;
        if let Some(p) = peer {
            std_sock.connect(p)?;
        }
        UdpSocket::from_std(std_sock)
    }

    #[tokio::test]
    async fn test_resolve_action_with_local_udp_dns_stub() {
        #[cfg(unix)]
        let sock = bind_reuse_udp_v4("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = sock.local_addr().unwrap();
        let dns_port = local_addr.port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                if let Ok((_qname, qtype, _qclass, q_end)) =
                    crate::dns::parse_dns_query_details(req)
                {
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&req[0..2]);
                    resp.extend_from_slice(&[0x81, 0x80]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    if qtype == 1 {
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&[0, 0, 0, 0]);
                        resp.extend_from_slice(&req[12..q_end]);
                        resp.extend_from_slice(&[
                            0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
                        ]);
                    } else {
                        resp.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
                        resp.extend_from_slice(&req[12..q_end]);
                    }
                    if let Err(e) = sock.send_to(&resp, peer).await {
                        if e.kind() == std::io::ErrorKind::PermissionDenied {
                            #[cfg(unix)]
                            if let Ok(reply) = bind_reuse_udp_v4(local_addr, Some(peer)) {
                                let _ = reply.send(&resp).await;
                            }
                        }
                    }
                }
            }
        });

        let reg = make_reg();
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "udp", "tag": "local-stub", "server": "127.0.0.1", "server_port": dns_port }
                ],
                "final": "local-stub"
            },
            "route": {
                "final": "direct",
                "rules": [
                    { "action": "resolve", "server": "local-stub", "strategy": "ipv4_only", "disable_cache": true },
                    { "ip_cidr": "127.0.0.0/8", "outbound": "block" }
                ]
            }
        });
        let router = Router::new(&cfg, reg).unwrap();
        let dec = router
            .route_decision(
                "socks-in",
                &Addr::Domain("resolve-me.test".into(), 443),
                &RouteContext::default(),
            )
            .await
            .unwrap();
        match dec {
            RouteDecision::Outbound { outbound, dest, .. } => {
                assert_eq!(outbound.tag(), "block");
                assert_eq!(dest, Addr::Socket("127.0.0.1:443".parse().unwrap()));
            }
            _ => panic!("expected Outbound"),
        }
    }

    #[tokio::test]
    async fn test_logical_rules_source_query_type_and_hijack_error_in_route() {
        let reg = make_reg();
        let cfg = json!({
            "route": {
                "final": "direct",
                "rule_set": [
                    {
                        "tag": "inline-rs",
                        "rules": [
                            {
                                "type": "logical",
                                "mode": "and",
                                "rules": [
                                    { "domain_regex": "^corp-[0-9]+\\.internal$" },
                                    { "source_ip_is_private": true }
                                ]
                            }
                        ]
                    }
                ],
                "rules": [
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [
                            { "network": "udp", "port": 53 },
                            { "query_type": "AAAA" }
                        ],
                        "action": "hijack-dns"
                    },
                    {
                        "type": "logical",
                        "mode": "and",
                        "rules": [
                            { "source_ip_cidr": "10.0.0.0/8" },
                            { "source_port_range": "40000:50000" }
                        ],
                        "outbound": "block"
                    },
                    {
                        "rule_set": "inline-rs",
                        "outbound": "block"
                    }
                ]
            }
        });
        let router = Router::new(&cfg, reg).unwrap();

        // Logical OR hits query_type=AAAA -> HijackDns
        let ctx_q = RouteContext {
            network: "tcp".into(),
            source: None,
            sniff_payload: None,
            dns_query_type: Some(28),
            process_name: None,
            process_path: None,
        };
        let dec = router
            .route_decision("in", &Addr::Domain("x.com".into(), 80), &ctx_q)
            .await
            .unwrap();
        assert!(matches!(dec, RouteDecision::HijackDns { .. }));

        // route() wrapper must error explicitly on HijackDns
        let cfg_hi = json!({
            "route": {
                "rules": [{ "port": 53, "action": "hijack-dns" }]
            }
        });
        let r_hi = Router::new(&cfg_hi, make_reg()).unwrap();
        let err = r_hi
            .route("in", &Addr::Socket("8.8.8.8:53".parse().unwrap()))
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("hijack-dns"));

        // Logical AND source_ip_cidr + source_port_range
        let ctx_src = RouteContext {
            network: "tcp".into(),
            source: Some("10.2.3.4:45000".parse().unwrap()),
            sniff_payload: None,
            dns_query_type: None,
            process_name: None,
            process_path: None,
        };
        let dec = router
            .route_decision("in", &Addr::Domain("ok.com".into(), 443), &ctx_src)
            .await
            .unwrap();
        match dec {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "block"),
            _ => panic!("expected block"),
        }

        // Inline rule_set with logical rule + domain_regex + source_ip_is_private
        let ctx_priv = RouteContext {
            network: "tcp".into(),
            source: Some("192.168.1.5:12345".parse().unwrap()),
            sniff_payload: None,
            dns_query_type: None,
            process_name: None,
            process_path: None,
        };
        let dec = router
            .route_decision(
                "in",
                &Addr::Domain("corp-42.internal".into(), 443),
                &ctx_priv,
            )
            .await
            .unwrap();
        match dec {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "block"),
            _ => panic!("expected block"),
        }
    }

    #[tokio::test]
    async fn test_srs_binary_encode_decode_and_malformed() {
        // Construct a .srs containing:
        // Rule 0 (default): domain ("exact.test") + domain_suffix ("suf.org", ".onlysub.net")
        // Rule 1 (default): ip_cidr (198.51.100.0 - 198.51.100.255)
        // Rule 2 (logical AND): sub0 (network=["udp"], port=[5353], query_type=[1]),
        //                       sub1 (invert=true, port=[9999])
        let mut raw = Vec::new();
        put_uvarint(&mut raw, 3); // 3 rules

        // Rule 0: default with domain succinct matcher
        raw.push(0); // default
        let dm =
            build_succinct_domain_matcher(&["exact.test"], &["suf.org", ".onlysub.net"], false);
        encode_domain_item(&mut raw, &dm);
        raw.push(0xFF);
        raw.push(0); // invert=false

        // Rule 1: default with ip_cidr IPSet
        raw.push(0);
        raw.push(6); // ip_cidr
        encode_ipset(
            &mut raw,
            &[(
                Ipv4Addr::new(198, 51, 100, 0),
                Ipv4Addr::new(198, 51, 100, 255),
            )],
        );
        raw.push(0xFF);
        raw.push(0);

        // Rule 2: logical AND with sub-rules + invert
        raw.push(1); // logical
        raw.push(0); // mode = AND
        put_uvarint(&mut raw, 2); // 2 sub-rules
                                  // Sub 0
        raw.push(0);
        raw.push(0); // query_type
        put_u16_slice(&mut raw, &[1]);
        raw.push(1); // network
        put_str_slice(&mut raw, &["udp"]);
        raw.push(9); // port
        put_u16_slice(&mut raw, &[5353]);
        raw.push(0xFF);
        raw.push(0);
        // Sub 1 (invert=true, port=9999 -> matches any port != 9999)
        raw.push(0);
        raw.push(9);
        put_u16_slice(&mut raw, &[9999]);
        raw.push(0xFF);
        raw.push(1); // invert=true
                     // Logical invert=false
        raw.push(0);

        let srs_bytes = wrap_srs(3, &raw);
        let tmp_path =
            std::env::temp_dir().join(format!("singbox_native_test_{}.srs", std::process::id()));
        std::fs::write(&tmp_path, &srs_bytes).unwrap();

        let cfg = json!({
            "route": {
                "final": "direct",
                "rule_set": [
                    { "tag": "bin-rs", "type": "local", "path": tmp_path.to_str().unwrap() }
                ],
                "rules": [
                    { "rule_set": "bin-rs", "outbound": "block" }
                ]
            }
        });
        let router = Router::new(&cfg, make_reg()).unwrap();
        let _ = std::fs::remove_file(&tmp_path);

        // Exact domain matches; subdomain of exact does not
        assert_eq!(
            router
                .route("in", &Addr::Domain("exact.test".into(), 80))
                .await
                .unwrap()
                .tag(),
            "block"
        );
        assert_eq!(
            router
                .route("in", &Addr::Domain("sub.exact.test".into(), 80))
                .await
                .unwrap()
                .tag(),
            "direct"
        );

        // domain_suffix "suf.org" matches both exact & subdomain, not "xsuf.org"
        assert_eq!(
            router
                .route("in", &Addr::Domain("suf.org".into(), 80))
                .await
                .unwrap()
                .tag(),
            "block"
        );
        assert_eq!(
            router
                .route("in", &Addr::Domain("a.b.suf.org".into(), 80))
                .await
                .unwrap()
                .tag(),
            "block"
        );
        assert_eq!(
            router
                .route("in", &Addr::Domain("xsuf.org".into(), 80))
                .await
                .unwrap()
                .tag(),
            "direct"
        );

        // ".onlysub.net" matches subdomain only
        assert_eq!(
            router
                .route("in", &Addr::Domain("sub.onlysub.net".into(), 80))
                .await
                .unwrap()
                .tag(),
            "block"
        );
        assert_eq!(
            router
                .route("in", &Addr::Domain("onlysub.net".into(), 80))
                .await
                .unwrap()
                .tag(),
            "direct"
        );

        // IPSet matches 198.51.100.77, not 198.51.101.1
        assert_eq!(
            router
                .route("in", &Addr::Socket("198.51.100.77:80".parse().unwrap()))
                .await
                .unwrap()
                .tag(),
            "block"
        );
        assert_eq!(
            router
                .route("in", &Addr::Socket("198.51.101.1:80".parse().unwrap()))
                .await
                .unwrap()
                .tag(),
            "direct"
        );

        // Logical AND: udp + port 5353 + qtype 1 -> block; tcp -> direct
        let ctx_udp = RouteContext {
            network: "udp".into(),
            source: None,
            sniff_payload: None,
            dns_query_type: Some(1),
            process_name: None,
            process_path: None,
        };
        match router
            .route_decision(
                "in",
                &Addr::Socket("8.8.8.8:5353".parse().unwrap()),
                &ctx_udp,
            )
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "block"),
            _ => panic!("expected block"),
        }
        assert_eq!(
            router
                .route("in", &Addr::Socket("8.8.8.8:5353".parse().unwrap()))
                .await
                .unwrap()
                .tag(),
            "direct"
        );

        // Bad magic, bad version, truncated bytes must error without panicking
        assert!(parse_srs_binary("bad", b"XYZ\x01").is_err());
        assert!(parse_srs_binary("bad", b"SRS\x05").is_err());
        for cut in 0..srs_bytes.len() {
            assert!(parse_srs_binary("trunc", &srs_bytes[..cut]).is_err());
        }

        // Unsupported item 16 (adguard_domain) must explicitly error
        let mut ag = Vec::new();
        put_uvarint(&mut ag, 1);
        ag.push(0);
        ag.push(16);
        ag.push(0xFF);
        ag.push(0);
        let ag_srs = wrap_srs(3, &ag);
        let err = parse_srs_binary("ag", &ag_srs).unwrap_err();
        assert!(err.to_string().contains("adguard_domain"));
    }

    #[tokio::test]
    async fn test_remote_https_rule_set_source_srs_and_redirect() {
        // Generate self-signed cert for 127.0.0.1
        let certified = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
        ])
        .unwrap();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()),
        );
        #[allow(deprecated)]
        let provider = Arc::new(crate::tls_util::ring_provider());
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );

        // Build gzip-encoded source JSON and binary .srs payloads
        let src_json = br#"{"version":1,"rules":[{"domain_suffix":["https-src.example"]}]}"#;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(src_json).unwrap();
        let src_gzip = gz.finish().unwrap();

        let mut raw_srs = Vec::new();
        put_uvarint(&mut raw_srs, 1);
        raw_srs.push(0);
        let dm = build_succinct_domain_matcher(&["https-bin.example"], &[], true);
        encode_domain_item(&mut raw_srs, &dm);
        raw_srs.push(0xFF);
        raw_srs.push(0);
        let bin_srs = wrap_srs(2, &raw_srs);

        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let src_gzip_c = src_gzip.clone();
        let bin_srs_c = bin_srs.clone();
        std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((tcp, _)) = listener.accept() else {
                    break;
                };
                let conn = rustls::ServerConnection::new(srv_cfg.clone()).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, tcp);
                let mut req_buf = [0u8; 2048];
                let n = tls.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                match path {
                    "/redirect-src" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /rules.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = tls.write_all(resp.as_bytes());
                    }
                    "/rules.json" => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            src_gzip_c.len()
                        );
                        let _ = tls.write_all(hdr.as_bytes());
                        let _ = tls.write_all(&src_gzip_c);
                    }
                    "/rules.srs" => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bin_srs_c.len()
                        );
                        let _ = tls.write_all(hdr.as_bytes());
                        let _ = tls.write_all(&bin_srs_c);
                    }
                    _ => {
                        let _ =
                            tls.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    }
                }
                let _ = tls.flush();
            }
        });

        // Verify download_detour returns explicit error
        let bad_detour = json!({
            "route": {
                "rule_set": [{
                    "tag": "det",
                    "type": "remote",
                    "url": format!("https://127.0.0.1:{port}/rules.json"),
                    "download_detour": "proxy"
                }]
            }
        });
        assert!(Router::new(&bad_detour, make_reg()).is_err());

        // Fetch both redirected gzip source JSON and binary .srs over HTTPS (tls.insecure)
        let cfg = json!({
            "route": {
                "final": "direct",
                "rule_set": [
                    {
                        "tag": "remote-src",
                        "type": "remote",
                        "format": "source",
                        "url": format!("https://127.0.0.1:{port}/redirect-src"),
                        "update_interval": "0",
                        "tls": { "insecure": true }
                    },
                    {
                        "tag": "remote-bin",
                        "type": "remote",
                        "url": format!("https://127.0.0.1:{port}/rules.srs"),
                        "update_interval": "0",
                        "tls": { "insecure": true }
                    }
                ],
                "rules": [
                    { "rule_set": ["remote-src", "remote-bin"], "outbound": "block" }
                ]
            }
        });
        let router = Router::new(&cfg, make_reg()).unwrap();

        assert_eq!(
            router
                .route("in", &Addr::Domain("sub.https-src.example".into(), 443))
                .await
                .unwrap()
                .tag(),
            "block"
        );
        assert_eq!(
            router
                .route("in", &Addr::Domain("https-bin.example".into(), 443))
                .await
                .unwrap()
                .tag(),
            "block"
        );
        assert_eq!(
            router
                .route("in", &Addr::Domain("other.example".into(), 443))
                .await
                .unwrap()
                .tag(),
            "direct"
        );
    }

    #[test]
    fn source_rule_set_strict_validation_rejects_unknown_and_action_fields() {
        // Unknown rule field inside source rule_set JSON -> error
        let err = parse_source_rule_set(
            "bad-rs",
            r#"{"version": 1, "rules": [{"domain": ["a.com"], "bogus_key": 1}]}"#,
        )
        .expect_err("unknown field in source rule_set must fail");
        assert!(err.to_string().contains("bogus_key"), "{err}");

        // Action field inside headless source rule_set -> error
        let err2 = parse_source_rule_set(
            "bad-rs2",
            r#"{"version": 1, "rules": [{"domain": ["a.com"], "outbound": "direct"}]}"#,
        )
        .expect_err("action field in source rule_set must fail");
        assert!(err2.to_string().contains("outbound"), "{err2}");

        // Unknown top-level key in source rule_set JSON -> error
        let err3 = parse_source_rule_set(
            "bad-rs3",
            r#"{"version": 1, "extra_top": true, "rules": []}"#,
        )
        .expect_err("unknown top-level key in source rule_set must fail");
        assert!(err3.to_string().contains("extra_top"), "{err3}");

        // Valid source rule_set passes
        let ok = parse_source_rule_set(
            "ok-rs",
            r#"{"version": 2, "rules": [{"domain_suffix": ["example.com"]}]}"#,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn process_rule_matchers_are_exact_and_case_sensitive() {
        use serde_json::json;

        let empty = HashMap::new();
        let m = DefaultRuleMatcher::from_value(&json!({
            "process_name": ["curl", "wget"],
            "process_path": ["/usr/bin/curl"],
            "process_path_regex": ["^/usr/bin/cur[l]$"]
        }))
        .unwrap();
        let eval = |name: Option<&str>, path: Option<&str>| EvalState {
            inbound: "in",
            network: "tcp".to_string(),
            source: None,
            dest: Addr::Domain("example.com".to_string(), 443),
            domain_hint: None,
            protocol: None,
            dns_query_type: None,
            process_name: name.map(str::to_string),
            process_path: path.map(str::to_string),
            clash_mode: "",
            resolve_server_error: None,
        };
        assert!(m.matches(&eval(Some("curl"), Some("/usr/bin/curl")), &empty));
        assert!(!m.matches(&eval(Some("Curl"), Some("/usr/bin/curl")), &empty));
        assert!(!m.matches(&eval(None, None), &empty));

        // process_name still matches, but path/regex are ANDed and the regex
        // anchors both ends, so the rule must not match.
        assert!(!m.matches(
            &eval(Some("curl"), Some("/usr/bin/curl-impersonate")),
            &empty
        ));

        // Invert flips non-match (including missing process info) into a match.
        let inv = DefaultRuleMatcher::from_value(&json!({
            "process_name": ["curl"],
            "invert": true
        }))
        .unwrap();
        assert!(!inv.matches(&eval(Some("curl"), Some("/usr/bin/curl")), &empty));
        assert!(inv.matches(&eval(Some("wget"), Some("/usr/bin/wget")), &empty));
        assert!(inv.matches(&eval(None, None), &empty));

        // Invalid regex must be rejected loudly at parse time.
        let bad = DefaultRuleMatcher::from_value(&json!({
            "process_path_regex": ["("]
        }));
        assert!(bad.is_err(), "invalid regex must be rejected at parse time");
    }

    #[test]
    fn process_rule_fields_are_accepted_by_route_validation() {
        let rule = serde_json::json!({
            "process_name": "curl",
            "process_path": "/usr/bin/curl",
            "process_path_regex": "^/usr/bin/",
            "outbound": "direct"
        });
        validate_route_rule_semantics(&rule, true, None).unwrap();

        let bad_rule = serde_json::json!({
            "process_path_regex": "[unclosed",
            "outbound": "direct"
        });
        let err = validate_route_rule_semantics(&bad_rule, true, None).unwrap_err();
        assert!(err.to_string().contains("process_path_regex"), "{err}");
    }

    fn make_reg_with_proxy() -> Registry {
        let mut reg = make_reg();
        let ob = outbound_basic::build(&json!({"type": "direct", "tag": "proxy"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("proxy".into());
        reg.outbounds.insert("proxy".into(), ob);
        reg
    }

    #[tokio::test]
    async fn process_route_find_process_and_decision_semantics() {
        use serde_json::json;

        // 1. Default router without process rules or find_process -> needs_process = false.
        let r_none = Router::new(
            &json!({
                "route": {
                    "final": "direct",
                    "rules": [{ "domain": "example.com", "outbound": "proxy" }]
                }
            }),
            make_reg_with_proxy(),
        )
        .unwrap();
        assert!(!r_none.needs_process());

        // 2. route.find_process = true forces needs_process even without process rules.
        let r_fp = Router::new(
            &json!({
                "route": {
                    "find_process": true,
                    "final": "direct",
                    "rules": [{ "domain": "example.com", "outbound": "proxy" }]
                }
            }),
            make_reg_with_proxy(),
        )
        .unwrap();
        assert!(r_fp.needs_process());

        // 3. Process rules enable needs_process automatically even when find_process is false,
        //    and route_decision matches process_name, process_path, process_path_regex,
        //    and logical rules cleanly.
        let r_rules = Router::new(
            &json!({
                "route": {
                    "find_process": false,
                    "final": "direct",
                    "rules": [
                        { "process_name": ["curl", "httpie"], "outbound": "proxy" },
                        { "process_path": "/opt/tools/syncer", "outbound": "block" },
                        {
                            "type": "logical",
                            "mode": "and",
                            "rules": [
                                { "network": "tcp" },
                                { "process_path_regex": ["^/usr/local/bin/app-[0-9]+$"] }
                            ],
                            "outbound": "proxy"
                        }
                    ]
                }
            }),
            make_reg_with_proxy(),
        )
        .unwrap();
        assert!(r_rules.needs_process());

        let dest = Addr::Domain("example.com".into(), 443);
        let mk_ctx = |name: Option<&str>, path: Option<&str>| RouteContext {
            network: "tcp".into(),
            source: None,
            sniff_payload: None,
            dns_query_type: None,
            process_name: name.map(str::to_string),
            process_path: path.map(str::to_string),
        };

        // process_name match (OR within list)
        match r_rules
            .route_decision(
                "in",
                &dest,
                &mk_ctx(Some("httpie"), Some("/usr/bin/httpie")),
            )
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "proxy"),
            _ => panic!("expected proxy"),
        }

        // process_path exact match
        match r_rules
            .route_decision(
                "in",
                &dest,
                &mk_ctx(Some("syncer"), Some("/opt/tools/syncer")),
            )
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "block"),
            _ => panic!("expected block"),
        }

        // logical AND + process_path_regex match
        match r_rules
            .route_decision(
                "in",
                &dest,
                &mk_ctx(Some("app-42"), Some("/usr/local/bin/app-42")),
            )
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "proxy"),
            _ => panic!("expected proxy"),
        }

        // Non-matching process falls through to final ("direct")
        match r_rules
            .route_decision(
                "in",
                &dest,
                &mk_ctx(Some("app-abc"), Some("/usr/local/bin/app-abc")),
            )
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "direct"),
            _ => panic!("expected direct"),
        }

        // Missing process info falls through to final ("direct")
        match r_rules
            .route_decision("in", &dest, &mk_ctx(None, None))
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "direct"),
            _ => panic!("expected direct"),
        }
    }

    #[tokio::test]
    async fn process_srs_binary_items_11_12_17_and_invalid_regex() {
        // Construct a .srs containing:
        // Rule 0: item 11 (process_name = ["curl"])
        // Rule 1: item 12 (process_path = ["/opt/custom/bin"])
        // Rule 2: item 17 (process_path_regex = ["^/srv/workers/w[0-9]+$"])
        let mut raw = Vec::new();
        put_uvarint(&mut raw, 3);

        // Rule 0: process_name (item 11)
        raw.push(0); // default
        raw.push(11);
        put_str_slice(&mut raw, &["curl"]);
        raw.push(0xFF);
        raw.push(0);

        // Rule 1: process_path (item 12)
        raw.push(0); // default
        raw.push(12);
        put_str_slice(&mut raw, &["/opt/custom/bin"]);
        raw.push(0xFF);
        raw.push(0);

        // Rule 2: process_path_regex (item 17)
        raw.push(0); // default
        raw.push(17);
        put_str_slice(&mut raw, &["^/srv/workers/w[0-9]+$"]);
        raw.push(0xFF);
        raw.push(0);

        let srs_bytes = wrap_srs(3, &raw);
        let tmp_path = std::env::temp_dir().join(format!(
            "singbox_native_proc_srs_{}.srs",
            std::process::id()
        ));
        std::fs::write(&tmp_path, &srs_bytes).unwrap();

        let cfg = json!({
            "route": {
                "final": "direct",
                "rule_set": [
                    { "tag": "proc-srs", "type": "local", "path": tmp_path.to_str().unwrap() }
                ],
                "rules": [
                    { "rule_set": "proc-srs", "outbound": "proxy" }
                ]
            }
        });
        let router = Router::new(&cfg, make_reg_with_proxy()).unwrap();
        let _ = std::fs::remove_file(&tmp_path);

        // Router detects process matchers inside binary .srs rule_sets automatically.
        assert!(router.needs_process());

        let dest = Addr::Domain("example.com".into(), 443);
        let route_for = |name: Option<&str>, path: Option<&str>| {
            let r = &router;
            let d = &dest;
            let ctx = RouteContext {
                network: "tcp".into(),
                process_name: name.map(str::to_string),
                process_path: path.map(str::to_string),
                ..Default::default()
            };
            async move {
                match r.route_decision("in", d, &ctx).await.unwrap() {
                    RouteDecision::Outbound { outbound, .. } => outbound.tag().to_string(),
                    _ => panic!("expected outbound"),
                }
            }
        };

        assert_eq!(
            route_for(Some("curl"), Some("/usr/bin/curl")).await,
            "proxy"
        );
        assert_eq!(
            route_for(Some("bin"), Some("/opt/custom/bin")).await,
            "proxy"
        );
        assert_eq!(
            route_for(Some("w7"), Some("/srv/workers/w7")).await,
            "proxy"
        );
        assert_eq!(
            route_for(Some("wget"), Some("/usr/bin/wget")).await,
            "direct"
        );
        assert_eq!(route_for(None, None).await, "direct");

        // Invalid regex in item 17 must fail loudly.
        let mut bad_raw = Vec::new();
        put_uvarint(&mut bad_raw, 1);
        bad_raw.push(0);
        bad_raw.push(17);
        put_str_slice(&mut bad_raw, &["(unclosed"]);
        bad_raw.push(0xFF);
        bad_raw.push(0);
        let bad_srs = wrap_srs(3, &bad_raw);
        let err = parse_srs_binary("bad-proc-srs", &bad_srs).unwrap_err();
        assert!(err.to_string().contains("process_path_regex"), "{err}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn process_route_decision_live_loopback_socket_matches_self() {
        use std::net::{TcpListener, TcpStream};

        let exe_path = std::env::current_exe()
            .expect("current_exe")
            .to_string_lossy()
            .into_owned();
        let exe_name = std::path::Path::new(&exe_path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let server_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(server_addr).expect("connect loopback");
        let (_accepted, client_src) = listener.accept().expect("accept loopback");
        assert_eq!(client_src, client.local_addr().unwrap());

        let router = Router::new(
            &json!({
                "route": {
                    "final": "direct",
                    "rules": [
                        { "process_name": [&exe_name], "outbound": "proxy" }
                    ]
                }
            }),
            make_reg_with_proxy(),
        )
        .unwrap();

        // Do NOT pre-populate process_name/process_path: let Router resolve via Linux procfs.
        let ctx = RouteContext {
            network: "tcp".into(),
            source: Some(client_src),
            ..Default::default()
        };
        match router
            .route_decision("socks-in", &Addr::Socket(server_addr), &ctx)
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "proxy"),
            _ => panic!("expected proxy via live procfs process lookup"),
        }
    }

    #[test]
    fn process_lookup_limiter_caps_concurrency_and_recovers_on_drop() {
        let zero = ProcessLookupLimiter::new(0);
        assert!(zero.try_acquire().is_none());
        assert_eq!(zero.inflight(), 0);

        let limiter = ProcessLookupLimiter::new(MAX_CONCURRENT_PROCESS_LOOKUPS);
        let mut permits = Vec::with_capacity(MAX_CONCURRENT_PROCESS_LOOKUPS);
        for expected in 1..=MAX_CONCURRENT_PROCESS_LOOKUPS {
            permits.push(limiter.try_acquire().expect("permit within cap"));
            assert_eq!(limiter.inflight(), expected);
        }
        assert!(limiter.try_acquire().is_none());
        assert_eq!(limiter.inflight(), MAX_CONCURRENT_PROCESS_LOOKUPS);

        // Dropping one permit frees exactly one slot.
        permits.pop();
        assert_eq!(limiter.inflight(), MAX_CONCURRENT_PROCESS_LOOKUPS - 1);
        let recovered = limiter.try_acquire().expect("permit after release");
        assert_eq!(limiter.inflight(), MAX_CONCURRENT_PROCESS_LOOKUPS);
        assert!(limiter.try_acquire().is_none());

        drop(recovered);
        drop(permits);
        assert_eq!(limiter.inflight(), 0);

        // Verify saturation warning rate limiter suppresses bursts and reports count.
        let warn_rl = WarnRateLimiter::new(Duration::from_secs(30));
        let t0 = Instant::now();
        assert_eq!(warn_rl.check(t0), Some(0));
        assert_eq!(warn_rl.check(t0 + Duration::from_secs(1)), None);
        assert_eq!(warn_rl.check(t0 + Duration::from_secs(10)), None);
        assert_eq!(warn_rl.check(t0 + Duration::from_secs(30)), Some(2));
        assert_eq!(warn_rl.check(t0 + Duration::from_secs(31)), None);
    }

    #[tokio::test]
    async fn bounded_process_lookup_degrades_when_saturated_and_recovers_after_scan() {
        use std::sync::mpsc;

        let limiter = ProcessLookupLimiter::new(1);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        // Start a blocking lookup holding the single permit across spawn_blocking.
        let lim1 = limiter.clone();
        let scan_task = tokio::spawn(async move {
            run_bounded_process_lookup(&lim1, move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Some(crate::process::ProcessInfo {
                    name: "scanner".into(),
                    path: "/usr/bin/scanner".into(),
                })
            })
            .await
        });

        // Wait until the blocking thread is actively inside the scan closure.
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .unwrap()
            .expect("first scan should enter blocking closure");
        assert_eq!(limiter.inflight(), 1);

        // While the scan is in flight, a second lookup must fast-degrade to None
        // without running its closure or blocking.
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_clone = Arc::clone(&ran);
        let degraded = tokio::time::timeout(
            Duration::from_millis(200),
            run_bounded_process_lookup(&limiter, move || {
                ran_clone.fetch_add(1, Ordering::SeqCst);
                Some(crate::process::ProcessInfo {
                    name: "blocked".into(),
                    path: "/usr/bin/blocked".into(),
                })
            }),
        )
        .await
        .expect("saturated lookup must not block");
        assert!(degraded.is_none());
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        assert_eq!(limiter.inflight(), 1);

        // Cancelling the awaiting task does NOT release the permit early while the
        // blocking scan is still running.
        scan_task.abort();
        let _ = scan_task.await;
        assert_eq!(limiter.inflight(), 1);

        // Once the blocking scan finishes, the permit drops and new lookups succeed.
        release_tx.send(()).unwrap();
        for _ in 0..100 {
            if limiter.inflight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(limiter.inflight(), 0);

        let recovered = run_bounded_process_lookup(&limiter, || {
            Some(crate::process::ProcessInfo {
                name: "recovered".into(),
                path: "/usr/bin/recovered".into(),
            })
        })
        .await;
        assert_eq!(
            recovered,
            Some(crate::process::ProcessInfo {
                name: "recovered".into(),
                path: "/usr/bin/recovered".into(),
            })
        );
        assert_eq!(limiter.inflight(), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn process_route_decision_degrades_when_lookup_cap_exhausted_and_recovers() {
        use std::net::{TcpListener, TcpStream};

        let exe_path = std::env::current_exe()
            .expect("current_exe")
            .to_string_lossy()
            .into_owned();
        let exe_name = std::path::Path::new(&exe_path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let server_addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(server_addr).expect("connect loopback");
        let (_accepted, client_src) = listener.accept().expect("accept loopback");

        let limiter = ProcessLookupLimiter::new(1);
        let router = Router::new(
            &json!({
                "route": {
                    "final": "direct",
                    "rules": [
                        { "process_name": [&exe_name], "outbound": "proxy" }
                    ]
                }
            }),
            make_reg_with_proxy(),
        )
        .unwrap()
        .with_process_lookup_limiter(limiter.clone());

        let ctx = RouteContext {
            network: "tcp".into(),
            source: Some(client_src),
            ..Default::default()
        };

        // 1. Exhaust the cap -> route_decision degrades immediately to unmatched ("direct").
        let held = limiter.try_acquire().expect("saturate process lookup cap");
        assert_eq!(limiter.inflight(), 1);
        match router
            .route_decision("socks-in", &Addr::Socket(server_addr), &ctx)
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "direct"),
            _ => panic!("expected direct fallback when process lookup cap is exhausted"),
        }
        assert_eq!(limiter.inflight(), 1);

        // 2. Release the permit -> route_decision recovers and matches process_name ("proxy").
        drop(held);
        assert_eq!(limiter.inflight(), 0);
        match router
            .route_decision("socks-in", &Addr::Socket(server_addr), &ctx)
            .await
            .unwrap()
        {
            RouteDecision::Outbound { outbound, .. } => assert_eq!(outbound.tag(), "proxy"),
            _ => panic!("expected proxy after process lookup permit release"),
        }
        assert_eq!(limiter.inflight(), 0);
    }
}

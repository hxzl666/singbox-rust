//! M1: WARP dual-stack / split-stack outbound (`type: "warp"`),
//! account state management (`state_file` 0600), and pure-Rust device registration CLI.
//!
//! This is an explicit Rust-kernel extension outbound that compiles into a real
//! `WgOutbound` (`boringtun` + `QueueDevice` + `smoltcp`) plus an immutable
//! per-family `EgressConstraint` policy table (fail-closed, no cross-family fallback).

use crate::core::*;
use crate::vpn::{b64_key, parse_cidr, parse_wg_endpoint, WgOutbound, WgPeer};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const WARP_TOP_KEYS: &[&str] = &[
    "type",
    "tag",
    "mode",
    "transport",
    "direct_outbound",
    "dns_server",
    "bootstrap_dns",
    "account",
    "wireguard",
    "happy_eyeballs_delay",
    "udp_timeout",
];

const WARP_ACCOUNT_KEYS: &[&str] = &[
    "state_file",
    "endpoint_override",
    "mtu",
    "persistent_keepalive_interval",
];

const WARP_WIREGUARD_KEYS: &[&str] = &[
    "private_key",
    "peer_public_key",
    "endpoint",
    "address",
    "reserved",
    "pre_shared_key",
    "mtu",
    "persistent_keepalive_interval",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarpMode {
    Native4Warp6,
    Warp4Native6,
    WarpDual,
}

impl WarpMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "native4-warp6" => Ok(Self::Native4Warp6),
            "warp4-native6" => Ok(Self::Warp4Native6),
            "warp-dual" => Ok(Self::WarpDual),
            other => Err(anyhow!(
                "invalid warp mode '{other}' (expected 'native4-warp6', 'warp4-native6', or 'warp-dual')"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Native4Warp6 => "native4-warp6",
            Self::Warp4Native6 => "warp4-native6",
            Self::WarpDual => "warp-dual",
        }
    }

    pub fn needs_v4_tunnel(&self) -> bool {
        matches!(self, Self::Warp4Native6 | Self::WarpDual)
    }

    pub fn needs_v6_tunnel(&self) -> bool {
        matches!(self, Self::Native4Warp6 | Self::WarpDual)
    }

    pub fn uses_direct(&self) -> bool {
        !matches!(self, Self::WarpDual)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarpAccountAddresses {
    #[serde(default)]
    pub v4: Option<String>,
    #[serde(default)]
    pub v6: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WarpAccountState {
    pub schema_version: u32,
    #[serde(default)]
    pub api_version: String,
    #[serde(default)]
    pub registered_at: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub client_id: String,
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub addresses: WarpAccountAddresses,
    #[serde(default)]
    pub reserved: [u8; 3],
}

impl WarpAccountState {
    pub fn load_checked(path: &Path, ctx: &str) -> Result<Self> {
        let meta = std::fs::metadata(path).map_err(|e| {
            anyhow!("{ctx}: account.state_file '{}' cannot be accessed: {e}", path.display())
        })?;
        if !meta.is_file() {
            return Err(anyhow!(
                "{ctx}: account.state_file '{}' is not a regular file",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(anyhow!(
                    "{ctx}: account.state_file '{}' has insecure permissions {:04o} (expected 0600 or stricter)",
                    path.display(),
                    mode
                ));
            }
        }
        let raw = std::fs::read_to_string(path).map_err(|e| {
            anyhow!(
                "{ctx}: failed to read account.state_file '{}': {e}",
                path.display()
            )
        })?;
        let state: Self = serde_json::from_str(&raw).map_err(|e| {
            anyhow!(
                "{ctx}: invalid JSON in account.state_file '{}': {e}",
                path.display()
            )
        })?;
        if state.schema_version != 1 {
            return Err(anyhow!(
                "{ctx}: unsupported account.state_file schema_version {} (expected 1)",
                state.schema_version
            ));
        }
        Ok(state)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedWarpConfig {
    pub tag: String,
    pub mode: WarpMode,
    pub direct_outbound: Option<String>,
    pub dns_server: Option<String>,
    pub bootstrap_dns: Option<String>,
    pub happy_eyeballs_delay: Duration,
    pub udp_timeout: Duration,
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: Addr,
    pub endpoint_raw: String,
    pub local_addrs: Vec<(IpAddr, u8)>,
    pub reserved: [u8; 3],
    pub mtu: usize,
    pub keepalive: Option<u16>,
}

fn check_unknown_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    ctx: &str,
) -> Result<()> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
    }
    Ok(())
}

fn parse_reserved_opt(v: &Value, ctx: &str) -> Result<[u8; 3]> {
    match v.get("reserved") {
        None | Some(Value::Null) => Ok([0, 0, 0]),
        Some(Value::Array(arr)) => {
            if arr.len() != 3 {
                return Err(anyhow!(
                    "{ctx}.reserved must be a 3-element byte array, got length {}",
                    arr.len()
                ));
            }
            let mut out = [0u8; 3];
            for (i, item) in arr.iter().enumerate() {
                let n = item.as_u64().ok_or_else(|| {
                    anyhow!("{ctx}.reserved[{i}] must be an integer 0..=255, got {item}")
                })?;
                if n > 255 {
                    return Err(anyhow!("{ctx}.reserved[{i}] out of range 0..=255: {n}"));
                }
                out[i] = n as u8;
            }
            Ok(out)
        }
        Some(other) => Err(anyhow!("{ctx}.reserved must be an array, got {other}")),
    }
}

fn parse_duration_bounded(
    v: &Value,
    key: &str,
    ctx: &str,
    default: Duration,
    min: Duration,
    max: Duration,
) -> Result<Duration> {
    match s_strict(v, key, ctx)? {
        None => Ok(default),
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(anyhow!("{ctx}.{key}: duration must not be empty"));
            }
            let d = parse_go_duration(raw)
                .map_err(|e| anyhow!("{ctx}.{key}: {e}"))?;
            if d < min || d > max {
                return Err(anyhow!(
                    "{ctx}.{key}: duration '{raw}' out of allowed range ({min:?}..={max:?})"
                ));
            }
            Ok(d)
        }
    }
}

/// Parse a `bootstrap_dns` literal IP or `ip:port` / `[ipv6]:port`.
/// Returns `Some(SocketAddr)` if `s` is an IP literal (default port 53),
/// or `None` if `s` is a DNS server tag name (validated separately).
pub(crate) fn parse_bootstrap_ip_literal(s: &str) -> Result<Option<SocketAddr>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(Some(SocketAddr::new(ip, 53)));
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err(anyhow!("bootstrap_dns '{s}': port must not be 0"));
        }
        return Ok(Some(sa));
    }
    // Reject obvious malformed bracketed/port IP forms instead of treating them as tags.
    if trimmed.starts_with('[') || trimmed.contains(':') {
        return Err(anyhow!(
            "bootstrap_dns '{s}': invalid IP literal (expected IP, ip:port, [ipv6]:port, or dns server tag)"
        ));
    }
    Ok(None)
}

pub(crate) fn parse_warp_config(v: &Value, ctx: &str) -> Result<ParsedWarpConfig> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    check_unknown_keys(obj, WARP_TOP_KEYS, ctx)?;

    let tag = s_strict(v, "tag", ctx)?.unwrap_or("").to_string();

    let mode_str = s_strict(v, "mode", ctx)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{ctx}: missing required field 'mode'"))?;
    let mode = WarpMode::parse(mode_str).map_err(|e| anyhow!("{ctx}: {e}"))?;

    let transport = s_strict(v, "transport", ctx)?
        .filter(|s| !s.is_empty())
        .unwrap_or("wireguard");
    match transport {
        "wireguard" => {}
        "masque" => {
            return Err(anyhow!(
                "{ctx}: warp transport 'masque' is not supported in batch 1 (wireguard only)"
            ));
        }
        other => {
            return Err(anyhow!(
                "{ctx}: unsupported warp transport '{other}' (expected 'wireguard')"
            ));
        }
    }

    let raw_direct = s_strict(v, "direct_outbound", ctx)?;
    let direct_outbound = match mode {
        WarpMode::WarpDual => {
            if let Some(d) = raw_direct.filter(|s| !s.is_empty()) {
                return Err(anyhow!(
                    "{ctx}: direct_outbound '{d}' is forbidden in warp-dual mode"
                ));
            }
            None
        }
        WarpMode::Native4Warp6 | WarpMode::Warp4Native6 => Some(
            raw_direct
                .filter(|s| !s.is_empty())
                .unwrap_or("direct")
                .to_string(),
        ),
    };

    let dns_server = s_strict(v, "dns_server", ctx)?
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let bootstrap_dns = s_strict(v, "bootstrap_dns", ctx)?
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref bdns) = bootstrap_dns {
        // Validate IP literal syntax eagerly if it looks like an IP/socket.
        let _ = parse_bootstrap_ip_literal(bdns).map_err(|e| anyhow!("{ctx}: {e}"))?;
    }

    let happy_eyeballs_delay = parse_duration_bounded(
        v,
        "happy_eyeballs_delay",
        ctx,
        Duration::from_millis(250),
        Duration::from_millis(10),
        Duration::from_secs(5),
    )?;
    let udp_timeout = parse_duration_bounded(
        v,
        "udp_timeout",
        ctx,
        Duration::from_secs(300),
        Duration::from_secs(5),
        Duration::from_secs(3600),
    )?;

    let account_val = obj.get("account").filter(|x| !x.is_null());
    let wg_val = obj.get("wireguard").filter(|x| !x.is_null());
    match (account_val, wg_val) {
        (Some(_), Some(_)) => {
            return Err(anyhow!(
                "{ctx}: 'account' and 'wireguard' are mutually exclusive; specify exactly one"
            ));
        }
        (None, None) => {
            return Err(anyhow!(
                "{ctx}: must specify exactly one of 'account' or 'wireguard'"
            ));
        }
        _ => {}
    }

    let (
        private_key,
        peer_public_key,
        preshared_key,
        endpoint_raw,
        endpoint,
        raw_addrs,
        reserved,
        mtu,
        keepalive,
    ) = if let Some(acc) = account_val {
        let actx = format!("{ctx}.account");
        let aobj = acc
            .as_object()
            .ok_or_else(|| anyhow!("{actx} must be a JSON object"))?;
        check_unknown_keys(aobj, WARP_ACCOUNT_KEYS, &actx)?;

        let state_file = s_strict(acc, "state_file", &actx)?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("{actx}: missing required field 'state_file'"))?;
        let state = WarpAccountState::load_checked(Path::new(state_file), &actx)?;

        let private_key = b64_key(&state.private_key)
            .map_err(|e| anyhow!("{actx}.state_file private_key: {e}"))?;
        let peer_public_key = b64_key(&state.peer_public_key)
            .map_err(|e| anyhow!("{actx}.state_file peer_public_key: {e}"))?;

        let ep_override = s_strict(acc, "endpoint_override", &actx)?.filter(|s| !s.is_empty());
        let ep_str = ep_override.unwrap_or(state.endpoint.as_str()).to_string();
        let endpoint =
            parse_wg_endpoint(&ep_str).map_err(|e| anyhow!("{actx} endpoint '{ep_str}': {e}"))?;

        let mut raw_addrs = Vec::new();
        if let Some(ref v4) = state.addresses.v4 {
            if !v4.trim().is_empty() {
                let parsed = parse_cidr(v4).ok_or_else(|| {
                    anyhow!("{actx}.state_file addresses.v4 '{v4}' is not a valid CIDR")
                })?;
                if !parsed.0.is_ipv4() {
                    return Err(anyhow!(
                        "{actx}.state_file addresses.v4 '{v4}' must be an IPv4 CIDR"
                    ));
                }
                raw_addrs.push(parsed);
            }
        }
        if let Some(ref v6) = state.addresses.v6 {
            if !v6.trim().is_empty() {
                let parsed = parse_cidr(v6).ok_or_else(|| {
                    anyhow!("{actx}.state_file addresses.v6 '{v6}' is not a valid CIDR")
                })?;
                if !parsed.0.is_ipv6() {
                    return Err(anyhow!(
                        "{actx}.state_file addresses.v6 '{v6}' must be an IPv6 CIDR"
                    ));
                }
                raw_addrs.push(parsed);
            }
        }

        let mtu = u_strict_range(acc, "mtu", &actx, 576, 65535)?.unwrap_or(1280) as usize;
        let keepalive = u16_strict(acc, "persistent_keepalive_interval", &actx)?
            .unwrap_or(25);
        let keepalive = if keepalive == 0 { None } else { Some(keepalive) };

        (
            private_key,
            peer_public_key,
            None,
            ep_str,
            endpoint,
            raw_addrs,
            state.reserved,
            mtu,
            keepalive,
        )
    } else {
        let wg = wg_val.expect("checked above");
        let wctx = format!("{ctx}.wireguard");
        let wobj = wg
            .as_object()
            .ok_or_else(|| anyhow!("{wctx} must be a JSON object"))?;
        check_unknown_keys(wobj, WARP_WIREGUARD_KEYS, &wctx)?;

        let priv_s = s_strict(wg, "private_key", &wctx)?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("{wctx}: missing required field 'private_key'"))?;
        let private_key =
            b64_key(priv_s).map_err(|e| anyhow!("{wctx}.private_key: {e}"))?;

        let pub_s = s_strict(wg, "peer_public_key", &wctx)?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("{wctx}: missing required field 'peer_public_key'"))?;
        let peer_public_key =
            b64_key(pub_s).map_err(|e| anyhow!("{wctx}.peer_public_key: {e}"))?;

        let ep_str = s_strict(wg, "endpoint", &wctx)?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("{wctx}: missing required field 'endpoint'"))?
            .to_string();
        let endpoint =
            parse_wg_endpoint(&ep_str).map_err(|e| anyhow!("{wctx}.endpoint: {e}"))?;

        let addr_arr = arr_strict(wg, "address", &wctx)?;
        if addr_arr.is_empty() {
            return Err(anyhow!(
                "{wctx}: missing or empty required field 'address'"
            ));
        }
        let mut raw_addrs = Vec::with_capacity(addr_arr.len());
        for (i, item) in addr_arr.iter().enumerate() {
            let s = item
                .as_str()
                .ok_or_else(|| anyhow!("{wctx}.address[{i}] must be a string, got {item}"))?;
            let parsed = parse_cidr(s)
                .ok_or_else(|| anyhow!("{wctx}.address[{i}] '{s}' is not a valid CIDR"))?;
            raw_addrs.push(parsed);
        }

        let reserved = parse_reserved_opt(wg, &wctx)?;
        let preshared_key = match s_strict(wg, "pre_shared_key", &wctx)?.filter(|s| !s.is_empty()) {
            Some(psk) => Some(b64_key(psk).map_err(|e| anyhow!("{wctx}.pre_shared_key: {e}"))?),
            None => None,
        };
        let mtu = u_strict_range(wg, "mtu", &wctx, 576, 65535)?.unwrap_or(1280) as usize;
        let keepalive = u16_strict(wg, "persistent_keepalive_interval", &wctx)?
            .unwrap_or(25);
        let keepalive = if keepalive == 0 { None } else { Some(keepalive) };

        (
            private_key,
            peer_public_key,
            preshared_key,
            ep_str,
            endpoint,
            raw_addrs,
            reserved,
            mtu,
            keepalive,
        )
    };

    // Enforce address family completeness per mode (loud fail).
    let has_v4 = raw_addrs.iter().any(|(ip, _)| ip.is_ipv4());
    let has_v6 = raw_addrs.iter().any(|(ip, _)| ip.is_ipv6());
    if mode.needs_v4_tunnel() && !has_v4 {
        return Err(anyhow!(
            "{ctx}: mode '{}' requires at least one IPv4 CIDR address",
            mode.as_str()
        ));
    }
    if mode.needs_v6_tunnel() && !has_v6 {
        return Err(anyhow!(
            "{ctx}: mode '{}' requires at least one IPv6 CIDR address",
            mode.as_str()
        ));
    }

    // Filter local_addrs to the family/families carried by the WG tunnel (defense in depth).
    let local_addrs: Vec<(IpAddr, u8)> = raw_addrs
        .into_iter()
        .filter(|(ip, _)| {
            (ip.is_ipv4() && mode.needs_v4_tunnel()) || (ip.is_ipv6() && mode.needs_v6_tunnel())
        })
        .collect();

    Ok(ParsedWarpConfig {
        tag,
        mode,
        direct_outbound,
        dns_server,
        bootstrap_dns,
        happy_eyeballs_delay,
        udp_timeout,
        private_key,
        peer_public_key,
        preshared_key,
        endpoint,
        endpoint_raw,
        local_addrs,
        reserved,
        mtu,
        keepalive,
    })
}

/// Entry point for `validate_config` to validate a `type: "warp"` outbound's schema & semantics.
pub(crate) fn validate_warp_outbound(v: &Value, ctx: &str) -> Result<()> {
    parse_warp_config(v, ctx).map(|_| ())
}

/// Return outbound dependencies required before building a `warp` outbound.
pub(crate) fn warp_outbound_deps(v: &Value) -> Result<Vec<String>> {
    let mode_str = s_strict(v, "mode", "warp outbound")?;
    let Some(ms) = mode_str.filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let Ok(mode) = WarpMode::parse(ms) else {
        return Ok(Vec::new());
    };
    if !mode.uses_direct() {
        return Ok(Vec::new());
    }
    let direct_tag = s_strict(v, "direct_outbound", "warp outbound")?
        .filter(|s| !s.is_empty())
        .unwrap_or("direct");
    Ok(vec![direct_tag.to_string()])
}

/// Cross-reference validation called from `validate_config`:
/// - `warp.direct_outbound` must reference an existing `type: "direct"` outbound
/// - `warp.dns_server` (if set) must exist in `dns.servers[]`, and must NOT be `local` in `warp-dual`
/// - `warp.bootstrap_dns` (if set and not an IP literal) must exist in `dns.servers[]`
///   and must NOT detour back to this `warp` outbound
/// - `dns.servers[].detour` targets must exist in `outbounds`/`endpoints`
pub(crate) fn validate_warp_and_dns_cross_refs(
    cfg: &Value,
    outbound_kinds: &HashMap<String, String>,
    outbound_tags: &HashSet<String>,
) -> Result<()> {
    // Collect DNS server metadata: tag -> (kind, detour, server_host)
    let mut dns_servers: HashMap<String, (String, Option<String>, Option<String>)> = HashMap::new();
    if let Some(servers) = cfg
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(|s| s.as_array())
    {
        for (idx, sv) in servers.iter().enumerate() {
            let Some(obj) = sv.as_object() else {
                continue;
            };
            let tag = obj
                .get("tag")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let kind = obj
                .get("type")
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_else(|| {
                    let addr = obj.get("address").and_then(|x| x.as_str()).unwrap_or("");
                    if addr.eq_ignore_ascii_case("local") {
                        "local".into()
                    } else if addr.eq_ignore_ascii_case("fakeip") {
                        "fakeip".into()
                    } else if addr.starts_with("https://") {
                        "https".into()
                    } else if addr.starts_with("tls://") {
                        "tls".into()
                    } else if addr.starts_with("tcp://") {
                        "tcp".into()
                    } else if addr.starts_with("quic://") {
                        "quic".into()
                    } else if addr.starts_with("h3://") {
                        "h3".into()
                    } else {
                        "udp".into()
                    }
                });
            let detour = obj
                .get("detour")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let server_host = obj
                .get("server")
                .and_then(|x| x.as_str())
                .map(str::to_string);

            if let Some(ref det) = detour {
                let exists = if outbound_tags.is_empty() {
                    det == "direct"
                } else {
                    outbound_tags.contains(det)
                };
                if !exists {
                    return Err(anyhow!(
                        "dns.servers[{idx}] '{tag}': detour outbound not found: '{det}'"
                    ));
                }
            }
            if !tag.is_empty() {
                dns_servers.insert(tag, (kind, detour, server_host));
            }
        }
    }

    // Validate warp outbounds cross references.
    if let Some(outbounds) = cfg.get("outbounds").and_then(|x| x.as_array()) {
        for item in outbounds {
            if item.get("type").and_then(|x| x.as_str()) != Some("warp") {
                continue;
            }
            let tag = item.get("tag").and_then(|x| x.as_str()).unwrap_or("");
            let ctx = format!("outbound '{tag}' (warp)");
            let parsed = parse_warp_config(item, &ctx)?;

            if let Some(ref dtag) = parsed.direct_outbound {
                match outbound_kinds.get(dtag) {
                    Some(k) if k == "direct" => {}
                    Some(other) => {
                        return Err(anyhow!(
                            "{ctx}: direct_outbound '{dtag}' must have type 'direct', got '{other}'"
                        ));
                    }
                    None => {
                        return Err(anyhow!(
                            "{ctx}: direct_outbound '{dtag}' not found in outbounds"
                        ));
                    }
                }
            }

            if let Some(ref dns_tag) = parsed.dns_server {
                match dns_servers.get(dns_tag) {
                    Some((kind, detour, host)) => {
                        if parsed.mode == WarpMode::WarpDual && kind == "local" {
                            return Err(anyhow!(
                                "{ctx}: dns_server '{dns_tag}' cannot be type 'local' in warp-dual mode (plaintext system DNS leak risk)"
                            ));
                        }
                        // If a DNS server detours back into this same warp outbound, its server
                        // address must be an IP literal to avoid recursive DNS resolution.
                        if detour.as_deref() == Some(tag) {
                            if let Some(h) = host {
                                if h.parse::<IpAddr>().is_err() {
                                    return Err(anyhow!(
                                        "{ctx}: dns_server '{dns_tag}' detours via '{tag}' and must use an IP literal server address (got '{h}')"
                                    ));
                                }
                            }
                        }
                    }
                    None => {
                        return Err(anyhow!(
                            "{ctx}: dns_server '{dns_tag}' not found in dns.servers"
                        ));
                    }
                }
            }

            if let Some(ref bdns) = parsed.bootstrap_dns {
                if parse_bootstrap_ip_literal(bdns)?.is_none() {
                    match dns_servers.get(bdns) {
                        Some((_kind, detour, _host)) => {
                            if detour.as_deref() == Some(tag) {
                                return Err(anyhow!(
                                    "{ctx}: bootstrap_dns '{bdns}' cannot detour back to warp outbound '{tag}'"
                                ));
                            }
                        }
                        None => {
                            return Err(anyhow!(
                                "{ctx}: bootstrap_dns '{bdns}' is neither a valid IP literal nor an existing dns.servers tag"
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

// ============================================================================
// WarpOutbound (compilation expansion to real WgOutbound + family policy)
// ============================================================================

pub struct WarpOutbound {
    tag: String,
    mode: WarpMode,
    direct_tag: Option<String>,
    direct_ob: Option<OutboundRef>,
    /// Underlying tunnel outbound (always a real `WgOutbound` in production; trait object
    /// allows deterministic unit testing of family routing and fail-closed semantics).
    wg_ob: OutboundRef,
    inner_wg: Option<Arc<WgOutbound>>,
    wg_tag: String,
    endpoint_raw: String,
    allowed_ips_summary: String,
    local_summary: String,
    dns_server: Option<String>,
    bootstrap_dns: Option<String>,
    happy_eyeballs_delay: Duration,
    dns: Mutex<Option<Arc<crate::dns::DnsClient>>>,
}

impl WarpOutbound {
    pub fn from_config(v: &Value, reg: &Registry) -> Result<Self> {
        let tag = s_strict(v, "tag", "warp outbound")?
            .unwrap_or("")
            .to_string();
        let ctx = if tag.is_empty() {
            "warp outbound".to_string()
        } else {
            format!("outbound '{tag}' (warp)")
        };
        let cfg = parse_warp_config(v, &ctx)?;

        let direct_ob = if let Some(ref dtag) = cfg.direct_outbound {
            let ob = reg.get(dtag).map_err(|_| {
                anyhow!("{ctx}: direct_outbound '{dtag}' not found")
            })?;
            if ob.kind() != "direct" {
                return Err(anyhow!(
                    "{ctx}: direct_outbound '{dtag}' must have type 'direct', got '{}'",
                    ob.kind()
                ));
            }
            Some(ob)
        } else {
            None
        };

        let wg_tag = format!("{tag}#wg");
        let allowed_ips: Vec<(IpAddr, u8)> = match cfg.mode {
            WarpMode::Native4Warp6 => vec![(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)],
            WarpMode::Warp4Native6 => vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)],
            WarpMode::WarpDual => vec![
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            ],
        };
        let allowed_ips_summary = allowed_ips
            .iter()
            .map(|(ip, pfx)| format!("{ip}/{pfx}"))
            .collect::<Vec<_>>()
            .join(",");
        let local_summary = cfg
            .local_addrs
            .iter()
            .map(|(ip, pfx)| format!("{ip}/{pfx}"))
            .collect::<Vec<_>>()
            .join(",");

        let peer = WgPeer {
            public_key: cfg.peer_public_key,
            endpoint: Some(cfg.endpoint.clone()),
            allowed_ips,
            preshared_key: cfg.preshared_key,
            keepalive: cfg.keepalive,
            reserved: cfg.reserved,
        };
        let local_ips: Vec<IpAddr> = cfg.local_addrs.iter().map(|(ip, _)| *ip).collect();
        let inner_wg = WgOutbound::from_parts(
            wg_tag.clone(),
            cfg.private_key,
            vec![peer],
            local_ips,
            cfg.mtu,
            0,
            cfg.udp_timeout,
            true,
        );
        let wg_ob: OutboundRef = inner_wg.clone();

        Ok(Self {
            tag,
            mode: cfg.mode,
            direct_tag: cfg.direct_outbound,
            direct_ob,
            wg_ob,
            inner_wg: Some(inner_wg),
            wg_tag,
            endpoint_raw: cfg.endpoint_raw,
            allowed_ips_summary,
            local_summary,
            dns_server: cfg.dns_server,
            bootstrap_dns: cfg.bootstrap_dns,
            happy_eyeballs_delay: cfg.happy_eyeballs_delay,
            dns: Mutex::new(None),
        })
    }

    pub fn expansion_summary(&self) -> String {
        let (v4_target, v6_target) = match self.mode {
            WarpMode::Native4Warp6 => (
                self.direct_tag.as_deref().unwrap_or("direct"),
                self.wg_tag.as_str(),
            ),
            WarpMode::Warp4Native6 => (
                self.wg_tag.as_str(),
                self.direct_tag.as_deref().unwrap_or("direct"),
            ),
            WarpMode::WarpDual => (self.wg_tag.as_str(), self.wg_tag.as_str()),
        };
        format!(
            "outbound {} (warp: mode={} transport=wireguard v4={} v6={} endpoint={} allowed_ips={} local={})",
            self.tag,
            self.mode.as_str(),
            v4_target,
            v6_target,
            self.endpoint_raw,
            self.allowed_ips_summary,
            self.local_summary
        )
    }

    /// Immutable per-family target outbound and `FamilyBound` constraint.
    fn policy_for_family(&self, family: IpFamily) -> Result<(OutboundRef, EgressConstraint)> {
        let direct_entry = || -> Result<(OutboundRef, EgressConstraint)> {
            let ob = self.direct_ob.clone().ok_or_else(|| {
                anyhow!(
                    "warp outbound '{}': direct egress forbidden in mode '{}'",
                    self.tag,
                    self.mode.as_str()
                )
            })?;
            let dtag = self.direct_tag.clone().unwrap_or_else(|| "direct".into());
            Ok((
                ob,
                EgressConstraint::FamilyBound {
                    family,
                    target: Box::new(EgressConstraint::DirectOnly { tag: dtag }),
                },
            ))
        };
        let tunnel_entry = || -> (OutboundRef, EgressConstraint) {
            (
                self.wg_ob.clone(),
                EgressConstraint::FamilyBound {
                    family,
                    target: Box::new(EgressConstraint::TunnelOnly {
                        tag: self.wg_tag.clone(),
                    }),
                },
            )
        };
        match (self.mode, family) {
            (WarpMode::Native4Warp6, IpFamily::V4) => direct_entry(),
            (WarpMode::Native4Warp6, IpFamily::V6) => Ok(tunnel_entry()),
            (WarpMode::Warp4Native6, IpFamily::V4) => Ok(tunnel_entry()),
            (WarpMode::Warp4Native6, IpFamily::V6) => direct_entry(),
            (WarpMode::WarpDual, IpFamily::V4) => Ok(tunnel_entry()),
            (WarpMode::WarpDual, IpFamily::V6) => Ok(tunnel_entry()),
        }
    }

    fn check_incoming_constraint(&self, ctx: &DialContext) -> Result<Option<IpFamily>> {
        // DirectOnly forbids entering a warp outbound.
        // TunnelOnly(other) forbids entering a different warp outbound.
        ctx.constraint.check_tunnel(&self.tag)?;
        Ok(ctx.constraint.required_family())
    }

    async fn resolve_candidates(
        &self,
        host: &str,
        forced_family: Option<IpFamily>,
        ctx: &DialContext,
    ) -> Result<(Vec<IpAddr>, Vec<IpAddr>, IpFamily)> {
        let strat = match forced_family {
            Some(IpFamily::V4) => "ipv4_only",
            Some(IpFamily::V6) => "ipv6_only",
            None => "",
        };
        let dns_opt = self.dns.lock().unwrap().clone();
        let dns_ctx = DialContext {
            constraint: match self.mode {
                WarpMode::WarpDual => EgressConstraint::TunnelOnly {
                    tag: self.wg_tag.clone(),
                },
                _ => EgressConstraint::TunnelOnly {
                    tag: self.tag.clone(),
                },
            },
            inbound_tag: ctx.inbound_tag.clone(),
            original_domain: Some(host.to_string()),
            is_bootstrap: false,
        };
        let ips = if let Some(dns) = dns_opt {
            dns.lookup_with_constraint(host, self.dns_server.as_deref(), strat, &dns_ctx)
                .await?
        } else {
            return Err(anyhow!(
                "warp outbound '{}': no DNS client attached to resolve '{host}' (fail-closed)",
                self.tag
            ));
        };

        let mut v4_list = Vec::new();
        let mut v6_list = Vec::new();
        let mut preferred: Option<IpFamily> = None;
        for ip in ips {
            if let Some(req) = forced_family {
                if IpFamily::of(ip) != req {
                    continue;
                }
            }
            if preferred.is_none() {
                preferred = Some(IpFamily::of(ip));
            }
            match ip {
                IpAddr::V4(_) if !v4_list.contains(&ip) => v4_list.push(ip),
                IpAddr::V6(_) if !v6_list.contains(&ip) => v6_list.push(ip),
                _ => {}
            }
        }
        if v4_list.is_empty() && v6_list.is_empty() {
            return Err(anyhow!(
                "warp outbound '{}': resolve returned no candidates for '{host}'",
                self.tag
            ));
        }
        let pref = preferred.unwrap_or(IpFamily::V6);
        Ok((v4_list, v6_list, pref))
    }

    async fn dial_tcp_family_list(
        &self,
        family: IpFamily,
        ips: &[IpAddr],
        port: u16,
        parent_ctx: &DialContext,
        host_hint: Option<&str>,
    ) -> Result<BoxStream> {
        let (ob, fam_constraint) = self.policy_for_family(family)?;
        let child_ctx = DialContext {
            constraint: fam_constraint,
            inbound_tag: parent_ctx.inbound_tag.clone(),
            original_domain: host_hint
                .map(str::to_string)
                .or_else(|| parent_ctx.original_domain.clone()),
            is_bootstrap: false,
        };
        let mut last_err = None;
        for &ip in ips {
            child_ctx.constraint.check_ip(ip)?;
            let target = Addr::Socket(SocketAddr::new(ip, port));
            match ob.dial_tcp_ctx(&target, &child_ctx).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow!(
                "warp outbound '{}': all {} candidates failed",
                self.tag,
                family.as_str()
            )
        }))
    }

    #[allow(dead_code)]
    pub(crate) fn inner_wg(&self) -> Option<&Arc<WgOutbound>> {
        self.inner_wg.as_ref()
    }

    #[allow(dead_code)]
    pub(crate) fn bootstrap_dns_raw(&self) -> Option<&str> {
        self.bootstrap_dns.as_deref()
    }
}

struct WarpUdpSession {
    tag: String,
    v4_policy: Option<(OutboundRef, EgressConstraint)>,
    v6_policy: Option<(OutboundRef, EgressConstraint)>,
    forced_family: Option<IpFamily>,
    inbound_tag: Option<String>,
    v4_sess: tokio::sync::Mutex<Option<Arc<dyn UdpSession>>>,
    v6_sess: tokio::sync::Mutex<Option<Arc<dyn UdpSession>>>,
    dns: Option<Arc<crate::dns::DnsClient>>,
    dns_server: Option<String>,
    mode: WarpMode,
    wg_tag: String,
    notify_ready: tokio::sync::Notify,
}

impl WarpUdpSession {
    async fn resolve_target_socket(&self, dest: &Addr) -> Result<SocketAddr> {
        match dest {
            Addr::Socket(sa) => {
                if let Some(req) = self.forced_family {
                    if IpFamily::of(sa.ip()) != req {
                        return Err(anyhow!(
                            "warp udp '{}': family mismatch for {sa} (required {})",
                            self.tag,
                            req.as_str()
                        ));
                    }
                }
                Ok(*sa)
            }
            Addr::Domain(host, port) => {
                let dns = self.dns.as_ref().ok_or_else(|| {
                    anyhow!(
                        "warp udp '{}': no DNS client attached to resolve '{host}'",
                        self.tag
                    )
                })?;
                let strat = match self.forced_family {
                    Some(IpFamily::V4) => "ipv4_only",
                    Some(IpFamily::V6) => "ipv6_only",
                    None => "",
                };
                let dns_ctx = DialContext {
                    constraint: match self.mode {
                        WarpMode::WarpDual => EgressConstraint::TunnelOnly {
                            tag: self.wg_tag.clone(),
                        },
                        _ => EgressConstraint::TunnelOnly {
                            tag: self.tag.clone(),
                        },
                    },
                    inbound_tag: self.inbound_tag.clone(),
                    original_domain: Some(host.clone()),
                    is_bootstrap: false,
                };
                let ips = dns
                    .lookup_with_constraint(host, self.dns_server.as_deref(), strat, &dns_ctx)
                    .await?;
                let ip = ips
                    .into_iter()
                    .find(|ip| {
                        self.forced_family
                            .map_or(true, |req| IpFamily::of(*ip) == req)
                    })
                    .ok_or_else(|| {
                        anyhow!(
                            "warp udp '{}': no candidate IP matching constraint for '{host}'",
                            self.tag
                        )
                    })?;
                Ok(SocketAddr::new(ip, *port))
            }
        }
    }

    async fn get_or_init_family(&self, sa: SocketAddr) -> Result<Arc<dyn UdpSession>> {
        let fam = IpFamily::of(sa.ip());
        let (slot, policy) = match fam {
            IpFamily::V4 => (&self.v4_sess, &self.v4_policy),
            IpFamily::V6 => (&self.v6_sess, &self.v6_policy),
        };
        let mut guard = slot.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let (ob, constraint) = policy.as_ref().ok_or_else(|| {
            anyhow!(
                "warp udp '{}': family {} is not available",
                self.tag,
                fam.as_str()
            )
        })?;
        constraint.check_ip(sa.ip())?;
        let child_ctx = DialContext {
            constraint: constraint.clone(),
            inbound_tag: self.inbound_tag.clone(),
            original_domain: None,
            is_bootstrap: false,
        };
        let sess: Arc<dyn UdpSession> =
            Arc::from(ob.dial_udp_ctx(&Addr::Socket(sa), &child_ctx).await?);
        *guard = Some(sess.clone());
        self.notify_ready.notify_waiters();
        Ok(sess)
    }
}

#[async_trait]
impl UdpSession for WarpUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let sa = self.resolve_target_socket(dest).await?;
        let sess = self.get_or_init_family(sa).await?;
        // Fail-closed: if the family-bound session errors, return Err immediately (no fallback).
        sess.send(&Addr::Socket(sa), data).await
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        loop {
            let s4 = self.v4_sess.lock().await.clone();
            let s6 = self.v6_sess.lock().await.clone();
            match (s4, s6) {
                (Some(a), Some(b)) => {
                    return tokio::select! {
                        r = a.recv() => r,
                        r = b.recv() => r,
                    };
                }
                (Some(a), None) => {
                    return tokio::select! {
                        r = a.recv() => r,
                        _ = self.notify_ready.notified() => continue,
                    };
                }
                (None, Some(b)) => {
                    return tokio::select! {
                        r = b.recv() => r,
                        _ = self.notify_ready.notified() => continue,
                    };
                }
                (None, None) => {
                    self.notify_ready.notified().await;
                }
            }
        }
    }
}

#[async_trait]
impl Outbound for WarpOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "warp"
    }
    fn check_summary(&self) -> Option<String> {
        Some(self.expansion_summary())
    }
    fn attach_router(&self, router: Arc<crate::route::Router>) {
        self.wg_ob.attach_router(router);
    }
    fn attach_dns(&self, dns: Arc<crate::dns::DnsClient>) {
        *self.dns.lock().unwrap() = Some(dns);
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        self.dial_tcp_ctx(dest, &DialContext::default()).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        let forced_family = self.check_incoming_constraint(ctx)?;
        match dest {
            Addr::Socket(sa) => {
                ctx.constraint.check_ip(sa.ip())?;
                let fam = IpFamily::of(sa.ip());
                let (ob, fam_constraint) = self.policy_for_family(fam)?;
                let child_ctx = DialContext {
                    constraint: fam_constraint,
                    inbound_tag: ctx.inbound_tag.clone(),
                    original_domain: ctx.original_domain.clone(),
                    is_bootstrap: false,
                };
                // Fail-closed: error propagates directly, never falls back to another family or direct.
                ob.dial_tcp_ctx(&Addr::Socket(*sa), &child_ctx).await
            }
            Addr::Domain(host, port) => {
                let (v4_list, v6_list, preferred) =
                    self.resolve_candidates(host, forced_family, ctx).await?;
                match (v4_list.is_empty(), v6_list.is_empty()) {
                    (false, true) => {
                        self.dial_tcp_family_list(IpFamily::V4, &v4_list, *port, ctx, Some(host))
                            .await
                    }
                    (true, false) => {
                        self.dial_tcp_family_list(IpFamily::V6, &v6_list, *port, ctx, Some(host))
                            .await
                    }
                    (false, false) => {
                        // Happy Eyeballs staggered race: each branch strictly carries its own
                        // immutable FamilyBound DialContext; loser is dropped on win; if both
                        // fail, return combined error (zero cross-egress fallback).
                        let (primary_fam, primary_ips, secondary_fam, secondary_ips) =
                            if preferred == IpFamily::V6 {
                                (IpFamily::V6, v6_list, IpFamily::V4, v4_list)
                            } else {
                                (IpFamily::V4, v4_list, IpFamily::V6, v6_list)
                            };
                        let delay = self.happy_eyeballs_delay;
                        let primary_fut = self.dial_tcp_family_list(
                            primary_fam,
                            &primary_ips,
                            *port,
                            ctx,
                            Some(host),
                        );
                        tokio::pin!(primary_fut);

                        // Give primary a head start of `happy_eyeballs_delay`.
                        match tokio::time::timeout(delay, &mut primary_fut).await {
                            Ok(Ok(stream)) => return Ok(stream),
                            Ok(Err(primary_err)) => {
                                // Primary already failed; immediately attempt secondary under its own FamilyBound constraint.
                                match self
                                    .dial_tcp_family_list(
                                        secondary_fam,
                                        &secondary_ips,
                                        *port,
                                        ctx,
                                        Some(host),
                                    )
                                    .await
                                {
                                    Ok(stream) => return Ok(stream),
                                    Err(secondary_err) => {
                                        return Err(anyhow!(
                                            "warp outbound '{}' happy eyeballs failed for {host}:{port}: {}={primary_err}; {}={secondary_err}",
                                            self.tag,
                                            primary_fam.as_str(),
                                            secondary_fam.as_str()
                                        ));
                                    }
                                }
                            }
                            Err(_) => {
                                // Head start elapsed; race remaining primary against secondary.
                                let secondary_fut = self.dial_tcp_family_list(
                                    secondary_fam,
                                    &secondary_ips,
                                    *port,
                                    ctx,
                                    Some(host),
                                );
                                tokio::pin!(secondary_fut);
                                tokio::select! {
                                    p_res = &mut primary_fut => match p_res {
                                        Ok(s) => Ok(s),
                                        Err(pe) => match secondary_fut.await {
                                            Ok(s) => Ok(s),
                                            Err(se) => Err(anyhow!(
                                                "warp outbound '{}' happy eyeballs failed for {host}:{port}: {}={pe}; {}={se}",
                                                self.tag,
                                                primary_fam.as_str(),
                                                secondary_fam.as_str()
                                            )),
                                        },
                                    },
                                    s_res = &mut secondary_fut => match s_res {
                                        Ok(s) => Ok(s),
                                        Err(se) => match primary_fut.await {
                                            Ok(s) => Ok(s),
                                            Err(pe) => Err(anyhow!(
                                                "warp outbound '{}' happy eyeballs failed for {host}:{port}: {}={pe}; {}={se}",
                                                self.tag,
                                                primary_fam.as_str(),
                                                secondary_fam.as_str()
                                            )),
                                        },
                                    },
                                }
                            }
                        }
                    }
                    (true, true) => {
                        bail!(
                            "warp outbound '{}': resolve returned no candidates for {host}",
                            self.tag
                        )
                    }
                }
            }
        }
    }

    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        self.dial_udp_ctx(dest, &DialContext::default()).await
    }

    async fn dial_udp_ctx(
        &self,
        dest: &Addr,
        ctx: &DialContext,
    ) -> Result<Box<dyn UdpSession>> {
        let forced_family = self.check_incoming_constraint(ctx)?;
        let v4_policy = self.policy_for_family(IpFamily::V4).ok();
        let v6_policy = self.policy_for_family(IpFamily::V6).ok();
        let sess = WarpUdpSession {
            tag: self.tag.clone(),
            v4_policy,
            v6_policy,
            forced_family,
            inbound_tag: ctx.inbound_tag.clone(),
            v4_sess: tokio::sync::Mutex::new(None),
            v6_sess: tokio::sync::Mutex::new(None),
            dns: self.dns.lock().unwrap().clone(),
            dns_server: self.dns_server.clone(),
            mode: self.mode,
            wg_tag: self.wg_tag.clone(),
            notify_ready: tokio::sync::Notify::new(),
        };
        // Eagerly resolve & initialize the target family session so handshake/tunnel failures
        // fail immediately at dial time (fail-closed).
        let sa = sess.resolve_target_socket(dest).await?;
        let _ = sess.get_or_init_family(sa).await?;
        Ok(Box::new(sess))
    }
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if s_strict(v, "type", "outbound")?.unwrap_or("") != "warp" {
        return Ok(None);
    }
    let ob = WarpOutbound::from_config(v, reg)?;
    Ok(Some(Arc::new(ob)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn dummy_key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn base_warp_wg_cfg(mode: &str, addrs: Vec<&str>) -> Value {
        let mut outbounds = vec![json!({
            "type": "warp",
            "tag": "warp-out",
            "mode": mode,
            "transport": "wireguard",
            "wireguard": {
                "private_key": dummy_key(1),
                "peer_public_key": dummy_key(2),
                "endpoint": "162.159.192.1:2408",
                "address": addrs,
                "reserved": [1, 2, 3]
            }
        })];
        if mode != "warp-dual" {
            outbounds.insert(0, json!({"type": "direct", "tag": "direct"}));
        }
        json!({ "outbounds": outbounds })
    }

    #[test]
    fn l0_warp_schema_loud_fail_and_check_expansion() {
        // 1. Valid configs pass check and print expansion summary.
        for (mode, addrs, expect_v4, expect_v6) in [
            (
                "native4-warp6",
                vec!["2606:4700:110::1/128"],
                "v4=direct",
                "v6=warp-out#wg",
            ),
            (
                "warp4-native6",
                vec!["172.16.0.2/32"],
                "v4=warp-out#wg",
                "v6=direct",
            ),
            (
                "warp-dual",
                vec!["172.16.0.2/32", "2606:4700:110::1/128"],
                "v4=warp-out#wg",
                "v6=warp-out#wg",
            ),
        ] {
            let cfg = base_warp_wg_cfg(mode, addrs);
            let lines = crate::engine::check(&cfg)
                .unwrap_or_else(|e| panic!("expected valid {mode} config: {e}"));
            let joined = lines.join("\n");
            assert!(
                joined.contains(&format!("mode={mode}"))
                    && joined.contains(expect_v4)
                    && joined.contains(expect_v6),
                "unexpected check summary for {mode}: {joined}"
            );
        }

        // 2. Missing mode -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0].as_object_mut().unwrap().remove("mode");
        assert!(crate::engine::check(&bad).is_err());

        // 3. Invalid mode -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0]["mode"] = json!("auto");
        assert!(crate::engine::check(&bad).is_err());

        // 4. transport = "masque" -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0]["transport"] = json!("masque");
        let err = crate::engine::check(&bad).unwrap_err().to_string();
        assert!(err.contains("masque"), "{err}");

        // 5. Unknown field allow_cross_family_fallback -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0]["allow_cross_family_fallback"] = json!(true);
        let err = crate::engine::check(&bad).unwrap_err().to_string();
        assert!(err.contains("allow_cross_family_fallback"), "{err}");

        // 6. Both account and wireguard -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0]["account"] = json!({"state_file": "/nonexistent"});
        assert!(crate::engine::check(&bad).is_err());

        // 7. Neither account nor wireguard -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("wireguard");
        assert!(crate::engine::check(&bad).is_err());

        // 8. Missing address family for each mode -> loud fail
        assert!(crate::engine::check(&base_warp_wg_cfg(
            "native4-warp6",
            vec!["172.16.0.2/32"]
        ))
        .is_err());
        assert!(crate::engine::check(&base_warp_wg_cfg(
            "warp4-native6",
            vec!["2606:4700:110::1/128"]
        ))
        .is_err());
        assert!(crate::engine::check(&base_warp_wg_cfg(
            "warp-dual",
            vec!["172.16.0.2/32"]
        ))
        .is_err());
        assert!(crate::engine::check(&base_warp_wg_cfg(
            "warp-dual",
            vec!["2606:4700:110::1/128"]
        ))
        .is_err());

        // 9. warp-dual with direct_outbound -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0]["direct_outbound"] = json!("direct");
        assert!(crate::engine::check(&bad).is_err());

        // 10. endpoint with :0 -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["outbounds"][0]["wireguard"]["endpoint"] = json!("engage.cloudflareclient.com:0");
        assert!(crate::engine::check(&bad).is_err());

        // 11. warp-dual referencing local dns_server -> loud fail
        let mut bad = base_warp_wg_cfg("warp-dual", vec!["172.16.0.2/32", "2606:4700:110::1/128"]);
        bad["dns"] = json!({"servers": [{"type": "local", "tag": "sys"}]});
        bad["outbounds"][0]["dns_server"] = json!("sys");
        assert!(crate::engine::check(&bad).is_err());

        // 12. warp in endpoints[] -> loud fail
        let ep_bad = json!({
            "endpoints": [{
                "type": "warp",
                "tag": "w",
                "mode": "warp-dual",
                "wireguard": {
                    "private_key": dummy_key(1),
                    "peer_public_key": dummy_key(2),
                    "endpoint": "162.159.192.1:2408",
                    "address": ["172.16.0.2/32", "2606:4700:110::1/128"]
                }
            }]
        });
        assert!(crate::engine::check(&ep_bad).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn l0_state_file_permissions_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("warp-perm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("warp-account.json");
        let state = json!({
            "schema_version": 1,
            "api_version": "v0a2158",
            "registered_at": "2026-12-30T00:00:00Z",
            "device_id": "dev1",
            "access_token": "tok1",
            "client_id": "AQID",
            "private_key": dummy_key(1),
            "public_key": dummy_key(3),
            "peer_public_key": dummy_key(2),
            "endpoint": "162.159.192.1:2408",
            "addresses": {"v4": "172.16.0.2/32", "v6": "2606:4700:110::1/128"},
            "reserved": [1, 2, 3]
        });
        std::fs::write(&file, serde_json::to_string_pretty(&state).unwrap()).unwrap();
        let cfg = json!({
            "outbounds": [{
                "type": "warp",
                "tag": "warp-out",
                "mode": "warp-dual",
                "account": { "state_file": file.to_string_lossy() }
            }]
        });

        // 0644 -> loud fail
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = crate::engine::check(&cfg).unwrap_err().to_string();
        assert!(err.contains("0600"), "{err}");

        // 0600 -> pass
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(crate::engine::check(&cfg).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct MockOutbound {
        tag: String,
        kind: String,
        fail: bool,
        delay: Duration,
        tcp_calls: AtomicUsize,
        udp_calls: AtomicUsize,
        last_constraint: Mutex<Option<EgressConstraint>>,
        last_dest: Mutex<Option<Addr>>,
    }

    impl MockOutbound {
        fn new(tag: &str, kind: &str, fail: bool, delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                tag: tag.into(),
                kind: kind.into(),
                fail,
                delay,
                tcp_calls: AtomicUsize::new(0),
                udp_calls: AtomicUsize::new(0),
                last_constraint: Mutex::new(None),
                last_dest: Mutex::new(None),
            })
        }
    }

    struct MockUdpSession {
        tag: String,
        fail_send: bool,
    }

    #[async_trait]
    impl UdpSession for MockUdpSession {
        async fn send(&self, _dest: &Addr, _data: &[u8]) -> Result<()> {
            if self.fail_send {
                bail!("mock udp '{}' send failed", self.tag);
            }
            Ok(())
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            std::future::pending().await
        }
    }

    #[async_trait]
    impl Outbound for MockOutbound {
        fn tag(&self) -> &str {
            &self.tag
        }
        fn kind(&self) -> &str {
            &self.kind
        }
        async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
            self.dial_tcp_ctx(dest, &DialContext::default()).await
        }
        async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
            self.tcp_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_constraint.lock().unwrap() = Some(ctx.constraint.clone());
            *self.last_dest.lock().unwrap() = Some(dest.clone());
            if self.kind == "direct" {
                ctx.constraint.check_direct(&self.tag)?;
            } else {
                ctx.constraint.check_tunnel(&self.tag)?;
            }
            if let Addr::Socket(sa) = dest {
                ctx.constraint.check_ip(sa.ip())?;
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if self.fail {
                bail!("mock outbound '{}' tcp failed for {dest}", self.tag);
            }
            let (a, _b) = tokio::io::duplex(64);
            Ok(Box::pin(a))
        }
        async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
            self.dial_udp_ctx(dest, &DialContext::default()).await
        }
        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_constraint.lock().unwrap() = Some(ctx.constraint.clone());
            *self.last_dest.lock().unwrap() = Some(dest.clone());
            if self.kind == "direct" {
                ctx.constraint.check_direct(&self.tag)?;
            } else {
                ctx.constraint.check_tunnel(&self.tag)?;
            }
            if let Addr::Socket(sa) = dest {
                ctx.constraint.check_ip(sa.ip())?;
            }
            if self.fail {
                bail!("mock outbound '{}' udp failed for {dest}", self.tag);
            }
            Ok(Box::new(MockUdpSession {
                tag: self.tag.clone(),
                fail_send: false,
            }))
        }
    }

    fn make_test_warp(
        mode: WarpMode,
        direct: Option<Arc<MockOutbound>>,
        wg: Arc<MockOutbound>,
        dns: Option<Arc<crate::dns::DnsClient>>,
        he_delay: Duration,
    ) -> WarpOutbound {
        WarpOutbound {
            tag: "warp-out".into(),
            mode,
            direct_tag: direct.as_ref().map(|d| d.tag.clone()),
            direct_ob: direct.map(|d| d as OutboundRef),
            wg_ob: wg.clone() as OutboundRef,
            inner_wg: None,
            wg_tag: "warp-out#wg".into(),
            endpoint_raw: "162.159.192.1:2408".into(),
            allowed_ips_summary: "::/0".into(),
            local_summary: "2606:4700:110::1/128".into(),
            dns_server: None,
            bootstrap_dns: None,
            happy_eyeballs_delay: he_delay,
            dns: Mutex::new(dns),
        }
    }

    #[tokio::test]
    async fn family_routing_and_fail_closed_no_cross_family_fallback() {
        let v4_dst = Addr::Socket("1.1.1.1:443".parse().unwrap());
        let v6_dst = Addr::Socket("[2606:4700:4700::1111]:443".parse().unwrap());

        // Mode 1: native4-warp6 (v4 -> direct, v6 -> wg; wg failure MUST NOT fall back to direct!)
        let direct = MockOutbound::new("direct", "direct", false, Duration::ZERO);
        let wg_fail = MockOutbound::new("warp-out#wg", "wireguard", true, Duration::ZERO);
        let w = make_test_warp(
            WarpMode::Native4Warp6,
            Some(direct.clone()),
            wg_fail.clone(),
            None,
            Duration::from_millis(50),
        );
        // V4 succeeds on direct with FamilyBound(V4, DirectOnly("direct")).
        assert!(w.dial_tcp_ctx(&v4_dst, &DialContext::default()).await.is_ok());
        assert_eq!(direct.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(wg_fail.tcp_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            direct.last_constraint.lock().unwrap().clone(),
            Some(EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::DirectOnly {
                    tag: "direct".into()
                }),
            })
        );

        // V6 fails on wg and NEVER touches direct!
        let err = w.dial_tcp_ctx(&v6_dst, &DialContext::default()).await;
        assert!(err.is_err());
        assert_eq!(wg_fail.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct.tcp_calls.load(Ordering::SeqCst), 1); // unchanged!

        // UDP V6 also fails closed without touching direct.
        assert!(w.dial_udp_ctx(&v6_dst, &DialContext::default()).await.is_err());
        assert_eq!(wg_fail.udp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct.udp_calls.load(Ordering::SeqCst), 0);

        // Mode 2: warp4-native6 (v4 -> wg, v6 -> direct)
        let direct2 = MockOutbound::new("direct", "direct", false, Duration::ZERO);
        let wg2 = MockOutbound::new("warp-out#wg", "wireguard", false, Duration::ZERO);
        let w2 = make_test_warp(
            WarpMode::Warp4Native6,
            Some(direct2.clone()),
            wg2.clone(),
            None,
            Duration::from_millis(50),
        );
        assert!(w2.dial_tcp_ctx(&v4_dst, &DialContext::default()).await.is_ok());
        assert_eq!(wg2.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct2.tcp_calls.load(Ordering::SeqCst), 0);
        assert!(w2.dial_tcp_ctx(&v6_dst, &DialContext::default()).await.is_ok());
        assert_eq!(direct2.tcp_calls.load(Ordering::SeqCst), 1);

        // Mode 3: warp-dual (both v4 and v6 -> wg; direct absent)
        let wg3 = MockOutbound::new("warp-out#wg", "wireguard", false, Duration::ZERO);
        let w3 = make_test_warp(
            WarpMode::WarpDual,
            None,
            wg3.clone(),
            None,
            Duration::from_millis(50),
        );
        assert!(w3.dial_tcp_ctx(&v4_dst, &DialContext::default()).await.is_ok());
        assert!(w3.dial_tcp_ctx(&v6_dst, &DialContext::default()).await.is_ok());
        assert_eq!(wg3.tcp_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn happy_eyeballs_dual_stack_and_domain_fail_closed() {
        let dns = Arc::new(
            crate::dns::DnsClient::new(&json!({
                "dns": {
                    "strategy": "prefer_ipv6",
                    "servers": [{
                        "type": "hosts",
                        "tag": "h",
                        "predefined": {
                            "v6only.test": ["2606:4700:4700::1111"],
                            "dual.test": ["1.1.1.1", "2606:4700:4700::1111"]
                        }
                    }],
                    "final": "h"
                }
            }))
            .unwrap(),
        );

        // 1. v6-only domain in native4-warp6 when WG fails -> MUST NOT call direct!
        let direct = MockOutbound::new("direct", "direct", false, Duration::ZERO);
        let wg_fail = MockOutbound::new("warp-out#wg", "wireguard", true, Duration::ZERO);
        let w = make_test_warp(
            WarpMode::Native4Warp6,
            Some(direct.clone()),
            wg_fail.clone(),
            Some(dns.clone()),
            Duration::from_millis(30),
        );
        let res = w
            .dial_tcp_ctx(
                &Addr::Domain("v6only.test".into(), 443),
                &DialContext::default(),
            )
            .await;
        assert!(res.is_err());
        assert_eq!(wg_fail.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct.tcp_calls.load(Ordering::SeqCst), 0);

        // 2. dual.test with slow V6 primary (200ms) and fast V4 secondary -> Happy Eyeballs wins via V4
        //    under its own FamilyBound(V4, DirectOnly("direct")) constraint!
        let direct_fast = MockOutbound::new("direct", "direct", false, Duration::ZERO);
        let wg_slow = MockOutbound::new(
            "warp-out#wg",
            "wireguard",
            false,
            Duration::from_millis(200),
        );
        let w_he = make_test_warp(
            WarpMode::Native4Warp6,
            Some(direct_fast.clone()),
            wg_slow.clone(),
            Some(dns.clone()),
            Duration::from_millis(25),
        );
        let res = w_he
            .dial_tcp_ctx(
                &Addr::Domain("dual.test".into(), 443),
                &DialContext::default(),
            )
            .await;
        assert!(res.is_ok());
        assert_eq!(wg_slow.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct_fast.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            direct_fast.last_constraint.lock().unwrap().clone(),
            Some(EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::DirectOnly {
                    tag: "direct".into()
                }),
            })
        );

        // 3. Direct outbound rejects TunnelOnly constraint (EgressConstraint invariant).
        let direct_real =
            crate::outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &Registry::default())
                .unwrap()
                .unwrap();
        let bad_ctx = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "warp-out".into(),
            },
            ..Default::default()
        };
        assert!(direct_real
            .dial_tcp_ctx(&Addr::Socket("127.0.0.1:80".parse().unwrap()), &bad_ctx)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn route_rule_ip_version_matching() {
        let mut reg = Registry::default();
        let d = crate::outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        let b = crate::outbound_basic::build(&json!({"type": "block", "tag": "block"}), &reg)
            .unwrap()
            .unwrap();
        reg.outbounds.insert("direct".into(), d);
        reg.outbounds.insert("block".into(), b);
        reg.order.push("direct".into());
        reg.order.push("block".into());

        let cfg = json!({
            "route": {
                "final": "direct",
                "rules": [
                    { "ip_version": 6, "outbound": "block" }
                ]
            }
        });
        let router = crate::route::Router::new(&cfg, reg).unwrap();
        let v4 = router
            .route("in", &Addr::Socket("1.1.1.1:443".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(v4.tag(), "direct");
        let v6 = router
            .route("in", &Addr::Socket("[2606:4700:4700::1111]:443".parse().unwrap()))
            .await
            .unwrap();
        assert_eq!(v6.tag(), "block");
        let dom = router
            .route("in", &Addr::Domain("example.com".into(), 443))
            .await
            .unwrap();
        assert_eq!(dom.tag(), "direct");
    }
}

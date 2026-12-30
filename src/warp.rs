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
    inner_wg: Arc<WgOutbound>,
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

        Ok(Self {
            tag,
            mode: cfg.mode,
            direct_tag: cfg.direct_outbound,
            direct_ob,
            inner_wg,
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

    #[allow(dead_code)]
    pub(crate) fn inner_wg(&self) -> &Arc<WgOutbound> {
        &self.inner_wg
    }

    #[allow(dead_code)]
    pub(crate) fn mode(&self) -> WarpMode {
        self.mode
    }

    #[allow(dead_code)]
    pub(crate) fn dns_server_tag(&self) -> Option<&str> {
        self.dns_server.as_deref()
    }

    #[allow(dead_code)]
    pub(crate) fn bootstrap_dns_raw(&self) -> Option<&str> {
        self.bootstrap_dns.as_deref()
    }

    #[allow(dead_code)]
    pub(crate) fn happy_eyeballs_delay(&self) -> Duration {
        self.happy_eyeballs_delay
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
        self.inner_wg.attach_router(router);
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        // Step 1 skeleton: real family-bound fail-closed dial wired in Step 2.
        let _ = (&self.direct_ob, &self.dns);
        bail!(
            "warp outbound '{}' dial_tcp({dest}) pending Step 2 EgressConstraint wiring",
            self.tag
        )
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        bail!(
            "warp outbound '{}' dial_udp({dest}) pending Step 2 EgressConstraint wiring",
            self.tag
        )
    }
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if s_strict(v, "type", "outbound")?.unwrap_or("") != "warp" {
        return Ok(None);
    }
    let ob = WarpOutbound::from_config(v, reg)?;
    Ok(Some(Arc::new(ob)))
}

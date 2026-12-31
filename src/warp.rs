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

#[derive(Clone, Serialize, Deserialize)]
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

/// Redacted `Debug` implementation (C8): never exposes `private_key` or `access_token` in logs.
impl std::fmt::Debug for WarpAccountState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarpAccountState")
            .field("schema_version", &self.schema_version)
            .field("api_version", &self.api_version)
            .field("registered_at", &self.registered_at)
            .field("device_id", &self.device_id)
            .field(
                "access_token",
                &if self.access_token.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("client_id", &self.client_id)
            .field(
                "private_key",
                &if self.private_key.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("public_key", &self.public_key)
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("addresses", &self.addresses)
            .field("reserved", &self.reserved)
            .finish()
    }
}

impl WarpAccountState {
    /// Load and validate `account.state_file` without metadata/read TOCTOU (A-P2-1):
    /// opens the file with `O_NOFOLLOW` on Unix (refusing symlinks), checks `f.metadata()`
    /// directly on the open file descriptor for regular file + `0600` (or stricter) permissions,
    /// then reads from the same descriptor.
    pub fn load_checked(path: &Path, ctx: &str) -> Result<Self> {
        use std::io::Read;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(path).map_err(|e| {
            anyhow!(
                "{ctx}: account.state_file '{}' cannot be opened (must be a non-symlink regular file): {e}",
                path.display()
            )
        })?;
        let meta = file.metadata().map_err(|e| {
            anyhow!(
                "{ctx}: account.state_file '{}' metadata unavailable: {e}",
                path.display()
            )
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
        let mut raw = String::new();
        file.read_to_string(&mut raw).map_err(|e| {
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

#[derive(Clone)]
pub(crate) struct ParsedWarpConfig {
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

/// Redacted `Debug` implementation (C8): never exposes `private_key` or `preshared_key`.
impl std::fmt::Debug for ParsedWarpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedWarpConfig")
            .field("mode", &self.mode)
            .field("direct_outbound", &self.direct_outbound)
            .field("dns_server", &self.dns_server)
            .field("bootstrap_dns", &self.bootstrap_dns)
            .field("happy_eyeballs_delay", &self.happy_eyeballs_delay)
            .field("udp_timeout", &self.udp_timeout)
            .field("private_key", &"<redacted>")
            .field("peer_public_key", &"<32 bytes>")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("endpoint_raw", &self.endpoint_raw)
            .field("local_addrs", &self.local_addrs)
            .field("reserved", &self.reserved)
            .field("mtu", &self.mtu)
            .field("keepalive", &self.keepalive)
            .finish()
    }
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

    let _tag = s_strict(v, "tag", ctx)?.unwrap_or("");

    let mode_str = s_strict(v, "mode", ctx)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{ctx}: missing required field 'mode'"))?;
    let mode = WarpMode::parse(mode_str).map_err(|e| anyhow!("{ctx}: {e}"))?;

    // Spec defaults (§2.1.1 / C7):
    // - transport: "wireguard" ("masque" loud-fails in batch 1)
    // - direct_outbound: "direct" for split-stack modes ONLY (must reference an explicitly
    //   declared `type: "direct"` outbound in config; never synthesizes an implicit outbound);
    //   forbidden in `warp-dual`
    // - happy_eyeballs_delay: 250ms (10ms..=5s)
    // - udp_timeout: 300s (5s..=3600s)
    // - mtu: 1280 (576..=65535), persistent_keepalive_interval: 25s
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
/// Extract DNS server host from either modern `server` or legacy `address` field
/// (e.g. `https://cloudflare-dns.com/dns-query`, `tls://1.1.1.1:853`, `[2606:4700::1111]:53`).
fn extract_dns_server_host(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(s) = obj
        .get("server")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(s.to_string());
    }
    let addr = obj
        .get("address")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let lower = addr.to_ascii_lowercase();
    if lower == "local" || lower == "fakeip" || lower.starts_with("rcode://") {
        return None;
    }
    let rest = if let Some((_, after)) = addr.split_once("://") {
        after
    } else {
        addr
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("").trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let host = bracketed.split(']').next().unwrap_or("").trim();
        return (!host.is_empty()).then(|| host.to_string());
    }
    if authority.parse::<IpAddr>().is_ok() {
        return Some(authority.to_string());
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if !host.is_empty() && !port_str.is_empty() && port_str.chars().all(|c| c.is_ascii_digit())
        {
            return Some(host.to_string());
        }
    }
    Some(authority.to_string())
}

/// True if `start_tag` equals `target_tag` or transitively reaches `target_tag` through
/// `selector` / `urltest` group outbounds or chained `outbound.detour` edges.
fn detour_reaches_outbound(
    start_tag: &str,
    target_tag: &str,
    outbound_edges: &HashMap<String, Vec<String>>,
) -> bool {
    let mut stack = vec![start_tag];
    let mut visited = HashSet::new();
    while let Some(cur) = stack.pop() {
        if cur == target_tag {
            return true;
        }
        if !visited.insert(cur) {
            continue;
        }
        if let Some(nexts) = outbound_edges.get(cur) {
            for m in nexts {
                stack.push(m.as_str());
            }
        }
    }
    false
}

/// - `warp.direct_outbound` must reference an existing `type: "direct"` outbound
/// - `warp.dns_server` (if set) must exist in `dns.servers[]`, and must NOT be `local` in `warp-dual`
/// - `warp.bootstrap_dns` (if set and not an IP literal) must exist in `dns.servers[]`
///   and must NOT detour (directly or via selector/urltest/chained outbound.detour) back to this `warp` outbound
/// - `dns.servers[].detour` targets must exist in `outbounds`/`endpoints`, and any DNS server
///   whose detour reaches a `warp` outbound (directly or indirectly via selector/urltest/chained
///   `outbound.detour`, whether via explicit `warp.dns_server`, `dns.final`, `dns.servers[0]`, or
///   `dns.rules[]`) must use an IP literal host (supporting both modern `server` and legacy
///   `address` syntax) to prevent recursive DNS
pub(crate) fn validate_warp_and_dns_cross_refs(
    cfg: &Value,
    outbound_kinds: &HashMap<String, String>,
    outbound_tags: &HashSet<String>,
) -> Result<()> {
    // Collect selector/urltest group membership AND chained `outbound.detour` edges across
    // `outbounds` and `endpoints` for transitive cycle detection (A-P1-3 + R-P3-1,
    // isomorphic to `engine::outbound_deps`).
    let mut outbound_edges: HashMap<String, Vec<String>> = HashMap::new();
    for section in ["outbounds", "endpoints"] {
        if let Some(items) = cfg.get(section).and_then(|x| x.as_array()) {
            for item in items {
                let Some(tag) = item
                    .get("tag")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let mut edges = Vec::new();
                if let Some(det) = item
                    .get("detour")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                {
                    edges.push(det.to_string());
                }
                let kind = item.get("type").and_then(|x| x.as_str()).unwrap_or("");
                if matches!(kind, "selector" | "urltest") {
                    if let Some(arr) = item.get("outbounds").and_then(|x| x.as_array()) {
                        for m in arr.iter().filter_map(|v| v.as_str()) {
                            if !m.is_empty() {
                                edges.push(m.to_string());
                            }
                        }
                    }
                }
                if !edges.is_empty() {
                    outbound_edges
                        .entry(tag.to_string())
                        .or_default()
                        .extend(edges);
                }
            }
        }
    }

    // Collect DNS server metadata: (tag, kind, detour, server_host)
    let mut dns_server_list: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();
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
            let server_host = extract_dns_server_host(obj);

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
            dns_server_list.push((tag.clone(), kind.clone(), detour.clone(), server_host.clone()));
            if !tag.is_empty() {
                dns_servers.insert(tag, (kind, detour, server_host));
            }
        }
    }

    let default_dns_tag: Option<String> = cfg
        .get("dns")
        .and_then(|d| d.get("final"))
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| dns_server_list.first().map(|(t, _, _, _)| t.clone()));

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

            // Anti-recursion check across ALL dns.servers[] (covers explicit warp.dns_server,
            // default dns.final / dns.servers[0], legacy `address` format, and indirect cycles
            // via selector/urltest groups or chained `outbound.detour` edges).
            for (sv_tag, _kind, detour, host) in &dns_server_list {
                if let Some(ref det) = detour {
                    if !tag.is_empty() && detour_reaches_outbound(det, tag, &outbound_edges) {
                        if let Some(h) = host {
                            if h.parse::<IpAddr>().is_err() {
                                return Err(anyhow!(
                                    "{ctx}: dns server '{sv_tag}' detours (via '{det}') to '{tag}' and must use an IP literal server address to prevent recursive DNS resolution (got '{h}')"
                                ));
                            }
                        }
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
                        if let Some(ref det) = detour {
                            if !tag.is_empty() && detour_reaches_outbound(det, tag, &outbound_edges)
                            {
                                if let Some(h) = host {
                                    if h.parse::<IpAddr>().is_err() {
                                        return Err(anyhow!(
                                            "{ctx}: dns_server '{dns_tag}' detours via '{det}' -> '{tag}' and must use an IP literal server address (got '{h}')"
                                        ));
                                    }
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
            } else if let Some(ref def_tag) = default_dns_tag {
                if let Some((_kind, Some(ref det), Some(ref h))) = dns_servers.get(def_tag) {
                    if !tag.is_empty()
                        && detour_reaches_outbound(det, tag, &outbound_edges)
                        && h.parse::<IpAddr>().is_err()
                    {
                        return Err(anyhow!(
                            "{ctx}: default dns server '{def_tag}' detours via '{det}' -> '{tag}' and must use an IP literal server address (got '{h}')"
                        ));
                    }
                }
            }

            if let Some(ref bdns) = parsed.bootstrap_dns {
                if parse_bootstrap_ip_literal(bdns)?.is_none() {
                    match dns_servers.get(bdns) {
                        Some((_kind, detour, _host)) => {
                            if let Some(ref det) = detour {
                                if !tag.is_empty()
                                    && detour_reaches_outbound(det, tag, &outbound_edges)
                                {
                                    return Err(anyhow!(
                                        "{ctx}: bootstrap_dns '{bdns}' cannot detour (via '{det}') back to warp outbound '{tag}'"
                                    ));
                                }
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
    #[cfg(test)]
    inner_wg: Option<Arc<WgOutbound>>,
    wg_tag: String,
    endpoint_raw: String,
    allowed_ips_summary: String,
    local_summary: String,
    dns_server: Option<String>,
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
        let (bootstrap_ip, bootstrap_tag) = match cfg.bootstrap_dns.as_deref() {
            Some(b) => match parse_bootstrap_ip_literal(b)? {
                Some(sa) => (Some(sa), None),
                None => (None, Some(b.to_string())),
            },
            None => (None, None),
        };
        let inner_wg = WgOutbound::from_parts_with_bootstrap(
            wg_tag.clone(),
            cfg.private_key,
            vec![peer],
            local_ips,
            cfg.mtu,
            0,
            cfg.udp_timeout,
            true,
            bootstrap_ip,
            bootstrap_tag,
        );
        #[cfg(test)]
        let test_inner_wg = Some(inner_wg.clone());
        let wg_ob: OutboundRef = inner_wg;

        Ok(Self {
            tag,
            mode: cfg.mode,
            direct_tag: cfg.direct_outbound,
            direct_ob,
            wg_ob,
            #[cfg(test)]
            inner_wg: test_inner_wg,
            wg_tag,
            endpoint_raw: cfg.endpoint_raw,
            allowed_ips_summary,
            local_summary,
            dns_server: cfg.dns_server,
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
        let dns_opt = self.dns.lock().unwrap().clone();
        let ips = resolve_warp_domain_ips(
            &self.tag,
            self.mode,
            self.direct_tag.as_deref(),
            &self.wg_tag,
            &self.wg_ob,
            dns_opt.as_ref(),
            self.dns_server.as_deref(),
            host,
            forced_family,
            ctx.inbound_tag.as_deref(),
        )
        .await?;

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

    #[cfg(test)]
    pub(crate) fn inner_wg(&self) -> Option<&Arc<WgOutbound>> {
        self.inner_wg.as_ref()
    }
}

/// Unified domain resolution for both `WarpOutbound` TCP and `WarpUdpSession` UDP.
/// Guarantees zero physical-NIC DNS leakage in `warp-dual` mode:
/// - If `dns_server` is unset and the default DNS server is NOT pure in-memory or detoured
///   through this WARP tunnel (`tag` / `wg_tag`), forces IP-literal UDP DNS (`1.1.1.1:53` /
///   `[2606:4700:4700::1111]:53`) strictly over `wg_ob`.
/// - When using `DnsClient` in `warp-dual`, carries `TunnelOnly { tag: wg_tag }` so `DnsClient`
///   enforces fail-closed refusal of `local` or non-detour/direct-detour servers.
/// - In split-stack (`native4-warp6` / `warp4-native6`), carries `DirectOnly { tag: direct_tag }`
///   for clean cache isolation without ambiguous outer-tag `TunnelOnly` semantics.
#[allow(clippy::too_many_arguments)]
async fn resolve_warp_domain_ips(
    tag: &str,
    mode: WarpMode,
    direct_tag: Option<&str>,
    wg_tag: &str,
    wg_ob: &OutboundRef,
    dns_opt: Option<&Arc<crate::dns::DnsClient>>,
    dns_server: Option<&str>,
    host: &str,
    forced_family: Option<IpFamily>,
    inbound_tag: Option<&str>,
) -> Result<Vec<IpAddr>> {
    let strat = match forced_family {
        Some(IpFamily::V4) => "ipv4_only",
        Some(IpFamily::V6) => "ipv6_only",
        None => "",
    };
    let dns_ctx = DialContext {
        constraint: match mode {
            WarpMode::WarpDual => EgressConstraint::TunnelOnly {
                tag: wg_tag.to_string(),
            },
            WarpMode::Native4Warp6 | WarpMode::Warp4Native6 => EgressConstraint::DirectOnly {
                tag: direct_tag.unwrap_or("direct").to_string(),
            },
        },
        inbound_tag: inbound_tag.map(str::to_string),
        original_domain: Some(host.to_string()),
        is_bootstrap: false,
    };

    if mode == WarpMode::WarpDual
        && dns_server.is_none()
        && !dns_opt.is_some_and(|d| d.is_default_tunnel_safe_for(tag, wg_tag))
    {
        // Leak surface 4: in warp-dual mode without an explicit tunnel-safe dns_server,
        // query Cloudflare IP-literal DNS strictly through the WG tunnel (zero physical NIC DNS).
        let v4_dns: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let v6_dns: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        return match crate::dns::query_udp_via_outbound(wg_ob, wg_tag, v4_dns, host, strat).await {
            Ok(v) if !v.is_empty() => Ok(v),
            Err(e1) => crate::dns::query_udp_via_outbound(wg_ob, wg_tag, v6_dns, host, strat)
                .await
                .map_err(|e2| {
                    anyhow!(
                        "warp-dual '{tag}' tunnel DNS failed for '{host}': v4={e1}; v6={e2}"
                    )
                }),
            Ok(_) => crate::dns::query_udp_via_outbound(wg_ob, wg_tag, v6_dns, host, strat).await,
        };
    }

    if let Some(dns) = dns_opt {
        dns.lookup_with_constraint(host, dns_server, strat, &dns_ctx)
            .await
    } else {
        Err(anyhow!(
            "warp outbound '{tag}': no DNS client attached to resolve '{host}' (fail-closed)"
        ))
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
    direct_tag: Option<String>,
    wg_tag: String,
    wg_ob: OutboundRef,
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
                let ips = resolve_warp_domain_ips(
                    &self.tag,
                    self.mode,
                    self.direct_tag.as_deref(),
                    &self.wg_tag,
                    &self.wg_ob,
                    self.dns.as_ref(),
                    self.dns_server.as_deref(),
                    host,
                    self.forced_family,
                    self.inbound_tag.as_deref(),
                )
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
            // Register Notify waiter BEFORE locking/inspecting v4_sess and v6_sess (C5)
            // so a concurrent `get_or_init_family -> notify_waiters()` can never be lost.
            let notified = self.notify_ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let s4 = self.v4_sess.lock().await.clone();
            let s6 = self.v6_sess.lock().await.clone();
            match (s4, s6) {
                (Some(a), Some(b)) => {
                    tokio::select! {
                        r = a.recv() => match r {
                            Ok(pkt) => return Ok(pkt),
                            Err(e) => {
                                tracing::debug!(
                                    outbound = %self.tag,
                                    error = %e,
                                    "warp udp v4 session recv error; keeping healthy v6 sibling alive"
                                );
                                let mut g = self.v4_sess.lock().await;
                                if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &a)) {
                                    *g = None;
                                }
                                continue;
                            }
                        },
                        r = b.recv() => match r {
                            Ok(pkt) => return Ok(pkt),
                            Err(e) => {
                                tracing::debug!(
                                    outbound = %self.tag,
                                    error = %e,
                                    "warp udp v6 session recv error; keeping healthy v4 sibling alive"
                                );
                                let mut g = self.v6_sess.lock().await;
                                if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &b)) {
                                    *g = None;
                                }
                                continue;
                            }
                        },
                    }
                }
                (Some(a), None) => {
                    tokio::select! {
                        r = a.recv() => match r {
                            Ok(pkt) => return Ok(pkt),
                            Err(e) => {
                                let mut g4 = self.v4_sess.lock().await;
                                if g4.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &a)) {
                                    *g4 = None;
                                }
                                drop(g4);
                                // If sibling v6 session came online meanwhile, keep serving it.
                                if self.v6_sess.lock().await.is_some() {
                                    continue;
                                }
                                return Err(e);
                            }
                        },
                        _ = &mut notified => continue,
                    }
                }
                (None, Some(b)) => {
                    tokio::select! {
                        r = b.recv() => match r {
                            Ok(pkt) => return Ok(pkt),
                            Err(e) => {
                                let mut g6 = self.v6_sess.lock().await;
                                if g6.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, &b)) {
                                    *g6 = None;
                                }
                                drop(g6);
                                if self.v4_sess.lock().await.is_some() {
                                    continue;
                                }
                                return Err(e);
                            }
                        },
                        _ = &mut notified => continue,
                    }
                }
                (None, None) => {
                    notified.await;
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
        self.wg_ob.attach_dns(dns.clone());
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
            direct_tag: self.direct_tag.clone(),
            wg_tag: self.wg_tag.clone(),
            wg_ob: self.wg_ob.clone(),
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

// ============================================================================
// Pure Rust Cloudflare WARP Device Registration, Rotation & Status CLI (§2.5)
// ============================================================================

const DEFAULT_WARP_API_VERSION: &str = "v0a2158";
const WARP_API_HOST: &str = "api.cloudflareclient.com";
const WARP_API_PORT: u16 = 443;

fn rfc3339_utc_now() -> String {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil-from-days algorithm (Gregorian UTC).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

fn warp_tls_config() -> Arc<rustls::ClientConfig> {
    let _ = crate::tls_util::ring_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls_util::ring_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .expect("tls versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("warp api: malformed chunked response (missing size CRLF)"))?;
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf])?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|e| anyhow!("warp api: bad chunk size '{size_hex}': {e}"))?;
        pos += crlf + 2;
        if size == 0 {
            break;
        }
        if pos + size + 2 > raw.len() {
            return Err(anyhow!("warp api: truncated chunked body"));
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

/// Truncate a string to at most `max_chars` Unicode scalar values without ever slicing
/// mid-UTF-8 codepoint (A-P3-1).
fn truncate_utf8(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

async fn warp_api_request(
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Resolve api.cloudflareclient.com strictly through isolated BootstrapResolver.
    let resolver = crate::dns::BootstrapResolver::new(
        "warp-cli",
        std::iter::once(WARP_API_HOST.to_string()),
        None,
    );
    let addrs = resolver.resolve(WARP_API_HOST, WARP_API_PORT).await?;
    if addrs.is_empty() {
        return Err(anyhow!("warp api: no IP returned for {WARP_API_HOST}"));
    }

    // Iterate all resolved candidate addresses (A-P3-1) so IPv4-only / IPv6-only hosts
    // do not fail when OS DNS returns an unreachable address family first.
    let mut tcp_opt = None;
    let mut last_connect_err = None;
    for target in &addrs {
        match tokio::time::timeout(
            Duration::from_secs(15),
            tokio::net::TcpStream::connect(*target),
        )
        .await
        {
            Ok(Ok(stream)) => {
                tcp_opt = Some(stream);
                break;
            }
            Ok(Err(e)) => {
                last_connect_err = Some(anyhow!("warp api connect to {target} failed: {e}"));
            }
            Err(_) => {
                last_connect_err = Some(anyhow!("warp api connect timeout ({target})"));
            }
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        last_connect_err.unwrap_or_else(|| anyhow!("warp api: failed to connect to {WARP_API_HOST}"))
    })?;
    let sni = rustls::pki_types::ServerName::try_from(WARP_API_HOST.to_string())
        .map_err(|_| anyhow!("invalid SNI {WARP_API_HOST}"))?;
    let connector = tokio_rustls::TlsConnector::from(warp_tls_config());
    let mut tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(sni, tcp))
        .await
        .map_err(|_| anyhow!("warp api TLS handshake timeout"))??;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {WARP_API_HOST}\r\nUser-Agent: okhttp/3.12.1\r\nCF-Client-Version: a-6.11-2223\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json; charset=UTF-8\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    tokio::time::timeout(Duration::from_secs(20), async {
        tls.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tls.write_all(b).await?;
        }
        tls.flush().await?;
        let mut raw = Vec::with_capacity(4096);
        tls.read_to_end(&mut raw).await?;
        Ok::<_, anyhow::Error>(raw)
    })
    .await
    .map_err(|_| anyhow!("warp api I/O timeout"))?
    .and_then(|raw| {
        let hdr_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("warp api: malformed HTTP response"))?;
        let hdr_str = std::str::from_utf8(&raw[..hdr_end])?;
        let status_line = hdr_str.split("\r\n").next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| anyhow!("warp api: bad HTTP status line '{status_line}'"))?;
        let is_chunked = hdr_str.lines().any(|l| {
            l.to_ascii_lowercase().starts_with("transfer-encoding:")
                && l.to_ascii_lowercase().contains("chunked")
        });
        let raw_body = &raw[hdr_end + 4..];
        let body = if is_chunked {
            decode_chunked_body(raw_body)?
        } else {
            raw_body.to_vec()
        };
        Ok((status, body))
    })
}

fn normalize_warp_endpoint(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("warp api response: empty peer endpoint"));
    }
    let normalized = if let Some(host) = trimmed.strip_suffix(":0") {
        format!("{host}:2408")
    } else if trimmed.starts_with('[') {
        if trimmed.contains("]:") {
            trimmed.to_string()
        } else {
            format!("{trimmed}:2408")
        }
    } else if trimmed.matches(':').count() == 1 {
        trimmed.to_string()
    } else if trimmed.contains(':') {
        // Bare IPv6 literal without port.
        format!("[{trimmed}]:2408")
    } else {
        format!("{trimmed}:2408")
    };
    let _ = parse_wg_endpoint(&normalized)?;
    Ok(normalized)
}

fn normalize_cidr(raw: &str, expect_v4: bool) -> Result<String> {
    let trimmed = raw.trim();
    let (ip, pfx) = parse_cidr(trimmed)
        .ok_or_else(|| anyhow!("warp api response: invalid IP/CIDR '{trimmed}'"))?;
    if expect_v4 && !ip.is_ipv4() {
        return Err(anyhow!(
            "warp api response: expected IPv4 address, got '{trimmed}'"
        ));
    }
    if !expect_v4 && !ip.is_ipv6() {
        return Err(anyhow!(
            "warp api response: expected IPv6 address, got '{trimmed}'"
        ));
    }
    Ok(format!("{ip}/{pfx}"))
}

/// Strictly parse Cloudflare WARP `/reg` JSON response into [`WarpAccountState`].
/// Zero fabricated defaults: `reserved` MUST come from base64-decoding `config.client_id`
/// (first 3 bytes); `addresses.v4`/`v6` MUST come from server allocation (never hardcoded).
pub(crate) fn parse_warp_reg_response(
    resp: &Value,
    api_version: &str,
    private_key: &str,
    public_key: &str,
    endpoint_override: Option<&str>,
) -> Result<WarpAccountState> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let device_id = resp
        .get("id")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("warp api response: missing non-empty 'id'"))?
        .to_string();
    let access_token = resp
        .get("token")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("warp api response: missing non-empty 'token'"))?
        .to_string();
    let config = resp
        .get("config")
        .and_then(|x| x.as_object())
        .ok_or_else(|| anyhow!("warp api response: missing 'config' object"))?;
    let client_id = config
        .get("client_id")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("warp api response: missing 'config.client_id'"))?
        .to_string();
    let cid_bytes = STANDARD
        .decode(client_id.trim())
        .map_err(|e| anyhow!("warp api response: invalid base64 config.client_id: {e}"))?;
    if cid_bytes.len() < 3 {
        return Err(anyhow!(
            "warp api response: config.client_id decoded length {} < 3 (cannot derive reserved)",
            cid_bytes.len()
        ));
    }
    let reserved = [cid_bytes[0], cid_bytes[1], cid_bytes[2]];

    let peer0 = config
        .get("peers")
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .ok_or_else(|| anyhow!("warp api response: missing config.peers[0]"))?;
    let peer_public_key = peer0
        .get("public_key")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("warp api response: missing config.peers[0].public_key"))?
        .to_string();
    let _ = b64_key(&peer_public_key)
        .map_err(|e| anyhow!("warp api response: invalid peer public_key: {e}"))?;

    let ep_raw = if let Some(ov) = endpoint_override {
        let _ = parse_wg_endpoint(ov)?;
        ov.to_string()
    } else {
        let host = peer0
            .get("endpoint")
            .and_then(|e| e.get("host"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("warp api response: missing config.peers[0].endpoint.host"))?;
        normalize_warp_endpoint(host)?
    };

    let addrs = config
        .get("interface")
        .and_then(|i| i.get("addresses"))
        .and_then(|a| a.as_object())
        .ok_or_else(|| anyhow!("warp api response: missing config.interface.addresses"))?;
    let v4 = addrs
        .get("v4")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| normalize_cidr(s, true))
        .transpose()?;
    let v6 = addrs
        .get("v6")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| normalize_cidr(s, false))
        .transpose()?;
    if v4.is_none() && v6.is_none() {
        return Err(anyhow!(
            "warp api response: config.interface.addresses contains neither v4 nor v6"
        ));
    }

    Ok(WarpAccountState {
        schema_version: 1,
        api_version: api_version.to_string(),
        registered_at: rfc3339_utc_now(),
        device_id,
        access_token,
        client_id,
        private_key: private_key.to_string(),
        public_key: public_key.to_string(),
        peer_public_key,
        endpoint: ep_raw,
        addresses: WarpAccountAddresses { v4, v6 },
        reserved,
    })
}

/// Atomically persist [`WarpAccountState`] with `0700` parent directory and `0600` file mode.
/// Hardened against symlink/predictable-tmp races (A-P2-1):
/// - Uses unpredictable random temp filename + `create_new(true)` + `O_NOFOLLOW` on Unix.
/// - Propagates `set_permissions` failures (fail-closed, never silently swallowed).
pub(crate) fn save_state_atomic(path: &Path, state: &WarpAccountState) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow!("failed to create directory '{}': {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| {
                    anyhow!(
                        "failed to set 0700 permissions on directory '{}': {e}",
                        parent.display()
                    )
                },
            )?;
        }
    }

    let nonce: u64 = rand::random();
    let tmp_name = format!(
        ".{}.tmp.{}.{:016x}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("warp-account.json"),
        std::process::id(),
        nonce
    );
    let tmp_path = parent.join(tmp_name);
    let json_bytes = format!("{}\n", serde_json::to_string_pretty(state)?);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| anyhow!("failed to create temp file '{}': {e}", tmp_path.display()))?;
    let write_res: Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    anyhow!(
                        "failed to set 0600 permissions on temp file '{}': {e}",
                        tmp_path.display()
                    )
                })?;
        }
        f.write_all(json_bytes.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        anyhow!(
            "failed to rename '{}' -> '{}': {e}",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

async fn register_single_device(
    api_version: &str,
    endpoint_override: Option<&str>,
) -> Result<WarpAccountState> {
    eprintln!(
        "Notice: Registering a single personal Cloudflare WARP device via {WARP_API_HOST}/{api_version}/reg."
    );
    eprintln!(
        "By proceeding, you agree to Cloudflare WARP Terms of Service (personal device use only; bulk registration/pooling is prohibited)."
    );
    let kp = crate::generate::generate_wg_keypair();
    let payload = serde_json::json!({
        "key": kp.public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": rfc3339_utc_now(),
        "model": "PC",
        "type": "Android",
        "locale": "en_US",
    });
    let body_bytes = serde_json::to_vec(&payload)?;
    let path = format!("/{api_version}/reg");
    let (status, resp_body) = warp_api_request("POST", &path, None, Some(&body_bytes)).await?;
    if status != 200 {
        let snippet = String::from_utf8_lossy(&resp_body);
        return Err(anyhow!(
            "warp register failed with HTTP {status}: {}",
            truncate_utf8(&snippet, 300)
        ));
    }
    let resp_json: Value = serde_json::from_slice(&resp_body)
        .map_err(|e| anyhow!("warp register returned invalid JSON: {e}"))?;
    parse_warp_reg_response(
        &resp_json,
        api_version,
        &kp.private_key,
        &kp.public_key,
        endpoint_override,
    )
}

async fn probe_warp_state_handshake(state: &WarpAccountState) -> Result<()> {
    probe_warp_state_handshake_with_timeout(state, Duration::from_secs(10)).await
}

async fn probe_warp_state_handshake_with_timeout(
    state: &WarpAccountState,
    timeout: Duration,
) -> Result<()> {
    let priv_key = b64_key(&state.private_key)?;
    let peer_pub = b64_key(&state.peer_public_key)?;
    let ep = parse_wg_endpoint(&state.endpoint)?;
    let mut local_ips = Vec::new();
    let mut allowed_ips = Vec::new();
    if let Some(ref v4) = state.addresses.v4 {
        if let Some((ip, _)) = parse_cidr(v4) {
            local_ips.push(ip);
            allowed_ips.push((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        }
    }
    if let Some(ref v6) = state.addresses.v6 {
        if let Some((ip, _)) = parse_cidr(v6) {
            local_ips.push(ip);
            allowed_ips.push((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0));
        }
    }
    let wg = WgOutbound::from_parts(
        "warp-rotate-probe#wg".into(),
        priv_key,
        vec![WgPeer {
            public_key: peer_pub,
            endpoint: Some(ep),
            allowed_ips,
            preshared_key: None,
            keepalive: Some(25),
            reserved: state.reserved,
        }],
        local_ips,
        1280,
        0,
        timeout,
        true,
    );
    let (probe_target, probe_ip): (Addr, IpAddr) = if state.addresses.v4.is_some() {
        let sa: SocketAddr = "1.1.1.1:443".parse().unwrap();
        (Addr::Socket(sa), sa.ip())
    } else {
        let sa: SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        (Addr::Socket(sa), sa.ip())
    };
    let ctx = DialContext {
        constraint: EgressConstraint::TunnelOnly {
            tag: "warp-rotate-probe#wg".into(),
        },
        ..Default::default()
    };
    tokio::time::timeout(timeout, async {
        // 1. Wait for real WG Noise handshake + smoltcp TCP Established (SYN-ACK).
        let stream = wg.dial_tcp_ctx(&probe_target, &ctx).await?;
        // 2. Verify real TLS handshake (ClientHello -> ServerHello + cert verify) over the tunnel.
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls_util::ring_provider()))
                .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("tls config: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let sni = rustls::pki_types::ServerName::from(probe_ip);
        let _tls = connector
            .connect(sni, stream)
            .await
            .map_err(|e| anyhow!("warp rotate probe TLS handshake failed: {e}"))?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .map_err(|_| anyhow!("warp rotate probe timed out after {timeout:?}"))??;
    Ok(())
}

/// CLI entrypoint for `sing-box warp <register|rotate|status>`.
pub async fn run_cli(args: &[String]) -> Result<()> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or_else(|| anyhow!("usage: sing-box warp <register|rotate|status> [options]"))?;
    let rest = &args[1..];

    // Anti-abuse guardrail: explicitly reject any bulk/pool flags.
    for tok in rest {
        if matches!(
            tok.as_str(),
            "--count" | "--batch" | "--pool" | "-n" | "--loop"
        ) || tok.starts_with("--count=")
            || tok.starts_with("--batch=")
            || tok.starts_with("--pool=")
        {
            return Err(anyhow!(
                "warp cli: bulk registration / account pooling flag '{tok}' is strictly prohibited"
            ));
        }
    }

    match sub {
        "register" => {
            let mut output: Option<String> = None;
            let mut api_version = DEFAULT_WARP_API_VERSION.to_string();
            let mut endpoint_override: Option<String> = None;
            let mut force = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--output" | "-o" => {
                        output = Some(
                            rest.get(i + 1)
                                .cloned()
                                .ok_or_else(|| anyhow!("warp register: --output needs path"))?,
                        );
                        i += 2;
                    }
                    "--api-version" => {
                        api_version = rest
                            .get(i + 1)
                            .cloned()
                            .ok_or_else(|| anyhow!("warp register: --api-version needs value"))?;
                        i += 2;
                    }
                    "--endpoint" => {
                        let ep = rest
                            .get(i + 1)
                            .cloned()
                            .ok_or_else(|| anyhow!("warp register: --endpoint needs host:port"))?;
                        let _ = parse_wg_endpoint(&ep)?;
                        endpoint_override = Some(ep);
                        i += 2;
                    }
                    "--force" => {
                        force = true;
                        i += 1;
                    }
                    other => {
                        return Err(anyhow!("warp register: unknown argument '{other}'"));
                    }
                }
            }
            let out_str = output.ok_or_else(|| {
                anyhow!(
                    "warp register: missing --output <path> (usage: sing-box warp register --output <path> [--api-version v0a2158] [--endpoint host:port] [--force])"
                )
            })?;
            let out_path = Path::new(&out_str);
            if out_path.exists() && !force {
                return Err(anyhow!(
                    "warp register: output file '{}' already exists (pass --force to overwrite)",
                    out_path.display()
                ));
            }
            let state = register_single_device(&api_version, endpoint_override.as_deref()).await?;
            save_state_atomic(out_path, &state)?;
            println!(
                "WARP device registered: device_id={} endpoint={} v4={} v6={} reserved={:?} saved={}",
                state.device_id,
                state.endpoint,
                state.addresses.v4.as_deref().unwrap_or("-"),
                state.addresses.v6.as_deref().unwrap_or("-"),
                state.reserved,
                out_path.display()
            );
            Ok(())
        }
        "rotate" => {
            let mut state_file: Option<String> = None;
            let mut api_version: Option<String> = None;
            let mut endpoint_override: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state-file" | "-f" => {
                        state_file = Some(
                            rest.get(i + 1)
                                .cloned()
                                .ok_or_else(|| anyhow!("warp rotate: --state-file needs path"))?,
                        );
                        i += 2;
                    }
                    "--api-version" => {
                        api_version = Some(
                            rest.get(i + 1)
                                .cloned()
                                .ok_or_else(|| anyhow!("warp rotate: --api-version needs value"))?,
                        );
                        i += 2;
                    }
                    "--endpoint" => {
                        let ep = rest
                            .get(i + 1)
                            .cloned()
                            .ok_or_else(|| anyhow!("warp rotate: --endpoint needs host:port"))?;
                        let _ = parse_wg_endpoint(&ep)?;
                        endpoint_override = Some(ep);
                        i += 2;
                    }
                    other => return Err(anyhow!("warp rotate: unknown argument '{other}'")),
                }
            }
            let sf = state_file.ok_or_else(|| {
                anyhow!("warp rotate: missing --state-file <path>")
            })?;
            let path = Path::new(&sf);
            let old = WarpAccountState::load_checked(path, "warp rotate")?;
            let api_ver = api_version
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| (!old.api_version.is_empty()).then_some(old.api_version.as_str()))
                .unwrap_or(DEFAULT_WARP_API_VERSION);

            let new_state = register_single_device(api_ver, endpoint_override.as_deref()).await?;
            let staging_path = Path::new(&format!("{sf}.staging")).to_path_buf();
            save_state_atomic(&staging_path, &new_state)?;

            // Probe real WireGuard connectivity before replacing active state file.
            if let Err(e) = probe_warp_state_handshake(&new_state).await {
                let _ = std::fs::remove_file(&staging_path);
                return Err(anyhow!(
                    "warp rotate: new device probe failed, kept original state untouched: {e}"
                ));
            }

            let prev_path = Path::new(&format!("{sf}.prev")).to_path_buf();
            save_state_atomic(&prev_path, &old)?;
            std::fs::rename(&staging_path, path)?;

            // Best-effort revoke old device.
            if !old.device_id.is_empty() && !old.access_token.is_empty() {
                let del_path = format!("/{api_ver}/reg/{}", old.device_id);
                if let Err(e) =
                    warp_api_request("DELETE", &del_path, Some(&old.access_token), None).await
                {
                    tracing::warn!(
                        old_device_id = %old.device_id,
                        error = %e,
                        "warp rotate: best-effort revocation of old device failed"
                    );
                }
            }
            println!(
                "WARP device rotated: old={} new={} endpoint={} saved={}",
                old.device_id,
                new_state.device_id,
                new_state.endpoint,
                path.display()
            );
            Ok(())
        }
        "status" => {
            let mut state_file: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state-file" | "-f" => {
                        state_file = Some(
                            rest.get(i + 1)
                                .cloned()
                                .ok_or_else(|| anyhow!("warp status: --state-file needs path"))?,
                        );
                        i += 2;
                    }
                    other => return Err(anyhow!("warp status: unknown argument '{other}'")),
                }
            }
            let sf = state_file.ok_or_else(|| {
                anyhow!("warp status: missing --state-file <path>")
            })?;
            let path = Path::new(&sf);
            let state = WarpAccountState::load_checked(path, "warp status")?;
            println!("state_file: {}", path.display());
            println!("schema_version: {}", state.schema_version);
            println!("api_version: {}", state.api_version);
            println!("registered_at: {}", state.registered_at);
            println!("device_id: {}", state.device_id);
            println!("endpoint: {}", state.endpoint);
            println!(
                "addresses.v4: {}",
                state.addresses.v4.as_deref().unwrap_or("-")
            );
            println!(
                "addresses.v6: {}",
                state.addresses.v6.as_deref().unwrap_or("-")
            );
            println!("reserved: {:?}", state.reserved);
            Ok(())
        }
        other => Err(anyhow!(
            "warp: unknown subcommand '{other}' (expected 'register', 'rotate', or 'status')"
        )),
    }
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

    #[tokio::test]
    async fn dns_leak_surfaces_bootstrap_detour_tc_and_cache_isolation() {
        // 1. Leak Surface 5: BootstrapResolver refuses non-endpoint hosts and resolves whitelisted IP/host.
        let boot = crate::dns::BootstrapResolver::new(
            "warp-out#wg",
            vec!["engage.cloudflareclient.com".to_string()],
            None,
        );
        let denied = boot.resolve("evil.example.com", 443).await;
        assert!(denied.is_err());
        assert!(
            denied
                .unwrap_err()
                .to_string()
                .contains("refused non-endpoint host"),
            "expected whitelist refusal"
        );
        // IP literal passes directly.
        let ip_ok = boot.resolve("162.159.192.1", 2408).await.unwrap();
        assert_eq!(ip_ok, vec!["162.159.192.1:2408".parse().unwrap()]);

        // 2. Leak Surfaces 3, 4, 6: DNS server with `detour` routes UDP via detoured outbound,
        //    TC-truncated UDP falls back to TCP over the EXACT SAME detoured outbound,
        //    and cache is isolated per egress_scope!
        struct DnsDetourMock {
            tag: String,
            udp_calls: AtomicUsize,
            tcp_calls: AtomicUsize,
            return_tc_on_udp: bool,
            reply_ip: [u8; 4],
        }
        struct DnsMockUdp {
            reply: tokio::sync::Mutex<Option<Vec<u8>>>,
            return_tc: bool,
            reply_ip: [u8; 4],
        }
        fn make_dns_a_reply(req: &[u8], ip: [u8; 4], tc: bool) -> Vec<u8> {
            // Minimal valid DNS A reply echoing query ID and question section.
            let mut out = Vec::new();
            out.extend_from_slice(&req[0..2]); // ID
            let flags: u16 = if tc { 0x8380 } else { 0x8180 }; // QR=1, RD=1, RA=1, optional TC=1
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            out.extend_from_slice(&(if tc { 0u16 } else { 1u16 }).to_be_bytes()); // ANCOUNT
            out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
            out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
            // Copy question section
            let mut pos = 12;
            while pos < req.len() && req[pos] != 0 {
                pos += 1 + req[pos] as usize;
            }
            let q_end = (pos + 5).min(req.len());
            out.extend_from_slice(&req[12..q_end]);
            if !tc {
                out.extend_from_slice(&[0xC0, 0x0C]); // name pointer to offset 12
                out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
                out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
                out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
                out.extend_from_slice(&ip);
            }
            out
        }
        #[async_trait]
        impl UdpSession for DnsMockUdp {
            async fn send(&self, _dest: &Addr, data: &[u8]) -> Result<()> {
                let resp = make_dns_a_reply(data, self.reply_ip, self.return_tc);
                *self.reply.lock().await = Some(resp);
                Ok(())
            }
            async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
                let resp = self
                    .reply
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| anyhow!("no reply"))?;
                Ok((Addr::Socket("1.1.1.1:53".parse().unwrap()), resp))
            }
        }
        #[async_trait]
        impl Outbound for DnsDetourMock {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &str {
                "warp"
            }
            async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
                bail!("unexpected non-ctx dial_tcp")
            }
            async fn dial_tcp_ctx(&self, _dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
                ctx.constraint.check_tunnel(&self.tag)?;
                self.tcp_calls.fetch_add(1, Ordering::SeqCst);
                let (client, mut server) = tokio::io::duplex(2048);
                let ip = self.reply_ip;
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    if let Ok(len) = server.read_u16().await {
                        let mut req = vec![0u8; len as usize];
                        if server.read_exact(&mut req).await.is_ok() {
                            let resp = make_dns_a_reply(&req, ip, false);
                            let _ = server.write_u16(resp.len() as u16).await;
                            let _ = server.write_all(&resp).await;
                            let _ = server.flush().await;
                        }
                    }
                });
                Ok(Box::pin(client))
            }
            async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
                bail!("unexpected non-ctx dial_udp")
            }
            async fn dial_udp_ctx(
                &self,
                _dest: &Addr,
                ctx: &DialContext,
            ) -> Result<Box<dyn UdpSession>> {
                ctx.constraint.check_tunnel(&self.tag)?;
                self.udp_calls.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(DnsMockUdp {
                    reply: tokio::sync::Mutex::new(None),
                    return_tc: self.return_tc_on_udp,
                    reply_ip: self.reply_ip,
                }))
            }
        }

        let mock_ob = Arc::new(DnsDetourMock {
            tag: "warp-out".into(),
            udp_calls: AtomicUsize::new(0),
            tcp_calls: AtomicUsize::new(0),
            return_tc_on_udp: true,
            reply_ip: [203, 0, 113, 42],
        });
        let mut reg = Registry::default();
        reg.outbounds.insert("warp-out".into(), mock_ob.clone());
        reg.order.push("warp-out".into());

        let dns = crate::dns::DnsClient::new(&json!({
            "dns": {
                "servers": [{
                    "type": "udp",
                    "tag": "warp-dns",
                    "server": "1.1.1.1",
                    "server_port": 53,
                    "detour": "warp-out"
                }],
                "final": "warp-dns"
            }
        }))
        .unwrap();
        dns.attach_registry(reg);

        // Query via DirectOnly vs TunnelOnly scopes -> both hit detoured UDP + TC->TCP fallback,
        // and different egress scopes DO NOT share cache entries!
        let ctx_a = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "scope-a".into(),
            },
            ..Default::default()
        };
        let ctx_b = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "scope-b".into(),
            },
            ..Default::default()
        };
        let ips_a = dns
            .lookup_with_constraint("isolated.test", Some("warp-dns"), "ipv4_only", &ctx_a)
            .await
            .unwrap();
        assert_eq!(ips_a, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);
        assert_eq!(mock_ob.udp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock_ob.tcp_calls.load(Ordering::SeqCst), 1); // TC fallback stayed on detour!

        // Repeat same scope -> cache hit (no new upstream calls).
        let _ = dns
            .lookup_with_constraint("isolated.test", Some("warp-dns"), "ipv4_only", &ctx_a)
            .await
            .unwrap();
        assert_eq!(mock_ob.udp_calls.load(Ordering::SeqCst), 1);

        // Different scope -> cache miss (isolated!), triggers new upstream call.
        let _ = dns
            .lookup_with_constraint("isolated.test", Some("warp-dns"), "ipv4_only", &ctx_b)
            .await
            .unwrap();
        assert_eq!(mock_ob.udp_calls.load(Ordering::SeqCst), 2);
        assert_eq!(mock_ob.tcp_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn route_resolve_explicit_server_fail_closed_for_tunnel() {
        let mut reg = Registry::default();
        let warp_mock = MockOutbound::new("warp-out", "warp", false, Duration::ZERO);
        reg.outbounds.insert("warp-out".into(), warp_mock);
        reg.order.push("warp-out".into());

        // Hosts server with no entry for missing.test -> resolve fails.
        let cfg = json!({
            "dns": {
                "servers": [{ "type": "hosts", "tag": "empty-hosts", "predefined": {} }],
                "final": "empty-hosts"
            },
            "route": {
                "final": "warp-out",
                "rules": [
                    { "action": "resolve", "server": "empty-hosts" }
                ]
            }
        });
        let router = crate::route::Router::new(&cfg, reg).unwrap();
        let res = router
            .route_decision(
                "in",
                &Addr::Domain("missing.test".into(), 443),
                &crate::route::RouteContext::default(),
            )
            .await;
        assert!(res.is_err());
        assert!(
            res.unwrap_err().to_string().contains("fail-closed"),
            "expected fail-closed error when explicit resolve server fails for tunnel outbound"
        );
    }

    #[test]
    fn warp_registration_parser_and_atomic_save_0600() {
        let kp = crate::generate::generate_wg_keypair();
        let peer_pub = dummy_key(7);
        // client_id base64 for bytes [215, 69, 233] => "10Xp"
        let sample_resp = json!({
            "id": "dev-1234",
            "token": "tok-secret",
            "config": {
                "client_id": STANDARD.encode([215u8, 69, 233]),
                "peers": [{
                    "public_key": peer_pub,
                    "endpoint": { "host": "engage.cloudflareclient.com:0" }
                }],
                "interface": {
                    "addresses": {
                        "v4": "172.16.0.2",
                        "v6": "2606:4700:110:8a36:dfab:1234:5678:9abc"
                    }
                }
            }
        });
        let state = parse_warp_reg_response(
            &sample_resp,
            "v0a2158",
            &kp.private_key,
            &kp.public_key,
            None,
        )
        .unwrap();
        assert_eq!(state.device_id, "dev-1234");
        assert_eq!(state.reserved, [215, 69, 233]);
        assert_eq!(state.endpoint, "engage.cloudflareclient.com:2408");
        assert_eq!(state.addresses.v4.as_deref(), Some("172.16.0.2/32"));
        assert_eq!(
            state.addresses.v6.as_deref(),
            Some("2606:4700:110:8a36:dfab:1234:5678:9abc/128")
        );

        // Short client_id (<3 bytes) -> loud fail (never fabricate reserved!)
        let mut bad_cid = sample_resp.clone();
        bad_cid["config"]["client_id"] = json!(STANDARD.encode([1u8, 2]));
        assert!(parse_warp_reg_response(&bad_cid, "v0a2158", &kp.private_key, &kp.public_key, None)
            .is_err());

        // Atomic save creates 0700 parent dir + 0600 file and passes load_checked.
        let dir = std::env::temp_dir()
            .join(format!("warp-save-test-{}", std::process::id()))
            .join("nested");
        let file = dir.join("warp-account.json");
        save_state_atomic(&file, &state).unwrap();
        let loaded = WarpAccountState::load_checked(&file, "test").unwrap();
        assert_eq!(loaded.reserved, [215, 69, 233]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fmode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            let dmode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(fmode, 0o600);
            assert_eq!(dmode, 0o700);
        }
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    #[tokio::test]
    async fn warp_cli_anti_abuse_and_overwrite_guard() {
        // Anti-abuse: --count rejected loudly.
        let err = run_cli(&[
            "register".into(),
            "--output".into(),
            "/tmp/x.json".into(),
            "--count".into(),
            "10".into(),
        ])
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("prohibited"), "{err}");

        // Existing file without --force rejected loudly.
        let file = std::env::temp_dir().join(format!("warp-exists-{}.json", std::process::id()));
        std::fs::write(&file, "{}").unwrap();
        let err = run_cli(&[
            "register".into(),
            "--output".into(),
            file.to_string_lossy().into_owned(),
        ])
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("already exists"), "{err}");
        let _ = std::fs::remove_file(&file);
    }

    #[tokio::test]
    async fn p0_1_wg_dial_tcp_and_rotate_probe_fail_on_dead_endpoint() {
        // Bind a UDP socket on loopback that never speaks WireGuard, ensuring dead peer.
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_ep = blackhole.local_addr().unwrap();
        let kp = crate::generate::generate_wg_keypair();
        let peer_kp = crate::generate::generate_wg_keypair();
        let dead_state = WarpAccountState {
            schema_version: 1,
            api_version: "v0a2158".into(),
            device_id: "dead-dev".into(),
            access_token: "dead-tok".into(),
            private_key: kp.private_key.clone(),
            public_key: kp.public_key.clone(),
            peer_public_key: peer_kp.public_key.clone(),
            client_id: "AAAA".into(),
            reserved: [0, 0, 0],
            endpoint: dead_ep.to_string(),
            addresses: WarpAccountAddresses {
                v4: Some("172.16.0.2/32".into()),
                v6: None,
            },
            registered_at: "2026-12-30T00:00:00Z".into(),
        };
        let res = probe_warp_state_handshake_with_timeout(
            &dead_state,
            Duration::from_millis(350),
        )
        .await;
        assert!(
            res.is_err(),
            "probe_warp_state_handshake must fail against a dead/unreachable WG endpoint"
        );
    }

    #[tokio::test]
    async fn p0_2_warp_dual_tcp_and_udp_force_tunnel_dns_and_block_local_or_undetoured() {
        use std::sync::atomic::AtomicUsize;

        // Mock WG outbound that intercepts 1.1.1.1:53 UDP DNS queries and answers 198.51.100.7.
        struct TunnelDnsWgMock {
            tag: String,
            dns_queries: AtomicUsize,
            tcp_dials: AtomicUsize,
            udp_dials: AtomicUsize,
        }
        struct MockTunnelDnsUdp {
            reply: tokio::sync::Mutex<Option<Vec<u8>>>,
        }
        fn build_a_reply(req: &[u8], ip: [u8; 4]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&req[0..2]);
            out.extend_from_slice(&0x8180u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            let mut pos = 12;
            while pos < req.len() && req[pos] != 0 {
                pos += 1 + req[pos] as usize;
            }
            let q_end = (pos + 5).min(req.len());
            out.extend_from_slice(&req[12..q_end]);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip);
            out
        }
        #[async_trait]
        impl UdpSession for MockTunnelDnsUdp {
            async fn send(&self, _dest: &Addr, data: &[u8]) -> Result<()> {
                let resp = build_a_reply(data, [198, 51, 100, 7]);
                *self.reply.lock().await = Some(resp);
                Ok(())
            }
            async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
                let resp = self
                    .reply
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| anyhow!("no dns reply"))?;
                Ok((Addr::Socket("1.1.1.1:53".parse().unwrap()), resp))
            }
        }
        struct DummyAppUdp;
        #[async_trait]
        impl UdpSession for DummyAppUdp {
            async fn send(&self, _dest: &Addr, _data: &[u8]) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
                Err(anyhow!("closed"))
            }
        }
        #[async_trait]
        impl Outbound for TunnelDnsWgMock {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &str {
                "wireguard"
            }
            async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
                bail!("unexpected non-ctx dial_tcp")
            }
            async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
                ctx.constraint.check_tunnel(&self.tag)?;
                assert_eq!(dest.to_string(), "198.51.100.7:443");
                self.tcp_dials.fetch_add(1, Ordering::SeqCst);
                let (c, _s) = tokio::io::duplex(64);
                Ok(Box::pin(c))
            }
            async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
                bail!("unexpected non-ctx dial_udp")
            }
            async fn dial_udp_ctx(
                &self,
                dest: &Addr,
                ctx: &DialContext,
            ) -> Result<Box<dyn UdpSession>> {
                ctx.constraint.check_tunnel(&self.tag)?;
                if let Addr::Socket(sa) = dest {
                    if sa.port() == 53 {
                        self.dns_queries.fetch_add(1, Ordering::SeqCst);
                        return Ok(Box::new(MockTunnelDnsUdp {
                            reply: tokio::sync::Mutex::new(None),
                        }));
                    }
                    assert_eq!(sa.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
                }
                self.udp_dials.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(DummyAppUdp))
            }
        }

        // Case 1: dns.final is an undetoured UDP server (e.g. 223.5.5.5) -> warp-dual MUST ignore it
        // and force tunnel DNS over wg_ob for BOTH TCP and UDP!
        let dns_undetoured = Arc::new(
            crate::dns::DnsClient::new(&json!({
                "dns": {
                    "servers": [
                        { "type": "udp", "tag": "ali", "server": "223.5.5.5", "server_port": 53 },
                        { "type": "local", "tag": "sys" }
                    ],
                    "rules": [
                        { "domain": ["leak-rule.test"], "server": "sys" }
                    ],
                    "final": "ali"
                }
            }))
            .unwrap(),
        );
        let wg_mock = Arc::new(TunnelDnsWgMock {
            tag: "warp-out#wg".into(),
            dns_queries: AtomicUsize::new(0),
            tcp_dials: AtomicUsize::new(0),
            udp_dials: AtomicUsize::new(0),
        });
        let w = WarpOutbound {
            tag: "warp-out".into(),
            mode: WarpMode::WarpDual,
            direct_tag: None,
            direct_ob: None,
            wg_ob: wg_mock.clone(),
            inner_wg: None,
            wg_tag: "warp-out#wg".into(),
            dns_server: None,
            happy_eyeballs_delay: Duration::from_millis(25),
            dns: std::sync::Mutex::new(Some(dns_undetoured.clone())),
            endpoint_raw: "162.159.192.1:2408".into(),
            allowed_ips_summary: String::new(),
            local_summary: String::new(),
        };

        let ctx_v4 = DialContext {
            constraint: EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::TunnelOnly {
                    tag: "warp-out".into(),
                }),
            },
            ..Default::default()
        };
        // TCP domain dial -> forces tunnel DNS through wg_mock!
        w.dial_tcp_ctx(&Addr::Domain("dual-tcp.test".into(), 443), &ctx_v4)
            .await
            .unwrap();
        assert_eq!(wg_mock.dns_queries.load(Ordering::SeqCst), 1);
        assert_eq!(wg_mock.tcp_dials.load(Ordering::SeqCst), 1);

        // UDP domain dial -> ALSO forces tunnel DNS through wg_mock!
        let _udp = w
            .dial_udp_ctx(&Addr::Domain("dual-udp.test".into(), 5353), &ctx_v4)
            .await
            .unwrap();
        assert_eq!(wg_mock.dns_queries.load(Ordering::SeqCst), 2);
        assert_eq!(wg_mock.udp_dials.load(Ordering::SeqCst), 1);

        // Case 2: DnsClient directly called with TunnelOnly rejects local primary,
        // undetoured UDP primary, and dns.rules[] pointing to local!
        let tunnel_ctx = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "warp-out#wg".into(),
            },
            ..Default::default()
        };
        let err_udp = dns_undetoured
            .lookup_with_constraint("any.test", None, "ipv4_only", &tunnel_ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err_udp.contains("no detour"), "expected undetoured refusal: {err_udp}");
        let err_rule = dns_undetoured
            .lookup_with_constraint("leak-rule.test", None, "ipv4_only", &tunnel_ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(err_rule.contains("type=local"), "expected rule local refusal: {err_rule}");
        let err_explicit = dns_undetoured
            .lookup_with_constraint("any.test", Some("sys"), "ipv4_only", &tunnel_ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_explicit.contains("type=local"),
            "expected explicit local refusal: {err_explicit}"
        );
    }

    #[tokio::test]
    async fn step_b_c3_default_dial_ctx_fail_closed_and_a_p1_1_remote_inbound_ctx() {
        use std::sync::Mutex as StdMutex;
        struct UnconstrainedOnlyOutbound {
            tag: String,
        }
        #[async_trait]
        impl Outbound for UnconstrainedOnlyOutbound {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &str {
                "dummy"
            }
            async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
                let (a, _b) = tokio::io::duplex(64);
                Ok(Box::pin(a))
            }
            async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
                Err(anyhow!("dummy udp unsupported"))
            }
        }

        let ob = UnconstrainedOnlyOutbound {
            tag: "dummy".into(),
        };
        let target = Addr::Socket("1.1.1.1:443".parse().unwrap());
        // Unconstrained delegates to dial_tcp
        assert!(ob.dial_tcp_ctx(&target, &DialContext::default()).await.is_ok());
        // Constrained MUST fail-closed (C3)
        let constrained = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "dummy".into(),
            },
            ..Default::default()
        };
        let err_tcp = ob.dial_tcp_ctx(&target, &constrained).await.err().unwrap().to_string();
        assert!(err_tcp.contains("fail-closed"), "expected C3 fail-closed tcp error: {err_tcp}");
        let err_udp = ob.dial_udp_ctx(&target, &constrained).await.err().unwrap().to_string();
        assert!(err_udp.contains("fail-closed"), "expected C3 fail-closed udp error: {err_udp}");

        // A-P1-1: remote inbound `route_and_copy_with_permit` / `route_with_ctx` preserves
        // inbound_tag, EgressConstraint::TunnelOnly, and RuleAction::Resolve final_dest!
        struct CaptureOutbound {
            tag: String,
            seen: StdMutex<Vec<(Addr, DialContext)>>,
        }
        #[async_trait]
        impl Outbound for CaptureOutbound {
            fn tag(&self) -> &str {
                &self.tag
            }
            fn kind(&self) -> &str {
                "tor"
            }
            async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
                Err(anyhow!("unconstrained dial_tcp must not be called"))
            }
            async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
                self.seen.lock().unwrap().push((dest.clone(), ctx.clone()));
                let (a, _b) = tokio::io::duplex(64);
                Ok(Box::pin(a))
            }
        }

        let cap = Arc::new(CaptureOutbound {
            tag: "tor-out".into(),
            seen: StdMutex::new(Vec::new()),
        });
        let mut reg = Registry::default();
        reg.order.push("tor-out".into());
        reg.outbounds.insert("tor-out".into(), cap.clone());
        let router = crate::route::Router::new(
            &json!({
                "dns": {
                    "servers": [{
                        "type": "hosts",
                        "tag": "h",
                        "predefined": { "resolved.test": ["203.0.113.42"] }
                    }]
                },
                "route": {
                    "rules": [
                        { "domain": ["resolved.test"], "action": "resolve", "server": "h" },
                        { "inbound": ["vless-a", "hy2-b"], "outbound": "tor-out" }
                    ],
                    "final": "tor-out"
                }
            }),
            reg,
        )
        .unwrap();

        let (ob1, dest1, ctx1) = router
            .route_with_ctx("vless-a", &Addr::Domain("resolved.test".into(), 443), "tcp")
            .await
            .unwrap();
        assert_eq!(dest1, Addr::Socket("203.0.113.42:443".parse().unwrap()));
        assert_eq!(ctx1.inbound_tag.as_deref(), Some("vless-a"));
        assert_eq!(
            ctx1.constraint,
            EgressConstraint::TunnelOnly {
                tag: "tor-out".into()
            }
        );
        let _ = ob1.dial_tcp_ctx(&dest1, &ctx1).await.unwrap();

        let (ob2, dest2, ctx2) = router
            .route_with_ctx("hy2-b", &Addr::Domain("foo.onion".into(), 80), "tcp")
            .await
            .unwrap();
        assert_eq!(dest2, Addr::Domain("foo.onion".into(), 80));
        assert_eq!(ctx2.inbound_tag.as_deref(), Some("hy2-b"));
        let _ = ob2.dial_tcp_ctx(&dest2, &ctx2).await.unwrap();

        let seen = cap.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].1.inbound_tag.as_deref(), Some("vless-a"));
        assert_eq!(seen[1].1.inbound_tag.as_deref(), Some("hy2-b"));
    }

    #[tokio::test]
    async fn step_b_a_p1_2_bootstrap_dns_tag_wired_and_isolated_cache() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Bind a real local TCP DNS stub returning 198.51.100.77 for warp.endpoint.test
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                let hits_bg = hits_bg.clone();
                tokio::spawn(async move {
                    let Ok(len) = s.read_u16().await else { return };
                    let mut buf = vec![0u8; len as usize];
                    if s.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let id = u16::from_be_bytes([buf[0], buf[1]]);
                    let qname = {
                        let mut p = 12;
                        let mut parts = Vec::new();
                        while p < buf.len() && buf[p] != 0 {
                            let l = buf[p] as usize;
                            p += 1;
                            if p + l <= buf.len() {
                                parts.push(String::from_utf8_lossy(&buf[p..p + l]).to_string());
                            }
                            p += l;
                        }
                        parts.join(".")
                    };
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&id.to_be_bytes());
                    resp.extend_from_slice(&[
                        0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                    ]);
                    for part in qname.split('.') {
                        resp.push(part.len() as u8);
                        resp.extend_from_slice(part.as_bytes());
                    }
                    resp.push(0);
                    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
                    resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&[198, 51, 100, 77]);
                    let _ = s.write_u16(resp.len() as u16).await;
                    let _ = s.write_all(&resp).await;
                    let _ = s.flush().await;
                });
            }
        });

        let dns = Arc::new(
            crate::dns::DnsClient::new(&json!({
                "dns": {
                    "servers": [
                        {
                            "type": "tcp",
                            "tag": "boot-dns",
                            "server": addr.ip().to_string(),
                            "server_port": addr.port(),
                            "strategy": "ipv4_only"
                        }
                    ],
                    "final": "boot-dns"
                }
            }))
            .unwrap(),
        );

        let cfg = json!({
            "type": "warp",
            "tag": "warp-out",
            "mode": "warp-dual",
            "bootstrap_dns": "boot-dns",
            "wireguard": {
                "private_key": dummy_key(1),
                "peer_public_key": dummy_key(2),
                "endpoint": "warp.endpoint.test:2408",
                "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
            }
        });
        let reg = Registry::default();
        let ob = WarpOutbound::from_config(&cfg, &reg).unwrap();
        ob.attach_dns(dns.clone());

        let wg = ob.inner_wg().unwrap();
        let resolver = wg.bootstrap_resolver();
        // Whitelisted host resolves via `boot-dns` tag (A-P1-2)
        let addrs = resolver.resolve("warp.endpoint.test", 2408).await.unwrap();
        assert_eq!(addrs, vec!["198.51.100.77:2408".parse::<SocketAddr>().unwrap()]);
        let hits_after_first = hits.load(Ordering::SeqCst);
        assert!(hits_after_first >= 1);
        // Second resolve hits persistent BootstrapResolver cache (A-P2-2)
        let addrs2 = resolver.resolve("warp.endpoint.test", 2408).await.unwrap();
        assert_eq!(addrs2, addrs);
        assert_eq!(hits.load(Ordering::SeqCst), hits_after_first);
        // Non-whitelisted host is refused
        assert!(resolver.resolve("evil.example.com", 443).await.is_err());
        // DnsClient cache was NOT polluted by bootstrap lookup (normal lookup must still hit upstream)
        let _ = dns
            .lookup_with("warp.endpoint.test", Some("boot-dns"), "ipv4_only")
            .await
            .unwrap();
        assert!(hits.load(Ordering::SeqCst) > hits_after_first);

        srv.abort();
    }

    #[tokio::test]
    async fn step_b_a_p1_3_selector_detour_and_three_antiloop_bypasses() {
        // 1. Validate all 3 anti-loop bypasses are rejected by `validate_warp_and_dns_cross_refs`
        let mut kinds = HashMap::new();
        kinds.insert("direct".into(), "direct".into());
        kinds.insert("warp-out".into(), "warp".into());
        kinds.insert("proxy-group".into(), "selector".into());
        let tags: HashSet<String> = kinds.keys().cloned().collect();

        // Bypass A: legacy `address` field with domain host detouring to warp-out
        let cfg_legacy = json!({
            "dns": {
                "servers": [
                    { "tag": "cf-legacy", "address": "https://cloudflare-dns.com/dns-query", "detour": "warp-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                {
                    "type": "warp",
                    "tag": "warp-out",
                    "mode": "warp-dual",
                    "dns_server": "cf-legacy",
                    "wireguard": {
                        "private_key": dummy_key(1),
                        "peer_public_key": dummy_key(2),
                        "endpoint": "162.159.192.1:2408",
                        "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
                    }
                }
            ]
        });
        let err_a = validate_warp_and_dns_cross_refs(&cfg_legacy, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(err_a.contains("IP literal"), "legacy address bypass not caught: {err_a}");

        // Bypass B: omitted `warp.dns_server`, `dns.final` has domain host detouring to warp-out
        let cfg_final = json!({
            "dns": {
                "servers": [
                    { "type": "https", "tag": "cf-dom", "server": "cloudflare-dns.com", "detour": "warp-out" }
                ],
                "final": "cf-dom"
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                {
                    "type": "warp",
                    "tag": "warp-out",
                    "mode": "warp-dual",
                    "wireguard": {
                        "private_key": dummy_key(1),
                        "peer_public_key": dummy_key(2),
                        "endpoint": "162.159.192.1:2408",
                        "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
                    }
                }
            ]
        });
        let err_b = validate_warp_and_dns_cross_refs(&cfg_final, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(err_b.contains("IP literal"), "dns.final bypass not caught: {err_b}");

        // Bypass C: indirect cycle through selector (`proxy-group` -> `warp-out`)
        let cfg_indirect = json!({
            "dns": {
                "servers": [
                    { "type": "https", "tag": "cf-ind", "server": "cloudflare-dns.com", "detour": "proxy-group" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "selector", "tag": "proxy-group", "outbounds": ["warp-out", "direct"] },
                {
                    "type": "warp",
                    "tag": "warp-out",
                    "mode": "warp-dual",
                    "dns_server": "cf-ind",
                    "wireguard": {
                        "private_key": dummy_key(1),
                        "peer_public_key": dummy_key(2),
                        "endpoint": "162.159.192.1:2408",
                        "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
                    }
                }
            ]
        });
        let err_c = validate_warp_and_dns_cross_refs(&cfg_indirect, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(err_c.contains("IP literal"), "indirect selector dns bypass not caught: {err_c}");

        // Indirect bootstrap_dns cycle through selector
        let cfg_boot_ind = json!({
            "dns": {
                "servers": [
                    { "type": "udp", "tag": "boot-loop", "server": "1.1.1.1", "detour": "proxy-group" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "selector", "tag": "proxy-group", "outbounds": ["warp-out", "direct"] },
                {
                    "type": "warp",
                    "tag": "warp-out",
                    "mode": "warp-dual",
                    "bootstrap_dns": "boot-loop",
                    "wireguard": {
                        "private_key": dummy_key(1),
                        "peer_public_key": dummy_key(2),
                        "endpoint": "162.159.192.1:2408",
                        "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
                    }
                }
            ]
        });
        let err_boot = validate_warp_and_dns_cross_refs(&cfg_boot_ind, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(err_boot.contains("bootstrap_dns"), "indirect bootstrap_dns loop not caught: {err_boot}");

        // 2. Runtime: dns.servers[].detour pointing to selector works when warp-out is selected,
        //    and fails closed under TunnelOnly when selector switches to direct!
        let mock_warp = MockOutbound::new("warp-out", "warp", false, Duration::ZERO);
        let direct_ob = crate::outbound_basic::build(
            &json!({ "type": "direct", "tag": "direct" }),
            &Registry::default(),
        )
        .unwrap()
        .unwrap();
        let mut reg = Registry::default();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct_ob);
        reg.order.push("warp-out".into());
        reg.outbounds.insert("warp-out".into(), mock_warp.clone());
        let sel = crate::outbound_basic::build(
            &json!({
                "type": "selector",
                "tag": "proxy-group",
                "outbounds": ["warp-out", "direct"],
                "default": "warp-out"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        reg.order.push("proxy-group".into());
        reg.outbounds.insert("proxy-group".into(), sel.clone());

        let tunnel_group_ctx = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "proxy-group".into(),
            },
            ..Default::default()
        };
        let target = Addr::Socket("1.1.1.1:443".parse().unwrap());
        // With warp-out selected, selector remaps TunnelOnly("proxy-group") -> TunnelOnly("warp-out")
        assert!(sel.dial_tcp_ctx(&target, &tunnel_group_ctx).await.is_ok());
        assert_eq!(mock_warp.tcp_calls.load(Ordering::SeqCst), 1);

        // Switch selector to direct -> TunnelOnly MUST fail closed!
        sel.group_select("direct").unwrap().unwrap();
        let err_sel = sel
            .dial_tcp_ctx(&target, &tunnel_group_ctx)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            err_sel.contains("forbids direct"),
            "expected selector TunnelOnly->direct fail-closed: {err_sel}"
        );
    }

    #[tokio::test]
    async fn step_b_a_p1_4_c4_wg_domain_fail_closed_and_c5_udp_recv_notify_and_sibling() {
        // 1. A-P1-4 / C4: WgOutbound without DnsClient refuses Addr::Domain fail-closed (no bare resolve())
        let wg = WgOutbound::from_parts(
            "wg-test".into(),
            [1u8; 32],
            vec![WgPeer {
                public_key: [2u8; 32],
                endpoint: Some(Addr::Socket("127.0.0.1:2408".parse().unwrap())),
                allowed_ips: vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)],
                preshared_key: None,
                keepalive: None,
                reserved: [0; 3],
            }],
            vec![IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2))],
            1280,
            0,
            Duration::from_secs(30),
            true,
        );
        let ctx_v4 = DialContext {
            constraint: EgressConstraint::FamilyBound {
                family: IpFamily::V4,
                target: Box::new(EgressConstraint::TunnelOnly {
                    tag: "wg-test".into(),
                }),
            },
            ..Default::default()
        };
        let err_tcp = wg
            .dial_tcp_ctx(&Addr::Domain("example.com".into(), 443), &ctx_v4)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            err_tcp.contains("without attached DnsClient"),
            "expected wg domain fail-closed without dns: {err_tcp}"
        );
        let err_udp = wg
            .dial_udp_ctx(&Addr::Domain("example.com".into(), 53), &ctx_v4)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            err_udp.contains("without attached DnsClient"),
            "expected wg udp domain fail-closed without dns: {err_udp}"
        );

        // Attach hosts DNS returning IPv6 only -> WgOutbound + WgConstrainedUdpSession MUST enforce
        // FamilyBound(V4) on Addr::Domain!
        let hosts_dns = Arc::new(
            crate::dns::DnsClient::new(&json!({
                "servers": [{
                    "type": "hosts",
                    "tag": "h",
                    "predefined": {
                        "v6only.test": ["2606:4700:4700::1111"],
                        "v4ok.test": ["1.1.1.1"]
                    }
                }]
            }))
            .unwrap(),
        );
        wg.attach_dns(hosts_dns);
        let err_fam = wg
            .dial_tcp_ctx(&Addr::Domain("v6only.test".into(), 443), &ctx_v4)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            !err_fam.is_empty(),
            "expected v6only under V4 constraint to fail"
        );
        // Open UDP session on v4 socket, then send to Domain("v6only.test") -> MUST fail family check (C4)!
        let udp_sess = wg
            .dial_udp_ctx(&Addr::Socket("1.1.1.1:53".parse().unwrap()), &ctx_v4)
            .await
            .unwrap();
        let err_send_dom = udp_sess
            .send(&Addr::Domain("v6only.test".into(), 53), b"hi")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !err_send_dom.is_empty(),
            "expected WgConstrainedUdpSession::send to reject v6only domain under V4 constraint"
        );

        // 2. C5: WarpUdpSession::recv Notify race & single-family error must NOT kill healthy sibling!
        struct ScriptedUdpSession {
            rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<(Addr, Vec<u8>)>>>,
        }
        #[async_trait]
        impl UdpSession for ScriptedUdpSession {
            async fn send(&self, _dest: &Addr, _data: &[u8]) -> Result<()> {
                Ok(())
            }
            async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
                self.rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .unwrap_or_else(|| Err(anyhow!("closed")))
            }
        }
        let (tx4, rx4) = tokio::sync::mpsc::channel(4);
        let (tx6, rx6) = tokio::sync::mpsc::channel(4);
        let s4: Arc<dyn UdpSession> = Arc::new(ScriptedUdpSession {
            rx: tokio::sync::Mutex::new(rx4),
        });
        let s6: Arc<dyn UdpSession> = Arc::new(ScriptedUdpSession {
            rx: tokio::sync::Mutex::new(rx6),
        });

        let dummy_wg = MockOutbound::new("warp#wg", "wireguard", false, Duration::ZERO);
        let agg = Arc::new(WarpUdpSession {
            tag: "warp-test".into(),
            v4_policy: None,
            v6_policy: None,
            forced_family: None,
            inbound_tag: None,
            v4_sess: tokio::sync::Mutex::new(Some(s4)),
            v6_sess: tokio::sync::Mutex::new(Some(s6)),
            dns: None,
            dns_server: None,
            mode: WarpMode::WarpDual,
            direct_tag: None,
            wg_tag: "warp#wg".into(),
            wg_ob: dummy_wg,
            notify_ready: tokio::sync::Notify::new(),
        });

        // v4 errors, v6 delivers packet -> aggregate recv() must NOT die on v4 Err, must return v6 pkt!
        tx4.send(Err(anyhow!("v4 family broken"))).await.unwrap();
        let expected_v6 = Addr::Socket("[2606:4700:4700::1111]:53".parse::<SocketAddr>().unwrap());
        tx6.send(Ok((expected_v6.clone(), b"v6-alive".to_vec())))
            .await
            .unwrap();
        let (got_addr, got_data) = tokio::time::timeout(Duration::from_secs(2), agg.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_addr, expected_v6);
        assert_eq!(got_data, b"v6-alive");

        // Now test Notify wakeup from (None, None) -> concurrent insert + notify_waiters()
        let agg2 = Arc::new(WarpUdpSession {
            tag: "warp-test2".into(),
            v4_policy: None,
            v6_policy: None,
            forced_family: None,
            inbound_tag: None,
            v4_sess: tokio::sync::Mutex::new(None),
            v6_sess: tokio::sync::Mutex::new(None),
            dns: None,
            dns_server: None,
            mode: WarpMode::WarpDual,
            direct_tag: None,
            wg_tag: "warp#wg".into(),
            wg_ob: MockOutbound::new("warp#wg", "wireguard", false, Duration::ZERO),
            notify_ready: tokio::sync::Notify::new(),
        });
        let (tx_late, rx_late) = tokio::sync::mpsc::channel(4);
        let s_late: Arc<dyn UdpSession> = Arc::new(ScriptedUdpSession {
            rx: tokio::sync::Mutex::new(rx_late),
        });
        let agg2_c = agg2.clone();
        let recv_task = tokio::spawn(async move { agg2_c.recv().await });
        tokio::task::yield_now().await;
        {
            *agg2.v4_sess.lock().await = Some(s_late);
            agg2.notify_ready.notify_waiters();
        }
        let expected_v4 = Addr::Socket("1.1.1.1:53".parse::<SocketAddr>().unwrap());
        tx_late
            .send(Ok((expected_v4.clone(), b"woke-up".to_vec())))
            .await
            .unwrap();
        let (a, d) = tokio::time::timeout(Duration::from_secs(2), recv_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(a, expected_v4);
        assert_eq!(d, b"woke-up");
    }

    #[tokio::test]
    async fn step_c_c6_direct_dns_fail_closed_and_c7_c8_c9_ap2_1_ap2_3_ap3_1() {
        // 1. C6: Direct without attached DnsClient MUST fail closed under constrained DialContext,
        //    and with attached DnsClient resolves via DnsClient (not OS lookup_host).
        let direct = crate::outbound_basic::build(
            &json!({ "type": "direct", "tag": "direct" }),
            &Registry::default(),
        )
        .unwrap()
        .unwrap();
        let constrained_direct = DialContext {
            constraint: EgressConstraint::DirectOnly {
                tag: "direct".into(),
            },
            ..Default::default()
        };
        let err_c6 = direct
            .dial_tcp_ctx(
                &Addr::Domain("unattached.test".into(), 443),
                &constrained_direct,
            )
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            err_c6.contains("without attached DnsClient"),
            "expected C6 fail-closed without DnsClient: {err_c6}"
        );

        // Attach hosts DnsClient pointing to a loopback TCP listener -> Direct resolves via DnsClient!
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ln_port = ln.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = ln.accept().await;
        });
        let hosts_dns = Arc::new(
            crate::dns::DnsClient::new(&json!({
                "dns": {
                    "servers": [{
                        "type": "hosts",
                        "tag": "h",
                        "predefined": { "loopback.direct.test": ["127.0.0.1"] }
                    }]
                }
            }))
            .unwrap(),
        );
        direct.attach_dns(hosts_dns);
        let stream = direct
            .dial_tcp_ctx(
                &Addr::Domain("loopback.direct.test".into(), ln_port),
                &constrained_direct,
            )
            .await
            .unwrap();
        drop(stream);
        accept_task.abort();

        // 2. C7: Non-dual default `direct_outbound = "direct"` loud-fails when "direct" is absent;
        //    bounded durations and MTU/reserved reject out-of-range values.
        let cfg_missing_direct = json!({
            "outbounds": [{
                "type": "warp",
                "tag": "warp-out",
                "mode": "native4-warp6",
                "wireguard": {
                    "private_key": dummy_key(1),
                    "peer_public_key": dummy_key(2),
                    "endpoint": "162.159.192.1:2408",
                    "address": ["2606:4700:110::2/128"]
                }
            }]
        });
        let mut kinds_no_direct = HashMap::new();
        kinds_no_direct.insert("warp-out".into(), "warp".into());
        let tags_no_direct: HashSet<String> = kinds_no_direct.keys().cloned().collect();
        let err_no_direct =
            validate_warp_and_dns_cross_refs(&cfg_missing_direct, &kinds_no_direct, &tags_no_direct)
                .unwrap_err()
                .to_string();
        assert!(
            err_no_direct.contains("direct_outbound 'direct' not found"),
            "expected C7 loud fail when default direct outbound absent: {err_no_direct}"
        );
        // Out-of-range happy_eyeballs_delay / udp_timeout / mtu / reserved
        let mut bad_he = json!({
            "type": "warp",
            "tag": "warp-out",
            "mode": "warp-dual",
            "happy_eyeballs_delay": "1ms",
            "wireguard": {
                "private_key": dummy_key(1),
                "peer_public_key": dummy_key(2),
                "endpoint": "162.159.192.1:2408",
                "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
            }
        });
        assert!(parse_warp_config(&bad_he, "bad_he").is_err());
        bad_he["happy_eyeballs_delay"] = json!("250ms");
        bad_he["udp_timeout"] = json!("1s");
        assert!(parse_warp_config(&bad_he, "bad_udp").is_err());
        bad_he["udp_timeout"] = json!("300s");
        bad_he["wireguard"]["mtu"] = json!(100);
        assert!(parse_warp_config(&bad_he, "bad_mtu").is_err());
        bad_he["wireguard"]["mtu"] = json!(1280);
        bad_he["wireguard"]["reserved"] = json!([1, 2]);
        assert!(parse_warp_config(&bad_he, "bad_res").is_err());

        // 3. C8: Manual Debug redacts private_key, access_token, preshared_key.
        let secret_state = WarpAccountState {
            schema_version: 1,
            api_version: "v0a2158".into(),
            registered_at: "2026-12-30T00:00:00.000Z".into(),
            device_id: "dev-1".into(),
            access_token: "SUPER_SECRET_TOKEN_XYZ".into(),
            client_id: "AAAA".into(),
            private_key: "SUPER_SECRET_PRIVKEY_ABC".into(),
            public_key: "PUBKEY_OK".into(),
            peer_public_key: "PEERPUB_OK".into(),
            endpoint: "162.159.192.1:2408".into(),
            addresses: WarpAccountAddresses {
                v4: Some("172.16.0.2/32".into()),
                v6: Some("2606:4700:110::2/128".into()),
            },
            reserved: [1, 2, 3],
        };
        let dbg_state = format!("{secret_state:?}");
        assert!(!dbg_state.contains("SUPER_SECRET_TOKEN_XYZ"));
        assert!(!dbg_state.contains("SUPER_SECRET_PRIVKEY_ABC"));
        assert!(dbg_state.contains("<redacted>"));

        let parsed_secret = parse_warp_config(
            &json!({
                "type": "warp",
                "tag": "warp-out",
                "mode": "warp-dual",
                "wireguard": {
                    "private_key": dummy_key(99),
                    "peer_public_key": dummy_key(2),
                    "pre_shared_key": dummy_key(77),
                    "endpoint": "162.159.192.1:2408",
                    "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
                }
            }),
            "secret_cfg",
        )
        .unwrap();
        let dbg_cfg = format!("{parsed_secret:?}");
        assert!(!dbg_cfg.contains("99, 99, 99"));
        assert!(!dbg_cfg.contains("77, 77, 77"));
        assert!(dbg_cfg.contains("<redacted>"));

        // 4. A-P2-1: save_state_atomic (0600 + create_new + O_NOFOLLOW) and load_checked symlink refusal
        let tmp_dir = std::env::temp_dir().join(format!(
            "singbox-warp-ap2-1-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let state_path = tmp_dir.join("warp.json");
        save_state_atomic(&state_path, &secret_state).unwrap();
        let loaded = WarpAccountState::load_checked(&state_path, "test").unwrap();
        assert_eq!(loaded.device_id, "dev-1");
        #[cfg(unix)]
        {
            let link_path = tmp_dir.join("warp-link.json");
            std::os::unix::fs::symlink(&state_path, &link_path).unwrap();
            let err_sym = WarpAccountState::load_checked(&link_path, "test")
                .unwrap_err()
                .to_string();
            assert!(
                err_sym.contains("cannot be opened"),
                "expected O_NOFOLLOW symlink refusal: {err_sym}"
            );
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // 5. A-P2-3: exchange_with_constraint blocks local/undetoured under TunnelOnly
        let dns_ex = crate::dns::DnsClient::new(&json!({
            "dns": {
                "servers": [
                    { "type": "local", "tag": "sys" }
                ],
                "final": "sys"
            }
        }))
        .unwrap();
        let mut q = Vec::new();
        q.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        q.push(7);
        q.extend_from_slice(b"example");
        q.push(3);
        q.extend_from_slice(b"com");
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        let tunnel_ctx = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "warp-out#wg".into(),
            },
            ..Default::default()
        };
        let err_ex = dns_ex
            .exchange_with_constraint(&q, &tunnel_ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_ex.contains("type=local"),
            "expected exchange_with_constraint TunnelOnly refusal: {err_ex}"
        );

        // 6. A-P3-1: UTF-8 safe truncation on multi-byte characters (must never panic)
        let multibyte = "错误消息🔥".repeat(100);
        let trunc = truncate_utf8(&multibyte, 300);
        assert_eq!(trunc.chars().count(), 300);
    }

    #[tokio::test]
    async fn step_c_c10_c11_he_ipv6_branch_cancellation_and_dot_doh_detour() {
        // 1. C11: Happy Eyeballs IPv6-preferred branch, v6 win under FamilyBound(V6),
        //    v6-only failure does NOT downgrade to v4/direct, and dual-stack both-fail errors cleanly!
        let direct_v4 = MockOutbound::new("direct", "direct", false, Duration::from_millis(120));
        let wg_v6 = MockOutbound::new("warp-out#wg", "wireguard", false, Duration::from_millis(5));
        let dns_v6_pref = Arc::new(
            crate::dns::DnsClient::new(&json!({
                "dns": {
                    "strategy": "prefer_ipv6",
                    "servers": [{
                        "type": "hosts",
                        "tag": "h",
                        "predefined": {
                            "dual.v6pref.test": ["2606:4700:4700::1111", "1.1.1.1"],
                            "onlyv6.test": ["2606:4700:4700::1111"]
                        }
                    }]
                }
            }))
            .unwrap(),
        );
        let w = WarpOutbound {
            tag: "warp-out".into(),
            mode: WarpMode::Native4Warp6,
            direct_tag: Some("direct".into()),
            direct_ob: Some(direct_v4.clone()),
            wg_ob: wg_v6.clone(),
            inner_wg: None,
            wg_tag: "warp-out#wg".into(),
            endpoint_raw: "162.159.192.1:2408".into(),
            allowed_ips_summary: "::/0".into(),
            local_summary: "2606:4700:110::2/128".into(),
            dns_server: None,
            happy_eyeballs_delay: Duration::from_millis(30),
            dns: Mutex::new(Some(dns_v6_pref.clone())),
        };

        // IPv6 preferred wins fast -> must carry FamilyBound(V6, TunnelOnly("warp-out#wg")) and NEVER dial direct_v4!
        let _s = w
            .dial_tcp_ctx(
                &Addr::Domain("dual.v6pref.test".into(), 443),
                &DialContext::default(),
            )
            .await
            .unwrap();
        assert_eq!(wg_v6.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct_v4.tcp_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *wg_v6.last_constraint.lock().unwrap(),
            Some(EgressConstraint::FamilyBound {
                family: IpFamily::V6,
                target: Box::new(EgressConstraint::TunnelOnly {
                    tag: "warp-out#wg".into(),
                }),
            })
        );

        // IPv6-only domain when WG fails -> MUST NOT downgrade to direct_v4!
        let direct_ok = MockOutbound::new("direct", "direct", false, Duration::ZERO);
        let wg_fail = MockOutbound::new("warp-out#wg", "wireguard", true, Duration::ZERO);
        let w_fail = WarpOutbound {
            tag: "warp-out".into(),
            mode: WarpMode::Native4Warp6,
            direct_tag: Some("direct".into()),
            direct_ob: Some(direct_ok.clone()),
            wg_ob: wg_fail.clone(),
            inner_wg: None,
            wg_tag: "warp-out#wg".into(),
            endpoint_raw: "162.159.192.1:2408".into(),
            allowed_ips_summary: "::/0".into(),
            local_summary: "2606:4700:110::2/128".into(),
            dns_server: None,
            happy_eyeballs_delay: Duration::from_millis(20),
            dns: Mutex::new(Some(dns_v6_pref.clone())),
        };
        assert!(w_fail
            .dial_tcp_ctx(
                &Addr::Domain("onlyv6.test".into(), 443),
                &DialContext::default(),
            )
            .await
            .is_err());
        assert_eq!(wg_fail.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(direct_ok.tcp_calls.load(Ordering::SeqCst), 0);

        // 2. C10: Happy Eyeballs loser future cancellation on a REAL smoltcp StackHandle
        //    (primary v6 stalls in SynSent on dead stack, secondary v4 wins -> loser is dropped
        //    and smoltcp immediately aborts & reclaims the socket without leaking/hanging).
        let (_in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let drain = tokio::spawn(async move { while out_rx.recv().await.is_some() {} });
        let stack = crate::vpn::spawn_stack_udp_timeout(
            vec![IpAddr::V6("2606:4700:110::2".parse().unwrap())],
            1280,
            in_rx,
            out_tx,
            Duration::from_secs(30),
        );
        // Launch 3 cancelled dials in sequence and verify clean cancellation with zero hang
        for port in 4430..4433u16 {
            let fut = stack.dial_tcp_timeout(
                SocketAddr::new(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), port),
                Duration::from_secs(10),
            );
            assert!(tokio::time::timeout(Duration::from_millis(20), fut)
                .await
                .is_err());
        }
        // Let stack loop reap aborted sockets
        tokio::time::sleep(Duration::from_millis(20)).await;
        drain.abort();

        // 3. A-P3-2: DoT (tls) and DoH (https) detour genuinely invoke detoured outbound's
        //    dial_tcp_ctx with TunnelOnly constraint (not direct TcpStream::connect)!
        let detour_mock = MockOutbound::new("warp-out", "warp", true, Duration::ZERO);
        let mut reg = Registry::default();
        reg.order.push("warp-out".into());
        reg.outbounds.insert("warp-out".into(), detour_mock.clone());
        let dns_tls_doh = crate::dns::DnsClient::new(&json!({
            "dns": {
                "servers": [
                    {
                        "type": "tls",
                        "tag": "dot-warp",
                        "server": "1.1.1.1",
                        "server_port": 853,
                        "detour": "warp-out",
                        "strategy": "ipv4_only"
                    },
                    {
                        "type": "https",
                        "tag": "doh-warp",
                        "server": "1.1.1.1",
                        "server_port": 443,
                        "path": "/dns-query",
                        "detour": "warp-out",
                        "strategy": "ipv4_only"
                    }
                ],
                "final": "dot-warp"
            }
        }))
        .unwrap();
        dns_tls_doh.attach_registry(reg);

        let _ = dns_tls_doh
            .lookup_with("dot.example", Some("dot-warp"), "ipv4_only")
            .await;
        assert_eq!(detour_mock.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *detour_mock.last_dest.lock().unwrap(),
            Some(Addr::Socket("1.1.1.1:853".parse().unwrap()))
        );
        assert_eq!(
            *detour_mock.last_constraint.lock().unwrap(),
            Some(EgressConstraint::TunnelOnly {
                tag: "warp-out".into()
            })
        );

        let _ = dns_tls_doh
            .lookup_with("doh.example", Some("doh-warp"), "ipv4_only")
            .await;
        assert_eq!(detour_mock.tcp_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            *detour_mock.last_dest.lock().unwrap(),
            Some(Addr::Socket("1.1.1.1:443".parse().unwrap()))
        );
        assert_eq!(
            *detour_mock.last_constraint.lock().unwrap(),
            Some(EgressConstraint::TunnelOnly {
                tag: "warp-out".into()
            })
        );
    }

    #[tokio::test]
    async fn r_p2_2_urltest_cross_kind_switch_first_connection_and_guards() {
        let target = Addr::Socket("1.1.1.1:443".parse().unwrap());

        // 1. direct -> warp switch on the very FIRST connection via Router::route_with_ctx
        let direct_bad = MockOutbound::new("direct-bad", "direct", true, Duration::ZERO);
        let warp_good = MockOutbound::new("warp-good", "warp", false, Duration::ZERO);
        let mut reg1 = Registry::default();
        reg1.order.push("direct-bad".into());
        reg1.outbounds.insert("direct-bad".into(), direct_bad.clone());
        reg1.order.push("warp-good".into());
        reg1.outbounds.insert("warp-good".into(), warp_good.clone());
        let auto_d2w = crate::outbound_basic::build(
            &json!({
                "type": "urltest",
                "tag": "auto-d2w",
                "outbounds": ["direct-bad", "warp-good"],
                "url": "http://127.0.0.1:80/"
            }),
            &reg1,
        )
        .unwrap()
        .unwrap();
        reg1.order.push("auto-d2w".into());
        reg1.outbounds.insert("auto-d2w".into(), auto_d2w.clone());
        // Pre-probe group_now() is members[0] ("direct-bad")
        assert_eq!(auto_d2w.group_now().as_deref(), Some("direct-bad"));

        let router1 = crate::route::Router::new(
            &json!({ "route": { "final": "auto-d2w" } }),
            reg1.clone(),
        )
        .unwrap();
        let (ob1, dest1, ctx1) = router1.route_with_ctx("in-test", &target, "tcp").await.unwrap();
        assert_eq!(ob1.tag(), "auto-d2w");
        assert_eq!(ctx1.constraint, EgressConstraint::Unconstrained);
        // First connection probes, switches direct-bad -> warp-good, and MUST succeed!
        ob1.dial_tcp_ctx(&dest1, &ctx1)
            .await
            .expect("first connection on urltest direct->warp switch must succeed");
        assert_eq!(auto_d2w.group_now().as_deref(), Some("warp-good"));
        assert_eq!(
            *warp_good.last_constraint.lock().unwrap(),
            Some(EgressConstraint::TunnelOnly {
                tag: "warp-good".into()
            })
        );
        // UDP path also derives TunnelOnly("warp-good")
        let (ob1_u, dest1_u, ctx1_u) = router1.route_with_ctx("in-test", &target, "udp").await.unwrap();
        ob1_u
            .dial_udp_ctx(&dest1_u, &ctx1_u)
            .await
            .expect("udp connection on urltest warp-good must succeed");
        assert_eq!(
            *warp_good.last_constraint.lock().unwrap(),
            Some(EgressConstraint::TunnelOnly {
                tag: "warp-good".into()
            })
        );

        // 2. warp -> direct switch on the very FIRST connection via Router::route_with_ctx
        let warp_bad = MockOutbound::new("warp-bad", "warp", true, Duration::ZERO);
        let direct_good = MockOutbound::new("direct-good", "direct", false, Duration::ZERO);
        let mut reg2 = Registry::default();
        reg2.order.push("warp-bad".into());
        reg2.outbounds.insert("warp-bad".into(), warp_bad.clone());
        reg2.order.push("direct-good".into());
        reg2.outbounds.insert("direct-good".into(), direct_good.clone());
        let auto_w2d = crate::outbound_basic::build(
            &json!({
                "type": "urltest",
                "tag": "auto-w2d",
                "outbounds": ["warp-bad", "direct-good"],
                "url": "http://127.0.0.1:80/"
            }),
            &reg2,
        )
        .unwrap()
        .unwrap();
        reg2.order.push("auto-w2d".into());
        reg2.outbounds.insert("auto-w2d".into(), auto_w2d.clone());
        assert_eq!(auto_w2d.group_now().as_deref(), Some("warp-bad"));

        let router2 = crate::route::Router::new(
            &json!({ "route": { "final": "auto-w2d" } }),
            reg2.clone(),
        )
        .unwrap();
        let (ob2, dest2, ctx2) = router2.route_with_ctx("in-test", &target, "tcp").await.unwrap();
        assert_eq!(ctx2.constraint, EgressConstraint::Unconstrained);
        ob2.dial_tcp_ctx(&dest2, &ctx2)
            .await
            .expect("first connection on urltest warp->direct switch must succeed");
        assert_eq!(auto_w2d.group_now().as_deref(), Some("direct-good"));
        assert_eq!(
            *direct_good.last_constraint.lock().unwrap(),
            Some(EgressConstraint::DirectOnly {
                tag: "direct-good".into()
            })
        );

        // 3. Nested selector -> urltest([direct-bad, warp-good]) switches on first connection
        let warp_good_nested = MockOutbound::new("warp-nested", "warp", false, Duration::ZERO);
        let direct_bad_nested = MockOutbound::new("direct-nested", "direct", true, Duration::ZERO);
        let mut reg3 = Registry::default();
        reg3.order.push("direct-nested".into());
        reg3.outbounds.insert("direct-nested".into(), direct_bad_nested.clone());
        reg3.order.push("warp-nested".into());
        reg3.outbounds.insert("warp-nested".into(), warp_good_nested.clone());
        let nested_ut = crate::outbound_basic::build(
            &json!({
                "type": "urltest",
                "tag": "auto-nested",
                "outbounds": ["direct-nested", "warp-nested"],
                "url": "http://127.0.0.1:80/"
            }),
            &reg3,
        )
        .unwrap()
        .unwrap();
        reg3.order.push("auto-nested".into());
        reg3.outbounds.insert("auto-nested".into(), nested_ut);
        let outer_sel = crate::outbound_basic::build(
            &json!({
                "type": "selector",
                "tag": "sel-outer",
                "outbounds": ["auto-nested"],
                "default": "auto-nested"
            }),
            &reg3,
        )
        .unwrap()
        .unwrap();
        reg3.order.push("sel-outer".into());
        reg3.outbounds.insert("sel-outer".into(), outer_sel);
        let router3 = crate::route::Router::new(
            &json!({ "route": { "final": "sel-outer" } }),
            reg3,
        )
        .unwrap();
        let (ob3, dest3, ctx3) = router3.route_with_ctx("in-test", &target, "tcp").await.unwrap();
        assert_eq!(ctx3.constraint, EgressConstraint::Unconstrained);
        ob3.dial_tcp_ctx(&dest3, &ctx3)
            .await
            .expect("selector->urltest direct->warp switch must succeed on first connection");
        assert_eq!(
            *warp_good_nested.last_constraint.lock().unwrap(),
            Some(EgressConstraint::TunnelOnly {
                tag: "warp-nested".into()
            })
        );

        // 4. Explicit TunnelOnly (e.g. DNS forbid_direct) on urltest([warp-bad, direct-good])
        //    MUST still fail closed when urltest picks direct-good!
        let tunnel_only_ctx = DialContext {
            constraint: EgressConstraint::TunnelOnly {
                tag: "auto-w2d".into(),
            },
            ..Default::default()
        };
        let err_forbid = auto_w2d
            .dial_tcp_ctx(&target, &tunnel_only_ctx)
            .await
            .err()
            .expect("TunnelOnly on urltest selecting direct must fail closed")
            .to_string();
        assert!(
            err_forbid.contains("forbids direct"),
            "unexpected TunnelOnly urltest error: {err_forbid}"
        );

        // 5. Router resolve_server_error fail-closed guard is STILL preserved for urltest
        //    containing a tunnel member (via group_contains_tunnel).
        let router_resolve = crate::route::Router::new(
            &json!({
                "dns": {
                    "servers": [{
                        "type": "hosts",
                        "tag": "empty-hosts",
                        "predefined": {}
                    }]
                },
                "route": {
                    "rules": [
                        { "action": "resolve", "server": "empty-hosts" }
                    ],
                    "final": "auto-w2d"
                }
            }),
            reg2,
        )
        .unwrap();
        let err_resolve = router_resolve
            .route_with_ctx("in-test", &Addr::Domain("missing.example".into(), 443), "tcp")
            .await
            .err()
            .expect("resolve error on urltest containing tunnel must still fail closed")
            .to_string();
        assert!(
            err_resolve.contains("fail-closed for tunnel outbound"),
            "unexpected resolve fail-closed error: {err_resolve}"
        );
    }

    #[test]
    fn r_p3_1_detour_chain_edges_caught_in_warp_antiloop_validation() {
        let mut kinds = HashMap::new();
        kinds.insert("direct".into(), "direct".into());
        kinds.insert("warp-out".into(), "warp".into());
        kinds.insert("ss-out".into(), "shadowsocks".into());
        kinds.insert("stls-out".into(), "shadowtls".into());
        kinds.insert("sel-out".into(), "selector".into());
        kinds.insert("ut-out".into(), "urltest".into());
        let tags: HashSet<String> = kinds.keys().cloned().collect();

        let warp_obj = || {
            json!({
                "type": "warp",
                "tag": "warp-out",
                "mode": "warp-dual",
                "wireguard": {
                    "private_key": dummy_key(1),
                    "peer_public_key": dummy_key(2),
                    "endpoint": "162.159.192.1:2408",
                    "address": ["172.16.0.2/32", "2606:4700:110::2/128"]
                }
            })
        };

        // 1. Single-hop chained proxy detour: dns(domain) -> ss-out(detour: warp-out)
        let cfg_chain_1 = json!({
            "dns": {
                "servers": [
                    { "type": "https", "tag": "cf-chain", "server": "cloudflare-dns.com", "detour": "ss-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "shadowsocks", "tag": "ss-out", "detour": "warp-out" },
                warp_obj()
            ]
        });
        let err1 = validate_warp_and_dns_cross_refs(&cfg_chain_1, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(
            err1.contains("IP literal"),
            "single-hop chained detour domain DNS bypass not caught: {err1}"
        );

        // 2. Multi-hop chained proxy detour: dns(legacy address) -> ss-out -> stls-out -> warp-out
        let cfg_chain_2 = json!({
            "dns": {
                "servers": [
                    { "tag": "cf-multi", "address": "tls://dns.google:853", "detour": "ss-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "shadowsocks", "tag": "ss-out", "detour": "stls-out" },
                { "type": "shadowtls", "tag": "stls-out", "detour": "warp-out" },
                warp_obj()
            ]
        });
        let err2 = validate_warp_and_dns_cross_refs(&cfg_chain_2, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(
            err2.contains("IP literal"),
            "multi-hop chained detour domain DNS bypass not caught: {err2}"
        );

        // 3. Mixed selector -> ss-out(detour: warp-out) AND ss-out(detour: urltest([warp-out]))
        let cfg_mixed_a = json!({
            "dns": {
                "servers": [
                    { "type": "tls", "tag": "cf-mixed-a", "server": "one.one.one.one", "detour": "sel-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "selector", "tag": "sel-out", "outbounds": ["ss-out", "direct"] },
                { "type": "shadowsocks", "tag": "ss-out", "detour": "warp-out" },
                warp_obj()
            ]
        });
        let err3a = validate_warp_and_dns_cross_refs(&cfg_mixed_a, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(
            err3a.contains("IP literal"),
            "selector->chained detour bypass not caught: {err3a}"
        );

        let cfg_mixed_b = json!({
            "dns": {
                "servers": [
                    { "type": "https", "tag": "cf-mixed-b", "server": "cloudflare-dns.com", "detour": "ss-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "urltest", "tag": "ut-out", "outbounds": ["direct", "warp-out"] },
                { "type": "shadowsocks", "tag": "ss-out", "detour": "ut-out" },
                warp_obj()
            ]
        });
        let err3b = validate_warp_and_dns_cross_refs(&cfg_mixed_b, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(
            err3b.contains("IP literal"),
            "chained detour->urltest bypass not caught: {err3b}"
        );

        // 4. Chained bootstrap_dns cycle even with IP literal server: bootstrap_dns -> ss-out -> warp-out
        let mut warp_with_boot = warp_obj();
        warp_with_boot["bootstrap_dns"] = json!("boot-chain");
        let cfg_boot_chain = json!({
            "dns": {
                "servers": [
                    { "type": "udp", "tag": "boot-chain", "server": "1.1.1.1", "detour": "ss-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "shadowsocks", "tag": "ss-out", "detour": "warp-out" },
                warp_with_boot
            ]
        });
        let err4 = validate_warp_and_dns_cross_refs(&cfg_boot_chain, &kinds, &tags)
            .unwrap_err()
            .to_string();
        assert!(
            err4.contains("bootstrap_dns"),
            "chained bootstrap_dns cycle not caught: {err4}"
        );

        // 5. Controls: IP literal DNS server over ss-out -> warp-out is ALLOWED;
        //    domain DNS server over ss-out -> direct (not reaching warp-out) is ALLOWED;
        //    cyclic proxy detours not reaching warp-out terminate cleanly without hang.
        let cfg_ok_ip = json!({
            "dns": {
                "servers": [
                    { "type": "https", "tag": "cf-ip", "server": "1.1.1.1", "detour": "ss-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "shadowsocks", "tag": "ss-out", "detour": "warp-out" },
                warp_obj()
            ]
        });
        validate_warp_and_dns_cross_refs(&cfg_ok_ip, &kinds, &tags)
            .expect("IP literal DNS via chained detour to warp-out must be allowed");

        let cfg_ok_non_warp = json!({
            "dns": {
                "servers": [
                    { "type": "https", "tag": "cf-dom-ok", "server": "cloudflare-dns.com", "detour": "ss-out" }
                ]
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "shadowsocks", "tag": "ss-out", "detour": "stls-out" },
                { "type": "shadowtls", "tag": "stls-out", "detour": "ss-out" },
                warp_obj()
            ]
        });
        validate_warp_and_dns_cross_refs(&cfg_ok_non_warp, &kinds, &tags)
            .expect("non-warp cyclic detour chain must terminate cleanly and not false-positive");
    }
}

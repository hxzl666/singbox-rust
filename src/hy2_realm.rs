//! Hysteria2 Realm NAT traversal (sing-box 1.14 `realm` fields).
//!
//! Wire-compatible with the apernet Hysteria Realm rendezvous protocol
//! (`hysteria-realm-server` HTTP/HTTPS + SSE API) and punch packet format
//! (`HYRLMv1\0` + SHA-256 XOR obfuscation + RFC 5389 STUN discovery).
//!
//! Architecture:
//! - Outbound (client): creates a single UDP `AsyncUdpSocket`, runs STUN
//!   discovery + rendezvous `/connect` + raw hole-punch on that socket, then
//!   hands the exact same socket (optionally wrapped in `ObfsSocket`) to
//!   `quinn::Endpoint::new_with_abstract_socket`, preserving the NAT mapping.
//! - Inbound (server): places `RealmSocket` *below* `ObfsSocket` (if any) and
//!   `quinn::Endpoint`. `RealmSocket::poll_recv` demuxes incoming RFC 5389
//!   STUN responses and active punch packets away from QUIC, while
//!   `RealmSocket::send_raw` sends STUN/punch packets directly on the raw UDP
//!   socket bypassing hy2 obfs wrapping.

use crate::core;
use anyhow::{anyhow, bail, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

// ---------- Protocol constants & safety caps ----------

const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_DEFAULT_PORT: u16 = 3478;
const STUN_DEFAULT_TIMEOUT: Duration = Duration::from_secs(4);
const STUN_FRESH_TIMEOUT: Duration = Duration::from_secs(3);
const STUN_SEND_TIMEOUT: Duration = Duration::from_secs(1);
const RAW_UDP_WOULDBLOCK_INITIAL_BACKOFF: Duration = Duration::from_millis(1);
const RAW_UDP_WOULDBLOCK_MAX_BACKOFF: Duration = Duration::from_millis(25);

const PUNCH_MAGIC: [u8; 8] = [b'H', b'Y', b'R', b'L', b'M', b'v', b'1', 0];
pub(crate) const PUNCH_NONCE_SIZE: usize = 16;
pub(crate) const PUNCH_OBFS_KEY_SIZE: usize = 32;
const PUNCH_SALT_LEN: usize = 8;
const PUNCH_HEADER_LEN: usize = 8 + 1 + PUNCH_NONCE_SIZE; // 25
pub(crate) const MAX_PUNCH_PADDING: usize = 1024;
const PUNCH_MIN_WIRE_LEN: usize = PUNCH_SALT_LEN + PUNCH_HEADER_LEN; // 33
const PUNCH_MAX_WIRE_LEN: usize = PUNCH_MIN_WIRE_LEN + MAX_PUNCH_PADDING; // 1057

const DEFAULT_PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PUNCH_INTERVAL: Duration = Duration::from_millis(100);
const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
const SYMMETRIC_NAT_EXTRA_PORTS: u16 = 4;
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

const DEFAULT_PORT_MAPPING_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PORT_MAPPING_LIFETIME: Duration = Duration::from_secs(600);

/// Cap addresses exchanged with rendezvous (matches `hysteria-realm-server` maxAddresses=8).
pub(crate) const MAX_REALM_ADDRESSES: usize = 8;
const MAX_STUN_SERVERS_CONFIG: usize = 32;
const MAX_RESOLVED_STUN_ADDRS: usize = 16;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_HTTP_JSON_BYTES: usize = 64 * 1024;
const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
const MAX_SSE_DATA_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_SERVER_PUNCHES: usize = 32;
const MAX_PENDING_STUN_WAITERS: usize = 256;
const MAX_INTERCEPTED_BATCHES_PER_POLL: usize = 64;

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);
/// `/connect` blocks up to 10s on the rendezvous server waiting for fresh server addresses.
const HTTP_CONNECT_RPC_TIMEOUT: Duration = Duration::from_secs(20);

// ---------- Config types & strict parser ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpVersion {
    Any,
    V4,
    V6,
}

impl IpVersion {
    pub(crate) fn allows(self, ip: IpAddr) -> bool {
        match self {
            IpVersion::Any => true,
            IpVersion::V4 => ip.is_ipv4(),
            IpVersion::V6 => ip.is_ipv6(),
        }
    }

    pub(crate) fn effective(self, local: SocketAddr) -> Self {
        if self != IpVersion::Any {
            return self;
        }
        if local.ip().is_unspecified() {
            // Unspecified IPv4 (0.0.0.0) can only carry IPv4; unspecified IPv6 (::) may be dual-stack.
            if local.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::Any
            }
        } else if local.is_ipv4() {
            IpVersion::V4
        } else {
            IpVersion::V6
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RealmServerUrl {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) authority: String,
    /// Normalized prefix: either empty `""` or starts with `/` without trailing `/`.
    pub(crate) path_prefix: String,
}

impl RealmServerUrl {
    /// Join `path_prefix`, `v1`, `realm_id`, and optional `sub_path` into a clean HTTP request path.
    pub(crate) fn endpoint_path(&self, realm_id: &str, sub_path: &str) -> String {
        let mut parts: Vec<&str> = Vec::with_capacity(4);
        let prefix = self.path_prefix.trim_matches('/');
        if !prefix.is_empty() {
            parts.push(prefix);
        }
        parts.push("v1");
        parts.push(realm_id);
        let sub = sub_path.trim_matches('/');
        if !sub.is_empty() {
            parts.push(sub);
        }
        format!("/{}", parts.join("/"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StunServer {
    pub(crate) host: String,
    pub(crate) port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortMappingConfig {
    pub(crate) enabled: bool,
    pub(crate) timeout: Duration,
    pub(crate) lifetime: Duration,
}

impl Default for PortMappingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout: DEFAULT_PORT_MAPPING_TIMEOUT,
            lifetime: DEFAULT_PORT_MAPPING_LIFETIME,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Hy2RealmConfig {
    pub(crate) server_url: RealmServerUrl,
    pub(crate) token: String,
    pub(crate) realm_id: String,
    pub(crate) stun_servers: Vec<StunServer>,
    pub(crate) ip_version: IpVersion,
    pub(crate) port_mapping: PortMappingConfig,
}

impl std::fmt::Debug for Hy2RealmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2RealmConfig")
            .field("server_url", &self.server_url)
            .field(
                "token",
                if self.token.is_empty() {
                    &""
                } else {
                    &"<redacted>"
                },
            )
            .field("realm_id", &self.realm_id)
            .field("stun_servers", &self.stun_servers)
            .field("ip_version", &self.ip_version)
            .field("port_mapping", &self.port_mapping)
            .finish()
    }
}

/// Validate `realm_id`: 1..=64 chars matching `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.
pub(crate) fn is_valid_realm_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(crate) fn parse_realm_server_url(raw: &str) -> Result<RealmServerUrl> {
    if raw.is_empty() {
        bail!("hysteria2 realm.server_url is required");
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("hysteria2 realm.server_url contains whitespace or control characters");
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        bail!("hysteria2 realm.server_url missing scheme (expected http:// or https://)");
    };
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        bail!("hysteria2 realm.server_url scheme '{scheme}' unsupported (expected http or https)");
    };
    if rest.contains('?') || rest.contains('#') {
        bail!("hysteria2 realm.server_url must not contain query or fragment");
    }
    let (auth, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if auth.is_empty() {
        bail!("hysteria2 realm.server_url missing host");
    }
    if auth.contains('@') {
        bail!("hysteria2 realm.server_url userinfo is not supported");
    }
    let default_port = if https { 443u16 } else { 80u16 };
    let (host, port, explicit_port) = parse_authority(auth, default_port, "realm.server_url")?;
    let authority = if explicit_port && port != default_port {
        if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    } else if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let trimmed_prefix = path_raw.trim_end_matches('/');
    let path_prefix = if trimmed_prefix.is_empty() {
        String::new()
    } else {
        trimmed_prefix.to_string()
    };
    Ok(RealmServerUrl {
        https,
        host,
        port,
        authority,
        path_prefix,
    })
}

fn parse_authority(auth: &str, default_port: u16, field: &str) -> Result<(String, u16, bool)> {
    let (host, port, explicit_port) = if let Some(after_bracket) = auth.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            bail!("hysteria2 {field}: invalid IPv6 address '{auth}'");
        };
        let ip: Ipv6Addr = ipv6
            .parse()
            .map_err(|_| anyhow!("hysteria2 {field}: invalid IPv6 address '{auth}'"))?;
        let (p, exp) = if tail.is_empty() {
            (default_port, false)
        } else if let Some(ps) = tail.strip_prefix(':') {
            (parse_nonzero_port(ps, field, auth)?, true)
        } else {
            bail!("hysteria2 {field}: invalid IPv6 authority '{auth}'");
        };
        (ip.to_string(), p, exp)
    } else if auth.matches(':').count() > 1 {
        // Bare IPv6 literal without port (allowed for stun_servers, rejected in URL authority by RFC 3986).
        bail!("hysteria2 {field}: IPv6 host must be bracketed in '{auth}'");
    } else if let Some((h, ps)) = auth.rsplit_once(':') {
        if !core::is_valid_bare_host(h) {
            bail!("hysteria2 {field}: invalid host '{h}'");
        }
        (h.to_string(), parse_nonzero_port(ps, field, auth)?, true)
    } else {
        if !core::is_valid_bare_host(auth) {
            bail!("hysteria2 {field}: invalid host '{auth}'");
        }
        (auth.to_string(), default_port, false)
    };
    Ok((host, port, explicit_port))
}

fn parse_nonzero_port(ps: &str, field: &str, full: &str) -> Result<u16> {
    if ps.is_empty() || !ps.bytes().all(|b| b.is_ascii_digit()) {
        bail!("hysteria2 {field}: invalid port in '{full}'");
    }
    let p: u16 = ps
        .parse()
        .map_err(|_| anyhow!("hysteria2 {field}: port out of range in '{full}'"))?;
    if p == 0 {
        bail!("hysteria2 {field}: port must be in 1..=65535 in '{full}'");
    }
    Ok(p)
}

pub(crate) fn parse_stun_server(entry: &str) -> Result<StunServer> {
    if entry.is_empty() {
        bail!("hysteria2 realm.stun_servers: empty server entry");
    }
    if entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("hysteria2 realm.stun_servers: entry contains whitespace or control characters");
    }
    if entry.starts_with('[') {
        let (host, port, _) = parse_authority(entry, STUN_DEFAULT_PORT, "realm.stun_servers")?;
        return Ok(StunServer { host, port });
    }
    if entry.matches(':').count() > 1 {
        // Bare IPv6 without port (matches apernet/hysteria splitSTUNServer).
        let ip: Ipv6Addr = entry
            .parse()
            .map_err(|_| anyhow!("hysteria2 realm.stun_servers: invalid IPv6 '{entry}'"))?;
        return Ok(StunServer {
            host: ip.to_string(),
            port: STUN_DEFAULT_PORT,
        });
    }
    let (host, port, _) = parse_authority(entry, STUN_DEFAULT_PORT, "realm.stun_servers")?;
    Ok(StunServer { host, port })
}

fn parse_ip_version(v: &Value) -> Result<IpVersion> {
    match v.get("ip_version") {
        None | Some(Value::Null) => Ok(IpVersion::Any),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(0) => Ok(IpVersion::Any),
            Some(4) => Ok(IpVersion::V4),
            Some(6) => Ok(IpVersion::V6),
            _ => bail!("hysteria2 realm.ip_version must be 0, 4, or 6, got {n}"),
        },
        Some(Value::String(s)) => match s.as_str() {
            "" => Ok(IpVersion::Any),
            "4" => Ok(IpVersion::V4),
            "6" => Ok(IpVersion::V6),
            other => bail!("hysteria2 realm.ip_version must be 0/empty, 4, or 6, got '{other}'"),
        },
        Some(other) => bail!("hysteria2 realm.ip_version must be 0/empty, 4, or 6, got {other}"),
    }
}

fn check_unimplemented_tag_or_obj(v: &Value, field: &str) -> Result<()> {
    match v.get(field) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if s.is_empty() => Ok(()),
        Some(Value::Object(m)) if m.is_empty() => Ok(()),
        Some(Value::String(_)) | Some(Value::Object(_)) => {
            bail!("hysteria2 realm.{field} is not implemented in this kernel")
        }
        Some(other) => {
            bail!("hysteria2 realm.{field} must be a string or object, got {other}")
        }
    }
}

fn parse_port_mapping(v: &Value, ip_version: IpVersion) -> Result<PortMappingConfig> {
    let Some(pm) = v.get("port_mapping") else {
        return Ok(PortMappingConfig::default());
    };
    if pm.is_null() {
        return Ok(PortMappingConfig::default());
    }
    let obj = pm
        .as_object()
        .ok_or_else(|| anyhow!("hysteria2 realm.port_mapping must be an object, got {pm}"))?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "enabled" | "timeout" | "lifetime") {
            bail!("hysteria2 realm.port_mapping: unknown field '{k}'");
        }
    }
    let enabled = core::b_strict(pm, "enabled", "hysteria2 realm.port_mapping")?;
    let timeout = match core::s_strict(pm, "timeout", "hysteria2 realm.port_mapping")? {
        None | Some("") => DEFAULT_PORT_MAPPING_TIMEOUT,
        Some(s) => {
            let d = core::parse_go_duration(s)
                .map_err(|e| anyhow!("hysteria2 realm.port_mapping.timeout: {e}"))?;
            if d.is_zero() {
                bail!("hysteria2 realm.port_mapping.timeout must be > 0");
            }
            d
        }
    };
    let lifetime = match core::s_strict(pm, "lifetime", "hysteria2 realm.port_mapping")? {
        None | Some("") => DEFAULT_PORT_MAPPING_LIFETIME,
        Some(s) => {
            let d = core::parse_go_duration(s)
                .map_err(|e| anyhow!("hysteria2 realm.port_mapping.lifetime: {e}"))?;
            if d.is_zero() {
                bail!("hysteria2 realm.port_mapping.lifetime must be > 0");
            }
            d
        }
    };
    if enabled {
        if ip_version == IpVersion::V6 {
            bail!(
                "hysteria2 realm.port_mapping requires IPv4 and conflicts with realm.ip_version 6"
            );
        }
        bail!("hysteria2 realm.port_mapping.enabled=true is not implemented in this kernel");
    }
    Ok(PortMappingConfig {
        enabled,
        timeout,
        lifetime,
    })
}

/// Shared parser and validator for `hysteria2` inbound and outbound `realm`.
///
/// Consistent with `obfs: {}` and `masquerade: {}` in this codebase:
/// - `realm` absent, `null`, or `{}` (empty object) means disabled (`Ok(None)`).
/// - Any non-empty `realm` object requires `server_url`, `realm_id`, and non-empty `stun_servers`.
/// - `stun_domain_resolver` is inbound-only (rejected as unknown on outbound; non-default loud-fails on inbound).
/// - `http_client` non-default and `port_mapping.enabled=true` loud-fail consistently across all paths.
pub(crate) fn parse_hy2_realm(v: &Value, inbound: bool) -> Result<Option<Hy2RealmConfig>> {
    let Some(r) = v.get("realm") else {
        return Ok(None);
    };
    if r.is_null() {
        return Ok(None);
    }
    let obj = r
        .as_object()
        .ok_or_else(|| anyhow!("hysteria2 realm must be an object, got {r}"))?;
    if obj.is_empty() {
        return Ok(None);
    }

    for k in obj.keys() {
        let allowed = match k.as_str() {
            "server_url" | "token" | "realm_id" | "stun_servers" | "ip_version"
            | "port_mapping" | "http_client" => true,
            "stun_domain_resolver" => inbound,
            _ => false,
        };
        if !allowed {
            if !inbound && k == "stun_domain_resolver" {
                bail!("hysteria2 realm.stun_domain_resolver is inbound-only");
            }
            bail!("hysteria2 realm: unknown field '{k}'");
        }
    }

    let server_url_str = core::s_strict(r, "server_url", "hysteria2 realm")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("hysteria2 realm: missing required field 'server_url'"))?;
    let server_url = parse_realm_server_url(server_url_str)?;

    let token = core::s_strict(r, "token", "hysteria2 realm")?
        .unwrap_or("")
        .to_string();
    if token.chars().any(|c| c.is_control()) {
        bail!("hysteria2 realm.token must not contain control characters");
    }

    let realm_id = core::s_strict(r, "realm_id", "hysteria2 realm")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("hysteria2 realm: missing required field 'realm_id'"))?;
    if !is_valid_realm_id(realm_id) {
        bail!(
            "hysteria2 realm.realm_id '{realm_id}' invalid (must be 1-64 chars matching ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$)"
        );
    }

    let mut stun_servers = Vec::new();
    match r.get("stun_servers") {
        None | Some(Value::Null) => {
            bail!("hysteria2 realm: missing required field 'stun_servers'");
        }
        Some(Value::String(s)) => {
            if s.is_empty() {
                bail!("hysteria2 realm.stun_servers must not be empty");
            }
            stun_servers.push(parse_stun_server(s)?);
        }
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                bail!("hysteria2 realm.stun_servers must not be empty");
            }
            if arr.len() > MAX_STUN_SERVERS_CONFIG {
                bail!(
                    "hysteria2 realm.stun_servers has too many entries (max {MAX_STUN_SERVERS_CONFIG})"
                );
            }
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!(
                        "hysteria2 realm.stun_servers must be a string or array of strings, got {item}"
                    );
                };
                stun_servers.push(parse_stun_server(s)?);
            }
        }
        Some(other) => {
            bail!("hysteria2 realm.stun_servers must be a string or array of strings, got {other}");
        }
    }

    let ip_version = parse_ip_version(r)?;
    check_unimplemented_tag_or_obj(r, "http_client")?;
    if inbound {
        check_unimplemented_tag_or_obj(r, "stun_domain_resolver")?;
    }
    let port_mapping = parse_port_mapping(r, ip_version)?;

    Ok(Some(Hy2RealmConfig {
        server_url,
        token,
        realm_id: realm_id.to_string(),
        stun_servers,
        ip_version,
        port_mapping,
    }))
}

// ---------- Socket address helpers ----------

pub(crate) fn unmap_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))
            } else {
                addr
            }
        }
        v4 => v4,
    }
}

pub(crate) fn parse_untrusted_addrs(
    raw: &[String],
    family: IpVersion,
    max: usize,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in raw.iter().take(max) {
        if let Ok(parsed) = s.parse::<SocketAddr>() {
            let addr = unmap_socket_addr(parsed);
            if addr.port() == 0 || !family.allows(addr.ip()) {
                continue;
            }
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    out
}

// ---------- RFC 5389 STUN codec & discovery ----------

pub(crate) fn build_stun_binding_request() -> ([u8; 20], [u8; 12]) {
    let mut txid = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut txid);
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&txid);
    (pkt, txid)
}

pub(crate) fn is_stun_message(pkt: &[u8]) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    if (pkt[0] & 0xC0) != 0 {
        return false;
    }
    if pkt[4..8] != STUN_MAGIC_COOKIE {
        return false;
    }
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    msg_len.is_multiple_of(4) && 20 + msg_len == pkt.len()
}

pub(crate) fn parse_stun_binding_response(pkt: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if !is_stun_message(pkt) {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != STUN_BINDING_SUCCESS {
        return None;
    }
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&pkt[8..20]);

    let mut xor_mapped: Option<SocketAddr> = None;
    let mut mapped: Option<SocketAddr> = None;
    let mut off = 20usize;
    while off + 4 <= pkt.len() {
        let attr_type = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let attr_len = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
        let val_start = off + 4;
        let val_end = val_start.checked_add(attr_len)?;
        if val_end > pkt.len() {
            return None;
        }
        let val = &pkt[val_start..val_end];
        match attr_type {
            STUN_ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_stun_addr_attr(val, Some(&txid)) {
                    xor_mapped = Some(addr);
                }
            }
            STUN_ATTR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_stun_addr_attr(val, None) {
                    mapped = Some(addr);
                }
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        off = val_start.checked_add(padded)?;
    }

    let addr = xor_mapped.or(mapped)?;
    Some((txid, unmap_socket_addr(addr)))
}

fn parse_stun_addr_attr(val: &[u8], xor_txid: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor_txid.is_some() {
        raw_port ^ 0x2112
    } else {
        raw_port
    };
    if port == 0 {
        return None;
    }
    match family {
        0x01 => {
            if val.len() != 8 {
                return None;
            }
            let mut octets = [val[4], val[5], val[6], val[7]];
            if xor_txid.is_some() {
                for i in 0..4 {
                    octets[i] ^= STUN_MAGIC_COOKIE[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 => {
            if val.len() != 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if let Some(txid) = xor_txid {
                for i in 0..4 {
                    octets[i] ^= STUN_MAGIC_COOKIE[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= txid[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

pub(crate) async fn resolve_stun_servers(
    servers: &[StunServer],
    family: IpVersion,
) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for srv in servers {
        if let Ok(ip) = srv.host.parse::<IpAddr>() {
            let addr = unmap_socket_addr(SocketAddr::new(ip, srv.port));
            if family.allows(addr.ip()) && seen.insert(addr) {
                out.push(addr);
                if out.len() >= MAX_RESOLVED_STUN_ADDRS {
                    break;
                }
            }
            continue;
        }
        let resolved = tokio::time::timeout(
            STUN_DEFAULT_TIMEOUT,
            tokio::net::lookup_host((srv.host.as_str(), srv.port)),
        )
        .await
        .map_err(|_| anyhow!("STUN DNS lookup timed out for {}", srv.host))?
        .map_err(|e| anyhow!("STUN DNS lookup failed for {}: {e}", srv.host))?;
        for sa in resolved {
            let addr = unmap_socket_addr(sa);
            if family.allows(addr.ip()) && seen.insert(addr) {
                out.push(addr);
                if out.len() >= MAX_RESOLVED_STUN_ADDRS {
                    break;
                }
            }
        }
        if out.len() >= MAX_RESOLVED_STUN_ADDRS {
            break;
        }
    }
    if out.is_empty() {
        bail!("no STUN server addresses match effective IP family");
    }
    Ok(out)
}

fn finish_stun_results(results: HashSet<SocketAddr>) -> Result<Vec<SocketAddr>> {
    if results.is_empty() {
        bail!("no STUN binding responses received");
    }
    let mut addrs: Vec<SocketAddr> = results.into_iter().collect();
    addrs.sort_by_key(|a| a.to_string());
    addrs.truncate(MAX_REALM_ADDRESSES);
    Ok(addrs)
}

/// Send a single raw UDP datagram via `quinn::AsyncUdpSocket::try_send`.
fn send_raw_udp(sock: &dyn quinn::AsyncUdpSocket, data: &[u8], dest: SocketAddr) -> io::Result<()> {
    let transmit = quinn::udp::Transmit {
        destination: dest,
        ecn: None,
        contents: data,
        segment_size: None,
        src_ip: None,
    };
    sock.try_send(&transmit)
}

/// Send a single raw UDP datagram via `quinn::AsyncUdpSocket`, awaiting
/// `UdpPoller::poll_writable` when `try_send` returns `WouldBlock` (as required by
/// `quinn::AsyncUdpSocket`'s contract, e.g. on a freshly registered
/// `tokio::net::UdpSocket` before the IO driver delivers initial write readiness,
/// or under transient send-buffer backpressure).
async fn send_raw_udp_async(
    sock: &Arc<dyn quinn::AsyncUdpSocket>,
    data: &[u8],
    dest: SocketAddr,
    deadline: tokio::time::Instant,
) -> io::Result<()> {
    match send_raw_udp(sock.as_ref(), data, dest) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }

    let mut poller = sock.clone().create_io_poller();
    let mut backoff = RAW_UDP_WOULDBLOCK_INITIAL_BACKOFF;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "UDP socket remained non-writable until deadline",
            ));
        }
        match tokio::time::timeout(
            remaining,
            futures::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "timed out waiting for UDP socket write readiness",
                ));
            }
        }

        match send_raw_udp(sock.as_ref(), data, dest) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // Guard against a busy-loop if poll_writable resolves immediately
                // while try_send still reports WouldBlock.
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let sleep_dur = backoff.min(rem);
                if sleep_dur.is_zero() {
                    return Err(e);
                }
                tokio::time::sleep(sleep_dur).await;
                backoff = (backoff * 2).min(RAW_UDP_WOULDBLOCK_MAX_BACKOFF);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Receive a single raw UDP datagram from an unowned `AsyncUdpSocket` (pre-QUIC client path).
async fn recv_raw_udp(
    sock: &dyn quinn::AsyncUdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    futures::future::poll_fn(|cx| {
        let mut slices = [IoSliceMut::new(buf)];
        let mut meta = [quinn::udp::RecvMeta::default()];
        match sock.poll_recv(cx, &mut slices, &mut meta) {
            Poll::Ready(Ok(n)) if n > 0 => {
                let len = meta[0].len.min(buf.len());
                let from = unmap_socket_addr(meta[0].addr);
                Poll::Ready(Ok((len, from)))
            }
            Poll::Ready(Ok(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// STUN discovery directly on an unowned `AsyncUdpSocket` (used by outbound before handing socket to Quinn).
pub(crate) async fn discover_stun_raw(
    sock: &Arc<dyn quinn::AsyncUdpSocket>,
    servers: &[StunServer],
    family: IpVersion,
    timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    let local = sock.local_addr()?;
    let eff_family = family.effective(local);
    let stun_addrs = resolve_stun_servers(servers, eff_family).await?;

    let deadline = tokio::time::Instant::now() + timeout;
    let send_deadline = (tokio::time::Instant::now() + STUN_SEND_TIMEOUT).min(deadline);
    let mut pending: HashSet<[u8; 12]> = HashSet::with_capacity(stun_addrs.len());
    let mut send_errors: Vec<String> = Vec::new();
    for target in stun_addrs {
        let (pkt, txid) = build_stun_binding_request();
        match send_raw_udp_async(sock, &pkt, target, send_deadline).await {
            Ok(()) => {
                pending.insert(txid);
            }
            Err(e) => {
                send_errors.push(format!("{target} ({:?}: {e})", e.kind()));
            }
        }
    }
    if pending.is_empty() {
        bail!(
            "failed to send any STUN binding requests (local={local}, errors: [{}])",
            send_errors.join("; ")
        );
    }

    let mut results = HashSet::new();
    let mut buf = [0u8; 1500];
    while !pending.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, recv_raw_udp(sock.as_ref(), &mut buf)).await {
            Ok(Ok((n, _from))) => {
                if let Some((txid, mapped)) = parse_stun_binding_response(&buf[..n]) {
                    if pending.remove(&txid) && eff_family.allows(mapped.ip()) {
                        results.insert(mapped);
                    }
                }
            }
            Ok(Err(e)) => return Err(anyhow!("STUN recv error: {e}")),
            Err(_) => break,
        }
    }
    finish_stun_results(results)
}

/// STUN discovery via `RealmSocket` (used by inbound while Quinn drives `poll_recv`).
pub(crate) async fn discover_stun_via_realm_socket(
    sock: &Arc<RealmSocket>,
    servers: &[StunServer],
    family: IpVersion,
    timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    let local = sock.local_addr()?;
    let eff_family = family.effective(local);
    let stun_addrs = resolve_stun_servers(servers, eff_family).await?;

    let deadline = tokio::time::Instant::now() + timeout;
    let send_deadline = (tokio::time::Instant::now() + STUN_SEND_TIMEOUT).min(deadline);
    let mut guards: Vec<StunWaiterGuard> = Vec::with_capacity(stun_addrs.len());
    let mut receivers: Vec<([u8; 12], oneshot::Receiver<SocketAddr>)> =
        Vec::with_capacity(stun_addrs.len());
    let mut send_errors: Vec<String> = Vec::new();

    for target in stun_addrs {
        let (pkt, txid) = build_stun_binding_request();
        let Some((rx, guard)) = sock.register_stun_waiter(txid) else {
            send_errors.push(format!("{target} (waiter capacity reached)"));
            continue;
        };
        match sock.send_raw(&pkt, target, send_deadline).await {
            Ok(()) => {
                guards.push(guard);
                receivers.push((txid, rx));
            }
            Err(e) => {
                send_errors.push(format!("{target} ({:?}: {e})", e.kind()));
            }
        }
    }
    if receivers.is_empty() {
        bail!(
            "failed to send any STUN binding requests (local={local}, errors: [{}])",
            send_errors.join("; ")
        );
    }

    let mut results = HashSet::new();
    let mut join_set = tokio::task::JoinSet::new();
    for (_txid, rx) in receivers {
        join_set.spawn(async move { rx.await.ok() });
    }
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, join_set.join_next()).await {
            Ok(Some(Ok(Some(mapped)))) => {
                if eff_family.allows(mapped.ip()) {
                    results.insert(mapped);
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => break,
        }
    }
    join_set.abort_all();
    drop(guards);
    finish_stun_results(results)
}

// ---------- Punch packet codec & candidate expansion ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum PunchPacketType {
    Hello = 0x01,
    Ack = 0x02,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PunchPacket {
    pub(crate) packet_type: PunchPacketType,
    pub(crate) padding_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PunchMetadata {
    pub(crate) nonce: String,
    pub(crate) obfs: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DecodedPunchMetadata {
    pub(crate) nonce: [u8; PUNCH_NONCE_SIZE],
    pub(crate) obfs_key: [u8; PUNCH_OBFS_KEY_SIZE],
}

impl PunchMetadata {
    pub(crate) fn generate() -> Self {
        let mut nonce = [0u8; PUNCH_NONCE_SIZE];
        let mut obfs = [0u8; PUNCH_OBFS_KEY_SIZE];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut nonce);
        rng.fill_bytes(&mut obfs);
        Self {
            nonce: hex::encode(nonce),
            obfs: hex::encode(obfs),
        }
    }

    pub(crate) fn decode(&self) -> Result<DecodedPunchMetadata> {
        let nonce_vec = hex::decode(&self.nonce).map_err(|_| anyhow!("invalid punch nonce hex"))?;
        let nonce: [u8; PUNCH_NONCE_SIZE] = nonce_vec
            .try_into()
            .map_err(|_| anyhow!("invalid punch nonce length"))?;
        let obfs_vec =
            hex::decode(&self.obfs).map_err(|_| anyhow!("invalid punch obfs key hex"))?;
        let obfs_key: [u8; PUNCH_OBFS_KEY_SIZE] = obfs_vec
            .try_into()
            .map_err(|_| anyhow!("invalid punch obfs key length"))?;
        Ok(DecodedPunchMetadata { nonce, obfs_key })
    }
}

fn xor_punch_payload(
    payload: &mut [u8],
    obfs_key: &[u8; PUNCH_OBFS_KEY_SIZE],
    salt: &[u8; PUNCH_SALT_LEN],
) {
    let mut hasher = Sha256::new();
    hasher.update(obfs_key);
    hasher.update(salt);
    let mask = hasher.finalize();
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i % mask.len()];
    }
}

pub(crate) fn encode_punch_packet(
    packet_type: PunchPacketType,
    meta: &DecodedPunchMetadata,
) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let pad_len = (rng.next_u32() as usize) % (MAX_PUNCH_PADDING + 1);
    let mut packet = vec![0u8; PUNCH_SALT_LEN + PUNCH_HEADER_LEN + pad_len];
    let mut salt = [0u8; PUNCH_SALT_LEN];
    rng.fill_bytes(&mut salt);
    packet[..PUNCH_SALT_LEN].copy_from_slice(&salt);

    let plain = &mut packet[PUNCH_SALT_LEN..];
    plain[..8].copy_from_slice(&PUNCH_MAGIC);
    plain[8] = packet_type as u8;
    plain[9..25].copy_from_slice(&meta.nonce);
    if pad_len > 0 {
        rng.fill_bytes(&mut plain[25..]);
    }
    xor_punch_payload(plain, &meta.obfs_key, &salt);
    packet
}

pub(crate) fn decode_punch_packet(
    packet: &[u8],
    meta: &DecodedPunchMetadata,
) -> Option<PunchPacket> {
    if packet.len() < PUNCH_MIN_WIRE_LEN || packet.len() > PUNCH_MAX_WIRE_LEN {
        return None;
    }
    let mut salt = [0u8; PUNCH_SALT_LEN];
    salt.copy_from_slice(&packet[..PUNCH_SALT_LEN]);
    let mut plain = packet[PUNCH_SALT_LEN..].to_vec();
    xor_punch_payload(&mut plain, &meta.obfs_key, &salt);
    if plain[..8] != PUNCH_MAGIC {
        return None;
    }
    let packet_type = match plain[8] {
        0x01 => PunchPacketType::Hello,
        0x02 => PunchPacketType::Ack,
        _ => return None,
    };
    if plain[9..25] != meta.nonce {
        return None;
    }
    Some(PunchPacket {
        packet_type,
        padding_len: plain.len() - PUNCH_HEADER_LEN,
    })
}

pub(crate) fn candidate_punch_addrs(
    local_addrs: &[SocketAddr],
    peer_addrs: &[SocketAddr],
    family: IpVersion,
) -> Vec<SocketAddr> {
    let (allow_v4, allow_v6) = match family {
        IpVersion::V4 => (true, false),
        IpVersion::V6 => (false, true),
        IpVersion::Any => {
            let mut v4 = false;
            let mut v6 = false;
            for a in local_addrs {
                if a.is_ipv4() {
                    v4 = true;
                } else {
                    v6 = true;
                }
            }
            if !v4 && !v6 {
                (true, true)
            } else {
                (v4, v6)
            }
        }
    };

    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for &raw in peer_addrs {
        let addr = unmap_socket_addr(raw);
        if addr.port() == 0 {
            continue;
        }
        let ok = match addr.ip() {
            IpAddr::V4(_) => allow_v4,
            IpAddr::V6(_) => allow_v6,
        };
        if !ok {
            continue;
        }
        if seen.insert(addr) {
            candidates.push(addr);
        }
    }

    // Symmetric NAT predictable-port expansion (IPv4 only, matching apernet/hysteria).
    let mut ports_by_ip: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    for addr in &candidates {
        if let SocketAddr::V4(v4) = addr {
            ports_by_ip.entry(*v4.ip()).or_default().push(v4.port());
        }
    }
    for (ip, mut ports) in ports_by_ip {
        ports.sort_unstable();
        ports.dedup();
        if ports.len() < 2 {
            continue;
        }
        if !ports
            .windows(2)
            .all(|w| w[1].saturating_sub(w[0]) <= SYMMETRIC_NAT_PORT_GAP)
        {
            continue;
        }
        let start = ports[0] as u32;
        let end = ((ports[ports.len() - 1] as u32) + (SYMMETRIC_NAT_EXTRA_PORTS as u32)).min(65535);
        let mut added = 0usize;
        for p in start..=end {
            if added >= SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
                break;
            }
            let addr = SocketAddr::V4(SocketAddrV4::new(ip, p as u16));
            if seen.insert(addr) {
                candidates.push(addr);
                added += 1;
            }
        }
    }

    candidates.sort_by_key(|a| a.to_string());
    candidates
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PunchResult {
    pub(crate) peer_addr: SocketAddr,
    pub(crate) packet: PunchPacket,
}

/// Pre-QUIC client hole-punch directly on an unowned `AsyncUdpSocket`.
pub(crate) async fn punch_client_raw(
    sock: &Arc<dyn quinn::AsyncUdpSocket>,
    local_addrs: &[SocketAddr],
    peer_addrs: &[SocketAddr],
    meta: &DecodedPunchMetadata,
    family: IpVersion,
    timeout: Duration,
    interval: Duration,
) -> Result<PunchResult> {
    let local = sock.local_addr()?;
    let eff_family = family.effective(local);
    let candidates = candidate_punch_addrs(local_addrs, peer_addrs, eff_family);
    if candidates.is_empty() {
        bail!("no compatible peer addresses for realm punch");
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut next_send = tokio::time::Instant::now();
    let mut buf = [0u8; PUNCH_MAX_WIRE_LEN + 64];

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            bail!("realm hole-punch timed out");
        }
        if now >= next_send {
            let send_deadline = (now + interval).min(deadline);
            for &target in &candidates {
                let pkt = encode_punch_packet(PunchPacketType::Hello, meta);
                let _ = send_raw_udp_async(sock, &pkt, target, send_deadline).await;
            }
            next_send = tokio::time::Instant::now() + interval;
        }

        let wait_until = next_send.min(deadline);
        let wait = wait_until.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(wait, recv_raw_udp(sock.as_ref(), &mut buf)).await {
            Ok(Ok((n, from))) => {
                if let Some(pkt) = decode_punch_packet(&buf[..n], meta) {
                    if pkt.packet_type == PunchPacketType::Hello {
                        let ack = encode_punch_packet(PunchPacketType::Ack, meta);
                        let ack_deadline = (tokio::time::Instant::now() + interval).min(deadline);
                        let _ = send_raw_udp_async(sock, &ack, from, ack_deadline).await;
                    }
                    return Ok(PunchResult {
                        peer_addr: from,
                        packet: pkt,
                    });
                }
            }
            Ok(Err(e)) => return Err(anyhow!("realm punch recv error: {e}")),
            Err(_) => {}
        }
    }
}

// ---------- RealmSocket: AsyncUdpSocket demux below ObfsSocket ----------

#[derive(Debug, Clone, Copy)]
struct PunchPacketEvent {
    from: SocketAddr,
    packet: PunchPacket,
}

#[derive(Debug)]
struct PunchAttemptEntry {
    meta: DecodedPunchMetadata,
    tx: mpsc::Sender<PunchPacketEvent>,
}

/// Demultiplexing `AsyncUdpSocket` sitting below `ObfsSocket` (if any) and `quinn::Endpoint`.
///
/// - `send_raw`: sends STUN/punch datagrams directly on the underlying raw UDP socket,
///   bypassing any hy2 obfs layer above.
/// - `poll_recv`: intercepts RFC 5389 STUN responses and active punch packets before
///   passing remaining datagrams up to `ObfsSocket`/`quinn`.
#[derive(Debug)]
pub(crate) struct RealmSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    stun_waiters: StdMutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>,
    punch_attempts: StdMutex<HashMap<String, PunchAttemptEntry>>,
}

struct StunWaiterGuard {
    sock: Arc<RealmSocket>,
    txid: [u8; 12],
}

impl Drop for StunWaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.sock.stun_waiters.lock() {
            map.remove(&self.txid);
        }
    }
}

struct PunchAttemptGuard {
    sock: Arc<RealmSocket>,
    id: String,
}

impl Drop for PunchAttemptGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.sock.punch_attempts.lock() {
            map.remove(&self.id);
        }
    }
}

impl RealmSocket {
    pub(crate) fn new(inner: Arc<dyn quinn::AsyncUdpSocket>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            stun_waiters: StdMutex::new(HashMap::new()),
            punch_attempts: StdMutex::new(HashMap::new()),
        })
    }

    pub(crate) async fn send_raw(
        &self,
        data: &[u8],
        dest: SocketAddr,
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        send_raw_udp_async(&self.inner, data, dest, deadline).await
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn register_stun_waiter(
        self: &Arc<Self>,
        txid: [u8; 12],
    ) -> Option<(oneshot::Receiver<SocketAddr>, StunWaiterGuard)> {
        let mut map = self.stun_waiters.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_PENDING_STUN_WAITERS {
            return None;
        }
        let (tx, rx) = oneshot::channel();
        map.insert(txid, tx);
        Some((
            rx,
            StunWaiterGuard {
                sock: self.clone(),
                txid,
            },
        ))
    }

    fn register_punch_attempt(
        self: &Arc<Self>,
        id: String,
        meta: DecodedPunchMetadata,
    ) -> Option<(mpsc::Receiver<PunchPacketEvent>, PunchAttemptGuard)> {
        let mut map = self
            .punch_attempts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_CONCURRENT_SERVER_PUNCHES || map.contains_key(&id) {
            return None;
        }
        let (tx, rx) = mpsc::channel(16);
        map.insert(id.clone(), PunchAttemptEntry { meta, tx });
        Some((
            rx,
            PunchAttemptGuard {
                sock: self.clone(),
                id,
            },
        ))
    }

    /// Returns `true` if `packet` was handled as a STUN response or active punch packet.
    fn intercept_packet(&self, packet: &[u8], from: SocketAddr) -> bool {
        if is_stun_message(packet) {
            if let Some((txid, mapped)) = parse_stun_binding_response(packet) {
                let waiter = self
                    .stun_waiters
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&txid);
                if let Some(tx) = waiter {
                    let _ = tx.send(mapped);
                }
                return true;
            }
        }
        if packet.len() >= PUNCH_MIN_WIRE_LEN && packet.len() <= PUNCH_MAX_WIRE_LEN {
            let matched = {
                let map = self
                    .punch_attempts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if map.is_empty() {
                    None
                } else {
                    map.values().find_map(|entry| {
                        decode_punch_packet(packet, &entry.meta).map(|pkt| (entry.tx.clone(), pkt))
                    })
                }
            };
            if let Some((tx, pkt)) = matched {
                let _ = tx.try_send(PunchPacketEvent {
                    from: unmap_socket_addr(from),
                    packet: pkt,
                });
                return true;
            }
        }
        false
    }
}

impl quinn::AsyncUdpSocket for RealmSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut intercepted_batches = 0usize;
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => {
                    let mut kept = 0usize;
                    for i in 0..n {
                        let len = meta[i].len.min(bufs[i].len());
                        if len == 0 {
                            continue;
                        }
                        let stride = if meta[i].stride == 0 {
                            len
                        } else {
                            meta[i].stride.min(len)
                        };
                        let from = meta[i].addr;
                        if stride >= len {
                            // Common single-datagram fast path.
                            if self.intercept_packet(&bufs[i][..len], from) {
                                continue;
                            }
                            if kept != i {
                                let (head, tail) = bufs.split_at_mut(i);
                                head[kept][..len].copy_from_slice(&tail[0][..len]);
                                meta[kept] = meta[i];
                            }
                            kept += 1;
                        } else {
                            // GRO multi-segment path: classify each segment once so we never
                            // double-decode or race with concurrent punch attempt cleanup.
                            let mut any_intercepted = false;
                            let mut kept_ranges: Vec<(usize, usize)> = Vec::new();
                            let mut off = 0usize;
                            while off < len {
                                let end = (off + stride).min(len);
                                if self.intercept_packet(&bufs[i][off..end], from) {
                                    any_intercepted = true;
                                } else {
                                    kept_ranges.push((off, end));
                                }
                                off = end;
                            }
                            if !any_intercepted {
                                if kept != i {
                                    let (head, tail) = bufs.split_at_mut(i);
                                    head[kept][..len].copy_from_slice(&tail[0][..len]);
                                    meta[kept] = meta[i];
                                }
                                kept += 1;
                            } else if !kept_ranges.is_empty() {
                                let mut kept_bytes = Vec::with_capacity(len);
                                for (s, e) in kept_ranges {
                                    kept_bytes.extend_from_slice(&bufs[i][s..e]);
                                }
                                let out_len = kept_bytes.len().min(bufs[kept].len());
                                bufs[kept][..out_len].copy_from_slice(&kept_bytes[..out_len]);
                                meta[kept] = meta[i];
                                meta[kept].len = out_len;
                                meta[kept].stride = stride.min(out_len);
                                kept += 1;
                            }
                        }
                    }
                    if kept > 0 {
                        return Poll::Ready(Ok(kept));
                    }
                    intercepted_batches += 1;
                    if intercepted_batches >= MAX_INTERCEPTED_BATCHES_PER_POLL {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
                other => return other,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

// ---------- Rendezvous HTTP/HTTPS + SSE client ----------

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct RegisterResponse {
    pub(crate) session_id: String,
    pub(crate) ttl: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct HeartbeatResponse {
    pub(crate) ttl: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HeartbeatRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) addresses: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ConnectRequest {
    pub(crate) addresses: Vec<String>,
    pub(crate) nonce: String,
    pub(crate) obfs: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ConnectResponse {
    pub(crate) addresses: Vec<String>,
    pub(crate) nonce: String,
    pub(crate) obfs: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct PunchEvent {
    pub(crate) addresses: Vec<String>,
    pub(crate) nonce: String,
    pub(crate) obfs: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SseEvent {
    Punch {
        addresses: Vec<String>,
        nonce: String,
        obfs: String,
    },
    HeartbeatAck {
        ttl: u64,
    },
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct ErrorResponse {
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) message: String,
}

#[derive(Debug, Clone)]
pub(crate) struct RendezvousStatusError {
    pub(crate) status: u16,
    pub(crate) code: String,
    pub(crate) message: String,
}

impl std::fmt::Display for RendezvousStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.code.is_empty() || !self.message.is_empty() {
            write!(
                f,
                "realm server returned {}: {}: {}",
                self.status, self.code, self.message
            )
        } else {
            write!(f, "realm server returned {}", self.status)
        }
    }
}

impl std::error::Error for RendezvousStatusError {}

fn realm_https_client_config() -> Result<Arc<rustls::ClientConfig>> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CFG.get() {
        return Ok(cfg.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls_util::ring_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("realm tls versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);
    let _ = CFG.set(arc.clone());
    Ok(arc)
}

pub(crate) enum HttpConn {
    Plain(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl AsyncRead for HttpConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            HttpConn::Plain(s) => Pin::new(s).poll_read(cx, buf),
            HttpConn::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HttpConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            HttpConn::Plain(s) => Pin::new(s).poll_write(cx, buf),
            HttpConn::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            HttpConn::Plain(s) => Pin::new(s).poll_flush(cx),
            HttpConn::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            HttpConn::Plain(s) => Pin::new(s).poll_shutdown(cx),
            HttpConn::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

struct BufStream<S> {
    inner: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> BufStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(4096),
            pos: 0,
        }
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn fill(&mut self) -> io::Result<usize> {
        let mut tmp = [0u8; 4096];
        let n = self.inner.read(&mut tmp).await?;
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    async fn read_headers(&mut self, cap: usize) -> Result<Vec<u8>> {
        loop {
            let b = self.buffered();
            if let Some(idx) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                if idx > cap {
                    bail!("realm HTTP response headers exceed {cap}B cap");
                }
                let head = b[..idx].to_vec();
                self.consume(idx + 4);
                return Ok(head);
            }
            if b.len() >= cap {
                bail!("realm HTTP response headers exceed {cap}B cap");
            }
            if self.fill().await? == 0 {
                bail!("realm HTTP EOF before end of headers");
            }
        }
    }

    async fn read_line_crlf(&mut self, cap: usize) -> Result<Vec<u8>> {
        loop {
            let b = self.buffered();
            if let Some(idx) = b.windows(2).position(|w| w == b"\r\n") {
                if idx > cap {
                    bail!("realm HTTP chunk line exceeds {cap}B cap");
                }
                let line = b[..idx].to_vec();
                self.consume(idx + 2);
                return Ok(line);
            }
            if b.len() >= cap {
                bail!("realm HTTP chunk line exceeds {cap}B cap");
            }
            if self.fill().await? == 0 {
                bail!("realm HTTP EOF reading chunk line");
            }
        }
    }

    async fn read_exact_vec(&mut self, need: usize, out: &mut Vec<u8>, cap: usize) -> Result<()> {
        if out.len().saturating_add(need) > cap {
            bail!("realm HTTP response body exceeds {cap}B cap");
        }
        let mut rem = need;
        while rem > 0 {
            let avail = self.buffered().len();
            if avail > 0 {
                let take = rem.min(avail);
                let start = self.pos;
                out.extend_from_slice(&self.buf[start..start + take]);
                self.consume(take);
                rem -= take;
                continue;
            }
            if self.fill().await? == 0 {
                bail!("realm HTTP unexpected EOF reading body");
            }
        }
        Ok(())
    }

    async fn read_to_eof_capped(&mut self, cap: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let avail = self.buffered().len();
            if avail > 0 {
                if out.len().saturating_add(avail) > cap {
                    bail!("realm HTTP response body exceeds {cap}B cap");
                }
                out.extend_from_slice(self.buffered());
                self.consume(avail);
            }
            if self.fill().await? == 0 {
                return Ok(out);
            }
        }
    }

    async fn read_chunked_capped(&mut self, cap: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let size_line = self.read_line_crlf(128).await?;
            let size_str = std::str::from_utf8(&size_line)
                .map_err(|_| anyhow!("invalid chunk size encoding"))?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_len = usize::from_str_radix(size_str, 16)
                .map_err(|_| anyhow!("invalid hex chunk size '{size_str}'"))?;
            if chunk_len == 0 {
                // Consume trailing headers until blank line.
                loop {
                    let trailer = self.read_line_crlf(1024).await?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                return Ok(out);
            }
            self.read_exact_vec(chunk_len, &mut out, cap).await?;
            let crlf = self.read_line_crlf(4).await?;
            if !crlf.is_empty() {
                bail!("invalid chunk terminator");
            }
        }
    }
}

struct ParsedHttpHead {
    status: u16,
    chunked: bool,
    content_length: Option<usize>,
}

fn parse_http_head(raw: &[u8]) -> Result<ParsedHttpHead> {
    let text =
        std::str::from_utf8(raw).map_err(|_| anyhow!("realm HTTP non-UTF8 response head"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("realm HTTP empty response"))?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        bail!("realm HTTP unexpected protocol '{proto}'");
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| anyhow!("realm HTTP missing status code"))?
        .parse()
        .map_err(|_| anyhow!("realm HTTP invalid status code"))?;

    let mut chunked = false;
    let mut content_length = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("transfer-encoding") {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                }
            } else if key.eq_ignore_ascii_case("content-length") {
                if let Ok(cl) = val.parse::<usize>() {
                    content_length = Some(cl);
                }
            }
        }
    }
    Ok(ParsedHttpHead {
        status,
        chunked,
        content_length,
    })
}

/// Incremental HTTP body reader that transparently decodes chunked transfer encoding for SSE.
pub(crate) struct SseStream<S = HttpConn> {
    stream: BufStream<S>,
    chunked: bool,
    chunk_remaining: usize,
    eof: bool,
    decoded: Vec<u8>,
    decoded_pos: usize,
}

impl<S: AsyncRead + Unpin> SseStream<S> {
    fn from_buf_stream(stream: BufStream<S>, chunked: bool) -> Self {
        Self {
            stream,
            chunked,
            chunk_remaining: 0,
            eof: false,
            decoded: Vec::with_capacity(2048),
            decoded_pos: 0,
        }
    }

    async fn read_more_decoded(&mut self) -> Result<usize> {
        if self.eof {
            return Ok(0);
        }
        if !self.chunked {
            if !self.stream.buffered().is_empty() {
                let avail = self.stream.buffered().len();
                self.decoded.extend_from_slice(self.stream.buffered());
                self.stream.consume(avail);
                return Ok(avail);
            }
            let n = self.stream.fill().await?;
            if n == 0 {
                self.eof = true;
                return Ok(0);
            }
            let avail = self.stream.buffered().len();
            self.decoded.extend_from_slice(self.stream.buffered());
            self.stream.consume(avail);
            return Ok(avail);
        }

        // Chunked mode: read chunk header if needed, then pull available bytes incrementally.
        if self.chunk_remaining == 0 {
            let size_line = self.stream.read_line_crlf(128).await?;
            let size_str = std::str::from_utf8(&size_line)
                .map_err(|_| anyhow!("SSE invalid chunk size"))?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_len = usize::from_str_radix(size_str, 16)
                .map_err(|_| anyhow!("SSE invalid hex chunk size '{size_str}'"))?;
            if chunk_len == 0 {
                self.eof = true;
                return Ok(0);
            }
            self.chunk_remaining = chunk_len;
        }

        if self.stream.buffered().is_empty() && self.stream.fill().await? == 0 {
            bail!("SSE unexpected EOF inside chunk");
        }
        let avail = self.stream.buffered().len();
        let take = avail.min(self.chunk_remaining);
        let start = self.stream.pos;
        self.decoded
            .extend_from_slice(&self.stream.buf[start..start + take]);
        self.stream.consume(take);
        self.chunk_remaining -= take;
        if self.chunk_remaining == 0 {
            let crlf = self.stream.read_line_crlf(4).await?;
            if !crlf.is_empty() {
                bail!("SSE invalid chunk terminator");
            }
        }
        Ok(take)
    }

    async fn read_sse_line(&mut self) -> Result<Option<String>> {
        loop {
            let slice = &self.decoded[self.decoded_pos..];
            if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
                if nl > MAX_SSE_LINE_BYTES {
                    bail!("SSE line exceeds {MAX_SSE_LINE_BYTES}B cap");
                }
                let mut end = nl;
                if end > 0 && slice[end - 1] == b'\r' {
                    end -= 1;
                }
                let line = String::from_utf8(slice[..end].to_vec())
                    .map_err(|_| anyhow!("SSE line is not valid UTF-8"))?;
                self.decoded_pos += nl + 1;
                if self.decoded_pos == self.decoded.len() {
                    self.decoded.clear();
                    self.decoded_pos = 0;
                } else if self.decoded_pos >= 8192 {
                    self.decoded.drain(..self.decoded_pos);
                    self.decoded_pos = 0;
                }
                return Ok(Some(line));
            }
            if slice.len() > MAX_SSE_LINE_BYTES {
                bail!("SSE line exceeds {MAX_SSE_LINE_BYTES}B cap");
            }
            if self.read_more_decoded().await? == 0 {
                if self.decoded_pos < self.decoded.len() {
                    let rem = &self.decoded[self.decoded_pos..];
                    let trimmed = rem.strip_suffix(b"\r").unwrap_or(rem);
                    let line = String::from_utf8(trimmed.to_vec())
                        .map_err(|_| anyhow!("SSE trailing line is not valid UTF-8"))?;
                    self.decoded.clear();
                    self.decoded_pos = 0;
                    return Ok(Some(line));
                }
                return Ok(None);
            }
        }
    }

    /// Read the next `punch` or `heartbeat_ack` SSE event; returns `Ok(None)` on clean EOF.
    pub(crate) async fn next_event(&mut self) -> Result<Option<SseEvent>> {
        let mut event_name = String::new();
        let mut data = String::new();
        loop {
            let Some(line) = self.read_sse_line().await? else {
                return Ok(None);
            };
            if line.is_empty() {
                if event_name.is_empty() && data.is_empty() {
                    continue;
                }
                let ev_kind = std::mem::take(&mut event_name);
                let ev_data = std::mem::take(&mut data);
                match ev_kind.as_str() {
                    "punch" => {
                        let parsed: PunchEvent = serde_json::from_str(&ev_data)
                            .map_err(|e| anyhow!("invalid SSE punch event JSON: {e}"))?;
                        return Ok(Some(SseEvent::Punch {
                            addresses: parsed.addresses,
                            nonce: parsed.nonce,
                            obfs: parsed.obfs,
                        }));
                    }
                    "heartbeat_ack" => {
                        let parsed: HeartbeatResponse = serde_json::from_str(&ev_data)
                            .map_err(|e| anyhow!("invalid SSE heartbeat_ack JSON: {e}"))?;
                        return Ok(Some(SseEvent::HeartbeatAck { ttl: parsed.ttl }));
                    }
                    _ => continue,
                }
            }
            if line.starts_with(':') {
                continue;
            }
            let Some((field, raw_val)) = line.split_once(':') else {
                continue;
            };
            let val = raw_val.strip_prefix(' ').unwrap_or(raw_val);
            match field {
                "event" => {
                    event_name.clear();
                    event_name.push_str(val);
                }
                "data" => {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    if data.len().saturating_add(val.len()) > MAX_SSE_DATA_BYTES {
                        bail!("SSE event data exceeds {MAX_SSE_DATA_BYTES}B cap");
                    }
                    data.push_str(val);
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct RendezvousClient {
    url: RealmServerUrl,
    token: String,
}

impl RendezvousClient {
    pub(crate) fn new(url: RealmServerUrl, token: String) -> Self {
        Self { url, token }
    }

    async fn connect_http(&self) -> Result<HttpConn> {
        let tcp = tokio::time::timeout(HTTP_CONNECT_TIMEOUT, async {
            if let Ok(ip) = self.url.host.parse::<IpAddr>() {
                return tokio::net::TcpStream::connect(SocketAddr::new(ip, self.url.port))
                    .await
                    .map_err(|e| anyhow!("realm connect: {e}"));
            }
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((self.url.host.as_str(), self.url.port))
                    .await
                    .map_err(|e| anyhow!("realm DNS lookup: {e}"))?
                    .collect();
            if addrs.is_empty() {
                bail!("realm DNS lookup returned no addresses");
            }
            let mut last_err = None;
            for sa in addrs {
                match tokio::net::TcpStream::connect(sa).await {
                    Ok(s) => return Ok(s),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(anyhow!(
                "realm connect failed: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no addresses".into())
            ))
        })
        .await
        .map_err(|_| anyhow!("realm HTTP connect timed out"))??;
        let _ = tcp.set_nodelay(true);

        if self.url.https {
            let tls_cfg = realm_https_client_config()?;
            let sni = rustls::pki_types::ServerName::try_from(self.url.host.clone())
                .map_err(|_| anyhow!("realm invalid TLS SNI '{}'", self.url.host))?;
            let connector = tokio_rustls::TlsConnector::from(tls_cfg);
            let tls = tokio::time::timeout(HTTP_CONNECT_TIMEOUT, connector.connect(sni, tcp))
                .await
                .map_err(|_| anyhow!("realm TLS handshake timed out"))?
                .map_err(|e| anyhow!("realm TLS handshake: {e}"))?;
            Ok(HttpConn::Tls(Box::new(tls)))
        } else {
            Ok(HttpConn::Plain(tcp))
        }
    }

    fn build_request_head(
        &self,
        method: &str,
        path: &str,
        bearer_token: &str,
        body_len: Option<usize>,
        sse: bool,
    ) -> Vec<u8> {
        let mut req = Vec::with_capacity(256);
        req.extend_from_slice(method.as_bytes());
        req.push(b' ');
        req.extend_from_slice(path.as_bytes());
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req.extend_from_slice(self.url.authority.as_bytes());
        if !bearer_token.is_empty() {
            req.extend_from_slice(b"\r\nAuthorization: Bearer ");
            req.extend_from_slice(bearer_token.as_bytes());
        }
        if sse {
            req.extend_from_slice(
                b"\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive",
            );
        } else {
            req.extend_from_slice(b"\r\nConnection: close");
        }
        if let Some(len) = body_len {
            req.extend_from_slice(b"\r\nContent-Type: application/json\r\nContent-Length: ");
            req.extend_from_slice(len.to_string().as_bytes());
        }
        req.extend_from_slice(b"\r\n\r\n");
        req
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_json<In: Serialize, Out: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        realm_id: &str,
        sub_path: &str,
        bearer: &str,
        body: Option<&In>,
        expected_status: u16,
        timeout: Duration,
    ) -> Result<Option<Out>> {
        let path = self.url.endpoint_path(realm_id, sub_path);
        let body_bytes = match body {
            Some(b) => Some(serde_json::to_vec(b)?),
            None => None,
        };
        let req_head = self.build_request_head(
            method,
            &path,
            bearer,
            body_bytes.as_ref().map(|v| v.len()),
            false,
        );

        let mut conn = self.connect_http().await?;
        let resp_bytes = tokio::time::timeout(timeout, async {
            conn.write_all(&req_head).await?;
            if let Some(ref b) = body_bytes {
                conn.write_all(b).await?;
            }
            conn.flush().await?;

            let mut reader = BufStream::new(conn);
            let raw_head = reader.read_headers(MAX_HTTP_HEADER_BYTES).await?;
            let head = parse_http_head(&raw_head)?;
            let resp_body = if head.status == 204 || head.status == 304 {
                Vec::new()
            } else if head.chunked {
                reader.read_chunked_capped(MAX_HTTP_JSON_BYTES).await?
            } else if let Some(cl) = head.content_length {
                let mut out = Vec::with_capacity(cl.min(MAX_HTTP_JSON_BYTES));
                reader
                    .read_exact_vec(cl, &mut out, MAX_HTTP_JSON_BYTES)
                    .await?;
                out
            } else {
                reader.read_to_eof_capped(MAX_HTTP_JSON_BYTES).await?
            };
            Ok::<(u16, Vec<u8>), anyhow::Error>((head.status, resp_body))
        })
        .await
        .map_err(|_| anyhow!("realm HTTP {method} {path} timed out"))??;

        let (status, resp_body) = resp_bytes;
        if status != expected_status {
            let err_resp: ErrorResponse = serde_json::from_slice(&resp_body).unwrap_or_default();
            return Err(RendezvousStatusError {
                status,
                code: err_resp.error,
                message: err_resp.message,
            }
            .into());
        }
        if expected_status == 204 || resp_body.is_empty() {
            return Ok(None);
        }
        let parsed: Out = serde_json::from_slice(&resp_body)
            .map_err(|e| anyhow!("realm HTTP {method} {path}: invalid JSON response: {e}"))?;
        Ok(Some(parsed))
    }

    pub(crate) async fn register(
        &self,
        realm_id: &str,
        addresses: &[SocketAddr],
    ) -> Result<RegisterResponse> {
        #[derive(Serialize)]
        struct Req {
            addresses: Vec<String>,
        }
        let req = Req {
            addresses: addresses
                .iter()
                .take(MAX_REALM_ADDRESSES)
                .map(|a| a.to_string())
                .collect(),
        };
        let resp: RegisterResponse = self
            .do_json(
                "POST",
                realm_id,
                "",
                &self.token,
                Some(&req),
                200,
                HTTP_IO_TIMEOUT,
            )
            .await?
            .ok_or_else(|| anyhow!("realm register returned empty body"))?;
        if resp.session_id.is_empty() {
            bail!("realm register returned empty session_id");
        }
        if resp.session_id.chars().any(|c| c.is_control()) {
            bail!("realm register returned invalid session_id");
        }
        Ok(resp)
    }

    pub(crate) async fn deregister(&self, realm_id: &str, session_id: &str) -> Result<()> {
        let _: Option<Value> = self
            .do_json::<Value, Value>(
                "DELETE",
                realm_id,
                "",
                session_id,
                None,
                204,
                Duration::from_secs(3),
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn heartbeat(
        &self,
        realm_id: &str,
        session_id: &str,
        addresses: Option<&[SocketAddr]>,
    ) -> Result<HeartbeatResponse> {
        let req = HeartbeatRequest {
            addresses: addresses.map(|a| {
                a.iter()
                    .take(MAX_REALM_ADDRESSES)
                    .map(|x| x.to_string())
                    .collect()
            }),
        };
        self.do_json(
            "POST",
            realm_id,
            "heartbeat",
            session_id,
            Some(&req),
            200,
            HTTP_IO_TIMEOUT,
        )
        .await?
        .ok_or_else(|| anyhow!("realm heartbeat returned empty body"))
    }

    pub(crate) async fn connect(
        &self,
        realm_id: &str,
        addresses: &[SocketAddr],
        meta: &PunchMetadata,
    ) -> Result<ConnectResponse> {
        let req = ConnectRequest {
            addresses: addresses
                .iter()
                .take(MAX_REALM_ADDRESSES)
                .map(|a| a.to_string())
                .collect(),
            nonce: meta.nonce.clone(),
            obfs: meta.obfs.clone(),
        };
        self.do_json(
            "POST",
            realm_id,
            "connect",
            &self.token,
            Some(&req),
            200,
            HTTP_CONNECT_RPC_TIMEOUT,
        )
        .await?
        .ok_or_else(|| anyhow!("realm connect returned empty body"))
    }

    pub(crate) async fn connect_response(
        &self,
        realm_id: &str,
        session_id: &str,
        nonce: &str,
        addresses: &[SocketAddr],
    ) -> Result<()> {
        #[derive(Serialize)]
        struct Req {
            addresses: Vec<String>,
        }
        let req = Req {
            addresses: addresses
                .iter()
                .take(MAX_REALM_ADDRESSES)
                .map(|a| a.to_string())
                .collect(),
        };
        let sub = format!("connects/{nonce}");
        let _: Option<Value> = self
            .do_json(
                "POST",
                realm_id,
                &sub,
                session_id,
                Some(&req),
                204,
                HTTP_IO_TIMEOUT,
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn open_events(
        &self,
        realm_id: &str,
        session_id: &str,
    ) -> Result<SseStream<HttpConn>> {
        let path = self.url.endpoint_path(realm_id, "events");
        let req_head = self.build_request_head("GET", &path, session_id, None, true);
        let mut conn = self.connect_http().await?;
        let (reader, head) = tokio::time::timeout(HTTP_IO_TIMEOUT, async {
            conn.write_all(&req_head).await?;
            conn.flush().await?;
            let mut reader = BufStream::new(conn);
            let raw_head = reader.read_headers(MAX_HTTP_HEADER_BYTES).await?;
            let head = parse_http_head(&raw_head)?;
            Ok::<_, anyhow::Error>((reader, head))
        })
        .await
        .map_err(|_| anyhow!("realm SSE connect timed out"))??;

        if head.status != 200 {
            let mut reader = reader;
            let body = if head.chunked {
                reader
                    .read_chunked_capped(MAX_HTTP_JSON_BYTES)
                    .await
                    .unwrap_or_default()
            } else if let Some(cl) = head.content_length {
                let mut out = Vec::new();
                let _ = reader
                    .read_exact_vec(cl, &mut out, MAX_HTTP_JSON_BYTES)
                    .await;
                out
            } else {
                reader
                    .read_to_eof_capped(MAX_HTTP_JSON_BYTES)
                    .await
                    .unwrap_or_default()
            };
            let err_resp: ErrorResponse = serde_json::from_slice(&body).unwrap_or_default();
            return Err(RendezvousStatusError {
                status: head.status,
                code: err_resp.error,
                message: err_resp.message,
            }
            .into());
        }
        Ok(SseStream::from_buf_stream(reader, head.chunked))
    }
}

// ---------- Outbound realm dial orchestration ----------

/// Choose the local UDP bind address for a realm outbound socket.
pub(crate) async fn choose_outbound_realm_bind(cfg: &Hy2RealmConfig) -> SocketAddr {
    match cfg.ip_version {
        IpVersion::V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpVersion::V6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        IpVersion::Any => {
            if let Ok(resolved) = resolve_stun_servers(&cfg.stun_servers, IpVersion::Any).await {
                if resolved.iter().any(|a| a.is_ipv6()) {
                    return SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
                }
            }
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        }
    }
}

/// Perform STUN discovery -> rendezvous `/connect` -> UDP hole-punch on `base_sock`,
/// returning the punched peer `SocketAddr` so the caller can hand the exact same
/// `base_sock` to `quinn::Endpoint::new_with_abstract_socket`.
pub(crate) async fn dial_outbound_realm(
    cfg: &Hy2RealmConfig,
    base_sock: &Arc<dyn quinn::AsyncUdpSocket>,
) -> Result<SocketAddr> {
    let local = base_sock.local_addr()?;
    let eff_family = cfg.ip_version.effective(local);
    let local_addrs = discover_stun_raw(
        base_sock,
        &cfg.stun_servers,
        eff_family,
        STUN_DEFAULT_TIMEOUT,
    )
    .await?;
    let meta = PunchMetadata::generate();
    let decoded = meta.decode()?;

    let client = RendezvousClient::new(cfg.server_url.clone(), cfg.token.clone());
    let resp = client.connect(&cfg.realm_id, &local_addrs, &meta).await?;
    if !resp.nonce.eq_ignore_ascii_case(&meta.nonce) {
        bail!("realm rendezvous returned mismatched punch nonce");
    }
    if !resp.obfs.eq_ignore_ascii_case(&meta.obfs) {
        bail!("realm rendezvous returned mismatched punch obfs key");
    }
    let peer_addrs = parse_untrusted_addrs(&resp.addresses, eff_family, MAX_REALM_ADDRESSES);
    if peer_addrs.is_empty() {
        bail!("realm rendezvous returned no usable peer addresses");
    }

    let punch_res = punch_client_raw(
        base_sock,
        &local_addrs,
        &peer_addrs,
        &decoded,
        eff_family,
        DEFAULT_PUNCH_TIMEOUT,
        DEFAULT_PUNCH_INTERVAL,
    )
    .await?;
    tracing::debug!(
        "hy2 realm '{}': client punch succeeded with peer {} ({:?}, pad={})",
        cfg.realm_id,
        punch_res.peer_addr,
        punch_res.packet.packet_type,
        punch_res.packet.padding_len
    );
    Ok(punch_res.peer_addr)
}

// ---------- Inbound realm lifecycle manager ----------

#[allow(clippy::too_many_arguments)]
async fn run_server_punch_attempt(
    sock: Arc<RealmSocket>,
    client: RendezvousClient,
    cfg: Hy2RealmConfig,
    session_id: String,
    cached_addrs: Vec<SocketAddr>,
    client_raw_addrs: Vec<String>,
    nonce: String,
    obfs: String,
) {
    let meta = PunchMetadata {
        nonce: nonce.clone(),
        obfs,
    };
    let Ok(decoded) = meta.decode() else {
        tracing::warn!(
            "hy2 realm '{}': ignoring punch event with invalid nonce/obfs",
            cfg.realm_id
        );
        return;
    };
    let Ok(local) = sock.local_addr() else {
        return;
    };
    let eff_family = cfg.ip_version.effective(local);
    let client_addrs = parse_untrusted_addrs(&client_raw_addrs, eff_family, MAX_REALM_ADDRESSES);
    if client_addrs.is_empty() {
        tracing::debug!(
            "hy2 realm '{}': ignoring punch event with no compatible client addresses",
            cfg.realm_id
        );
        return;
    }

    // Fresh STUN on the live QUIC socket; fall back to cached addresses if STUN fails.
    let server_addrs = match discover_stun_via_realm_socket(
        &sock,
        &cfg.stun_servers,
        eff_family,
        STUN_FRESH_TIMEOUT,
    )
    .await
    {
        Ok(addrs) if !addrs.is_empty() => addrs,
        Ok(_) | Err(_) => cached_addrs,
    };

    // Register punch attempt BEFORE posting `/connects/{nonce}` so even the client's
    // very first punch Hello is intercepted immediately without racing.
    let Some((mut rx, _guard)) = sock.register_punch_attempt(nonce.clone(), decoded) else {
        tracing::warn!(
            "hy2 realm '{}': dropping punch attempt (duplicate or active cap reached)",
            cfg.realm_id
        );
        return;
    };

    if !server_addrs.is_empty() {
        if let Err(e) = client
            .connect_response(&cfg.realm_id, &session_id, &nonce, &server_addrs)
            .await
        {
            tracing::debug!(
                "hy2 realm '{}': connect_response failed (continuing punch): {e}",
                cfg.realm_id
            );
        }
    }

    let candidates = candidate_punch_addrs(&server_addrs, &client_addrs, eff_family);
    if candidates.is_empty() {
        return;
    }

    let deadline = tokio::time::Instant::now() + DEFAULT_PUNCH_TIMEOUT;
    let mut ticker = tokio::time::interval(DEFAULT_PUNCH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => {
                tracing::debug!("hy2 realm '{}': server punch attempt timed out", cfg.realm_id);
                return;
            }
            _ = ticker.tick() => {
                let send_deadline = (tokio::time::Instant::now() + DEFAULT_PUNCH_INTERVAL).min(deadline);
                for &target in &candidates {
                    let pkt = encode_punch_packet(PunchPacketType::Hello, &decoded);
                    let _ = sock.send_raw(&pkt, target, send_deadline).await;
                }
            }
            ev = rx.recv() => {
                let Some(ev) = ev else { return };
                if ev.packet.packet_type == PunchPacketType::Hello {
                    let ack = encode_punch_packet(PunchPacketType::Ack, &decoded);
                    let ack_deadline = (tokio::time::Instant::now() + DEFAULT_PUNCH_INTERVAL).min(deadline);
                    let _ = sock.send_raw(&ack, ev.from, ack_deadline).await;
                }
                tracing::debug!(
                    "hy2 realm '{}': server punch succeeded with peer {}",
                    cfg.realm_id,
                    ev.from
                );
                return;
            }
        }
    }
}

/// Spawn the background inbound realm session manager (STUN -> register -> SSE + heartbeat -> punch).
///
/// Transient network / rendezvous / STUN failures are logged (never logging token/session_id)
/// and retried with exponential backoff (1s..=30s) so the inbound does not permanently die on
/// rendezvous outages. On `shutdown` signal, performs best-effort `DELETE /v1/{id}`.
pub(crate) fn spawn_inbound_realm_manager(
    cfg: Hy2RealmConfig,
    sock: Arc<RealmSocket>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let client = RendezvousClient::new(cfg.server_url.clone(), cfg.token.clone());
        let punch_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SERVER_PUNCHES));
        let mut backoff = Duration::from_secs(1);
        const MAX_BACKOFF: Duration = Duration::from_secs(30);

        loop {
            if *shutdown.borrow() {
                return;
            }

            let local = match sock.local_addr() {
                Ok(a) => a,
                Err(e) => {
                    tracing::error!(
                        "hy2 realm '{}': socket local_addr failed: {e}",
                        cfg.realm_id
                    );
                    return;
                }
            };
            let eff_family = cfg.ip_version.effective(local);

            // 1. Discover public addresses via STUN on the QUIC socket.
            let mut cached_addrs = match discover_stun_via_realm_socket(
                &sock,
                &cfg.stun_servers,
                eff_family,
                STUN_DEFAULT_TIMEOUT,
            )
            .await
            {
                Ok(a) => a,
                Err(e) => {
                    tracing::warn!(
                        "hy2 realm '{}': STUN discovery failed (retrying in {:?}): {e}",
                        cfg.realm_id,
                        backoff
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = shutdown.changed() => return,
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            };

            // 2. Register with rendezvous server.
            let reg = match client.register(&cfg.realm_id, &cached_addrs).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        "hy2 realm '{}': registration failed (retrying in {:?}): {e}",
                        cfg.realm_id,
                        backoff
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = shutdown.changed() => return,
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            };
            let session_id = reg.session_id;
            let mut ttl_secs = reg.ttl.clamp(5, 86_400);

            // 3. Open SSE event stream.
            let mut sse = match client.open_events(&cfg.realm_id, &session_id).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(
                        "hy2 realm '{}': failed to open SSE stream (retrying in {:?}): {e}",
                        cfg.realm_id,
                        backoff
                    );
                    let _ = client.deregister(&cfg.realm_id, &session_id).await;
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = shutdown.changed() => return,
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            };

            tracing::info!(
                "hy2 realm '{}': registered ({} addr(s), ttl={}s)",
                cfg.realm_id,
                cached_addrs.len(),
                ttl_secs
            );
            backoff = Duration::from_secs(1);

            let hb_period = Duration::from_secs((ttl_secs / 2).clamp(2, 300));
            let mut hb_timer =
                tokio::time::interval_at(tokio::time::Instant::now() + hb_period, hb_period);
            hb_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut hb_count: u64 = 0;
            let mut last_addr_refresh = Instant::now();
            let mut last_sse_activity = Instant::now();

            // 4. Active session loop: process SSE punch events + periodic heartbeats.
            let mut session_ok = true;
            while session_ok {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            let _ = client.deregister(&cfg.realm_id, &session_id).await;
                            return;
                        }
                    }
                    ev = sse.next_event() => {
                        match ev {
                            Ok(Some(SseEvent::Punch { addresses, nonce, obfs })) => {
                                last_sse_activity = Instant::now();
                                match punch_sem.clone().try_acquire_owned() {
                                    Ok(permit) => {
                                        let sock_c = sock.clone();
                                        let client_c = client.clone();
                                        let cfg_c = cfg.clone();
                                        let sid_c = session_id.clone();
                                        let cached_c = cached_addrs.clone();
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            run_server_punch_attempt(
                                                sock_c,
                                                client_c,
                                                cfg_c,
                                                sid_c,
                                                cached_c,
                                                addresses,
                                                nonce,
                                                obfs,
                                            )
                                            .await;
                                        });
                                    }
                                    Err(_) => {
                                        tracing::warn!(
                                            "hy2 realm '{}': concurrent punch cap ({MAX_CONCURRENT_SERVER_PUNCHES}) reached; dropping attempt",
                                            cfg.realm_id
                                        );
                                    }
                                }
                            }
                            Ok(Some(SseEvent::HeartbeatAck { ttl })) => {
                                last_sse_activity = Instant::now();
                                if ttl >= 5 {
                                    ttl_secs = ttl.clamp(5, 86_400);
                                }
                            }
                            Ok(None) => {
                                tracing::warn!(
                                    "hy2 realm '{}': SSE stream closed; reconnecting",
                                    cfg.realm_id
                                );
                                session_ok = false;
                            }
                            Err(e) => {
                                tracing::warn!(
                                    "hy2 realm '{}': SSE stream error ({e}); reconnecting",
                                    cfg.realm_id
                                );
                                session_ok = false;
                            }
                        }
                    }
                    _ = hb_timer.tick() => {
                        let stale_limit = (hb_period * 3).max(Duration::from_secs(15));
                        if hb_count >= 3 && last_sse_activity.elapsed() > stale_limit {
                            tracing::warn!(
                                "hy2 realm '{}': SSE stream stale (no heartbeat_ack); reconnecting",
                                cfg.realm_id
                            );
                            session_ok = false;
                            continue;
                        }
                        hb_count = hb_count.wrapping_add(1);
                        let should_refresh =
                            hb_count.is_multiple_of(5) || last_addr_refresh.elapsed() >= Duration::from_secs(300);
                        let refreshed = if should_refresh {
                            match discover_stun_via_realm_socket(
                                &sock,
                                &cfg.stun_servers,
                                eff_family,
                                STUN_FRESH_TIMEOUT,
                            )
                            .await
                            {
                                Ok(new_addrs) if !new_addrs.is_empty() => {
                                    cached_addrs = new_addrs;
                                    last_addr_refresh = Instant::now();
                                    Some(cached_addrs.as_slice())
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        match client.heartbeat(&cfg.realm_id, &session_id, refreshed).await {
                            Ok(hb) => {
                                let _ = hb.ttl;
                            }
                            Err(e) => {
                                tracing::warn!(
                                    "hy2 realm '{}': heartbeat failed ({e}); re-registering",
                                    cfg.realm_id
                                );
                                session_ok = false;
                            }
                        }
                    }
                }
            }

            // Session dropped: best-effort deregister before re-registering after short backoff.
            let _ = client.deregister(&cfg.realm_id, &session_id).await;
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = shutdown.changed() => return,
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    })
}

/// Drop guard that triggers the inbound realm manager shutdown signal when `serve_inbound` exits.
pub(crate) struct RealmShutdownGuard(Option<watch::Sender<bool>>);

impl RealmShutdownGuard {
    pub(crate) fn new(tx: watch::Sender<bool>) -> Self {
        Self(Some(tx))
    }
}

impl Drop for RealmShutdownGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn punch_packet_roundtrip_and_rejects_invalid() {
        let meta = PunchMetadata::generate();
        let decoded = meta.decode().unwrap();

        for ty in [PunchPacketType::Hello, PunchPacketType::Ack] {
            let wire = encode_punch_packet(ty, &decoded);
            assert!(wire.len() >= PUNCH_MIN_WIRE_LEN && wire.len() <= PUNCH_MAX_WIRE_LEN);
            let parsed = decode_punch_packet(&wire, &decoded).expect("valid punch packet");
            assert_eq!(parsed.packet_type, ty);
            assert_eq!(parsed.padding_len, wire.len() - PUNCH_MIN_WIRE_LEN);
        }

        // Too short / too long.
        assert!(decode_punch_packet(&[0u8; PUNCH_MIN_WIRE_LEN - 1], &decoded).is_none());
        assert!(decode_punch_packet(&vec![0u8; PUNCH_MAX_WIRE_LEN + 1], &decoded).is_none());

        // Wrong obfs key -> bad magic.
        let other = PunchMetadata::generate().decode().unwrap();
        let wire = encode_punch_packet(PunchPacketType::Hello, &decoded);
        assert!(decode_punch_packet(&wire, &other).is_none());

        // Wrong nonce (same obfs key).
        let wrong_nonce = DecodedPunchMetadata {
            nonce: [0xAA; PUNCH_NONCE_SIZE],
            obfs_key: decoded.obfs_key,
        };
        assert!(decode_punch_packet(&wire, &wrong_nonce).is_none());

        // Invalid packet type (0x03).
        let mut bad_type = vec![0u8; PUNCH_MIN_WIRE_LEN];
        let salt = [1u8; PUNCH_SALT_LEN];
        bad_type[..PUNCH_SALT_LEN].copy_from_slice(&salt);
        bad_type[PUNCH_SALT_LEN..PUNCH_SALT_LEN + 8].copy_from_slice(&PUNCH_MAGIC);
        bad_type[PUNCH_SALT_LEN + 8] = 0x03;
        bad_type[PUNCH_SALT_LEN + 9..PUNCH_SALT_LEN + 25].copy_from_slice(&decoded.nonce);
        xor_punch_payload(&mut bad_type[PUNCH_SALT_LEN..], &decoded.obfs_key, &salt);
        assert!(decode_punch_packet(&bad_type, &decoded).is_none());
    }

    #[test]
    fn stun_request_and_response_v4_v6_and_bad_packets() {
        let (req, txid) = build_stun_binding_request();
        assert_eq!(req.len(), 20);
        assert!(is_stun_message(&req));
        // Binding request is not a binding success response.
        assert!(parse_stun_binding_response(&req).is_none());

        // Build XOR-MAPPED-ADDRESS IPv4 response for 203.0.113.10:4433.
        let mut resp4 = Vec::new();
        resp4.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp4.extend_from_slice(&12u16.to_be_bytes()); // 4 attr hdr + 8 attr val
        resp4.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp4.extend_from_slice(&txid);
        resp4.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp4.extend_from_slice(&8u16.to_be_bytes());
        resp4.push(0);
        resp4.push(0x01); // IPv4
        resp4.extend_from_slice(&(4433u16 ^ 0x2112).to_be_bytes());
        let ip4 = [203u8, 0, 113, 10];
        for i in 0..4 {
            resp4.push(ip4[i] ^ STUN_MAGIC_COOKIE[i]);
        }
        let (got_txid, got_addr) = parse_stun_binding_response(&resp4).expect("v4 stun");
        assert_eq!(got_txid, txid);
        assert_eq!(got_addr, "203.0.113.10:4433".parse::<SocketAddr>().unwrap());

        // Build XOR-MAPPED-ADDRESS IPv6 response for [2001:db8::1]:51820.
        let ip6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let ip6_bytes = ip6.octets();
        let mut resp6 = Vec::new();
        resp6.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp6.extend_from_slice(&24u16.to_be_bytes()); // 4 attr hdr + 20 attr val
        resp6.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp6.extend_from_slice(&txid);
        resp6.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp6.extend_from_slice(&20u16.to_be_bytes());
        resp6.push(0);
        resp6.push(0x02); // IPv6
        resp6.extend_from_slice(&(51820u16 ^ 0x2112).to_be_bytes());
        for i in 0..4 {
            resp6.push(ip6_bytes[i] ^ STUN_MAGIC_COOKIE[i]);
        }
        for i in 0..12 {
            resp6.push(ip6_bytes[4 + i] ^ txid[i]);
        }
        let (got_txid6, got_addr6) = parse_stun_binding_response(&resp6).expect("v6 stun");
        assert_eq!(got_txid6, txid);
        assert_eq!(
            got_addr6,
            "[2001:db8::1]:51820".parse::<SocketAddr>().unwrap()
        );

        // Corrupt magic cookie -> rejected.
        let mut bad = resp4.clone();
        bad[4] ^= 0xFF;
        assert!(!is_stun_message(&bad));
        assert!(parse_stun_binding_response(&bad).is_none());

        // Truncated -> rejected.
        assert!(parse_stun_binding_response(&resp4[..19]).is_none());

        // MAPPED-ADDRESS fallback when XOR-MAPPED-ADDRESS is absent.
        let mut resp_mapped = Vec::new();
        resp_mapped.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp_mapped.extend_from_slice(&12u16.to_be_bytes());
        resp_mapped.extend_from_slice(&STUN_MAGIC_COOKIE);
        resp_mapped.extend_from_slice(&txid);
        resp_mapped.extend_from_slice(&STUN_ATTR_MAPPED_ADDRESS.to_be_bytes());
        resp_mapped.extend_from_slice(&8u16.to_be_bytes());
        resp_mapped.push(0);
        resp_mapped.push(0x01);
        resp_mapped.extend_from_slice(&5555u16.to_be_bytes());
        resp_mapped.extend_from_slice(&[198, 51, 100, 7]);
        let (got_txid_m, got_addr_m) =
            parse_stun_binding_response(&resp_mapped).expect("mapped fallback");
        assert_eq!(got_txid_m, txid);
        assert_eq!(
            got_addr_m,
            "198.51.100.7:5555".parse::<SocketAddr>().unwrap()
        );

        // Different txid in response does not match expected txid.
        let mut other_txid_resp = resp4.clone();
        other_txid_resp[8] ^= 0x01;
        let (parsed_other_txid, _) =
            parse_stun_binding_response(&other_txid_resp).expect("valid format");
        assert_ne!(parsed_other_txid, txid);
    }

    #[test]
    fn rendezvous_auth_header_and_debug_redaction() {
        let url = parse_realm_server_url("https://realm.example.com:8443/api").unwrap();
        let client = RendezvousClient::new(url.clone(), "super-secret-token".into());

        // Non-empty token includes Authorization: Bearer.
        let head_with = String::from_utf8(client.build_request_head(
            "POST",
            "/api/v1/demo",
            "super-secret-token",
            Some(12),
            false,
        ))
        .unwrap();
        assert!(head_with.contains("Authorization: Bearer super-secret-token\r\n"));
        assert!(head_with.contains("Host: realm.example.com:8443\r\n"));

        // Empty token omits Authorization header completely.
        let head_empty = String::from_utf8(client.build_request_head(
            "POST",
            "/api/v1/demo",
            "",
            Some(12),
            false,
        ))
        .unwrap();
        assert!(!head_empty.contains("Authorization:"));

        // Hy2RealmConfig Debug impl never leaks the token.
        let cfg = Hy2RealmConfig {
            server_url: url,
            token: "super-secret-token".into(),
            realm_id: "demo".into(),
            stun_servers: vec![parse_stun_server("127.0.0.1:3478").unwrap()],
            ip_version: IpVersion::V4,
            port_mapping: PortMappingConfig::default(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-token"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn rendezvous_json_and_untrusted_addr_filtering() {
        let err: ErrorResponse =
            serde_json::from_str(r#"{"error":"realm_not_found","message":"realm not registered"}"#)
                .unwrap();
        let status_err = RendezvousStatusError {
            status: 404,
            code: err.error,
            message: err.message,
        };
        let msg = status_err.to_string();
        assert!(msg.contains("404") && msg.contains("realm_not_found"));

        let raw = vec![
            "not-an-addr".to_string(),
            "203.0.113.1:0".to_string(),
            "203.0.113.1:4433".to_string(),
            "203.0.113.1:4433".to_string(), // duplicate
            "[2001:db8::1]:4433".to_string(),
            "[::ffff:203.0.113.2]:5000".to_string(), // v4-mapped unmapped to v4
        ];
        let v4 = parse_untrusted_addrs(&raw, IpVersion::V4, MAX_REALM_ADDRESSES);
        assert_eq!(
            v4,
            vec![
                "203.0.113.1:4433".parse::<SocketAddr>().unwrap(),
                "203.0.113.2:5000".parse::<SocketAddr>().unwrap(),
            ]
        );
        let v6 = parse_untrusted_addrs(&raw, IpVersion::V6, MAX_REALM_ADDRESSES);
        assert_eq!(
            v6,
            vec!["[2001:db8::1]:4433".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn server_url_path_joining_with_and_without_prefix() {
        let u1 = parse_realm_server_url("https://realm.example.com").unwrap();
        assert_eq!(u1.host, "realm.example.com");
        assert_eq!(u1.port, 443);
        assert_eq!(u1.authority, "realm.example.com");
        assert_eq!(u1.endpoint_path("my-realm", ""), "/v1/my-realm");
        assert_eq!(
            u1.endpoint_path("my-realm", "events"),
            "/v1/my-realm/events"
        );
        assert_eq!(
            u1.endpoint_path("my-realm", "connects/abcd"),
            "/v1/my-realm/connects/abcd"
        );

        let u2 = parse_realm_server_url("http://127.0.0.1:8443/prefix/sub/").unwrap();
        assert_eq!(u2.authority, "127.0.0.1:8443");
        assert_eq!(
            u2.endpoint_path("r1", "connect"),
            "/prefix/sub/v1/r1/connect"
        );
    }

    #[tokio::test]
    async fn sse_stream_parses_chunked_punch_and_heartbeat_ack() {
        let (mut writer, reader) = tokio::io::duplex(4096);
        let chunk1 = b": keepalive\n\nevent: heartbeat_ack\ndata: {\"ttl\":60}\n\n";
        let chunk2 = b"event: punch\ndata: {\"addresses\":[\"127.0.0.1:5000\"],\"nonce\":\"00112233445566778899aabbccddeeff\",\"obfs\":\"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"}\n\n";
        let wire = format!(
            "{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk1.len(),
            std::str::from_utf8(chunk1).unwrap(),
            chunk2.len(),
            std::str::from_utf8(chunk2).unwrap(),
        );
        tokio::spawn(async move {
            writer.write_all(wire.as_bytes()).await.unwrap();
            writer.shutdown().await.unwrap();
        });

        let mut sse = SseStream::from_buf_stream(BufStream::new(reader), true);
        assert_eq!(
            sse.next_event().await.unwrap(),
            Some(SseEvent::HeartbeatAck { ttl: 60 })
        );
        assert_eq!(
            sse.next_event().await.unwrap(),
            Some(SseEvent::Punch {
                addresses: vec!["127.0.0.1:5000".into()],
                nonce: "00112233445566778899aabbccddeeff".into(),
                obfs: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".into(),
            })
        );
        assert_eq!(sse.next_event().await.unwrap(), None);
    }

    #[test]
    fn symmetric_nat_candidate_expansion() {
        let local = vec!["198.51.100.1:10000".parse().unwrap()];
        let peer = vec![
            "203.0.113.10:20000".parse().unwrap(),
            "203.0.113.10:20002".parse().unwrap(),
        ];
        let cands = candidate_punch_addrs(&local, &peer, IpVersion::V4);
        // Should expand 20000..=20006 (20002 + 4).
        for p in 20000..=20006 {
            let expected: SocketAddr = format!("203.0.113.10:{p}").parse().unwrap();
            assert!(cands.contains(&expected), "missing expanded port {p}");
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum MockSendMode {
        WouldBlockUntilPolled,
        AlwaysWouldBlock,
        AlwaysErr(io::ErrorKind),
    }

    #[derive(Debug)]
    struct MockStunUdpSocket {
        local: SocketAddr,
        mapped_reply: SocketAddr,
        mode: MockSendMode,
        writable: std::sync::atomic::AtomicBool,
        poll_writable_calls: std::sync::atomic::AtomicUsize,
        rx_queue: StdMutex<std::collections::VecDeque<(Vec<u8>, SocketAddr)>>,
        rx_waker: StdMutex<Option<std::task::Waker>>,
    }

    #[derive(Debug)]
    struct MockUdpPoller {
        sock: Arc<MockStunUdpSocket>,
        yielded_once: bool,
    }

    impl quinn::UdpPoller for MockUdpPoller {
        fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
            self.sock
                .poll_writable_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if !self.yielded_once {
                self.yielded_once = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if matches!(self.sock.mode, MockSendMode::WouldBlockUntilPolled) {
                self.sock
                    .writable
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Poll::Ready(Ok(()))
        }
    }

    impl MockStunUdpSocket {
        fn new(mode: MockSendMode) -> Arc<Self> {
            Arc::new(Self {
                local: "127.0.0.1:41000".parse().unwrap(),
                mapped_reply: "127.0.0.1:41000".parse().unwrap(),
                mode,
                writable: std::sync::atomic::AtomicBool::new(false),
                poll_writable_calls: std::sync::atomic::AtomicUsize::new(0),
                rx_queue: StdMutex::new(std::collections::VecDeque::new()),
                rx_waker: StdMutex::new(None),
            })
        }

        fn build_v4_stun_resp(&self, txid: &[u8]) -> Vec<u8> {
            let SocketAddr::V4(v4) = self.mapped_reply else {
                unreachable!()
            };
            let mut resp = Vec::with_capacity(32);
            resp.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
            resp.extend_from_slice(&12u16.to_be_bytes());
            resp.extend_from_slice(&STUN_MAGIC_COOKIE);
            resp.extend_from_slice(txid);
            resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.push(0);
            resp.push(0x01);
            resp.extend_from_slice(&(v4.port() ^ 0x2112).to_be_bytes());
            let octs = v4.ip().octets();
            for i in 0..4 {
                resp.push(octs[i] ^ STUN_MAGIC_COOKIE[i]);
            }
            resp
        }
    }

    impl quinn::AsyncUdpSocket for MockStunUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(MockUdpPoller {
                sock: self,
                yielded_once: false,
            })
        }

        fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
            match self.mode {
                MockSendMode::AlwaysErr(kind) => {
                    return Err(io::Error::new(kind, "mock send error"));
                }
                MockSendMode::AlwaysWouldBlock => {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                MockSendMode::WouldBlockUntilPolled => {
                    if !self.writable.load(std::sync::atomic::Ordering::SeqCst) {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                }
            }
            if is_stun_message(transmit.contents) {
                let resp = self.build_v4_stun_resp(&transmit.contents[8..20]);
                self.rx_queue
                    .lock()
                    .unwrap()
                    .push_back((resp, transmit.destination));
                if let Some(w) = self.rx_waker.lock().unwrap().take() {
                    w.wake();
                }
            }
            Ok(())
        }

        fn poll_recv(
            &self,
            cx: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            if let Some((pkt, from)) = self.rx_queue.lock().unwrap().pop_front() {
                let n = pkt.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&pkt[..n]);
                meta[0] = quinn::udp::RecvMeta {
                    addr: from,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
            *self.rx_waker.lock().unwrap() = Some(cx.waker().clone());
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
        }
    }

    #[tokio::test]
    async fn stun_discovery_awaits_poll_writable_on_wouldblock() {
        let stun_servers = vec![parse_stun_server("127.0.0.1:3478").unwrap()];

        // 1. Outbound path: discover_stun_raw must wait for poll_writable when try_send returns WouldBlock.
        let mock_raw = MockStunUdpSocket::new(MockSendMode::WouldBlockUntilPolled);
        let sock_raw: Arc<dyn quinn::AsyncUdpSocket> = mock_raw.clone();
        let addrs = discover_stun_raw(
            &sock_raw,
            &stun_servers,
            IpVersion::V4,
            Duration::from_secs(2),
        )
        .await
        .expect("discover_stun_raw should recover after poll_writable");
        assert_eq!(
            addrs,
            vec!["127.0.0.1:41000".parse::<SocketAddr>().unwrap()]
        );
        assert!(
            mock_raw
                .poll_writable_calls
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2,
            "expected poll_writable to be polled until ready"
        );

        // 2. Inbound path: discover_stun_via_realm_socket must also await poll_writable.
        let mock_in = MockStunUdpSocket::new(MockSendMode::WouldBlockUntilPolled);
        let realm_sock = RealmSocket::new(mock_in.clone());
        let driver_sock = realm_sock.clone();
        let driver = tokio::spawn(async move {
            use quinn::AsyncUdpSocket as _;
            let mut buf = [0u8; 1500];
            loop {
                let _ = futures::future::poll_fn(|cx| {
                    let mut slices = [IoSliceMut::new(&mut buf)];
                    let mut meta = [quinn::udp::RecvMeta::default()];
                    driver_sock.poll_recv(cx, &mut slices, &mut meta)
                })
                .await;
            }
        });
        let addrs_in = discover_stun_via_realm_socket(
            &realm_sock,
            &stun_servers,
            IpVersion::V4,
            Duration::from_secs(2),
        )
        .await
        .expect("discover_stun_via_realm_socket should recover after poll_writable");
        driver.abort();
        assert_eq!(
            addrs_in,
            vec!["127.0.0.1:41000".parse::<SocketAddr>().unwrap()]
        );
        assert!(
            mock_in
                .poll_writable_calls
                .load(std::sync::atomic::Ordering::SeqCst)
                >= 2
        );

        // 3. Real freshly-wrapped quinn TokioRuntime socket: send_raw_udp_async must succeed
        // without prior yields even though tokio::net::UdpSocket::from_std starts unready.
        let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let wrapped = quinn::default_runtime()
            .expect("tokio quinn runtime")
            .wrap_udp_socket(std_sock)
            .unwrap();
        let (pkt, _) = build_stun_binding_request();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        send_raw_udp_async(&wrapped, &pkt, "127.0.0.1:9".parse().unwrap(), deadline)
            .await
            .expect("send_raw_udp_async should wait for initial tokio write readiness");
    }

    #[tokio::test]
    async fn stun_send_failure_reports_target_and_io_error_kind() {
        let stun_servers = vec![parse_stun_server("127.0.0.1:3478").unwrap()];

        // Non-WouldBlock error fails immediately with target and ErrorKind.
        let mock_err: Arc<dyn quinn::AsyncUdpSocket> =
            MockStunUdpSocket::new(MockSendMode::AlwaysErr(io::ErrorKind::PermissionDenied));
        let err = discover_stun_raw(
            &mock_err,
            &stun_servers,
            IpVersion::V4,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("failed to send any STUN binding requests")
                && msg.contains("127.0.0.1:3478")
                && msg.contains("PermissionDenied"),
            "unexpected error message: {msg}"
        );

        // Persistent WouldBlock terminates within timeout and reports WouldBlock + target.
        let mock_wb: Arc<dyn quinn::AsyncUdpSocket> =
            MockStunUdpSocket::new(MockSendMode::AlwaysWouldBlock);
        let err_wb = discover_stun_raw(
            &mock_wb,
            &stun_servers,
            IpVersion::V4,
            Duration::from_millis(60),
        )
        .await
        .unwrap_err();
        let msg_wb = format!("{err_wb:#}");
        assert!(
            msg_wb.contains("failed to send any STUN binding requests")
                && msg_wb.contains("127.0.0.1:3478")
                && msg_wb.contains("WouldBlock"),
            "unexpected WouldBlock error message: {msg_wb}"
        );

        // Inbound path also includes target and ErrorKind on failure.
        let realm_err = RealmSocket::new(MockStunUdpSocket::new(MockSendMode::AlwaysErr(
            io::ErrorKind::NetworkUnreachable,
        )));
        let err_in = discover_stun_via_realm_socket(
            &realm_err,
            &stun_servers,
            IpVersion::V4,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        let msg_in = format!("{err_in:#}");
        assert!(
            msg_in.contains("failed to send any STUN binding requests")
                && msg_in.contains("127.0.0.1:3478")
                && msg_in.contains("NetworkUnreachable"),
            "unexpected inbound error message: {msg_in}"
        );
    }
}

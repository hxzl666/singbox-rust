//! Mieru proxy protocol (TCP + UDP underlay, inbound + outbound), implemented
//! from the public `enfein/mieru` protocol specification (`docs/protocol.md`)
//! and sing-box / hiddify configuration schema.
//!
//! # Implemented scope
//! - Outbound (`build_outbound`) and inbound (`validate_inbound`,
//!   `serve_inbound`, `handle_stream` for shadowtls detour injection).
//! - Both TCP and UDP underlays (`transport`: `"TCP"` / `"UDP"`).
//! - XChaCha20-Poly1305 AEAD framing with time-bucketed PBKDF2-HMAC-SHA256
//!   (64 iterations, 120s rounding window, +/- 1 bucket trial on receive,
//!   username hint in nonce[20..24], per-(user, bucket) derived key cache).
//! - Session multiplexing (`MULTIPLEXING_OFF`/`LOW`/`MIDDLE`/`HIGH`: 1/4/16/64
//!   sessions per underlay) and handshake modes (`HANDSHAKE_STANDARD`,
//!   `HANDSHAKE_NO_WAIT`).
//! - SOCKS5 TCP connect (`cmd=1`) and UDP associate (`cmd=3`, encapsulated
//!   `[0x00, len_be_u16, socks5_udp_packet, 0xff]` over the session stream).
//! - UDP reliability: per-session sequence numbers, receiver reorder buffer
//!   with deduplication, per-segment ACKs, and 500ms retransmission (up to 10
//!   retries) for data and open requests.
//! - Port range expansion (`server_ports`, `listen_ports`) and hiddify
//!   `portBindings` (`first matching` on outbound, `all matching` on inbound).
//! - Outbound `detour` on TCP transport.
//!
//! # Honest limits & unverified interop
//! - `traffic_pattern` is NOT implemented; non-empty values return an explicit
//!   error.
//! - `detour` over UDP transport is NOT supported and returns an explicit error.
//! - TCP transport does not send standalone ACK segments (TCP provides
//!   underlay reliability); ACKs are sent on UDP transport only.
//! - Server sends `openResp` success immediately upon parsing a valid `openReq`
//!   (not gated on upstream TCP connect; if routing/dialing fails the session
//!   closes).
//! - Nonce increment treats the 24-byte nonce as a big-endian 192-bit integer
//!   incremented by 1 per AEAD operation (metadata, then payload if non-empty).
//!   Wire interoperability with upstream `enfein/mieru` binaries has NOT been
//!   verified.

use crate::core::*;
use crate::proto_ss::{parse_socks_addr_bytes, route_and_copy};
use crate::transport::bridged;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Cursor;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify};

type HmacSha256 = Hmac<Sha256>;

const SEG_OPEN_REQ: u8 = 2;
const SEG_OPEN_RESP: u8 = 3;
const SEG_CLOSE_REQ: u8 = 4;
const SEG_CLOSE_RESP: u8 = 5;
const SEG_DATA_C2S: u8 = 6;
const SEG_DATA_S2C: u8 = 7;
const SEG_ACK_C2S: u8 = 8;
const SEG_ACK_S2C: u8 = 9;

const META_PLAIN_LEN: usize = 32;
const AEAD_TAG_LEN: usize = 16;
const META_ENC_LEN: usize = META_PLAIN_LEN + AEAD_TAG_LEN;
const NONCE_LEN: usize = 24;

const MAX_TCP_PAYLOAD: usize = 16384;
const MAX_UDP_PAYLOAD: usize = 1200;
const MAX_RX_PAYLOAD: usize = 32768;
const DEFAULT_WINDOW: u16 = 4096;
const MAX_PADDING_SEND: u8 = 32;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_SEGMENT_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_RETX_INTERVAL: Duration = Duration::from_millis(500);
const UDP_RETX_TICK: Duration = Duration::from_millis(100);
const UDP_RETX_MAX_RETRIES: u32 = 10;
const UDP_MAX_INFLIGHT: usize = 64;
const UDP_MAX_REORDER: usize = 256;
const UDP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_CLOSE_GRACE: Duration = Duration::from_secs(5);
const MAX_KEY_CACHE_ENTRIES: usize = 4096;
const MAX_UDP_ASSOC_DESTS: usize = 256;
/// Segment-count cap per session queue. The real bound is the byte
/// budget below: a count-only cap of 64 killed slow-but-legitimate
/// consumers after ~1-2MiB while letting 64 tiny segments fill it.
const SESSION_CHAN_CAP: usize = 1024;
/// Per-session queued payload budget (channel + segment being written
/// to the local stream). Past it the session is closed with CLOSE_REQ
/// instead of silently desyncing / hanging the peer.
const SESSION_QUEUE_BYTES: usize = 2 * 1024 * 1024;
/// Global queued payload budget across all mieru sessions (both
/// directions, client + server): per-session budgets alone multiply
/// by the established quota into hundreds of MiB on a 512MB box.
const GLOBAL_QUEUE_BYTES: usize = 32 * 1024 * 1024;
/// UDP association idle bound: no packet in either direction for this
/// long closes the association (and releases its established permit).
const UDP_ASSOC_IDLE: Duration = Duration::from_secs(300);

// ============================================================================
// Configuration
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "TCP",
            Transport::Udp => "UDP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandshakeMode {
    Standard,
    NoWait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkFilter {
    Both,
    TcpOnly,
    UdpOnly,
}

#[derive(Clone)]
struct UserCred {
    username: String,
    hashed: [u8; 32],
}

impl UserCred {
    fn new(username: String, password: &str) -> Self {
        let hashed = hash_user_password(&username, password);
        Self { username, hashed }
    }
}

#[derive(Clone)]
struct OutboundConfig {
    tag: String,
    server: String,
    ports: Vec<u16>,
    transport: Transport,
    user: UserCred,
    max_sessions: usize,
    handshake_mode: HandshakeMode,
    network: NetworkFilter,
    detour: Option<OutboundRef>,
}

#[derive(Clone)]
struct InboundConfig {
    tag: String,
    listen: IpAddr,
    ports: Vec<u16>,
    transport: Transport,
    users: Vec<UserCred>,
}

fn parse_transport_str(val: &str, field: &str) -> Result<Transport> {
    match val.trim().to_ascii_uppercase().as_str() {
        "" | "TCP" => Ok(Transport::Tcp),
        "UDP" => Ok(Transport::Udp),
        other => Err(anyhow!("mieru: unsupported {field}: {other}")),
    }
}

fn parse_transport(v: &Value) -> Result<Transport> {
    match s_strict(v, "transport", "mieru")? {
        None => Ok(Transport::Tcp),
        Some(x) => parse_transport_str(x, "transport"),
    }
}

fn parse_multiplexing(v: &Value) -> Result<usize> {
    let raw = s_strict(v, "multiplexing", "mieru")?.unwrap_or("");
    let norm = raw.trim().to_ascii_uppercase();
    let stripped = norm.strip_prefix("MULTIPLEXING_").unwrap_or(&norm);
    match stripped {
        "" | "LOW" => Ok(4),
        "OFF" => Ok(1),
        "MIDDLE" => Ok(16),
        "HIGH" => Ok(64),
        _ => Err(anyhow!("mieru: unsupported multiplexing: {raw}")),
    }
}

fn parse_handshake_mode(v: &Value) -> Result<HandshakeMode> {
    let raw = s_strict(v, "handshake_mode", "mieru")?.unwrap_or("");
    let norm = raw.trim().to_ascii_uppercase();
    let stripped = norm.strip_prefix("HANDSHAKE_").unwrap_or(&norm);
    match stripped {
        "" | "STANDARD" => Ok(HandshakeMode::Standard),
        "NO_WAIT" => Ok(HandshakeMode::NoWait),
        _ => Err(anyhow!("mieru: unsupported handshake_mode: {raw}")),
    }
}

fn parse_network_filter(v: &Value) -> Result<NetworkFilter> {
    let raw = s_strict(v, "network", "mieru")?.unwrap_or("");
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(NetworkFilter::Both),
        "tcp" => Ok(NetworkFilter::TcpOnly),
        "udp" => Ok(NetworkFilter::UdpOnly),
        other => Err(anyhow!("mieru: unsupported network: {other}")),
    }
}

pub(crate) fn check_traffic_pattern(v: &Value) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("mieru config must be an object, got {v}"));
    }
    if let Some(tp) = v.get("traffic_pattern") {
        let non_empty = match tp {
            Value::Null => false,
            Value::String(s) => !s.trim().is_empty(),
            Value::Object(m) => !m.is_empty(),
            _ => true,
        };
        if non_empty {
            return Err(anyhow!(
                "mieru: traffic_pattern is unsupported in this kernel"
            ));
        }
    }
    Ok(())
}

fn parse_port_u16(n: u64, field: &str) -> Result<u16> {
    if n == 0 || n > 65535 {
        return Err(anyhow!("mieru: invalid port {n} in {field}"));
    }
    Ok(n as u16)
}

fn parse_port_range_str(spec: &str, field: &str) -> Result<Vec<u16>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("mieru: empty port entry in {field}"));
    }
    let sep = if trimmed.contains('-') {
        Some('-')
    } else if trimmed.contains(':') {
        Some(':')
    } else {
        None
    };
    if let Some(ch) = sep {
        let (a, b) = trimmed
            .split_once(ch)
            .ok_or_else(|| anyhow!("mieru: invalid port range '{spec}' in {field}"))?;
        let start: u16 = a
            .trim()
            .parse()
            .map_err(|_| anyhow!("mieru: invalid port range start '{spec}' in {field}"))?;
        let end: u16 = b
            .trim()
            .parse()
            .map_err(|_| anyhow!("mieru: invalid port range end '{spec}' in {field}"))?;
        if start == 0 || start > end {
            return Err(anyhow!("mieru: invalid port range '{spec}' in {field}"));
        }
        Ok((start..=end).collect())
    } else {
        let p: u16 = trimmed
            .parse()
            .map_err(|_| anyhow!("mieru: invalid port '{spec}' in {field}"))?;
        if p == 0 {
            return Err(anyhow!("mieru: port 0 invalid in {field}"));
        }
        Ok(vec![p])
    }
}

fn parse_ports_list(val: &Value, field: &str) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    match val {
        Value::String(s) => out.extend(parse_port_range_str(s, field)?),
        Value::Number(n) => {
            let p = n
                .as_u64()
                .ok_or_else(|| anyhow!("mieru: invalid port number in {field}"))?;
            out.push(parse_port_u16(p, field)?);
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(s) => out.extend(parse_port_range_str(s, field)?),
                    Value::Number(n) => {
                        let p = n
                            .as_u64()
                            .ok_or_else(|| anyhow!("mieru: invalid port number in {field}"))?;
                        out.push(parse_port_u16(p, field)?);
                    }
                    other => {
                        return Err(anyhow!("mieru: invalid port entry {other} in {field}"));
                    }
                }
            }
        }
        other => return Err(anyhow!("mieru: invalid {field} value: {other}")),
    }
    Ok(out)
}

fn dedup_ports(ports: Vec<u16>) -> Vec<u16> {
    let mut seen = HashSet::with_capacity(ports.len());
    let mut out = Vec::with_capacity(ports.len());
    for p in ports {
        if seen.insert(p) {
            out.push(p);
        }
    }
    out
}

/// Parse hiddify-style `portBindings` (or `port_bindings`):
/// `[{protocol, port | portRange: "8000-8010"}]`.
/// When `first_only` is true (outbound), returns ports from the first binding
/// matching `transport`. When false (inbound), returns all ports across all
/// bindings matching `transport`.
fn parse_port_bindings(
    v: &Value,
    transport: Transport,
    first_only: bool,
) -> Result<Option<Vec<u16>>> {
    let bindings_val = v
        .get("portBindings")
        .filter(|x| !x.is_null())
        .or_else(|| v.get("port_bindings").filter(|x| !x.is_null()));
    let Some(bindings_val) = bindings_val else {
        return Ok(None);
    };
    let items = bindings_val
        .as_array()
        .ok_or_else(|| anyhow!("mieru: portBindings must be an array, got {bindings_val}"))?;
    let mut matched = Vec::new();
    let mut any_matched = false;
    for (idx, item) in items.iter().enumerate() {
        if !item.is_object() {
            return Err(anyhow!(
                "mieru: portBindings[{idx}] must be an object, got {item}"
            ));
        }
        let bctx = format!("mieru portBindings[{idx}]");
        let proto = match s_strict(item, "protocol", &bctx)? {
            None => Transport::Tcp,
            Some(p) => parse_transport_str(p, "portBindings.protocol")?,
        };
        let mut binding_ports = Vec::new();
        if let Some(pv) = item.get("port").filter(|x| !x.is_null()) {
            match pv {
                Value::Number(n) => {
                    let p = n
                        .as_u64()
                        .ok_or_else(|| anyhow!("{bctx} port: invalid port {pv}"))?;
                    binding_ports.push(parse_port_u16(p, "portBindings.port")?);
                }
                Value::String(s) if !s.trim().is_empty() => {
                    binding_ports.extend(parse_port_range_str(s, "portBindings.port")?);
                }
                Value::String(_) => {}
                other => {
                    return Err(anyhow!("{bctx} port: invalid portBindings.port: {other}"));
                }
            }
        }
        if let Some(rv) = item
            .get("portRange")
            .filter(|x| !x.is_null())
            .or_else(|| item.get("port_range").filter(|x| !x.is_null()))
        {
            match rv {
                Value::String(s) if !s.trim().is_empty() => {
                    binding_ports.extend(parse_port_range_str(s, "portBindings.portRange")?);
                }
                Value::String(_) => {}
                other => {
                    return Err(anyhow!(
                        "{bctx} portRange: invalid portBindings.portRange: {other}"
                    ));
                }
            }
        }
        if binding_ports.is_empty() {
            return Err(anyhow!(
                "mieru: portBindings[{idx}] missing port or portRange"
            ));
        }
        if proto == transport {
            any_matched = true;
            matched.extend(binding_ports);
            if first_only {
                break;
            }
        }
    }
    if any_matched {
        Ok(Some(dedup_ports(matched)))
    } else {
        Ok(None)
    }
}

/// How many leading `portBindings` entries the outbound builder
/// actually reads: it stops at the first binding matching the
/// configured transport, so later bindings are inert and
/// `validate_config` must not schema-check them either
/// (MIERU-PORT-BINDINGS-LAZY-01). `None` = no match (or no
/// bindings), check all. Mirrors `parse_port_bindings`'
/// first_only loop for the object/protocol decisions that
/// determine where it stops; port values are checked by
/// `validate_semantics` via the same parser.
pub(crate) fn outbound_binding_check_limit(v: &Value) -> Result<Option<usize>> {
    let transport = parse_transport(v)?;
    let bindings_val = v
        .get("portBindings")
        .filter(|x| !x.is_null())
        .or_else(|| v.get("port_bindings").filter(|x| !x.is_null()));
    let Some(bindings_val) = bindings_val else {
        return Ok(None);
    };
    let items = bindings_val
        .as_array()
        .ok_or_else(|| anyhow!("mieru: portBindings must be an array, got {bindings_val}"))?;
    for (idx, item) in items.iter().enumerate() {
        if !item.is_object() {
            return Err(anyhow!(
                "mieru: portBindings[{idx}] must be an object, got {item}"
            ));
        }
        let bctx = format!("mieru portBindings[{idx}]");
        let proto = match s_strict(item, "protocol", &bctx)? {
            None => Transport::Tcp,
            Some(p) => parse_transport_str(p, "portBindings.protocol")?,
        };
        if proto == transport {
            return Ok(Some(idx + 1));
        }
    }
    Ok(None)
}

fn parse_outbound_config(v: &Value, reg: &Registry) -> Result<OutboundConfig> {
    check_traffic_pattern(v)?;
    let tag = s_strict(v, "tag", "mieru outbound")?
        .unwrap_or("")
        .to_string();
    let transport = parse_transport(v)?;
    let max_sessions = parse_multiplexing(v)?;
    let handshake_mode = parse_handshake_mode(v)?;
    let network = parse_network_filter(v)?;

    let detour =
        match s_strict(v, "detour", "mieru outbound")?.filter(|x| !x.is_empty()) {
            Some(dtag) => {
                if transport == Transport::Udp {
                    return Err(anyhow!(
                    "mieru outbound {tag}: detour is only supported with TCP transport, not UDP"
                ));
                }
                Some(reg.get(dtag).map_err(|_| {
                    anyhow!("mieru outbound {tag}: detour outbound not found: {dtag}")
                })?)
            }
            None => None,
        };

    let username = s_strict(v, "username", "mieru outbound")?
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("mieru outbound: missing username"))?
        .to_string();
    let password = s_strict(v, "password", "mieru outbound")?
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("mieru outbound: missing password"))?;

    let server = match s_strict(v, "server", "mieru outbound")?.filter(|x| !x.is_empty()) {
        Some(host) if !is_valid_bare_host(host) => {
            return Err(anyhow!(
                "mieru outbound: server '{host}' is not a valid host"
            ));
        }
        Some(host) => host.to_string(),
        None if detour.is_some() => "0.0.0.0".to_string(),
        None => return Err(anyhow!("mieru outbound: missing server")),
    };

    let mut direct_ports = Vec::new();
    if let Some(p) = u_strict_range(v, "server_port", "mieru outbound", 1, 65535)? {
        direct_ports.push(p as u16);
    }
    if let Some(sps) = v.get("server_ports").filter(|x| !x.is_null()) {
        direct_ports.extend(parse_ports_list(sps, "server_ports")?);
    }

    let mut ports = if let Some(pb) = parse_port_bindings(v, transport, true)? {
        pb
    } else {
        dedup_ports(direct_ports)
    };

    if ports.is_empty() {
        if detour.is_some() {
            ports.push(0);
        } else {
            return Err(anyhow!(
                "mieru outbound: missing server_port, server_ports, or matching portBindings"
            ));
        }
    }

    Ok(OutboundConfig {
        tag,
        server,
        ports,
        transport,
        user: UserCred::new(username, password),
        max_sessions,
        handshake_mode,
        network,
        detour,
    })
}

/// `validate_config` entry point: value semantics of the mieru
/// port-list fields (range format, 1..=65535) and enum fields,
/// reusing the runtime parsers so validate and build/check agree
/// (VALIDATE-NAIVE-SEMANTICS-01 same-class). Completeness
/// (required users/server) stays with the builder.
pub(crate) fn validate_semantics(v: &Value, inbound: bool) -> Result<()> {
    check_traffic_pattern(v)?;
    let transport = parse_transport(v)?;
    if inbound {
        if v.get("listen_port").is_some_and(|x| !x.is_null()) {
            u_strict_range(v, "listen_port", "mieru inbound", 1, 65535)?;
        }
        if let Some(lps) = v.get("listen_ports").filter(|x| !x.is_null()) {
            parse_ports_list(lps, "listen_ports")?;
        }
    } else {
        parse_multiplexing(v)?;
        parse_handshake_mode(v)?;
        parse_network_filter(v)?;
        if v.get("server_port").is_some_and(|x| !x.is_null()) {
            u_strict_range(v, "server_port", "mieru outbound", 1, 65535)?;
        }
        if let Some(sps) = v.get("server_ports").filter(|x| !x.is_null()) {
            parse_ports_list(sps, "server_ports")?;
        }
    }
    // Mirror the runtime exactly: inbound parses every binding,
    // outbound stops at the first transport match, so bindings
    // after it are inert and not checked.
    parse_port_bindings(v, transport, !inbound)?;
    // Bracketed/whitespace/control server host rejects like the
    // builder (empty is completeness / detour-omitted, left to
    // the builder).
    if !inbound {
        if let Some(host) = s_strict(v, "server", "mieru outbound")? {
            if !host.is_empty() && !is_valid_bare_host(host) {
                return Err(anyhow!(
                    "mieru outbound: server '{host}' is not a valid host"
                ));
            }
        }
    }
    Ok(())
}

fn parse_inbound_config(v: &Value, require_ports: bool) -> Result<InboundConfig> {
    check_traffic_pattern(v)?;
    let tag = s_strict(v, "tag", "mieru inbound")?
        .unwrap_or("")
        .to_string();
    let transport = parse_transport(v)?;

    let listen_str = s_strict(v, "listen", "mieru inbound")?
        .filter(|x| !x.is_empty())
        .unwrap_or("0.0.0.0");
    let listen: IpAddr = listen_str
        .parse()
        .map_err(|e| anyhow!("mieru inbound: invalid listen address '{listen_str}': {e}"))?;

    let users_arr = arr_strict(v, "users", "mieru inbound")?;
    if users_arr.is_empty() {
        return Err(anyhow!(
            "mieru inbound: users is required and must be non-empty"
        ));
    }
    let mut users = Vec::with_capacity(users_arr.len());
    for (idx, uval) in users_arr.iter().enumerate() {
        if !uval.is_object() {
            return Err(anyhow!(
                "mieru inbound users[{idx}] must be an object, got {uval}"
            ));
        }
        let uctx = format!("mieru inbound users[{idx}]");
        let name_field = s_strict(uval, "name", &uctx)?.filter(|x| !x.is_empty());
        let username_field = s_strict(uval, "username", &uctx)?.filter(|x| !x.is_empty());
        let uname = name_field
            .or(username_field)
            .ok_or_else(|| anyhow!("{uctx}: missing name/username"))?
            .to_string();
        let pass = s_strict(uval, "password", &uctx)?
            .filter(|x| !x.is_empty())
            .ok_or_else(|| anyhow!("{uctx}: missing password"))?;
        users.push(UserCred::new(uname, pass));
    }

    let has_port_fields = v.get("listen_port").is_some_and(|x| !x.is_null())
        || v.get("listen_ports").is_some_and(|x| !x.is_null())
        || v.get("portBindings").is_some_and(|x| !x.is_null())
        || v.get("port_bindings").is_some_and(|x| !x.is_null());

    let mut ports = Vec::new();
    if let Some(pb) = parse_port_bindings(v, transport, false)? {
        ports.extend(pb);
    }
    if let Some(p) = u_strict_range(v, "listen_port", "mieru inbound", 1, 65535)? {
        ports.push(p as u16);
    }
    if let Some(lps) = v.get("listen_ports").filter(|x| !x.is_null()) {
        ports.extend(parse_ports_list(lps, "listen_ports")?);
    }
    let ports = dedup_ports(ports);

    if (require_ports || has_port_fields) && ports.is_empty() {
        return Err(anyhow!(
            "mieru inbound: no listen ports resolved for transport {}",
            transport.as_str()
        ));
    }

    Ok(InboundConfig {
        tag,
        listen,
        ports,
        transport,
        users,
    })
}

// ============================================================================
// Cryptography
// ============================================================================

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn time_bucket(unix_secs: u64) -> u64 {
    ((unix_secs.saturating_add(60)) / 120) * 120
}

fn hash_user_password(username: &str, password: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update([0x00]);
    h.update(username.as_bytes());
    h.finalize().into()
}

fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut t = u;
    for _ in 1..iterations {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(&u);
        u = mac.finalize().into_bytes().into();
        for (tb, ub) in t.iter_mut().zip(u.iter()) {
            *tb ^= *ub;
        }
    }
    t
}

fn derive_bucket_key(hashed: &[u8; 32], bucket: u64) -> [u8; 32] {
    let time_salt: [u8; 32] = Sha256::digest(bucket.to_be_bytes()).into();
    pbkdf2_hmac_sha256_32(hashed, &time_salt, 64)
}

type KeyCacheMap = HashMap<(String, u64), [u8; 32]>;

#[derive(Clone, Default)]
struct KeyCache {
    inner: Arc<StdMutex<KeyCacheMap>>,
}

impl KeyCache {
    fn get_or_derive(&self, user: &UserCred, bucket: u64) -> [u8; 32] {
        let key_id = (user.username.clone(), bucket);
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(&k) = guard.get(&key_id) {
                return k;
            }
        }
        let derived = derive_bucket_key(&user.hashed, bucket);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_KEY_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key_id, derived);
        derived
    }
}

fn nonce_username_hint(username: &str, prefix16: &[u8]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(username.as_bytes());
    h.update(prefix16);
    let digest = h.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn generate_nonce(username: &str) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let hint = nonce_username_hint(username, &nonce[..16]);
    nonce[20..24].copy_from_slice(&hint);
    nonce
}

fn inc_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for b in nonce.iter_mut().rev() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

fn aead_encrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|e| anyhow!("mieru cipher init: {e}"))?;
    cipher
        .encrypt(XNonce::from_slice(nonce), plain)
        .map_err(|e| anyhow!("mieru aead encrypt: {e}"))
}

fn aead_decrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], cipher_text: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|e| anyhow!("mieru cipher init: {e}"))?;
    cipher
        .decrypt(XNonce::from_slice(nonce), cipher_text)
        .map_err(|_| anyhow!("mieru aead decrypt failed"))
}

fn candidate_buckets(now_secs: u64) -> [u64; 3] {
    let t = time_bucket(now_secs);
    [t, t.saturating_sub(120), t.saturating_add(120)]
}

// ============================================================================
// Segment Format
// ============================================================================

#[derive(Clone, Debug)]
struct Metadata {
    seg_type: u8,
    timestamp_min: u32,
    session_id: u32,
    seq: u32,
    unack: u32,
    window: u16,
    fragment: u8,
    status: u8,
    prefix_len: u8,
    payload_len: u16,
    suffix_len: u8,
}

#[derive(Clone, Debug)]
struct Segment {
    meta: Metadata,
    payload: Vec<u8>,
}

/// RAII byte-budget charge for one queued segment: released when the
/// session pump finishes writing it to the local stream (or the queue
/// is dropped with the session).
struct QueuedGuard {
    bytes: usize,
    session: Arc<AtomicUsize>,
    global: Arc<AtomicUsize>,
}

impl Drop for QueuedGuard {
    fn drop(&mut self) {
        self.session.fetch_sub(self.bytes, Ordering::Relaxed);
        self.global.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

fn global_queued_bytes() -> Arc<AtomicUsize> {
    static GLOBAL: std::sync::OnceLock<Arc<AtomicUsize>> = std::sync::OnceLock::new();
    GLOBAL.get_or_init(|| Arc::new(AtomicUsize::new(0))).clone()
}

type SegQueueTx = mpsc::Sender<(Segment, Option<QueuedGuard>)>;
type SegQueueRx = mpsc::Receiver<(Segment, Option<QueuedGuard>)>;

/// UDP reorder buffer: payloads parked here keep their queue
/// byte-budget guard until delivered, so 256 x 32KiB parked
/// segments stay inside the session/global budgets instead of
/// becoming 8MiB/session of uncharged memory once dequeued.
type ReorderBuf = BTreeMap<u32, (Vec<u8>, Option<QueuedGuard>)>;

/// Park one out-of-order segment (first copy wins; a duplicate's
/// payload + guard drop here, releasing its charge).
fn reorder_insert(buf: &mut ReorderBuf, seq: u32, payload: Vec<u8>, guard: Option<QueuedGuard>) {
    buf.entry(seq).or_insert((payload, guard));
}

/// Queue one segment under the per-session + global byte budgets.
/// *Every* payload is charged, control segments included: a normal
/// CLOSE/ACK payload is empty/tiny and always fits, while exempting
/// control types let an authenticated peer park 1024 x 32KiB
/// CLOSE_REQs (~32MiB/session) outside both budgets. Budget-full on
/// a control segment closes the session, which is the correct
/// outcome anyway. `Err(seg)` = budget/channel full: caller must
/// close the session and notify the peer (CLOSE_REQ), never drop a
/// DATA segment silently (stream desync) and never block the
/// underlay reader (head-of-line for every session).
fn try_queue_segment(
    tx: &SegQueueTx,
    session_queued: &Arc<AtomicUsize>,
    seg: Segment,
) -> std::result::Result<(), Segment> {
    try_queue_segment_with(
        tx,
        session_queued,
        &global_queued_bytes(),
        seg,
        SESSION_QUEUE_BYTES,
        GLOBAL_QUEUE_BYTES,
    )
}

fn try_queue_segment_with(
    tx: &SegQueueTx,
    session_queued: &Arc<AtomicUsize>,
    global: &Arc<AtomicUsize>,
    seg: Segment,
    session_cap: usize,
    global_cap: usize,
) -> std::result::Result<(), Segment> {
    let n = seg.payload.len();
    let guard = if n > 0 {
        if session_queued.fetch_add(n, Ordering::Relaxed) + n > session_cap {
            session_queued.fetch_sub(n, Ordering::Relaxed);
            return Err(seg);
        }
        if global.fetch_add(n, Ordering::Relaxed) + n > global_cap {
            global.fetch_sub(n, Ordering::Relaxed);
            session_queued.fetch_sub(n, Ordering::Relaxed);
            return Err(seg);
        }
        Some(QueuedGuard {
            bytes: n,
            session: session_queued.clone(),
            global: global.clone(),
        })
    } else {
        None
    };
    match tx.try_send((seg, guard)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full((seg, _guard))) => Err(seg),
        Err(mpsc::error::TrySendError::Closed((seg, _guard))) => Err(seg),
    }
}

/// Bound on in-flight CLOSE_REQ notifications. Each one can block
/// on the TCP underlay writer mutex + write_all with a peer that
/// stopped reading; unbounded spawning (budget-full closes,
/// SessionSlotGuard drops under probe/urltest churn) piled up
/// waiters forever. Excess notifications are dropped: the peer
/// still learns via its relay idle timeout.
const NOTIFY_GATE: usize = 64;
/// Bound on waiting for the TCP writer lock (or on the single UDP
/// datagram send). Deliberately NOT a bound on the TCP write
/// itself: `send_raw` advances the shared nonce before write_all,
/// so cancelling mid-write would leave a half frame + nonce gap
/// and desync every session on the underlay. Once the lock is
/// held the frame is written to completion, exactly like a data
/// sender; the gate bounds how many such tasks can exist.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

fn notify_gate() -> Arc<tokio::sync::Semaphore> {
    static GATE: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    GATE.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(NOTIFY_GATE)))
        .clone()
}

/// Spawn `fut` only if a gate permit is free. Returns whether it
/// was spawned. No timeout wraps `fut` here (see `NOTIFY_TIMEOUT`):
/// the future bounds its own lock wait, and a write already in
/// progress must never be cancelled.
fn spawn_bounded_notify<Fut>(gate: Arc<tokio::sync::Semaphore>, fut: Fut) -> bool
where
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(permit) = gate.try_acquire_owned() else {
        return false;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        return false;
    }
    tokio::spawn(async move {
        let _permit = permit;
        fut.await;
    });
    true
}

/// Best-effort CLOSE_REQ so the peer learns the session died instead
/// of hanging until its relay idle timeout. Gate + lock-wait
/// bounded (see `NOTIFY_GATE` / `NOTIFY_TIMEOUT`): a wedged writer
/// must not accumulate tasks, and a started write is never cut.
fn notify_session_closed(tx: UnderlayTx, sid: u32) {
    spawn_bounded_notify(notify_gate(), async move {
        let _ = tx
            .send_session_seg_lock_bounded(SEG_CLOSE_REQ, sid, 0, 0, &[], NOTIFY_TIMEOUT)
            .await;
    });
}

fn is_session_type(t: u8) -> bool {
    matches!(
        t,
        SEG_OPEN_REQ | SEG_OPEN_RESP | SEG_CLOSE_REQ | SEG_CLOSE_RESP
    )
}

fn is_data_type(t: u8) -> bool {
    matches!(t, SEG_DATA_C2S | SEG_DATA_S2C | SEG_ACK_C2S | SEG_ACK_S2C)
}

impl Metadata {
    fn session(
        seg_type: u8,
        session_id: u32,
        seq: u32,
        status: u8,
        payload_len: u16,
        suffix_len: u8,
    ) -> Self {
        Self {
            seg_type,
            timestamp_min: (now_unix_secs() / 60) as u32,
            session_id,
            seq,
            unack: 0,
            window: 0,
            fragment: 0,
            status,
            prefix_len: 0,
            payload_len,
            suffix_len,
        }
    }

    fn data(
        seg_type: u8,
        session_id: u32,
        seq: u32,
        unack: u32,
        prefix_len: u8,
        payload_len: u16,
        suffix_len: u8,
    ) -> Self {
        Self {
            seg_type,
            timestamp_min: (now_unix_secs() / 60) as u32,
            session_id,
            seq,
            unack,
            window: DEFAULT_WINDOW,
            fragment: 0,
            status: 0,
            prefix_len,
            payload_len,
            suffix_len,
        }
    }

    fn encode(&self) -> [u8; META_PLAIN_LEN] {
        let mut buf = [0u8; META_PLAIN_LEN];
        buf[0] = self.seg_type;
        buf[1] = 0;
        buf[2..6].copy_from_slice(&self.timestamp_min.to_be_bytes());
        buf[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        buf[10..14].copy_from_slice(&self.seq.to_be_bytes());
        if is_session_type(self.seg_type) {
            buf[14] = self.status;
            buf[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
            buf[17] = self.suffix_len;
        } else {
            buf[14..18].copy_from_slice(&self.unack.to_be_bytes());
            buf[18..20].copy_from_slice(&self.window.to_be_bytes());
            buf[20] = self.fragment;
            buf[21] = self.prefix_len;
            buf[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
            buf[24] = self.suffix_len;
        }
        buf
    }

    fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != META_PLAIN_LEN {
            return Err(anyhow!("mieru: bad metadata length {}", buf.len()));
        }
        let seg_type = buf[0];
        if !is_session_type(seg_type) && !is_data_type(seg_type) {
            return Err(anyhow!("mieru: unknown segment type {seg_type}"));
        }
        let timestamp_min = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let session_id = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        let seq = u32::from_be_bytes([buf[10], buf[11], buf[12], buf[13]]);
        let meta = if is_session_type(seg_type) {
            let status = buf[14];
            let payload_len = u16::from_be_bytes([buf[15], buf[16]]);
            let suffix_len = buf[17];
            Self {
                seg_type,
                timestamp_min,
                session_id,
                seq,
                unack: 0,
                window: 0,
                fragment: 0,
                status,
                prefix_len: 0,
                payload_len,
                suffix_len,
            }
        } else {
            let unack = u32::from_be_bytes([buf[14], buf[15], buf[16], buf[17]]);
            let window = u16::from_be_bytes([buf[18], buf[19]]);
            let fragment = buf[20];
            let prefix_len = buf[21];
            let payload_len = u16::from_be_bytes([buf[22], buf[23]]);
            let suffix_len = buf[24];
            Self {
                seg_type,
                timestamp_min,
                session_id,
                seq,
                unack,
                window,
                fragment,
                status: 0,
                prefix_len,
                payload_len,
                suffix_len,
            }
        };
        if (meta.payload_len as usize) > MAX_RX_PAYLOAD {
            return Err(anyhow!(
                "mieru: payload_len {} exceeds max {}",
                meta.payload_len,
                MAX_RX_PAYLOAD
            ));
        }
        Ok(meta)
    }
}

fn encrypt_segment_wire(
    key: &[u8; 32],
    nonce: &mut [u8; NONCE_LEN],
    meta: &Metadata,
    payload: &[u8],
    include_nonce: bool,
) -> Result<Vec<u8>> {
    if payload.len() != meta.payload_len as usize {
        return Err(anyhow!("mieru: metadata payload_len mismatch"));
    }
    let enc_meta = aead_encrypt(key, nonce, &meta.encode())?;
    let initial_nonce = *nonce;
    inc_nonce(nonce);

    let enc_payload = if !payload.is_empty() {
        let ep = aead_encrypt(key, nonce, payload)?;
        inc_nonce(nonce);
        Some(ep)
    } else {
        None
    };

    let prefix_len = meta.prefix_len as usize;
    let suffix_len = meta.suffix_len as usize;
    let total = (if include_nonce { NONCE_LEN } else { 0 })
        + enc_meta.len()
        + prefix_len
        + enc_payload.as_ref().map_or(0, |p| p.len())
        + suffix_len;

    let mut out = Vec::with_capacity(total);
    if include_nonce {
        out.extend_from_slice(&initial_nonce);
    }
    out.extend_from_slice(&enc_meta);
    if prefix_len > 0 {
        let start = out.len();
        out.resize(start + prefix_len, 0);
        rand::thread_rng().fill_bytes(&mut out[start..]);
    }
    if let Some(ep) = enc_payload {
        out.extend_from_slice(&ep);
    }
    if suffix_len > 0 {
        let start = out.len();
        out.resize(start + suffix_len, 0);
        rand::thread_rng().fill_bytes(&mut out[start..]);
    }
    Ok(out)
}

fn try_decrypt_metadata(
    enc_meta: &[u8; META_ENC_LEN],
    nonce: &[u8; NONCE_LEN],
    users: &[UserCred],
    preferred_user: Option<usize>,
    cache: &KeyCache,
) -> Option<(usize, [u8; 32], u64, Metadata)> {
    let buckets = candidate_buckets(now_unix_secs());
    let try_user = |idx: usize| -> Option<(usize, [u8; 32], u64, Metadata)> {
        let user = &users[idx];
        for &bucket in &buckets {
            let key = cache.get_or_derive(user, bucket);
            if let Ok(plain) = aead_decrypt(&key, nonce, enc_meta) {
                if let Ok(meta) = Metadata::decode(&plain) {
                    return Some((idx, key, bucket, meta));
                }
            }
        }
        None
    };

    if let Some(pref) = preferred_user {
        if pref < users.len() {
            if let Some(found) = try_user(pref) {
                return Some(found);
            }
        }
    }

    let hint = &nonce[20..24];
    let mut hint_matched = Vec::new();
    let mut others = Vec::new();
    for (idx, user) in users.iter().enumerate() {
        if preferred_user == Some(idx) {
            continue;
        }
        if nonce_username_hint(&user.username, &nonce[..16]) == *hint {
            hint_matched.push(idx);
        } else {
            others.push(idx);
        }
    }
    for idx in hint_matched.into_iter().chain(others) {
        if let Some(found) = try_user(idx) {
            return Some(found);
        }
    }
    None
}

async fn read_tcp_segment_body<R: AsyncRead + Unpin>(
    r: &mut R,
    key: &[u8; 32],
    nonce: &mut [u8; NONCE_LEN],
    meta: Metadata,
) -> Result<Segment> {
    if meta.prefix_len > 0 {
        let mut pad1 = vec![0u8; meta.prefix_len as usize];
        r.read_exact(&mut pad1).await?;
    }
    let payload = if meta.payload_len > 0 {
        let mut enc = vec![0u8; meta.payload_len as usize + AEAD_TAG_LEN];
        r.read_exact(&mut enc).await?;
        let plain = aead_decrypt(key, nonce, &enc)?;
        inc_nonce(nonce);
        plain
    } else {
        Vec::new()
    };
    if meta.suffix_len > 0 {
        let mut pad2 = vec![0u8; meta.suffix_len as usize];
        r.read_exact(&mut pad2).await?;
    }
    Ok(Segment { meta, payload })
}

async fn read_tcp_first_segment<R: AsyncRead + Unpin>(
    r: &mut R,
    users: &[UserCred],
    cache: &KeyCache,
) -> Result<(usize, [u8; 32], u64, [u8; NONCE_LEN], Segment)> {
    let mut nonce = [0u8; NONCE_LEN];
    r.read_exact(&mut nonce).await?;
    let mut enc_meta = [0u8; META_ENC_LEN];
    r.read_exact(&mut enc_meta).await?;
    let (user_idx, key, bucket, meta) = try_decrypt_metadata(&enc_meta, &nonce, users, None, cache)
        .ok_or_else(|| anyhow!("mieru: metadata authentication failed"))?;
    inc_nonce(&mut nonce);
    let seg = read_tcp_segment_body(r, &key, &mut nonce, meta).await?;
    Ok((user_idx, key, bucket, nonce, seg))
}

async fn read_tcp_next_segment<R: AsyncRead + Unpin>(
    r: &mut R,
    key: &[u8; 32],
    nonce: &mut [u8; NONCE_LEN],
) -> Result<Segment> {
    let mut enc_meta = [0u8; META_ENC_LEN];
    r.read_exact(&mut enc_meta).await?;
    let plain_meta = aead_decrypt(key, nonce, &enc_meta)?;
    let meta = Metadata::decode(&plain_meta)?;
    inc_nonce(nonce);
    read_tcp_segment_body(r, key, nonce, meta).await
}

fn decode_udp_packet(
    pkt: &[u8],
    users: &[UserCred],
    preferred_user: Option<usize>,
    cache: &KeyCache,
) -> Result<(usize, Segment)> {
    if pkt.len() < NONCE_LEN + META_ENC_LEN {
        return Err(anyhow!("mieru udp: packet too short ({})", pkt.len()));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&pkt[..NONCE_LEN]);
    let mut enc_meta = [0u8; META_ENC_LEN];
    enc_meta.copy_from_slice(&pkt[NONCE_LEN..NONCE_LEN + META_ENC_LEN]);

    let (user_idx, key, _bucket, meta) =
        try_decrypt_metadata(&enc_meta, &nonce, users, preferred_user, cache)
            .ok_or_else(|| anyhow!("mieru udp: metadata authentication failed"))?;
    inc_nonce(&mut nonce);

    let prefix_len = meta.prefix_len as usize;
    let payload_wire_len = if meta.payload_len > 0 {
        meta.payload_len as usize + AEAD_TAG_LEN
    } else {
        0
    };
    let suffix_len = meta.suffix_len as usize;
    let expected_len = NONCE_LEN
        .saturating_add(META_ENC_LEN)
        .saturating_add(prefix_len)
        .saturating_add(payload_wire_len)
        .saturating_add(suffix_len);
    if pkt.len() != expected_len {
        return Err(anyhow!(
            "mieru udp: packet length {} != expected {}",
            pkt.len(),
            expected_len
        ));
    }

    let payload_start = NONCE_LEN + META_ENC_LEN + prefix_len;
    let payload = if payload_wire_len > 0 {
        aead_decrypt(
            &key,
            &nonce,
            &pkt[payload_start..payload_start + payload_wire_len],
        )?
    } else {
        Vec::new()
    };
    Ok((user_idx, Segment { meta, payload }))
}

// ============================================================================
// SOCKS5 Session Payloads & UDP Encapsulation
// ============================================================================

fn encode_open_req_tcp(dest: &Addr) -> Vec<u8> {
    let mut out = vec![0x05, 0x01, 0x00];
    out.extend_from_slice(&dest.encode_socks());
    out
}

fn encode_open_req_udp() -> Vec<u8> {
    vec![0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn encode_open_resp(reply: u8) -> Vec<u8> {
    vec![0x05, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
}

fn parse_open_req(payload: &[u8]) -> Result<(u8, Addr)> {
    if payload.len() < 7 {
        return Err(anyhow!(
            "mieru: openReq payload too short ({})",
            payload.len()
        ));
    }
    if payload[0] != 0x05 || payload[2] != 0x00 {
        return Err(anyhow!("mieru: invalid SOCKS5 openReq header"));
    }
    let cmd = payload[1];
    let mut cur = Cursor::new(payload[3..].to_vec());
    let dest = parse_socks_addr_bytes(&mut cur)?;
    Ok((cmd, dest))
}

fn parse_open_resp(payload: &[u8]) -> Result<u8> {
    if payload.len() < 2 || payload[0] != 0x05 {
        return Err(anyhow!("mieru: invalid SOCKS5 openResp payload"));
    }
    Ok(payload[1])
}

fn encode_udp_encap(addr: &Addr, data: &[u8]) -> Result<Vec<u8>> {
    let encoded_addr = addr.encode_socks();
    let inner_len = 3 + encoded_addr.len() + data.len();
    if inner_len > u16::MAX as usize {
        return Err(anyhow!("mieru udp packet too large ({inner_len} bytes)"));
    }
    let mut frame = Vec::with_capacity(1 + 2 + inner_len + 1);
    frame.push(0x00);
    frame.extend_from_slice(&(inner_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00]);
    frame.extend_from_slice(&encoded_addr);
    frame.extend_from_slice(data);
    frame.push(0xff);
    Ok(frame)
}

async fn read_udp_encap<R: AsyncRead + Unpin>(r: &mut R) -> Result<(Addr, Vec<u8>)> {
    let start = r.read_u8().await?;
    if start != 0x00 {
        return Err(anyhow!("mieru udp encap: bad start marker 0x{start:02x}"));
    }
    let len = r.read_u16().await? as usize;
    if len < 7 {
        return Err(anyhow!("mieru udp encap: packet too short ({len})"));
    }
    let mut pkt = vec![0u8; len];
    r.read_exact(&mut pkt).await?;
    let end = r.read_u8().await?;
    if end != 0xff {
        return Err(anyhow!("mieru udp encap: bad end marker 0x{end:02x}"));
    }
    if pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
        return Err(anyhow!("mieru udp encap: invalid SOCKS5 UDP header"));
    }
    let mut cur = Cursor::new(pkt[3..].to_vec());
    let addr = parse_socks_addr_bytes(&mut cur)?;
    let pos = cur.position() as usize;
    let data = cur.into_inner()[pos..].to_vec();
    Ok((addr, data))
}

// ============================================================================
// Underlay Writer & Unified Session Pump
// ============================================================================

struct TcpTxState {
    writer: WriteHalf<BoxStream>,
    key: [u8; 32],
    nonce: [u8; NONCE_LEN],
    sent_first: bool,
}

#[derive(Clone)]
enum UnderlayTx {
    Tcp(Arc<AsyncMutex<TcpTxState>>),
    Udp {
        sock: Arc<UdpSocket>,
        peer: Option<SocketAddr>,
        user: UserCred,
        cache: KeyCache,
    },
}

impl UnderlayTx {
    fn is_udp(&self) -> bool {
        matches!(self, UnderlayTx::Udp { .. })
    }

    async fn send_session_seg(
        &self,
        seg_type: u8,
        session_id: u32,
        seq: u32,
        status: u8,
        payload: &[u8],
    ) -> Result<()> {
        let suffix_len: u8 = rand::thread_rng().gen_range(0..=MAX_PADDING_SEND);
        let meta = Metadata::session(
            seg_type,
            session_id,
            seq,
            status,
            payload.len() as u16,
            suffix_len,
        );
        self.send_raw(&meta, payload).await
    }

    async fn send_data_seg(
        &self,
        seg_type: u8,
        session_id: u32,
        seq: u32,
        unack: u32,
        payload: &[u8],
    ) -> Result<()> {
        let (prefix_len, suffix_len): (u8, u8) = {
            let mut rng = rand::thread_rng();
            (
                rng.gen_range(0..=MAX_PADDING_SEND),
                rng.gen_range(0..=MAX_PADDING_SEND),
            )
        };
        let meta = Metadata::data(
            seg_type,
            session_id,
            seq,
            unack,
            prefix_len,
            payload.len() as u16,
            suffix_len,
        );
        self.send_raw(&meta, payload).await
    }

    /// Like `send_session_seg`, but the wait for the TCP writer
    /// lock is bounded by `lock_timeout`. Once the lock is held
    /// the write runs to completion with no deadline: the shared
    /// nonce advances before write_all, so cancelling mid-write
    /// would desync the whole underlay (half frame + nonce gap).
    /// UDP sends one self-contained datagram (random nonce sent
    /// in-band), so bounding the send itself is cancellation-safe.
    async fn send_session_seg_lock_bounded(
        &self,
        seg_type: u8,
        session_id: u32,
        seq: u32,
        status: u8,
        payload: &[u8],
        lock_timeout: Duration,
    ) -> Result<()> {
        let suffix_len: u8 = rand::thread_rng().gen_range(0..=MAX_PADDING_SEND);
        let meta = Metadata::session(
            seg_type,
            session_id,
            seq,
            status,
            payload.len() as u16,
            suffix_len,
        );
        match self {
            UnderlayTx::Tcp(state) => {
                let mut guard = tokio::time::timeout(lock_timeout, state.lock())
                    .await
                    .map_err(|_| anyhow!("mieru: notify writer lock wait timed out"))?;
                Self::write_tcp_locked(&mut guard, &meta, payload).await
            }
            UnderlayTx::Udp { .. } => {
                tokio::time::timeout(lock_timeout, self.send_raw(&meta, payload))
                    .await
                    .map_err(|_| anyhow!("mieru: notify udp send timed out"))?
            }
        }
    }

    async fn write_tcp_locked(
        guard: &mut TcpTxState,
        meta: &Metadata,
        payload: &[u8],
    ) -> Result<()> {
        let include_nonce = !guard.sent_first;
        let key = guard.key;
        let mut nonce = guard.nonce;
        let wire = encrypt_segment_wire(&key, &mut nonce, meta, payload, include_nonce)?;
        guard.nonce = nonce;
        guard.sent_first = true;
        guard.writer.write_all(&wire).await?;
        guard.writer.flush().await?;
        Ok(())
    }

    async fn send_raw(&self, meta: &Metadata, payload: &[u8]) -> Result<()> {
        match self {
            UnderlayTx::Tcp(state) => {
                let mut guard = state.lock().await;
                Self::write_tcp_locked(&mut guard, meta, payload).await
            }
            UnderlayTx::Udp {
                sock,
                peer,
                user,
                cache,
            } => {
                let bucket = time_bucket(now_unix_secs());
                let key = cache.get_or_derive(user, bucket);
                let mut nonce = generate_nonce(&user.username);
                let wire = encrypt_segment_wire(&key, &mut nonce, meta, payload, true)?;
                if let Some(addr) = peer {
                    sock.send_to(&wire, addr).await?;
                } else {
                    sock.send(&wire).await?;
                }
                Ok(())
            }
        }
    }
}

struct UnackedEntry {
    data: Vec<u8>,
    last_sent: Instant,
    retries: u32,
}

fn spawn_session(
    session_id: u32,
    tx: UnderlayTx,
    is_client: bool,
    mut seg_rx: SegQueueRx,
    external_cancel: Option<Arc<Notify>>,
    on_done: Box<dyn FnOnce() + Send + 'static>,
) -> BoxStream {
    let is_udp = tx.is_udp();
    let max_chunk = if is_udp {
        MAX_UDP_PAYLOAD
    } else {
        MAX_TCP_PAYLOAD
    };
    let tx_data_type = if is_client {
        SEG_DATA_C2S
    } else {
        SEG_DATA_S2C
    };
    let rx_data_type = if is_client {
        SEG_DATA_S2C
    } else {
        SEG_DATA_C2S
    };
    let tx_ack_type = if is_client { SEG_ACK_C2S } else { SEG_ACK_S2C };
    let rx_ack_type = if is_client { SEG_ACK_S2C } else { SEG_ACK_C2S };

    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let expected_seq = Arc::new(AtomicU32::new(0));
        let unacked: Arc<AsyncMutex<BTreeMap<u32, UnackedEntry>>> =
            Arc::new(AsyncMutex::new(BTreeMap::new()));
        let window_notify = Arc::new(Notify::new());
        let abort_flag = Arc::new(AtomicBool::new(false));
        let abort_notify = Arc::new(Notify::new());

        // Guarded: dies with the bridged pump instead of
        // detaching and pinning the notify/flags forever.
        let _cancel_watch = external_cancel.map(|ext| {
            let af = abort_flag.clone();
            let an = abort_notify.clone();
            crate::transport::AbortOnDrop(tokio::spawn(async move {
                ext.notified().await;
                af.store(true, Ordering::Release);
                an.notify_waiters();
            }))
        });

        // RX future: processes incoming DATA, ACK, CLOSE_REQ, CLOSE_RESP.
        let rx_tx = tx.clone();
        let rx_expected = expected_seq.clone();
        let rx_unacked = unacked.clone();
        let rx_win = window_notify.clone();
        let rx_abort_flag = abort_flag.clone();
        let rx_abort_notify = abort_notify.clone();
        let rx_fut = async move {
            let mut reorder_buf: ReorderBuf = BTreeMap::new();
            let mut remote_close_seq: Option<u32> = None;
            let mut close_deadline: Option<tokio::time::Instant> = None;
            let mut peer_acked: u32 = 0;

            loop {
                if rx_abort_flag.load(Ordering::Acquire) {
                    break;
                }
                let maybe_seg = if let Some(deadline) = close_deadline {
                    tokio::select! {
                        biased;
                        _ = rx_abort_notify.notified() => break,
                        _ = tokio::time::sleep_until(deadline) => break,
                        res = seg_rx.recv() => res,
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = rx_abort_notify.notified() => break,
                        res = seg_rx.recv() => res,
                    }
                };
                let Some((seg, queued_guard)) = maybe_seg else {
                    // Underlay closed; signal abort so TX also stops.
                    rx_abort_flag.store(true, Ordering::Release);
                    rx_abort_notify.notify_waiters();
                    break;
                };

                let t = seg.meta.seg_type;
                if t == rx_data_type {
                    if is_udp {
                        // Process piggybacked unack.
                        if seg.meta.unack > peer_acked {
                            peer_acked = seg.meta.unack;
                            let mut map = rx_unacked.lock().await;
                            let before = map.len();
                            map.retain(|&k, _| k >= peer_acked);
                            if map.len() != before {
                                rx_win.notify_waiters();
                            }
                        }
                        let mut exp = rx_expected.load(Ordering::Acquire);
                        let sseq = seg.meta.seq;
                        if sseq == exp {
                            if !seg.payload.is_empty()
                                && far_w.write_all(&seg.payload).await.is_err()
                            {
                                rx_abort_flag.store(true, Ordering::Release);
                                rx_abort_notify.notify_waiters();
                                break;
                            }
                            exp = exp.wrapping_add(1);
                            while let Some((buf, _guard)) = reorder_buf.remove(&exp) {
                                if !buf.is_empty() && far_w.write_all(&buf).await.is_err() {
                                    rx_abort_flag.store(true, Ordering::Release);
                                    rx_abort_notify.notify_waiters();
                                    return;
                                }
                                exp = exp.wrapping_add(1);
                            }
                            rx_expected.store(exp, Ordering::Release);
                        } else if sseq > exp
                            && reorder_buf.len() < UDP_MAX_REORDER
                            && sseq.wrapping_sub(exp) < (UDP_MAX_REORDER as u32 * 2)
                        {
                            reorder_insert(&mut reorder_buf, sseq, seg.payload, queued_guard);
                        }
                        let _ = rx_tx
                            .send_data_seg(tx_ack_type, session_id, 0, exp, &[])
                            .await;
                        if let Some(cseq) = remote_close_seq {
                            if exp >= cseq {
                                break;
                            }
                        }
                    } else if !seg.payload.is_empty()
                        && far_w.write_all(&seg.payload).await.is_err()
                    {
                        rx_abort_flag.store(true, Ordering::Release);
                        rx_abort_notify.notify_waiters();
                        break;
                    }
                } else if t == rx_ack_type {
                    if is_udp && seg.meta.unack > peer_acked {
                        peer_acked = seg.meta.unack;
                        let mut map = rx_unacked.lock().await;
                        let before = map.len();
                        map.retain(|&k, _| k >= peer_acked);
                        if map.len() != before {
                            rx_win.notify_waiters();
                        }
                    }
                } else if t == SEG_CLOSE_REQ {
                    let _ = rx_tx
                        .send_session_seg(SEG_CLOSE_RESP, session_id, 0, 0, &[])
                        .await;
                    if !is_udp {
                        break;
                    }
                    let exp = rx_expected.load(Ordering::Acquire);
                    let cseq = seg.meta.seq;
                    if (cseq == 0 && exp > 0) || exp >= cseq {
                        break;
                    }
                    remote_close_seq = Some(cseq);
                    // First CLOSE_REQ sets the deadline; repeats
                    // must not extend it forever (drip-feed).
                    if close_deadline.is_none() {
                        close_deadline = Some(tokio::time::Instant::now() + UDP_CLOSE_GRACE);
                    }
                } else if t == SEG_CLOSE_RESP {
                    // Close acknowledged by peer.
                }
            }
            let _ = far_w.shutdown().await;
        };

        // TX future: reads from local stream and sends DATA segments.
        let tx_sender = tx.clone();
        let tx_expected = expected_seq.clone();
        let tx_unacked = unacked.clone();
        let tx_win = window_notify.clone();
        let tx_abort_flag = abort_flag.clone();
        let tx_abort_notify = abort_notify.clone();
        let tx_fut = async move {
            let mut buf = vec![0u8; max_chunk];
            let mut next_seq: u32 = 0;
            loop {
                if tx_abort_flag.load(Ordering::Acquire) {
                    break;
                }
                let read_res = tokio::select! {
                    biased;
                    _ = tx_abort_notify.notified() => break,
                    r = far_r.read(&mut buf) => r,
                };
                match read_res {
                    Ok(0) => {
                        if is_udp {
                            // Wait briefly for in-flight UDP segments to be acknowledged.
                            let deadline = tokio::time::Instant::now() + UDP_DRAIN_TIMEOUT;
                            loop {
                                if tx_abort_flag.load(Ordering::Acquire) {
                                    break;
                                }
                                let win = tx_win.notified();
                                tokio::pin!(win);
                                let _ = win.as_mut().enable();
                                if tx_unacked.lock().await.is_empty() {
                                    break;
                                }
                                tokio::select! {
                                    biased;
                                    _ = tx_abort_notify.notified() => break,
                                    _ = tokio::time::sleep_until(deadline) => break,
                                    _ = win => {}
                                }
                            }
                        }
                        let _ = tx_sender
                            .send_session_seg(SEG_CLOSE_REQ, session_id, next_seq, 0, &[])
                            .await;
                        break;
                    }
                    Ok(n) => {
                        if is_udp {
                            // Bound in-flight unacked segments.
                            // Register for the window notify *before*
                            // checking, or an ACK racing the check
                            // is a lost wakeup and TX hangs forever.
                            loop {
                                if tx_abort_flag.load(Ordering::Acquire) {
                                    return;
                                }
                                let win = tx_win.notified();
                                tokio::pin!(win);
                                let _ = win.as_mut().enable();
                                if tx_unacked.lock().await.len() < UDP_MAX_INFLIGHT {
                                    break;
                                }
                                tokio::select! {
                                    biased;
                                    _ = tx_abort_notify.notified() => return,
                                    _ = win => {}
                                }
                            }
                            tx_unacked.lock().await.insert(
                                next_seq,
                                UnackedEntry {
                                    data: buf[..n].to_vec(),
                                    last_sent: Instant::now(),
                                    retries: 0,
                                },
                            );
                        }
                        let unack = tx_expected.load(Ordering::Acquire);
                        if tx_sender
                            .send_data_seg(tx_data_type, session_id, next_seq, unack, &buf[..n])
                            .await
                            .is_err()
                        {
                            tx_abort_flag.store(true, Ordering::Release);
                            tx_abort_notify.notify_waiters();
                            break;
                        }
                        next_seq = next_seq.wrapping_add(1);
                    }
                    Err(_) => break,
                }
            }
        };

        // Retransmission future (UDP only).
        let retx_sender = tx.clone();
        let retx_expected = expected_seq.clone();
        let retx_unacked = unacked.clone();
        let retx_abort_flag = abort_flag.clone();
        let retx_abort_notify = abort_notify.clone();
        let retx_fut = async move {
            if !is_udp {
                std::future::pending::<()>().await;
                return;
            }
            let mut ticker = tokio::time::interval(UDP_RETX_TICK);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                if retx_abort_flag.load(Ordering::Acquire) {
                    break;
                }
                let now = Instant::now();
                let mut to_resend: Vec<(u32, Vec<u8>)> = Vec::new();
                let mut exceeded = false;
                {
                    let mut map = retx_unacked.lock().await;
                    for (&seq, entry) in map.iter_mut() {
                        if now.duration_since(entry.last_sent) >= UDP_RETX_INTERVAL {
                            if entry.retries >= UDP_RETX_MAX_RETRIES {
                                exceeded = true;
                                break;
                            }
                            entry.retries += 1;
                            entry.last_sent = now;
                            to_resend.push((seq, entry.data.clone()));
                        }
                    }
                }
                if exceeded {
                    tracing::debug!(
                        "mieru udp session {session_id}: max retransmits exceeded, closing"
                    );
                    retx_abort_flag.store(true, Ordering::Release);
                    retx_abort_notify.notify_waiters();
                    break;
                }
                let unack = retx_expected.load(Ordering::Acquire);
                for (seq, data) in to_resend {
                    if retx_sender
                        .send_data_seg(tx_data_type, session_id, seq, unack, &data)
                        .await
                        .is_err()
                    {
                        retx_abort_flag.store(true, Ordering::Release);
                        retx_abort_notify.notify_waiters();
                        return;
                    }
                }
            }
        };

        let tx_combined = async move {
            tokio::select! {
                _ = tx_fut => {}
                _ = retx_fut => {}
            }
        };

        tokio::join!(rx_fut, tx_combined);
        on_done();
    })
}

// ============================================================================
// Client Outbound
// ============================================================================

static NEXT_UNDERLAY_ID: AtomicU64 = AtomicU64::new(1);

struct ClientSessionSlot {
    seg_tx: SegQueueTx,
    queued: Arc<AtomicUsize>,
    open_tx: StdMutex<Option<oneshot::Sender<u8>>>,
}

struct ClientUnderlay {
    id: u64,
    tx: UnderlayTx,
    sessions: Arc<StdMutex<HashMap<u32, ClientSessionSlot>>>,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

impl ClientUnderlay {
    /// Actively close: reader task exits (dropping its Arc, hence the
    /// socket) instead of self-pinning forever via `ul.clone()` —
    /// a UDP reader blocked in `recv` otherwise never dies.
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.close_notify.notify_waiters();
    }
}

/// Closes a freshly created underlay unless disarmed (pooled): covers
/// reserve failure, pool-full and cancellation while awaiting the
/// pool lock, all of which previously orphaned the reader/socket.
struct OrphanGuard(Option<Arc<ClientUnderlay>>);
impl Drop for OrphanGuard {
    fn drop(&mut self) {
        if let Some(ul) = self.0.take() {
            ul.close();
        }
    }
}

/// Removes a reserved client session slot unless disarmed (handed to
/// `spawn_session`): cancellation of `open_session` (urltest probe
/// timeout, timed dial wrapper) previously leaked the slot until the
/// underlay closed, and the server session hung with no CLOSE_REQ.
struct SessionSlotGuard {
    ul: Arc<ClientUnderlay>,
    sid: u32,
    armed: bool,
}
impl Drop for SessionSlotGuard {
    fn drop(&mut self) {
        if self.armed {
            self.ul.remove_session(self.sid);
            notify_session_closed(self.ul.tx.clone(), self.sid);
        }
    }
}

impl ClientUnderlay {
    fn reserve_session(
        &self,
        max_sessions: usize,
    ) -> Option<(u32, SegQueueRx, oneshot::Receiver<u8>)> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= max_sessions {
            return None;
        }
        let mut rng = rand::thread_rng();
        let mut session_id = 0u32;
        for _ in 0..64 {
            let cand: u32 = rng.gen();
            if cand != 0 && !map.contains_key(&cand) {
                session_id = cand;
                break;
            }
        }
        if session_id == 0 {
            return None;
        }
        let (seg_tx, seg_rx) = mpsc::channel(SESSION_CHAN_CAP);
        let (open_tx, open_rx) = oneshot::channel();
        map.insert(
            session_id,
            ClientSessionSlot {
                seg_tx,
                queued: Arc::new(AtomicUsize::new(0)),
                open_tx: StdMutex::new(Some(open_tx)),
            },
        );
        Some((session_id, seg_rx, open_rx))
    }

    fn remove_session(&self, session_id: u32) {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&session_id);
    }

    fn dispatch_segment(&self, seg: Segment, is_udp: bool) {
        let sid = seg.meta.session_id;
        if seg.meta.seg_type == SEG_OPEN_RESP {
            let reply = parse_open_resp(&seg.payload).unwrap_or(1);
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = map.get(&sid) {
                if let Some(tx) = slot
                    .open_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    let _ = tx.send(reply);
                }
            }
            return;
        }
        let slot = {
            let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&sid).map(|s| (s.seg_tx.clone(), s.queued.clone()))
        };
        if let Some((tx, queued)) = slot {
            if try_queue_segment(&tx, &queued, seg).is_err() && !is_udp {
                // Byte budget exhausted by a slow consumer: dropping
                // a DATA segment would desync the stream silently and
                // blocking would stall every session on the underlay.
                // Close this session and tell the peer (CLOSE_REQ) so
                // it does not hang until its relay idle timeout.
                // (UDP: drop is safe, retransmission is the backpressure.)
                tracing::debug!("mieru client session {sid} rx budget full; closing session");
                self.remove_session(sid);
                notify_session_closed(self.tx.clone(), sid);
            }
        }
    }
}

struct MieruOutbound {
    cfg: OutboundConfig,
    cache: KeyCache,
    pool: Arc<AsyncMutex<Vec<Arc<ClientUnderlay>>>>,
    /// Serializes underlay *creation* only (existing-underlay session
    /// allocation stays lock-free of it): concurrent cold dials used
    /// to each create an underlay outside the pool lock and orphan
    /// all but 64 of them.
    create_lock: AsyncMutex<()>,
}

impl MieruOutbound {
    fn pick_server_addr(&self) -> Addr {
        let idx = rand::thread_rng().gen_range(0..self.cfg.ports.len());
        let port = self.cfg.ports[idx];
        if let Ok(ip) = self.cfg.server.parse::<IpAddr>() {
            Addr::Socket(SocketAddr::new(ip, port))
        } else {
            Addr::Domain(self.cfg.server.clone(), port)
        }
    }

    async fn create_underlay(&self) -> Result<Arc<ClientUnderlay>> {
        let target = self.pick_server_addr();
        let id = NEXT_UNDERLAY_ID.fetch_add(1, Ordering::Relaxed);
        let sessions: Arc<StdMutex<HashMap<u32, ClientSessionSlot>>> =
            Arc::new(StdMutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let pool_weak: Weak<AsyncMutex<Vec<Arc<ClientUnderlay>>>> = Arc::downgrade(&self.pool);

        match self.cfg.transport {
            Transport::Tcp => {
                let stream: BoxStream = match &self.cfg.detour {
                    Some(detour) => tokio::time::timeout(CONNECT_TIMEOUT, detour.dial_tcp(&target))
                        .await
                        .map_err(|_| anyhow!("mieru detour connect timeout"))??,
                    None => {
                        let resolved = target.resolve().await?;
                        let tcp =
                            tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(resolved))
                                .await
                                .map_err(|_| anyhow!("mieru tcp connect timeout"))??;
                        let _ = tcp.set_nodelay(true);
                        Box::pin(tcp)
                    }
                };
                let (mut rd, wr) = tokio::io::split(stream);
                let bucket = time_bucket(now_unix_secs());
                let tx_key = self.cache.get_or_derive(&self.cfg.user, bucket);
                let tx_nonce = generate_nonce(&self.cfg.user.username);
                let tx = UnderlayTx::Tcp(Arc::new(AsyncMutex::new(TcpTxState {
                    writer: wr,
                    key: tx_key,
                    nonce: tx_nonce,
                    sent_first: false,
                })));
                let underlay = Arc::new(ClientUnderlay {
                    id,
                    tx,
                    sessions,
                    closed,
                    close_notify: Arc::new(Notify::new()),
                });

                let ul = underlay.clone();
                let users = vec![self.cfg.user.clone()];
                let cache = self.cache.clone();
                tokio::spawn(async move {
                    let first = {
                        let notified = ul.close_notify.notified();
                        tokio::pin!(notified);
                        let _ = notified.as_mut().enable();
                        if ul.closed.load(Ordering::Acquire) {
                            None
                        } else {
                            tokio::select! {
                                _ = notified => None,
                                res = read_tcp_first_segment(&mut rd, &users, &cache) => Some(res),
                            }
                        }
                    };
                    match first {
                        Some(Ok((_idx, rx_key, _bucket, mut rx_nonce, seg))) => {
                            ul.dispatch_segment(seg, false);
                            loop {
                                let notified = ul.close_notify.notified();
                                tokio::pin!(notified);
                                let _ = notified.as_mut().enable();
                                if ul.closed.load(Ordering::Acquire) {
                                    break;
                                }
                                let res = tokio::select! {
                                    _ = notified => break,
                                    res = read_tcp_next_segment(&mut rd, &rx_key, &mut rx_nonce) => res,
                                };
                                match res {
                                    Ok(seg) => {
                                        ul.dispatch_segment(seg, false);
                                    }
                                    Err(e) => {
                                        tracing::debug!("mieru client tcp underlay ended: {e}");
                                        break;
                                    }
                                }
                            }
                        }
                        Some(Err(e)) => {
                            tracing::debug!("mieru client tcp first segment failed: {e}");
                        }
                        None => {}
                    }
                    ul.closed.store(true, Ordering::Release);
                    ul.sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                    if let Some(pool) = pool_weak.upgrade() {
                        let mut guard = pool.lock().await;
                        guard.retain(|u| u.id != ul.id);
                    }
                });

                Ok(underlay)
            }
            Transport::Udp => {
                let resolved = target.resolve().await?;
                let bind_addr = match resolved {
                    SocketAddr::V4(_) => "0.0.0.0:0",
                    SocketAddr::V6(_) => "[::]:0",
                };
                let sock = UdpSocket::bind(bind_addr).await?;
                sock.connect(resolved).await?;
                let sock = Arc::new(sock);
                let tx = UnderlayTx::Udp {
                    sock: sock.clone(),
                    peer: None,
                    user: self.cfg.user.clone(),
                    cache: self.cache.clone(),
                };
                let underlay = Arc::new(ClientUnderlay {
                    id,
                    tx,
                    sessions,
                    closed,
                    close_notify: Arc::new(Notify::new()),
                });

                let ul = underlay.clone();
                let users = vec![self.cfg.user.clone()];
                let cache = self.cache.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let notified = ul.close_notify.notified();
                        tokio::pin!(notified);
                        let _ = notified.as_mut().enable();
                        if ul.closed.load(Ordering::Acquire) {
                            break;
                        }
                        let recv_res = tokio::select! {
                            _ = notified => break,
                            res = sock.recv(&mut buf) => res,
                        };
                        match recv_res {
                            Ok(n) => {
                                if let Ok((_idx, seg)) =
                                    decode_udp_packet(&buf[..n], &users, Some(0), &cache)
                                {
                                    ul.dispatch_segment(seg, true);
                                }
                            }
                            Err(e) => {
                                tracing::debug!("mieru client udp underlay ended: {e}");
                                break;
                            }
                        }
                    }
                    ul.closed.store(true, Ordering::Release);
                    ul.sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
                    if let Some(pool) = pool_weak.upgrade() {
                        let mut guard = pool.lock().await;
                        guard.retain(|u| u.id != ul.id);
                    }
                });

                Ok(underlay)
            }
        }
    }

    async fn acquire_session(
        &self,
    ) -> Result<(Arc<ClientUnderlay>, u32, SegQueueRx, oneshot::Receiver<u8>)> {
        {
            let mut pool = self.pool.lock().await;
            pool.retain(|u| !u.closed.load(Ordering::Acquire));
            for ul in pool.iter() {
                if let Some((sid, seg_rx, open_rx)) = ul.reserve_session(self.cfg.max_sessions) {
                    return Ok((ul.clone(), sid, seg_rx, open_rx));
                }
            }
            if pool.len() >= 64 {
                return Err(anyhow!("mieru: underlay pool full"));
            }
        }
        // Serialize creation (not allocation): re-check the pool after
        // taking the create lock, another dial may have just added an
        // underlay with free session slots.
        let _creating = self.create_lock.lock().await;
        {
            let mut pool = self.pool.lock().await;
            pool.retain(|u| !u.closed.load(Ordering::Acquire));
            for ul in pool.iter() {
                if let Some((sid, seg_rx, open_rx)) = ul.reserve_session(self.cfg.max_sessions) {
                    return Ok((ul.clone(), sid, seg_rx, open_rx));
                }
            }
            if pool.len() >= 64 {
                return Err(anyhow!("mieru: underlay pool full"));
            }
        }
        // Create outside the pool lock: a slow connect must not block
        // session allocation on existing underlays. The guard closes
        // the underlay on reserve failure / cancellation.
        let ul = self.create_underlay().await?;
        let mut guard = OrphanGuard(Some(ul.clone()));
        let (sid, seg_rx, open_rx) = ul
            .reserve_session(self.cfg.max_sessions)
            .ok_or_else(|| anyhow!("mieru: failed to allocate session on new underlay"))?;
        {
            let mut pool = self.pool.lock().await;
            pool.retain(|u| !u.closed.load(Ordering::Acquire));
            if pool.len() >= 64 {
                return Err(anyhow!("mieru: underlay pool full"));
            }
            pool.push(ul.clone());
        }
        guard.0 = None; // pooled: reader now owned by the pool
        Ok((ul, sid, seg_rx, open_rx))
    }

    async fn open_session(&self, open_payload: Vec<u8>) -> Result<BoxStream> {
        let (ul, sid, seg_rx, mut open_rx) = self.acquire_session().await?;
        // RAII: cancellation/error removes the slot + sends CLOSE_REQ;
        // disarmed only when spawn_session takes ownership.
        let mut slot_guard = SessionSlotGuard {
            ul: ul.clone(),
            sid,
            armed: true,
        };
        let is_udp = ul.tx.is_udp();

        if let Err(e) = ul
            .tx
            .send_session_seg(SEG_OPEN_REQ, sid, 0, 0, &open_payload)
            .await
        {
            ul.remove_session(sid);
            return Err(e);
        }

        match self.cfg.handshake_mode {
            HandshakeMode::Standard => {
                let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
                let reply = if is_udp {
                    let mut retx = tokio::time::interval(UDP_RETX_INTERVAL);
                    retx.tick().await; // consume immediate tick
                    loop {
                        tokio::select! {
                            biased;
                            res = &mut open_rx => {
                                match res {
                                    Ok(r) => break Ok(r),
                                    Err(_) => break Err(anyhow!("mieru: underlay closed during handshake")),
                                }
                            }
                            _ = tokio::time::sleep_until(deadline) => {
                                break Err(anyhow!("mieru: open session handshake timeout"));
                            }
                            _ = retx.tick() => {
                                let _ = ul.tx.send_session_seg(SEG_OPEN_REQ, sid, 0, 0, &open_payload).await;
                            }
                        }
                    }
                } else {
                    match tokio::time::timeout_at(deadline, open_rx).await {
                        Ok(Ok(r)) => Ok(r),
                        Ok(Err(_)) => Err(anyhow!("mieru: underlay closed during handshake")),
                        Err(_) => Err(anyhow!("mieru: open session handshake timeout")),
                    }
                };
                match reply {
                    Ok(0) => {
                        slot_guard.armed = false;
                        let ul_done = ul.clone();
                        let pool_done = self.pool.clone();
                        Ok(spawn_session(
                            sid,
                            ul.tx.clone(),
                            true,
                            seg_rx,
                            None,
                            Box::new(move || {
                                ul_done.remove_session(sid);
                                if ul_done.closed.load(Ordering::Acquire) {
                                    let ul_id = ul_done.id;
                                    tokio::spawn(async move {
                                        let mut guard = pool_done.lock().await;
                                        guard.retain(|u| u.id != ul_id);
                                    });
                                }
                            }),
                        ))
                    }
                    Ok(code) => {
                        ul.remove_session(sid);
                        Err(anyhow!("mieru: server rejected session with reply {code}"))
                    }
                    Err(e) => {
                        ul.remove_session(sid);
                        Err(e)
                    }
                }
            }
            HandshakeMode::NoWait => {
                let cancel = Arc::new(Notify::new());
                let cancel_bg = cancel.clone();
                let ul_bg = ul.clone();
                tokio::spawn(async move {
                    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
                    let ok = if is_udp {
                        let mut retx = tokio::time::interval(UDP_RETX_INTERVAL);
                        retx.tick().await;
                        loop {
                            tokio::select! {
                                biased;
                                res = &mut open_rx => break matches!(res, Ok(0)),
                                _ = tokio::time::sleep_until(deadline) => break false,
                                _ = retx.tick() => {
                                    let _ = ul_bg.tx.send_session_seg(SEG_OPEN_REQ, sid, 0, 0, &open_payload).await;
                                }
                            }
                        }
                    } else {
                        matches!(tokio::time::timeout_at(deadline, open_rx).await, Ok(Ok(0)))
                    };
                    if !ok {
                        cancel_bg.notify_one();
                    }
                });

                slot_guard.armed = false;
                let ul_done = ul.clone();
                let pool_done = self.pool.clone();
                Ok(spawn_session(
                    sid,
                    ul.tx.clone(),
                    true,
                    seg_rx,
                    Some(cancel),
                    Box::new(move || {
                        ul_done.remove_session(sid);
                        if ul_done.closed.load(Ordering::Acquire) {
                            let ul_id = ul_done.id;
                            tokio::spawn(async move {
                                let mut guard = pool_done.lock().await;
                                guard.retain(|u| u.id != ul_id);
                            });
                        }
                    }),
                ))
            }
        }
    }
}

struct MieruUdpSession {
    reader: AsyncMutex<ReadHalf<BoxStream>>,
    writer: AsyncMutex<WriteHalf<BoxStream>>,
}

#[async_trait]
impl UdpSession for MieruUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let frame = encode_udp_encap(dest, data)?;
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut r = self.reader.lock().await;
        read_udp_encap(&mut *r).await
    }
}

#[async_trait]
impl Outbound for MieruOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> &str {
        "mieru"
    }

    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        if self.cfg.network == NetworkFilter::UdpOnly {
            return Err(anyhow!(
                "mieru outbound {}: tcp disabled by network=udp",
                self.cfg.tag
            ));
        }
        self.open_session(encode_open_req_tcp(dest)).await
    }

    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if self.cfg.network == NetworkFilter::TcpOnly {
            return Err(anyhow!(
                "mieru outbound {}: udp disabled by network=tcp",
                self.cfg.tag
            ));
        }
        let stream = self.open_session(encode_open_req_udp()).await?;
        let (r, w) = tokio::io::split(stream);
        Ok(Box::new(MieruUdpSession {
            reader: AsyncMutex::new(r),
            writer: AsyncMutex::new(w),
        }))
    }
}

// ============================================================================
// Server Inbound (TCP + UDP)
// ============================================================================

struct ServerSessionSlot {
    seg_tx: SegQueueTx,
    queued: Arc<AtomicUsize>,
    open_resp: Vec<u8>,
}

async fn handle_server_udp_associate(
    stream: BoxStream,
    router: Arc<crate::route::Router>,
    inbound_tag: String,
    established: tokio::sync::OwnedSemaphorePermit,
) {
    handle_server_udp_associate_idle(stream, router, inbound_tag, established, UDP_ASSOC_IDLE).await
}

async fn handle_server_udp_associate_idle(
    stream: BoxStream,
    router: Arc<crate::route::Router>,
    inbound_tag: String,
    // One established permit per association for its whole lifetime:
    // without it 256 sessions/peer x 1024 peers of associations (each
    // with reader + dest pumps) bypassed the global established gate.
    _established: tokio::sync::OwnedSemaphorePermit,
    assoc_idle: Duration,
) {
    let (mut rd, wr) = tokio::io::split(stream);
    // Shared framed writer; `None` = poisoned. A write timeout may
    // have emitted half a frame: other dest pumps must not keep
    // writing onto a desynced stream, the whole association closes.
    let wr = Arc::new(AsyncMutex::new(Some(wr)));
    let poisoned = Arc::new(Notify::new());
    let poison_flag = Arc::new(AtomicBool::new(false));
    let assoc_activity = crate::relay::UdpActivity::new();
    // Capped + idle-reaped: dest -> (session, last activity, pump).
    // Past the cap new destinations are refused *before* dialling
    // (previously they dialled + spawned a pump every packet and
    // were simply not cached: unbounded tasks/sockets).
    type MieruUdpAssocEntry = (
        Arc<dyn UdpSession>,
        crate::relay::UdpActivity,
        tokio::task::JoinHandle<()>,
        tokio::sync::OwnedSemaphorePermit,
    );
    let mut assoc: HashMap<Addr, MieruUdpAssocEntry> = HashMap::new();
    // Reader task so idle pruning ticks even when the client is
    // silent (cancelling a framed read mid-packet would corrupt it).
    let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<(Addr, Vec<u8>)>(64);
    let reader = tokio::spawn(async move {
        while let Ok(x) = read_udp_encap(&mut rd).await {
            if pkt_tx.send(x).await.is_err() {
                break;
            }
        }
    });
    let reap_period = (assoc_idle / 2).clamp(
        std::time::Duration::from_millis(10),
        std::time::Duration::from_secs(30),
    );
    let mut reap = tokio::time::interval(reap_period);
    reap.tick().await;
    loop {
        let (dest, data) = tokio::select! {
            _ = poisoned.notified() => break,
            _ = reap.tick() => {
                if poison_flag.load(Ordering::Acquire) {
                    break;
                }
                if assoc_activity.idle_for() >= assoc_idle {
                    break; // association idle: release permit + pumps
                }
                assoc.retain(|_, (_, last, task, _permit)| {
                    if last.expired() {
                        task.abort();
                        false
                    } else {
                        true
                    }
                });
                continue;
            }
            pkt = pkt_rx.recv() => match pkt {
                Some(x) => x,
                None => break,
            },
        };
        assoc_activity.touch();
        assoc.retain(|_, (_, last, task, _permit)| {
            if last.expired() {
                task.abort();
                false
            } else {
                true
            }
        });
        let udp_sess = if let Some((existing, last, _, _)) = assoc.get_mut(&dest) {
            last.touch();
            existing.clone()
        } else if assoc.len() >= MAX_UDP_ASSOC_DESTS.min(crate::relay::UDP_MAX_SESSIONS) {
            continue; // refuse new destination past cap
        } else {
            let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                continue;
            };
            let ob = match router.route(&inbound_tag, &dest).await {
                Ok(o) => o,
                Err(e) => {
                    tracing::debug!("mieru udp assoc route failed for {dest}: {e}");
                    continue;
                }
            };
            let sess: Arc<dyn UdpSession> = match ob.dial_udp(&dest).await {
                Ok(s) => Arc::from(s),
                Err(e) => {
                    tracing::debug!("mieru udp assoc dial_udp failed for {dest}: {e}");
                    continue;
                }
            };
            let activity = crate::relay::UdpActivity::new();
            let act_r = activity.clone();
            let assoc_act_r = assoc_activity.clone();
            let sess_rx = sess.clone();
            let wr_rx = wr.clone();
            let poison_r = poisoned.clone();
            let poison_flag_r = poison_flag.clone();
            let handle = tokio::spawn(async move {
                while let Ok((src, payload)) = sess_rx.recv().await {
                    act_r.touch();
                    assoc_act_r.touch();
                    if let Ok(frame) = encode_udp_encap(&src, &payload) {
                        let mut w = wr_rx.lock().await;
                        let Some(writer) = w.as_mut() else {
                            break; // poisoned by another pump
                        };
                        let written =
                            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                                writer.write_all(&frame).await?;
                                writer.flush().await
                            })
                            .await;
                        if !matches!(written, Ok(Ok(()))) {
                            // Possible half-frame on the wire:
                            // poison + close whole association.
                            *w = None;
                            poison_flag_r.store(true, Ordering::Release);
                            poison_r.notify_waiters();
                            break;
                        }
                    }
                }
            });
            assoc.insert(dest.clone(), (sess.clone(), activity, handle, udp_permit));
            sess
        };
        if let Err(e) = udp_sess.send(&dest, &data).await {
            tracing::debug!("mieru udp assoc send to {dest} failed: {e}");
            if let Some((_, _, task, _permit)) = assoc.remove(&dest) {
                task.abort();
            }
        }
    }
    reader.abort();
    for (_, (_, _, task, _permit)) in assoc {
        task.abort();
    }
}

async fn handle_server_segment(
    seg: Segment,
    tx: &UnderlayTx,
    sessions: &Arc<StdMutex<HashMap<u32, ServerSessionSlot>>>,
    router: &Arc<crate::route::Router>,
    inbound_tag: &str,
) {
    let sid = seg.meta.session_id;
    let is_udp = tx.is_udp();
    match seg.meta.seg_type {
        SEG_OPEN_REQ => {
            // Dedup openReq for already-open session (resend cached openResp).
            let cached = {
                let map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                map.get(&sid).map(|s| s.open_resp.clone())
            };
            if let Some(resp) = cached {
                let _ = tx.send_session_seg(SEG_OPEN_RESP, sid, 0, 0, &resp).await;
                return;
            }
            let (cmd, dest) = match parse_open_req(&seg.payload) {
                Ok(x) => x,
                Err(e) => {
                    tracing::debug!("mieru server bad openReq: {e}");
                    let resp = encode_open_resp(1);
                    let _ = tx.send_session_seg(SEG_OPEN_RESP, sid, 0, 0, &resp).await;
                    return;
                }
            };
            if cmd != 1 && cmd != 3 {
                let resp = encode_open_resp(7);
                let _ = tx.send_session_seg(SEG_OPEN_RESP, sid, 0, 0, &resp).await;
                let _ = tx.send_session_seg(SEG_CLOSE_REQ, sid, 0, 0, &[]).await;
                return;
            }

            // UDP association takes its own established permit up
            // front (refuse before spawning anything if quota full).
            let assoc_permit = if cmd == 3 {
                match crate::relay::try_acquire_established() {
                    Some(p) => Some(p),
                    None => {
                        let resp = encode_open_resp(1);
                        let _ = tx.send_session_seg(SEG_OPEN_RESP, sid, 0, 0, &resp).await;
                        return;
                    }
                }
            } else {
                None
            };
            let resp = encode_open_resp(0);
            let (seg_tx, seg_rx) = mpsc::channel(SESSION_CHAN_CAP);
            let inserted = {
                let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                // Per-underlay/peer session cap + duplicate guard
                // (concurrent UDP OPEN_REQ spawn race): an
                // authenticated client must not flood sessions
                // (each spawns relay/assoc tasks) without limit.
                if map.contains_key(&sid) || map.len() >= 256 {
                    false
                } else {
                    map.insert(
                        sid,
                        ServerSessionSlot {
                            seg_tx,
                            queued: Arc::new(AtomicUsize::new(0)),
                            open_resp: resp.clone(),
                        },
                    );
                    true
                }
            };
            if !inserted {
                let resp = encode_open_resp(1);
                let _ = tx.send_session_seg(SEG_OPEN_RESP, sid, 0, 0, &resp).await;
                return;
            }
            if tx
                .send_session_seg(SEG_OPEN_RESP, sid, 0, 0, &resp)
                .await
                .is_err()
            {
                sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&sid);
                return;
            }

            let sessions_done = sessions.clone();
            let session_stream = spawn_session(
                sid,
                tx.clone(),
                false,
                seg_rx,
                None,
                Box::new(move || {
                    sessions_done
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                }),
            );

            let router = router.clone();
            let tag = inbound_tag.to_string();
            if cmd == 1 {
                tokio::spawn(async move {
                    if let Err(e) = route_and_copy(&router, &tag, &dest, session_stream).await {
                        tracing::debug!("mieru server tcp session {sid} to {dest} ended: {e}");
                    }
                });
            } else if let Some(permit) = assoc_permit {
                tokio::spawn(async move {
                    handle_server_udp_associate(session_stream, router, tag, permit).await;
                });
            }
        }
        SEG_DATA_C2S | SEG_ACK_C2S | SEG_CLOSE_REQ | SEG_CLOSE_RESP => {
            let slot = {
                let map = sessions.lock().unwrap_or_else(|e| e.into_inner());
                map.get(&sid).map(|s| (s.seg_tx.clone(), s.queued.clone()))
            };
            if let Some((chan, queued)) = slot {
                if try_queue_segment(&chan, &queued, seg).is_err() && !is_udp {
                    // Byte budget exhausted: close + CLOSE_REQ to the
                    // client (previously the client session stayed
                    // "alive" and its data was silently discarded
                    // until the client relay idle timeout).
                    sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&sid);
                    notify_session_closed(tx.clone(), sid);
                }
            } else if seg.meta.seg_type == SEG_CLOSE_REQ {
                let _ = tx.send_session_seg(SEG_CLOSE_RESP, sid, 0, 0, &[]).await;
            }
        }
        _ => {}
    }
}

async fn handle_tcp_underlay(
    stream: BoxStream,
    cfg: Arc<InboundConfig>,
    cache: KeyCache,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let (mut rd, wr) = tokio::io::split(stream);
    let (user_idx, rx_key, _bucket, mut rx_nonce, first_seg) = match tokio::time::timeout(
        FIRST_SEGMENT_TIMEOUT,
        read_tcp_first_segment(&mut rd, &cfg.users, &cache),
    )
    .await
    {
        Ok(Ok(x)) => x,
        Ok(Err(e)) => {
            tracing::debug!("mieru server tcp auth/first segment failed: {e}");
            return Ok(());
        }
        Err(_) => {
            tracing::debug!("mieru server tcp handshake timeout");
            return Ok(());
        }
    };

    // Authenticated underlay: established permit bounds underlay
    // count, pending slot + handshake deadline released.
    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    crate::relay::release_pending();
    let user = &cfg.users[user_idx];
    let tx_nonce = generate_nonce(&user.username);
    let tx = UnderlayTx::Tcp(Arc::new(AsyncMutex::new(TcpTxState {
        writer: wr,
        key: rx_key,
        nonce: tx_nonce,
        sent_first: false,
    })));
    let sessions: Arc<StdMutex<HashMap<u32, ServerSessionSlot>>> =
        Arc::new(StdMutex::new(HashMap::new()));

    handle_server_segment(first_seg, &tx, &sessions, &router, &cfg.tag).await;

    loop {
        // Idle bound: an authenticated underlay with no segments
        // for 900s is dropped instead of pinning its slot forever.
        match tokio::time::timeout(
            std::time::Duration::from_secs(900),
            read_tcp_next_segment(&mut rd, &rx_key, &mut rx_nonce),
        )
        .await
        {
            Ok(Ok(seg)) => {
                handle_server_segment(seg, &tx, &sessions, &router, &cfg.tag).await;
            }
            Ok(Err(e)) => {
                tracing::debug!("mieru server tcp underlay ended: {e}");
                break;
            }
            Err(_) => {
                tracing::debug!("mieru server tcp underlay idle timeout");
                break;
            }
        }
    }

    sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
    Ok(())
}

struct ServerUdpPeer {
    user_idx: usize,
    tx: UnderlayTx,
    sessions: Arc<StdMutex<HashMap<u32, ServerSessionSlot>>>,
    last_active: StdMutex<Instant>,
}

async fn serve_udp_socket(
    sock: Arc<UdpSocket>,
    cfg: Arc<InboundConfig>,
    cache: KeyCache,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let peers: Arc<StdMutex<HashMap<SocketAddr, Arc<ServerUdpPeer>>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];
    let mut last_prune = Instant::now();

    loop {
        let (n, peer_addr) = sock.recv_from(&mut buf).await?;
        let existing_peer = {
            let map = peers.lock().unwrap_or_else(|e| e.into_inner());
            map.get(&peer_addr).cloned()
        };
        let preferred_user = existing_peer.as_ref().map(|p| p.user_idx);
        let (user_idx, seg) = match decode_udp_packet(&buf[..n], &cfg.users, preferred_user, &cache)
        {
            Ok(x) => x,
            Err(_) => {
                // Wrong credentials or malformed packet: drop silently, no response.
                continue;
            }
        };

        let peer = match existing_peer {
            Some(p) if p.user_idx == user_idx => {
                *p.last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                p
            }
            _ => {
                if peers.lock().unwrap_or_else(|e| e.into_inner()).len() >= 1024 {
                    continue;
                }
                let p = Arc::new(ServerUdpPeer {
                    user_idx,
                    tx: UnderlayTx::Udp {
                        sock: sock.clone(),
                        peer: Some(peer_addr),
                        user: cfg.users[user_idx].clone(),
                        cache: cache.clone(),
                    },
                    sessions: Arc::new(StdMutex::new(HashMap::new())),
                    last_active: StdMutex::new(Instant::now()),
                });
                let mut map = peers.lock().unwrap_or_else(|e| e.into_inner());
                map.insert(peer_addr, p.clone());
                p
            }
        };

        // Dispatch quickly without stalling the UDP receive loop on slow handshakes.
        let router_c = router.clone();
        let tag_c = cfg.tag.clone();
        if seg.meta.seg_type == SEG_OPEN_REQ {
            tokio::spawn(async move {
                handle_server_segment(seg, &peer.tx, &peer.sessions, &router_c, &tag_c).await;
            });
        } else {
            handle_server_segment(seg, &peer.tx, &peer.sessions, &router_c, &tag_c).await;
        }

        if last_prune.elapsed() >= Duration::from_secs(60) {
            last_prune = Instant::now();
            let mut map = peers.lock().unwrap_or_else(|e| e.into_inner());
            map.retain(|_, p| {
                let empty = p
                    .sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
                if !empty {
                    return true;
                }
                p.last_active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed()
                    < Duration::from_secs(120)
            });
        }
    }
}

// ============================================================================
// Public API
// ============================================================================

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "mieru" {
        return Ok(None);
    }
    let cfg = parse_outbound_config(v, reg)?;
    Ok(Some(Arc::new(MieruOutbound {
        cfg,
        cache: KeyCache::default(),
        pool: Arc::new(AsyncMutex::new(Vec::new())),
        create_lock: AsyncMutex::new(()),
    })))
}

pub fn validate_inbound(v: &Value) -> Result<()> {
    let _ = parse_inbound_config(v, false)?;
    Ok(())
}

pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let cfg = Arc::new(parse_inbound_config(v, false)?);
    if cfg.transport != Transport::Tcp {
        return Err(anyhow!(
            "mieru handle_stream requires TCP transport, got {}",
            cfg.transport.as_str()
        ));
    }
    handle_tcp_underlay(stream, cfg, KeyCache::default(), router).await
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<()> {
    let cfg = Arc::new(parse_inbound_config(&v, true)?);
    let cache = KeyCache::default();

    match cfg.transport {
        Transport::Tcp => {
            let mut listeners = Vec::with_capacity(cfg.ports.len());
            for &port in &cfg.ports {
                let addr = SocketAddr::new(cfg.listen, port);
                listeners.push(TcpListener::bind(addr).await?);
            }
            let mut handles = Vec::with_capacity(listeners.len());
            for listener in listeners {
                let cfg = cfg.clone();
                let cache = cache.clone();
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    loop {
                        let (tcp, _peer) = listener.accept().await?;
                        let Some(pending) = crate::relay::try_acquire_pending() else {
                            drop(tcp);
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let cfg = cfg.clone();
                        let cache = cache.clone();
                        let router = router.clone();
                        tokio::spawn(crate::relay::with_pending(pending, async move {
                            let stream: BoxStream = Box::pin(tcp);
                            if let Err(e) = handle_tcp_underlay(stream, cfg, cache, router).await {
                                tracing::debug!("mieru inbound tcp conn error: {e}");
                            }
                        }));
                    }
                    #[allow(unreachable_code)]
                    Ok::<(), anyhow::Error>(())
                }));
            }
            for h in handles {
                h.await??;
            }
            Ok(())
        }
        Transport::Udp => {
            let mut sockets = Vec::with_capacity(cfg.ports.len());
            for &port in &cfg.ports {
                let addr = SocketAddr::new(cfg.listen, port);
                sockets.push(Arc::new(UdpSocket::bind(addr).await?));
            }
            let mut handles = Vec::with_capacity(sockets.len());
            for sock in sockets {
                let cfg = cfg.clone();
                let cache = cache.clone();
                let router = router.clone();
                handles.push(tokio::spawn(async move {
                    serve_udp_socket(sock, cfg, cache, router).await
                }));
            }
            for h in handles {
                h.await??;
            }
            Ok(())
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// In-memory UDP echo outbound: lets UDP-over-TCP framing be tested
    /// even where the sandbox blocks real UDP sendto (EPERM).
    struct EchoUdpOutbound;
    struct EchoUdpSession {
        tx: tokio::sync::mpsc::Sender<(Addr, Vec<u8>)>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(Addr, Vec<u8>)>>,
    }
    #[async_trait::async_trait]
    impl UdpSession for EchoUdpSession {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            self.tx
                .send((dest.clone(), data.to_vec()))
                .await
                .map_err(|_| anyhow!("echo udp session closed"))
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow!("echo udp session closed"))
        }
    }
    #[async_trait::async_trait]
    impl Outbound for EchoUdpOutbound {
        fn tag(&self) -> &str {
            "echo-udp"
        }
        fn kind(&self) -> &str {
            "echo-udp"
        }
        async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
            Err(anyhow!("echo-udp outbound: TCP unsupported"))
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            let (tx, rx) = tokio::sync::mpsc::channel(64);
            Ok(Box::new(EchoUdpSession {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
    }
    fn echo_udp_router() -> Arc<crate::route::Router> {
        let mut reg = Registry::default();
        reg.order.push("echo-udp".into());
        reg.outbounds
            .insert("echo-udp".into(), Arc::new(EchoUdpOutbound));
        Arc::new(crate::route::Router::new(&json!({}), reg).unwrap())
    }

    fn test_router() -> Arc<crate::route::Router> {
        let mut reg = Registry::default();
        let direct = crate::outbound_basic::build(&json!({"type":"direct","tag":"direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct);
        Arc::new(crate::route::Router::new(&json!({}), reg).unwrap())
    }

    async fn free_tcp_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    /// Some sandboxes block UDP sendto entirely (EPERM); probe and skip
    /// rather than fail. On a normal host the full test runs.
    async fn udp_send_available() -> bool {
        let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
            return false;
        };
        let Ok(addr) = sock.local_addr() else {
            return false;
        };
        sock.send_to(b"probe", addr).await.is_ok()
    }

    async fn free_udp_port() -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.local_addr().unwrap().port()
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    async fn spawn_udp_echo() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        addr
    }

    #[test]
    fn crypto_pbkdf2_and_nonce_increment() {
        // Known PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1, dkLen=32
        let dk = pbkdf2_hmac_sha256_32(b"password", b"salt", 1);
        assert_eq!(
            hex::encode(dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // c=2 vector
        let dk2 = pbkdf2_hmac_sha256_32(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        // Nonce big-endian 192-bit increment carry test
        let mut n = [0u8; 24];
        n[23] = 0xff;
        n[22] = 0xff;
        inc_nonce(&mut n);
        assert_eq!(n[21], 1);
        assert_eq!(n[22], 0);
        assert_eq!(n[23], 0);
    }

    #[test]
    fn validate_inbound_and_outbound_errors() {
        // Missing users
        let err = validate_inbound(&json!({
            "type": "mieru",
            "tag": "m-in",
            "listen": "127.0.0.1",
            "listen_port": 8000,
            "transport": "TCP"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("users"), "got: {err}");

        // traffic_pattern unsupported (inbound)
        let err = validate_inbound(&json!({
            "type": "mieru",
            "tag": "m-in",
            "listen_port": 8000,
            "users": [{"name": "u", "password": "p"}],
            "traffic_pattern": "something"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("traffic_pattern"), "got: {err}");

        // Bad transport (inbound)
        let err = validate_inbound(&json!({
            "type": "mieru",
            "tag": "m-in",
            "listen_port": 8000,
            "transport": "QUIC",
            "users": [{"name": "u", "password": "p"}]
        }))
        .unwrap_err();
        assert!(err.to_string().contains("transport"), "got: {err}");

        // Outbound traffic_pattern + UDP detour errors
        let mut reg = Registry::default();
        let direct = crate::outbound_basic::build(&json!({"type":"direct","tag":"direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct);

        let err = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out",
                "server": "127.0.0.1",
                "server_port": 8000,
                "username": "u",
                "password": "p",
                "traffic_pattern": "foo"
            }),
            &reg,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("traffic_pattern"), "got: {err}");

        let err = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out",
                "server": "127.0.0.1",
                "server_port": 8000,
                "transport": "UDP",
                "username": "u",
                "password": "p",
                "detour": "direct"
            }),
            &reg,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("detour"), "got: {err}");

        // Valid portBindings parsing
        let cfg = parse_outbound_config(
            &json!({
                "type": "mieru",
                "tag": "m-out",
                "server": "127.0.0.1",
                "transport": "UDP",
                "username": "u",
                "password": "p",
                "portBindings": [
                    {"protocol": "TCP", "port": 7000},
                    {"protocol": "UDP", "portRange": "8001-8003"},
                    {"protocol": "UDP", "port": 9000}
                ]
            }),
            &reg,
        )
        .unwrap();
        assert_eq!(cfg.ports, vec![8001, 8002, 8003]);
    }

    #[tokio::test]
    async fn tcp_transport_loopback_echo_50kb() {
        let echo_addr = spawn_tcp_echo().await;
        let port = free_tcp_port().await;
        let router = test_router();

        let in_cfg = json!({
            "type": "mieru",
            "tag": "m-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "transport": "TCP",
            "users": [{"name": "alice", "password": "secret-password"}]
        });
        validate_inbound(&in_cfg).unwrap();
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out",
                "server": "127.0.0.1",
                "server_port": port,
                "transport": "TCP",
                "username": "alice",
                "password": "secret-password"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let payload: Vec<u8> = (0..50_000).map(|i| (i % 251) as u8).collect();
        let res = tokio::time::timeout(Duration::from_secs(10), async {
            let stream = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
            let p_write = payload.clone();
            let (mut r, mut w) = tokio::io::split(stream);
            let writer = tokio::spawn(async move {
                w.write_all(&p_write).await.unwrap();
                w.flush().await.unwrap();
                w
            });
            let mut got = vec![0u8; payload.len()];
            r.read_exact(&mut got).await.unwrap();
            let _w = writer.await.unwrap();
            got
        })
        .await
        .unwrap();
        assert_eq!(res, payload);
        server_task.abort();
    }

    #[tokio::test]
    async fn udp_transport_loopback_echo_50kb() {
        if !udp_send_available().await {
            eprintln!("skipping udp_transport_loopback_echo_50kb: UDP sendto not permitted in this environment");
            return;
        }
        let echo_addr = spawn_tcp_echo().await;
        let port = free_udp_port().await;
        let router = test_router();

        let in_cfg = json!({
            "type": "mieru",
            "tag": "m-in-udp",
            "listen": "127.0.0.1",
            "listen_port": port,
            "transport": "UDP",
            "users": [{"username": "bob", "password": "udp-password"}]
        });
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out-udp",
                "server": "127.0.0.1",
                "server_port": port,
                "transport": "UDP",
                "username": "bob",
                "password": "udp-password"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let payload: Vec<u8> = (0..50_000).map(|i| ((i * 7) % 253) as u8).collect();
        let res = tokio::time::timeout(Duration::from_secs(10), async {
            let stream = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
            let p_write = payload.clone();
            let (mut r, mut w) = tokio::io::split(stream);
            let writer = tokio::spawn(async move {
                w.write_all(&p_write).await.unwrap();
                w.flush().await.unwrap();
                w
            });
            let mut got = vec![0u8; payload.len()];
            r.read_exact(&mut got).await.unwrap();
            let _w = writer.await.unwrap();
            got
        })
        .await
        .unwrap();
        assert_eq!(res, payload);
        server_task.abort();
    }

    #[tokio::test]
    async fn multiplexing_low_two_concurrent_streams() {
        let echo_addr = spawn_tcp_echo().await;
        let port = free_tcp_port().await;
        let router = test_router();

        let in_cfg = json!({
            "type": "mieru",
            "tag": "m-in-mux",
            "listen": "127.0.0.1",
            "listen_port": port,
            "transport": "TCP",
            "users": [{"name": "muxuser", "password": "muxpassword"}]
        });
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out-mux",
                "server": "127.0.0.1",
                "server_port": port,
                "transport": "TCP",
                "username": "muxuser",
                "password": "muxpassword",
                "multiplexing": "MULTIPLEXING_LOW"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            let ob1 = ob.clone();
            let ob2 = ob.clone();
            let t1 = tokio::spawn(async move {
                let mut s = ob1.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
                let data = vec![0x11u8; 16384];
                s.write_all(&data).await.unwrap();
                let mut got = vec![0u8; data.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, data);
            });
            let t2 = tokio::spawn(async move {
                let mut s = ob2.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
                let data = vec![0x22u8; 16384];
                s.write_all(&data).await.unwrap();
                let mut got = vec![0u8; data.len()];
                s.read_exact(&mut got).await.unwrap();
                assert_eq!(got, data);
            });
            t1.await.unwrap();
            t2.await.unwrap();
        })
        .await
        .unwrap();

        server_task.abort();
    }

    #[tokio::test]
    async fn dial_udp_over_tcp_and_udp_transport() {
        // Part 1 uses the in-memory echo-udp outbound (no real UDP
        // sockets needed); part 2 needs real UDP and is probe-skipped
        // where the sandbox blocks UDP sendto.
        let udp_echo: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let router = echo_udp_router();

        // 1) dial_udp over TCP transport
        let tcp_port = free_tcp_port().await;
        let in_tcp = json!({
            "type": "mieru",
            "tag": "m-in-udp-over-tcp",
            "listen": "127.0.0.1",
            "listen_port": tcp_port,
            "transport": "TCP",
            "users": [{"name": "u1", "password": "p1"}]
        });
        let s1 = tokio::spawn(serve_inbound(in_tcp, router.clone()));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let reg = Registry::default();
        let ob_tcp = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out-1",
                "server": "127.0.0.1",
                "server_port": tcp_port,
                "transport": "TCP",
                "username": "u1",
                "password": "p1"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            let sess = ob_tcp.dial_udp(&Addr::Socket(udp_echo)).await.unwrap();
            let msg = b"hello-mieru-udp-over-tcp";
            sess.send(&Addr::Socket(udp_echo), msg).await.unwrap();
            let (src, reply) = sess.recv().await.unwrap();
            assert_eq!(src, Addr::Socket(udp_echo));
            assert_eq!(reply, msg);
        })
        .await
        .unwrap();
        s1.abort();

        // 2) dial_udp over UDP transport
        if !udp_send_available().await {
            eprintln!("skipping dial_udp over UDP transport: UDP sendto not permitted in this environment");
            return;
        }
        let udp_echo = spawn_udp_echo().await;
        let router = test_router();
        let udp_port = free_udp_port().await;
        let in_udp = json!({
            "type": "mieru",
            "tag": "m-in-udp-over-udp",
            "listen": "127.0.0.1",
            "listen_port": udp_port,
            "transport": "UDP",
            "users": [{"name": "u2", "password": "p2"}]
        });
        let s2 = tokio::spawn(serve_inbound(in_udp, router));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let ob_udp = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out-2",
                "server": "127.0.0.1",
                "server_port": udp_port,
                "transport": "UDP",
                "username": "u2",
                "password": "p2"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            let sess = ob_udp.dial_udp(&Addr::Socket(udp_echo)).await.unwrap();
            let msg = b"hello-mieru-udp-over-udp";
            sess.send(&Addr::Socket(udp_echo), msg).await.unwrap();
            let (src, reply) = sess.recv().await.unwrap();
            assert_eq!(src, Addr::Socket(udp_echo));
            assert_eq!(reply, msg);
        })
        .await
        .unwrap();
        s2.abort();
    }

    #[tokio::test]
    async fn wrong_password_fails_standard_handshake() {
        let echo_addr = spawn_tcp_echo().await;
        let port = free_tcp_port().await;
        let router = test_router();

        let in_cfg = json!({
            "type": "mieru",
            "tag": "m-in-auth",
            "listen": "127.0.0.1",
            "listen_port": port,
            "transport": "TCP",
            "users": [{"name": "alice", "password": "right-password"}]
        });
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        tokio::time::sleep(Duration::from_millis(80)).await;

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out-auth",
                "server": "127.0.0.1",
                "server_port": port,
                "transport": "TCP",
                "username": "alice",
                "password": "wrong-password",
                "handshake_mode": "HANDSHAKE_STANDARD"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            ob.dial_tcp(&Addr::Socket(echo_addr)),
        )
        .await
        .unwrap();
        assert!(res.is_err(), "expected wrong password handshake to fail");
        server_task.abort();
    }

    #[tokio::test]
    async fn handshake_no_wait_and_handle_stream() {
        let echo_addr = spawn_tcp_echo().await;
        let router = test_router();

        let (client_end, server_end) = tokio::io::duplex(65536);
        let in_cfg = json!({
            "type": "mieru",
            "tag": "m-in-detour",
            "transport": "TCP",
            "users": [{"name": "detour", "password": "detour-password"}]
        });
        let server_task = tokio::spawn(async move {
            let _ = handle_stream(&in_cfg, Box::pin(server_end), router).await;
        });

        // Build a one-shot detour outbound that hands back `client_end`.
        struct PipeOutbound(AsyncMutex<Option<BoxStream>>);
        #[async_trait]
        impl Outbound for PipeOutbound {
            fn tag(&self) -> &str {
                "pipe"
            }
            fn kind(&self) -> &str {
                "pipe"
            }
            async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
                self.0
                    .lock()
                    .await
                    .take()
                    .ok_or_else(|| anyhow!("pipe already used"))
            }
        }
        let mut reg = Registry::default();
        reg.order.push("pipe".into());
        reg.outbounds.insert(
            "pipe".into(),
            Arc::new(PipeOutbound(AsyncMutex::new(Some(Box::pin(client_end))))),
        );

        let ob = build_outbound(
            &json!({
                "type": "mieru",
                "tag": "m-out-nowait",
                "transport": "TCP",
                "username": "detour",
                "password": "detour-password",
                "handshake_mode": "HANDSHAKE_NO_WAIT",
                "detour": "pipe"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        tokio::time::timeout(Duration::from_secs(10), async {
            let mut s = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
            let msg = b"hello-no-wait-via-handle-stream";
            s.write_all(msg).await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; msg.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg);
        })
        .await
        .unwrap();
        server_task.abort();
    }

    #[test]
    fn session_queue_byte_budget_and_guard_release() {
        let (tx, mut rx) = mpsc::channel(SESSION_CHAN_CAP);
        let queued = Arc::new(AtomicUsize::new(0));
        let global = Arc::new(AtomicUsize::new(0));
        let seg = |n: usize| Segment {
            meta: Metadata::data(SEG_DATA_S2C, 7, 0, 0, 0, n as u16, 0),
            payload: vec![0u8; n],
        };
        // Session cap 100: first 80 fits, second 80 refused (not queued).
        assert!(try_queue_segment_with(&tx, &queued, &global, seg(80), 100, 1000).is_ok());
        assert!(try_queue_segment_with(&tx, &queued, &global, seg(80), 100, 1000).is_err());
        assert_eq!(queued.load(Ordering::Relaxed), 80);
        assert_eq!(global.load(Ordering::Relaxed), 80);
        // Empty control segment still queues (zero charge), but a
        // control segment carrying payload is charged like data:
        // 80 queued + 80 control payload exceeds the 100 cap.
        let close = Segment {
            meta: Metadata::session(SEG_CLOSE_REQ, 7, 0, 0, 0, 0),
            payload: Vec::new(),
        };
        assert!(try_queue_segment_with(&tx, &queued, &global, close, 100, 1000).is_ok());
        let fat_close = Segment {
            meta: Metadata::session(SEG_CLOSE_REQ, 7, 0, 0, 80, 0),
            payload: vec![0u8; 80],
        };
        assert!(
            try_queue_segment_with(&tx, &queued, &global, fat_close, 100, 1000).is_err(),
            "control payload bypassed the byte budget"
        );
        assert_eq!(queued.load(Ordering::Relaxed), 80);
        // Consuming releases both budgets via the guard.
        let (_s, guard) = rx.try_recv().unwrap();
        drop(guard);
        let (_close, _g) = rx.try_recv().unwrap();
        assert_eq!(queued.load(Ordering::Relaxed), 0);
        assert_eq!(global.load(Ordering::Relaxed), 0);
        // Global cap binds across sessions.
        assert!(try_queue_segment_with(&tx, &queued, &global, seg(80), 1000, 100).is_ok());
        let queued2 = Arc::new(AtomicUsize::new(0));
        assert!(try_queue_segment_with(&tx, &queued2, &global, seg(80), 1000, 100).is_err());
    }

    #[tokio::test]
    async fn udp_associate_idle_reaps_and_releases() {
        let (client, server) = tokio::io::duplex(65536);
        let _client = client; // silent association: no packets at all
        let permit = crate::relay::try_acquire_established().unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            handle_server_udp_associate_idle(
                Box::pin(server),
                echo_udp_router(),
                "m-in".into(),
                permit,
                Duration::from_millis(100),
            ),
        )
        .await
        .expect("idle UDP association not reaped");
    }

    fn tcp_underlay(buf: usize) -> (UnderlayTx, tokio::io::DuplexStream) {
        let (near, far) = tokio::io::duplex(buf);
        let (_rd, wr) = tokio::io::split(Box::pin(near) as BoxStream);
        (
            UnderlayTx::Tcp(Arc::new(AsyncMutex::new(TcpTxState {
                writer: wr,
                key: [0u8; 32],
                nonce: [0u8; NONCE_LEN],
                sent_first: false,
            }))),
            far,
        )
    }

    #[tokio::test]
    async fn notify_spawn_is_gate_bounded_and_lock_wait_times_out() {
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        // First (hung) notification takes the only permit...
        assert!(spawn_bounded_notify(
            gate.clone(),
            std::future::pending::<()>(),
        ));
        // ...the second is dropped, not queued as another waiter.
        assert!(!spawn_bounded_notify(
            gate.clone(),
            std::future::pending::<()>(),
        ));
        // A notify stuck waiting for the writer lock (held by a
        // wedged data sender) abandons at the lock timeout and
        // writes nothing: no nonce advance, no half frame.
        let (tx, mut far) = tcp_underlay(65536);
        let UnderlayTx::Tcp(state) = &tx else {
            unreachable!()
        };
        let held = state.lock().await;
        let gate2 = Arc::new(tokio::sync::Semaphore::new(1));
        let tx2 = tx.clone();
        assert!(spawn_bounded_notify(gate2.clone(), async move {
            let _ = tx2
                .send_session_seg_lock_bounded(
                    SEG_CLOSE_REQ,
                    7,
                    0,
                    0,
                    &[],
                    Duration::from_millis(100),
                )
                .await;
        }));
        for _ in 0..40 {
            if gate2.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            gate2.available_permits(),
            1,
            "lock-waiting notify not abandoned at timeout"
        );
        assert!(!held.sent_first, "abandoned notify advanced the nonce");
        drop(held);
        let mut byte = [0u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(100), far.read(&mut byte))
                .await
                .is_err(),
            "abandoned notify wrote bytes"
        );
    }

    #[tokio::test]
    async fn notify_write_in_progress_is_never_cancelled() {
        // Tiny wire buffer: the CLOSE_REQ frame cannot fit, so
        // write_all partial-writes then pends with the lock held
        // and the nonce already advanced. Past the lock timeout
        // the task must still be writing (cancelling here would
        // desync the underlay); once the peer drains, the whole
        // frame lands and the permit releases.
        let (tx, mut far) = tcp_underlay(16);
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        let tx2 = tx.clone();
        assert!(spawn_bounded_notify(gate.clone(), async move {
            let _ = tx2
                .send_session_seg_lock_bounded(
                    SEG_CLOSE_REQ,
                    7,
                    0,
                    0,
                    &[],
                    Duration::from_millis(100),
                )
                .await;
        }));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            gate.available_permits(),
            0,
            "in-progress notify write was cancelled at lock timeout"
        );
        // Drain: full frame arrives, task completes.
        let mut got = Vec::new();
        let mut chunk = [0u8; 256];
        while gate.available_permits() == 0 {
            let n = tokio::time::timeout(Duration::from_secs(2), far.read(&mut chunk))
                .await
                .expect("notify frame never completed after drain")
                .unwrap();
            assert!(n > 0, "wire closed mid-frame");
            got.extend_from_slice(&chunk[..n]);
        }
        // Rest of the frame may still be buffered on the peer.
        loop {
            match tokio::time::timeout(Duration::from_millis(100), far.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => got.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        assert!(
            got.len() > 16,
            "frame truncated to the initial buffer: {} bytes",
            got.len()
        );
    }

    #[test]
    fn reorder_buffer_keeps_byte_charge_until_delivered() {
        let queued = Arc::new(AtomicUsize::new(0));
        let global = Arc::new(AtomicUsize::new(0));
        let guard = |n: usize| {
            queued.fetch_add(n, Ordering::Relaxed);
            global.fetch_add(n, Ordering::Relaxed);
            Some(QueuedGuard {
                bytes: n,
                session: queued.clone(),
                global: global.clone(),
            })
        };
        let mut buf: ReorderBuf = BTreeMap::new();
        reorder_insert(&mut buf, 5, vec![0u8; 80], guard(80));
        // Parked: charge retained, not released on dequeue.
        assert_eq!(queued.load(Ordering::Relaxed), 80);
        assert_eq!(global.load(Ordering::Relaxed), 80);
        // Duplicate seq: first copy wins, duplicate charge released.
        reorder_insert(&mut buf, 5, vec![0u8; 80], guard(80));
        assert_eq!(queued.load(Ordering::Relaxed), 80);
        // Delivery (remove + drop) releases both budgets.
        let (_payload, g) = buf.remove(&5).unwrap();
        drop(g);
        assert_eq!(queued.load(Ordering::Relaxed), 0);
        assert_eq!(global.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn orphan_and_session_slot_guards_close_on_drop() {
        let (near, _far) = tokio::io::duplex(1024);
        let (_rd, wr) = tokio::io::split(Box::pin(near) as BoxStream);
        let ul = Arc::new(ClientUnderlay {
            id: 999_001,
            tx: UnderlayTx::Tcp(Arc::new(AsyncMutex::new(TcpTxState {
                writer: wr,
                key: [0u8; 32],
                nonce: [0u8; NONCE_LEN],
                sent_first: false,
            }))),
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            closed: Arc::new(AtomicBool::new(false)),
            close_notify: Arc::new(Notify::new()),
        });
        let (sid, _seg_rx, _open_rx) = ul.reserve_session(4).unwrap();
        {
            let _guard = SessionSlotGuard {
                ul: ul.clone(),
                sid,
                armed: true,
            };
        } // drop: slot removed (+ CLOSE_REQ attempt)
        assert!(ul.sessions.lock().unwrap().is_empty());
        {
            let _orphan = OrphanGuard(Some(ul.clone()));
        } // drop: underlay closed, reader would exit
        assert!(ul.closed.load(Ordering::Acquire));
    }

    #[test]
    fn config_strict_rejects_wrong_types_and_wraps() {
        let reg = Registry::default();
        // Outbound strict checks
        for (bad, expect) in [
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":8000,"username":"u","password":"p","detour":false}),
                "detour",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":8000,"username":123,"password":"p"}),
                "username",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":8000,"username":"u","password":false}),
                "password",
            ),
            (
                json!({"type":"mieru","server":0,"server_port":8000,"username":"u","password":"p"}),
                "server",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":65537,"username":"u","password":"p"}),
                "server_port",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":"","username":"u","password":"p"}),
                "server_port",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":8000,"username":"u","password":"p","transport":false}),
                "transport",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":8000,"username":"u","password":"p","multiplexing":0}),
                "multiplexing",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":8000,"username":"u","password":"p","handshake_mode":false}),
                "handshake_mode",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","server_port":8000,"username":"u","password":"p","traffic_pattern":[]}),
                "traffic_pattern",
            ),
            (
                json!({"type":"mieru","server":"1.2.3.4","portBindings":[123],"username":"u","password":"p"}),
                "portBindings[0]",
            ),
        ] {
            let err = build_outbound(&bad, &reg).err().unwrap_or_else(|| {
                panic!("expected Err for mieru outbound {bad}");
            });
            assert!(
                err.to_string().contains(expect),
                "expected '{expect}' in err for {bad}, got: {err}"
            );
        }

        // Inbound strict checks
        for (bad, expect) in [
            (
                json!({"type":"mieru","listen":false,"listen_port":8000,"users":[{"name":"u","password":"p"}]}),
                "listen",
            ),
            (
                json!({"type":"mieru","listen_port":65537,"users":[{"name":"u","password":"p"}]}),
                "listen_port",
            ),
            (
                json!({"type":"mieru","listen_port":"","users":[{"name":"u","password":"p"}]}),
                "listen_port",
            ),
            (
                json!({"type":"mieru","listen_port":8000,"users":{}}),
                "users",
            ),
            (
                json!({"type":"mieru","listen_port":8000,"users":[123]}),
                "users[0]",
            ),
            (
                json!({"type":"mieru","listen_port":8000,"users":[{"name":123,"username":"u","password":"p"}]}),
                "name",
            ),
            (
                json!({"type":"mieru","listen_port":8000,"users":[{"name":"u","username":false,"password":"p"}]}),
                "username",
            ),
            (
                json!({"type":"mieru","listen_port":8000,"users":[{"name":"u","password":0}]}),
                "password",
            ),
        ] {
            let err =
                validate_inbound(&bad).expect_err(&format!("expected Err for mieru inbound {bad}"));
            assert!(
                err.to_string().contains(expect),
                "expected '{expect}' in err for {bad}, got: {err}"
            );
        }
    }
}

//! Hysteria v1 (protocol v3) outbound & inbound — sing-box `type: "hysteria"`.
//!
//! 对齐上游 sing-box v1.14.11 字段、默认值与 Hysteria v1 (protocol v3) 线协议规范。
//! 复用 `quic_proto` 的 QUIC/TLS/obfs/CC/配额基础能力，不重写 QUIC/TLS。
//!
//! 近似与边界说明（不冒充严格等价）：
//! - **拥塞控制**：复用 `quic_proto::{Hy2CcState, BrutalConfig}`（按上游
//!   `apernet/hysteria` / `sing-quic` 逐状态移植的 Brutal，由 vendored
//!   `quinn-proto` 独立传输层 pacer 控速，详见 `docs/hysteria2-brutal.md`）；
//!   协商速率按 `HY1_MIN_SPEED_BPS = 16384`（字节/秒）做下限 clamp。
//! - **带宽协商（与上游对齐）**：服务端在校验认证前拒绝 `ClientHello` 中 `SendBPS == 0`
//!   或 `RecvBPS == 0` 的握手（对齐 `sing-quic/hysteria.ReadClientHello`），客户端同样拒绝
//!   `ServerHello { ok: true }` 中 `send_bps == 0` 或 `recv_bps == 0` 的非法响应。
//! - **空 users**：入站 `users` 缺失或为空数组时接受任意 auth（与上游开放模式一致）。
//! - **接收窗口**：`recv_window_conn`（默认 15728640）/ `recv_window` / `recv_window_client`
//!   （默认 67108864）真接线到 quinn `TransportConfig`；窗口是 QUIC 流控上限而非预分配内存，
//!   quinn 按数据到达才物化 buffer，最坏 RSS 由入站连接配额封顶。
//! - **network 字段**：仅接受字符串 `"tcp"` / `"udp"` 或省略（两者）；数组形式显式 loud-fail。
//! - **端口跳跃**：`server_ports` / `hop_interval` 未实现，配置非默认值时 loud-fail。
//! - **互通状态**：仅经本地 loopback 自测，尚未与原版 sing-box / 官方 hysteria v1 二进制互通验证。

use crate::core::{self, Addr, BoxStream, Outbound, OutboundRef, UdpSession};
use crate::quic_proto::{
    build_client_config, client_config, evict_cached_conn, evict_if_dead, fresh_open_fail,
    listen_addr, log_server_conn_closed, make_endpoint, open_bi_timed, relay_bidi, router_dialers,
    server_config, shared_open_fail, spawn_auth_deadline, spawn_conn_watchdog,
    spawn_hy2_cc_stats_sampler, tls_str,
    transport_config_for, trim_allocator, udp_route_dispatch, udp_route_register,
    udp_route_unregister, validate_server_tls_fields, write_all_timed, BrutalConfig,
    CachedConnState, ConnActivity, Hy2CcState, ObfsKind, TcpDialer, UdpDialer, UdpRoutes, QUIC_MAX_UDP_SESSIONS, QUIC_STREAM_IO_TIMEOUT, QUIC_UDP_IDLE,
    QUIC_UDP_REAP_TICK,
};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use base64::Engine as _;
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, Mutex, Notify};

// ---------- 协议常量与有界上限 ----------

pub(crate) const HY1_PROTOCOL_VERSION: u8 = 0x03;
pub(crate) const HY1_DEFAULT_ALPN: &str = "hysteria";

/// 上游 sing-box 默认流/连接接收窗口（字节）与最大并发 bidi streams。
pub(crate) const HY1_DEFAULT_RECV_WINDOW_CONN: u32 = 15_728_640; // 15 MiB
pub(crate) const HY1_DEFAULT_RECV_WINDOW: u32 = 67_108_864; // 64 MiB
pub(crate) const HY1_DEFAULT_MAX_CONN_CLIENT: u32 = 1024;

/// 带宽单位换算：1 Mbps = 1,000,000 bits/s = 125,000 bytes/s。
pub(crate) const HY1_MBPS_TO_BPS: u64 = 125_000;

/// 官方 Hysteria v1 最低限速下限（字节/秒，16 KiB/s = 131,072 bit/s）。
/// 协商后写入 Brutal CC 时按此下限 clamp，防止极小速率饿死连接。
pub(crate) const HY1_MIN_SPEED_BPS: u64 = 16_384;

/// 线协议长度字段安全上限（防恶意超大长度分配 DoS）。
const HY1_MAX_AUTH_LEN: usize = 4096;
const HY1_MAX_MSG_LEN: usize = 4096;
const HY1_MAX_HOST_LEN: usize = 1024;
const HY1_MAX_UDP_DATA_LEN: usize = 65535;
const HY1_MAX_FRAG_COUNT: u8 = 64;
const HY1_MAX_DEFRAG_ENTRIES: usize = 256;
const HY1_DEFRAG_TIMEOUT: Duration = Duration::from_secs(5);

// ---------- 配置解析与共享校验（validate.rs 与 build/serve 共用） ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hy1Network {
    Both,
    TcpOnly,
    UdpOnly,
}

fn is_non_default_val(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                u != 0
            } else if let Some(i) = n.as_i64() {
                i != 0
            } else if let Some(f) = n.as_f64() {
                f != 0.0
            } else {
                true
            }
        }
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

/// 解析上游 sing-box 带宽字符串 `"[整数] [单位]"` 为字节/秒（bytes/s）。
///
/// 大小写敏感（`b`=bit，`B`=byte），十进制 SI 进率（与 `MbpsToBps=125000` 一致）：
/// - `bps`  -> n / 8（向下取整，结果必须 > 0）
/// - `Bps`  -> n
/// - `Kbps` -> n * 125
/// - `KBps` -> n * 1_000
/// - `Mbps` -> n * 125_000
/// - `MBps` -> n * 1_000_000
/// - `Gbps` -> n * 125_000_000
/// - `GBps` -> n * 1_000_000_000
/// - `Tbps` -> n * 125_000_000_000
/// - `TBps` -> n * 1_000_000_000_000
///
/// 非整数、负数、0、坏单位、溢出均 loud-fail。
pub(crate) fn parse_bandwidth_str(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("hysteria bandwidth string must not be empty");
    }
    let digit_end = s
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' missing unit"))?;
    if digit_end == 0 {
        bail!("hysteria bandwidth '{raw}' must start with a positive integer");
    }
    let num_part = &s[..digit_end];
    let unit_part = s[digit_end..].trim();
    if unit_part.is_empty() {
        bail!("hysteria bandwidth '{raw}' missing unit");
    }
    let n: u64 = num_part
        .parse()
        .map_err(|_| anyhow!("hysteria bandwidth '{raw}' integer overflow or invalid"))?;
    if n == 0 {
        bail!("hysteria bandwidth '{raw}' must be > 0");
    }
    let bps = match unit_part {
        "bps" => {
            let v = n / 8;
            if v == 0 {
                bail!("hysteria bandwidth '{raw}' is < 1 byte/s (rounds to 0)");
            }
            v
        }
        "Bps" => n,
        "Kbps" => n
            .checked_mul(125)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        "KBps" => n
            .checked_mul(1_000)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        "Mbps" => n
            .checked_mul(125_000)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        "MBps" => n
            .checked_mul(1_000_000)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        "Gbps" => n
            .checked_mul(125_000_000)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        "GBps" => n
            .checked_mul(1_000_000_000)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        "Tbps" => n
            .checked_mul(125_000_000_000)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        "TBps" => n
            .checked_mul(1_000_000_000_000)
            .ok_or_else(|| anyhow!("hysteria bandwidth '{raw}' overflow"))?,
        other => bail!(
            "hysteria bandwidth '{raw}': invalid unit '{other}' (expected bps/Bps/Kbps/KBps/Mbps/MBps/Gbps/GBps/Tbps/TBps, case-sensitive)"
        ),
    };
    Ok(bps)
}

/// 解析一对带宽字段（`up`/`up_mbps` 或 `down`/`down_mbps`）为字节/秒。
/// 二选一必填且 > 0；两者都给时字符串优先（上游 sing-box 行为），但仍校验两者类型不吞参。
fn parse_bandwidth_pair(v: &Value, str_key: &str, mbps_key: &str, ctx: &str) -> Result<u64> {
    let str_val = match v.get(str_key) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(other) => bail!("{ctx}: field '{str_key}' must be a string, got {other}"),
    };
    let mbps_val = match v.get(mbps_key) {
        None | Some(Value::Null) => None,
        Some(val) => {
            let n = val.as_u64().ok_or_else(|| {
                anyhow!("{ctx}: field '{mbps_key}' must be a positive integer, got {val}")
            })?;
            Some(n)
        }
    };

    if let Some(s) = str_val.filter(|s| !s.is_empty()) {
        return parse_bandwidth_str(s).map_err(|e| anyhow!("{ctx}: field '{str_key}': {e}"));
    }
    if let Some(mbps) = mbps_val {
        if mbps == 0 {
            bail!("{ctx}: field '{mbps_key}' must be > 0");
        }
        return mbps
            .checked_mul(HY1_MBPS_TO_BPS)
            .ok_or_else(|| anyhow!("{ctx}: field '{mbps_key}' ({mbps}) overflow"));
    }
    bail!("{ctx}: missing required bandwidth ('{str_key}' or '{mbps_key}' must be set and > 0)");
}

/// 解析 `auth`（base64，非空优先）或 `auth_str`（明文）；两者均空返回空 Vec。
pub(crate) fn parse_auth_bytes(v: &Value, ctx: &str) -> Result<Vec<u8>> {
    let auth_b64 = match v.get("auth") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(other) => bail!("{ctx}: field 'auth' must be a base64 string, got {other}"),
    };
    let auth_str = match v.get("auth_str") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(other) => bail!("{ctx}: field 'auth_str' must be a string, got {other}"),
    };
    let bytes = if let Some(b64) = auth_b64.filter(|s| !s.is_empty()) {
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| anyhow!("{ctx}: invalid base64 in 'auth': {e}"))?
    } else {
        auth_str.unwrap_or("").as_bytes().to_vec()
    };
    if bytes.len() > HY1_MAX_AUTH_LEN {
        bail!(
            "{ctx}: auth payload too long ({} > {HY1_MAX_AUTH_LEN} bytes)",
            bytes.len()
        );
    }
    Ok(bytes)
}

fn parse_obfs(v: &Value, ctx: &str) -> Result<Option<ObfsKind>> {
    match v.get("obfs") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(ObfsKind::XPlus(s.as_bytes().to_vec()))),
        Some(other) => bail!("{ctx}: field 'obfs' must be a string (xplus key), got {other}"),
    }
}

fn parse_network(v: &Value, ctx: &str) -> Result<Hy1Network> {
    match v.get("network") {
        None | Some(Value::Null) => Ok(Hy1Network::Both),
        Some(Value::String(s)) => match s.as_str() {
            "" => Ok(Hy1Network::Both),
            "tcp" => Ok(Hy1Network::TcpOnly),
            "udp" => Ok(Hy1Network::UdpOnly),
            other => bail!(
                "{ctx}: invalid network '{other}' (expected \"tcp\" or \"udp\", or omit for both)"
            ),
        },
        // 数组形式（如 ["tcp","udp"]）当前不支持，显式 loud-fail 不静默忽略。
        Some(Value::Array(_)) => bail!(
            "{ctx}: field 'network' array form is unsupported in this kernel (use string \"tcp\" or \"udp\", or omit for both)"
        ),
        Some(other) => bail!("{ctx}: field 'network' must be a string, got {other}"),
    }
}

fn parse_u32_or_default(v: &Value, key: &str, default: u32, ctx: &str) -> Result<u32> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(val) => {
            let n = val.as_u64().ok_or_else(|| {
                anyhow!("{ctx}: field '{key}' must be a non-negative integer, got {val}")
            })?;
            if n == 0 {
                return Ok(default);
            }
            u32::try_from(n).map_err(|_| anyhow!("{ctx}: field '{key}' ({n}) exceeds u32::MAX"))
        }
    }
}

fn parse_bool_opt(v: &Value, key: &str, ctx: &str) -> Result<bool> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(other) => bail!("{ctx}: field '{key}' must be a boolean, got {other}"),
    }
}

fn validate_tls_required(v: &Value, ctx: &str) -> Result<()> {
    let tls = v
        .get("tls")
        .filter(|x| !x.is_null())
        .ok_or_else(|| anyhow!("{ctx}: tls is required for hysteria"))?;
    let obj = tls
        .as_object()
        .ok_or_else(|| anyhow!("{ctx}: tls must be a JSON object"))?;
    match obj.get("enabled") {
        Some(Value::Bool(true)) => Ok(()),
        None | Some(Value::Null) | Some(Value::Bool(false)) => {
            bail!("{ctx}: tls is required for hysteria (tls.enabled must be true)")
        }
        Some(other) => bail!("{ctx}: tls.enabled must be a boolean, got {other}"),
    }
}

fn parse_inbound_users(v: &Value, ctx: &str) -> Result<Vec<Vec<u8>>> {
    let Some(users_val) = v.get("users").filter(|x| !x.is_null()) else {
        return Ok(Vec::new());
    };
    let arr = users_val
        .as_array()
        .ok_or_else(|| anyhow!("{ctx}.users must be a JSON array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, u) in arr.iter().enumerate() {
        let uctx = format!("{ctx}.users[{i}]");
        let obj = u
            .as_object()
            .ok_or_else(|| anyhow!("{uctx} must be a JSON object"))?;
        if let Some(name) = obj.get("name").filter(|x| !x.is_null()) {
            if !name.is_string() {
                bail!("{uctx}.name must be a string");
            }
        }
        out.push(parse_auth_bytes(u, &uctx)?);
    }
    Ok(out)
}

/// 统一校验 Hysteria v1 入站/出站字段；供 `validate.rs` 与本模块 `build_outbound` /
/// `serve_inbound` / `validate_inbound` 共用，确保 `check == run` 口径零漂移。
pub(crate) fn validate_hysteria_fields(v: &Value, ctx: &str, inbound: bool) -> Result<()> {
    validate_tls_required(v, ctx)?;
    let _up_bps = parse_bandwidth_pair(v, "up", "up_mbps", ctx)?;
    let _down_bps = parse_bandwidth_pair(v, "down", "down_mbps", ctx)?;
    let _obfs = parse_obfs(v, ctx)?;
    let _recv_win_conn =
        parse_u32_or_default(v, "recv_window_conn", HY1_DEFAULT_RECV_WINDOW_CONN, ctx)?;
    let _disable_mtu = parse_bool_opt(v, "disable_mtu_discovery", ctx)?;

    if inbound {
        let _recv_win_client =
            parse_u32_or_default(v, "recv_window_client", HY1_DEFAULT_RECV_WINDOW, ctx)?;
        let _max_conn =
            parse_u32_or_default(v, "max_conn_client", HY1_DEFAULT_MAX_CONN_CLIENT, ctx)?;
        let _users = parse_inbound_users(v, ctx)?;
        // 校验 listen_port 存在且为合法 u16（与 quic_proto::listen_addr 一致）
        let port = v
            .get("listen_port")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| anyhow!("{ctx}: missing or invalid 'listen_port'"))?;
        if port > u16::MAX as u64 {
            bail!("{ctx}: listen_port {port} out of range (0..=65535)");
        }
    } else {
        for field in ["server_ports", "hop_interval"] {
            if v.get(field).is_some_and(is_non_default_val) {
                bail!(
                    "{ctx}: field '{field}' (port hopping) is not implemented for hysteria in this kernel"
                );
            }
        }
        let srv = v
            .get("server")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("{ctx}: missing or invalid 'server'"))?;
        let _ = srv;
        let port = v
            .get("server_port")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| anyhow!("{ctx}: missing or invalid 'server_port'"))?;
        if port == 0 || port > u16::MAX as u64 {
            bail!("{ctx}: server_port {port} out of range (1..=65535)");
        }
        let _auth = parse_auth_bytes(v, ctx)?;
        let _network = parse_network(v, ctx)?;
        let _recv_win = parse_u32_or_default(v, "recv_window", HY1_DEFAULT_RECV_WINDOW, ctx)?;
    }
    Ok(())
}

/// `validate_config` 出站语义校验入口（与 `build_outbound` 共用，确保
/// server/server_port/SNI/TLS/CA/reality 与构建路径零漂移）。
pub(crate) fn validate_outbound_semantics(v: &Value) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("outbound must be an object, got {v}"));
    }
    let tag = core::s_strict(v, "tag", "hysteria outbound")?.unwrap_or("");
    let ctx = if tag.is_empty() {
        "outbound (hysteria)".to_string()
    } else {
        format!("outbound '{tag}' (hysteria)")
    };
    validate_hysteria_fields(v, &ctx, false)?;
    let server = core::server_addr(v)?;
    if server.port() == 0 {
        bail!("{ctx}: server_port must be in 1..=65535, got 0");
    }
    let _ = tls_str(v, "server_name", &ctx)?;
    build_client_config(v, HY1_DEFAULT_ALPN, &ctx, false)?;
    Ok(())
}

/// 供 `validate_config` / `Engine::new` / 直接调用方共用的入站校验入口。
pub fn validate_inbound(v: &Value) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("hysteria inbound must be an object, got {v}"));
    }
    let tag = core::s_strict(v, "tag", "hysteria inbound")?.unwrap_or("");
    let ctx = if tag.is_empty() {
        "inbound (hysteria)".to_string()
    } else {
        format!("inbound '{tag}' (hysteria)")
    };
    crate::validate::validate_inbound_schema_for_kind("hysteria", v, &ctx)?;
    let _ = listen_addr(v, &ctx)?;
    validate_server_tls_fields(v, HY1_DEFAULT_ALPN, &ctx)?;
    Ok(())
}

/// 将 Hysteria v1 窗口、并发流、MTU 发现开关与 Brutal CC 接线到 quinn `TransportConfig`。
///
/// 窗口是 QUIC 流控上限而非预分配内存：quinn 按数据到达才物化接收 buffer，
/// 不会因默认 15MiB/64MiB 窗口立即分配对应 RSS。
pub(crate) fn apply_transport_config(
    v: &Value,
    server: bool,
    t: &mut quinn::TransportConfig,
    cc_override: Option<Arc<Hy2CcState>>,
) -> Option<Arc<Hy2CcState>> {
    let stream_win = parse_u32_or_default(
        v,
        "recv_window_conn",
        HY1_DEFAULT_RECV_WINDOW_CONN,
        "hysteria",
    )
    .unwrap_or(HY1_DEFAULT_RECV_WINDOW_CONN);
    let conn_win_key = if server {
        "recv_window_client"
    } else {
        "recv_window"
    };
    let conn_win = parse_u32_or_default(v, conn_win_key, HY1_DEFAULT_RECV_WINDOW, "hysteria")
        .unwrap_or(HY1_DEFAULT_RECV_WINDOW);
    t.stream_receive_window(stream_win.into());
    t.receive_window(conn_win.into());

    if server {
        let max_bidi = parse_u32_or_default(
            v,
            "max_conn_client",
            HY1_DEFAULT_MAX_CONN_CLIENT,
            "hysteria",
        )
        .unwrap_or(HY1_DEFAULT_MAX_CONN_CLIENT);
        t.max_concurrent_bidi_streams(max_bidi.into());
    }

    if core::b(v, "disable_mtu_discovery") {
        t.mtu_discovery_config(None);
    }

    // Brutal 委托控制器（按上游逐状态移植，见 docs/hysteria2-brutal.md）。
    // 客户端初始速率 = max(up, HY1_MIN_SPEED_BPS) * 8 bit/s，收到 ServerHello 后调整为
    // 服务端 RecvBPS * 8；服务端在 auth 成功前以 0（BBR）启动，避免未认证连接获固定速率。
    let initial_bits_per_sec = if server {
        0
    } else {
        let up_bps = parse_bandwidth_pair(v, "up", "up_mbps", "hysteria")
            .unwrap_or(HY1_MIN_SPEED_BPS)
            .max(HY1_MIN_SPEED_BPS);
        up_bps.saturating_mul(8)
    };
    let cc = cc_override.unwrap_or_else(|| Hy2CcState::new(initial_bits_per_sec));
    t.congestion_controller_factory(Arc::new(BrutalConfig { cc: cc.clone() }));
    Some(cc)
}

// ---------- 线协议编解码（Hysteria v1 / protocol v3，全部大端） ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientHello {
    pub(crate) version: u8,
    pub(crate) send_bps: u64,
    pub(crate) recv_bps: u64,
    pub(crate) auth: Vec<u8>,
}

impl ClientHello {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if self.auth.len() > HY1_MAX_AUTH_LEN {
            bail!("hysteria ClientHello auth too long: {}", self.auth.len());
        }
        let mut out = Vec::with_capacity(19 + self.auth.len());
        out.push(self.version);
        out.extend_from_slice(&self.send_bps.to_be_bytes());
        out.extend_from_slice(&self.recv_bps.to_be_bytes());
        out.extend_from_slice(&(self.auth.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.auth);
        Ok(out)
    }

    pub(crate) async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 19];
        r.read_exact(&mut hdr).await?;
        let version = hdr[0];
        let send_bps = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
        let recv_bps = u64::from_be_bytes(hdr[9..17].try_into().unwrap());
        let auth_len = u16::from_be_bytes(hdr[17..19].try_into().unwrap()) as usize;
        if auth_len > HY1_MAX_AUTH_LEN {
            bail!("hysteria ClientHello auth_len {auth_len} exceeds limit {HY1_MAX_AUTH_LEN}");
        }
        let mut auth = vec![0u8; auth_len];
        if auth_len > 0 {
            r.read_exact(&mut auth).await?;
        }
        Ok(Self {
            version,
            send_bps,
            recv_bps,
            auth,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerHello {
    pub(crate) ok: bool,
    pub(crate) send_bps: u64,
    pub(crate) recv_bps: u64,
    pub(crate) msg: String,
}

impl ServerHello {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let msg_bytes = self.msg.as_bytes();
        if msg_bytes.len() > HY1_MAX_MSG_LEN {
            bail!("hysteria ServerHello msg too long: {}", msg_bytes.len());
        }
        let mut out = Vec::with_capacity(19 + msg_bytes.len());
        out.push(u8::from(self.ok));
        out.extend_from_slice(&self.send_bps.to_be_bytes());
        out.extend_from_slice(&self.recv_bps.to_be_bytes());
        out.extend_from_slice(&(msg_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(msg_bytes);
        Ok(out)
    }

    pub(crate) async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 19];
        r.read_exact(&mut hdr).await?;
        let ok = hdr[0] == 1;
        let send_bps = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
        let recv_bps = u64::from_be_bytes(hdr[9..17].try_into().unwrap());
        let msg_len = u16::from_be_bytes(hdr[17..19].try_into().unwrap()) as usize;
        if msg_len > HY1_MAX_MSG_LEN {
            bail!("hysteria ServerHello msg_len {msg_len} exceeds limit {HY1_MAX_MSG_LEN}");
        }
        let mut msg_buf = vec![0u8; msg_len];
        if msg_len > 0 {
            r.read_exact(&mut msg_buf).await?;
        }
        let msg = String::from_utf8_lossy(&msg_buf).into_owned();
        Ok(Self {
            ok,
            send_bps,
            recv_bps,
            msg,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientRequest {
    pub(crate) udp: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl ClientRequest {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let host_bytes = self.host.as_bytes();
        if host_bytes.len() > HY1_MAX_HOST_LEN {
            bail!(
                "hysteria ClientRequest host too long: {} > {HY1_MAX_HOST_LEN}",
                host_bytes.len()
            );
        }
        let mut out = Vec::with_capacity(5 + host_bytes.len());
        out.push(if self.udp { 0x01 } else { 0x00 });
        out.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(host_bytes);
        out.extend_from_slice(&self.port.to_be_bytes());
        Ok(out)
    }

    pub(crate) async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let mut head = [0u8; 3];
        r.read_exact(&mut head).await?;
        let udp = match head[0] {
            0x00 => false,
            0x01 => true,
            other => bail!("hysteria ClientRequest unknown type 0x{other:02x}"),
        };
        let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
        if host_len > HY1_MAX_HOST_LEN {
            bail!("hysteria ClientRequest host_len {host_len} exceeds limit {HY1_MAX_HOST_LEN}");
        }
        let mut host_buf = vec![0u8; host_len];
        if host_len > 0 {
            r.read_exact(&mut host_buf).await?;
        }
        let host =
            String::from_utf8(host_buf).map_err(|e| anyhow!("hysteria invalid UTF-8 host: {e}"))?;
        let mut port_buf = [0u8; 2];
        r.read_exact(&mut port_buf).await?;
        let port = u16::from_be_bytes(port_buf);
        Ok(Self { udp, host, port })
    }

    fn to_addr(&self) -> Addr {
        host_port_to_addr(&self.host, self.port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerResponse {
    pub(crate) ok: bool,
    pub(crate) udp_session_id: u32,
    pub(crate) msg: String,
}

impl ServerResponse {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let msg_bytes = self.msg.as_bytes();
        if msg_bytes.len() > HY1_MAX_MSG_LEN {
            bail!("hysteria ServerResponse msg too long: {}", msg_bytes.len());
        }
        let mut out = Vec::with_capacity(7 + msg_bytes.len());
        out.push(u8::from(self.ok));
        out.extend_from_slice(&self.udp_session_id.to_be_bytes());
        out.extend_from_slice(&(msg_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(msg_bytes);
        Ok(out)
    }

    /// 精确逐字段 `read_exact` 读取响应头：绝不多读一个字节，保证与响应头同包到达的
    /// 首包应用数据完整留在底层 `RecvStream` 中不丢失。
    pub(crate) async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 7];
        r.read_exact(&mut hdr).await?;
        let ok = hdr[0] == 1;
        let udp_session_id = u32::from_be_bytes(hdr[1..5].try_into().unwrap());
        let msg_len = u16::from_be_bytes(hdr[5..7].try_into().unwrap()) as usize;
        if msg_len > HY1_MAX_MSG_LEN {
            bail!("hysteria ServerResponse msg_len {msg_len} exceeds limit {HY1_MAX_MSG_LEN}");
        }
        let mut msg_buf = vec![0u8; msg_len];
        if msg_len > 0 {
            r.read_exact(&mut msg_buf).await?;
        }
        let msg = String::from_utf8_lossy(&msg_buf).into_owned();
        Ok(Self {
            ok,
            udp_session_id,
            msg,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hy1UdpMessage {
    pub(crate) session_id: u32,
    pub(crate) addr: Addr,
    pub(crate) msg_id: u16,
    pub(crate) frag_id: u8,
    pub(crate) frag_count: u8,
    pub(crate) data: Vec<u8>,
}

impl Hy1UdpMessage {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let host = self.addr.host();
        let host_bytes = host.as_bytes();
        if host_bytes.len() > HY1_MAX_HOST_LEN {
            bail!(
                "hysteria UDPMessage host too long: {} > {HY1_MAX_HOST_LEN}",
                host_bytes.len()
            );
        }
        if self.data.len() > HY1_MAX_UDP_DATA_LEN {
            bail!(
                "hysteria UDPMessage data too long: {} > {HY1_MAX_UDP_DATA_LEN}",
                self.data.len()
            );
        }
        if self.frag_count == 0 || self.frag_id >= self.frag_count {
            bail!(
                "hysteria UDPMessage invalid frag_id/frag_count: {}/{}",
                self.frag_id,
                self.frag_count
            );
        }
        let mut out = Vec::with_capacity(14 + host_bytes.len() + self.data.len());
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(host_bytes);
        out.extend_from_slice(&self.addr.port().to_be_bytes());
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.push(self.frag_id);
        out.push(self.frag_count);
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub(crate) fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 14 {
            return None;
        }
        let session_id = u32::from_be_bytes(buf[0..4].try_into().ok()?);
        let host_len = u16::from_be_bytes(buf[4..6].try_into().ok()?) as usize;
        if host_len > HY1_MAX_HOST_LEN {
            return None;
        }
        let host_end = 6usize.checked_add(host_len)?;
        let hdr_end = host_end.checked_add(8)?;
        if hdr_end > buf.len() {
            return None;
        }
        let host = std::str::from_utf8(&buf[6..host_end]).ok()?;
        let port = u16::from_be_bytes(buf[host_end..host_end + 2].try_into().ok()?);
        let msg_id = u16::from_be_bytes(buf[host_end + 2..host_end + 4].try_into().ok()?);
        let frag_id = buf[host_end + 4];
        let frag_count = buf[host_end + 5];
        if frag_count == 0 || frag_count > HY1_MAX_FRAG_COUNT || frag_id >= frag_count {
            return None;
        }
        let data_len =
            u16::from_be_bytes(buf[host_end + 6..host_end + 8].try_into().ok()?) as usize;
        let data_end = hdr_end.checked_add(data_len)?;
        if data_end > buf.len() {
            return None;
        }
        Some(Self {
            session_id,
            addr: host_port_to_addr(host, port),
            msg_id,
            frag_id,
            frag_count,
            data: buf[hdr_end..data_end].to_vec(),
        })
    }
}

fn host_port_to_addr(host: &str, port: u16) -> Addr {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Addr::Socket(SocketAddr::new(ip, port))
    } else {
        Addr::Domain(host.to_string(), port)
    }
}

/// 将单条 UDP payload 按 `max_dgram` 切分为一条或多条 `Hy1UdpMessage` 线报文。
/// 超出分片上限或单头超限时报错拒绝（不静默截断）。
pub(crate) fn fragment_udp_packets(
    session_id: u32,
    addr: &Addr,
    data: &[u8],
    max_dgram: usize,
    next_msg_id: &AtomicU16,
) -> Result<Vec<Vec<u8>>> {
    if data.len() > HY1_MAX_UDP_DATA_LEN {
        bail!(
            "hysteria udp payload too large: {} > {HY1_MAX_UDP_DATA_LEN}",
            data.len()
        );
    }
    let host = addr.host();
    let hdr_len = 14usize + host.len();
    if host.len() > HY1_MAX_HOST_LEN || hdr_len >= max_dgram {
        bail!("hysteria udp datagram header ({hdr_len}B) exceeds max_datagram_size ({max_dgram}B)");
    }
    let max_payload = (max_dgram - hdr_len).min(HY1_MAX_UDP_DATA_LEN);
    if data.len() <= max_payload {
        let pkt = Hy1UdpMessage {
            session_id,
            addr: addr.clone(),
            msg_id: 0,
            frag_id: 0,
            frag_count: 1,
            data: data.to_vec(),
        }
        .encode()?;
        return Ok(vec![pkt]);
    }
    let frag_count = data.len().div_ceil(max_payload);
    if frag_count > HY1_MAX_FRAG_COUNT as usize {
        bail!("hysteria udp payload requires {frag_count} fragments (limit {HY1_MAX_FRAG_COUNT})");
    }
    // 跳过 0（官方实现未分片用 0，分片从 1 起递增）
    let mut msg_id = next_msg_id.fetch_add(1, Ordering::Relaxed);
    if msg_id == 0 {
        msg_id = next_msg_id.fetch_add(1, Ordering::Relaxed);
    }
    let mut pkts = Vec::with_capacity(frag_count);
    for (idx, chunk) in data.chunks(max_payload).enumerate() {
        let pkt = Hy1UdpMessage {
            session_id,
            addr: addr.clone(),
            msg_id,
            frag_id: idx as u8,
            frag_count: frag_count as u8,
            data: chunk.to_vec(),
        }
        .encode()?;
        pkts.push(pkt);
    }
    Ok(pkts)
}

// ---------- 有界 UDP 分片重组器 ----------

struct DefragEntry {
    created: Instant,
    addr: Addr,
    frag_count: u8,
    received: u8,
    total_bytes: usize,
    frags: Vec<Option<Vec<u8>>>,
}

/// 每连接有界 UDP 分片重组器：
/// - 单片（`frag_count == 1`）零 Map 开销直接交付；
/// - 多片按 `(session_id, msg_id)` 缓存，受条目上限 / 分片数上限 / 总字节上限 / 超时清理约束；
/// - 丢片不交付，超时后自动淘汰。
pub(crate) struct Hy1Defragmenter {
    entries: HashMap<(u32, u16), DefragEntry>,
    max_entries: usize,
    timeout: Duration,
}

impl Hy1Defragmenter {
    pub(crate) fn new() -> Self {
        Self::with_limits(HY1_MAX_DEFRAG_ENTRIES, HY1_DEFRAG_TIMEOUT)
    }

    pub(crate) fn with_limits(max_entries: usize, timeout: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            timeout,
        }
    }

    pub(crate) fn feed(&mut self, msg: Hy1UdpMessage) -> Option<(u32, Addr, Vec<u8>)> {
        self.feed_at(msg, Instant::now())
    }

    pub(crate) fn feed_at(
        &mut self,
        msg: Hy1UdpMessage,
        now: Instant,
    ) -> Option<(u32, Addr, Vec<u8>)> {
        if msg.frag_count == 1 && msg.frag_id == 0 {
            return Some((msg.session_id, msg.addr, msg.data));
        }
        if msg.frag_count == 0
            || msg.frag_count > HY1_MAX_FRAG_COUNT
            || msg.frag_id >= msg.frag_count
        {
            return None;
        }
        self.prune_expired(now);

        let key = (msg.session_id, msg.msg_id);
        let reset = self
            .entries
            .get(&key)
            .map(|e| e.frag_count != msg.frag_count)
            .unwrap_or(false);
        if reset {
            self.entries.remove(&key);
        }

        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.max_entries {
                // 淘汰最老条目，防止陈旧残片占满表导致新包无法重组
                if let Some((&oldest_key, _)) = self.entries.iter().min_by_key(|(_, e)| e.created) {
                    self.entries.remove(&oldest_key);
                }
            }
            self.entries.insert(
                key,
                DefragEntry {
                    created: now,
                    addr: msg.addr.clone(),
                    frag_count: msg.frag_count,
                    received: 0,
                    total_bytes: 0,
                    frags: vec![None; msg.frag_count as usize],
                },
            );
        }

        let entry = self.entries.get_mut(&key)?;
        let idx = msg.frag_id as usize;
        if entry.frags[idx].is_none() {
            let new_total = entry.total_bytes.saturating_add(msg.data.len());
            if new_total > HY1_MAX_UDP_DATA_LEN {
                self.entries.remove(&key);
                return None;
            }
            entry.total_bytes = new_total;
            entry.frags[idx] = Some(msg.data);
            entry.received += 1;
            if idx == 0 {
                entry.addr = msg.addr;
            }
        }

        if entry.received == entry.frag_count {
            let done = self.entries.remove(&key)?;
            let mut out = Vec::with_capacity(done.total_bytes);
            for part in done.frags {
                out.extend_from_slice(&part?);
            }
            return Some((key.0, done.addr, out));
        }
        None
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.created) < self.timeout);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

// ---------- 常量时间认证比较 ----------

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn auth_matches_any(candidate: &[u8], allowed: &[Vec<u8>]) -> bool {
    if allowed.is_empty() {
        // 入站 users 缺失/为空数组 -> 接受任意 auth（与上游开放模式一致，文档已标注）
        return true;
    }
    let mut matched = false;
    for u in allowed {
        matched |= ct_eq(candidate, u);
    }
    matched
}

// ---------- Outbound 实现 ----------

struct Hy1ConnState {
    conn: quinn::Connection,
    /// 保持控制流在连接存活期内不关闭。
    _ctrl_send: quinn::SendStream,
    _ctrl_recv: quinn::RecvStream,
    udp_routes: UdpRoutes<u32>,
}

impl CachedConnState for Hy1ConnState {
    fn conn(&self) -> &quinn::Connection {
        &self.conn
    }
}

struct Hy1TcpStream {
    _state: Arc<Hy1ConnState>,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for Hy1TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy1TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

struct Hy1UdpSession {
    state: Arc<Hy1ConnState>,
    session_id: u32,
    next_msg_id: AtomicU16,
    alive: Arc<AtomicBool>,
    rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
    /// 数据流保持打开 = 会话存活；Drop 时显式关闭该流以通知服务端立即终止会话。
    ctrl_send: std::sync::Mutex<Option<quinn::SendStream>>,
    _ctrl_watch: crate::transport::AbortOnDrop,
}

impl Drop for Hy1UdpSession {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        udp_route_unregister(&self.state.udp_routes, &self.session_id);
        if let Some(mut send) = self
            .ctrl_send
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = send.finish();
        }
    }
}

#[async_trait]
impl UdpSession for Hy1UdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if !self.alive.load(Ordering::Relaxed) || self.state.conn.close_reason().is_some() {
            bail!("hysteria udp session {} closed", self.session_id);
        }
        let max_dgram = self.state.conn.max_datagram_size().unwrap_or(1200);
        let pkts = fragment_udp_packets(self.session_id, dest, data, max_dgram, &self.next_msg_id)?;
        for pkt in pkts {
            self.state
                .conn
                .send_datagram(bytes::Bytes::from(pkt))
                .map_err(|e| anyhow!("hysteria udp send: {e}"))?;
        }
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow!("hysteria udp session {} closed", self.session_id))
    }
}

struct Hy1Outbound {
    tag: String,
    server: Addr,
    sni: String,
    auth: Vec<u8>,
    up_bps: u64,
    down_bps: u64,
    network: Hy1Network,
    obfs: Option<ObfsKind>,
    client_cfg: quinn::ClientConfig,
    cc: Option<Arc<Hy2CcState>>,
    conn: Arc<Mutex<Option<Arc<Hy1ConnState>>>>,
    connecting: Mutex<()>,
}

impl Hy1Outbound {
    async fn connection(&self) -> Result<Arc<Hy1ConnState>> {
        // Fast path: 仅检查缓存与 close_reason
        if let Some(c) = self.conn.lock().await.clone() {
            if c.conn.close_reason().is_none() {
                return Ok(c);
            }
            evict_cached_conn(&self.conn, &c.conn).await;
        }
        // Slow path: connecting 互斥串行建连，不长时间持有缓存锁
        let _connecting = self.connecting.lock().await;
        if let Some(c) = self.conn.lock().await.clone() {
            if c.conn.close_reason().is_none() {
                return Ok(c);
            }
            evict_cached_conn(&self.conn, &c.conn).await;
        }
        // 每次重建连接前把 CC 重置为本地初始上行速率，避免上次连接的低限速与丢包历史泄漏
        if let Some(cc) = &self.cc {
            cc.set(self.up_bps.max(HY1_MIN_SPEED_BPS).saturating_mul(8));
            cc.reset_estimator();
        }

        let addr = self.server.resolve().await?;
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let endpoint = make_endpoint(bind, None, self.obfs.clone())?;
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            endpoint
                .connect_with(self.client_cfg.clone(), addr, &self.sni)
                .map_err(|e| anyhow!("hysteria connect: {e}"))?,
        )
        .await
        .map_err(|_| anyhow!("hysteria handshake timeout"))?
        .map_err(|e| anyhow!("hysteria handshake: {e}"))?;

        // 第一条 bidi 流：控制流 ClientHello / ServerHello
        let (mut ctrl_send, mut ctrl_recv) = match open_bi_timed(&conn).await {
            Ok(pair) => pair,
            Err(f) => return Err(fresh_open_fail(&conn, f)),
        };
        let hello = ClientHello {
            version: HY1_PROTOCOL_VERSION,
            send_bps: self.up_bps,
            recv_bps: self.down_bps,
            auth: self.auth.clone(),
        }
        .encode()?;
        if let Err(e) = write_all_timed(&mut ctrl_send, &hello, "hysteria ClientHello").await {
            conn.close(0u32.into(), b"ClientHello write failed");
            return Err(e);
        }
        let resp = match tokio::time::timeout(
            QUIC_STREAM_IO_TIMEOUT,
            ServerHello::read_from(&mut ctrl_recv),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let reason = conn.close_reason();
                conn.close(0u32.into(), b"ServerHello read failed");
                bail!("hysteria ServerHello read: {e} (close: {reason:?})");
            }
            Err(_) => {
                conn.close(0u32.into(), b"ServerHello timeout");
                bail!("hysteria ServerHello timeout");
            }
        };
        if !resp.ok {
            conn.close(0u32.into(), b"auth rejected");
            bail!("hysteria server rejected handshake: {}", resp.msg);
        }
        if resp.send_bps == 0 || resp.recv_bps == 0 {
            conn.close(0u32.into(), b"invalid server speed");
            bail!(
                "hysteria server returned zero speed (send_bps={}, recv_bps={})",
                resp.send_bps,
                resp.recv_bps
            );
        }

        // 协商后客户端发送速率 = 服务端 RecvBPS * 8（按 MinSpeedBPS 下限 clamp）
        if let Some(cc) = &self.cc {
            cc.set(resp.recv_bps.max(HY1_MIN_SPEED_BPS).saturating_mul(8));
        }
        spawn_hy2_cc_stats_sampler(
            "hy1-client",
            Arc::from(self.tag.as_str()),
            &conn,
            self.cc.clone(),
        );

        // 本连接专属 UDP datagram 分发循环（带分片重组）
        let udp_routes: UdpRoutes<u32> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        {
            let conn2 = conn.clone();
            let routes = udp_routes.clone();
            tokio::spawn(async move {
                let mut defrag = Hy1Defragmenter::new();
                while let Ok(dgram) = conn2.read_datagram().await {
                    if let Some(msg) = Hy1UdpMessage::decode(&dgram) {
                        if let Some((sid, src, payload)) = defrag.feed(msg) {
                            udp_route_dispatch(&routes, &sid, src, payload);
                        }
                    }
                }
                routes.lock().unwrap_or_else(|e| e.into_inner()).clear();
            });
        }

        let state = Arc::new(Hy1ConnState {
            conn,
            _ctrl_send: ctrl_send,
            _ctrl_recv: ctrl_recv,
            udp_routes,
        });
        *self.conn.lock().await = Some(state.clone());
        Ok(state)
    }
}

#[async_trait]
impl Outbound for Hy1Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "hysteria"
    }

    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        if self.network == Hy1Network::UdpOnly {
            bail!(
                "hysteria outbound '{}': tcp disabled by network='udp'",
                self.tag
            );
        }
        let state = self.connection().await?;
        let conn = &state.conn;
        let (mut send, mut recv) = match open_bi_timed(conn).await {
            Ok(pair) => pair,
            Err(f) => return Err(shared_open_fail(&self.conn, conn, f).await),
        };
        let req = ClientRequest {
            udp: false,
            host: dest.host(),
            port: dest.port(),
        }
        .encode()?;
        if let Err(e) = write_all_timed(&mut send, &req, "hysteria tcp request").await {
            evict_if_dead(&self.conn, conn).await;
            return Err(e);
        }
        // 精确 read_exact 读响应头，不消费同包到达的首包数据；单流失败不关闭共享连接
        let resp = match tokio::time::timeout(
            QUIC_STREAM_IO_TIMEOUT,
            ServerResponse::read_from(&mut recv),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                evict_if_dead(&self.conn, conn).await;
                bail!("hysteria tcp response read: {e}");
            }
            Err(_) => {
                evict_if_dead(&self.conn, conn).await;
                bail!("hysteria tcp response timeout");
            }
        };
        if !resp.ok {
            let _ = send.finish();
            bail!("hysteria tcp rejected: {}", resp.msg);
        }
        Ok(Box::pin(Hy1TcpStream {
            _state: state,
            send,
            recv,
        }))
    }

    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if self.network == Hy1Network::TcpOnly {
            bail!(
                "hysteria outbound '{}': udp disabled by network='tcp'",
                self.tag
            );
        }
        let state = self.connection().await?;
        let conn = &state.conn;
        let (mut send, mut recv) = match open_bi_timed(conn).await {
            Ok(pair) => pair,
            Err(f) => return Err(shared_open_fail(&self.conn, conn, f).await),
        };
        // 官方 Hysteria v1 UDP 请求 Host 为空、Port 为 0（实际目标在每条 UDPMessage 中）
        let req = ClientRequest {
            udp: true,
            host: String::new(),
            port: 0,
        }
        .encode()?;
        if let Err(e) = write_all_timed(&mut send, &req, "hysteria udp request").await {
            evict_if_dead(&self.conn, conn).await;
            return Err(e);
        }
        let resp = match tokio::time::timeout(
            QUIC_STREAM_IO_TIMEOUT,
            ServerResponse::read_from(&mut recv),
        )
        .await
        {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                evict_if_dead(&self.conn, conn).await;
                bail!("hysteria udp response read: {e}");
            }
            Err(_) => {
                evict_if_dead(&self.conn, conn).await;
                bail!("hysteria udp response timeout");
            }
        };
        if !resp.ok {
            let _ = send.finish();
            bail!("hysteria udp rejected: {}", resp.msg);
        }
        let sid = resp.udp_session_id;
        let rx = match udp_route_register(&state.udp_routes, sid) {
            Ok(rx) => rx,
            Err(e) => {
                let _ = send.finish();
                return Err(e);
            }
        };
        let alive = Arc::new(AtomicBool::new(true));
        // 监听服务端关闭 UDP 数据流：流 EOF/错误即注销路由并标记会话终止
        let watch_routes = state.udp_routes.clone();
        let watch_alive = alive.clone();
        let ctrl_watch = crate::transport::AbortOnDrop(tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok(Some(_)) = recv.read(&mut buf).await {}
            watch_alive.store(false, Ordering::Relaxed);
            udp_route_unregister(&watch_routes, &sid);
        }));

        Ok(Box::new(Hy1UdpSession {
            state,
            session_id: sid,
            next_msg_id: AtomicU16::new(1),
            alive,
            rx: Mutex::new(rx),
            ctrl_send: std::sync::Mutex::new(Some(send)),
            _ctrl_watch: ctrl_watch,
        }))
    }
}

/// 构建 Hysteria v1 出站（`type == "hysteria"`）。
pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    if !v.is_object() {
        return Err(anyhow!("outbound must be an object, got {v}"));
    }
    if core::s_strict(v, "type", "outbound")?.unwrap_or("") != "hysteria" {
        return Ok(None);
    }
    let tag = core::s_strict(v, "tag", "outbound")?
        .unwrap_or("")
        .to_string();
    let ctx = if tag.is_empty() {
        "outbound (hysteria)".to_string()
    } else {
        format!("outbound '{tag}' (hysteria)")
    };
    crate::validate::validate_outbound_schema_for_kind("hysteria", v, &ctx)?;

    let server = core::server_addr(v)?;
    if server.port() == 0 {
        bail!("{ctx}: server_port must be in 1..=65535, got 0");
    }
    let sni = tls_str(v, "server_name", &ctx)?
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| server.host());
    let up_bps = parse_bandwidth_pair(v, "up", "up_mbps", &ctx)?;
    let down_bps = parse_bandwidth_pair(v, "down", "down_mbps", &ctx)?;
    let auth = parse_auth_bytes(v, &ctx)?;
    let obfs = parse_obfs(v, &ctx)?;
    let network = parse_network(v, &ctx)?;
    let (client_cfg, cc) = client_config(v, HY1_DEFAULT_ALPN, &ctx)?;

    Ok(Some(Arc::new(Hy1Outbound {
        tag,
        server,
        sni,
        auth,
        up_bps,
        down_bps,
        network,
        obfs,
        client_cfg,
        cc,
        conn: Arc::new(Mutex::new(None)),
        connecting: Mutex::new(()),
    })))
}

// ---------- Inbound 实现 ----------

struct Hy1ServerConfig {
    up_bps: u64,
    down_bps: u64,
    users: Arc<Vec<Vec<u8>>>,
}

struct Hy1ServerUdpEntry {
    activity: crate::relay::UdpActivity,
    send_tx: mpsc::Sender<(Addr, Vec<u8>, crate::relay::QueuedUdpBytes)>,
    /// 首个 datagram 到达时取出并启动上游 dial + 发送/回包任务（兼容官方空 Host UDP 请求）。
    pending_rx: Option<mpsc::Receiver<(Addr, Vec<u8>, crate::relay::QueuedUdpBytes)>>,
    queued: Arc<AtomicUsize>,
    close_notify: Arc<Notify>,
    _send_task: Option<crate::transport::AbortOnDrop>,
    _reply_task: Option<crate::transport::AbortOnDrop>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

type Hy1ServerUdpMap = Arc<Mutex<HashMap<u32, Hy1ServerUdpEntry>>>;

fn allocate_udp_session_id(next: &AtomicU32, map: &HashMap<u32, Hy1ServerUdpEntry>) -> Option<u32> {
    for _ in 0..4096 {
        let id = next.fetch_add(1, Ordering::Relaxed);
        if id != 0 && !map.contains_key(&id) {
            return Some(id);
        }
    }
    None
}

async fn hy1_serve_conn(
    tag: Arc<str>,
    conn: quinn::Connection,
    srv: Arc<Hy1ServerConfig>,
    tcp_dial: TcpDialer,
    udp_dial: UdpDialer,
    pending: Option<tokio::sync::OwnedSemaphorePermit>,
    cc: Arc<Hy2CcState>,
) {
    let authed = Arc::new(AtomicBool::new(false));
    let activity = ConnActivity::new();
    spawn_auth_deadline(&conn, &authed, None, pending);
    spawn_conn_watchdog(tag.clone(), &conn, &authed, None, &activity);

    // 1. 第一条 bidi 流 = 控制流（ClientHello / ServerHello）
    let (mut ctrl_send, mut ctrl_recv) =
        match tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, conn.accept_bi()).await {
            Ok(Ok(pair)) => pair,
            _ => {
                conn.close(0u32.into(), b"missing control stream");
                return;
            }
        };
    let hello = match tokio::time::timeout(
        QUIC_STREAM_IO_TIMEOUT,
        ClientHello::read_from(&mut ctrl_recv),
    )
    .await
    {
        Ok(Ok(h)) => h,
        _ => {
            conn.close(0u32.into(), b"invalid ClientHello");
            return;
        }
    };

    if hello.version != HY1_PROTOCOL_VERSION {
        if let Ok(resp) = (ServerHello {
            ok: false,
            send_bps: 0,
            recv_bps: 0,
            msg: format!("unsupported protocol version {}", hello.version),
        })
        .encode()
        {
            let _ = write_all_timed(&mut ctrl_send, &resp, "hysteria ServerHello err").await;
            let _ = ctrl_send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(200), ctrl_send.stopped()).await;
        }
        conn.close(0u32.into(), b"unsupported version");
        return;
    }

    if hello.send_bps == 0 || hello.recv_bps == 0 {
        if let Ok(resp) = (ServerHello {
            ok: false,
            send_bps: 0,
            recv_bps: 0,
            msg: "invalid speed: send_bps and recv_bps must be > 0".to_string(),
        })
        .encode()
        {
            let _ = write_all_timed(&mut ctrl_send, &resp, "hysteria ServerHello speed err").await;
            let _ = ctrl_send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(200), ctrl_send.stopped()).await;
        }
        conn.close(0u32.into(), b"invalid speed");
        return;
    }

    if !auth_matches_any(&hello.auth, &srv.users) {
        if let Ok(resp) = (ServerHello {
            ok: false,
            send_bps: 0,
            recv_bps: 0,
            msg: "authentication failed".to_string(),
        })
        .encode()
        {
            let _ = write_all_timed(&mut ctrl_send, &resp, "hysteria ServerHello auth err").await;
            let _ = ctrl_send.finish();
            let _ = tokio::time::timeout(Duration::from_millis(200), ctrl_send.stopped()).await;
        }
        conn.close(0u32.into(), b"authentication failed");
        return;
    }

    // 带宽协商：双方速率已在上方严格校验 > 0（对齐 sing-quic/hysteria.ReadClientHello）
    let negotiated_send_bps = srv.up_bps.min(hello.recv_bps);
    let negotiated_recv_bps = srv.down_bps.min(hello.send_bps);
    cc.set(negotiated_send_bps.max(HY1_MIN_SPEED_BPS).saturating_mul(8));
    authed.store(true, Ordering::Relaxed);
    activity.touch();
    spawn_hy2_cc_stats_sampler("hy1-server", tag.clone(), &conn, Some(cc.clone()));

    let ok_hello = match (ServerHello {
        ok: true,
        send_bps: negotiated_send_bps,
        recv_bps: negotiated_recv_bps,
        msg: String::new(),
    })
    .encode()
    {
        Ok(b) => b,
        Err(_) => {
            conn.close(0u32.into(), b"ServerHello encode error");
            return;
        }
    };
    if write_all_timed(&mut ctrl_send, &ok_hello, "hysteria ServerHello")
        .await
        .is_err()
    {
        conn.close(0u32.into(), b"ServerHello write error");
        return;
    }

    // 保持控制流在连接存活期内打开
    {
        let conn_keep = conn.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            tokio::select! {
                _ = conn_keep.closed() => {}
                _ = async {
                    while let Ok(Some(_)) = ctrl_recv.read(&mut buf).await {}
                } => {}
            }
            drop(ctrl_send);
        });
    }

    // 2. UDP datagram 接收分发循环（带分片重组，按 session_id 路由）
    let udp_sessions: Hy1ServerUdpMap = Arc::new(Mutex::new(HashMap::new()));
    let next_udp_sid = Arc::new(AtomicU32::new(1));
    let next_udp_msg_id = Arc::new(AtomicU16::new(1));
    {
        let conn_dg = conn.clone();
        let udp_sessions = udp_sessions.clone();
        let udp_dial = udp_dial.clone();
        let activity = activity.clone();
        let next_msg_id = next_udp_msg_id.clone();
        tokio::spawn(async move {
            let mut defrag = Hy1Defragmenter::new();
            while let Ok(dgram) = conn_dg.read_datagram().await {
                let Some(msg) = Hy1UdpMessage::decode(&dgram) else {
                    continue;
                };
                let Some((sid, dest, payload)) = defrag.feed(msg) else {
                    continue;
                };
                activity.touch();
                let start_dial = {
                    let mut map = udp_sessions.lock().await;
                    let Some(entry) = map.get_mut(&sid) else {
                        continue;
                    };
                    entry.activity.touch();
                    if let Some(charge) =
                        crate::relay::try_charge_udp_queued(&entry.queued, payload.len())
                    {
                        let _ = entry.send_tx.try_send((dest.clone(), payload, charge));
                    }
                    entry
                        .pending_rx
                        .take()
                        .map(|rx| (rx, entry.activity.clone(), entry.close_notify.clone()))
                };
                if let Some((mut send_rx, sess_activity, close_notify)) = start_dial {
                    let sessions_clone = udp_sessions.clone();
                    let dial = udp_dial.clone();
                    let reply_conn = conn_dg.clone();
                    let reply_conn_activity = activity.clone();
                    let reply_msg_id = next_msg_id.clone();
                    tokio::spawn(async move {
                        let sess: Arc<dyn UdpSession> = match dial(dest).await {
                            Ok(s) => Arc::from(s),
                            Err(_) => {
                                close_notify.notify_one();
                                return;
                            }
                        };
                        let send_sess = sess.clone();
                        let send_close = close_notify.clone();
                        let send_task = crate::transport::AbortOnDrop(tokio::spawn(async move {
                            while let Some((d, data, _charge)) = send_rx.recv().await {
                                let res = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    send_sess.send(&d, &data),
                                )
                                .await;
                                if !matches!(res, Ok(Ok(()))) {
                                    send_close.notify_one();
                                    break;
                                }
                            }
                        }));
                        let reply_sess = sess.clone();
                        let reply_close = close_notify.clone();
                        let reply_sess_act = sess_activity.clone();
                        let reply_task = crate::transport::AbortOnDrop(tokio::spawn(async move {
                            while let Ok((src, data)) = reply_sess.recv().await {
                                reply_sess_act.touch();
                                reply_conn_activity.touch();
                                let max_dgram = reply_conn.max_datagram_size().unwrap_or(1200);
                                let Ok(pkts) = fragment_udp_packets(
                                    sid,
                                    &src,
                                    &data,
                                    max_dgram,
                                    &reply_msg_id,
                                ) else {
                                    continue;
                                };
                                let mut failed = false;
                                for pkt in pkts {
                                    if reply_conn.send_datagram(bytes::Bytes::from(pkt)).is_err() {
                                        failed = true;
                                        break;
                                    }
                                }
                                if failed {
                                    break;
                                }
                            }
                            reply_close.notify_one();
                        }));

                        let mut map = sessions_clone.lock().await;
                        if let Some(entry) = map.get_mut(&sid) {
                            if entry.activity.ptr_eq(&sess_activity) {
                                entry._send_task = Some(send_task);
                                entry._reply_task = Some(reply_task);
                            }
                        }
                    });
                }
            }
            // 连接断开，清理所有 UDP 会话并通知其控制流退出
            let mut map = udp_sessions.lock().await;
            for (_, entry) in map.drain() {
                entry.close_notify.notify_one();
            }
        });
    }

    // 3. 数据流循环：处理 TCP 与 UDP 请求
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        activity.touch();
        let tcp_dial = tcp_dial.clone();
        let activity = activity.clone();
        let udp_sessions = udp_sessions.clone();
        let next_udp_sid = next_udp_sid.clone();
        tokio::spawn(async move {
            let req = match tokio::time::timeout(
                QUIC_STREAM_IO_TIMEOUT,
                ClientRequest::read_from(&mut recv),
            )
            .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    if let Ok(resp) = (ServerResponse {
                        ok: false,
                        udp_session_id: 0,
                        msg: e.to_string(),
                    })
                    .encode()
                    {
                        let _ = write_all_timed(&mut send, &resp, "hysteria req err").await;
                        let _ = send.finish();
                    }
                    return;
                }
                Err(_) => {
                    let _ = send.finish();
                    return;
                }
            };

            if !req.udp {
                // TCP 数据流
                if req.host.is_empty() || req.port == 0 {
                    if let Ok(resp) = (ServerResponse {
                        ok: false,
                        udp_session_id: 0,
                        msg: "invalid tcp destination".to_string(),
                    })
                    .encode()
                    {
                        let _ = write_all_timed(&mut send, &resp, "hysteria tcp err").await;
                        let _ = send.finish();
                    }
                    return;
                }
                let dest = req.to_addr();
                match tcp_dial(dest).await {
                    Ok(upstream) => {
                        let Ok(ok_resp) = (ServerResponse {
                            ok: true,
                            udp_session_id: 0,
                            msg: String::new(),
                        })
                        .encode() else {
                            return;
                        };
                        if write_all_timed(&mut send, &ok_resp, "hysteria tcp ok")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        activity.stream_started();
                        relay_bidi(send, recv, upstream).await;
                        activity.stream_ended();
                    }
                    Err(e) => {
                        if let Ok(resp) = (ServerResponse {
                            ok: false,
                            udp_session_id: 0,
                            msg: e.to_string(),
                        })
                        .encode()
                        {
                            let _ =
                                write_all_timed(&mut send, &resp, "hysteria tcp dial err").await;
                            let _ = send.finish();
                        }
                    }
                }
            } else {
                // UDP 会话流：分配唯一 session_id，流打开 = 会话存活，流关闭 = 会话终止
                let Some(permit) = crate::relay::try_acquire_udp_session() else {
                    if let Ok(resp) = (ServerResponse {
                        ok: false,
                        udp_session_id: 0,
                        msg: "udp session quota exceeded".to_string(),
                    })
                    .encode()
                    {
                        let _ = write_all_timed(&mut send, &resp, "hysteria udp quota").await;
                        let _ = send.finish();
                    }
                    return;
                };
                let sess_activity = crate::relay::UdpActivity::new();
                let close_notify = Arc::new(Notify::new());
                let (send_tx, send_rx) = mpsc::channel(crate::relay::UDP_SEND_QUEUE_CAP);
                let sid = {
                    let mut map = udp_sessions.lock().await;
                    if map.len() >= QUIC_MAX_UDP_SESSIONS {
                        drop(map);
                        if let Ok(resp) = (ServerResponse {
                            ok: false,
                            udp_session_id: 0,
                            msg: "max udp sessions per connection exceeded".to_string(),
                        })
                        .encode()
                        {
                            let _ = write_all_timed(&mut send, &resp, "hysteria udp cap").await;
                            let _ = send.finish();
                        }
                        return;
                    }
                    let Some(id) = allocate_udp_session_id(&next_udp_sid, &map) else {
                        drop(map);
                        if let Ok(resp) = (ServerResponse {
                            ok: false,
                            udp_session_id: 0,
                            msg: "udp session id space exhausted".to_string(),
                        })
                        .encode()
                        {
                            let _ = write_all_timed(&mut send, &resp, "hysteria udp id").await;
                            let _ = send.finish();
                        }
                        return;
                    };
                    map.insert(
                        id,
                        Hy1ServerUdpEntry {
                            activity: sess_activity.clone(),
                            send_tx,
                            pending_rx: Some(send_rx),
                            queued: Arc::new(AtomicUsize::new(0)),
                            close_notify: close_notify.clone(),
                            _send_task: None,
                            _reply_task: None,
                            _permit: permit,
                        },
                    );
                    id
                };

                let Ok(ok_resp) = (ServerResponse {
                    ok: true,
                    udp_session_id: sid,
                    msg: String::new(),
                })
                .encode() else {
                    udp_sessions.lock().await.remove(&sid);
                    return;
                };
                if write_all_timed(&mut send, &ok_resp, "hysteria udp ok")
                    .await
                    .is_err()
                {
                    udp_sessions.lock().await.remove(&sid);
                    return;
                }

                // 保持 UDP 控制流打开直到对端关闭、上游失败或会话空闲超时
                activity.stream_started();
                let mut buf = [0u8; 64];
                let mut tick = tokio::time::interval(QUIC_UDP_REAP_TICK);
                tick.tick().await;
                loop {
                    tokio::select! {
                        res = recv.read(&mut buf) => {
                            match res {
                                Ok(Some(_)) => {}
                                Ok(None) | Err(_) => break,
                            }
                        }
                        _ = close_notify.notified() => break,
                        _ = tick.tick() => {
                            if sess_activity.idle_for() >= QUIC_UDP_IDLE {
                                break;
                            }
                        }
                    }
                }
                {
                    let mut map = udp_sessions.lock().await;
                    if map
                        .get(&sid)
                        .map(|e| e.activity.ptr_eq(&sess_activity))
                        .unwrap_or(false)
                    {
                        map.remove(&sid);
                    }
                }
                let _ = send.finish();
                activity.stream_ended();
            }
        });
    }

    log_server_conn_closed(
        "hysteria",
        &tag,
        &conn,
        authed.load(Ordering::Relaxed),
        &activity,
    );
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        trim_allocator();
    });
}

/// 启动 Hysteria v1 入站（`type == "hysteria"`）。
pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("hysteria inbound must be an object, got {v}"));
    }
    let tag = core::s_strict(&v, "tag", "hysteria inbound")?
        .unwrap_or("")
        .to_string();
    let ctx = if tag.is_empty() {
        "inbound (hysteria)".to_string()
    } else {
        format!("inbound '{tag}' (hysteria)")
    };
    crate::validate::validate_inbound_schema_for_kind("hysteria", &v, &ctx)?;

    let up_bps = parse_bandwidth_pair(&v, "up", "up_mbps", &ctx)?;
    let down_bps = parse_bandwidth_pair(&v, "down", "down_mbps", &ctx)?;
    let users = Arc::new(parse_inbound_users(&v, &ctx)?);
    let obfs = parse_obfs(&v, &ctx)?;

    let base_server_cfg = server_config(&v, HY1_DEFAULT_ALPN, &ctx)?;
    let endpoint = make_endpoint(listen_addr(&v, &ctx)?, Some(base_server_cfg.clone()), obfs)?;
    let srv = Arc::new(Hy1ServerConfig {
        up_bps,
        down_bps,
        users,
    });
    let inbound_cfg = v.clone();
    let inbound_tag: Arc<str> = Arc::from(tag.as_str());
    let (tcp_dial, udp_dial) = router_dialers(router, tag);

    while let Some(incoming) = endpoint.accept().await {
        let Some(pending) = crate::relay::try_acquire_pending() else {
            incoming.refuse();
            continue;
        };
        let Some(conn_permit) = crate::relay::try_acquire_quic_connection() else {
            incoming.refuse();
            continue;
        };
        let inbound_tag = inbound_tag.clone();
        let srv = srv.clone();
        let tcp_dial = tcp_dial.clone();
        let udp_dial = udp_dial.clone();
        let cc = Hy2CcState::new(0); // 认证成功前走 BBR
        let mut per_conn_cfg = base_server_cfg.clone();
        if let Ok((tc, _)) = transport_config_for(&inbound_cfg, true, Some(cc.clone())) {
            per_conn_cfg.transport_config(Arc::new(tc));
        }
        tokio::spawn(async move {
            let _conn_permit = conn_permit;
            if let Ok(connecting) = incoming.accept_with(Arc::new(per_conn_cfg)) {
                if let Ok(conn) = connecting.await {
                    hy1_serve_conn(
                        inbound_tag,
                        conn,
                        srv,
                        tcp_dial,
                        udp_dial,
                        Some(pending),
                        cc,
                    )
                    .await;
                }
            }
        });
    }
    Ok(())
}

// ---------- 单元与 Loopback 集成测试 ----------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Registry;
    use crate::quic_proto::{bind_reuse_udp, xplus_xform};
    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn hy1_bandwidth_str_all_units_and_errors() {
        assert_eq!(parse_bandwidth_str("8 bps").unwrap(), 1);
        assert_eq!(parse_bandwidth_str("1000 bps").unwrap(), 125);
        assert_eq!(parse_bandwidth_str("1 Bps").unwrap(), 1);
        assert_eq!(parse_bandwidth_str("100 Bps").unwrap(), 100);
        assert_eq!(parse_bandwidth_str("1 Kbps").unwrap(), 125);
        assert_eq!(parse_bandwidth_str("1 KBps").unwrap(), 1_000);
        assert_eq!(parse_bandwidth_str("10 Mbps").unwrap(), 1_250_000);
        assert_eq!(parse_bandwidth_str("10Mbps").unwrap(), 1_250_000);
        assert_eq!(parse_bandwidth_str("10 MBps").unwrap(), 10_000_000);
        assert_eq!(parse_bandwidth_str("1 Gbps").unwrap(), 125_000_000);
        assert_eq!(parse_bandwidth_str("1 GBps").unwrap(), 1_000_000_000);
        assert_eq!(parse_bandwidth_str("1 Tbps").unwrap(), 125_000_000_000);
        assert_eq!(parse_bandwidth_str("1 TBps").unwrap(), 1_000_000_000_000);

        // 坏单位、大小写错误、0、小于 1 B/s、小数、负数、溢出
        for bad in [
            "",
            "100",
            "0 Mbps",
            "7 bps",
            "-10 Mbps",
            "1.5 Mbps",
            "10 mbps",
            "10 MBPS",
            "10 kbps",
            "10 MiBps",
            "10 Mbps extra",
            "99999999 TBps",
            "99999999999999999999999 Bps",
        ] {
            assert!(
                parse_bandwidth_str(bad).is_err(),
                "expected error for bandwidth '{bad}'"
            );
        }

        // 字符串优先于 up_mbps
        let both = json!({"up": "2 MBps", "up_mbps": 100});
        assert_eq!(
            parse_bandwidth_pair(&both, "up", "up_mbps", "test").unwrap(),
            2_000_000
        );
        // 仅 up_mbps
        let mbps_only = json!({"up_mbps": 10});
        assert_eq!(
            parse_bandwidth_pair(&mbps_only, "up", "up_mbps", "test").unwrap(),
            1_250_000
        );
        // 溢出 up_mbps
        let ovf = json!({"up_mbps": u64::MAX});
        assert!(parse_bandwidth_pair(&ovf, "up", "up_mbps", "test").is_err());
        // 0 或缺失均报错
        assert!(parse_bandwidth_pair(&json!({"up_mbps": 0}), "up", "up_mbps", "t").is_err());
        assert!(parse_bandwidth_pair(&json!({}), "up", "up_mbps", "t").is_err());
    }

    #[test]
    fn hy1_auth_priority_and_bad_base64() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(b"raw-bytes-\x00\xff");
        // auth 非空优先于 auth_str
        let v = json!({"auth": b64, "auth_str": "ignored"});
        assert_eq!(parse_auth_bytes(&v, "t").unwrap(), b"raw-bytes-\x00\xff");

        // auth 缺失或空字符串 -> 用 auth_str
        assert_eq!(
            parse_auth_bytes(&json!({"auth": "", "auth_str": "plain-pw"}), "t").unwrap(),
            b"plain-pw"
        );
        assert_eq!(
            parse_auth_bytes(&json!({"auth_str": "plain-pw"}), "t").unwrap(),
            b"plain-pw"
        );

        // 都空 -> 空字节
        assert_eq!(parse_auth_bytes(&json!({}), "t").unwrap(), b"");

        // 坏 base64 loud-fail
        assert!(parse_auth_bytes(&json!({"auth": "!!!not-base64!!!"}), "t").is_err());

        // 常量时间匹配 & 空 users 允许任意 auth
        assert!(auth_matches_any(b"anything", &[]));
        let users = vec![b"alpha".to_vec(), b"beta".to_vec()];
        assert!(auth_matches_any(b"alpha", &users));
        assert!(auth_matches_any(b"beta", &users));
        assert!(!auth_matches_any(b"alph", &users));
        assert!(!auth_matches_any(b"gamma", &users));
    }

    #[tokio::test]
    async fn hy1_wire_codec_roundtrips() {
        let ch = ClientHello {
            version: HY1_PROTOCOL_VERSION,
            send_bps: 12_500_000,
            recv_bps: 62_500_000,
            auth: b"secret-token".to_vec(),
        };
        let enc = ch.encode().unwrap();
        let mut cur = io::Cursor::new(enc);
        assert_eq!(ClientHello::read_from(&mut cur).await.unwrap(), ch);

        let sh = ServerHello {
            ok: true,
            send_bps: 50_000_000,
            recv_bps: 12_500_000,
            msg: "welcome".into(),
        };
        let mut cur = io::Cursor::new(sh.encode().unwrap());
        assert_eq!(ServerHello::read_from(&mut cur).await.unwrap(), sh);

        let req_tcp = ClientRequest {
            udp: false,
            host: "example.com".into(),
            port: 443,
        };
        let mut cur = io::Cursor::new(req_tcp.encode().unwrap());
        assert_eq!(ClientRequest::read_from(&mut cur).await.unwrap(), req_tcp);

        let req_udp = ClientRequest {
            udp: true,
            host: String::new(),
            port: 0,
        };
        let mut cur = io::Cursor::new(req_udp.encode().unwrap());
        assert_eq!(ClientRequest::read_from(&mut cur).await.unwrap(), req_udp);

        // 验证 ServerResponse::read_from 精确读取，不吞掉紧随其后的首包数据
        let sr = ServerResponse {
            ok: true,
            udp_session_id: 42,
            msg: "ok".into(),
        };
        let mut wire = sr.encode().unwrap();
        wire.extend_from_slice(b"FIRST-PACKET-DATA");
        let mut cur = io::Cursor::new(wire);
        assert_eq!(ServerResponse::read_from(&mut cur).await.unwrap(), sr);
        let mut rest = Vec::new();
        cur.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"FIRST-PACKET-DATA");

        // UDPMessage 往返（域名 & IPv6）
        for addr in [
            Addr::Domain("dns.google".into(), 53),
            Addr::Socket("127.0.0.1:5353".parse().unwrap()),
            Addr::Socket("[::1]:5353".parse().unwrap()),
        ] {
            let msg = Hy1UdpMessage {
                session_id: 7,
                addr,
                msg_id: 99,
                frag_id: 0,
                frag_count: 1,
                data: b"hello udp".to_vec(),
            };
            let enc = msg.encode().unwrap();
            assert_eq!(Hy1UdpMessage::decode(&enc).unwrap(), msg);
        }

        // 畸形短包 / 非法 frag_count=0 / 超长 host_len 安全返回 None
        assert!(Hy1UdpMessage::decode(&[0u8; 10]).is_none());
        let mut bad = Hy1UdpMessage {
            session_id: 1,
            addr: Addr::Socket("127.0.0.1:53".parse().unwrap()),
            msg_id: 1,
            frag_id: 0,
            frag_count: 1,
            data: b"x".to_vec(),
        }
        .encode()
        .unwrap();
        // 将 frag_count (倒数第4字节 = 6+host_len+5) 改成 0
        let host_len = u16::from_be_bytes([bad[4], bad[5]]) as usize;
        bad[6 + host_len + 5] = 0;
        assert!(Hy1UdpMessage::decode(&bad).is_none());
    }

    #[test]
    fn hy1_xplus_obfs_roundtrip() {
        let key = b"my-xplus-obfs-key";
        let salt = [0x11u8; 16];
        let plain: Vec<u8> = (0..100).map(|i| (i * 7 + 3) as u8).collect();
        let mut buf = plain.clone();
        xplus_xform(key, &salt, &mut buf);
        assert_ne!(buf, plain);
        // 用同样 key+salt 再次 XOR 还原
        xplus_xform(key, &salt, &mut buf);
        assert_eq!(buf, plain);
        // 错 key 无法还原
        let mut wrong = plain.clone();
        xplus_xform(key, &salt, &mut wrong);
        xplus_xform(b"wrong-key", &salt, &mut wrong);
        assert_ne!(wrong, plain);
    }

    #[test]
    fn hy1_udp_fragment_and_reassembly() {
        let addr = Addr::Socket("127.0.0.1:9999".parse().unwrap());
        let payload: Vec<u8> = (0..3500).map(|i| (i % 251) as u8).collect();
        let next_id = AtomicU16::new(1);
        // 强制 max_dgram=600 产生多片
        let pkts = fragment_udp_packets(11, &addr, &payload, 600, &next_id).unwrap();
        assert!(
            pkts.len() >= 6,
            "expected >=6 fragments, got {}",
            pkts.len()
        );

        // 乱序到达重组成功
        let mut defrag = Hy1Defragmenter::new();
        let mut decoded: Vec<Hy1UdpMessage> = pkts
            .iter()
            .map(|p| Hy1UdpMessage::decode(p).unwrap())
            .collect();
        decoded.reverse();
        let mut result = None;
        for msg in decoded {
            if let Some(done) = defrag.feed(msg) {
                assert!(result.is_none());
                result = Some(done);
            }
        }
        let (sid, got_addr, got_data) = result.expect("reassembled packet");
        assert_eq!(sid, 11);
        assert_eq!(got_addr, addr);
        assert_eq!(got_data, payload);
        assert_eq!(defrag.len(), 0);

        // 丢片不交付，且超时后自动清理
        let pkts2 = fragment_udp_packets(12, &addr, &payload, 600, &next_id).unwrap();
        let t0 = Instant::now();
        let mut defrag2 = Hy1Defragmenter::with_limits(4, Duration::from_secs(5));
        for p in &pkts2[..pkts2.len() - 1] {
            let msg = Hy1UdpMessage::decode(p).unwrap();
            assert!(defrag2.feed_at(msg, t0).is_none());
        }
        assert_eq!(defrag2.len(), 1);
        defrag2.prune_expired(t0 + Duration::from_secs(6));
        assert_eq!(defrag2.len(), 0);
    }

    #[test]
    fn hy1_validate_loud_fail_and_valid_check() {
        let valid_cfg = json!({
            "inbounds": [{
                "type": "hysteria",
                "tag": "hy1-in",
                "listen": "127.0.0.1",
                "listen_port": 4433,
                "up": "100 Mbps",
                "down": "100 Mbps",
                "obfs": "xplus-pw",
                "users": [{"name": "u1", "auth_str": "secret"}],
                "recv_window_conn": 15728640,
                "recv_window_client": 67108864,
                "max_conn_client": 512,
                "disable_mtu_discovery": true,
                "tls": {"enabled": true}
            }],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "hysteria",
                    "tag": "hy1-out",
                    "server": "127.0.0.1",
                    "server_port": 4433,
                    "up_mbps": 50,
                    "down_mbps": 100,
                    "obfs": "xplus-pw",
                    "auth_str": "secret",
                    "network": "tcp",
                    "recv_window_conn": 0,
                    "recv_window": 0,
                    "disable_mtu_discovery": false,
                    "tls": {"enabled": true, "insecure": true}
                }
            ]
        });
        assert!(crate::validate::validate_config(&valid_cfg).is_ok());
        assert!(crate::engine::check(&valid_cfg).is_ok());

        // 1. 缺带宽
        let no_bw = json!({
            "outbounds": [{
                "type": "hysteria", "tag": "h",
                "server": "127.0.0.1", "server_port": 443,
                "tls": {"enabled": true}
            }]
        });
        assert!(crate::validate::validate_config(&no_bw).is_err());

        // 2. server_ports / hop_interval 未实现 -> loud-fail
        let port_hop = json!({
            "outbounds": [{
                "type": "hysteria", "tag": "h",
                "server": "127.0.0.1", "server_port": 443,
                "server_ports": ["20000:30000"],
                "up_mbps": 10, "down_mbps": 10,
                "tls": {"enabled": true}
            }]
        });
        assert!(crate::validate::validate_config(&port_hop).is_err());
        let hop_iv = json!({
            "outbounds": [{
                "type": "hysteria", "tag": "h",
                "server": "127.0.0.1", "server_port": 443,
                "hop_interval": "30s",
                "up_mbps": 10, "down_mbps": 10,
                "tls": {"enabled": true}
            }]
        });
        assert!(crate::validate::validate_config(&hop_iv).is_err());

        // 3. 坏 network（未知字符串 / 数组形式）
        for bad_net in [json!("icmp"), json!(["tcp", "udp"])] {
            let cfg = json!({
                "outbounds": [{
                    "type": "hysteria", "tag": "h",
                    "server": "127.0.0.1", "server_port": 443,
                    "up_mbps": 10, "down_mbps": 10,
                    "network": bad_net,
                    "tls": {"enabled": true}
                }]
            });
            assert!(crate::validate::validate_config(&cfg).is_err());
        }

        // 4. 缺 tls 或 tls.enabled == false（出站与入站均 loud-fail）
        for tls_val in [None, Some(json!({"enabled": false})), Some(json!({}))] {
            let mut ob = json!({
                "type": "hysteria", "tag": "h",
                "server": "127.0.0.1", "server_port": 443,
                "up_mbps": 10, "down_mbps": 10
            });
            if let Some(t) = tls_val.clone() {
                ob["tls"] = t;
            }
            assert!(crate::validate::validate_config(&json!({"outbounds": [ob]})).is_err());

            let mut ib = json!({
                "type": "hysteria", "tag": "hi",
                "listen": "127.0.0.1", "listen_port": 4433,
                "up_mbps": 10, "down_mbps": 10
            });
            if let Some(t) = tls_val {
                ib["tls"] = t;
            }
            assert!(crate::validate::validate_config(&json!({"inbounds": [ib]})).is_err());
        }

        // 5. 未知字段 loud-fail
        let unknown = json!({
            "outbounds": [{
                "type": "hysteria", "tag": "h",
                "server": "127.0.0.1", "server_port": 443,
                "up_mbps": 10, "down_mbps": 10,
                "bogus_field": 123,
                "tls": {"enabled": true}
            }]
        });
        assert!(crate::validate::validate_config(&unknown).is_err());

        // 6. recv_window 超 u32 loud-fail
        let big_win = json!({
            "outbounds": [{
                "type": "hysteria", "tag": "h",
                "server": "127.0.0.1", "server_port": 443,
                "up_mbps": 10, "down_mbps": 10,
                "recv_window": (u32::MAX as u64) + 1,
                "tls": {"enabled": true}
            }]
        });
        assert!(crate::validate::validate_config(&big_win).is_err());
    }

    // ---------- Loopback 集成测试 Harness（仿 quic_proto tests） ----------

    struct DirectOutbound;
    struct DirectUdp {
        sock: tokio::net::UdpSocket,
    }
    #[async_trait]
    impl UdpSession for DirectUdp {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            let sa = dest.resolve().await?;
            match self.sock.send_to(data, sa).await {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.sock.connect(sa).await?;
                    self.sock.send(data).await?;
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            let mut buf = vec![0u8; 65536];
            let (n, src) = self.sock.recv_from(&mut buf).await?;
            Ok((Addr::Socket(src), buf[..n].to_vec()))
        }
    }
    #[async_trait]
    impl Outbound for DirectOutbound {
        fn tag(&self) -> &str {
            "direct"
        }
        fn kind(&self) -> &str {
            "direct"
        }
        async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
            Ok(Box::pin(
                tokio::net::TcpStream::connect(dest.resolve().await?).await?,
            ))
        }
        async fn dial_tcp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<BoxStream> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_tcp(dest).await
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            Ok(Box::new(DirectUdp {
                sock: tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
            }))
        }
        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_udp(dest).await
        }
    }

    fn test_router() -> Arc<crate::route::Router> {
        let mut outbounds: HashMap<String, OutboundRef> = HashMap::new();
        outbounds.insert("direct".into(), Arc::new(DirectOutbound));
        let reg = Registry {
            outbounds,
            order: vec!["direct".into()],
        };
        Arc::new(crate::route::Router::new(&json!({}), reg).unwrap())
    }

    async fn echo_servers() -> (SocketAddr, SocketAddr) {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let udp = tokio::net::UdpSocket::from_std(
            bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap(),
        )
        .unwrap();
        let udp_addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, src)) = udp.recv_from(&mut buf).await {
                if let Err(e) = udp.send_to(&buf[..n], src).await {
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        if let Ok(std_reply) = bind_reuse_udp(udp_addr, Some(src)) {
                            if let Ok(reply) = tokio::net::UdpSocket::from_std(std_reply) {
                                let _ = reply.send(&buf[..n]).await;
                            }
                        }
                    }
                }
            }
        });
        (tcp_addr, udp_addr)
    }

    fn free_udp_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn hysteria_v1_loopback_tcp_udp_auth_and_xplus() {
        let (tcp_echo, udp_echo) = echo_servers().await;
        let port = free_udp_port();
        let b64_auth = base64::engine::general_purpose::STANDARD.encode(b"bin-auth-\x01\x02");

        // 自签证书（PEM）
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();

        tokio::spawn(serve_inbound(
            json!({
                "type": "hysteria",
                "tag": "hy1-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "up": "100 Mbps",
                "down": "100 Mbps",
                "obfs": "xplus-secret",
                "users": [
                    {"name": "alice", "auth_str": "secret-pw"},
                    {"name": "bob", "auth": b64_auth}
                ],
                "recv_window_conn": 4194304,
                "recv_window_client": 16777216,
                "max_conn_client": 256,
                "disable_mtu_discovery": true,
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 1. 匹配 auth_str + xplus obfs：TCP echo 与 UDP echo（含分片大包）
        let client = build_outbound(&json!({
            "type": "hysteria",
            "tag": "hy1-out",
            "server": "127.0.0.1",
            "server_port": port,
            "up": "50 Mbps",
            "down": "80 Mbps",
            "obfs": "xplus-secret",
            "auth_str": "secret-pw",
            "disable_mtu_discovery": true,
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();

        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"hello hy1 tcp").await.unwrap();
        let mut buf = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello hy1 tcp");

        // UDP 小包 + 分片大包（> 1500B 触发分片与重组）
        let udp = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_udp(&Addr::Socket(udp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        udp.send(&Addr::Socket(udp_echo), b"ping hy1 udp")
            .await
            .unwrap();
        let (_src, data) = tokio::time::timeout(Duration::from_secs(5), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"ping hy1 udp");

        let big_udp: Vec<u8> = (0..2600).map(|i| (i % 251) as u8).collect();
        udp.send(&Addr::Socket(udp_echo), &big_udp).await.unwrap();
        let (_src, big_reply) = tokio::time::timeout(Duration::from_secs(5), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(big_reply, big_udp);
        drop(udp);

        // 2. base64 auth 用户也能连上
        let client_b64 = build_outbound(&json!({
            "type": "hysteria",
            "tag": "hy1-b64",
            "server": "127.0.0.1",
            "server_port": port,
            "up_mbps": 20,
            "down_mbps": 20,
            "obfs": "xplus-secret",
            "auth": b64_auth,
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();
        let mut s2 = tokio::time::timeout(
            Duration::from_secs(10),
            client_b64.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s2.write_all(b"b64ok").await.unwrap();
        let mut b5 = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), s2.read_exact(&mut b5))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b5, b"b64ok");

        // 3. 错误 auth 被服务端拒绝并带回错误消息
        let bad_auth = build_outbound(&json!({
            "type": "hysteria",
            "tag": "hy1-bad-auth",
            "server": "127.0.0.1",
            "server_port": port,
            "up_mbps": 20,
            "down_mbps": 20,
            "obfs": "xplus-secret",
            "auth_str": "wrong-password",
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            bad_auth.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .err()
        .expect("wrong auth must be rejected")
        .to_string();
        assert!(
            err.contains("authentication failed") || err.contains("rejected"),
            "unexpected auth error: {err}"
        );

        // 4. network="tcp" 拒绝 dial_udp；network="udp" 拒绝 dial_tcp
        let tcp_only = build_outbound(&json!({
            "type": "hysteria",
            "tag": "hy1-tcp-only",
            "server": "127.0.0.1",
            "server_port": port,
            "up_mbps": 10,
            "down_mbps": 10,
            "network": "tcp",
            "tls": {"enabled": true, "insecure": true}
        }))
        .unwrap()
        .unwrap();
        assert!(tcp_only.dial_udp(&Addr::Socket(udp_echo)).await.is_err());

        let udp_only = build_outbound(&json!({
            "type": "hysteria",
            "tag": "hy1-udp-only",
            "server": "127.0.0.1",
            "server_port": port,
            "up_mbps": 10,
            "down_mbps": 10,
            "network": "udp",
            "tls": {"enabled": true, "insecure": true}
        }))
        .unwrap()
        .unwrap();
        assert!(udp_only.dial_tcp(&Addr::Socket(tcp_echo)).await.is_err());
    }

    #[tokio::test]
    async fn hy1_server_rejects_zero_speed_client_hello() {
        let port = free_udp_port();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();

        let srv_task = tokio::spawn(serve_inbound(
            json!({
                "type": "hysteria",
                "tag": "hy1-zero-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "up": "100 Mbps",
                "down": "100 Mbps",
                "users": [{"name": "alice", "auth_str": "secret-pw"}],
                "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        let cli_cfg_json = json!({
            "type": "hysteria",
            "up": "50 Mbps",
            "down": "50 Mbps",
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        });
        let (cli_cfg, _) = client_config(&cli_cfg_json, HY1_DEFAULT_ALPN, "hy1-zero-test").unwrap();
        let srv_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        // Cover all three invalid zero-speed combinations, including with valid auth
        // and wrong auth (must fail on speed before revealing auth outcome).
        for (send_bps, recv_bps, auth) in [
            (0u64, 100_000u64, b"secret-pw".as_slice()),
            (100_000u64, 0u64, b"secret-pw".as_slice()),
            (0u64, 0u64, b"wrong-pw".as_slice()),
        ] {
            let ep = make_endpoint("0.0.0.0:0".parse().unwrap(), None, None).unwrap();
            let conn = tokio::time::timeout(
                Duration::from_secs(5),
                ep.connect_with(cli_cfg.clone(), srv_addr, "localhost").unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let bytes = ClientHello {
                version: HY1_PROTOCOL_VERSION,
                send_bps,
                recv_bps,
                auth: auth.to_vec(),
            }
            .encode()
            .unwrap();
            send.write_all(&bytes).await.unwrap();

            let resp = tokio::time::timeout(Duration::from_secs(5), ServerHello::read_from(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert!(!resp.ok, "expected ok=false for ({send_bps}, {recv_bps})");
            assert_eq!(resp.send_bps, 0);
            assert_eq!(resp.recv_bps, 0);
            assert!(
                resp.msg.contains("invalid speed"),
                "expected speed error before auth for ({send_bps}, {recv_bps}), got: {}",
                resp.msg
            );

            // Server must close the connection with application error code 0
            // and reason "invalid speed" after sending ServerHello(ok=false).
            let close_err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "server did not close conn for zero-speed ({send_bps}, {recv_bps})"
                    )
                });
            match close_err {
                quinn::ConnectionError::ApplicationClosed(ref app) => {
                    assert_eq!(
                        app.error_code,
                        quinn::VarInt::from_u32(0),
                        "unexpected server close error_code for ({send_bps}, {recv_bps}): {app:?}"
                    );
                    assert_eq!(
                        app.reason.as_ref(),
                        b"invalid speed",
                        "unexpected server close reason for ({send_bps}, {recv_bps}): {:?}",
                        String::from_utf8_lossy(&app.reason)
                    );
                }
                other => panic!(
                    "expected server ApplicationClosed(0, 'invalid speed') for ({send_bps}, {recv_bps}), got: {other:?}"
                ),
            }
        }

        srv_task.abort();
    }

    #[tokio::test]
    async fn hy1_client_rejects_zero_speed_server_hello() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        let srv_cfg_json = json!({
            "type": "hysteria",
            "up": "50 Mbps",
            "down": "50 Mbps",
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
        });
        let srv_cfg = server_config(&srv_cfg_json, HY1_DEFAULT_ALPN, "hy1-mock-srv").unwrap();

        for (srv_send_bps, srv_recv_bps) in [(0u64, 100_000u64), (100_000u64, 0u64), (0u64, 0u64)] {
            let srv_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), Some(srv_cfg.clone()), None)
                .unwrap();
            let port = srv_ep.local_addr().unwrap().port();

            let mock_srv = tokio::spawn(async move {
                let incoming = srv_ep.accept().await.unwrap();
                let conn = incoming.await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let _hello = ClientHello::read_from(&mut recv).await.unwrap();
                let resp = ServerHello {
                    ok: true,
                    send_bps: srv_send_bps,
                    recv_bps: srv_recv_bps,
                    msg: String::new(),
                }
                .encode()
                .unwrap();
                send.write_all(&resp).await.unwrap();
                let close_err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
                    .await
                    .map_err(|_| "timed out waiting for client to close zero-speed connection")?;
                match close_err {
                    quinn::ConnectionError::ApplicationClosed(ref app) => {
                        if app.error_code != quinn::VarInt::from_u32(0)
                            || app.reason.as_ref() != b"invalid server speed"
                        {
                            return Err(format!(
                                "unexpected client ApplicationClosed: code={} reason={:?}",
                                app.error_code,
                                String::from_utf8_lossy(&app.reason)
                            ));
                        }
                        Ok::<(), String>(())
                    }
                    other => Err(format!(
                        "expected client ApplicationClosed(0, 'invalid server speed'), got: {other:?}"
                    )),
                }
            });

            let client = build_outbound(&json!({
                "type": "hysteria",
                "tag": "hy1-cli-zero",
                "server": "127.0.0.1",
                "server_port": port,
                "up": "20 Mbps",
                "down": "20 Mbps",
                "auth_str": "pw",
                "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
            }))
            .unwrap()
            .unwrap();

            let err = tokio::time::timeout(
                Duration::from_secs(5),
                client.dial_tcp(&Addr::Socket("127.0.0.1:9".parse().unwrap())),
            )
            .await
            .unwrap()
            .err()
            .expect("client must reject zero-speed ServerHello")
            .to_string();
            assert!(
                err.contains("zero speed"),
                "unexpected client error for ({srv_send_bps}, {srv_recv_bps}): {err}"
            );

            // Mock server must observe client explicitly closing the rejected
            // connection with ApplicationClosed(0, "invalid server speed"),
            // distinguishing timeout, normal close, and abnormal close.
            let srv_res = tokio::time::timeout(Duration::from_secs(5), mock_srv)
                .await
                .expect("mock server task timed out")
                .expect("mock server task panicked");
            assert!(
                srv_res.is_ok(),
                "mock server did not observe expected client close for ({srv_send_bps}, {srv_recv_bps}): {:?}",
                srv_res
            );
        }
    }

    #[tokio::test]
    async fn hy1_cc_stats_sampler_exports_negotiated_rate_and_cwnd() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        let srv_cfg_json = json!({
            "type": "hysteria",
            "up": "40 Mbps",
            "down": "40 Mbps",
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
        });
        let srv_cc = Hy2CcState::new(0);
        let (srv_transport, _) = transport_config_for(&srv_cfg_json, true, None).unwrap();
        let mut srv_transport = srv_transport;
        srv_transport.congestion_controller_factory(Arc::new(BrutalConfig { cc: srv_cc.clone() }));
        let mut srv_cfg = server_config(&srv_cfg_json, HY1_DEFAULT_ALPN, "hy1-stats-srv").unwrap();
        srv_cfg.transport_config(Arc::new(srv_transport));

        let cli_cfg_json = json!({
            "type": "hysteria",
            "up": "20 Mbps",
            "down": "30 Mbps",
            "tls": {"enabled": true, "insecure": true, "server_name": "localhost"}
        });
        let (cli_cfg, cli_cc) = client_config(&cli_cfg_json, HY1_DEFAULT_ALPN, "hy1-stats-cli").unwrap();
        let cli_cc = cli_cc.unwrap();

        let srv_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), Some(srv_cfg), None).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();
        let cli_ep = make_endpoint("0.0.0.0:0".parse().unwrap(), None, None).unwrap();

        let accept_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.unwrap();
            incoming.await.unwrap()
        });
        let cli_conn = cli_ep
            .connect_with(cli_cfg, srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let srv_conn = accept_task.await.unwrap();

        let expected_cli_bps = 20_000_000u64;
        let expected_srv_bps = 30_000_000u64;
        cli_cc.set(expected_cli_bps);
        srv_cc.set(expected_srv_bps);

        let stats_path = std::env::temp_dir().join(format!(
            "singbox-hy1-cc-stats-{}-{}.jsonl",
            std::process::id(),
            rand::random::<u64>()
        ));
        let h_cli = crate::quic_proto::spawn_hy2_cc_stats_sampler_to_path(
            stats_path.clone(),
            "hy1-client",
            Arc::from("hy1-cli-tag"),
            &cli_conn,
            Some(cli_cc),
        );
        let h_srv = crate::quic_proto::spawn_hy2_cc_stats_sampler_to_path(
            stats_path.clone(),
            "hy1-server",
            Arc::from("hy1-srv-tag"),
            &srv_conn,
            Some(srv_cc),
        );

        tokio::time::sleep(Duration::from_millis(250)).await;
        cli_conn.close(0u32.into(), b"done");
        srv_conn.close(0u32.into(), b"done");
        tokio::time::timeout(Duration::from_secs(2), h_cli)
            .await
            .expect("hy1-client cc stats sampler did not exit after conn close")
            .expect("hy1-client cc stats sampler panicked");
        tokio::time::timeout(Duration::from_secs(2), h_srv)
            .await
            .expect("hy1-server cc stats sampler did not exit after conn close")
            .expect("hy1-server cc stats sampler panicked");

        let raw = std::fs::read_to_string(&stats_path).unwrap();
        let _ = std::fs::remove_file(&stats_path);
        let entries: Vec<Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            entries.iter().any(|e| e["role"] == "hy1-client"
                && e["rate_bps"] == expected_cli_bps
                && e["cwnd_bytes"].as_u64().unwrap_or(0) > 0),
            "missing hy1-client telemetry with negotiated rate & cwnd>0: {entries:?}"
        );
        assert!(
            entries.iter().any(|e| e["role"] == "hy1-server"
                && e["rate_bps"] == expected_srv_bps
                && e["cwnd_bytes"].as_u64().unwrap_or(0) > 0),
            "missing hy1-server telemetry with negotiated rate & cwnd>0: {entries:?}"
        );
    }
}

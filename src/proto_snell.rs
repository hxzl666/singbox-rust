//! Snell v1-v6 proxy protocol (outbound + inbound), implemented from public
//! Snell / OpenSnell / sing-box 1.14 protocol documentation.
//!
//! Implemented scope:
//! - Versions 1, 2, 3, 4, 5, 6 (default 4; v1-v5 compatibility preserved).
//! - KDF: Argon2id (t=3, m=8 KiB, p=1, out=32)[:key_len] using per-direction
//!   stream salt (32B for v1/v2 ChaCha20-Poly1305; 16B for v3-v6 AES-128-GCM).
//! - Framing:
//!   - v1-v3: Shadowsocks-AEAD-style length+payload chunks (max 0x3FFF,
//!     zero-length chunk `AEAD(0u16) || AEAD(&[])` as EOF/reuse marker).
//!   - v4/v5: 7-byte header `[0x04,0,0,pad_len_be,payload_len_be]` + padding +
//!     payload with `swapPadding` interleaving (first frame pad 0x100..=0x1FF,
//!     subsequent frames 0..=64; zero payload_len frame as EOF/reuse marker).
//!   - v6 (three non-negotiated modes, outbound & inbound must match):
//!     - `default` (default): AES-128-GCM + 7-byte header
//!       `[0x06,0x01,0x00,pad_len_be,payload_len_be]` + PSK/salt/frame_seq
//!       deterministic traffic shaping (HMAC-SHA256 derived padding length and
//!       record split size, reproducible & verified on both ends) +
//!       `swapPadding`.
//!     - `unshaped`: AES-128-GCM + 7-byte header
//!       `[0x06,0x02,0x00,0,0,payload_len_be]`, no padding/shaping.
//!     - `unsafe-raw`: **NO encryption, NO traffic shaping** — plaintext 7-byte
//!       length-framed header `[0x06,0x03,0x00,0,0,payload_len_be]` + payload
//!       (request header and `userkey` auth still enforced). **WARNING: use
//!       ONLY inside an already-encrypted trusted tunnel.**
//! - v6 credentials & validation:
//!   - `psk` byte length must be `12..=255` (outbound, inbound top-level, and
//!     `users[].psk`).
//!   - `userkey` (outbound single value, inbound `users[{name, userkey}]` with
//!     top-level `psk` as server key; `userkey` <= 255 bytes; `users` entries
//!     cannot mix `psk` and `userkey`). Carried in the length-prefixed request
//!     header slot; inbound verifies in constant time and silently disconnects
//!     on mismatch.
//!   - `mode` and `userkey` return explicit errors on non-v6 configs.
//!   - v6 disables obfs (`obfs_mode` other than `""`/`"none"` and non-empty
//!     `obfs_host` return explicit errors). `reuse` is supported in v6.
//!   - `multi_user_authentication: true` returns an explicit error.
//! - Request commands: `0x01` CONNECT, `0x05` PING (replies zero-length frame
//!   and continues reading next header), `0x06` CONNECT-reuse (server supports
//!   sequential reuse requests on one stream), `0x07` UDP-over-TCP (v3-v6;
//!   v1/v2 `dial_udp` returns explicit error).
//! - Multi-user inbound: v1-v5 via `psk` and/or `users[{name, psk}]` (trial
//!   decryption); v6 via `psk` + `users[{name, userkey}]` (or `users[{name,
//!   psk}]` in encrypted modes); silent close on auth failure.
//! - Outbound `detour` (TCP dial via another outbound) and inbound
//!   `handle_stream` (for ShadowTLS detour stream injection).
//! - Obfs (`obfs_mode`: `""`/`"none"`, `"http"` v1-v5, `"tls"` v1-v3 only;
//!   `obfs_host` default `"bing.com"` for v1-v5).
//!
//! Honest limits / approximations / unverified interop:
//! - **Snell v6 wire format is an approximation; official interop is UNVERIFIED**:
//!   official Snell v6 wire details (header magic, PSK-derived shaping schedule,
//!   `userkey` header layout, `unsafe-raw` framing) are proprietary / not
//!   publicly specified. This implementation is loopback-tested only and does
//!   NOT claim byte-level compatibility with official `snell-server`, Surge, or
//!   upstream `sing-box` 1.14.
//! - Upstream `sing-box` 1.14 allows `userkey` on v4 outbound / v5 inbound as
//!   well; this kernel scopes `userkey` strictly to v6 and rejects non-v6
//!   `userkey` with an explicit error (v1-v5 retain `users[{name, psk}]`).
//! - Client `reuse=true` sends command `0x06` (CONNECT-reuse), but does not
//!   maintain a client-side TCP connection pool (each `dial_tcp` opens a new
//!   TCP connection). Server supports sequential reuse requests on one stream.
//! - v4/v5 `swapPadding` interleave index rule (`swap(padding[i], payload_ct[2*i])`)
//!   follows the public OpenSnell protocol reference; upstream Surge/Snell
//!   binary interop is unverified.
//! - v1-v3 zero-length chunk EOF/reuse marker (`AEAD(0u16) || AEAD(&[])`)
//!   interop with upstream binaries is unverified.
//! - `obfs_mode` `"http"` and `"tls"` replicate simple-obfs wire shape only
//!   (simple-obfs TLS ticket authentication is not replicated); upstream
//!   interop is unverified.

use crate::core::*;
use crate::transport::{bridged, PrefixStream};
use aes_gcm::aead::{Aead, KeyInit};
use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use serde_json::Value;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(test)]
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};

type HmacSha256 = Hmac<Sha256>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const AEAD_TAG_LEN: usize = 16;
const MAX_PAYLOAD_LEN: usize = 0x3FFF;
const MAX_PAD_LEN: usize = 8192;
const MAX_HTTP_HEAD: usize = 8192;
const MAX_TLS_RECORD_LEN: usize = 16384 + 2048;
const MAX_UDP_DATAGRAM_LEN: usize = 65535;
const MAX_UDP_SESSIONS: usize = crate::relay::UDP_MAX_SESSIONS;

const V6_PSK_MIN_LEN: usize = 12;
const V6_PSK_MAX_LEN: usize = 255;
const V6_USERKEY_MAX_LEN: usize = 255;
const V6_MODE_DEFAULT: u8 = 0x01;
const V6_MODE_UNSHAPED: u8 = 0x02;
const V6_MODE_UNSAFE_RAW: u8 = 0x03;
const V6_SHAPING_MIN_RECORD: usize = 512;

const CMD_CONNECT: u8 = 0x01;
const CMD_PING: u8 = 0x05;
const CMD_CONNECT_REUSE: u8 = 0x06;
const CMD_UDP_OVER_TCP: u8 = 0x07;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// ============================================================================
// Configuration
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ObfsMode {
    None,
    Http,
    Tls,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnellV6Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

impl SnellV6Mode {
    fn wire_byte(self) -> u8 {
        match self {
            SnellV6Mode::Default => V6_MODE_DEFAULT,
            SnellV6Mode::Unshaped => V6_MODE_UNSHAPED,
            SnellV6Mode::UnsafeRaw => V6_MODE_UNSAFE_RAW,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            SnellV6Mode::Default => "default",
            SnellV6Mode::Unshaped => "unshaped",
            SnellV6Mode::UnsafeRaw => "unsafe-raw",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetworkMode {
    Both,
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SnellCipher {
    ChaCha20Poly1305,
    Aes128Gcm,
}

impl SnellCipher {
    fn for_version(version: u8) -> Self {
        match version {
            1 | 2 => SnellCipher::ChaCha20Poly1305,
            _ => SnellCipher::Aes128Gcm,
        }
    }

    fn key_len(self) -> usize {
        match self {
            SnellCipher::ChaCha20Poly1305 => 32,
            SnellCipher::Aes128Gcm => 16,
        }
    }

    fn salt_len(self) -> usize {
        self.key_len()
    }

    fn encrypt(self, key: &[u8], nonce_ctr: u64, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_ctr.to_le_bytes());
        let res = match self {
            SnellCipher::ChaCha20Poly1305 => {
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| anyhow!("snell chacha init: {e}"))?
                    .encrypt(chacha20poly1305::Nonce::from_slice(&nonce), plain)
            }
            SnellCipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("snell aes128 init: {e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(&nonce), plain),
        };
        res.map_err(|e| anyhow!("snell aead encrypt: {e}"))
    }

    fn decrypt(self, key: &[u8], nonce_ctr: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_ctr.to_le_bytes());
        let res = match self {
            SnellCipher::ChaCha20Poly1305 => {
                chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                    .map_err(|e| anyhow!("snell chacha init: {e}"))?
                    .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), ciphertext)
            }
            SnellCipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("snell aes128 init: {e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(&nonce), ciphertext),
        };
        res.map_err(|_| anyhow!("snell aead decrypt failed"))
    }
}

#[derive(Clone)]
struct SnellOutboundCfg {
    tag: String,
    server: Addr,
    psk: String,
    version: u8,
    v6_mode: SnellV6Mode,
    userkey: Option<String>,
    obfs_mode: ObfsMode,
    obfs_host: String,
    reuse: bool,
    network: NetworkMode,
}

#[derive(Clone)]
struct SnellInboundCfg {
    tag: String,
    psks: Vec<String>,
    userkeys: Vec<(Option<String>, Vec<u8>)>,
    version: u8,
    v6_mode: SnellV6Mode,
    obfs_mode: ObfsMode,
    network: NetworkMode,
}

/// `validate_config` entry point (outbound): shares `parse_outbound_cfg`
/// with `build_outbound` so required `psk`/`server`/`server_port`,
/// version/obfs/network, and v6 field checks cannot drift.
pub(crate) fn validate_outbound_semantics(v: &Value) -> Result<()> {
    let has_detour = s_strict(v, "detour", "snell outbound")?.is_some_and(|x| !x.is_empty());
    let _ = parse_outbound_cfg(v, has_detour)?;
    Ok(())
}

/// `validate_config` entry point (inbound): shares `parse_inbound_cfg`
/// with `validate_inbound`, `serve_inbound`, and `handle_stream` so
/// `listen_port` 1..=65535, required `psk`/`users`, version/obfs/network,
/// and v6 field checks cannot drift.
pub(crate) fn validate_inbound_semantics(v: &Value) -> Result<()> {
    let _ = parse_inbound_cfg(v)?;
    Ok(())
}

fn parse_version(v: &Value) -> Result<u8> {
    let ver = u_strict(v, "version", "snell")?.unwrap_or(4);
    if ver == 0 || ver > 6 {
        return Err(anyhow!(
            "snell: unsupported 'version' {ver} (supported: 1..=6)"
        ));
    }
    Ok(ver as u8)
}

fn parse_v6_mode(v: &Value, version: u8) -> Result<SnellV6Mode> {
    if version < 6 {
        if v.get("mode").is_some() {
            return Err(anyhow!(
                "snell: 'mode' is only supported in version 6 (got version {version})"
            ));
        }
        return Ok(SnellV6Mode::Default);
    }
    let mode_str = s_strict(v, "mode", "snell")?.unwrap_or("");
    match mode_str {
        "" | "default" => Ok(SnellV6Mode::Default),
        "unshaped" => Ok(SnellV6Mode::Unshaped),
        "unsafe-raw" => Ok(SnellV6Mode::UnsafeRaw),
        other => Err(anyhow!(
            "snell: unsupported v6 'mode' \"{other}\" (expected \"\", \"default\", \"unshaped\", or \"unsafe-raw\")"
        )),
    }
}

fn validate_v6_psk_len(psk: &str, ctx: &str) -> Result<()> {
    let n = psk.len();
    if !(V6_PSK_MIN_LEN..=V6_PSK_MAX_LEN).contains(&n) {
        return Err(anyhow!(
            "{ctx}: 'psk' length must be {V6_PSK_MIN_LEN}..={V6_PSK_MAX_LEN} bytes for version 6 (got {n} bytes)"
        ));
    }
    Ok(())
}

fn validate_userkey_len(uk: &str, ctx: &str) -> Result<()> {
    let n = uk.len();
    if n > V6_USERKEY_MAX_LEN {
        return Err(anyhow!(
            "{ctx}: 'userkey' exceeds {V6_USERKEY_MAX_LEN} bytes (got {n} bytes)"
        ));
    }
    Ok(())
}

fn parse_obfs(v: &Value, version: u8, is_inbound: bool) -> Result<(ObfsMode, String)> {
    if version == 6 {
        if v.get("obfs_mode").is_some() {
            return Err(anyhow!(
                "snell: 'obfs_mode' is not supported in version 6 (v6 uses 'mode' instead of obfs)"
            ));
        }
        if v.get("obfs_host").is_some() {
            return Err(anyhow!(
                "snell: 'obfs_host' is not supported in version 6 (v6 does not use obfs)"
            ));
        }
        return Ok((ObfsMode::None, String::new()));
    }
    if is_inbound && version >= 5 && v.get("obfs_host").is_some() {
        return Err(anyhow!(
            "snell inbound: 'obfs_host' is not supported in version {version}"
        ));
    }
    let mode_str = s_strict(v, "obfs_mode", "snell")?.unwrap_or("");
    let mode = match mode_str {
        "" | "none" => ObfsMode::None,
        "http" => ObfsMode::Http,
        "tls" => ObfsMode::Tls,
        other => {
            return Err(anyhow!(
                "snell: unsupported 'obfs_mode' \"{other}\" (expected \"\", \"none\", \"http\", or \"tls\")"
            ))
        }
    };
    let host_opt = s_strict(v, "obfs_host", "snell")?.filter(|x| !x.is_empty());
    let default_host = if mode == ObfsMode::Tls {
        "cloudfront.net"
    } else {
        "bing.com"
    };
    let host = host_opt.unwrap_or(default_host).to_string();
    if host.len() > 255 {
        return Err(anyhow!("snell: 'obfs_host' exceeds 255 bytes"));
    }
    Ok((mode, host))
}

fn parse_network(v: &Value) -> Result<NetworkMode> {
    let Some(raw) = v.get("network") else {
        return Ok(NetworkMode::Both);
    };
    match raw {
        Value::Null => Ok(NetworkMode::Both),
        Value::String(s) => match s.as_str() {
            "tcp" => Ok(NetworkMode::Tcp),
            "udp" => Ok(NetworkMode::Udp),
            other => Err(anyhow!(
                "snell: unsupported 'network' value \"{other}\" (expected \"tcp\" or \"udp\")"
            )),
        },
        Value::Array(arr) => {
            if arr.is_empty() {
                return Ok(NetworkMode::Both);
            }
            let mut has_tcp = false;
            let mut has_udp = false;
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(anyhow!(
                        "snell: 'network' array elements must be strings, got {item}"
                    ));
                };
                match s {
                    "tcp" => {
                        if has_tcp {
                            return Err(anyhow!("snell: duplicate 'network' entry \"tcp\""));
                        }
                        has_tcp = true;
                    }
                    "udp" => {
                        if has_udp {
                            return Err(anyhow!("snell: duplicate 'network' entry \"udp\""));
                        }
                        has_udp = true;
                    }
                    other => {
                        return Err(anyhow!(
                            "snell: unsupported 'network' value \"{other}\" (expected \"tcp\" or \"udp\")"
                        ));
                    }
                }
            }
            match (has_tcp, has_udp) {
                (true, true) | (false, false) => Ok(NetworkMode::Both),
                (true, false) => Ok(NetworkMode::Tcp),
                (false, true) => Ok(NetworkMode::Udp),
            }
        }
        other => Err(anyhow!(
            "snell: 'network' has wrong type: expected a string or array of strings, got {other}"
        )),
    }
}

fn parse_outbound_cfg(v: &Value, has_detour: bool) -> Result<SnellOutboundCfg> {
    if !v.is_object() {
        return Err(anyhow!("snell config must be an object, got {v}"));
    }
    let tag = s_strict(v, "tag", "snell outbound")?
        .unwrap_or("")
        .to_string();
    let version = parse_version(v)?;
    let v6_mode = parse_v6_mode(v, version)?;
    let (obfs_mode, obfs_host) = parse_obfs(v, version, false)?;
    let network = parse_network(v)?;
    let psk = s_strict(v, "psk", "snell outbound")?
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("snell outbound: missing required field 'psk'"))?
        .to_string();
    let userkey = if version == 4 || version == 6 {
        match s_strict(v, "userkey", "snell outbound")?.filter(|x| !x.is_empty()) {
            Some(uk) => {
                validate_userkey_len(uk, "snell outbound")?;
                Some(uk.to_string())
            }
            None => None,
        }
    } else if v.get("userkey").is_some() {
        return Err(anyhow!(
            "snell outbound: 'userkey' is only supported in versions 4 and 6 (got version {version})"
        ));
    } else {
        None
    };
    let server_opt = s_strict(v, "server", "snell outbound")?.filter(|x| !x.is_empty());
    let server = if has_detour && server_opt.is_none() {
        let _ = u_strict_range(v, "server_port", "snell outbound", 1, 65535)?;
        Addr::Socket(SocketAddr::from(([0, 0, 0, 0], 0)))
    } else {
        let addr = server_addr(v)?;
        if addr.port() == 0 {
            return Err(anyhow!(
                "snell outbound server_port must be in 1..=65535, got 0"
            ));
        }
        addr
    };
    let reuse = b_strict(v, "reuse", "snell outbound")?;
    Ok(SnellOutboundCfg {
        tag,
        server,
        psk,
        version,
        v6_mode,
        userkey,
        obfs_mode,
        obfs_host,
        reuse,
        network,
    })
}

fn parse_inbound_cfg(v: &Value) -> Result<SnellInboundCfg> {
    if !v.is_object() {
        return Err(anyhow!("snell config must be an object, got {v}"));
    }
    if v.get("userkey").is_some() {
        return Err(anyhow!("snell inbound: unknown field 'userkey'"));
    }
    if v.get("multi_user_authentication").is_some() {
        return Err(anyhow!(
            "snell inbound: unknown field 'multi_user_authentication'"
        ));
    }
    let tag = s_strict(v, "tag", "snell inbound")?
        .unwrap_or("")
        .to_string();
    let version = parse_version(v)?;
    let v6_mode = parse_v6_mode(v, version)?;
    let (obfs_mode, _) = parse_obfs(v, version, true)?;
    let network = if version >= 5 {
        if v.get("network").is_some() {
            return Err(anyhow!(
                "snell inbound: 'network' is not supported in version {version}"
            ));
        }
        NetworkMode::Both
    } else {
        parse_network(v)?
    };

    parse_listen_ip(v, "snell inbound", "0.0.0.0")?;
    let _ = u_strict_range(v, "listen_port", "snell inbound", 1, 65535)?;

    let mut psks = Vec::new();
    let mut userkeys: Vec<(Option<String>, Vec<u8>)> = Vec::new();
    let top_psk = s_strict(v, "psk", "snell inbound")?.filter(|x| !x.is_empty());
    if let Some(p) = top_psk {
        if version == 6 {
            validate_v6_psk_len(p, "snell inbound")?;
        }
        psks.push(p.to_string());
    }

    for (i, item) in arr_strict(v, "users", "snell inbound")?
        .into_iter()
        .enumerate()
    {
        if !item.is_object() {
            return Err(anyhow!(
                "snell inbound users[{i}] must be an object, got {item}"
            ));
        }
        let uctx = format!("snell inbound users[{i}]");
        let name = s_strict(item, "name", &uctx)?
            .filter(|x| !x.is_empty())
            .map(str::to_string);

        if version >= 5 {
            if item.get("psk").is_some() {
                return Err(anyhow!(
                    "{uctx}: 'psk' is not supported in version {version} users (use 'userkey')"
                ));
            }
            let uk = s_strict(item, "userkey", &uctx)?
                .filter(|x| !x.is_empty())
                .ok_or_else(|| anyhow!("{uctx}: missing required field 'userkey' (snell: bad user key)"))?;
            validate_userkey_len(uk, &uctx)?;
            let bytes = uk.as_bytes().to_vec();
            if userkeys.iter().any(|(_, existing)| existing == &bytes) {
                return Err(anyhow!("snell: duplicate user key"));
            }
            userkeys.push((name, bytes));
        } else {
            if item.get("userkey").is_some() {
                return Err(anyhow!(
                    "{uctx}: 'userkey' is only supported in versions 5 and 6 (got version {version})"
                ));
            }
            let p = s_strict(item, "psk", &uctx)?
                .filter(|x| !x.is_empty())
                .ok_or_else(|| anyhow!("{uctx}: missing required field 'psk'"))?;
            if !psks.iter().any(|existing| existing == p) {
                psks.push(p.to_string());
            }
        }
    }

    if version >= 5 && top_psk.is_none() {
        return Err(anyhow!(
            "snell inbound: missing required field 'psk' for version {version}"
        ));
    }

    if psks.is_empty() {
        return Err(anyhow!(
            "snell inbound: missing required 'psk' (or non-empty 'users' with 'psk')"
        ));
    }

    Ok(SnellInboundCfg {
        tag,
        psks,
        userkeys,
        version,
        v6_mode,
        obfs_mode,
        network,
    })
}

// ============================================================================
// KDF & Framing
// ============================================================================

/// Argon2id(psk_utf8, salt, t=3, m=8 KiB, p=1, out_len=32)[:key_len]
fn derive_key(psk: &str, salt: &[u8], version: u8) -> Result<Vec<u8>> {
    let key_len = SnellCipher::for_version(version).key_len();
    let params =
        Params::new(8, 3, 1, Some(32)).map_err(|e| anyhow!("snell argon2 params error: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a2.hash_password_into(psk.as_bytes(), salt, &mut out)
        .map_err(|e| anyhow!("snell argon2 kdf error: {e}"))?;
    Ok(out[..key_len].to_vec())
}

/// Derive per-direction v6 traffic-shaping key from PSK + stream salt.
/// Approximation: official Snell v6 shaping KDF is proprietary/unverified;
/// both ends derive the exact same key from `(psk, salt)` so padding lengths
/// and record split targets are deterministic and verified per frame.
fn derive_v6_shaping_key(psk: &str, salt: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"snell-v6-shaping-v1\0");
    h.update((psk.len() as u16).to_be_bytes());
    h.update(psk.as_bytes());
    h.update(salt);
    h.finalize().into()
}

/// Deterministic per-frame v6 `default` shaping parameters derived from
/// `(shaping_key, frame_seq)`: returns `(pad_len, record_limit)`.
/// - Frame 0: `pad_len` in `0x100..=0x1FF` (256..=511).
/// - Frame >0: `pad_len` in `16..=255`.
/// - `record_limit` in `V6_SHAPING_MIN_RECORD..=MAX_PAYLOAD_LEN` (512..=16383).
fn v6_shaping_params(shaping_key: &[u8; 32], frame_seq: u64) -> (usize, usize) {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(shaping_key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(&frame_seq.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let pad_raw = u16::from_be_bytes([digest[0], digest[1]]) as usize;
    let split_raw = u16::from_be_bytes([digest[2], digest[3]]) as usize;
    let pad_len = if frame_seq == 0 {
        0x100 + (pad_raw % 0x100)
    } else {
        16 + (pad_raw % 240)
    };
    let span = MAX_PAYLOAD_LEN - V6_SHAPING_MIN_RECORD + 1;
    let record_limit = V6_SHAPING_MIN_RECORD + (split_raw % span);
    (pad_len, record_limit)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn verify_v6_userkey(cfg: &SnellInboundCfg, client_id: &[u8]) -> Result<()> {
    if cfg.version < 6 {
        return Ok(());
    }
    if cfg.userkeys.is_empty() {
        if !client_id.is_empty() {
            return Err(anyhow!(
                "snell v6 inbound: unexpected userkey on single-user inbound"
            ));
        }
        return Ok(());
    }
    if client_id.is_empty() {
        return Err(anyhow!(
            "snell v6 inbound: authentication failed (missing userkey)"
        ));
    }
    let mut matched = false;
    for (_name, key) in &cfg.userkeys {
        if ct_eq(client_id, key) {
            matched = true;
        }
    }
    if !matched {
        return Err(anyhow!(
            "snell v6 inbound: authentication failed (invalid userkey)"
        ));
    }
    Ok(())
}

/// v4/v5/v6 padding interleave (`swapPadding`), involution applied on both send
/// and receive: for `i` in `0..padding.len()` while `2*i < payload_ct.len()`,
/// swap `padding[i]` and `payload_ct[2*i]`.
fn swap_padding(padding: &mut [u8], payload_ct: &mut [u8]) {
    for (p, c) in padding.iter_mut().zip(payload_ct.iter_mut().step_by(2)) {
        std::mem::swap(p, c);
    }
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        let n = r.read(&mut buf[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Ok(false);
            }
            return Err(anyhow!(
                "snell: unexpected EOF after {got}/{} bytes",
                buf.len()
            ));
        }
        got += n;
    }
    Ok(true)
}

struct SnellFrameReader<R> {
    inner: R,
    version: u8,
    v6_mode: SnellV6Mode,
    cipher: SnellCipher,
    key: Vec<u8>,
    shaping_key: Option<[u8; 32]>,
    nonce: u64,
    frame_seq: u64,
}

impl<R: AsyncRead + Unpin> SnellFrameReader<R> {
    fn new(inner: R, version: u8, cipher: SnellCipher, key: Vec<u8>) -> Self {
        Self {
            inner,
            version,
            v6_mode: SnellV6Mode::Default,
            cipher,
            key,
            shaping_key: None,
            nonce: 0,
            frame_seq: 0,
        }
    }

    fn new_v6(
        inner: R,
        v6_mode: SnellV6Mode,
        cipher: SnellCipher,
        key: Vec<u8>,
        shaping_key: Option<[u8; 32]>,
    ) -> Self {
        Self {
            inner,
            version: 6,
            v6_mode,
            cipher,
            key,
            shaping_key,
            nonce: 0,
            frame_seq: 0,
        }
    }

    fn new_v6_raw(inner: R) -> Self {
        Self {
            inner,
            version: 6,
            v6_mode: SnellV6Mode::UnsafeRaw,
            cipher: SnellCipher::Aes128Gcm,
            key: Vec::new(),
            shaping_key: None,
            nonce: 0,
            frame_seq: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<u64> {
        let n = self.nonce;
        self.nonce = self
            .nonce
            .checked_add(1)
            .ok_or_else(|| anyhow!("snell: rx nonce overflow"))?;
        Ok(n)
    }

    fn next_frame_seq(&mut self) -> Result<u64> {
        let s = self.frame_seq;
        self.frame_seq = self
            .frame_seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("snell: rx frame_seq overflow"))?;
        Ok(s)
    }

    /// Returns:
    /// - `Ok(None)`: clean underlying stream EOF at frame boundary
    /// - `Ok(Some(vec![]))`: zero-length Snell frame (EOF / reuse marker)
    /// - `Ok(Some(data))`: non-empty decrypted payload
    async fn read_frame(&mut self) -> Result<Option<Vec<u8>>> {
        if self.version <= 3 {
            let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
            if !read_exact_or_eof(&mut self.inner, &mut enc_len).await? {
                return Ok(None);
            }
            let n0 = self.next_nonce()?;
            let len_plain = self.cipher.decrypt(&self.key, n0, &enc_len)?;
            if len_plain.len() != 2 {
                return Err(anyhow!("snell v1-3: invalid length block"));
            }
            let payload_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            if payload_len > MAX_PAYLOAD_LEN {
                return Err(anyhow!(
                    "snell v1-3: payload length {payload_len} exceeds max {MAX_PAYLOAD_LEN}"
                ));
            }
            let mut enc_payload = vec![0u8; payload_len + AEAD_TAG_LEN];
            self.inner.read_exact(&mut enc_payload).await?;
            let n1 = self.next_nonce()?;
            let plain = self.cipher.decrypt(&self.key, n1, &enc_payload)?;
            Ok(Some(plain))
        } else if self.version == 6 && self.v6_mode == SnellV6Mode::UnsafeRaw {
            let mut hdr = [0u8; 7];
            if !read_exact_or_eof(&mut self.inner, &mut hdr).await? {
                return Ok(None);
            }
            let (_pad_len, payload_len) = parse_v6_header(&hdr, SnellV6Mode::UnsafeRaw)?;
            let _seq = self.next_frame_seq()?;
            let mut plain = vec![0u8; payload_len];
            if payload_len > 0 {
                self.inner.read_exact(&mut plain).await?;
            }
            Ok(Some(plain))
        } else if self.version == 6 {
            let mut enc_hdr = [0u8; 7 + AEAD_TAG_LEN];
            if !read_exact_or_eof(&mut self.inner, &mut enc_hdr).await? {
                return Ok(None);
            }
            let n0 = self.next_nonce()?;
            let hdr = self.cipher.decrypt(&self.key, n0, &enc_hdr)?;
            let (pad_len, payload_len) = parse_v6_header(&hdr, self.v6_mode)?;
            let seq = self.next_frame_seq()?;
            if self.v6_mode == SnellV6Mode::Default {
                let sk = self
                    .shaping_key
                    .as_ref()
                    .ok_or_else(|| anyhow!("snell v6 default: missing shaping key"))?;
                let (expected_pad, _) = v6_shaping_params(sk, seq);
                if pad_len != expected_pad {
                    return Err(anyhow!(
                        "snell v6 default: pad_len mismatch at frame {seq} (got {pad_len}, expected {expected_pad})"
                    ));
                }
            }

            let mut padding = vec![0u8; pad_len];
            if pad_len > 0 {
                self.inner.read_exact(&mut padding).await?;
            }
            let mut payload_ct = vec![0u8; payload_len + AEAD_TAG_LEN];
            self.inner.read_exact(&mut payload_ct).await?;
            if pad_len > 0 {
                swap_padding(&mut padding, &mut payload_ct);
            }

            let n1 = self.next_nonce()?;
            let plain = self.cipher.decrypt(&self.key, n1, &payload_ct)?;
            Ok(Some(plain))
        } else {
            let mut enc_hdr = [0u8; 7 + AEAD_TAG_LEN];
            if !read_exact_or_eof(&mut self.inner, &mut enc_hdr).await? {
                return Ok(None);
            }
            let n0 = self.next_nonce()?;
            let hdr = self.cipher.decrypt(&self.key, n0, &enc_hdr)?;
            let (pad_len, payload_len) = parse_v4_header(&hdr)?;

            let mut padding = vec![0u8; pad_len];
            if pad_len > 0 {
                self.inner.read_exact(&mut padding).await?;
            }
            let mut payload_ct = vec![0u8; payload_len + AEAD_TAG_LEN];
            self.inner.read_exact(&mut payload_ct).await?;
            swap_padding(&mut padding, &mut payload_ct);

            let n1 = self.next_nonce()?;
            let plain = self.cipher.decrypt(&self.key, n1, &payload_ct)?;
            Ok(Some(plain))
        }
    }
}

fn parse_v4_header(hdr: &[u8]) -> Result<(usize, usize)> {
    if hdr.len() != 7 {
        return Err(anyhow!("snell v4/v5: invalid header length {}", hdr.len()));
    }
    if hdr[0] != 0x04 || hdr[1] != 0x00 || hdr[2] != 0x00 {
        return Err(anyhow!(
            "snell v4/v5: bad header magic [{:#x}, {:#x}, {:#x}]",
            hdr[0],
            hdr[1],
            hdr[2]
        ));
    }
    let pad_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let payload_len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    if pad_len > MAX_PAD_LEN {
        return Err(anyhow!(
            "snell v4/v5: pad_len {pad_len} exceeds max {MAX_PAD_LEN}"
        ));
    }
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(anyhow!(
            "snell v4/v5: payload_len {payload_len} exceeds max {MAX_PAYLOAD_LEN}"
        ));
    }
    Ok((pad_len, payload_len))
}

fn parse_v6_header(hdr: &[u8], expected_mode: SnellV6Mode) -> Result<(usize, usize)> {
    if hdr.len() != 7 {
        return Err(anyhow!("snell v6: invalid header length {}", hdr.len()));
    }
    if hdr[0] != 0x06 || hdr[1] != expected_mode.wire_byte() || hdr[2] != 0x00 {
        return Err(anyhow!(
            "snell v6: bad header magic [{:#x}, {:#x}, {:#x}] (expected mode {})",
            hdr[0],
            hdr[1],
            hdr[2],
            expected_mode.as_str()
        ));
    }
    let pad_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let payload_len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
    if expected_mode != SnellV6Mode::Default && pad_len != 0 {
        return Err(anyhow!(
            "snell v6 {}: unexpected non-zero pad_len {pad_len}",
            expected_mode.as_str()
        ));
    }
    if pad_len > MAX_PAD_LEN {
        return Err(anyhow!(
            "snell v6: pad_len {pad_len} exceeds max {MAX_PAD_LEN}"
        ));
    }
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(anyhow!(
            "snell v6: payload_len {payload_len} exceeds max {MAX_PAYLOAD_LEN}"
        ));
    }
    Ok((pad_len, payload_len))
}

struct SnellFrameWriter<W> {
    inner: W,
    version: u8,
    v6_mode: SnellV6Mode,
    cipher: SnellCipher,
    key: Vec<u8>,
    shaping_key: Option<[u8; 32]>,
    nonce: u64,
    frame_seq: u64,
    salt: Option<Vec<u8>>,
    first_frame: bool,
}

impl<W: AsyncWrite + Unpin> SnellFrameWriter<W> {
    fn new(inner: W, version: u8, cipher: SnellCipher, key: Vec<u8>, salt: Vec<u8>) -> Self {
        Self {
            inner,
            version,
            v6_mode: SnellV6Mode::Default,
            cipher,
            key,
            shaping_key: None,
            nonce: 0,
            frame_seq: 0,
            salt: Some(salt),
            first_frame: true,
        }
    }

    fn new_v6(
        inner: W,
        v6_mode: SnellV6Mode,
        cipher: SnellCipher,
        key: Vec<u8>,
        salt: Vec<u8>,
        shaping_key: Option<[u8; 32]>,
    ) -> Self {
        Self {
            inner,
            version: 6,
            v6_mode,
            cipher,
            key,
            shaping_key,
            nonce: 0,
            frame_seq: 0,
            salt: Some(salt),
            first_frame: true,
        }
    }

    fn new_v6_raw(inner: W) -> Self {
        Self {
            inner,
            version: 6,
            v6_mode: SnellV6Mode::UnsafeRaw,
            cipher: SnellCipher::Aes128Gcm,
            key: Vec::new(),
            shaping_key: None,
            nonce: 0,
            frame_seq: 0,
            salt: None,
            first_frame: true,
        }
    }

    fn next_nonce(&mut self) -> Result<u64> {
        let n = self.nonce;
        self.nonce = self
            .nonce
            .checked_add(1)
            .ok_or_else(|| anyhow!("snell: tx nonce overflow"))?;
        Ok(n)
    }

    fn next_frame_seq(&mut self) -> Result<u64> {
        let s = self.frame_seq;
        self.frame_seq = self
            .frame_seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("snell: tx frame_seq overflow"))?;
        Ok(s)
    }

    async fn write_frame(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > MAX_PAYLOAD_LEN {
            return Err(anyhow!(
                "snell: frame payload {} exceeds max {MAX_PAYLOAD_LEN}",
                data.len()
            ));
        }
        let mut wire_buf =
            Vec::with_capacity(self.salt.as_ref().map_or(0, |s| s.len()) + 64 + data.len());
        if let Some(salt) = self.salt.take() {
            wire_buf.extend_from_slice(&salt);
        }

        if self.version <= 3 {
            let n0 = self.next_nonce()?;
            let enc_len = self
                .cipher
                .encrypt(&self.key, n0, &(data.len() as u16).to_be_bytes())?;
            let n1 = self.next_nonce()?;
            let enc_payload = self.cipher.encrypt(&self.key, n1, data)?;
            wire_buf.extend_from_slice(&enc_len);
            wire_buf.extend_from_slice(&enc_payload);
        } else if self.version == 6 && self.v6_mode == SnellV6Mode::UnsafeRaw {
            let _seq = self.next_frame_seq()?;
            let pay_be = (data.len() as u16).to_be_bytes();
            let hdr = [
                0x06,
                V6_MODE_UNSAFE_RAW,
                0x00,
                0x00,
                0x00,
                pay_be[0],
                pay_be[1],
            ];
            wire_buf.extend_from_slice(&hdr);
            wire_buf.extend_from_slice(data);
        } else if self.version == 6 {
            let seq = self.next_frame_seq()?;
            let pad_len = match self.v6_mode {
                SnellV6Mode::Default => {
                    let sk = self
                        .shaping_key
                        .as_ref()
                        .ok_or_else(|| anyhow!("snell v6 default: missing shaping key"))?;
                    v6_shaping_params(sk, seq).0
                }
                SnellV6Mode::Unshaped => 0,
                SnellV6Mode::UnsafeRaw => unreachable!(),
            };
            let pad_be = (pad_len as u16).to_be_bytes();
            let pay_be = (data.len() as u16).to_be_bytes();
            let hdr = [
                0x06,
                self.v6_mode.wire_byte(),
                0x00,
                pad_be[0],
                pad_be[1],
                pay_be[0],
                pay_be[1],
            ];
            let n0 = self.next_nonce()?;
            let enc_hdr = self.cipher.encrypt(&self.key, n0, &hdr)?;
            let mut padding = vec![0u8; pad_len];
            if pad_len > 0 {
                rand::thread_rng().fill_bytes(&mut padding);
            }
            let n1 = self.next_nonce()?;
            let mut payload_ct = self.cipher.encrypt(&self.key, n1, data)?;
            if pad_len > 0 {
                swap_padding(&mut padding, &mut payload_ct);
            }

            wire_buf.extend_from_slice(&enc_hdr);
            wire_buf.extend_from_slice(&padding);
            wire_buf.extend_from_slice(&payload_ct);
        } else {
            let pad_len: usize = {
                let mut rng = rand::thread_rng();
                if self.first_frame {
                    self.first_frame = false;
                    rng.gen_range(0x100usize..=0x1FFusize)
                } else {
                    rng.gen_range(0usize..=64usize)
                }
            };
            let pad_be = (pad_len as u16).to_be_bytes();
            let pay_be = (data.len() as u16).to_be_bytes();
            let hdr = [0x04, 0x00, 0x00, pad_be[0], pad_be[1], pay_be[0], pay_be[1]];
            let n0 = self.next_nonce()?;
            let enc_hdr = self.cipher.encrypt(&self.key, n0, &hdr)?;
            let mut padding = vec![0u8; pad_len];
            if pad_len > 0 {
                rand::thread_rng().fill_bytes(&mut padding);
            }
            let n1 = self.next_nonce()?;
            let mut payload_ct = self.cipher.encrypt(&self.key, n1, data)?;
            swap_padding(&mut padding, &mut payload_ct);

            wire_buf.extend_from_slice(&enc_hdr);
            wire_buf.extend_from_slice(&padding);
            wire_buf.extend_from_slice(&payload_ct);
        }

        self.inner.write_all(&wire_buf).await?;
        self.inner.flush().await?;
        Ok(())
    }

    async fn write_bytes(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let cap = if self.version == 6 && self.v6_mode == SnellV6Mode::Default {
                let sk = self
                    .shaping_key
                    .as_ref()
                    .ok_or_else(|| anyhow!("snell v6 default: missing shaping key"))?;
                v6_shaping_params(sk, self.frame_seq).1
            } else {
                MAX_PAYLOAD_LEN
            };
            let take = data.len().min(cap);
            self.write_frame(&data[..take]).await?;
            data = &data[take..];
        }
        Ok(())
    }

    async fn write_eof_frame(&mut self) -> Result<()> {
        self.write_frame(&[]).await
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await?;
        Ok(())
    }
}

/// Byte-stream reader over Snell frames (for UDP-over-TCP datagram parsing).
struct SnellByteReader<R> {
    frames: SnellFrameReader<R>,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: AsyncRead + Unpin> SnellByteReader<R> {
    fn new(frames: SnellFrameReader<R>, initial: Vec<u8>) -> Self {
        Self {
            frames,
            buf: initial,
            pos: 0,
        }
    }

    async fn fill(&mut self) -> Result<bool> {
        self.buf.clear();
        self.pos = 0;
        match self.frames.read_frame().await? {
            None => Ok(false),
            Some(f) if f.is_empty() => Ok(false),
            Some(f) => {
                self.buf = f;
                Ok(true)
            }
        }
    }

    async fn read_exact_or_eof(&mut self, out: &mut [u8]) -> Result<bool> {
        let mut filled = 0;
        while filled < out.len() {
            if self.pos < self.buf.len() {
                let take = (out.len() - filled).min(self.buf.len() - self.pos);
                out[filled..filled + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                filled += take;
            } else if !self.fill().await? {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(anyhow!(
                    "snell: unexpected EOF mid-datagram ({filled}/{})",
                    out.len()
                ));
            }
        }
        Ok(true)
    }

    async fn read_exact(&mut self, out: &mut [u8]) -> Result<()> {
        if !self.read_exact_or_eof(out).await? {
            return Err(anyhow!("snell: unexpected EOF"));
        }
        Ok(())
    }
}

// ============================================================================
// Obfs Layer (simple-obfs HTTP & TLS)
// ============================================================================

async fn read_http_head_buffered<R: AsyncRead + Unpin>(r: &mut R) -> Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            let leftover = buf[head_end..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= MAX_HTTP_HEAD {
            return Err(anyhow!(
                "snell obfs http: header exceeds {MAX_HTTP_HEAD} bytes"
            ));
        }
        let max_read = (MAX_HTTP_HEAD - buf.len()).min(tmp.len());
        let n = r.read(&mut tmp[..max_read]).await?;
        if n == 0 {
            return Err(anyhow!("snell obfs http: unexpected EOF reading header"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn obfs_http_client(mut wire: BoxStream, host: &str) -> Result<BoxStream> {
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let key_b64 = STANDARD.encode(key_raw);
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key_b64}\r\n\r\n"
    );
    wire.write_all(req.as_bytes()).await?;
    wire.flush().await?;

    // Strip the server's HTTP 101 response head lazily on the read path so
    // pipelined client salt + request header can proceed immediately without
    // deadlocking against servers that delay 101 until first payload.
    Ok(bridged(move |far| async move {
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let c2s = async move {
            let _ = tokio::io::copy(&mut far_r, &mut wire_w).await;
            let _ = wire_w.shutdown().await;
        };
        let s2c = async move {
            match read_http_head_buffered(&mut wire_r).await {
                Ok((head, leftover)) => {
                    if !head.starts_with("HTTP/") {
                        tracing::debug!("snell obfs http client: invalid response line");
                        let _ = far_w.shutdown().await;
                        return;
                    }
                    if !leftover.is_empty() && far_w.write_all(&leftover).await.is_err() {
                        return;
                    }
                    let _ = tokio::io::copy(&mut wire_r, &mut far_w).await;
                    let _ = far_w.shutdown().await;
                }
                Err(e) => {
                    tracing::debug!("snell obfs http client response read error: {e}");
                    let _ = far_w.shutdown().await;
                }
            }
        };
        tokio::join!(c2s, s2c);
    }))
}

async fn obfs_http_server(mut wire: BoxStream) -> Result<BoxStream> {
    let (head, leftover) = read_http_head_buffered(&mut wire).await?;
    let mut ws_key: Option<String> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                let val = v.trim();
                if !val.is_empty() {
                    ws_key = Some(val.to_string());
                }
            }
        }
    }
    let resp = if let Some(key) = ws_key {
        let mut h = Sha1::new();
        h.update(key.as_bytes());
        h.update(WS_GUID.as_bytes());
        let accept = STANDARD.encode(h.finalize());
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )
    } else {
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
            .to_string()
    };
    wire.write_all(resp.as_bytes()).await?;
    wire.flush().await?;
    Ok(PrefixStream::wrap(leftover, wire))
}

fn build_fake_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);

    // SNI extension (type 0x0000)
    let mut sni_ext = Vec::with_capacity(9 + sni_bytes.len());
    sni_ext.extend_from_slice(&[0x00, 0x00]); // ext type: server_name
    sni_ext.extend_from_slice(&((sni_bytes.len() + 5) as u16).to_be_bytes());
    sni_ext.extend_from_slice(&((sni_bytes.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    let ciphers: &[u8] = &[
        0xC0, 0x2F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xCC, 0xA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xCC, 0xA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    ];

    let mut body = Vec::with_capacity(128 + sni_ext.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&random);
    body.push(32); // session_id len
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // HandshakeType::ClientHello
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]); // Handshake, TLS 1.0 record ver
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn build_fake_server_flight() -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id);

    let mut sh_body = Vec::with_capacity(72);
    sh_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    sh_body.extend_from_slice(&random);
    sh_body.push(32);
    sh_body.extend_from_slice(&session_id);
    sh_body.extend_from_slice(&[0xC0, 0x2F]); // chosen cipher
    sh_body.push(0x00); // compression: null
    sh_body.extend_from_slice(&[0x00, 0x00]); // extensions len = 0

    let sh_len = sh_body.len();
    let mut out = Vec::with_capacity(5 + 4 + sh_len + 6 + 5 + 40);

    // 1. ServerHello record (0x16 0x0303)
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&((4 + sh_len) as u16).to_be_bytes());
    out.push(0x02); // HandshakeType::ServerHello
    out.push(((sh_len >> 16) & 0xFF) as u8);
    out.push(((sh_len >> 8) & 0xFF) as u8);
    out.push((sh_len & 0xFF) as u8);
    out.extend_from_slice(&sh_body);

    // 2. ChangeCipherSpec record (0x14 0x0303)
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // 3. AppData Finished-looking record (0x17 0x0303, 40 random bytes)
    let mut fin = [0u8; 40];
    rng.fill_bytes(&mut fin);
    out.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 40]);
    out.extend_from_slice(&fin);
    out
}

async fn read_tls_record<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    if !read_exact_or_eof(r, &mut hdr).await? {
        return Ok(None);
    }
    let content_type = hdr[0];
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_RECORD_LEN {
        return Err(anyhow!(
            "snell obfs tls: record length {len} exceeds max {MAX_TLS_RECORD_LEN}"
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some((content_type, payload)))
}

fn tls_appdata_bridge(wire: BoxStream) -> BoxStream {
    bridged(move |far| async move {
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let write_task = async move {
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) => {
                        let _ = wire_w.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let len_be = (n as u16).to_be_bytes();
                        let mut rec = Vec::with_capacity(5 + n);
                        rec.extend_from_slice(&[0x17, 0x03, 0x03, len_be[0], len_be[1]]);
                        rec.extend_from_slice(&buf[..n]);
                        if wire_w.write_all(&rec).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        };
        let read_task = async move {
            loop {
                match read_tls_record(&mut wire_r).await {
                    Ok(None) => {
                        let _ = far_w.shutdown().await;
                        break;
                    }
                    Ok(Some((0x15, _))) => {
                        // TLS Alert -> treat as clean EOF
                        let _ = far_w.shutdown().await;
                        break;
                    }
                    Ok(Some((0x17, data))) => {
                        if far_w.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some((ct, _))) => {
                        tracing::debug!("snell obfs tls: unexpected record type {ct:#x}");
                        let _ = far_w.shutdown().await;
                        break;
                    }
                    Err(e) => {
                        tracing::debug!("snell obfs tls read error: {e}");
                        let _ = far_w.shutdown().await;
                        break;
                    }
                }
            }
        };
        tokio::join!(write_task, read_task);
    })
}

async fn obfs_tls_client(mut wire: BoxStream, sni: &str) -> Result<BoxStream> {
    let ch = build_fake_client_hello(sni);
    wire.write_all(&ch).await?;
    wire.flush().await?;

    // Expect ServerHello (0x16), ChangeCipherSpec (0x14), AppData Finished (0x17)
    for expected in [0x16u8, 0x14u8, 0x17u8] {
        let Some((ct, _)) = read_tls_record(&mut wire).await? else {
            return Err(anyhow!("snell obfs tls client: EOF during handshake"));
        };
        if ct != expected {
            return Err(anyhow!(
                "snell obfs tls client: expected record {expected:#x}, got {ct:#x}"
            ));
        }
    }
    Ok(tls_appdata_bridge(wire))
}

async fn obfs_tls_server(mut wire: BoxStream) -> Result<BoxStream> {
    let Some((ct, body)) = read_tls_record(&mut wire).await? else {
        return Err(anyhow!("snell obfs tls server: EOF reading ClientHello"));
    };
    if ct != 0x16 || body.len() < 42 || body[0] != 0x01 {
        return Err(anyhow!("snell obfs tls server: invalid ClientHello record"));
    }
    let flight = build_fake_server_flight();
    wire.write_all(&flight).await?;
    wire.flush().await?;
    Ok(tls_appdata_bridge(wire))
}

async fn apply_obfs_client(wire: BoxStream, mode: ObfsMode, host: &str) -> Result<BoxStream> {
    match mode {
        ObfsMode::None => Ok(wire),
        ObfsMode::Http => obfs_http_client(wire, host).await,
        ObfsMode::Tls => obfs_tls_client(wire, host).await,
    }
}

async fn apply_obfs_server(wire: BoxStream, mode: ObfsMode) -> Result<BoxStream> {
    match mode {
        ObfsMode::None => Ok(wire),
        ObfsMode::Http => obfs_http_server(wire).await,
        ObfsMode::Tls => obfs_tls_server(wire).await,
    }
}

// ============================================================================
// Snell Request Header & UDP Datagram Encoding
// ============================================================================

fn parse_host_port(host: String, port: u16) -> Addr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Addr::Socket(SocketAddr::new(ip, port))
    } else {
        Addr::Domain(host, port)
    }
}

fn encode_connect_header(cmd: u8, dest: &Addr, userkey: Option<&str>) -> Result<Vec<u8>> {
    let host = dest.host();
    if host.is_empty() || host.len() > 255 {
        return Err(anyhow!(
            "snell: invalid destination host length {}",
            host.len()
        ));
    }
    let uk = userkey.map(str::as_bytes).unwrap_or(&[]);
    if uk.len() > V6_USERKEY_MAX_LEN {
        return Err(anyhow!("snell: userkey exceeds {V6_USERKEY_MAX_LEN} bytes"));
    }
    let mut out = Vec::with_capacity(6 + uk.len() + host.len());
    out.push(0x01); // request header version
    out.push(cmd);
    out.push(uk.len() as u8); // client_id / v6 userkey length prefix
    out.extend_from_slice(uk);
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&dest.port().to_be_bytes());
    Ok(out)
}

fn encode_udp_header(userkey: Option<&str>) -> Result<Vec<u8>> {
    let uk = userkey.map(str::as_bytes).unwrap_or(&[]);
    if uk.len() > V6_USERKEY_MAX_LEN {
        return Err(anyhow!("snell: userkey exceeds {V6_USERKEY_MAX_LEN} bytes"));
    }
    let mut out = Vec::with_capacity(3 + uk.len());
    out.push(0x01);
    out.push(CMD_UDP_OVER_TCP);
    out.push(uk.len() as u8);
    out.extend_from_slice(uk);
    Ok(out)
}

#[derive(Debug)]
enum SnellReq {
    Connect { dest: Addr, reuse: bool },
    Ping,
    UdpOverTcp,
}

async fn ensure_bytes<R: AsyncRead + Unpin>(
    frames: &mut SnellFrameReader<R>,
    buf: &mut Vec<u8>,
    needed: usize,
    allow_eof_if_empty: bool,
) -> Result<bool> {
    while buf.len() < needed {
        match frames.read_frame().await? {
            None => {
                if allow_eof_if_empty && buf.is_empty() {
                    return Ok(false);
                }
                return Err(anyhow!("snell: unexpected EOF reading request header"));
            }
            Some(f) if f.is_empty() => {
                if allow_eof_if_empty && buf.is_empty() {
                    // Ignore stray zero-length marker between requests.
                    continue;
                }
                return Err(anyhow!("snell: zero-length frame mid-request header"));
            }
            Some(f) => {
                if buf.len() + f.len() > MAX_PAYLOAD_LEN * 2 {
                    return Err(anyhow!("snell: request header buffer overflow"));
                }
                buf.extend_from_slice(&f);
            }
        }
    }
    Ok(true)
}

async fn read_request_header<R: AsyncRead + Unpin>(
    frames: &mut SnellFrameReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Option<(Vec<u8>, SnellReq)>> {
    if !ensure_bytes(frames, buf, 3, true).await? {
        return Ok(None);
    }
    let ver = buf[0];
    if ver != 0x01 {
        return Err(anyhow!(
            "snell: unsupported request header version {ver:#x}"
        ));
    }
    let cmd = buf[1];
    let client_id_len = buf[2] as usize;
    let after_cid = 3 + client_id_len;
    ensure_bytes(frames, buf, after_cid, false).await?;
    let client_id = buf[3..after_cid].to_vec();

    match cmd {
        CMD_PING => {
            buf.drain(..after_cid);
            Ok(Some((client_id, SnellReq::Ping)))
        }
        CMD_UDP_OVER_TCP => {
            buf.drain(..after_cid);
            Ok(Some((client_id, SnellReq::UdpOverTcp)))
        }
        CMD_CONNECT | CMD_CONNECT_REUSE => {
            ensure_bytes(frames, buf, after_cid + 1, false).await?;
            let host_len = buf[after_cid] as usize;
            if host_len == 0 {
                return Err(anyhow!("snell: empty destination host"));
            }
            let total = after_cid + 1 + host_len + 2;
            ensure_bytes(frames, buf, total, false).await?;
            let host = String::from_utf8(buf[after_cid + 1..after_cid + 1 + host_len].to_vec())
                .map_err(|_| anyhow!("snell: invalid utf-8 destination host"))?;
            let port = u16::from_be_bytes([buf[total - 2], buf[total - 1]]);
            buf.drain(..total);
            Ok(Some((
                client_id,
                SnellReq::Connect {
                    dest: parse_host_port(host, port),
                    reuse: cmd == CMD_CONNECT_REUSE,
                },
            )))
        }
        other => Err(anyhow!("snell: unknown request command {other:#x}")),
    }
}

fn encode_udp_datagram(addr: &Addr, data: &[u8]) -> Result<Vec<u8>> {
    let host = addr.host();
    if host.is_empty() || host.len() > 255 {
        return Err(anyhow!("snell udp: invalid host length {}", host.len()));
    }
    if data.len() > MAX_UDP_DATAGRAM_LEN {
        return Err(anyhow!(
            "snell udp: datagram length {} exceeds max {MAX_UDP_DATAGRAM_LEN}",
            data.len()
        ));
    }
    let mut out = Vec::with_capacity(1 + host.len() + 2 + 2 + data.len());
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&addr.port().to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

async fn read_udp_datagram<R: AsyncRead + Unpin>(
    reader: &mut SnellByteReader<R>,
) -> Result<Option<(Addr, Vec<u8>)>> {
    let mut hlen_buf = [0u8; 1];
    if !reader.read_exact_or_eof(&mut hlen_buf).await? {
        return Ok(None);
    }
    let hlen = hlen_buf[0] as usize;
    if hlen == 0 {
        return Err(anyhow!("snell udp: empty host"));
    }
    let mut host_bytes = vec![0u8; hlen];
    reader.read_exact(&mut host_bytes).await?;
    let host =
        String::from_utf8(host_bytes).map_err(|_| anyhow!("snell udp: invalid utf-8 host"))?;
    let mut port_and_len = [0u8; 4];
    reader.read_exact(&mut port_and_len).await?;
    let port = u16::from_be_bytes([port_and_len[0], port_and_len[1]]);
    let dlen = u16::from_be_bytes([port_and_len[2], port_and_len[3]]) as usize;
    let mut data = vec![0u8; dlen];
    if dlen > 0 {
        reader.read_exact(&mut data).await?;
    }
    Ok(Some((parse_host_port(host, port), data)))
}

// ============================================================================
// Outbound
// ============================================================================

struct SnellOutbound {
    cfg: SnellOutboundCfg,
    detour: Option<OutboundRef>,
}

impl SnellOutbound {
    async fn dial_transport(&self) -> Result<BoxStream> {
        let raw: BoxStream = match &self.detour {
            Some(d) => d.dial_tcp(&self.cfg.server).await?,
            None => {
                let sa = self.cfg.server.resolve().await?;
                Box::pin(connect_tcp(sa).await?)
            }
        };
        apply_obfs_client(raw, self.cfg.obfs_mode, &self.cfg.obfs_host).await
    }

    async fn open_snell_channel(
        &self,
        first_header: &[u8],
    ) -> Result<(
        tokio::io::ReadHalf<BoxStream>,
        SnellFrameWriter<tokio::io::WriteHalf<BoxStream>>,
    )> {
        let wire = self.dial_transport().await?;
        let (wire_r, wire_w) = tokio::io::split(wire);
        let mut snell_w = if self.cfg.version == 6 && self.cfg.v6_mode == SnellV6Mode::UnsafeRaw {
            SnellFrameWriter::new_v6_raw(wire_w)
        } else {
            let cipher = SnellCipher::for_version(self.cfg.version);
            let mut client_salt = vec![0u8; cipher.salt_len()];
            rand::thread_rng().fill_bytes(&mut client_salt);
            let enc_key = derive_key(&self.cfg.psk, &client_salt, self.cfg.version)?;
            if self.cfg.version == 6 {
                let shaping_key = (self.cfg.v6_mode == SnellV6Mode::Default)
                    .then(|| derive_v6_shaping_key(&self.cfg.psk, &client_salt));
                SnellFrameWriter::new_v6(
                    wire_w,
                    self.cfg.v6_mode,
                    cipher,
                    enc_key,
                    client_salt,
                    shaping_key,
                )
            } else {
                SnellFrameWriter::new(wire_w, self.cfg.version, cipher, enc_key, client_salt)
            }
        };
        snell_w.write_frame(first_header).await?;
        Ok((wire_r, snell_w))
    }
}

struct SnellUdpSession {
    writer: Mutex<SnellFrameWriter<tokio::io::WriteHalf<BoxStream>>>,
    rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for SnellUdpSession {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

#[async_trait]
impl UdpSession for SnellUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let encoded = encode_udp_datagram(dest, data)?;
        let mut w = self.writer.lock().await;
        w.write_bytes(&encoded).await
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("snell udp session closed"))
    }
}

#[async_trait]
impl Outbound for SnellOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> &str {
        "snell"
    }

    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        if self.cfg.network == NetworkMode::Udp {
            return Err(anyhow!(
                "snell outbound '{}': tcp disabled by network=\"udp\"",
                self.cfg.tag
            ));
        }
        let cmd = if self.cfg.reuse {
            CMD_CONNECT_REUSE
        } else {
            CMD_CONNECT
        };
        let hdr = encode_connect_header(cmd, dest, self.cfg.userkey.as_deref())?;
        let (mut wire_r, mut snell_w) =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.open_snell_channel(&hdr))
                .await
                .map_err(|_| anyhow!("snell outbound '{}': handshake timed out", self.cfg.tag))??;

        let version = self.cfg.version;
        let v6_mode = self.cfg.v6_mode;
        let cipher = SnellCipher::for_version(version);
        let salt_len = cipher.salt_len();
        let psk = self.cfg.psk.clone();

        Ok(bridged(move |far| async move {
            let (mut far_r, mut far_w) = tokio::io::split(far);
            let write_task = async move {
                let mut buf = vec![0u8; MAX_PAYLOAD_LEN];
                loop {
                    match far_r.read(&mut buf).await {
                        Ok(0) => {
                            let _ = snell_w.write_eof_frame().await;
                            let _ = snell_w.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if let Err(e) = snell_w.write_bytes(&buf[..n]).await {
                                tracing::debug!("snell client write error: {e}");
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            };
            let read_task = async move {
                let mut snell_r = if version == 6 && v6_mode == SnellV6Mode::UnsafeRaw {
                    SnellFrameReader::new_v6_raw(wire_r)
                } else {
                    let mut server_salt = vec![0u8; salt_len];
                    if let Err(e) = wire_r.read_exact(&mut server_salt).await {
                        tracing::debug!("snell client salt read failed: {e}");
                        let _ = far_w.shutdown().await;
                        return false;
                    }
                    let dec_key = match derive_key(&psk, &server_salt, version) {
                        Ok(k) => k,
                        Err(e) => {
                            tracing::debug!("snell client kdf error: {e}");
                            let _ = far_w.shutdown().await;
                            return false;
                        }
                    };
                    if version == 6 {
                        let shaping_key = (v6_mode == SnellV6Mode::Default)
                            .then(|| derive_v6_shaping_key(&psk, &server_salt));
                        SnellFrameReader::new_v6(wire_r, v6_mode, cipher, dec_key, shaping_key)
                    } else {
                        SnellFrameReader::new(wire_r, version, cipher, dec_key)
                    }
                };
                loop {
                    match snell_r.read_frame().await {
                        Ok(Some(plain)) if plain.is_empty() => {
                            let _ = far_w.shutdown().await;
                            return true;
                        }
                        Ok(Some(plain)) => {
                            if far_w.write_all(&plain).await.is_err() {
                                return false;
                            }
                        }
                        Ok(None) => {
                            let _ = far_w.shutdown().await;
                            return true;
                        }
                        Err(e) => {
                            tracing::debug!("snell client frame read error: {e}");
                            let _ = far_w.shutdown().await;
                            return false;
                        }
                    }
                }
            };

            tokio::pin!(write_task);
            tokio::pin!(read_task);
            let mut write_done = false;
            let mut read_done = false;
            while !(write_done && read_done) {
                tokio::select! {
                    _ = &mut write_task, if !write_done => {
                        write_done = true;
                    }
                    ok = &mut read_task, if !read_done => {
                        read_done = true;
                        if !ok {
                            break;
                        }
                    }
                }
            }
        }))
    }

    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if self.cfg.version <= 2 {
            return Err(anyhow!(
                "snell outbound '{}': UDP unsupported in version {} (requires v3-v6)",
                self.cfg.tag,
                self.cfg.version
            ));
        }
        if self.cfg.network == NetworkMode::Tcp {
            return Err(anyhow!(
                "snell outbound '{}': udp disabled by network=\"tcp\"",
                self.cfg.tag
            ));
        }
        let hdr = encode_udp_header(self.cfg.userkey.as_deref())?;
        let (mut wire_r, snell_w) =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, self.open_snell_channel(&hdr))
                .await
                .map_err(|_| {
                    anyhow!("snell outbound '{}': udp handshake timed out", self.cfg.tag)
                })??;

        let version = self.cfg.version;
        let v6_mode = self.cfg.v6_mode;
        let cipher = SnellCipher::for_version(version);
        let salt_len = cipher.salt_len();
        let psk = self.cfg.psk.clone();

        let (tx, rx) = mpsc::channel(64);
        let reader_task = tokio::spawn(async move {
            let frames = if version == 6 && v6_mode == SnellV6Mode::UnsafeRaw {
                SnellFrameReader::new_v6_raw(wire_r)
            } else {
                let mut server_salt = vec![0u8; salt_len];
                if wire_r.read_exact(&mut server_salt).await.is_err() {
                    return;
                }
                let Ok(dec_key) = derive_key(&psk, &server_salt, version) else {
                    return;
                };
                if version == 6 {
                    let shaping_key = (v6_mode == SnellV6Mode::Default)
                        .then(|| derive_v6_shaping_key(&psk, &server_salt));
                    SnellFrameReader::new_v6(wire_r, v6_mode, cipher, dec_key, shaping_key)
                } else {
                    SnellFrameReader::new(wire_r, version, cipher, dec_key)
                }
            };
            let mut reader = SnellByteReader::new(frames, Vec::new());
            while let Ok(Some(pkt)) = read_udp_datagram(&mut reader).await {
                if tx.send(pkt).await.is_err() {
                    break;
                }
            }
        });

        Ok(Box::new(SnellUdpSession {
            writer: Mutex::new(snell_w),
            rx: Mutex::new(rx),
            reader_task,
        }))
    }
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "snell" {
        return Ok(None);
    }
    let detour = match s_strict(v, "detour", "snell outbound")?.filter(|x| !x.is_empty()) {
        Some(tag) => Some(reg.get(tag).map_err(|_| {
            anyhow!(
                "snell outbound {}: detour outbound not found: {tag}",
                tag_of(v)
            )
        })?),
        None => None,
    };
    let cfg = parse_outbound_cfg(v, detour.is_some())?;
    crate::validate::validate_outbound_schema_for_kind("snell", v, "snell outbound")?;
    if cfg.version == 6 && cfg.v6_mode == SnellV6Mode::UnsafeRaw {
        tracing::warn!(
            "snell v6 outbound '{}': mode \"unsafe-raw\" disables encryption and traffic shaping — use ONLY inside an already-encrypted trusted tunnel",
            cfg.tag
        );
    }
    Ok(Some(Arc::new(SnellOutbound { cfg, detour })))
}

// ============================================================================
// Inbound
// ============================================================================

pub fn validate_inbound(v: &Value) -> Result<()> {
    let _ = parse_inbound_cfg(v)?;
    crate::validate::validate_inbound_schema_for_kind("snell", v, "snell inbound")?;
    Ok(())
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<()> {
    let cfg = Arc::new(parse_inbound_cfg(&v)?);
    crate::validate::validate_inbound_schema_for_kind("snell", &v, "snell inbound")?;
    if cfg.version == 6 && cfg.v6_mode == SnellV6Mode::UnsafeRaw {
        tracing::warn!(
            "snell v6 inbound '{}': mode \"unsafe-raw\" disables encryption and traffic shaping — use ONLY inside an already-encrypted trusted tunnel",
            cfg.tag
        );
    }
    let listen = parse_listen_ip(&v, "snell inbound", "0.0.0.0")?;
    let port = u_strict_range(&v, "listen_port", "snell inbound", 1, 65535)?
        .ok_or_else(|| anyhow!("snell inbound: missing required field 'listen_port'"))?
        as u16;
    let bind = SocketAddr::new(listen, port);
    let listener = TcpListener::bind(bind).await?;
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let Some(pending) = crate::relay::try_acquire_pending() else {
            drop(tcp);
            continue;
        };
        let cfg = cfg.clone();
        let router = router.clone();
        tokio::spawn(crate::relay::with_pending(pending, async move {
            let wire: BoxStream = Box::pin(tcp);
            if let Err(e) = handle_conn(wire, cfg, router).await {
                tracing::debug!("snell inbound conn ended: {e}");
            }
        }));
    }
}

pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let cfg = Arc::new(parse_inbound_cfg(v)?);
    crate::validate::validate_inbound_schema_for_kind("snell", v, "snell inbound")?;
    if cfg.version == 6 && cfg.v6_mode == SnellV6Mode::UnsafeRaw {
        tracing::warn!(
            "snell v6 inbound '{}': mode \"unsafe-raw\" disables encryption and traffic shaping — use ONLY inside an already-encrypted trusted tunnel",
            cfg.tag
        );
    }
    handle_conn(stream, cfg, router).await
}

fn trial_decrypt_first_header(
    psks: &[String],
    client_salt: &[u8],
    first_hdr_ct: &[u8],
    version: u8,
    v6_mode: SnellV6Mode,
    cipher: SnellCipher,
) -> Option<(String, Vec<u8>)> {
    for psk in psks {
        let Ok(dec_key) = derive_key(psk, client_salt, version) else {
            continue;
        };
        let Ok(plain) = cipher.decrypt(&dec_key, 0, first_hdr_ct) else {
            continue;
        };
        let valid = if version <= 3 {
            plain.len() == 2
                && (u16::from_be_bytes([plain[0], plain[1]]) as usize) <= MAX_PAYLOAD_LEN
        } else if version == 6 {
            match parse_v6_header(&plain, v6_mode) {
                Ok((pad_len, _)) => {
                    if v6_mode == SnellV6Mode::Default {
                        let sk = derive_v6_shaping_key(psk, client_salt);
                        pad_len == v6_shaping_params(&sk, 0).0
                    } else {
                        true
                    }
                }
                Err(_) => false,
            }
        } else {
            parse_v4_header(&plain).is_ok()
        };
        if valid {
            return Some((psk.clone(), dec_key));
        }
    }
    None
}

async fn server_handshake(
    wire: BoxStream,
    cfg: &SnellInboundCfg,
) -> Result<(
    SnellFrameReader<tokio::io::ReadHalf<BoxStream>>,
    SnellFrameWriter<tokio::io::WriteHalf<BoxStream>>,
    Vec<u8>,
    Option<SnellReq>,
)> {
    let mut wire = apply_obfs_server(wire, cfg.obfs_mode).await?;

    let (mut snell_r, snell_w) = if cfg.version == 6 && cfg.v6_mode == SnellV6Mode::UnsafeRaw {
        let (wire_r, wire_w) = tokio::io::split(wire);
        (
            SnellFrameReader::new_v6_raw(wire_r),
            SnellFrameWriter::new_v6_raw(wire_w),
        )
    } else {
        let cipher = SnellCipher::for_version(cfg.version);
        let salt_len = cipher.salt_len();

        let mut client_salt = vec![0u8; salt_len];
        wire.read_exact(&mut client_salt).await?;

        let hdr_ct_len = if cfg.version <= 3 {
            2 + AEAD_TAG_LEN
        } else {
            7 + AEAD_TAG_LEN
        };
        let mut first_hdr_ct = vec![0u8; hdr_ct_len];
        wire.read_exact(&mut first_hdr_ct).await?;

        let (winning_psk, dec_key) = trial_decrypt_first_header(
            &cfg.psks,
            &client_salt,
            &first_hdr_ct,
            cfg.version,
            cfg.v6_mode,
            cipher,
        )
        .ok_or_else(|| anyhow!("snell inbound: authentication failed (no matching psk)"))?;

        let mut server_salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut server_salt);
        let enc_key = derive_key(&winning_psk, &server_salt, cfg.version)?;

        let wire = PrefixStream::wrap(first_hdr_ct, wire);
        let (wire_r, wire_w) = tokio::io::split(wire);
        if cfg.version == 6 {
            let rx_shaping = (cfg.v6_mode == SnellV6Mode::Default)
                .then(|| derive_v6_shaping_key(&winning_psk, &client_salt));
            let tx_shaping = (cfg.v6_mode == SnellV6Mode::Default)
                .then(|| derive_v6_shaping_key(&winning_psk, &server_salt));
            (
                SnellFrameReader::new_v6(wire_r, cfg.v6_mode, cipher, dec_key, rx_shaping),
                SnellFrameWriter::new_v6(
                    wire_w,
                    cfg.v6_mode,
                    cipher,
                    enc_key,
                    server_salt,
                    tx_shaping,
                ),
            )
        } else {
            (
                SnellFrameReader::new(wire_r, cfg.version, cipher, dec_key),
                SnellFrameWriter::new(wire_w, cfg.version, cipher, enc_key, server_salt),
            )
        }
    };

    let mut buf = Vec::new();
    let first_req = match read_request_header(&mut snell_r, &mut buf).await? {
        Some((cid, req)) => {
            verify_v6_userkey(cfg, &cid)?;
            Some(req)
        }
        None => None,
    };
    Ok((snell_r, snell_w, buf, first_req))
}

async fn handle_conn(
    wire: BoxStream,
    cfg: Arc<SnellInboundCfg>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let (mut snell_r, mut snell_w, mut buf, first_req) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, server_handshake(wire, &cfg))
            .await
            .map_err(|_| anyhow!("snell inbound: handshake timed out"))??;

    let mut next_req = first_req;
    // Ping/reuse/UDP associations never enter the metered relay, so
    // they take an established permit explicitly (and release the
    // pending slot + handshake deadline) instead of holding a
    // pending slot forever or being killed at 180s.
    let mut established: Option<tokio::sync::OwnedSemaphorePermit> = None;
    macro_rules! establish {
        () => {
            if established.is_none() {
                established = Some(
                    crate::relay::try_acquire_established()
                        .ok_or_else(crate::relay::quota_error)?,
                );
                crate::relay::release_pending();
            }
        };
    }
    loop {
        let Some(req) = next_req else {
            return Ok(());
        };
        match req {
            SnellReq::Ping => {
                establish!();
                snell_w.write_eof_frame().await?;
                // Idle bound between requests: a ping-only or
                // silent reuse connection must not pin its
                // established slot forever.
                next_req = match tokio::time::timeout(
                    std::time::Duration::from_secs(900),
                    read_request_header(&mut snell_r, &mut buf),
                )
                .await
                .map_err(|_| anyhow!("snell inbound: idle between requests"))??
                {
                    Some((cid, req)) => {
                        verify_v6_userkey(&cfg, &cid)?;
                        Some(req)
                    }
                    None => None,
                };
            }
            SnellReq::Connect { dest, reuse: false } => {
                if cfg.network == NetworkMode::Udp {
                    return Err(anyhow!(
                        "snell inbound '{}': tcp disabled by network=\"udp\"",
                        cfg.tag
                    ));
                }
                let deframed = bridged(move |far| async move {
                    let (mut far_r, mut far_w) = tokio::io::split(far);
                    let u2c = async move {
                        let mut tmp = vec![0u8; MAX_PAYLOAD_LEN];
                        loop {
                            match far_r.read(&mut tmp).await {
                                Ok(0) => {
                                    let _ = snell_w.write_eof_frame().await;
                                    let _ = snell_w.shutdown().await;
                                    break;
                                }
                                Ok(n) => {
                                    if snell_w.write_bytes(&tmp[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    };
                    let c2u = async move {
                        loop {
                            match snell_r.read_frame().await {
                                Ok(Some(plain)) if plain.is_empty() => {
                                    let _ = far_w.shutdown().await;
                                    break;
                                }
                                Ok(Some(plain)) => {
                                    if far_w.write_all(&plain).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) | Err(_) => {
                                    let _ = far_w.shutdown().await;
                                    break;
                                }
                            }
                        }
                    };
                    tokio::join!(u2c, c2u);
                });
                let stream = PrefixStream::wrap(buf, deframed);
                // Reuse the permit taken for an earlier Ping/Reuse
                // request instead of double-counting at quota edge.
                return match established.take() {
                    Some(permit) => {
                        crate::proto_ss::route_and_copy_with_permit(
                            &router, &cfg.tag, &dest, stream, permit,
                        )
                        .await
                    }
                    None => crate::proto_ss::route_and_copy(&router, &cfg.tag, &dest, stream).await,
                };
            }
            SnellReq::Connect { dest, reuse: true } => {
                establish!();
                if cfg.network == NetworkMode::Udp {
                    return Err(anyhow!(
                        "snell inbound '{}': tcp disabled by network=\"udp\"",
                        cfg.tag
                    ));
                }
                let keep_going = handle_reuse_connect(
                    &router,
                    &cfg.tag,
                    &dest,
                    &mut snell_r,
                    &mut snell_w,
                    &mut buf,
                )
                .await?;
                if !keep_going {
                    return Ok(());
                }
                next_req = match tokio::time::timeout(
                    std::time::Duration::from_secs(900),
                    read_request_header(&mut snell_r, &mut buf),
                )
                .await
                .map_err(|_| anyhow!("snell inbound: idle between requests"))??
                {
                    Some((cid, req)) => {
                        verify_v6_userkey(&cfg, &cid)?;
                        Some(req)
                    }
                    None => None,
                };
            }
            SnellReq::UdpOverTcp => {
                establish!();
                let _hold = &established; // permit held for assoc lifetime
                if cfg.version <= 2 {
                    return Err(anyhow!(
                        "snell inbound '{}': UDP unsupported in version {}",
                        cfg.tag,
                        cfg.version
                    ));
                }
                if cfg.network == NetworkMode::Tcp {
                    return Err(anyhow!(
                        "snell inbound '{}': udp disabled by network=\"tcp\"",
                        cfg.tag
                    ));
                }
                return handle_udp_over_tcp(snell_r, snell_w, buf, router, cfg.tag.clone()).await;
            }
        }
    }
}

/// Proxies one logical CONNECT-reuse stream while retaining ownership of the
/// underlying Snell frame reader and writer. Returns `Ok(true)` if the Snell
/// wire remains open and synchronized for subsequent requests.
async fn handle_reuse_connect(
    router: &crate::route::Router,
    inbound_tag: &str,
    dest: &Addr,
    snell_r: &mut SnellFrameReader<tokio::io::ReadHalf<BoxStream>>,
    snell_w: &mut SnellFrameWriter<tokio::io::WriteHalf<BoxStream>>,
    buf: &mut Vec<u8>,
) -> Result<bool> {
    let (outbound, final_dest, dial_ctx) = router.route_with_ctx(inbound_tag, dest, "tcp").await?;
    let upstream = outbound.dial_tcp_ctx(&final_dest, &dial_ctx).await?;
    let (mut up_r, mut up_w) = tokio::io::split(upstream);

    let initial = std::mem::take(buf);
    // Reuse streams bypass the metered relay, so enforce the same
    // 900s no-progress idle bound here via a shared activity clock.
    let activity = crate::relay::UdpActivity::new();
    let act_c = activity.clone();
    let c2u = async move {
        let activity = act_c;
        let mut up_closed = false;
        if !initial.is_empty() && up_w.write_all(&initial).await.is_err() {
            up_closed = true;
        }
        loop {
            match snell_r.read_frame().await? {
                None => return Ok::<bool, anyhow::Error>(false),
                Some(frame) if frame.is_empty() => {
                    let _ = up_w.shutdown().await;
                    return Ok(true);
                }
                Some(frame) => {
                    activity.touch();
                    if !up_closed && up_w.write_all(&frame).await.is_err() {
                        up_closed = true;
                    }
                }
            }
        }
    };

    let act_u = activity.clone();
    let u2c = async move {
        let activity = act_u;
        let mut tmp = vec![0u8; MAX_PAYLOAD_LEN];
        loop {
            match up_r.read(&mut tmp).await {
                Ok(0) => {
                    snell_w.write_eof_frame().await?;
                    return Ok::<(), anyhow::Error>(());
                }
                Ok(n) => {
                    activity.touch();
                    snell_w.write_bytes(&tmp[..n]).await?;
                }
                Err(_) => {
                    let _ = snell_w.write_eof_frame().await;
                    return Ok(());
                }
            }
        }
    };

    let watchdog = async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            if activity.idle_for() >= std::time::Duration::from_secs(900) {
                return;
            }
        }
    };
    let joined = async { tokio::join!(c2u, u2c) };
    tokio::select! {
        (c2u_res, u2c_res) = joined => {
            u2c_res?;
            c2u_res
        }
        _ = watchdog => Err(anyhow!("snell reuse stream idle timeout")),
    }
}

async fn handle_udp_over_tcp(
    snell_r: SnellFrameReader<tokio::io::ReadHalf<BoxStream>>,
    mut snell_w: SnellFrameWriter<tokio::io::WriteHalf<BoxStream>>,
    initial: Vec<u8>,
    router: Arc<crate::route::Router>,
    inbound_tag: String,
) -> Result<()> {
    let mut reader = SnellByteReader::new(snell_r, initial);
    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(64);

    let writer_task = tokio::spawn(async move {
        while let Some(encoded) = reply_rx.recv().await {
            if snell_w.write_bytes(&encoded).await.is_err() {
                break;
            }
        }
        let _ = snell_w.write_eof_frame().await;
        let _ = snell_w.shutdown().await;
    });

    // Capped + idle-reaped session table; past the cap a new
    // destination's packet is dropped, the association survives.
    type SnellUdpSessionEntry = (
        Arc<dyn UdpSession>,
        crate::relay::UdpActivity,
        tokio::task::JoinHandle<()>,
        tokio::sync::OwnedSemaphorePermit,
    );
    let mut sessions: HashMap<String, SnellUdpSessionEntry> = HashMap::new();
    let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<(Addr, Vec<u8>)>(64);
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(pkt)) = read_udp_datagram(&mut reader).await {
            if pkt_tx.send(pkt).await.is_err() {
                break;
            }
        }
    });
    let res: Result<()> = async {
        let mut reap = tokio::time::interval(std::time::Duration::from_secs(30));
        reap.tick().await;
        loop {
            let (dest, data) = tokio::select! {
                _ = reap.tick() => {
                    sessions.retain(|_, (_, last, task, _permit)| {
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
            sessions.retain(|_, (_, last, task, _permit)| {
                if last.expired() {
                    task.abort();
                    false
                } else {
                    true
                }
            });
            let key = dest.to_string();
            let sess = if let Some((existing, last, _, _)) = sessions.get_mut(&key) {
                last.touch();
                existing.clone()
            } else if sessions.len() >= MAX_UDP_SESSIONS {
                continue; // drop packet, keep association alive
            } else {
                let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                    continue;
                };
                // A route/dial failure for one destination drops
                // that packet; it must not kill the association.
                let (ob, final_dest, dial_ctx) =
                    match router.route_with_ctx(&inbound_tag, &dest, "udp").await {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::debug!("snell udp route failed for {dest}: {e}");
                            continue;
                        }
                    };
                let s: Arc<dyn UdpSession> =
                    match crate::core::dial_udp_routed(&ob, &dest, &final_dest, &dial_ctx).await {
                    Ok(s) => Arc::from(s),
                    Err(e) => {
                        tracing::debug!("snell udp dial failed for {dest}: {e}");
                        continue;
                    }
                };
                let activity = crate::relay::UdpActivity::new();
                let act_r = activity.clone();
                let s_recv = s.clone();
                let tx = reply_tx.clone();
                let task = tokio::spawn(async move {
                    while let Ok((src, rdata)) = s_recv.recv().await {
                        act_r.touch();
                        if let Ok(encoded) = encode_udp_datagram(&src, &rdata) {
                            if tx.send(encoded).await.is_err() {
                                break;
                            }
                        }
                    }
                });
                sessions.insert(key, (s.clone(), activity, task, udp_permit));
                s
            };
            if let Err(e) = sess.send(&dest, &data).await {
                tracing::debug!("snell udp forward error to {dest}: {e}");
            }
        }
        Ok(())
    }
    .await;
    reader_task.abort();
    for (_, (_, _, task, _permit)) in sessions {
        task.abort();
    }
    drop(reply_tx);
    // Writer may be blocked writing to a dead client; do not await
    // it unboundedly.
    let mut writer_task = writer_task;
    if tokio::time::timeout(std::time::Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
    res
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn free_tcp_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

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

    fn direct_router() -> Arc<crate::route::Router> {
        let mut reg = Registry::default();
        let direct =
            crate::outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
                .unwrap()
                .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct);
        Arc::new(crate::route::Router::new(&json!({}), reg).unwrap())
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        addr
    }

    async fn wait_port_ready(port: u16) {
        for _ in 0..50 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn run_echo_case(version: u8, obfs_mode: &str, payload: &[u8]) {
        let echo_addr = spawn_tcp_echo().await;
        let snell_port = free_tcp_port().await;
        let router = direct_router();

        let mut in_cfg = json!({
            "type": "snell",
            "tag": "snell-in",
            "listen": "127.0.0.1",
            "listen_port": snell_port,
            "psk": "test-secret-psk-1234",
            "version": version,
            "obfs_mode": obfs_mode
        });
        if version < 5 {
            in_cfg["obfs_host"] = json!("example.com");
        }
        validate_inbound(&in_cfg).unwrap();
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        wait_port_ready(snell_port).await;

        let out_cfg = json!({
            "type": "snell",
            "tag": "snell-out",
            "server": "127.0.0.1",
            "server_port": snell_port,
            "psk": "test-secret-psk-1234",
            "version": version,
            "obfs_mode": obfs_mode,
            "obfs_host": "example.com"
        });
        let reg = Registry::default();
        let ob = build_outbound(&out_cfg, &reg).unwrap().unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), async {
            let mut stream = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
            stream.write_all(payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            got
        })
        .await
        .expect("echo timed out");

        assert_eq!(result, payload);
        server_task.abort();
    }

    #[tokio::test]
    async fn loopback_echo_v1() {
        run_echo_case(1, "", b"hello snell v1!").await;
    }

    #[tokio::test]
    async fn loopback_echo_v2() {
        run_echo_case(2, "", b"hello snell v2!").await;
    }

    #[tokio::test]
    async fn loopback_echo_v3() {
        run_echo_case(3, "", b"hello snell v3!").await;
    }

    #[tokio::test]
    async fn loopback_echo_v4_50kb() {
        let mut data = vec![0u8; 50 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) ^ (i >> 5)) as u8;
        }
        run_echo_case(4, "", &data).await;
    }

    #[tokio::test]
    async fn loopback_echo_v5() {
        run_echo_case(5, "", b"hello snell v5 with aes-128-gcm and swapPadding!").await;
    }

    #[tokio::test]
    async fn obfs_http_v4_echo() {
        run_echo_case(4, "http", b"hello snell v4 over http obfs!").await;
    }

    #[tokio::test]
    async fn obfs_tls_v3_echo() {
        run_echo_case(3, "tls", b"hello snell v3 over tls obfs!").await;
    }

    #[tokio::test]
    async fn wrong_psk_rejected() {
        let echo_addr = spawn_tcp_echo().await;
        let snell_port = free_tcp_port().await;
        let router = direct_router();

        let in_cfg = json!({
            "type": "snell",
            "tag": "snell-in",
            "listen": "127.0.0.1",
            "listen_port": snell_port,
            "psk": "correct-psk",
            "version": 4
        });
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        wait_port_ready(snell_port).await;

        let out_cfg = json!({
            "type": "snell",
            "tag": "snell-out",
            "server": "127.0.0.1",
            "server_port": snell_port,
            "psk": "wrong-psk",
            "version": 4
        });
        let ob = build_outbound(&out_cfg, &Registry::default())
            .unwrap()
            .unwrap();

        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            ob.dial_tcp(&Addr::Socket(echo_addr)),
        )
        .await
        .expect("dial timed out")
        .expect("tcp dial should succeed before server rejects psk");

        let _ = stream.write_all(b"secret").await;
        let mut buf = [0u8; 6];
        let read_res =
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf)).await;
        if let Ok(Ok(_)) = read_res {
            panic!("expected failure/close with wrong psk, but read echoed bytes");
        }
        server_task.abort();
    }

    #[tokio::test]
    async fn udp_v4_echo() {
        // Destination is served by the in-memory echo-udp outbound, so
        // this exercises UDP-over-TCP framing without real UDP sockets.
        let udp_addr: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let snell_port = free_tcp_port().await;
        let router = echo_udp_router();
        let in_cfg = json!({
            "type": "snell",
            "tag": "snell-in",
            "listen": "127.0.0.1",
            "listen_port": snell_port,
            "psk": "udp-test-psk",
            "version": 4
        });
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        wait_port_ready(snell_port).await;

        let out_cfg = json!({
            "type": "snell",
            "tag": "snell-out",
            "server": "127.0.0.1",
            "server_port": snell_port,
            "psk": "udp-test-psk",
            "version": 4
        });
        let ob = build_outbound(&out_cfg, &Registry::default())
            .unwrap()
            .unwrap();

        let (src, data) = tokio::time::timeout(Duration::from_secs(10), async {
            let dest = Addr::Socket(udp_addr);
            let sess = ob.dial_udp(&dest).await.unwrap();
            sess.send(&dest, b"snell-udp-ping-123").await.unwrap();
            sess.recv().await.unwrap()
        })
        .await
        .expect("udp echo timed out");

        assert_eq!(src, Addr::Socket(udp_addr));
        assert_eq!(data, b"snell-udp-ping-123");

        // Also verify v1/v2 dial_udp returns explicit error.
        let v2_out = build_outbound(
            &json!({
                "type": "snell",
                "tag": "snell-v2",
                "server": "127.0.0.1",
                "server_port": snell_port,
                "psk": "udp-test-psk",
                "version": 2
            }),
            &Registry::default(),
        )
        .unwrap()
        .unwrap();
        let err = v2_out
            .dial_udp(&Addr::Socket(udp_addr))
            .await
            .err()
            .expect("v2 dial_udp must fail");
        assert!(err.to_string().contains("UDP unsupported"));

        server_task.abort();
    }

    #[tokio::test]
    async fn multi_user_and_reuse_ping() {
        let echo_addr = spawn_tcp_echo().await;
        let snell_port = free_tcp_port().await;
        let router = direct_router();

        let in_cfg = json!({
            "type": "snell",
            "tag": "snell-in",
            "listen": "127.0.0.1",
            "listen_port": snell_port,
            "users": [
                {"name": "alice", "psk": "alice-psk"},
                {"name": "bob", "psk": "bob-psk"}
            ],
            "version": 4
        });
        validate_inbound(&in_cfg).unwrap();
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        wait_port_ready(snell_port).await;

        // Open a single raw Snell v4 stream as "bob", send PING, then two
        // sequential CMD_CONNECT_REUSE requests.
        tokio::time::timeout(Duration::from_secs(10), async {
            let tcp = TcpStream::connect(("127.0.0.1", snell_port)).await.unwrap();
            let (mut wire_r, wire_w) = tokio::io::split(Box::pin(tcp) as BoxStream);
            let cipher = SnellCipher::for_version(4);
            let mut client_salt = vec![0u8; cipher.salt_len()];
            rand::thread_rng().fill_bytes(&mut client_salt);
            let enc_key = derive_key("bob-psk", &client_salt, 4).unwrap();
            let mut w = SnellFrameWriter::new(wire_w, 4, cipher, enc_key, client_salt);

            // 1. PING
            w.write_frame(&[0x01, CMD_PING, 0x00]).await.unwrap();
            let mut server_salt = vec![0u8; cipher.salt_len()];
            wire_r.read_exact(&mut server_salt).await.unwrap();
            let dec_key = derive_key("bob-psk", &server_salt, 4).unwrap();
            let mut r = SnellFrameReader::new(wire_r, 4, cipher, dec_key);
            let pong = r.read_frame().await.unwrap().unwrap();
            assert!(pong.is_empty(), "PING reply must be zero-length frame");

            // 2. Sequential reuse requests
            for msg in [
                b"first-reuse-req".as_slice(),
                b"second-reuse-req".as_slice(),
            ] {
                let hdr = encode_connect_header(CMD_CONNECT_REUSE, &Addr::Socket(echo_addr), None)
                    .unwrap();
                w.write_frame(&hdr).await.unwrap();
                w.write_frame(msg).await.unwrap();
                w.write_eof_frame().await.unwrap();

                let mut got = Vec::new();
                loop {
                    let f = r.read_frame().await.unwrap().unwrap();
                    if f.is_empty() {
                        break;
                    }
                    got.extend_from_slice(&f);
                }
                assert_eq!(got, msg);
            }
        })
        .await
        .expect("reuse+ping timed out");

        server_task.abort();
    }

    #[test]
    fn validate_config_errors() {
        let reg = Registry::default();

        // Version 6 outbound accepts any non-empty psk (aligned with snellv6/client.go);
        // version 6 inbound requires 12..=255 bytes (aligned with snellv6/server.go).
        assert!(build_outbound(
            &json!({"type":"snell","tag":"s","server":"1.2.3.4","server_port":443,"psk":"0123456789ab","version":6}),
            &reg,
        )
        .unwrap()
        .is_some());
        assert!(build_outbound(
            &json!({"type":"snell","tag":"s","server":"1.2.3.4","server_port":443,"psk":"k","version":6}),
            &reg,
        )
        .unwrap()
        .is_some());
        validate_inbound(&json!({"type":"snell","tag":"s","psk":"0123456789ab","version":6}))
            .unwrap();

        let e =
            validate_inbound(&json!({"type":"snell","tag":"s","psk":"k","version":6})).unwrap_err();
        assert!(e.to_string().contains("psk"));

        // TLS obfs is accepted on v4 outbound and v5 inbound (aligned with 1.14.11)
        assert!(build_outbound(
            &json!({"type":"snell","tag":"s","server":"1.2.3.4","server_port":443,"psk":"k","version":4,"obfs_mode":"tls"}),
            &reg,
        )
        .unwrap()
        .is_some());
        validate_inbound(
            &json!({"type":"snell","tag":"s","psk":"k","version":5,"obfs_mode":"tls"}),
        )
        .unwrap();

        // Missing psk
        let e = build_outbound(
            &json!({"type":"snell","tag":"s","server":"1.2.3.4","server_port":443,"version":4}),
            &reg,
        )
        .err()
        .unwrap();
        assert!(e.to_string().contains("psk"));

        let e = validate_inbound(&json!({"type":"snell","tag":"s","version":4})).unwrap_err();
        assert!(e.to_string().contains("psk"));

        // Top-level inbound userkey and non-v6 mode rejected
        assert!(validate_inbound(&json!({"type":"snell","psk":"k","userkey":"u"})).is_err());
        assert!(validate_inbound(&json!({"type":"snell","psk":"k","mode":"a"})).is_err());
        assert!(validate_inbound(&json!({"type":"snell","psk":"k","mode":""})).is_err());

        // Version 0 and 7 rejected
        assert!(validate_inbound(&json!({"type":"snell","psk":"k","version":0})).is_err());
        assert!(validate_inbound(&json!({"type":"snell","psk":"k","version":7})).is_err());

        // Non-snell outbound returns Ok(None)
        assert!(build_outbound(&json!({"type":"direct","tag":"d"}), &reg)
            .unwrap()
            .is_none());
    }

    #[test]
    fn config_strict_rejects_wrong_types_and_wraps() {
        let mut reg = Registry::default();
        let dummy = build_outbound(
            &json!({"type":"snell","tag":"up","server":"127.0.0.1","server_port":443,"psk":"k"}),
            &reg,
        )
        .unwrap()
        .unwrap();
        reg.outbounds.insert("up".into(), dummy);

        // Outbound strict checks (including default-like wrong types and port wrap)
        for (bad, expect) in [
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":"k","obfs_host":false}),
                "obfs_host",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":"k","obfs_host":123}),
                "obfs_host",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":"k","obfs_mode":false}),
                "obfs_mode",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":"k","version":"4"}),
                "version",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":false}),
                "psk",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":"k","reuse":0}),
                "reuse",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":"k","reuse":"true"}),
                "reuse",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":443,"psk":"k","detour":false}),
                "detour",
            ),
            (
                json!({"type":"snell","detour":"up","server":123,"psk":"k"}),
                "server",
            ),
            (
                json!({"type":"snell","detour":"up","server_port":65537,"psk":"k"}),
                "server_port",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":65537,"psk":"k"}),
                "server_port",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":0,"psk":"k"}),
                "server_port",
            ),
            (
                json!({"type":"snell","server":"1.2.3.4","server_port":"","psk":"k"}),
                "server_port",
            ),
        ] {
            let err = build_outbound(&bad, &reg).err().unwrap_or_else(|| {
                panic!("expected Err for outbound {bad}");
            });
            assert!(
                err.to_string().contains(expect),
                "expected '{expect}' in err for {bad}, got: {err}"
            );
        }

        // Inbound strict checks (listen, listen_port wrap/wrong-type, psk, users[])
        for (bad, expect) in [
            (json!({"type":"snell","psk":"k","listen":false}), "listen"),
            (
                json!({"type":"snell","psk":"k","listen_port":65537}),
                "listen_port",
            ),
            (
                json!({"type":"snell","psk":"k","listen_port":""}),
                "listen_port",
            ),
            (
                json!({"type":"snell","psk":"k","listen_port":0}),
                "listen_port",
            ),
            (json!({"type":"snell","psk":123}), "psk"),
            (json!({"type":"snell","psk":"k","users":{}}), "users"),
            (json!({"type":"snell","psk":"k","users":[123]}), "users[0]"),
            (json!({"type":"snell","psk":"k","users":[null]}), "users[0]"),
            (json!({"type":"snell","users":[{"psk":false}]}), "psk"),
            (
                json!({"type":"snell","users":[{"name":123,"psk":"k"}]}),
                "name",
            ),
        ] {
            let err = validate_inbound(&bad).expect_err(&format!("expected Err for inbound {bad}"));
            assert!(
                err.to_string().contains(expect),
                "expected '{expect}' in err for {bad}, got: {err}"
            );
        }
    }

    #[test]
    fn swap_padding_is_involution() {
        for (pad_len, ct_len) in [(0, 16), (5, 16), (300, 16), (300, 100), (64, 500)] {
            let orig_pad: Vec<u8> = (0..pad_len).map(|i| (i * 7 + 1) as u8).collect();
            let orig_ct: Vec<u8> = (0..ct_len).map(|i| (i * 13 + 5) as u8).collect();
            let mut pad = orig_pad.clone();
            let mut ct = orig_ct.clone();
            swap_padding(&mut pad, &mut ct);
            if pad_len > 0 && ct_len > 0 {
                assert_ne!((&pad, &ct), (&orig_pad, &orig_ct));
            }
            swap_padding(&mut pad, &mut ct);
            assert_eq!(pad, orig_pad);
            assert_eq!(ct, orig_ct);
        }
    }

    // ========================================================================
    // Snell v6 Tests
    // ========================================================================

    #[test]
    fn v6_psk_length_boundaries() {
        let reg = Registry::default();
        let psk11 = "a".repeat(11);
        let psk12 = "a".repeat(12);
        let psk255 = "a".repeat(255);
        let psk256 = "a".repeat(256);
        // UTF-8 byte-length checks (each CJK char is 3 bytes)
        let utf8_11 = "测试啊ab"; // 3*3 + 2 = 11 bytes
        let utf8_12 = "测试啊一"; // 4*3 = 12 bytes
        let utf8_256 = format!("{}x", "测".repeat(85)); // 85*3 + 1 = 256 bytes

        for (psk, in_ok) in [
            (&psk11, false),
            (&psk12, true),
            (&psk255, true),
            (&psk256, false),
            (&utf8_11.to_string(), false),
            (&utf8_12.to_string(), true),
            (&utf8_256, false),
        ] {
            // Outbound v6 accepts any non-empty psk (aligned with snellv6/client.go)
            let out_cfg = json!({
                "type": "snell",
                "tag": "s6-out",
                "server": "127.0.0.1",
                "server_port": 443,
                "version": 6,
                "psk": psk
            });
            assert!(
                build_outbound(&out_cfg, &reg).is_ok(),
                "outbound psk len {} should be accepted",
                psk.len()
            );

            // Inbound v6 enforces 12..=255 UTF-8 bytes (aligned with snellv6/server.go)
            let in_cfg = json!({
                "type": "snell",
                "tag": "s6-in",
                "listen": "127.0.0.1",
                "listen_port": 8443,
                "version": 6,
                "psk": psk
            });
            assert_eq!(
                validate_inbound(&in_cfg).is_ok(),
                in_ok,
                "inbound psk len {} expected ok={in_ok}",
                psk.len()
            );

            // Inbound v6 strictly rejects users[].psk
            let in_users_psk_cfg = json!({
                "type": "snell",
                "tag": "s6-in-u",
                "listen": "127.0.0.1",
                "listen_port": 8443,
                "version": 6,
                "psk": "0123456789ab",
                "users": [{"name": "u1", "psk": psk}]
            });
            assert!(
                validate_inbound(&in_users_psk_cfg).is_err(),
                "inbound v6 users[].psk must be rejected"
            );
        }
    }

    #[test]
    fn v6_mode_obfs_and_non_v6_rejection() {
        let reg = Registry::default();
        let valid_psk = "snell-v6-valid-psk";

        // Valid v6 modes (both outbound and inbound)
        for mode in ["", "default", "unshaped", "unsafe-raw"] {
            assert!(build_outbound(
                &json!({
                    "type": "snell", "tag": "s6", "server": "127.0.0.1",
                    "server_port": 443, "version": 6, "psk": valid_psk, "mode": mode
                }),
                &reg,
            )
            .is_ok());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s6", "listen_port": 8443,
                "version": 6, "psk": valid_psk, "mode": mode
            }))
            .is_ok());
        }

        // Invalid v6 mode values loud fail
        for bad_mode in ["bogus", "raw", "shaped", "DEFAULT"] {
            let err = build_outbound(
                &json!({
                    "type": "snell", "tag": "s6", "server": "127.0.0.1",
                    "server_port": 443, "version": 6, "psk": valid_psk, "mode": bad_mode
                }),
                &reg,
            )
            .err()
            .expect("bad v6 mode must fail on outbound");
            assert!(err.to_string().contains("mode"));

            let err = validate_inbound(&json!({
                "type": "snell", "tag": "s6", "listen_port": 8443,
                "version": 6, "psk": valid_psk, "mode": bad_mode
            }))
            .unwrap_err();
            assert!(err.to_string().contains("mode"));
        }

        // Non-v6 using mode (including "") loud fails
        for ver in [1u8, 3, 4, 5] {
            for mode in ["", "default", "unshaped", "unsafe-raw"] {
                assert!(build_outbound(
                    &json!({
                        "type": "snell", "tag": "s", "server": "127.0.0.1",
                        "server_port": 443, "version": ver, "psk": valid_psk, "mode": mode
                    }),
                    &reg,
                )
                .is_err());
                assert!(validate_inbound(&json!({
                    "type": "snell", "tag": "s", "listen_port": 8443,
                    "version": ver, "psk": valid_psk, "mode": mode
                }))
                .is_err());
            }
        }

        // v6 obfs loud fail for ANY obfs_mode (including "" and "none") or obfs_host (including "")
        for bad_obfs in ["", "none", "http", "tls", "bogus"] {
            let err = build_outbound(
                &json!({
                    "type": "snell", "tag": "s6", "server": "127.0.0.1",
                    "server_port": 443, "version": 6, "psk": valid_psk, "obfs_mode": bad_obfs
                }),
                &reg,
            )
            .err()
            .expect("v6 obfs_mode must loud fail on outbound");
            assert!(err.to_string().contains("obfs_mode"));

            let err = validate_inbound(&json!({
                "type": "snell", "tag": "s6", "listen_port": 8443,
                "version": 6, "psk": valid_psk, "obfs_mode": bad_obfs
            }))
            .unwrap_err();
            assert!(err.to_string().contains("obfs_mode"));
        }
        for bad_host in ["", "bing.com"] {
            assert!(build_outbound(
                &json!({
                    "type": "snell", "tag": "s6", "server": "127.0.0.1",
                    "server_port": 443, "version": 6, "psk": valid_psk, "obfs_host": bad_host
                }),
                &reg,
            )
            .is_err());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s6", "listen_port": 8443,
                "version": 6, "psk": valid_psk, "obfs_host": bad_host
            }))
            .is_err());
        }

        // Unknown field loud fails
        assert!(build_outbound(
            &json!({
                "type": "snell", "tag": "s6", "server": "127.0.0.1",
                "server_port": 443, "version": 6, "psk": valid_psk, "unknown_xyz": 1
            }),
            &reg,
        )
        .is_err());
        assert!(validate_inbound(&json!({
            "type": "snell", "tag": "s6", "listen_port": 8443,
            "version": 6, "psk": valid_psk, "unknown_xyz": 1
        }))
        .is_err());
    }

    #[test]
    fn v6_userkey_and_users_rules() {
        let reg = Registry::default();
        let valid_psk = "snell-v6-server-psk";
        let uk255 = "u".repeat(255);
        let uk256 = "u".repeat(256);

        // Outbound userkey: v4 & v6 <=255 ok, 256 err; v1-v3 err
        for ver in [4u8, 6u8] {
            assert!(build_outbound(
                &json!({
                    "type": "snell", "tag": "s", "server": "127.0.0.1",
                    "server_port": 443, "version": ver, "psk": valid_psk, "userkey": uk255
                }),
                &reg,
            )
            .is_ok());
            assert!(build_outbound(
                &json!({
                    "type": "snell", "tag": "s", "server": "127.0.0.1",
                    "server_port": 443, "version": ver, "psk": valid_psk, "userkey": uk256
                }),
                &reg,
            )
            .is_err());
        }
        for ver in [1u8, 2, 3] {
            assert!(build_outbound(
                &json!({
                    "type": "snell", "tag": "s", "server": "127.0.0.1",
                    "server_port": 443, "version": ver, "psk": valid_psk, "userkey": "alice"
                }),
                &reg,
            )
            .is_err());
        }

        // Inbound v5 & v6 users[{name, userkey}] requires top-level psk; <=255 ok, 256 err, empty err
        for ver in [5u8, 6u8] {
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen_port": 8443, "version": ver,
                "psk": valid_psk,
                "users": [{"name": "alice", "userkey": uk255}]
            }))
            .is_ok());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen_port": 8443, "version": ver,
                "psk": valid_psk,
                "users": [{"name": "alice", "userkey": uk256}]
            }))
            .is_err());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen_port": 8443, "version": ver,
                "psk": valid_psk,
                "users": [{"name": "alice", "userkey": ""}]
            }))
            .is_err());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen_port": 8443, "version": ver,
                "users": [{"name": "alice", "userkey": "alice-uk"}]
            }))
            .is_err());
            // v5 & v6 reject users[].psk
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen_port": 8443, "version": ver,
                "psk": valid_psk,
                "users": [{"name": "alice", "psk": "alice-psk-1234"}]
            }))
            .is_err());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen_port": 8443, "version": ver,
                "psk": valid_psk,
                "users": [{"name": "alice", "psk": "alice-psk-1234", "userkey": "alice-uk"}]
            }))
            .is_err());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen_port": 8443, "version": ver,
                "psk": valid_psk,
                "users": [{"name": "empty"}]
            }))
            .is_err());
        }

        // Top-level userkey and multi_user_authentication rejected on inbound (even empty/false)
        for bad in [
            json!({"type": "snell", "tag": "s6", "listen_port": 8443, "version": 6, "psk": valid_psk, "userkey": "top-uk"}),
            json!({"type": "snell", "tag": "s6", "listen_port": 8443, "version": 6, "psk": valid_psk, "userkey": ""}),
            json!({"type": "snell", "tag": "s6", "listen_port": 8443, "version": 6, "psk": valid_psk, "multi_user_authentication": true}),
            json!({"type": "snell", "tag": "s6", "listen_port": 8443, "version": 6, "psk": valid_psk, "multi_user_authentication": false}),
        ] {
            assert!(validate_inbound(&bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn snell_s1_outbound_network_list_string_and_array() {
        let reg = Registry::default();
        let base = |net: Value| {
            json!({
                "type": "snell", "tag": "s6", "server": "127.0.0.1",
                "server_port": 443, "version": 6, "psk": "0123456789ab", "network": net
            })
        };
        assert_eq!(
            parse_outbound_cfg(&base(json!("tcp")), false).unwrap().network,
            NetworkMode::Tcp
        );
        assert_eq!(
            parse_outbound_cfg(&base(json!("udp")), false).unwrap().network,
            NetworkMode::Udp
        );
        assert_eq!(
            parse_outbound_cfg(&base(json!([])), false).unwrap().network,
            NetworkMode::Both
        );
        assert_eq!(
            parse_outbound_cfg(&base(json!(["tcp"])), false).unwrap().network,
            NetworkMode::Tcp
        );
        assert_eq!(
            parse_outbound_cfg(&base(json!(["udp"])), false).unwrap().network,
            NetworkMode::Udp
        );
        assert_eq!(
            parse_outbound_cfg(&base(json!(["tcp", "udp"])), false).unwrap().network,
            NetworkMode::Both
        );
        assert_eq!(
            parse_outbound_cfg(&base(json!(["udp", "tcp"])), false).unwrap().network,
            NetworkMode::Both
        );
        for bad in [
            json!(""),
            json!("sctp"),
            json!([""]),
            json!(["tcp", "tcp"]),
            json!(["udp", "udp"]),
            json!(["bogus"]),
            json!([123]),
            json!(123),
        ] {
            assert!(
                build_outbound(&base(bad.clone()), &reg).is_err(),
                "expected error for network={bad}"
            );
        }
    }

    #[test]
    fn snell_s1_v4_outbound_userkey_and_tls_obfs_ok() {
        let reg = Registry::default();
        let cfg = json!({
            "type": "snell", "tag": "s4", "server": "127.0.0.1", "server_port": 443,
            "version": 4, "psk": "secret", "userkey": "alice-uk", "obfs_mode": "tls"
        });
        let parsed = parse_outbound_cfg(&cfg, false).unwrap();
        assert_eq!(parsed.userkey.as_deref(), Some("alice-uk"));
        assert_eq!(parsed.obfs_mode, ObfsMode::Tls);
        assert_eq!(parsed.obfs_host, "cloudfront.net");
        assert!(build_outbound(&cfg, &reg).unwrap().is_some());
    }

    #[test]
    fn snell_s1_v5_inbound_users_userkey_and_tls_obfs_ok() {
        let cfg = json!({
            "type": "snell", "tag": "s5", "listen": "127.0.0.1", "listen_port": 8443,
            "version": 5, "psk": "secret", "obfs_mode": "tls",
            "users": [{"name": "alice", "userkey": "alice-uk"}, {"name": "bob", "userkey": "bob-uk"}]
        });
        validate_inbound(&cfg).unwrap();
        let parsed = parse_inbound_cfg(&cfg).unwrap();
        assert_eq!(parsed.obfs_mode, ObfsMode::Tls);
        assert_eq!(parsed.userkeys.len(), 2);
    }

    #[test]
    fn snell_s1_inbound_duplicate_userkey_rejected() {
        for ver in [5u8, 6u8] {
            let err = validate_inbound(&json!({
                "type": "snell", "tag": "s", "listen": "127.0.0.1", "listen_port": 8443,
                "version": ver, "psk": "0123456789ab",
                "users": [
                    {"name": "alice", "userkey": "dup-key"},
                    {"name": "bob", "userkey": "dup-key"}
                ]
            }))
            .unwrap_err();
            assert!(
                err.to_string().contains("duplicate user key"),
                "ver={ver}: {err}"
            );
        }
    }

    #[test]
    fn snell_s1_v6_forbids_obfs_mode_none_and_empty() {
        let reg = Registry::default();
        for (k, v) in [("obfs_mode", "none"), ("obfs_mode", ""), ("obfs_host", "")] {
            assert!(build_outbound(
                &json!({
                    "type": "snell", "tag": "s6", "server": "127.0.0.1", "server_port": 443,
                    "version": 6, "psk": "0123456789ab", k: v
                }),
                &reg,
            )
            .is_err());
            assert!(validate_inbound(&json!({
                "type": "snell", "tag": "s6", "listen_port": 8443,
                "version": 6, "psk": "0123456789ab", k: v
            }))
            .is_err());
        }
    }

    #[test]
    fn snell_s1_non_v6_forbids_empty_mode_and_v5_v6_forbids_in_obfs_host_network_mua() {
        let reg = Registry::default();
        assert!(build_outbound(
            &json!({
                "type": "snell", "tag": "s4", "server": "127.0.0.1", "server_port": 443,
                "version": 4, "psk": "k", "mode": ""
            }),
            &reg,
        )
        .is_err());
        for ver in [5u8, 6u8] {
            for (k, v) in [
                ("obfs_host", json!("bing.com")),
                ("obfs_host", json!("")),
                ("network", json!("tcp")),
                ("multi_user_authentication", json!(false)),
                ("userkey", json!("")),
            ] {
                assert!(
                    validate_inbound(&json!({
                        "type": "snell", "tag": "s", "listen_port": 8443,
                        "version": ver, "psk": "0123456789ab", k: v
                    }))
                    .is_err(),
                    "v{ver} inbound must reject {k}={v}"
                );
            }
        }
    }

    #[test]
    fn v6_shaping_params_are_deterministic() {
        let salt = [0x42u8; 16];
        let sk1 = derive_v6_shaping_key("snell-v6-psk-alpha", &salt);
        let sk1_again = derive_v6_shaping_key("snell-v6-psk-alpha", &salt);
        let sk2 = derive_v6_shaping_key("snell-v6-psk-bravo", &salt);
        assert_eq!(sk1, sk1_again);
        assert_ne!(sk1, sk2);

        let (p0, r0) = v6_shaping_params(&sk1, 0);
        assert!((0x100..=0x1FF).contains(&p0));
        assert!((V6_SHAPING_MIN_RECORD..=MAX_PAYLOAD_LEN).contains(&r0));
        assert_eq!(v6_shaping_params(&sk1, 0), (p0, r0));

        let (p1, r1) = v6_shaping_params(&sk1, 1);
        assert!((16..=255).contains(&p1));
        assert!((V6_SHAPING_MIN_RECORD..=MAX_PAYLOAD_LEN).contains(&r1));
        assert_ne!(v6_shaping_params(&sk1, 1), v6_shaping_params(&sk1, 2));
        assert_ne!(v6_shaping_params(&sk1, 1), v6_shaping_params(&sk2, 1));
    }

    async fn run_v6_echo_case(mode: &str, payload: &[u8]) {
        let echo_addr = spawn_tcp_echo().await;
        let snell_port = free_tcp_port().await;
        let router = direct_router();
        let psk = "snell-v6-loopback-psk-01";

        let in_cfg = json!({
            "type": "snell",
            "tag": "snell-v6-in",
            "listen": "127.0.0.1",
            "listen_port": snell_port,
            "psk": psk,
            "version": 6,
            "mode": mode
        });
        validate_inbound(&in_cfg).unwrap();
        let server_task = tokio::spawn(serve_inbound(in_cfg, router));
        wait_port_ready(snell_port).await;

        let out_cfg = json!({
            "type": "snell",
            "tag": "snell-v6-out",
            "server": "127.0.0.1",
            "server_port": snell_port,
            "psk": psk,
            "version": 6,
            "mode": mode
        });
        let ob = build_outbound(&out_cfg, &Registry::default())
            .unwrap()
            .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(10), async {
            let mut stream = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
            stream.write_all(payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            got
        })
        .await
        .expect("v6 echo timed out");

        assert_eq!(result, payload);
        server_task.abort();
    }

    #[tokio::test]
    async fn loopback_echo_v6_default_50kb() {
        let mut data = vec![0u8; 50 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(29) ^ (i >> 4)) as u8;
        }
        run_v6_echo_case("default", &data).await;
    }

    #[tokio::test]
    async fn loopback_echo_v6_unshaped_50kb() {
        let mut data = vec![0u8; 50 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(17) ^ (i >> 3)) as u8;
        }
        run_v6_echo_case("unshaped", &data).await;
    }

    #[tokio::test]
    async fn loopback_echo_v6_unsafe_raw_50kb() {
        let mut data = vec![0u8; 50 * 1024];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(13) ^ (i >> 2)) as u8;
        }
        run_v6_echo_case("unsafe-raw", &data).await;
    }

    #[tokio::test]
    async fn loopback_v6_mode_mismatch_rejected() {
        let echo_addr = spawn_tcp_echo().await;
        let psk = "snell-v6-mismatch-psk-99";
        for (in_mode, out_mode) in [
            ("default", "unshaped"),
            ("unshaped", "default"),
            ("default", "unsafe-raw"),
            ("unsafe-raw", "default"),
            ("unshaped", "unsafe-raw"),
        ] {
            let snell_port = free_tcp_port().await;
            let server_task = tokio::spawn(serve_inbound(
                json!({
                    "type": "snell",
                    "tag": "s6-in",
                    "listen": "127.0.0.1",
                    "listen_port": snell_port,
                    "psk": psk,
                    "version": 6,
                    "mode": in_mode
                }),
                direct_router(),
            ));
            wait_port_ready(snell_port).await;

            let ob = build_outbound(
                &json!({
                    "type": "snell",
                    "tag": "s6-out",
                    "server": "127.0.0.1",
                    "server_port": snell_port,
                    "psk": psk,
                    "version": 6,
                    "mode": out_mode
                }),
                &Registry::default(),
            )
            .unwrap()
            .unwrap();

            let mut stream = tokio::time::timeout(
                Duration::from_secs(10),
                ob.dial_tcp(&Addr::Socket(echo_addr)),
            )
            .await
            .expect("dial timed out")
            .unwrap();
            let _ = stream.write_all(b"mismatch").await;
            let mut buf = [0u8; 8];
            let read_res =
                tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await;
            if let Ok(Ok(_)) = read_res {
                panic!(
                    "expected mode mismatch ({out_mode} -> {in_mode}) to fail, but got echoed bytes"
                );
            }
            server_task.abort();
        }
    }

    #[tokio::test]
    async fn udp_v6_all_three_modes() {
        let udp_addr: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let psk = "snell-v6-udp-psk-1234";
        for mode in ["default", "unshaped", "unsafe-raw"] {
            let snell_port = free_tcp_port().await;
            let in_cfg = json!({
                "type": "snell",
                "tag": "snell-v6-in",
                "listen": "127.0.0.1",
                "listen_port": snell_port,
                "psk": psk,
                "version": 6,
                "mode": mode,
                "users": [
                    {"name": "alice", "userkey": "alice-udp-key"}
                ]
            });
            validate_inbound(&in_cfg).unwrap();
            let server_task = tokio::spawn(serve_inbound(in_cfg, echo_udp_router()));
            wait_port_ready(snell_port).await;

            let out_cfg = json!({
                "type": "snell",
                "tag": "snell-v6-out",
                "server": "127.0.0.1",
                "server_port": snell_port,
                "psk": psk,
                "version": 6,
                "mode": mode,
                "userkey": "alice-udp-key"
            });
            let ob = build_outbound(&out_cfg, &Registry::default())
                .unwrap()
                .unwrap();

            let msg = format!("snell-v6-udp-mode-{mode}");
            let (src, data) = tokio::time::timeout(Duration::from_secs(10), async {
                let dest = Addr::Socket(udp_addr);
                let sess = ob.dial_udp(&dest).await.unwrap();
                sess.send(&dest, msg.as_bytes()).await.unwrap();
                sess.recv().await.unwrap()
            })
            .await
            .unwrap_or_else(|_| panic!("udp v6 mode {mode} timed out"));

            assert_eq!(src, Addr::Socket(udp_addr));
            assert_eq!(data, msg.as_bytes());
            server_task.abort();
        }
    }

    #[tokio::test]
    async fn v6_multi_user_userkey_accept_and_reject() {
        let echo_addr = spawn_tcp_echo().await;
        let psk = "snell-v6-multiuser-psk";

        for mode in ["default", "unshaped", "unsafe-raw"] {
            let snell_port = free_tcp_port().await;
            let in_cfg = json!({
                "type": "snell",
                "tag": "snell-v6-mu",
                "listen": "127.0.0.1",
                "listen_port": snell_port,
                "psk": psk,
                "version": 6,
                "mode": mode,
                "users": [
                    {"name": "alice", "userkey": "alice-secret-key"},
                    {"name": "bob", "userkey": "bob-secret-key"}
                ]
            });
            validate_inbound(&in_cfg).unwrap();
            let server_task = tokio::spawn(serve_inbound(in_cfg, direct_router()));
            wait_port_ready(snell_port).await;

            // Authorized users succeed
            for (uk, msg) in [
                ("alice-secret-key", b"hello from alice".as_slice()),
                ("bob-secret-key", b"hello from bob".as_slice()),
            ] {
                let ob = build_outbound(
                    &json!({
                        "type": "snell",
                        "tag": "s6-out",
                        "server": "127.0.0.1",
                        "server_port": snell_port,
                        "psk": psk,
                        "version": 6,
                        "mode": mode,
                        "userkey": uk
                    }),
                    &Registry::default(),
                )
                .unwrap()
                .unwrap();

                let got = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut stream = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
                    stream.write_all(msg).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut out = Vec::new();
                    stream.read_to_end(&mut out).await.unwrap();
                    out
                })
                .await
                .unwrap();
                assert_eq!(got, msg, "mode {mode} userkey {uk} should echo");
            }

            // Wrong userkey and missing userkey are silently disconnected
            for bad_uk in ["eve-wrong-key", ""] {
                let ob = build_outbound(
                    &json!({
                        "type": "snell",
                        "tag": "s6-bad",
                        "server": "127.0.0.1",
                        "server_port": snell_port,
                        "psk": psk,
                        "version": 6,
                        "mode": mode,
                        "userkey": bad_uk
                    }),
                    &Registry::default(),
                )
                .unwrap()
                .unwrap();

                let mut stream = tokio::time::timeout(
                    Duration::from_secs(10),
                    ob.dial_tcp(&Addr::Socket(echo_addr)),
                )
                .await
                .expect("dial timed out")
                .unwrap();
                let _ = stream.write_all(b"secret").await;
                let mut buf = [0u8; 6];
                let read_res =
                    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf)).await;
                if let Ok(Ok(_)) = read_res {
                    panic!(
                        "mode {mode} bad userkey '{bad_uk}' must be silently closed, but read echoed bytes"
                    );
                }
            }

            server_task.abort();
        }
    }

    #[tokio::test]
    async fn v6_reuse_and_ping_with_userkey() {
        let echo_addr = spawn_tcp_echo().await;
        let snell_port = free_tcp_port().await;
        let psk = "snell-v6-reuse-psk-42";
        let uk = "reuse-user-key";

        let in_cfg = json!({
            "type": "snell",
            "tag": "snell-v6-in",
            "listen": "127.0.0.1",
            "listen_port": snell_port,
            "psk": psk,
            "version": 6,
            "mode": "default",
            "users": [{"name": "ru", "userkey": uk}]
        });
        validate_inbound(&in_cfg).unwrap();
        let server_task = tokio::spawn(serve_inbound(in_cfg, direct_router()));
        wait_port_ready(snell_port).await;

        // 1. Outbound with reuse=true works
        let ob = build_outbound(
            &json!({
                "type": "snell",
                "tag": "snell-v6-out",
                "server": "127.0.0.1",
                "server_port": snell_port,
                "psk": psk,
                "version": 6,
                "mode": "default",
                "userkey": uk,
                "reuse": true
            }),
            &Registry::default(),
        )
        .unwrap()
        .unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(10), async {
            let mut s = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
            s.write_all(b"v6-reuse-outbound").await.unwrap();
            s.shutdown().await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            got
        })
        .await
        .unwrap();
        assert_eq!(echoed, b"v6-reuse-outbound");

        // 2. Raw v6 default stream: PING + two sequential CMD_CONNECT_REUSE requests
        tokio::time::timeout(Duration::from_secs(10), async {
            let tcp = TcpStream::connect(("127.0.0.1", snell_port)).await.unwrap();
            let (mut wire_r, wire_w) = tokio::io::split(Box::pin(tcp) as BoxStream);
            let cipher = SnellCipher::for_version(6);
            let mut client_salt = vec![0u8; cipher.salt_len()];
            rand::thread_rng().fill_bytes(&mut client_salt);
            let enc_key = derive_key(psk, &client_salt, 6).unwrap();
            let tx_sk = derive_v6_shaping_key(psk, &client_salt);
            let mut w = SnellFrameWriter::new_v6(
                wire_w,
                SnellV6Mode::Default,
                cipher,
                enc_key,
                client_salt,
                Some(tx_sk),
            );

            // PING with userkey
            let mut ping_hdr = vec![0x01, CMD_PING, uk.len() as u8];
            ping_hdr.extend_from_slice(uk.as_bytes());
            w.write_frame(&ping_hdr).await.unwrap();

            let mut server_salt = vec![0u8; cipher.salt_len()];
            wire_r.read_exact(&mut server_salt).await.unwrap();
            let dec_key = derive_key(psk, &server_salt, 6).unwrap();
            let rx_sk = derive_v6_shaping_key(psk, &server_salt);
            let mut r = SnellFrameReader::new_v6(
                wire_r,
                SnellV6Mode::Default,
                cipher,
                dec_key,
                Some(rx_sk),
            );
            let pong = r.read_frame().await.unwrap().unwrap();
            assert!(pong.is_empty(), "v6 PING reply must be zero-length frame");

            for msg in [b"v6-reuse-one".as_slice(), b"v6-reuse-two".as_slice()] {
                let hdr =
                    encode_connect_header(CMD_CONNECT_REUSE, &Addr::Socket(echo_addr), Some(uk))
                        .unwrap();
                w.write_frame(&hdr).await.unwrap();
                w.write_bytes(msg).await.unwrap();
                w.write_eof_frame().await.unwrap();

                let mut got = Vec::new();
                loop {
                    let f = r.read_frame().await.unwrap().unwrap();
                    if f.is_empty() {
                        break;
                    }
                    got.extend_from_slice(&f);
                }
                assert_eq!(got, msg);
            }
        })
        .await
        .expect("v6 reuse+ping timed out");

        server_task.abort();
    }
}

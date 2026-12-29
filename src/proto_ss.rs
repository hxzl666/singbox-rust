//! Shadowsocks AEAD client + server inbound, from public SIP004/SIP022/SIP003 specs.
//!
//! Implemented:
//! - Classic AEAD: `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`
//!   (EVP_BytesToKey + HKDF-SHA1 "ss-subkey", length-prefixed AEAD chunks,
//!   classic UDP relay both sides).
//! - Shadowsocks 2022 TCP (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//!   `2022-blake3-chacha20-poly1305`): base64 PSK, hand-written BLAKE3 derive_key
//!   with context `"shadowsocks 2022 session subkey"`, SIP022 fixed +
//!   variable request header (destination + padding), response header
//!   echoing request salt and carrying the first chunk length.
//! - Shadowsocks 2022 UDP (SIP022, all three 2022 methods, inbound + outbound):
//!   - `2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm`: 16-byte AES-ECB
//!     separate header (`session_id || packet_id`), BLAKE3 session subkey,
//!     AES-GCM body with 12-byte nonce `separate_header[4..16]`.
//!   - `2022-blake3-chacha20-poly1305`: 24-byte random nonce + XChaCha20-Poly1305
//!     with PSK directly over `session_id || packet_id || main_header || payload`.
//!   - Main header (`type` 0=client/1=server, `timestamp` ±30s validation,
//!     server echoes `client_session_id`, `padding_length` <= 900 + random
//!     padding, SOCKS5 address, payload), monotonic `packet_id` starting at 0
//!     (overflow-guarded), server session table with 2048-packet sliding-window
//!     replay filter and idle session expiry, routed via `Router::route` +
//!     `Outbound::dial_udp`.
//!   - Production outbound connects its `UdpSocket` to the server (`send`/`recv`);
//!     production inbound replies via `send_to` on the listening `UdpSocket` so
//!     source IP:port is preserved.
//! - Shadowsocks SIP003 plugins (`plugin` / `plugin_opts`, client + server
//!   extension, works with both classic and 2022 TCP):
//!   - `obfs-local` / `obfs-server` / `simple-obfs`: `obfs=http` (strict HTTP
//!     101 response validation) and `obfs=tls` (ClientHello SessionTicket
//!     `0x0023` + SNI `0x0000`, exact 96-byte `simple-obfs` ServerHello + 6-byte
//!     ChangeCipherSpec + `0x16` Encrypted Handshake Message carrying first
//!     server payload + `0x17` Application Data records for subsequent payloads).
//!   - `v2ray-plugin`: `mode=websocket` (`host`, `path`, optional `tls` +
//!     `cert`/`key`/`insecure`), reusing `transport::wrap_client`/`wrap_server`
//!     and `tls_util`. NOTE: When `mux` is omitted, this behaves like sing-box
//!     (`mux=0`, unmuxed WebSocket); native upstream `v2ray-plugin` servers
//!     default to `mux=1`, so the server must set `mux=0` to interoperate.
//!     Note also that sing-box's official inbound schema omits `plugin`; inbound
//!     `plugin`/`plugin_opts` is supported here as a SIP003 server extension
//!     (and `transport::ws_server` does not validate HTTP `path`/`Host`).
//!   - Per sing-box/SIP003 semantics, plugins wrap TCP only; UDP bypasses the
//!     plugin and relays directly over UDP.
//!
//! - Shadowsocks 2022 multi-user (SIP023 identity headers): inbound
//!   `password`=iPSK + `users:[{name,password=uPSK}]` (AES methods only,
//!   chacha multi-user is an explicit error as upstream), client outbound
//!   password `iPSK:uPSK`. Multi-layer client password
//!   `iPSK1:iPSK2:uPSK` relays through an inbound with
//!   `password`=iPSK1 + `destinations:[{name,server,server_port,
//!   password=iPSK2}]` (TCP strips one identity header and splices the
//!   remaining stream untouched; UDP re-encrypts only the separate
//!   header to the destination PSK). `users`+`destinations` combined,
//!   a chain in `users[].password`, destinations on classic/chacha
//!   methods, `destinations` on an outbound, and plugin+destinations
//!   are all explicit config errors. TCP identity headers between salt
//!   and AEAD chunks; UDP identity headers between separate header and
//!   AEAD body, replies carry no identity header and use uPSK.
//!   Classic AEAD inbound `users` also supported (per-user password tried
//!   on TCP first chunk / UDP packet).
//!
//! NOT implemented (explicit errors where configured, never faked):
//! - `managed` (SSM API dynamic users).
//! - `v2ray-plugin` `mux` mode (`mux` enabled / non-zero errors) and `quic` mode.
//! - Unknown `plugin` names, unknown `obfs` modes, `multiplex`.
//!   `udp_over_tcp` (UoT v1/v2) is implemented client+server via crate::uot.
//! - Interop verified 2026-12-23 against sing-box 1.14.11: obfs http/tls and
//!   v2ray-plugin ws (sing-box client -> this server), SS2022 UDP one-way
//!   decode (full UDP round-trip blocked by sandbox seccomp denying
//!   unconnected UDP sendto). shadowsocks-rust / standalone simple-obfs /
//!   v2ray-plugin binaries not tested.
//!
//! Router: crate::route::Router::route(inbound_tag,&Addr)->OutboundRef.

use crate::core::*;
use crate::tls_util::{tls_client, tls_server};
use crate::transport::{
    bridged, head_field, read_http_head, wrap_client as ws_wrap_client,
    wrap_server as ws_wrap_server,
};
use aes::cipher::{
    generic_array::GenericArray as AesBlock, BlockDecrypt, BlockEncrypt, KeyInit as AesBlockKeyInit,
};
use aes_gcm::aead::Aead;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use rand::RngCore;
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const SS2022_UDP_HEADER_CLIENT: u8 = 0;
const SS2022_UDP_HEADER_SERVER: u8 = 1;
const SS2022_UDP_MAX_TIMESTAMP_SKEW: u64 = 30;
const SS2022_UDP_MAX_PADDING: usize = 900;
/// Upstream listen-field udp_timeout default (5m).
const SS_UDP_TIMEOUT_DEFAULT: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, PartialEq, Debug)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha,
}
impl Cipher {
    fn key_len(&self) -> usize {
        match self {
            Cipher::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn encrypt(&self, key: &[u8], nonce_ctr: u64, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_ctr.to_le_bytes());
        self.encrypt_with_nonce(key, &nonce, plain)
    }
    fn decrypt(&self, key: &[u8], nonce_ctr: u64, cipher: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&nonce_ctr.to_le_bytes());
        self.decrypt_with_nonce(key, &nonce, cipher)
    }
    fn encrypt_with_nonce(&self, key: &[u8], nonce: &[u8; 12], plain: &[u8]) -> Result<Vec<u8>> {
        let out = match self {
            Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(nonce), plain),
            Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(aes_gcm::Nonce::from_slice(nonce), plain),
            Cipher::ChaCha => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plain),
        };
        out.map_err(|e| anyhow!("aead encrypt: {e}"))
    }
    fn decrypt_with_nonce(&self, key: &[u8], nonce: &[u8; 12], cipher: &[u8]) -> Result<Vec<u8>> {
        let out = match self {
            Cipher::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(nonce), cipher),
            Cipher::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(aes_gcm::Nonce::from_slice(nonce), cipher),
            Cipher::ChaCha => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), cipher),
        };
        out.map_err(|_| anyhow!("aead decrypt failed (bad password/method?)"))
    }
}

#[derive(Clone, Debug, PartialEq)]
enum ObfsMode {
    Http,
    Tls,
}

#[derive(Clone, Debug, PartialEq)]
enum SsPlugin {
    None,
    SimpleObfs {
        mode: ObfsMode,
        host: String,
        uri: String,
    },
    V2rayPlugin {
        host: Option<String>,
        path: String,
        tls: bool,
        cert: Option<String>,
        key: Option<String>,
        insecure: bool,
    },
}

#[derive(Clone)]
struct SsUser {
    name: String,
    /// 2022: uPSK; classic: EVP_BytesToKey master key
    key_material: Vec<u8>,
}

#[derive(Clone)]
struct SsDestination {
    name: String,
    server: Addr,
    /// Raw next-layer iPSK bytes (2022 key length).
    psk: Vec<u8>,
}

#[derive(Clone)]
struct SsConfig {
    tag: String,
    server: Addr,
    cipher: Cipher,
    is2022: bool,
    /// classic: master key from EVP_BytesToKey; 2022: raw PSK
    /// (client multi-user: uPSK; server multi-user: iPSK)
    key_material: Vec<u8>,
    /// Client SIP023 identity layers before the final uPSK, in order.
    identity_psks: Vec<Vec<u8>>,
    /// Server multi-user table (empty = single-user).
    users: Vec<SsUser>,
    /// SIP023 relay destinations (inbound only; empty = terminal server).
    destinations: Vec<SsDestination>,
    /// udp_over_tcp version when enabled (outbound).
    uot_version: Option<u8>,
    /// network restriction: None = tcp+udp, Some("tcp"/"udp").
    network: Option<String>,
    /// Inbound UDP NAT/session expiry (listen udp_timeout, default 5m).
    udp_timeout: Duration,
    plugin: SsPlugin,
}

impl SsConfig {
    /// Effective single-user config for one resolved user key.
    fn for_user(&self, key_material: Vec<u8>) -> SsConfig {
        let mut c = self.clone();
        c.key_material = key_material;
        c.identity_psks = Vec::new();
        c.users = Vec::new();
        c.destinations = Vec::new();
        c.uot_version = None;
        c
    }
}

fn parse_method(method: &str) -> Result<(Cipher, bool)> {
    Ok(match method {
        "aes-128-gcm" => (Cipher::Aes128Gcm, false),
        "aes-256-gcm" => (Cipher::Aes256Gcm, false),
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => (Cipher::ChaCha, false),
        "2022-blake3-aes-128-gcm" => (Cipher::Aes128Gcm, true),
        "2022-blake3-aes-256-gcm" => (Cipher::Aes256Gcm, true),
        "2022-blake3-chacha20-poly1305" => (Cipher::ChaCha, true),
        other => return Err(anyhow!("unsupported shadowsocks method: {other}")),
    })
}

fn parse_plugin_opts(opts: &str) -> HashMap<String, Option<String>> {
    let mut map = HashMap::new();
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in opts.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ';' {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    for part in parts {
        if let Some((k, v)) = part.split_once('=') {
            map.insert(k.trim().to_ascii_lowercase(), Some(v.trim().to_string()));
        } else {
            map.insert(part.trim().to_ascii_lowercase(), None);
        }
    }
    map
}

fn validate_no_crlf(name: &str, val: &str) -> Result<()> {
    if val.contains('\r') || val.contains('\n') {
        return Err(anyhow!(
            "shadowsocks plugin option '{name}' must not contain CR/LF"
        ));
    }
    Ok(())
}

fn parse_plugin(v: &Value) -> Result<SsPlugin> {
    let opts_str = s_strict(v, "plugin_opts", "shadowsocks")?.unwrap_or("");
    let Some(plugin) = s_strict(v, "plugin", "shadowsocks")?
        .map(str::trim)
        .filter(|x| !x.is_empty())
    else {
        return Ok(SsPlugin::None);
    };
    let opts = parse_plugin_opts(opts_str);
    match plugin {
        "obfs-local" | "obfs-server" | "simple-obfs" => {
            let mode = match opts
                .get("obfs")
                .and_then(|x| x.as_deref())
                .unwrap_or("http")
                .to_ascii_lowercase()
                .as_str()
            {
                "http" => ObfsMode::Http,
                "tls" => ObfsMode::Tls,
                other => {
                    return Err(anyhow!(
                        "shadowsocks simple-obfs unsupported mode '{other}' (expected http or tls)"
                    ))
                }
            };
            let host = opts
                .get("obfs-host")
                .and_then(|x| x.clone())
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| "cloudfront.net".to_string());
            validate_no_crlf("obfs-host", &host)?;
            if host.len() > 255 {
                return Err(anyhow!(
                    "shadowsocks simple-obfs obfs-host too long: {} > 255",
                    host.len()
                ));
            }
            let raw_uri = opts
                .get("obfs-uri")
                .and_then(|x| x.clone())
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| "/".to_string());
            validate_no_crlf("obfs-uri", &raw_uri)?;
            let uri = if raw_uri.starts_with('/') {
                raw_uri
            } else {
                format!("/{raw_uri}")
            };
            Ok(SsPlugin::SimpleObfs { mode, host, uri })
        }
        "v2ray-plugin" => {
            let mode = opts
                .get("mode")
                .and_then(|x| x.as_deref())
                .unwrap_or("websocket")
                .to_ascii_lowercase();
            if mode != "websocket" && mode != "ws" {
                return Err(anyhow!(
                    "shadowsocks v2ray-plugin unsupported mode '{mode}' (only websocket is supported)"
                ));
            }
            if let Some(mux_val) = opts.get("mux") {
                let disabled = matches!(
                    mux_val
                        .as_deref()
                        .map(|x| x.to_ascii_lowercase())
                        .as_deref(),
                    Some("0") | Some("false")
                );
                if !disabled {
                    return Err(anyhow!(
                        "shadowsocks v2ray-plugin mux mode unsupported (omit mux or set mux=0)"
                    ));
                }
            }
            let tls = match opts.get("tls") {
                None => false,
                Some(None) => true,
                Some(Some(val)) => {
                    !matches!(val.to_ascii_lowercase().as_str(), "0" | "false" | "no")
                }
            };
            let insecure = match opts
                .get("insecure")
                .or_else(|| opts.get("skip-cert-verify"))
            {
                None => false,
                Some(None) => true,
                Some(Some(val)) => !matches!(val.to_ascii_lowercase().as_str(), "0" | "false"),
            };
            let host = opts
                .get("host")
                .and_then(|x| x.clone())
                .filter(|x| !x.is_empty());
            if let Some(ref h) = host {
                validate_no_crlf("host", h)?;
            }
            let raw_path = opts
                .get("path")
                .and_then(|x| x.clone())
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| "/".to_string());
            validate_no_crlf("path", &raw_path)?;
            let path = if raw_path.starts_with('/') {
                raw_path
            } else {
                format!("/{raw_path}")
            };
            let cert = opts
                .get("cert")
                .and_then(|x| x.clone())
                .filter(|x| !x.is_empty());
            let key = opts
                .get("key")
                .and_then(|x| x.clone())
                .filter(|x| !x.is_empty());
            Ok(SsPlugin::V2rayPlugin {
                host,
                path,
                tls,
                cert,
                key,
                insecure,
            })
        }
        other => Err(anyhow!("unsupported shadowsocks plugin: {other}")),
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut ctx = md5::Context::new();
        ctx.consume(&prev);
        ctx.consume(password);
        prev = ctx.compute().0.to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn session_key(cfg: &SsConfig, salt: &[u8]) -> Vec<u8> {
    let kl = cfg.cipher.key_len();
    let mut key = vec![0u8; kl];
    if cfg.is2022 {
        let mut material = cfg.key_material.clone();
        material.extend_from_slice(salt);
        let derived = blake3_derive_key(b"shadowsocks 2022 session subkey", &material);
        key.copy_from_slice(&derived[..kl]);
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), &cfg.key_material);
        hk.expand(b"ss-subkey", &mut key)
            .expect("hkdf expand length ok");
    }
    key
}

// ---------- BLAKE3 (derive_key mode, single chunk <=1024B input) ----------
const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
fn blake3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}
fn blake3_compress(
    cv: &[u32; 8],
    block: &[u8; 64],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        BLAKE3_IV[0],
        BLAKE3_IV[1],
        BLAKE3_IV[2],
        BLAKE3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut msg = m;
    for round in 0..7 {
        blake3_g(&mut state, 0, 4, 8, 12, msg[0], msg[1]);
        blake3_g(&mut state, 1, 5, 9, 13, msg[2], msg[3]);
        blake3_g(&mut state, 2, 6, 10, 14, msg[4], msg[5]);
        blake3_g(&mut state, 3, 7, 11, 15, msg[6], msg[7]);
        blake3_g(&mut state, 0, 5, 10, 15, msg[8], msg[9]);
        blake3_g(&mut state, 1, 6, 11, 12, msg[10], msg[11]);
        blake3_g(&mut state, 2, 7, 8, 13, msg[12], msg[13]);
        blake3_g(&mut state, 3, 4, 9, 14, msg[14], msg[15]);
        if round < 6 {
            let mut permuted = [0u32; 16];
            for i in 0..16 {
                permuted[i] = msg[MSG_PERMUTATION[i]];
            }
            msg = permuted;
        }
    }
    let mut out = [0u32; 16];
    for i in 0..8 {
        out[i] = state[i] ^ state[i + 8];
        out[i + 8] = state[i + 8] ^ cv[i];
    }
    out
}
/// Single-chunk BLAKE3 with given key words + flags; returns 32-byte output.
fn blake3_chunk(key: [u32; 8], flags: u32, input: &[u8]) -> [u8; 32] {
    assert!(input.len() <= 1024, "blake3_chunk single-chunk only");
    const CHUNK_START: u32 = 1;
    const CHUNK_END: u32 = 2;
    const ROOT: u32 = 8;
    let mut cv = key;
    let blocks: Vec<&[u8]> = if input.is_empty() {
        vec![&[]]
    } else {
        input.chunks(64).collect()
    };
    let mut out_words = [0u32; 16];
    for (i, blk) in blocks.iter().enumerate() {
        let last = i == blocks.len() - 1;
        let mut block = [0u8; 64];
        block[..blk.len()].copy_from_slice(blk);
        let mut f = flags;
        if i == 0 {
            f |= CHUNK_START;
        }
        if last {
            f |= CHUNK_END | ROOT;
        }
        out_words = blake3_compress(&cv, &block, 0, blk.len() as u32, f);
        if !last {
            cv.copy_from_slice(&out_words[..8]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&out_words[i].to_le_bytes());
    }
    out
}
pub fn blake3_derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    const DERIVE_KEY_CONTEXT: u32 = 32;
    const DERIVE_KEY_MATERIAL: u32 = 64;
    let context_key = blake3_chunk(BLAKE3_IV, DERIVE_KEY_CONTEXT, context);
    let mut key_words = [0u32; 8];
    for i in 0..8 {
        key_words[i] = u32::from_le_bytes([
            context_key[i * 4],
            context_key[i * 4 + 1],
            context_key[i * 4 + 2],
            context_key[i * 4 + 3],
        ]);
    }
    blake3_chunk(key_words, DERIVE_KEY_MATERIAL, material)
}

pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    blake3_chunk(BLAKE3_IV, 0, input)
}

/// SIP023: first 16 bytes of BLAKE3 hash of a PSK identifies the next layer.
fn psk_hash16(psk: &[u8]) -> [u8; 16] {
    let h = blake3_hash(psk);
    h[..16].try_into().unwrap()
}

/// SIP023 TCP identity header for one layer.
fn tcp_identity_header(
    cipher: Cipher,
    ipsk: &[u8],
    salt: &[u8],
    next_psk: &[u8],
) -> Result<[u8; 16]> {
    let mut material = ipsk.to_vec();
    material.extend_from_slice(salt);
    let derived = blake3_derive_key(b"shadowsocks 2022 identity subkey", &material);
    ss2022_aes_encrypt_block(cipher, &derived[..cipher.key_len()], &psk_hash16(next_psk))
}

fn tcp_identity_lookup(cfg: &SsConfig, salt: &[u8], header: &[u8; 16]) -> Result<SsUser> {
    let mut material = cfg.key_material.clone();
    material.extend_from_slice(salt);
    let derived = blake3_derive_key(b"shadowsocks 2022 identity subkey", &material);
    let plain = ss2022_aes_decrypt_block(cfg.cipher, &derived[..cfg.cipher.key_len()], header)?;
    cfg.users
        .iter()
        .find(|u| psk_hash16(&u.key_material) == plain)
        .cloned()
        .ok_or_else(|| anyhow!("ss2022 multi-user: unknown user identity"))
}

// ---------- SIP003 plugins (simple-obfs HTTP/TLS + v2ray-plugin WS) ----------

fn obfs_http_client(wire: BoxStream, host: String, uri: String) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let up = tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            let first_n = match far_r.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let mut key = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut key);
            let key_b64 = STANDARD.encode(key);
            let head = format!(
                "GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.68.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key_b64}\r\nContent-Length: {first_n}\r\n\r\n"
            );
            if wire_w.write_all(head.as_bytes()).await.is_err()
                || wire_w.write_all(&buf[..first_n]).await.is_err()
                || wire_w.flush().await.is_err()
            {
                return;
            }
            let _ = tokio::io::copy(&mut far_r, &mut wire_w).await;
            let _ = wire_w.shutdown().await;
        });
        // Guarded: pump abort (near drop) must not detach this sub-pump.
        let _up = crate::transport::AbortOnDrop(up);
        // Strip HTTP response header byte-by-byte until \r\n\r\n
        let mut hdr = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        let mut ok = false;
        loop {
            match wire_r.read(&mut byte).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    hdr.push(byte[0]);
                    if hdr.ends_with(b"\r\n\r\n") {
                        let s = String::from_utf8_lossy(&hdr);
                        let first_line = s.lines().next().unwrap_or("");
                        if first_line.starts_with("HTTP/1.") && first_line.contains(" 101") {
                            ok = true;
                        }
                        break;
                    }
                    if hdr.len() > 65536 {
                        break;
                    }
                }
            }
        }
        if ok {
            let _ = tokio::io::copy(&mut wire_r, &mut far_w).await;
        }
        let _ = far_w.shutdown().await;
    })
}

async fn obfs_http_server(mut wire: BoxStream) -> Result<BoxStream> {
    let head = read_http_head(&mut wire).await?;
    let first_line = head.lines().next().unwrap_or("");
    if !first_line.contains("HTTP/1.") {
        return Err(anyhow!(
            "simple-obfs http: invalid request line '{first_line}'"
        ));
    }
    let key = head_field(&head, "sec-websocket-key").unwrap_or("dGhlIHNhbXBsZSBub25jZQ==");
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = STANDARD.encode(hasher.finalize());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.18.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    wire.write_all(resp.as_bytes()).await?;
    wire.flush().await?;
    Ok(wire)
}

fn build_obfs_tls_client_hello(host: &str, payload: &[u8]) -> Vec<u8> {
    // Extensions: SessionTicket (0x0023) carrying initial payload + SNI (0x0000)
    let mut exts = Vec::new();
    // Session Ticket extension (0x0023)
    exts.extend_from_slice(&0x0023u16.to_be_bytes());
    exts.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    exts.extend_from_slice(payload);
    // SNI extension (0x0000)
    let host_bytes = host.as_bytes();
    let sni_list_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + sni_list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    // ClientHello body
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);
    let ts = (now_secs() as u32).to_be_bytes();
    random[..4].copy_from_slice(&ts);
    body.extend_from_slice(&random);
    body.push(32); // session id len
    let mut sid = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sid);
    body.extend_from_slice(&sid);
    // Cipher suites (4 common suites = 8 bytes)
    let suites: &[u8] = &[0x00, 0x08, 0xc0, 0x2f, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8];
    body.extend_from_slice(suites);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header (type 0x01 + 3-byte len)
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let bl = body.len() as u32;
    hs.push(((bl >> 16) & 0xff) as u8);
    hs.push(((bl >> 8) & 0xff) as u8);
    hs.push((bl & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS record header: 0x16 0x03 0x01 <len u16 BE>
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn parse_obfs_tls_client_hello(hs: &[u8]) -> Result<Vec<u8>> {
    if hs.len() < 4 || hs[0] != 0x01 {
        return Err(anyhow!("simple-obfs tls: expected ClientHello handshake"));
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return Err(anyhow!("simple-obfs tls: truncated ClientHello"));
    }
    let body = &hs[4..4 + hs_len];
    let mut pos = 2 + 32; // version + random
    if body.len() < pos + 1 {
        return Err(anyhow!("simple-obfs tls: short ClientHello"));
    }
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if body.len() < pos + 2 {
        return Err(anyhow!("simple-obfs tls: truncated cipher suites len"));
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if body.len() < pos + 1 {
        return Err(anyhow!("simple-obfs tls: truncated compression len"));
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    if body.len() < pos + 2 {
        return Err(anyhow!("simple-obfs tls: missing extensions"));
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if body.len() < pos + exts_len {
        return Err(anyhow!("simple-obfs tls: truncated extensions"));
    }
    let end = pos + exts_len;
    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > end {
            return Err(anyhow!("simple-obfs tls: truncated extension body"));
        }
        if ext_type == 0x0023 {
            return Ok(body[pos..pos + ext_len].to_vec());
        }
        pos += ext_len;
    }
    Err(anyhow!(
        "simple-obfs tls: missing session ticket extension (0x0023)"
    ))
}

/// Build exact 96-byte simple-obfs ServerHello + 6-byte ChangeCipherSpec (102B total),
/// matching `shadowsocks/simple-obfs` (`src/obfs_tls.c`) and `mihomo`/`sing-box` clients.
fn build_obfs_tls_server_hello() -> Vec<u8> {
    let mut body = Vec::with_capacity(87);
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);
    let ts = (now_secs() as u32).to_be_bytes();
    random[..4].copy_from_slice(&ts);
    body.extend_from_slice(&random);
    body.push(32); // session_id len
    let mut sid = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sid);
    body.extend_from_slice(&sid);
    // Cipher suite TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 + null compression
    body.extend_from_slice(&[0xcc, 0xa8, 0x00]);
    // 15 bytes of extensions matching real simple-obfs ServerHello (total record = 96B):
    // renegotiation_info (5B) + ec_point_formats (6B) + session_ticket (4B)
    body.extend_from_slice(&[
        0x00, 0x0f, // extensions length = 15
        0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
        0x00, 0x23, 0x00, 0x00, // session_ticket
    ]);
    debug_assert_eq!(body.len(), 87);

    let mut hs = Vec::with_capacity(91);
    hs.push(0x02); // ServerHello
    hs.extend_from_slice(&[0x00, 0x00, 0x57]); // 87 bytes
    hs.extend_from_slice(&body);
    debug_assert_eq!(hs.len(), 91);

    let mut out = Vec::with_capacity(102);
    // ServerHello record (96 bytes total)
    out.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x5b]);
    out.extend_from_slice(&hs);
    // ChangeCipherSpec record (6 bytes total)
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    debug_assert_eq!(out.len(), 102);
    out
}

async fn write_tls_record<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    content_type: u8,
    data: &[u8],
) -> std::io::Result<()> {
    let mut hdr = [content_type, 0x03, 0x03, 0, 0];
    hdr[3..5].copy_from_slice(&(data.len() as u16).to_be_bytes());
    w.write_all(&hdr).await?;
    w.write_all(data).await
}

async fn write_tls_appdata_record<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
) -> std::io::Result<()> {
    for chunk in data.chunks(16384) {
        write_tls_record(w, 0x17, chunk).await?;
    }
    w.flush().await
}

fn obfs_tls_client(wire: BoxStream, host: String) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let up = tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            let first_n = match far_r.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            // Keep first ClientHello record strictly under 16384 bytes
            let max_hello_payload = 16384usize.saturating_sub(host.len() + 200);
            let hello_n = std::cmp::min(first_n, max_hello_payload);
            let ch = build_obfs_tls_client_hello(&host, &buf[..hello_n]);
            if wire_w.write_all(&ch).await.is_err() {
                return;
            }
            if hello_n < first_n
                && write_tls_appdata_record(&mut wire_w, &buf[hello_n..first_n])
                    .await
                    .is_err()
            {
                return;
            }
            let _ = wire_w.flush().await;
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_tls_appdata_record(&mut wire_w, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });
        // Guarded: pump abort (near drop) must not detach this sub-pump.
        let _up = crate::transport::AbortOnDrop(up);
        // Real simple-obfs server sends:
        //   1) 0x16 ServerHello (96B)
        //   2) 0x14 ChangeCipherSpec (6B)
        //   3) 0x16 Encrypted Handshake Message carrying FIRST server payload!
        //   4) 0x17 Application Data carrying subsequent server payloads.
        let mut seen_ccs = false;
        loop {
            let mut hdr = [0u8; 5];
            if wire_r.read_exact(&mut hdr).await.is_err() {
                break;
            }
            if hdr[1] != 0x03 {
                break;
            }
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut payload = vec![0u8; rec_len];
            if wire_r.read_exact(&mut payload).await.is_err() {
                break;
            }
            match hdr[0] {
                0x14 => {
                    seen_ccs = true;
                    continue;
                }
                0x16 if !seen_ccs => continue, // ServerHello before ChangeCipherSpec
                0x16 | 0x17 => {
                    // 0x16 after CCS is the first server payload (Encrypted Handshake Message);
                    // 0x17 is Application Data.
                    if far_w.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        let _ = far_w.shutdown().await;
    })
}

async fn obfs_tls_server(mut wire: BoxStream) -> Result<BoxStream> {
    let mut hdr = [0u8; 5];
    wire.read_exact(&mut hdr).await?;
    if hdr[0] != 0x16 || hdr[1] != 0x03 {
        return Err(anyhow!(
            "simple-obfs tls: expected TLS ClientHello record (0x16 0x03), got {:02x} {:02x}",
            hdr[0],
            hdr[1]
        ));
    }
    let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut hs = vec![0u8; rec_len];
    wire.read_exact(&mut hs).await?;
    let initial_payload = parse_obfs_tls_client_hello(&hs)?;

    Ok(bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let up = tokio::spawn(async move {
            let mut sent_hello = false;
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !sent_hello {
                            sent_hello = true;
                            // Real simple-obfs server coalesces ServerHello(96B) + CCS(6B) +
                            // Encrypted Handshake Message (0x16 0x03 0x03 <len> <first chunk>)
                            let sh = build_obfs_tls_server_hello();
                            if wire_w.write_all(&sh).await.is_err() {
                                break;
                            }
                            let mut chunks = buf[..n].chunks(16384);
                            if let Some(first_chunk) = chunks.next() {
                                if write_tls_record(&mut wire_w, 0x16, first_chunk)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            let mut ok = true;
                            for rest in chunks {
                                if write_tls_record(&mut wire_w, 0x17, rest).await.is_err() {
                                    ok = false;
                                    break;
                                }
                            }
                            if !ok || wire_w.flush().await.is_err() {
                                break;
                            }
                        } else if write_tls_appdata_record(&mut wire_w, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });
        // Guarded: pump abort (near drop) must not detach this sub-pump.
        let _up = crate::transport::AbortOnDrop(up);
        if !initial_payload.is_empty() && far_w.write_all(&initial_payload).await.is_err() {
            let _ = far_w.shutdown().await;
            return;
        }
        loop {
            let mut hdr = [0u8; 5];
            if wire_r.read_exact(&mut hdr).await.is_err() {
                break;
            }
            if hdr[1] != 0x03 {
                break;
            }
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut payload = vec![0u8; rec_len];
            if wire_r.read_exact(&mut payload).await.is_err() {
                break;
            }
            match hdr[0] {
                0x17 => {
                    if far_w.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                0x14 | 0x16 => continue,
                _ => break,
            }
        }
        let _ = far_w.shutdown().await;
    }))
}

async fn wrap_plugin_client(
    mut wire: BoxStream,
    plugin: &SsPlugin,
    server: &Addr,
) -> Result<BoxStream> {
    match plugin {
        SsPlugin::None => Ok(wire),
        SsPlugin::SimpleObfs { mode, host, uri } => match mode {
            ObfsMode::Http => Ok(obfs_http_client(wire, host.clone(), uri.clone())),
            ObfsMode::Tls => Ok(obfs_tls_client(wire, host.clone())),
        },
        SsPlugin::V2rayPlugin {
            host,
            path,
            tls,
            cert,
            insecure,
            ..
        } => {
            if *tls {
                let mut tcfg = json!({
                    "enabled": true,
                    "insecure": *insecure,
                });
                if let Some(h) = host {
                    tcfg["server_name"] = Value::String(h.clone());
                }
                if let Some(c) = cert {
                    tcfg["certificate_path"] = Value::String(c.clone());
                }
                wire = tls_client(wire, &tcfg, &server.host()).await?;
            }
            let mut ws_cfg = json!({
                "type": "ws",
                "path": path,
            });
            if let Some(h) = host {
                ws_cfg["host"] = Value::String(h.clone());
            }
            ws_wrap_client(wire, &ws_cfg, server).await
        }
    }
}

async fn wrap_plugin_server(mut wire: BoxStream, plugin: &SsPlugin) -> Result<BoxStream> {
    match plugin {
        SsPlugin::None => Ok(wire),
        SsPlugin::SimpleObfs { mode, .. } => match mode {
            ObfsMode::Http => obfs_http_server(wire).await,
            ObfsMode::Tls => obfs_tls_server(wire).await,
        },
        SsPlugin::V2rayPlugin {
            host,
            path,
            tls,
            cert,
            key,
            ..
        } => {
            if *tls {
                let mut tcfg = json!({ "enabled": true });
                if let Some(h) = host {
                    tcfg["server_name"] = Value::String(h.clone());
                }
                if let Some(c) = cert {
                    tcfg["certificate_path"] = Value::String(c.clone());
                }
                if let Some(k) = key {
                    tcfg["key_path"] = Value::String(k.clone());
                }
                wire = tls_server(wire, &tcfg).await?;
            }
            let ws_cfg = json!({
                "type": "ws",
                "path": path,
            });
            ws_wrap_server(wire, &ws_cfg).await
        }
    }
}

// ---------- encrypted stream bridge (TCP) ----------

enum DecInit {
    /// session key already known
    Key(Vec<u8>),
    /// read salt from wire, derive; if Some(client_salt) also consume+verify
    /// a 2022 response header (fixed AEAD chunk)
    Salt {
        cfg: Box<SsConfig>,
        expect_resp_header_salt: Option<Vec<u8>>,
    },
}

/// Bridge variant with explicit starting nonce counters (2022 response
/// header consumes nonce 0 on the server->client direction).
// Thin forwarding wrapper to ss_bridge_ctr_init without initial_dec_plain.
#[allow(clippy::too_many_arguments)]
fn ss_bridge_ctr(
    wire: BoxStream,
    cipher: Cipher,
    enc_key: Vec<u8>,
    enc_ctr_start: u64,
    dec: DecInit,
    dec_ctr_start: u64,
    raw_prefix: Vec<u8>,
    first_chunk: Vec<u8>,
) -> BoxStream {
    ss_bridge_ctr_init(
        wire,
        cipher,
        enc_key,
        enc_ctr_start,
        dec,
        dec_ctr_start,
        raw_prefix,
        first_chunk,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn ss_bridge_ctr_init(
    wire: BoxStream,
    cipher: Cipher,
    enc_key: Vec<u8>,
    enc_ctr_start: u64,
    dec: DecInit,
    dec_ctr_start: u64,
    raw_prefix: Vec<u8>,
    first_chunk: Vec<u8>,
    initial_dec_plain: Vec<u8>,
) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, mut wire_w) = tokio::io::split(wire);
        let up = tokio::spawn(async move {
            let mut ctr = enc_ctr_start;
            if !raw_prefix.is_empty() && wire_w.write_all(&raw_prefix).await.is_err() {
                return;
            }
            let mut pending = first_chunk;
            let mut buf = vec![0u8; 0x3fff];
            loop {
                let data: Vec<u8> = if !pending.is_empty() {
                    std::mem::take(&mut pending)
                } else {
                    match far_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf[..n].to_vec(),
                    }
                };
                for chunk in data.chunks(0x3fff) {
                    let len_enc =
                        match cipher.encrypt(&enc_key, ctr, &(chunk.len() as u16).to_be_bytes()) {
                            Ok(x) => x,
                            Err(_) => return,
                        };
                    ctr += 1;
                    let payload_enc = match cipher.encrypt(&enc_key, ctr, chunk) {
                        Ok(x) => x,
                        Err(_) => return,
                    };
                    ctr += 1;
                    if wire_w.write_all(&len_enc).await.is_err()
                        || wire_w.write_all(&payload_enc).await.is_err()
                        || wire_w.flush().await.is_err()
                    {
                        return;
                    }
                }
            }
            let _ = wire_w.shutdown().await;
        });
        // Guarded: pump abort (near drop) must not detach this sub-pump.
        let _up = crate::transport::AbortOnDrop(up);
        let (dec_key, mut ctr) = match dec {
            DecInit::Key(k) => (k, dec_ctr_start),
            DecInit::Salt {
                cfg,
                expect_resp_header_salt,
            } => {
                let mut salt = vec![0u8; cfg.cipher.key_len()];
                if wire_r.read_exact(&mut salt).await.is_err() {
                    return;
                }
                let key = session_key(&cfg, &salt);
                let mut c = dec_ctr_start;
                if let Some(client_salt) = expect_resp_header_salt {
                    // SIP022 response fixed header:
                    // type(1) | ts(8) | request salt | length(2),
                    // where length is the first payload chunk length
                    // (the header acts as the first length chunk).
                    let hlen = 1 + 8 + client_salt.len() + 2 + 16;
                    let mut h = vec![0u8; hlen];
                    if wire_r.read_exact(&mut h).await.is_err() {
                        return;
                    }
                    let first_len = match cfg.cipher.decrypt(&key, c, &h) {
                        Ok(plain)
                            if plain[0] == 1
                                && plain[9..9 + client_salt.len()] == client_salt[..] =>
                        {
                            u16::from_be_bytes([
                                plain[9 + client_salt.len()],
                                plain[10 + client_salt.len()],
                            ]) as usize
                        }
                        _ => {
                            return;
                        }
                    };
                    c += 1;
                    {
                        let mut payload_enc = vec![0u8; first_len + 16];
                        if wire_r.read_exact(&mut payload_enc).await.is_err() {
                            return;
                        }
                        match cfg.cipher.decrypt(&key, c, &payload_enc) {
                            Ok(plain) => {
                                if !plain.is_empty() && far_w.write_all(&plain).await.is_err() {
                                    return;
                                }
                            }
                            Err(_) => return,
                        }
                        c += 1;
                    }
                }
                (key, c)
            }
        };
        if !initial_dec_plain.is_empty() && far_w.write_all(&initial_dec_plain).await.is_err() {
            return;
        }
        loop {
            let mut len_enc = [0u8; 18];
            if wire_r.read_exact(&mut len_enc).await.is_err() {
                break;
            }
            let len_plain = match cipher.decrypt(&dec_key, ctr, &len_enc) {
                Ok(x) => x,
                Err(_) => break,
            };
            ctr += 1;
            if len_plain.len() != 2 {
                break;
            }
            let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            let mut payload_enc = vec![0u8; len + 16];
            if wire_r.read_exact(&mut payload_enc).await.is_err() {
                break;
            }
            let plain = match cipher.decrypt(&dec_key, ctr, &payload_enc) {
                Ok(x) => x,
                Err(_) => break,
            };
            ctr += 1;
            if far_w.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = far_w.shutdown().await;
    })
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------- Shadowsocks 2022 UDP (SIP022) ----------

/// 2048-packet sliding window replay filter for SIP022 UDP packet IDs.
#[derive(Clone, Debug)]
struct ReplayWindow {
    initialized: bool,
    max_id: u64,
    bits: [u64; 32], // 32 * 64 = 2048 packets
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            initialized: false,
            max_id: 0,
            bits: [0u64; 32],
        }
    }

    /// Returns `true` if `packet_id` is fresh and accepted, `false` if replayed or too old.
    fn check_and_insert(&mut self, packet_id: u64) -> bool {
        const WINDOW: u64 = 2048;
        if !self.initialized {
            self.initialized = true;
            self.max_id = packet_id;
            self.bits = [0u64; 32];
            self.bits[0] = 1;
            return true;
        }
        if packet_id > self.max_id {
            let shift = packet_id - self.max_id;
            if shift >= WINDOW {
                self.bits = [0u64; 32];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                let mut next = [0u64; 32];
                for (i, &word) in self.bits.iter().enumerate() {
                    let dst = i + word_shift;
                    if dst < 32 {
                        next[dst] |= word << bit_shift;
                    }
                    if bit_shift > 0 && dst + 1 < 32 {
                        next[dst + 1] |= word >> (64 - bit_shift);
                    }
                }
                self.bits = next;
            }
            self.max_id = packet_id;
            self.bits[0] |= 1;
            true
        } else {
            let diff = self.max_id - packet_id;
            if diff >= WINDOW {
                return false;
            }
            let word = (diff / 64) as usize;
            let bit = (diff % 64) as u32;
            let mask = 1u64 << bit;
            if (self.bits[word] & mask) != 0 {
                return false;
            }
            self.bits[word] |= mask;
            true
        }
    }
}

fn ss2022_aes_encrypt_block(cipher: Cipher, psk: &[u8], block_in: &[u8; 16]) -> Result<[u8; 16]> {
    let mut block = AesBlock::clone_from_slice(block_in);
    match cipher {
        Cipher::Aes128Gcm => {
            let c = aes::Aes128::new_from_slice(psk).map_err(|e| anyhow!("aes128 key: {e}"))?;
            c.encrypt_block(&mut block);
        }
        Cipher::Aes256Gcm => {
            let c = aes::Aes256::new_from_slice(psk).map_err(|e| anyhow!("aes256 key: {e}"))?;
            c.encrypt_block(&mut block);
        }
        Cipher::ChaCha => {
            return Err(anyhow!("aes block encrypt called for chacha"));
        }
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

fn ss2022_aes_decrypt_block(cipher: Cipher, psk: &[u8], block_in: &[u8; 16]) -> Result<[u8; 16]> {
    let mut block = AesBlock::clone_from_slice(block_in);
    match cipher {
        Cipher::Aes128Gcm => {
            let c = aes::Aes128::new_from_slice(psk).map_err(|e| anyhow!("aes128 key: {e}"))?;
            c.decrypt_block(&mut block);
        }
        Cipher::Aes256Gcm => {
            let c = aes::Aes256::new_from_slice(psk).map_err(|e| anyhow!("aes256 key: {e}"))?;
            c.decrypt_block(&mut block);
        }
        Cipher::ChaCha => {
            return Err(anyhow!("aes block decrypt called for chacha"));
        }
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

fn ss2022_udp_session_subkey(cfg: &SsConfig, session_id: u64) -> Vec<u8> {
    ss2022_udp_session_subkey_key(cfg.cipher, &cfg.key_material, session_id)
}

fn ss2022_udp_session_subkey_key(cipher: Cipher, psk: &[u8], session_id: u64) -> Vec<u8> {
    let kl = cipher.key_len();
    let mut material = Vec::with_capacity(psk.len() + 8);
    material.extend_from_slice(psk);
    material.extend_from_slice(&session_id.to_be_bytes());
    let derived = blake3_derive_key(b"shadowsocks 2022 session subkey", &material);
    derived[..kl].to_vec()
}

fn ss2022_next_packet_id(counter: &AtomicU64) -> Result<u64> {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = cur.checked_add(1) else {
            return Err(anyhow!(
                "ss2022 udp packet_id counter exhausted (must rotate session)"
            ));
        };
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(prev) => return Ok(prev),
            Err(actual) => cur = actual,
        }
    }
}

// SS-2022 UDP header fields (session/packet IDs, timestamp, addr, payload); 15+ test and prod call sites.
#[allow(clippy::too_many_arguments)]
fn ss2022_udp_encode_packet(
    cfg: &SsConfig,
    is_server: bool,
    session_id: u64,
    packet_id: u64,
    client_session_id: Option<u64>,
    timestamp: u64,
    addr: &Addr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if let Addr::Domain(h, _) = addr {
        if h.len() > u8::MAX as usize {
            return Err(anyhow!("ss2022 udp domain too long: {} > 255", h.len()));
        }
    }
    let pad_len: usize = if payload.len() < 900 {
        // Non-zero random padding (1..=32) for short packets (including DNS port 53)
        std::cmp::min(
            ((rand::random::<u16>() % 32) + 1) as usize,
            SS2022_UDP_MAX_PADDING,
        )
    } else {
        0
    };
    let mut padding = vec![0u8; pad_len];
    rand::thread_rng().fill_bytes(&mut padding);

    let mut main_body = Vec::with_capacity(32 + pad_len + payload.len());
    if is_server {
        main_body.push(SS2022_UDP_HEADER_SERVER);
        main_body.extend_from_slice(&timestamp.to_be_bytes());
        let csid = client_session_id
            .ok_or_else(|| anyhow!("ss2022 udp server packet missing client_session_id"))?;
        main_body.extend_from_slice(&csid.to_be_bytes());
    } else {
        main_body.push(SS2022_UDP_HEADER_CLIENT);
        main_body.extend_from_slice(&timestamp.to_be_bytes());
    }
    main_body.extend_from_slice(&(pad_len as u16).to_be_bytes());
    main_body.extend_from_slice(&padding);
    main_body.extend_from_slice(&addr.encode_socks());
    main_body.extend_from_slice(payload);

    let mut sep_hdr = [0u8; 16];
    sep_hdr[..8].copy_from_slice(&session_id.to_be_bytes());
    sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());

    match cfg.cipher {
        Cipher::Aes128Gcm | Cipher::Aes256Gcm => {
            // SIP023: separate header encrypted with first iPSK, then one
            // identity header per layer; body subkey from final uPSK.
            // Server replies (is_server) carry no identity headers.
            let layers: &[Vec<u8>] = if is_server { &[] } else { &cfg.identity_psks };
            let sep_key: &[u8] = layers
                .first()
                .map(|v| v.as_slice())
                .unwrap_or(&cfg.key_material);
            let enc_hdr = ss2022_aes_encrypt_block(cfg.cipher, sep_key, &sep_hdr)?;
            let subkey = ss2022_udp_session_subkey(cfg, session_id);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);
            let enc_body = cfg.cipher.encrypt_with_nonce(&subkey, &nonce, &main_body)?;
            let mut pkt = Vec::with_capacity(16 + layers.len() * 16 + enc_body.len());
            pkt.extend_from_slice(&enc_hdr);
            for (i, ipsk) in layers.iter().enumerate() {
                let next: &[u8] = layers
                    .get(i + 1)
                    .map(|v| v.as_slice())
                    .unwrap_or(&cfg.key_material);
                let mut plain = psk_hash16(next);
                for j in 0..16 {
                    plain[j] ^= sep_hdr[j];
                }
                pkt.extend_from_slice(&ss2022_aes_encrypt_block(cfg.cipher, ipsk, &plain)?);
            }
            pkt.extend_from_slice(&enc_body);
            Ok(pkt)
        }
        Cipher::ChaCha => {
            let mut nonce = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut nonce);
            let mut plain = Vec::with_capacity(16 + main_body.len());
            plain.extend_from_slice(&sep_hdr);
            plain.extend_from_slice(&main_body);
            let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&cfg.key_material)
                .map_err(|e| anyhow!("xchacha key: {e}"))?;
            let enc_body = cipher
                .encrypt(
                    chacha20poly1305::XNonce::from_slice(&nonce),
                    plain.as_slice(),
                )
                .map_err(|e| anyhow!("xchacha encrypt: {e}"))?;
            let mut pkt = Vec::with_capacity(24 + enc_body.len());
            pkt.extend_from_slice(&nonce);
            pkt.extend_from_slice(&enc_body);
            Ok(pkt)
        }
    }
}

struct Ss2022UdpDecoded {
    /// Resolved multi-user identity (server side), if any.
    user: Option<SsUser>,
    session_id: u64,
    packet_id: u64,
    client_session_id: Option<u64>,
    _timestamp: u64,
    addr: Addr,
    payload: Vec<u8>,
}

/// Shared SIP022 timestamp freshness check (30s skew), used by both
/// the UDP decode path and the TCP request-header check.
fn ss2022_check_timestamp(ts: u64, now: u64) -> Result<()> {
    if ts.abs_diff(now) > SS2022_UDP_MAX_TIMESTAMP_SKEW {
        return Err(anyhow!("ss2022 timestamp skew exceeded ({ts} vs {now})"));
    }
    Ok(())
}

fn ss2022_udp_decode_packet(
    cfg: &SsConfig,
    expect_server: bool,
    pkt: &[u8],
) -> Result<Ss2022UdpDecoded> {
    ss2022_udp_decode_at(cfg, expect_server, pkt, now_secs())
}

fn ss2022_udp_decode_at(
    cfg: &SsConfig,
    expect_server: bool,
    pkt: &[u8],
    now: u64,
) -> Result<Ss2022UdpDecoded> {
    let mut decoded_user: Option<SsUser> = None;
    let (session_id, packet_id, main_plain) = match cfg.cipher {
        Cipher::Aes128Gcm | Cipher::Aes256Gcm => {
            // Server multi-user: separate header under iPSK, one identity
            // header, body under the resolved user's uPSK.
            let identity_len = if !expect_server && !cfg.users.is_empty() {
                16
            } else {
                0
            };
            if pkt.len() < 16 + identity_len + 16 {
                return Err(anyhow!("ss2022 udp aes packet too short"));
            }
            let enc_hdr: [u8; 16] = pkt[..16].try_into().unwrap();
            let sep_hdr = ss2022_aes_decrypt_block(cfg.cipher, &cfg.key_material, &enc_hdr)?;
            let sid = u64::from_be_bytes(sep_hdr[..8].try_into().unwrap());
            let pid = u64::from_be_bytes(sep_hdr[8..16].try_into().unwrap());
            let body_key: Vec<u8> = if identity_len == 16 {
                let enc_id: [u8; 16] = pkt[16..32].try_into().unwrap();
                let mut plain = ss2022_aes_decrypt_block(cfg.cipher, &cfg.key_material, &enc_id)?;
                for j in 0..16 {
                    plain[j] ^= sep_hdr[j];
                }
                let user = cfg
                    .users
                    .iter()
                    .find(|u| psk_hash16(&u.key_material) == plain)
                    .cloned()
                    .ok_or_else(|| anyhow!("ss2022 udp multi-user: unknown user identity"))?;
                let k = user.key_material.clone();
                decoded_user = Some(user);
                k
            } else {
                cfg.key_material.clone()
            };
            let subkey = ss2022_udp_session_subkey_key(cfg.cipher, &body_key, sid);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep_hdr[4..16]);
            let plain =
                cfg.cipher
                    .decrypt_with_nonce(&subkey, &nonce, &pkt[16 + identity_len..])?;
            (sid, pid, plain)
        }
        Cipher::ChaCha => {
            if pkt.len() < 24 + 16 + 16 {
                return Err(anyhow!("ss2022 udp chacha packet too short"));
            }
            let nonce = chacha20poly1305::XNonce::from_slice(&pkt[..24]);
            let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&cfg.key_material)
                .map_err(|e| anyhow!("xchacha key: {e}"))?;
            let plain = cipher
                .decrypt(nonce, &pkt[24..])
                .map_err(|_| anyhow!("ss2022 udp xchacha decrypt failed"))?;
            if plain.len() < 16 {
                return Err(anyhow!("ss2022 udp xchacha plain too short"));
            }
            let sid = u64::from_be_bytes(plain[..8].try_into().unwrap());
            let pid = u64::from_be_bytes(plain[8..16].try_into().unwrap());
            (sid, pid, plain[16..].to_vec())
        }
    };

    let min_hdr = if expect_server {
        1 + 8 + 8 + 2
    } else {
        1 + 8 + 2
    };
    if main_plain.len() < min_hdr {
        return Err(anyhow!("ss2022 udp main header truncated"));
    }
    let expected_type = if expect_server {
        SS2022_UDP_HEADER_SERVER
    } else {
        SS2022_UDP_HEADER_CLIENT
    };
    if main_plain[0] != expected_type {
        return Err(anyhow!(
            "ss2022 udp header type mismatch: got {}, expected {}",
            main_plain[0],
            expected_type
        ));
    }
    let timestamp = u64::from_be_bytes(main_plain[1..9].try_into().unwrap());
    ss2022_check_timestamp(timestamp, now)
        .map_err(|e| anyhow!("ss2022 udp timestamp skew exceeded ({timestamp} vs {now}): {e}"))?;
    let (client_session_id, pos) = if expect_server {
        let csid = u64::from_be_bytes(main_plain[9..17].try_into().unwrap());
        (Some(csid), 17usize)
    } else {
        (None, 9usize)
    };
    let pad_len = u16::from_be_bytes([main_plain[pos], main_plain[pos + 1]]) as usize;
    if pad_len > SS2022_UDP_MAX_PADDING {
        return Err(anyhow!("ss2022 udp padding too large: {pad_len}"));
    }
    let addr_start = pos + 2 + pad_len;
    if addr_start >= main_plain.len() {
        return Err(anyhow!("ss2022 udp truncated before address"));
    }
    let mut cur = std::io::Cursor::new(main_plain[addr_start..].to_vec());
    let addr = parse_socks_addr_bytes(&mut cur)?;
    let p = cur.position() as usize;
    let payload = cur.into_inner()[p..].to_vec();
    Ok(Ss2022UdpDecoded {
        user: decoded_user,
        session_id,
        packet_id,
        client_session_id,
        _timestamp: timestamp,
        addr,
        payload,
    })
}

#[async_trait]
trait Ss2022UdpTransport: Send + Sync {
    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize>;
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;
}

struct RealUdpTransport(Arc<UdpSocket>);

#[async_trait]
impl Ss2022UdpTransport for RealUdpTransport {
    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        self.0.send_to(data, addr).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
}

struct ConnectedUdpTransport {
    sock: UdpSocket,
    peer: SocketAddr,
}

#[async_trait]
impl Ss2022UdpTransport for ConnectedUdpTransport {
    async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> std::io::Result<usize> {
        self.sock.send(data).await
    }
    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let n = self.sock.recv(buf).await?;
        Ok((n, self.peer))
    }
}

struct Ss2022UdpSession {
    cfg: SsConfig,
    transport: Arc<dyn Ss2022UdpTransport>,
    server: SocketAddr,
    session_id: u64,
    next_packet_id: AtomicU64,
    server_replay: tokio::sync::Mutex<Option<(u64, ReplayWindow)>>,
}

#[async_trait]
impl UdpSession for Ss2022UdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if data.len() > 65000 {
            return Err(anyhow!("ss2022 udp payload too large: {}", data.len()));
        }
        let pid = ss2022_next_packet_id(&self.next_packet_id)?;
        let pkt = ss2022_udp_encode_packet(
            &self.cfg,
            false,
            self.session_id,
            pid,
            None,
            now_secs(),
            dest,
            data,
        )?;
        self.transport.send_to(&pkt, self.server).await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, _from) = self.transport.recv_from(&mut buf).await?;
            let dec = match ss2022_udp_decode_packet(&self.cfg, true, &buf[..n]) {
                Ok(d) => d,
                Err(e) => {
                    tracing::debug!("ss2022 udp client drop invalid packet: {e}");
                    continue;
                }
            };
            if dec.client_session_id != Some(self.session_id) {
                tracing::debug!("ss2022 udp client drop mismatched client_session_id");
                continue;
            }
            {
                let mut g = self.server_replay.lock().await;
                let win = match g.as_mut() {
                    Some((sid, w)) if *sid == dec.session_id => w,
                    _ => {
                        *g = Some((dec.session_id, ReplayWindow::new()));
                        &mut g.as_mut().unwrap().1
                    }
                };
                if !win.check_and_insert(dec.packet_id) {
                    tracing::debug!("ss2022 udp client drop replayed packet {}", dec.packet_id);
                    continue;
                }
            }
            return Ok((dec.addr, dec.payload));
        }
    }
}

struct SsOutbound {
    cfg: SsConfig,
    detour: Option<OutboundRef>,
}
impl SsOutbound {
    /// Internal SS TCP stream without the network=udp gate: UoT
    /// legitimately carries UDP over an SS TCP stream even when
    /// network=udp restricts direct TCP dials.
    async fn dial_ss_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        // sing-box `detour`: dial the SS server through another outbound
        // (typically shadowtls, which ignores the destination and dials
        // its own server). Without detour, plain TCP to the SS server.
        let raw_wire = match &self.detour {
            Some(d) => d.dial_tcp(&self.cfg.server).await?,
            None => {
                let addr = self.cfg.server.resolve().await?;
                Box::pin(connect_tcp(addr).await?) as BoxStream
            }
        };
        let wire = wrap_plugin_client(raw_wire, &self.cfg.plugin, &self.cfg.server).await?;
        let kl = self.cfg.cipher.key_len();
        let mut salt = vec![0u8; kl];
        rand::thread_rng().fill_bytes(&mut salt);
        let enc_key = session_key(&self.cfg, &salt);
        if self.cfg.is2022 {
            // SIP022 request: salt + AEAD(fixed header
            // type0|ts|variable_len) + AEAD(variable header:
            // destination | pad_len | padding), then length chunks
            // starting at nonce 2.
            let pad_len = 1 + (rand::random::<u16>() % 32) as usize;
            let mut variable = dest.encode_socks();
            variable.extend_from_slice(&(pad_len as u16).to_be_bytes());
            let mut padding = vec![0u8; pad_len];
            rand::thread_rng().fill_bytes(&mut padding);
            variable.extend_from_slice(&padding);
            let mut header = vec![0u8];
            header.extend_from_slice(&now_secs().to_be_bytes());
            header.extend_from_slice(&(variable.len() as u16).to_be_bytes());
            let header_enc = self.cfg.cipher.encrypt(&enc_key, 0, &header)?;
            let pad_enc = self.cfg.cipher.encrypt(&enc_key, 1, &variable)?;
            let mut raw = salt.clone();
            // SIP023 identity headers between salt and AEAD chunks.
            for (i, ipsk) in self.cfg.identity_psks.iter().enumerate() {
                let next: &[u8] = self
                    .cfg
                    .identity_psks
                    .get(i + 1)
                    .map(|v| v.as_slice())
                    .unwrap_or(&self.cfg.key_material);
                raw.extend_from_slice(&tcp_identity_header(self.cfg.cipher, ipsk, &salt, next)?);
            }
            raw.extend_from_slice(&header_enc);
            raw.extend_from_slice(&pad_enc);
            Ok(ss_bridge_ctr(
                wire,
                self.cfg.cipher,
                enc_key,
                2,
                DecInit::Salt {
                    cfg: Box::new(self.cfg.clone()),
                    expect_resp_header_salt: Some(salt),
                },
                0,
                raw,
                Vec::new(),
            ))
        } else {
            Ok(ss_bridge_ctr(
                wire,
                self.cfg.cipher,
                enc_key,
                0,
                DecInit::Salt {
                    cfg: Box::new(self.cfg.clone()),
                    expect_resp_header_salt: None,
                },
                0,
                salt,
                dest.encode_socks(),
            ))
        }
    }
}

#[async_trait]
impl Outbound for SsOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }
    fn kind(&self) -> &str {
        "shadowsocks"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        if self.cfg.network.as_deref() == Some("udp") {
            return Err(anyhow!(
                "shadowsocks outbound network=udp: TCP dial not allowed"
            ));
        }
        self.dial_ss_tcp(dest).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if self.cfg.network.as_deref() == Some("tcp") {
            return Err(anyhow!(
                "shadowsocks outbound network=tcp: UDP dial not allowed"
            ));
        }
        if let Some(version) = self.cfg.uot_version {
            let magic = Addr::Domain(
                if version == 1 {
                    crate::uot::UOT_V1_MAGIC.to_string()
                } else {
                    crate::uot::UOT_V2_MAGIC.to_string()
                },
                0,
            );
            let stream = self.dial_ss_tcp(&magic).await?;
            return crate::uot::UotClientSession::new_client(stream, version, dest).await;
        }
        if self.detour.is_some() {
            return Err(anyhow!(
                "shadowsocks UDP over detour unsupported (shadowtls is TCP-only)"
            ));
        }
        // Per sing-box/SIP003 semantics, plugins wrap TCP only; UDP relays directly.
        let server = self.cfg.server.resolve().await?;
        let bind: SocketAddr = if server.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind).await?;
        sock.connect(server).await?;
        if self.cfg.is2022 {
            Ok(Box::new(Ss2022UdpSession {
                cfg: self.cfg.clone(),
                transport: Arc::new(ConnectedUdpTransport { sock, peer: server }),
                server,
                session_id: rand::random::<u64>(),
                next_packet_id: AtomicU64::new(0),
                server_replay: tokio::sync::Mutex::new(None),
            }))
        } else {
            Ok(Box::new(SsUdpSession {
                cfg: self.cfg.clone(),
                sock,
            }))
        }
    }
}

struct SsUdpSession {
    cfg: SsConfig,
    sock: UdpSocket,
}
#[async_trait]
impl UdpSession for SsUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let kl = self.cfg.cipher.key_len();
        let mut salt = vec![0u8; kl];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = session_key(&self.cfg, &salt);
        let mut plain = dest.encode_socks();
        plain.extend_from_slice(data);
        let enc = self.cfg.cipher.encrypt(&key, 0, &plain)?;
        let mut packet = salt;
        packet.extend_from_slice(&enc);
        self.sock.send(&packet).await?;
        Ok(())
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut buf = vec![0u8; 65536];
        let n = self.sock.recv(&mut buf).await?;
        let kl = self.cfg.cipher.key_len();
        if n <= kl + 16 {
            return Err(anyhow!("ss udp packet too short"));
        }
        let key = session_key(&self.cfg, &buf[..kl]);
        let plain = self.cfg.cipher.decrypt(&key, 0, &buf[kl..n])?;
        let mut cur = std::io::Cursor::new(plain);
        // parse socks addr from cursor synchronously
        let addr = parse_socks_addr_bytes(&mut cur)?;
        let pos = cur.position() as usize;
        Ok((addr, cur.into_inner()[pos..].to_vec()))
    }
}

pub fn parse_socks_addr_bytes(cur: &mut std::io::Cursor<Vec<u8>>) -> Result<Addr> {
    let mut atyp = [0u8; 1];
    std::io::Read::read_exact(&mut *cur, &mut atyp)?;
    match atyp[0] {
        1 => {
            let mut ip = [0u8; 4];
            std::io::Read::read_exact(&mut *cur, &mut ip)?;
            let mut p = [0u8; 2];
            std::io::Read::read_exact(&mut *cur, &mut p)?;
            Ok(Addr::Socket(SocketAddr::from((ip, u16::from_be_bytes(p)))))
        }
        3 => {
            let mut l = [0u8; 1];
            std::io::Read::read_exact(&mut *cur, &mut l)?;
            let mut h = vec![0u8; l[0] as usize];
            std::io::Read::read_exact(&mut *cur, &mut h)?;
            let mut p = [0u8; 2];
            std::io::Read::read_exact(&mut *cur, &mut p)?;
            Ok(Addr::Domain(String::from_utf8(h)?, u16::from_be_bytes(p)))
        }
        4 => {
            let mut ip = [0u8; 16];
            std::io::Read::read_exact(&mut *cur, &mut ip)?;
            let mut p = [0u8; 2];
            std::io::Read::read_exact(&mut *cur, &mut p)?;
            Ok(Addr::Socket(SocketAddr::from((ip, u16::from_be_bytes(p)))))
        }
        _ => Err(anyhow!("bad address type {}", atyp[0])),
    }
}

/// Inbound `udp_timeout` (listen field) parsing, shared by the
/// runtime config builder and `validate::validate_config` so a
/// negative or unparseable duration fails in both paths
/// (VALIDATE-NAIVE-SEMANTICS-01 same-class).
pub(crate) fn parse_inbound_udp_timeout(v: &Value) -> Result<Duration> {
    match v.get("udp_timeout") {
        None | Some(Value::Null) => Ok(SS_UDP_TIMEOUT_DEFAULT),
        Some(Value::Number(n)) => crate::core::duration_from_secs_f64(
            n.as_f64()
                .ok_or_else(|| anyhow!("shadowsocks udp_timeout bad number"))?,
        ),
        Some(Value::String(s)) => {
            crate::core::parse_go_duration(s).map_err(|e| anyhow!("shadowsocks udp_timeout: {e}"))
        }
        Some(other) => Err(anyhow!(
            "shadowsocks udp_timeout must be duration, got {other}"
        )),
    }
}

fn config_from_value(v: &Value, need_server: bool) -> Result<SsConfig> {
    config_from_value_inner(v, need_server, false)
}

fn config_from_value_inner(
    v: &Value,
    need_server: bool,
    allow_omitted_server: bool,
) -> Result<SsConfig> {
    if !v.is_object() {
        return Err(anyhow!("shadowsocks config must be an object, got {v}"));
    }
    let tag = s_strict(v, "tag", "shadowsocks")?.unwrap_or("").to_string();
    let method = s_strict(v, "method", "shadowsocks")?
        .ok_or_else(|| anyhow!("shadowsocks: missing method"))?;
    let (cipher, is2022) = parse_method(method)?;
    if b_strict(v, "managed", "shadowsocks")? {
        return Err(anyhow!(
            "shadowsocks managed (SSM API dynamic users) unsupported in this kernel"
        ));
    }
    let dest_values = arr_strict(v, "destinations", "shadowsocks")?;
    let user_values = arr_strict(v, "users", "shadowsocks")?;
    if need_server && !dest_values.is_empty() {
        return Err(anyhow!(
            "shadowsocks outbound `destinations` is not a sing-box outbound field (destinations is an inbound relay field)"
        ));
    }
    if !user_values.is_empty() && !dest_values.is_empty() {
        return Err(anyhow!(
            "shadowsocks users and destinations options must not be combined"
        ));
    }
    if need_server && !user_values.is_empty() {
        return Err(anyhow!(
            "shadowsocks outbound `users` is not a sing-box outbound field"
        ));
    }
    let uot_version: Option<u8> = match v.get("udp_over_tcp") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => None,
        Some(Value::Bool(true)) => {
            if !need_server {
                return Err(anyhow!(
                    "shadowsocks inbound udp_over_tcp is not a sing-box inbound field (UoT is accepted on the magic destination regardless)"
                ));
            }
            Some(2)
        }
        Some(uot @ Value::Object(_)) => {
            for key in uot.as_object().unwrap().keys() {
                if key != "enabled" && key != "version" {
                    return Err(anyhow!("shadowsocks udp_over_tcp unknown field '{key}'"));
                }
            }
            let version =
                u_strict_range(uot, "version", "shadowsocks udp_over_tcp", 1, 2)?.unwrap_or(2);
            if b_strict(uot, "enabled", "shadowsocks udp_over_tcp")? {
                if !need_server {
                    return Err(anyhow!(
                        "shadowsocks inbound udp_over_tcp is not a sing-box inbound field (UoT is accepted on the magic destination regardless)"
                    ));
                }
                Some(version as u8)
            } else {
                None
            }
        }
        Some(other) => {
            return Err(anyhow!(
                "shadowsocks udp_over_tcp must be bool or object, got {other}"
            ))
        }
    };
    if let Some(m) = v.get("multiplex").filter(|x| !x.is_null()) {
        if b_strict(m, "enabled", "shadowsocks multiplex")? {
            return Err(anyhow!(
                "shadowsocks multiplex is unsupported in this kernel"
            ));
        }
    }
    let network = match s_strict(v, "network", "shadowsocks")? {
        None | Some("") => None,
        Some(net @ ("tcp" | "udp")) => Some(net.to_string()),
        Some(net) => {
            return Err(anyhow!(
                "shadowsocks invalid network '{net}' (expected tcp, udp, or omitted)"
            ))
        }
    };
    // Loud-fail unimplemented listen/dial fields (never swallow).
    // udp_timeout is wired below; detour is wired for outbound only.
    let loud_fields: &[&str] = if need_server {
        &[
            "bind_interface",
            "inet4_bind_address",
            "inet6_bind_address",
            "bind_address_no_port",
            "routing_mark",
            "reuse_addr",
            "connect_timeout",
            "tcp_fast_open",
            "tcp_multi_path",
            "udp_fragment",
            "domain_resolver",
            "network_strategy",
            "network_type",
            "fallback_network_type",
            "fallback_delay",
        ]
    } else {
        &[
            "bind_interface",
            "routing_mark",
            "reuse_addr",
            "netns",
            "tcp_fast_open",
            "tcp_multi_path",
            "udp_fragment",
            "udp_gso",
            "detour",
            "disable_tcp_keep_alive",
            "tcp_keep_alive",
            "tcp_keep_alive_interval",
            "tcp_keep_alive_count",
        ]
    };
    for key in loud_fields {
        // Validate the JSON type first: a wrong-typed value (e.g.
        // "reuse_addr": "true", "routing_mark": "") must loud-fail,
        // not read as the field's default and slip through.
        let set = match v.get(key) {
            None | Some(Value::Null) => false,
            Some(val) => match *key {
                "bind_address_no_port"
                | "reuse_addr"
                | "tcp_fast_open"
                | "tcp_multi_path"
                | "udp_fragment"
                | "udp_gso"
                | "disable_tcp_keep_alive" => b_strict(v, key, "shadowsocks")?,
                "routing_mark" | "tcp_keep_alive_count" => {
                    u_strict(v, key, "shadowsocks")?.unwrap_or(0) != 0
                }
                "connect_timeout"
                | "fallback_delay"
                | "tcp_keep_alive"
                | "tcp_keep_alive_interval" => match val {
                    Value::String(s) => !s.is_empty(),
                    Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
                    other => {
                        return Err(anyhow!("shadowsocks {key} must be a duration, got {other}"))
                    }
                },
                "domain_resolver" => match val {
                    Value::String(s) => !s.is_empty(),
                    Value::Object(o) => !o.is_empty(),
                    other => {
                        return Err(anyhow!(
                            "shadowsocks {key} must be a string or object, got {other}"
                        ))
                    }
                },
                "network_type" | "fallback_network_type" => match val {
                    Value::String(s) => !s.is_empty(),
                    Value::Array(a) => !a.is_empty(),
                    other => {
                        return Err(anyhow!(
                            "shadowsocks {key} must be a string or array, got {other}"
                        ))
                    }
                },
                _ => s_strict(v, key, "shadowsocks")?.is_some_and(|s| !s.is_empty()),
            },
        };
        if set {
            return Err(anyhow!(
                "shadowsocks {key} unsupported in this kernel (loud fail, not ignored)"
            ));
        }
    }
    let udp_timeout = if need_server {
        if v.get("udp_timeout").is_some_and(|x| !x.is_null()) {
            return Err(anyhow!(
                "shadowsocks outbound udp_timeout is not a sing-box outbound field"
            ));
        }
        SS_UDP_TIMEOUT_DEFAULT
    } else {
        parse_inbound_udp_timeout(v)?
    };
    let password = s_strict(v, "password", "shadowsocks")?;
    let plugin = parse_plugin(v)?;
    let decode_psk = |pw: &str, what: &str| -> Result<Vec<u8>> {
        let psk = STANDARD
            .decode(pw)
            .map_err(|_| anyhow!("shadowsocks 2022 {what} must be base64 PSK"))?;
        if psk.len() != cipher.key_len() {
            return Err(anyhow!(
                "shadowsocks 2022 {what} PSK length {} != key length {}",
                psk.len(),
                cipher.key_len()
            ));
        }
        Ok(psk)
    };
    let mut identity_psks: Vec<Vec<u8>> = Vec::new();
    let mut users: Vec<SsUser> = Vec::new();
    let mut destinations: Vec<SsDestination> = Vec::new();
    let key_material = if is2022 {
        let password = password.ok_or_else(|| anyhow!("shadowsocks: missing password"))?;
        if cipher == Cipher::ChaCha
            && (password.contains(':') || !user_values.is_empty() || !dest_values.is_empty())
        {
            return Err(anyhow!(
                "shadowsocks 2022 multi-user: only 2022-blake3-aes-*-gcm methods are supported (destinations/multi-user on chacha is an explicit error)"
            ));
        }
        if need_server {
            // Client: `iPSK[:iPSK...]:uPSK`, final part is the user PSK.
            let parts: Vec<&str> = password.split(':').collect();
            let mut psks = Vec::new();
            for part in &parts {
                psks.push(decode_psk(part, "password")?);
            }
            let upsk = psks.pop().unwrap();
            identity_psks = psks;
            upsk
        } else {
            if password.contains(':') {
                return Err(anyhow!(
                    "shadowsocks 2022 inbound password must be the single iPSK (users carry uPSKs)"
                ));
            }
            if !dest_values.is_empty() {
                if plugin != SsPlugin::None {
                    return Err(anyhow!(
                        "shadowsocks plugin + destinations: upstream relay inbound has no plugin; plugin with destinations is unsupported"
                    ));
                }
                let mut seen_hashes: Vec<[u8; 16]> = Vec::new();
                for (idx, d) in dest_values.iter().enumerate() {
                    if !d.is_object() {
                        return Err(anyhow!(
                            "shadowsocks destinations[{idx}] must be an object, got {d}"
                        ));
                    }
                    let d_ctx = format!("shadowsocks destinations[{idx}]");
                    let name = s_strict(d, "name", &d_ctx)?.unwrap_or("").to_string();
                    let server = server_addr(d).map_err(|e| {
                        anyhow!("shadowsocks destination {name}: missing/invalid server/server_port: {e}")
                    })?;
                    if server.port() == 0 {
                        return Err(anyhow!(
                            "{d_ctx} ({name}) server_port must be in 1..=65535, got 0"
                        ));
                    }
                    let dpw = s_strict(d, "password", &d_ctx)?.ok_or_else(|| {
                        anyhow!("shadowsocks destination {name}: missing password")
                    })?;
                    if dpw.contains(':') {
                        return Err(anyhow!(
                            "shadowsocks destination {name} password must be a single PSK (no chain)"
                        ));
                    }
                    let psk = decode_psk(dpw, "destination password")?;
                    let h = psk_hash16(&psk);
                    if seen_hashes.contains(&h) {
                        return Err(anyhow!(
                            "shadowsocks destinations: duplicate destination PSK (hash16 collision) for '{name}'"
                        ));
                    }
                    seen_hashes.push(h);
                    destinations.push(SsDestination { name, server, psk });
                }
            }
            for (idx, u) in user_values.iter().enumerate() {
                if !u.is_object() {
                    return Err(anyhow!(
                        "shadowsocks users[{idx}] must be an object, got {u}"
                    ));
                }
                let u_ctx = format!("shadowsocks users[{idx}]");
                let name = s_strict(u, "name", &u_ctx)?.unwrap_or("").to_string();
                let upw = s_strict(u, "password", &u_ctx)?
                    .ok_or_else(|| anyhow!("shadowsocks user {name}: missing password"))?;
                if upw.contains(':') {
                    return Err(anyhow!(
                        "shadowsocks user {name} password must be a single uPSK (chain in users[].password is rejected upstream; use a relay destinations layer)"
                    ));
                }
                users.push(SsUser {
                    name,
                    key_material: decode_psk(upw, "user password")?,
                });
            }
            decode_psk(password, "password")?
        }
    } else {
        if !dest_values.is_empty() {
            return Err(anyhow!(
                "shadowsocks destinations only supported for 2022-blake3-aes-128-gcm/2022-blake3-aes-256-gcm (classic methods have no relay destinations)"
            ));
        }
        for (idx, u) in user_values.iter().enumerate() {
            if !u.is_object() {
                return Err(anyhow!(
                    "shadowsocks users[{idx}] must be an object, got {u}"
                ));
            }
            let u_ctx = format!("shadowsocks users[{idx}]");
            let name = s_strict(u, "name", &u_ctx)?.unwrap_or("").to_string();
            let upw = s_strict(u, "password", &u_ctx)?
                .ok_or_else(|| anyhow!("shadowsocks user {name}: missing password"))?;
            users.push(SsUser {
                name,
                key_material: evp_bytes_to_key(upw.as_bytes(), cipher.key_len()),
            });
        }
        match password {
            Some(pw) if !pw.is_empty() => evp_bytes_to_key(pw.as_bytes(), cipher.key_len()),
            _ if !users.is_empty() => Vec::new(),
            _ => return Err(anyhow!("shadowsocks: missing password")),
        }
    };
    let server = if need_server {
        if allow_omitted_server {
            Addr::Socket(SocketAddr::from(([0, 0, 0, 0], 0)))
        } else {
            let s = server_addr(v)?;
            if s.port() == 0 {
                return Err(anyhow!(
                    "shadowsocks outbound server_port must be in 1..=65535, got 0"
                ));
            }
            s
        }
    } else {
        Addr::Domain(String::new(), 0)
    };
    Ok(SsConfig {
        tag,
        server,
        cipher,
        is2022,
        key_material,
        identity_psks,
        users,
        destinations,
        uot_version,
        network,
        udp_timeout,
        plugin,
    })
}

/// `validate_config` entry point: method/network/plugin enum
/// semantics via the builder's parsers (an explicit bogus value
/// rejects; an absent method is completeness, left to the
/// builder), plus SIP023 destinations' explicit `server_port`
/// range. Password/PSK completeness stays with the builder.
pub(crate) fn validate_semantics(v: &Value, inbound: bool) -> Result<()> {
    if let Some(method) = s_strict(v, "method", "shadowsocks")? {
        parse_method(method)?;
    }
    match s_strict(v, "network", "shadowsocks")? {
        None | Some("") | Some("tcp") | Some("udp") => {}
        Some(net) => {
            return Err(anyhow!(
                "shadowsocks invalid network '{net}' (expected tcp, udp, or omitted)"
            ))
        }
    }
    parse_plugin(v)?;
    if inbound {
        for (idx, d) in arr_strict(v, "destinations", "shadowsocks")?
            .into_iter()
            .enumerate()
        {
            if !d.is_object() {
                return Err(anyhow!(
                    "shadowsocks destinations[{idx}] must be an object, got {d}"
                ));
            }
            if d.get("server_port").is_some_and(|x| !x.is_null()) {
                u_strict_range(
                    d,
                    "server_port",
                    &format!("shadowsocks destinations[{idx}]"),
                    1,
                    u16::MAX as u64,
                )?;
            }
        }
    }
    Ok(())
}

pub fn validate_inbound(v: &Value) -> Result<()> {
    config_from_value(v, false)?;
    let _ = s_strict(v, "listen", "shadowsocks inbound")?;
    let _ = u16_strict(v, "listen_port", "shadowsocks inbound")?;
    Ok(())
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "shadowsocks" {
        return Ok(None);
    }
    if !v.is_object() {
        return Err(anyhow!("shadowsocks outbound must be an object, got {v}"));
    }
    let tag = s_strict(v, "tag", "shadowsocks outbound")?.unwrap_or("");
    let detour = match s_strict(v, "detour", "shadowsocks outbound")?.filter(|x| !x.is_empty()) {
        Some(detour_tag) => Some(reg.get(detour_tag).map_err(|_| {
            anyhow!("shadowsocks outbound {tag}: detour outbound not found: {detour_tag}")
        })?),
        None => None,
    };
    // With detour, sing-box allows omitting server/server_port (the detour
    // outbound dials its own server); still strict-validate them if present.
    let raw_server = s_strict(v, "server", "shadowsocks outbound")?;
    let _ = u16_strict(v, "server_port", "shadowsocks outbound")?;
    let allow_omitted_server = detour.is_some() && raw_server.is_none();
    let cfg = config_from_value_inner(v, true, allow_omitted_server)?;
    Ok(Some(Arc::new(SsOutbound { cfg, detour })))
}

/// Handle one already-accepted stream as a shadowsocks inbound connection
/// (used for shadowtls inbound `detour` injection).
pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let cfg = config_from_value(v, false)?;
    let _ = s_strict(v, "listen", "shadowsocks inbound")?;
    let _ = u16_strict(v, "listen_port", "shadowsocks inbound")?;
    let inbound_tag = cfg.tag.clone();
    handle_tcp_conn(stream, cfg, router, inbound_tag).await
}

fn ss2022_parse_dest(b: &[u8]) -> Result<(Addr, &[u8])> {
    let atyp = *b.first().ok_or_else(|| anyhow!("empty socks address"))?;
    match atyp {
        1 => {
            if b.len() < 7 {
                return Err(anyhow!("truncated socks ipv4 address"));
            }
            Ok((
                Addr::Socket(SocketAddr::from((
                    [b[1], b[2], b[3], b[4]],
                    u16::from_be_bytes([b[5], b[6]]),
                ))),
                &b[7..],
            ))
        }
        3 => {
            if b.len() < 2 {
                return Err(anyhow!("truncated socks domain address"));
            }
            let len = b[1] as usize;
            if b.len() < 2 + len + 2 {
                return Err(anyhow!("truncated socks domain address"));
            }
            Ok((
                Addr::Domain(
                    String::from_utf8(b[2..2 + len].to_vec())?,
                    u16::from_be_bytes([b[2 + len], b[3 + len]]),
                ),
                &b[4 + len..],
            ))
        }
        4 => {
            if b.len() < 19 {
                return Err(anyhow!("truncated socks ipv6 address"));
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[1..17]);
            Ok((
                Addr::Socket(SocketAddr::from((ip, u16::from_be_bytes([b[17], b[18]])))),
                &b[19..],
            ))
        }
        _ => Err(anyhow!("bad address type {atyp}")),
    }
}

async fn handle_tcp_conn(
    raw_wire: BoxStream,
    mut cfg: SsConfig,
    router: Arc<crate::route::Router>,
    inbound_tag: String,
) -> Result<()> {
    let mut wire = wrap_plugin_server(raw_wire, &cfg.plugin).await?;
    let kl = cfg.cipher.key_len();
    let mut salt = vec![0u8; kl];
    wire.read_exact(&mut salt).await?;
    if !cfg.destinations.is_empty() {
        // SIP023 relay: read ONE identity header (under our iPSK),
        // resolve the destination, then splice salt + remaining
        // stream (next identity header + AEAD chunks) untouched.
        let mut id_hdr = [0u8; 16];
        wire.read_exact(&mut id_hdr).await?;
        let mut material = cfg.key_material.clone();
        material.extend_from_slice(&salt);
        let derived = blake3_derive_key(b"shadowsocks 2022 identity subkey", &material);
        let plain =
            ss2022_aes_decrypt_block(cfg.cipher, &derived[..cfg.cipher.key_len()], &id_hdr)?;
        let idx = cfg
            .destinations
            .iter()
            .position(|d| psk_hash16(&d.psk) == plain)
            .ok_or_else(|| anyhow!("ss2022 relay: unknown identity (no destination matches)"))?;
        let dest = cfg.destinations[idx].clone();
        tracing::debug!("ss2022 relay tcp destination={}", dest.name);
        let server_addr = dest.server.resolve().await?;
        let permit =
            crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
        let mut upstream: BoxStream = Box::pin(connect_tcp(server_addr).await?);
        upstream.write_all(&salt).await?;
        upstream.flush().await?;
        crate::relay::relay_bidirectional_with_permit(&mut wire, &mut upstream, permit).await?;
        return Ok(());
    }
    // Multi-user resolution. 2022: SIP023 identity header after salt.
    // Classic: try each user's key on the first AEAD length chunk.
    let mut initial_dec_plain: Vec<u8> = Vec::new();
    let mut classic_dec_ctr: Option<u64> = None;
    if cfg.is2022 && !cfg.users.is_empty() {
        let mut id_hdr = [0u8; 16];
        wire.read_exact(&mut id_hdr).await?;
        let user = tcp_identity_lookup(&cfg, &salt, &id_hdr)?;
        tracing::debug!("ss2022 multi-user tcp user={}", user.name);
        cfg = cfg.for_user(user.key_material);
    } else if !cfg.is2022 && !cfg.users.is_empty() {
        let mut candidates: Vec<SsUser> = cfg.users.clone();
        if !cfg.key_material.is_empty() {
            candidates.push(SsUser {
                name: String::new(),
                key_material: cfg.key_material.clone(),
            });
        }
        let mut len_enc = [0u8; 18];
        wire.read_exact(&mut len_enc).await?;
        let mut resolved: Option<(SsUser, Vec<u8>, usize)> = None;
        for cand in candidates {
            let cand_cfg = cfg.for_user(cand.key_material.clone());
            let key = session_key(&cand_cfg, &salt);
            if let Ok(len_plain) = cfg.cipher.decrypt(&key, 0, &len_enc) {
                if len_plain.len() == 2 {
                    let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
                    if (1..=0x3fff).contains(&len) {
                        resolved = Some((cand, key, len));
                        break;
                    }
                }
            }
        }
        let (user, key, len) =
            resolved.ok_or_else(|| anyhow!("shadowsocks classic multi-user: no user matched"))?;
        let mut payload_enc = vec![0u8; len + 16];
        wire.read_exact(&mut payload_enc).await?;
        initial_dec_plain = cfg.cipher.decrypt(&key, 1, &payload_enc)?;
        tracing::debug!("shadowsocks classic multi-user tcp user={}", user.name);
        cfg = cfg.for_user(user.key_material);
        classic_dec_ctr = Some(2);
    }
    let dec_key = session_key(&cfg, &salt);
    let mut my_salt = vec![0u8; kl];
    rand::thread_rng().fill_bytes(&mut my_salt);
    let enc_key = session_key(&cfg, &my_salt);
    let mut ss2022_dest: Option<Addr> = None;
    let (dec_ctr, enc_ctr, raw_prefix) = if cfg.is2022 {
        // SIP022: fixed header (nonce 0) carries variable header
        // length; variable header (nonce 1) is
        // destination | pad_len | padding | initial payload.
        let mut h = vec![0u8; 11 + 16];
        wire.read_exact(&mut h).await?;
        let header = cfg.cipher.decrypt(&dec_key, 0, &h)?;
        if header[0] != 0 {
            return Err(anyhow!("ss2022: bad request header type {}", header[0]));
        }
        let ts = u64::from_be_bytes(header[1..9].try_into().unwrap());
        ss2022_check_timestamp(ts, now_secs())?;
        let var_len = u16::from_be_bytes([header[9], header[10]]) as usize;
        if var_len > 0xffff {
            return Err(anyhow!("ss2022 tcp variable header too large"));
        }
        let mut p = vec![0u8; var_len + 16];
        wire.read_exact(&mut p).await?;
        let variable = cfg.cipher.decrypt(&dec_key, 1, &p)?;
        let (dest, rest) = ss2022_parse_dest(&variable)?;
        if rest.len() < 2 {
            return Err(anyhow!("ss2022 tcp variable header missing padding length"));
        }
        let pad_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if pad_len > 900 {
            return Err(anyhow!("ss2022 tcp padding too large: {pad_len}"));
        }
        if rest.len() < 2 + pad_len {
            return Err(anyhow!("ss2022 tcp variable header truncated padding"));
        }
        let initial = &rest[2 + pad_len..];
        if initial.is_empty() && pad_len == 0 {
            return Err(anyhow!(
                "ss2022 tcp request header has neither payload nor padding"
            ));
        }
        initial_dec_plain = initial.to_vec();
        ss2022_dest = Some(dest);
        // Response: salt + AEAD(type1|ts|request_salt|length=0) at
        // nonce 0 plus an empty payload chunk at nonce 1; length
        // chunks follow from nonce 2. Verified against official
        // sing-box 1.14.11 client (zero-length header alone is
        // rejected by it).
        let mut resp = vec![1u8];
        resp.extend_from_slice(&now_secs().to_be_bytes());
        resp.extend_from_slice(&salt);
        resp.extend_from_slice(&0u16.to_be_bytes());
        let resp_enc = cfg.cipher.encrypt(&enc_key, 0, &resp)?;
        let empty_enc = cfg.cipher.encrypt(&enc_key, 1, &[])?;
        let mut raw = my_salt;
        raw.extend_from_slice(&resp_enc);
        raw.extend_from_slice(&empty_enc);
        (2u64, 2u64, raw)
    } else {
        (classic_dec_ctr.unwrap_or(0), 0u64, my_salt)
    };
    let mut stream = ss_bridge_ctr_init(
        wire,
        cfg.cipher,
        enc_key,
        enc_ctr,
        DecInit::Key(dec_key),
        dec_ctr,
        raw_prefix,
        Vec::new(),
        initial_dec_plain,
    );
    let dest = match ss2022_dest {
        Some(d) => d,
        None => read_socks_addr(&mut stream).await?,
    };
    if let Some(version) = crate::uot::magic_version(&dest) {
        let _permit =
            crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
        return crate::uot::serve(stream, version, router, &inbound_tag).await;
    }
    route_and_copy(&router, &inbound_tag, &dest, stream).await
}

type Ss2022UpstreamEntry = (
    Arc<dyn UdpSession>,
    tokio::task::JoinHandle<()>,
    crate::relay::UdpActivity,
    tokio::sync::OwnedSemaphorePermit,
);

struct Ss2022ServerSession {
    peer: Arc<tokio::sync::Mutex<SocketAddr>>,
    server_session_id: u64,
    server_packet_id: Arc<AtomicU64>,
    replay: ReplayWindow,
    last_active: crate::relay::UdpActivity,
    upstreams: HashMap<Addr, Ss2022UpstreamEntry>,
}

impl Ss2022ServerSession {
    fn abort_tasks(&mut self) {
        for (_, (_, t, _, _)) in self.upstreams.drain() {
            t.abort();
        }
    }
    fn expired(&self, timeout: Duration) -> bool {
        self.last_active.idle_for() > timeout
    }
    fn prune_upstreams(&mut self) {
        self.upstreams.retain(|_, (_, task, activity, _)| {
            if activity.expired() {
                task.abort();
                false
            } else {
                true
            }
        });
    }
}

/// SIP023 UDP relay packet transform: decrypt the separate header
/// with our iPSK, decrypt the first identity header, resolve the
/// destination by `hash16(dest.psk) XOR sep_hdr`, re-encrypt only the
/// separate header with the destination PSK. Everything after the
/// separate header (remaining identity headers + body) is forwarded
/// untouched; sep_hdr plaintext (session_id||packet_id) is preserved.
fn ss2022_udp_relay_transform(cfg: &SsConfig, pkt: &[u8]) -> Result<(usize, Vec<u8>)> {
    if !matches!(cfg.cipher, Cipher::Aes128Gcm | Cipher::Aes256Gcm) {
        return Err(anyhow!("ss2022 udp relay destinations: AES methods only"));
    }
    if pkt.len() < 32 + 16 {
        return Err(anyhow!("ss2022 udp relay packet too short"));
    }
    let enc_hdr: [u8; 16] = pkt[..16].try_into().unwrap();
    let sep_hdr = ss2022_aes_decrypt_block(cfg.cipher, &cfg.key_material, &enc_hdr)?;
    let enc_id: [u8; 16] = pkt[16..32].try_into().unwrap();
    let mut plain = ss2022_aes_decrypt_block(cfg.cipher, &cfg.key_material, &enc_id)?;
    for j in 0..16 {
        plain[j] ^= sep_hdr[j];
    }
    let idx = cfg
        .destinations
        .iter()
        .position(|d| psk_hash16(&d.psk) == plain)
        .ok_or_else(|| anyhow!("ss2022 udp relay: unknown identity"))?;
    let new_hdr = ss2022_aes_encrypt_block(cfg.cipher, &cfg.destinations[idx].psk, &sep_hdr)?;
    let mut fwd = Vec::with_capacity(pkt.len());
    fwd.extend_from_slice(&new_hdr);
    fwd.extend_from_slice(&pkt[32..]);
    Ok((idx, fwd))
}

type Ss2022RelaySession = (
    Arc<UdpSocket>,
    crate::relay::UdpActivity,
    tokio::task::JoinHandle<()>,
    tokio::sync::OwnedSemaphorePermit,
);

async fn udp_relay_2022_destinations(sock: Arc<dyn Ss2022UdpTransport>, cfg: SsConfig) {
    // (client addr, destination index) -> connected upstream socket.
    let sessions: Arc<tokio::sync::Mutex<HashMap<(SocketAddr, usize), Ss2022RelaySession>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, client) =
            match tokio::time::timeout(Duration::from_secs(30), sock.recv_from(&mut buf)).await {
                Ok(Ok(x)) => x,
                Ok(Err(_)) => break,
                Err(_) => {
                    let mut map = sessions.lock().await;
                    map.retain(|_, (_, last, task, _)| {
                        if last.idle_for() >= cfg.udp_timeout {
                            task.abort();
                            false
                        } else {
                            true
                        }
                    });
                    continue;
                }
            };
        let (idx, fwd) = match ss2022_udp_relay_transform(&cfg, &buf[..n]) {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!("ss2022 udp relay drop invalid packet: {e}");
                continue;
            }
        };
        let key = (client, idx);
        let upstream = {
            let mut map = sessions.lock().await;
            map.retain(|_, (_, last, task, _)| {
                if last.idle_for() >= cfg.udp_timeout {
                    task.abort();
                    false
                } else {
                    true
                }
            });
            if let Some((u, last, _, _)) = map.get_mut(&key) {
                last.touch();
                u.clone()
            } else {
                if map.len() >= crate::relay::UDP_MAX_SESSIONS {
                    continue;
                }
                let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                    continue;
                };
                let server = match cfg.destinations[idx].server.resolve().await {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                let bind: SocketAddr = if server.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let up = match UdpSocket::bind(bind).await {
                    Ok(u) => match u.connect(server).await {
                        Ok(()) => Arc::new(u),
                        Err(_) => continue,
                    },
                    Err(_) => continue,
                };
                let activity = crate::relay::UdpActivity::new();
                let act_r = activity.clone();
                let u_r = up.clone();
                let sock_r = sock.clone();
                let task = tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65536];
                    while let Ok(rn) = u_r.recv(&mut rbuf).await {
                        act_r.touch();
                        // Replies forwarded verbatim to the client.
                        let _ = sock_r.send_to(&rbuf[..rn], client).await;
                    }
                });
                map.insert(key, (up.clone(), activity, task, udp_permit));
                up
            }
        };
        let _ = upstream.send(&fwd).await;
    }
}

async fn udp_relay_2022(
    sock: Arc<dyn Ss2022UdpTransport>,
    cfg: SsConfig,
    router: Arc<crate::route::Router>,
    inbound_tag: String,
) {
    if !cfg.destinations.is_empty() {
        udp_relay_2022_destinations(sock, cfg).await;
        return;
    }
    type Ss2022SessionMap = HashMap<(u64, Vec<u8>), Ss2022ServerSession>;
    let sessions: Arc<tokio::sync::Mutex<Ss2022SessionMap>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65536];
    loop {
        // Tick so idle sessions are reaped even when no packet
        // ever arrives again (previously eviction only ran on
        // the next packet, pinning sockets/tasks indefinitely).
        let (n, client) =
            match tokio::time::timeout(Duration::from_secs(30), sock.recv_from(&mut buf)).await {
                Ok(Ok(x)) => x,
                Ok(Err(_)) => break,
                Err(_) => {
                    let mut map = sessions.lock().await;
                    let expired: Vec<(u64, Vec<u8>)> = map
                        .iter()
                        .filter(|(_, s)| s.expired(cfg.udp_timeout))
                        .map(|(k, _)| k.clone())
                        .collect();
                    for k in expired {
                        if let Some(mut old) = map.remove(&k) {
                            old.abort_tasks();
                        }
                    }
                    for sess in map.values_mut() {
                        sess.prune_upstreams();
                    }
                    continue;
                }
            };
        let dec = match ss2022_udp_decode_packet(&cfg, false, &buf[..n]) {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!("ss2022 udp inbound drop invalid packet: {e}");
                continue;
            }
        };
        let client_sid = dec.session_id;
        let dest = dec.addr;
        let payload = dec.payload;
        // Session identity is the resolved user key, never the
        // display name (names may be empty or duplicated).
        let user_id: Vec<u8> = dec
            .user
            .as_ref()
            .map(|u| blake3_hash(&u.key_material)[..16].to_vec())
            .unwrap_or_default();
        let session_key_id = (client_sid, user_id);
        let reply_cfg = match &dec.user {
            Some(u) => cfg.for_user(u.key_material.clone()),
            None => cfg.clone(),
        };

        // Validate replay window + update/create session & get/create upstream
        let (upstream_opt, server_sid, server_pid, peer_ref, upstream_room, sess_activity) = {
            let mut map = sessions.lock().await;
            // Evict expired idle sessions
            let expired_keys: Vec<(u64, Vec<u8>)> = map
                .iter()
                .filter(|(_, s)| s.expired(cfg.udp_timeout))
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired_keys {
                if let Some(mut old) = map.remove(&k) {
                    old.abort_tasks();
                }
            }

            if !map.contains_key(&session_key_id) && map.len() >= crate::relay::UDP_MAX_SESSIONS * 2
            {
                continue; // refuse new client session past cap
            }
            let entry = map
                .entry(session_key_id.clone())
                .or_insert_with(|| Ss2022ServerSession {
                    peer: Arc::new(tokio::sync::Mutex::new(client)),
                    server_session_id: rand::random::<u64>(),
                    server_packet_id: Arc::new(AtomicU64::new(0)),
                    replay: ReplayWindow::new(),
                    last_active: crate::relay::UdpActivity::new(),
                    upstreams: HashMap::new(),
                });
            if !entry.replay.check_and_insert(dec.packet_id) {
                tracing::debug!(
                    "ss2022 udp inbound drop replayed packet sid={client_sid} pid={}",
                    dec.packet_id
                );
                continue;
            }
            entry.last_active.touch();
            entry.prune_upstreams();
            if let Some((_, _, activity, _)) = entry.upstreams.get(&dest) {
                activity.touch();
            }
            *entry.peer.lock().await = client;
            (
                entry.upstreams.get(&dest).map(|(u, _, _, _)| u.clone()),
                entry.server_session_id,
                entry.server_packet_id.clone(),
                entry.peer.clone(),
                entry.upstreams.len() < crate::relay::UDP_MAX_SESSIONS,
                entry.last_active.clone(),
            )
        };

        let upstream = match upstream_opt {
            Some(u) => u,
            None if !upstream_room => continue, // per-session cap
            None => {
                let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                    continue;
                };
                let ob = match router.route(&inbound_tag, &dest).await {
                    Ok(o) => o,
                    Err(e) => {
                        tracing::warn!("ss2022 udp inbound route failed for {dest}: {e}");
                        continue;
                    }
                };
                let sess_box = match ob.dial_udp(&dest).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(
                            "ss2022 udp inbound dial_udp failed on outbound '{}' for {dest}: {e}",
                            ob.tag()
                        );
                        continue;
                    }
                };
                let u: Arc<dyn UdpSession> = Arc::from(sess_box);
                let activity = crate::relay::UdpActivity::new();
                let act_r = activity.clone();
                let sess_act_r = sess_activity.clone();
                let u_recv = u.clone();
                let sock2 = sock.clone();
                let cfg2 = reply_cfg.clone();
                let handle = tokio::spawn(async move {
                    while let Ok((from, data)) = u_recv.recv().await {
                        act_r.touch();
                        sess_act_r.touch();
                        let Ok(pid) = ss2022_next_packet_id(&server_pid) else {
                            break;
                        };
                        if let Ok(pkt) = ss2022_udp_encode_packet(
                            &cfg2,
                            true,
                            server_sid,
                            pid,
                            Some(client_sid),
                            now_secs(),
                            &from,
                            &data,
                        ) {
                            let peer_addr = *peer_ref.lock().await;
                            let _ = sock2.send_to(&pkt, peer_addr).await;
                        }
                    }
                });
                let mut map = sessions.lock().await;
                if let Some(entry) = map.get_mut(&session_key_id) {
                    if let Some((_, old_task, _, _)) = entry
                        .upstreams
                        .insert(dest.clone(), (u.clone(), handle, activity, udp_permit))
                    {
                        old_task.abort();
                    }
                } else {
                    handle.abort();
                    continue;
                }
                u
            }
        };

        if let Err(e) = upstream.send(&dest, &payload).await {
            tracing::debug!("ss2022 udp inbound upstream send failed: {e}");
            let mut map = sessions.lock().await;
            if let Some(entry) = map.get_mut(&session_key_id) {
                if let Some((_, task, _, _)) = entry.upstreams.remove(&dest) {
                    task.abort();
                }
            }
        }
    }
}

async fn udp_relay(sock: UdpSocket, cfg: SsConfig) {
    let udp_timeout = cfg.udp_timeout;
    // NAT: client addr -> (upstream socket, last activity, pump).
    // Capped + idle-reaped like every other UDP session table.
    type SsClassicNatEntry = (
        Arc<UdpSocket>,
        crate::relay::UdpActivity,
        tokio::task::JoinHandle<()>,
        tokio::sync::OwnedSemaphorePermit,
    );
    type SsClassicNatMap = HashMap<(SocketAddr, Vec<u8>), SsClassicNatEntry>;
    let nat: Arc<tokio::sync::Mutex<SsClassicNatMap>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    // Per-packet spawn cap: packet flood must not accumulate
    // unbounded decrypt/resolve tasks.
    let spawn_sem = Arc::new(tokio::sync::Semaphore::new(256));
    let sock = Arc::new(sock);
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, client) =
            match tokio::time::timeout(Duration::from_secs(30), sock.recv_from(&mut buf)).await {
                Ok(Ok(x)) => x,
                Ok(Err(_)) => break,
                Err(_) => {
                    let mut map = nat.lock().await;
                    map.retain(|_, (_, last, task, _)| {
                        if last.idle_for() >= udp_timeout {
                            task.abort();
                            false
                        } else {
                            true
                        }
                    });
                    continue;
                }
            };
        let packet = buf[..n].to_vec();
        let cfg = cfg.clone();
        let sock = sock.clone();
        let nat = nat.clone();
        let Ok(_spawn_permit) = spawn_sem.clone().try_acquire_owned() else {
            continue; // drop packet past spawn cap
        };
        tokio::spawn(async move {
            let _spawn_permit = _spawn_permit;
            let kl = cfg.cipher.key_len();
            if packet.len() <= kl + 16 {
                return;
            }
            // Classic multi-user: try each user key (plus top-level
            // password if set); reply uses the matched user's key.
            let mut candidates: Vec<SsUser> = cfg.users.clone();
            if !cfg.key_material.is_empty() {
                candidates.push(SsUser {
                    name: String::new(),
                    key_material: cfg.key_material.clone(),
                });
            }
            let mut matched: Option<(SsConfig, Vec<u8>)> = None;
            for cand in candidates {
                let cand_cfg = cfg.for_user(cand.key_material);
                let key = session_key(&cand_cfg, &packet[..kl]);
                if let Ok(plain) = cfg.cipher.decrypt(&key, 0, &packet[kl..]) {
                    matched = Some((cand_cfg, plain));
                    break;
                }
            }
            let Some((cfg, plain)) = matched else {
                return;
            };
            let mut cur = std::io::Cursor::new(plain);
            let dest = match parse_socks_addr_bytes(&mut cur) {
                Ok(d) => d,
                Err(_) => return,
            };
            let pos = cur.position() as usize;
            let data = cur.into_inner()[pos..].to_vec();
            let dest_addr = match dest.resolve().await {
                Ok(a) => a,
                Err(_) => return,
            };
            let upstream = {
                let mut map = nat.lock().await;
                map.retain(|_, (_, last, task, _)| {
                    if last.idle_for() >= udp_timeout {
                        task.abort();
                        false
                    } else {
                        true
                    }
                });
                if let Some((u, last, _, _)) = map.get_mut(&(client, cfg.key_material.clone())) {
                    last.touch();
                    u.clone()
                } else if map.len() >= crate::relay::UDP_MAX_SESSIONS * 2 {
                    return; // refuse new NAT entry past cap
                } else {
                    let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                        return;
                    };
                    let bind: SocketAddr = if dest_addr.is_ipv6() {
                        "[::]:0".parse().unwrap()
                    } else {
                        "0.0.0.0:0".parse().unwrap()
                    };
                    match UdpSocket::bind(bind).await {
                        Ok(u) => {
                            let u = Arc::new(u);
                            // reply pump
                            let activity = crate::relay::UdpActivity::new();
                            let act_r = activity.clone();
                            let u2 = u.clone();
                            let sock2 = sock.clone();
                            let cfg2 = cfg.clone();
                            let task = tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 65536];
                                while let Ok((rn, from)) = u2.recv_from(&mut rbuf).await {
                                    act_r.touch();
                                    let kl = cfg2.cipher.key_len();
                                    let mut salt = vec![0u8; kl];
                                    rand::thread_rng().fill_bytes(&mut salt);
                                    let key = session_key(&cfg2, &salt);
                                    let mut plain = Addr::Socket(from).encode_socks();
                                    plain.extend_from_slice(&rbuf[..rn]);
                                    if let Ok(enc) = cfg2.cipher.encrypt(&key, 0, &plain) {
                                        let mut pkt = salt;
                                        pkt.extend_from_slice(&enc);
                                        let _ = sock2.send_to(&pkt, client).await;
                                    }
                                }
                            });
                            map.insert(
                                (client, cfg.key_material.clone()),
                                (u.clone(), activity, task, udp_permit),
                            );
                            u
                        }
                        Err(_) => return,
                    }
                }
            };
            let _ = upstream.send_to(&data, dest_addr).await;
        });
    }
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<()> {
    let cfg = config_from_value(&v, false)?;
    let listen = s_strict(&v, "listen", "shadowsocks inbound")?.unwrap_or("0.0.0.0");
    let port = u16_strict(&v, "listen_port", "shadowsocks inbound")?
        .ok_or_else(|| anyhow!("shadowsocks inbound: missing listen_port"))?;
    let bind: SocketAddr = format!("{listen}:{port}").parse()?;
    let inbound_tag = cfg.tag.clone();
    let network = cfg.network.clone().unwrap_or_default();
    if network == "udp" {
        // UDP-only inbound: no TCP listener (upstream network field).
        let udp = UdpSocket::bind(bind).await?;
        if cfg.is2022 {
            let transport: Arc<dyn Ss2022UdpTransport> = Arc::new(RealUdpTransport(Arc::new(udp)));
            udp_relay_2022(transport, cfg, router, inbound_tag).await;
        } else {
            udp_relay(udp, cfg).await;
        }
        return Ok(());
    }
    let listener = TcpListener::bind(bind).await?;
    if network != "tcp" {
        let udp = UdpSocket::bind(bind).await?;
        let cfg2 = cfg.clone();
        if cfg.is2022 {
            let r2 = router.clone();
            let t2 = inbound_tag.clone();
            let transport: Arc<dyn Ss2022UdpTransport> = Arc::new(RealUdpTransport(Arc::new(udp)));
            tokio::spawn(async move { udp_relay_2022(transport, cfg2, r2, t2).await });
        } else {
            tokio::spawn(async move { udp_relay(udp, cfg2).await });
        }
    }
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let Some(pending) = crate::relay::try_acquire_pending() else {
            drop(tcp);
            continue;
        };
        let inbound_tag = inbound_tag.clone();
        let cfg = cfg.clone();
        let router = router.clone();
        tokio::spawn(crate::relay::with_pending(pending, async move {
            let wire = Box::pin(tcp) as BoxStream;
            if let Err(e) = handle_tcp_conn(wire, cfg, router, inbound_tag).await {
                tracing::debug!("ss inbound conn ended: {e}");
            }
        }));
    }
}

/// Route via Router::route(inbound_tag, dest) then dial + bidirectional copy.
pub async fn route_and_copy(
    router: &crate::route::Router,
    inbound_tag: &str,
    dest: &Addr,
    stream: BoxStream,
) -> Result<()> {
    // Established quota before routing/dialling: a full quota
    // refuses without spending an upstream socket/handshake, and
    // the dial itself is counted.
    let permit = crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    route_and_copy_with_permit(router, inbound_tag, dest, stream, permit).await
}

/// `route_and_copy` with a permit the caller already holds (e.g.
/// taken at authentication time, before a pre-PSH heartbeat wait):
/// counted exactly once, never double-acquired at quota edge.
pub async fn route_and_copy_with_permit(
    router: &crate::route::Router,
    inbound_tag: &str,
    dest: &Addr,
    mut stream: BoxStream,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let outbound = router.route(inbound_tag, dest).await?;
    let mut upstream = outbound.dial_tcp(dest).await?;
    crate::relay::relay_bidirectional_with_permit(&mut stream, &mut upstream, permit).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound_basic;
    use crate::route::Router;
    use serde_json::json;

    fn direct_router() -> Arc<Router> {
        let mut reg = Registry::default();
        let d = outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), d);
        Arc::new(Router::new(&json!({}), reg).unwrap())
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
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
        addr
    }

    async fn reserve_port() -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ln.local_addr().unwrap().port()
    }

    #[test]
    fn blake3_empty_hash_vector() {
        // BLAKE3("") known vector, plain hash mode flags=0
        let out = blake3_chunk(BLAKE3_IV, 0, b"");
        assert_eq!(
            hex::encode(out),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn blake3_derive_key_official_vector() {
        // Official BLAKE3 test_vectors.json derive_key vector (input_len = 0)
        let out = blake3_derive_key(b"BLAKE3 2019-12-27 16:29:52 test vectors context", b"");
        assert_eq!(
            hex::encode(out),
            "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"
        );
        let a = blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32]);
        let b = blake3_derive_key(b"shadowsocks 2022 session subkey", &[7u8; 32]);
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn replay_window_accepts_order_and_rejects_dups_and_old() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_insert(0));
        assert!(!w.check_and_insert(0)); // duplicate
        assert!(w.check_and_insert(5));
        assert!(w.check_and_insert(3)); // out-of-order within window
        assert!(!w.check_and_insert(3)); // duplicate
        assert!(w.check_and_insert(2050));
        assert!(!w.check_and_insert(2)); // diff=2048 -> too old
        assert!(w.check_and_insert(300)); // diff=1750 -> ok
        assert!(!w.check_and_insert(300)); // duplicate
    }

    #[test]
    fn ss2022_config_multiuser_and_rejects_unknown_plugins() {
        let reg = Registry::default();
        let psk16 = STANDARD.encode([1u8; 16]);
        // multi-user identity header password is accepted (iPSK:uPSK)
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "2022-blake3-aes-128-gcm",
                "password": format!("{psk16}:{psk16}")
            }),
            &reg
        )
        .is_ok());

        // unknown plugin
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "kcptun"
            }),
            &reg
        )
        .is_err());

        // v2ray-plugin mux rejected
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "v2ray-plugin",
                "plugin_opts": "mode=websocket;mux=4"
            }),
            &reg
        )
        .is_err());

        // v2ray-plugin quic rejected
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "v2ray-plugin",
                "plugin_opts": "mode=quic"
            }),
            &reg
        )
        .is_err());

        // simple-obfs unknown mode rejected
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "obfs-local",
                "plugin_opts": "obfs=dns"
            }),
            &reg
        )
        .is_err());

        // udp_over_tcp (bool and object) is accepted (UoT v1/v2)
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "udp_over_tcp": true
            }),
            &reg
        )
        .is_ok());
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "udp_over_tcp": {"enabled": true}
            }),
            &reg
        )
        .is_ok());

        // multiplex, invalid network, CRLF injection, >255 obfs-host rejected
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "multiplex": {"enabled": true}
            }),
            &reg
        )
        .is_err());
        assert!(config_from_value(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "method": "aes-128-gcm",
                "password": "secret",
                "users": [{"password": "p1"}]
            }),
            false
        )
        .is_ok());
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "network": "icmp"
            }),
            &reg
        )
        .is_err());
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "obfs-local",
                "plugin_opts": "obfs=http;obfs-host=evil.com\r\nX-Inject: 1"
            }),
            &reg
        )
        .is_err());
        assert!(build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss",
                "server": "127.0.0.1",
                "server_port": 1080,
                "method": "aes-128-gcm",
                "password": "secret",
                "plugin": "obfs-local",
                "plugin_opts": format!("obfs=tls;obfs-host={}", "a".repeat(256))
            }),
            &reg
        )
        .is_err());
    }

    #[test]
    fn ss2022_udp_timestamp_skew_rejected() {
        let cfg = SsConfig {
            tag: "t".into(),
            server: Addr::Domain(String::new(), 0),
            cipher: Cipher::Aes128Gcm,
            is2022: true,
            key_material: vec![9u8; 16],
            identity_psks: Vec::new(),
            users: Vec::new(),
            destinations: Vec::new(),
            uot_version: None,
            network: None,
            udp_timeout: SS_UDP_TIMEOUT_DEFAULT,
            plugin: SsPlugin::None,
        };
        let dest = Addr::Socket("127.0.0.1:9999".parse().unwrap());
        let stale_ts = now_secs().saturating_sub(120);
        let pkt =
            ss2022_udp_encode_packet(&cfg, false, 42, 0, None, stale_ts, &dest, b"hi").unwrap();
        let err = ss2022_udp_decode_packet(&cfg, false, &pkt).err().unwrap();
        assert!(err.to_string().contains("timestamp skew"), "got: {err}");
    }

    struct MemUdpEchoSession {
        tx: tokio::sync::mpsc::UnboundedSender<(Addr, Vec<u8>)>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Addr, Vec<u8>)>>,
    }

    #[async_trait]
    impl UdpSession for MemUdpEchoSession {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            self.tx
                .send((dest.clone(), data.to_vec()))
                .map_err(|_| anyhow!("echo closed"))
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow!("echo eof"))
        }
    }

    struct MemUdpEchoOutbound;
    #[async_trait]
    impl Outbound for MemUdpEchoOutbound {
        fn tag(&self) -> &str {
            "udp-echo"
        }
        fn kind(&self) -> &str {
            "direct"
        }
        async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
            Err(anyhow!("tcp not used"))
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Ok(Box::new(MemUdpEchoSession {
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
    }

    struct MemDgramTransport {
        peer_addr: SocketAddr,
        tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    }

    #[async_trait]
    impl Ss2022UdpTransport for MemDgramTransport {
        async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> std::io::Result<usize> {
            self.tx
                .send((data.to_vec(), self.peer_addr))
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))?;
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            let (pkt, from) = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"))?;
            let n = std::cmp::min(buf.len(), pkt.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, from))
        }
    }

    /// Address-demuxed memory datagram hub: many clients <-> one server,
    /// replies routed by destination address (for concurrent tests).
    struct HubDgramTransport {
        my_addr: SocketAddr,
        tx: tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr, SocketAddr)>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
    }
    #[async_trait]
    impl Ss2022UdpTransport for HubDgramTransport {
        async fn send_to(&self, data: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
            self.tx
                .send((data.to_vec(), self.my_addr, addr))
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))?;
            Ok(data.len())
        }
        async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            let (pkt, from) = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"))?;
            let n = std::cmp::min(buf.len(), pkt.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, from))
        }
    }
    fn make_hub(addrs: &[SocketAddr]) -> Vec<Arc<dyn Ss2022UdpTransport>> {
        let (hub_tx, mut hub_rx) =
            tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, SocketAddr, SocketAddr)>();
        let mut routes: std::collections::HashMap<
            SocketAddr,
            tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
        > = std::collections::HashMap::new();
        let mut out: Vec<Arc<dyn Ss2022UdpTransport>> = Vec::new();
        for a in addrs {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            routes.insert(*a, tx);
            out.push(Arc::new(HubDgramTransport {
                my_addr: *a,
                tx: hub_tx.clone(),
                rx: tokio::sync::Mutex::new(rx),
            }));
        }
        tokio::spawn(async move {
            while let Some((pkt, from, to)) = hub_rx.recv().await {
                if let Some(tx) = routes.get(&to) {
                    let _ = tx.send((pkt, from));
                }
            }
        });
        out
    }

    fn udp_echo_router() -> Arc<Router> {
        let mut reg = Registry::default();
        reg.order.push("udp-echo".into());
        reg.outbounds
            .insert("udp-echo".into(), Arc::new(MemUdpEchoOutbound));
        Arc::new(Router::new(&json!({}), reg).unwrap())
    }

    fn make_dgram_pair() -> (
        Arc<dyn Ss2022UdpTransport>,
        Arc<dyn Ss2022UdpTransport>,
        SocketAddr,
    ) {
        let client_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let (c2s_tx, c2s_rx) = tokio::sync::mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = tokio::sync::mpsc::unbounded_channel();
        let cli = Arc::new(MemDgramTransport {
            peer_addr: client_addr,
            tx: c2s_tx,
            rx: tokio::sync::Mutex::new(s2c_rx),
        });
        let srv = Arc::new(MemDgramTransport {
            peer_addr: server_addr,
            tx: s2c_tx,
            rx: tokio::sync::Mutex::new(c2s_rx),
        });
        (cli, srv, server_addr)
    }

    async fn run_ss2022_udp_loopback(method: &str, key_len: usize) {
        let mut raw_key = vec![0u8; key_len];
        rand::thread_rng().fill_bytes(&mut raw_key);
        let psk = STANDARD.encode(&raw_key);
        let cfg = config_from_value(
            &json!({
                "type": "shadowsocks",
                "tag": "ss2022-test",
                "method": method,
                "password": psk
            }),
            false,
        )
        .unwrap();

        let (cli_tr, srv_tr, srv_addr) = make_dgram_pair();
        let router = udp_echo_router();
        let srv_cfg = cfg.clone();
        let srv = tokio::spawn(async move {
            udp_relay_2022(srv_tr, srv_cfg, router, "ss2022-in".into()).await;
        });

        let sess = Ss2022UdpSession {
            cfg,
            transport: cli_tr,
            server: srv_addr,
            session_id: rand::random::<u64>(),
            next_packet_id: AtomicU64::new(0),
            server_replay: tokio::sync::Mutex::new(None),
        };

        let d1 = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let d2 = Addr::Socket("127.0.0.1:5302".parse().unwrap());

        // Multi-packet + multi-destination + large packet (8 KiB) + domain dest
        let payloads: Vec<(Addr, Vec<u8>)> = vec![
            (d1.clone(), b"hello-ss2022-udp-1".to_vec()),
            (d2.clone(), b"hello-ss2022-udp-2-second-dest".to_vec()),
            (d1.clone(), (0..8192u32).map(|i| (i % 251) as u8).collect()),
            (
                Addr::Domain("echo.example.test".into(), 53),
                b"dns-like".to_vec(),
            ),
        ];
        for (target, data) in &payloads {
            sess.send(target, data).await.unwrap();
            let (from, got) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, *target);
            assert_eq!(got, *data);
        }
        assert_eq!(sess.next_packet_id.load(Ordering::Relaxed), 4);
        srv.abort();
    }

    #[tokio::test]
    async fn test_ss2022_udp_all_three_methods() {
        run_ss2022_udp_loopback("2022-blake3-aes-128-gcm", 16).await;
        run_ss2022_udp_loopback("2022-blake3-aes-256-gcm", 32).await;
        run_ss2022_udp_loopback("2022-blake3-chacha20-poly1305", 32).await;
    }

    #[tokio::test]
    async fn test_ss2022_udp_server_replay_dropped() {
        let psk_bytes = [0x42u8; 16];
        let cfg = SsConfig {
            tag: "c".into(),
            server: Addr::Domain(String::new(), 0),
            cipher: Cipher::Aes128Gcm,
            is2022: true,
            key_material: psk_bytes.to_vec(),
            identity_psks: Vec::new(),
            users: Vec::new(),
            destinations: Vec::new(),
            uot_version: None,
            network: None,
            udp_timeout: SS_UDP_TIMEOUT_DEFAULT,
            plugin: SsPlugin::None,
        };
        let (cli_tr, srv_tr, srv_addr) = make_dgram_pair();
        let router = udp_echo_router();
        let srv_cfg = cfg.clone();
        let srv = tokio::spawn(async move {
            udp_relay_2022(srv_tr, srv_cfg, router, "ss2022-replay-in".into()).await;
        });

        let dest = Addr::Socket("127.0.0.1:5353".parse().unwrap());
        let pkt0 = ss2022_udp_encode_packet(&cfg, false, 777, 0, None, now_secs(), &dest, b"once")
            .unwrap();
        cli_tr.send_to(&pkt0, srv_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli_tr.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let dec = ss2022_udp_decode_packet(&cfg, true, &rbuf[..n]).unwrap();
        assert_eq!(dec.client_session_id, Some(777));
        assert_eq!(dec.packet_id, 0);
        assert_eq!(dec.payload, b"once");

        // Replay exact same packet (same sid=777, pid=0) -> server must drop it
        cli_tr.send_to(&pkt0, srv_addr).await.unwrap();
        let replay_res =
            tokio::time::timeout(Duration::from_millis(150), cli_tr.recv_from(&mut rbuf)).await;
        assert!(
            replay_res.is_err(),
            "replayed packet should have been dropped"
        );

        // Next monotonic packet pid=1 -> accepted, server packet_id increments to 1
        let pkt1 = ss2022_udp_encode_packet(&cfg, false, 777, 1, None, now_secs(), &dest, b"twice")
            .unwrap();
        cli_tr.send_to(&pkt1, srv_addr).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), cli_tr.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        let dec2 = ss2022_udp_decode_packet(&cfg, true, &rbuf[..n2]).unwrap();
        assert_eq!(dec2.client_session_id, Some(777));
        assert_eq!(dec2.packet_id, 1);
        assert_eq!(dec2.payload, b"twice");

        srv.abort();
    }

    async fn run_plugin_tcp_loopback(
        method: &str,
        password: &str,
        in_plugin: &str,
        in_opts: &str,
        out_plugin: &str,
        out_opts: &str,
    ) {
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let router = direct_router();
        let inbound_cfg = json!({
            "type": "shadowsocks",
            "tag": "ss-plug-in",
            "listen": "127.0.0.1",
            "listen_port": port,
            "network": "tcp",
            "method": method,
            "password": password,
            "plugin": in_plugin,
            "plugin_opts": in_opts
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(inbound_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let ob = build_outbound(
            &json!({
                "type": "shadowsocks",
                "tag": "ss-plug-out",
                "server": "127.0.0.1",
                "server_port": port,
                "method": method,
                "password": password,
                "plugin": out_plugin,
                "plugin_opts": out_opts
            }),
            &Registry::default(),
        )
        .unwrap()
        .unwrap();

        let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
        // Send multiple chunks including >32 KiB payload to verify framing across record boundaries
        let msg1 = b"ping-ss-plugin-roundtrip";
        stream.write_all(msg1).await.unwrap();
        let mut got1 = vec![0u8; msg1.len()];
        stream.read_exact(&mut got1).await.unwrap();
        assert_eq!(got1, msg1);

        let big: Vec<u8> = (0..40000u32).map(|i| ((i * 7) % 256) as u8).collect();
        stream.write_all(&big).await.unwrap();
        let mut got_big = vec![0u8; big.len()];
        stream.read_exact(&mut got_big).await.unwrap();
        assert_eq!(got_big, big);

        srv.abort();
    }

    #[tokio::test]
    async fn test_ss_plugin_obfs_http_classic_and_2022() {
        run_plugin_tcp_loopback(
            "aes-256-gcm",
            "my-secret",
            "obfs-server",
            "obfs=http",
            "obfs-local",
            "obfs=http;obfs-host=www.bing.com;obfs-uri=/search",
        )
        .await;

        let psk = STANDARD.encode([0x11u8; 32]);
        run_plugin_tcp_loopback(
            "2022-blake3-aes-256-gcm",
            &psk,
            "obfs-local",
            "obfs=http",
            "obfs-local",
            "obfs=http;obfs-host=cdn.example.com",
        )
        .await;
    }

    #[tokio::test]
    async fn test_ss_plugin_obfs_tls_classic_and_2022() {
        run_plugin_tcp_loopback(
            "chacha20-poly1305",
            "my-tls-secret",
            "obfs-local",
            "obfs=tls",
            "obfs-local",
            "obfs=tls;obfs-host=www.cloudflare.com",
        )
        .await;

        let psk = STANDARD.encode([0x22u8; 16]);
        run_plugin_tcp_loopback(
            "2022-blake3-aes-128-gcm",
            &psk,
            "obfs-server",
            "obfs=tls",
            "obfs-local",
            "obfs=tls;obfs-host=example.org",
        )
        .await;
    }

    #[tokio::test]
    async fn test_ss_plugin_v2ray_websocket_and_wss() {
        run_plugin_tcp_loopback(
            "aes-128-gcm",
            "ws-pass",
            "v2ray-plugin",
            "server;mode=websocket;path=/ss-ws;mux=0",
            "v2ray-plugin",
            "mode=websocket;host=ws.example.com;path=/ss-ws;mux=0",
        )
        .await;

        let psk = STANDARD.encode([0x33u8; 32]);
        run_plugin_tcp_loopback(
            "2022-blake3-chacha20-poly1305",
            &psk,
            "v2ray-plugin",
            "server;mode=websocket;tls;host=localhost;path=/wss",
            "v2ray-plugin",
            "mode=websocket;tls;insecure;host=localhost;path=/wss",
        )
        .await;
    }

    #[tokio::test]
    async fn test_simple_obfs_tls_wire_layout_and_http_404_rejected() {
        // 1) Verify server emits exact 96B ServerHello + 6B CCS + 0x16 first payload + 0x17 next payload
        let sh = build_obfs_tls_server_hello();
        assert_eq!(sh.len(), 102);
        assert_eq!(&sh[0..5], &[0x16, 0x03, 0x03, 0x00, 0x5b]);
        assert_eq!(&sh[96..102], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

        // Test obfs_tls_client directly against a real-obfs-server-style wire peer
        let (cli_raw, mut srv_raw) = tokio::io::duplex(65536);
        let mut cli = obfs_tls_client(Box::pin(cli_raw) as BoxStream, "example.com".into());

        // Client writes first payload -> server sees ClientHello with SessionTicket(0x0023)
        cli.write_all(b"client-first").await.unwrap();
        let mut hdr = [0u8; 5];
        srv_raw.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[..3], &[0x16, 0x03, 0x01]);
        let clen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut ch_hs = vec![0u8; clen];
        srv_raw.read_exact(&mut ch_hs).await.unwrap();
        assert_eq!(
            parse_obfs_tls_client_hello(&ch_hs).unwrap(),
            b"client-first"
        );

        // Server responds per real shadowsocks/simple-obfs:
        //   ServerHello(96B) + CCS(6B) + 0x16(first payload!) + 0x17(second payload)
        let mut wire_resp = build_obfs_tls_server_hello();
        wire_resp.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x0b]);
        wire_resp.extend_from_slice(b"first-in-16");
        wire_resp.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x0c]);
        wire_resp.extend_from_slice(b"second-in-17");
        srv_raw.write_all(&wire_resp).await.unwrap();

        let mut got = vec![0u8; 23];
        cli.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"first-in-16second-in-17");

        // 2) Verify obfs_http_client rejects non-101 HTTP response (e.g. 404)
        let (cli_raw2, mut srv_raw2) = tokio::io::duplex(4096);
        let mut cli_http = obfs_http_client(
            Box::pin(cli_raw2) as BoxStream,
            "example.com".into(),
            "/".into(),
        );
        cli_http.write_all(b"probe").await.unwrap();
        let mut req_buf = [0u8; 512];
        let _ = srv_raw2.read(&mut req_buf).await.unwrap();
        srv_raw2
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nbody")
            .await
            .unwrap();
        let _ = srv_raw2.shutdown().await;
        let mut resp_out = Vec::new();
        let _ = cli_http.read_to_end(&mut resp_out).await;
        assert!(
            resp_out.is_empty(),
            "obfs_http_client must reject 404 response, got {:?}",
            resp_out
        );
    }

    #[tokio::test]
    async fn test_ss2022_udp_real_connected_outbound_socket() {
        // Exercises the real production SsOutbound::dial_udp + ConnectedUdpTransport path
        // (connect() + send() over real OS UdpSocket) for all 3 SIP022 methods.
        for (method, key_len) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
            ("2022-blake3-chacha20-poly1305", 32usize),
        ] {
            let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_sock.local_addr().unwrap();

            let mut raw_key = vec![0u8; key_len];
            rand::thread_rng().fill_bytes(&mut raw_key);
            let psk = STANDARD.encode(&raw_key);

            let cfg_val = json!({
                "type": "shadowsocks",
                "tag": "ss2022-real-sock",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "method": method,
                "password": psk
            });
            let ob = build_outbound(&cfg_val, &Registry::default())
                .unwrap()
                .unwrap();
            let cfg = config_from_value(&cfg_val, true).unwrap();

            let dest = Addr::Socket("1.1.1.1:53".parse().unwrap());
            let sess = ob.dial_udp(&dest).await.unwrap();
            sess.send(&dest, b"real-udp-connect-pkt0").await.unwrap();
            sess.send(&dest, b"real-udp-connect-pkt1").await.unwrap();

            let mut rbuf = [0u8; 2048];
            let (n0, _) =
                tokio::time::timeout(Duration::from_secs(2), srv_sock.recv_from(&mut rbuf))
                    .await
                    .unwrap()
                    .unwrap();
            let d0 = ss2022_udp_decode_packet(&cfg, false, &rbuf[..n0]).unwrap();
            assert_eq!(d0.packet_id, 0);
            assert_eq!(d0.addr, dest);
            assert_eq!(d0.payload, b"real-udp-connect-pkt0");

            let (n1, _) =
                tokio::time::timeout(Duration::from_secs(2), srv_sock.recv_from(&mut rbuf))
                    .await
                    .unwrap()
                    .unwrap();
            let d1 = ss2022_udp_decode_packet(&cfg, false, &rbuf[..n1]).unwrap();
            assert_eq!(d1.session_id, d0.session_id);
            assert_eq!(d1.packet_id, 1);
            assert_eq!(d1.addr, dest);
            assert_eq!(d1.payload, b"real-udp-connect-pkt1");
        }
    }

    #[tokio::test]
    async fn ss2022_multiuser_tcp_udp_loopback() {
        for (method, kl) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
        ] {
            let ipsk = STANDARD.encode(vec![0x11u8; kl]);
            let upsk1 = STANDARD.encode(vec![0x22u8; kl]);
            let upsk2 = STANDARD.encode(vec![0x33u8; kl]);
            let echo = spawn_tcp_echo().await;
            let port = reserve_port().await;
            let router = direct_router();
            let inbound_cfg = json!({
                "type":"shadowsocks","tag":"ss-mu-in","listen":"127.0.0.1",
                "listen_port":port,"method":method,"password":ipsk,
                "users":[{"name":"alice","password":upsk1},{"name":"bob","password":upsk2}]
            });
            let srv = tokio::spawn(async move {
                let _ = serve_inbound(inbound_cfg, router).await;
            });
            tokio::time::sleep(Duration::from_millis(80)).await;
            for upsk in [&upsk1, &upsk2] {
                let ob = build_outbound(
                    &json!({
                        "type":"shadowsocks","tag":"ss-mu-out","server":"127.0.0.1",
                        "server_port":port,"method":method,
                        "password":format!("{ipsk}:{upsk}")
                    }),
                    &Registry::default(),
                )
                .unwrap()
                .unwrap();
                let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
                stream.write_all(b"multiuser-tcp").await.unwrap();
                let mut got = [0u8; 13];
                tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut got))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&got, b"multiuser-tcp");
            }
            // unknown user must fail (no echo)
            let bad = STANDARD.encode(vec![0x44u8; kl]);
            let ob = build_outbound(
                &json!({
                    "type":"shadowsocks","tag":"ss-mu-bad","server":"127.0.0.1",
                    "server_port":port,"method":method,
                    "password":format!("{ipsk}:{bad}")
                }),
                &Registry::default(),
            )
            .unwrap()
            .unwrap();
            let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
            let _ = stream.write_all(b"multiuser-tcp").await;
            let mut got = [0u8; 13];
            assert!(
                tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut got))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
            );
            srv.abort();
        }
        // chacha multi-user explicit error both sides
        let psk32 = STANDARD.encode([1u8; 32]);
        assert!(config_from_value(
            &json!({
                "type":"shadowsocks","tag":"x","method":"2022-blake3-chacha20-poly1305",
                "password":format!("{psk32}:{psk32}")
            }),
            true
        )
        .is_err());
        assert!(config_from_value(
            &json!({
                "type":"shadowsocks","tag":"x","method":"2022-blake3-chacha20-poly1305",
                "password":psk32,"users":[{"name":"a","password":psk32}]
            }),
            false
        )
        .is_err());
    }

    #[tokio::test]
    async fn ss2022_multiuser_udp_loopback_and_classic_users_tcp() {
        let ipsk = STANDARD.encode([0x11u8; 16]);
        let upsk1 = STANDARD.encode([0x22u8; 16]);
        let upsk2 = STANDARD.encode([0x33u8; 16]);
        let srv_cfg = config_from_value(
            &json!({
                "type":"shadowsocks","tag":"mu","method":"2022-blake3-aes-128-gcm",
                "password":ipsk,
                "users":[{"name":"alice","password":upsk1},{"name":"bob","password":upsk2}]
            }),
            false,
        )
        .unwrap();
        let (cli_tr, srv_tr, srv_addr) = make_dgram_pair();
        let router = udp_echo_router();
        let srv = tokio::spawn(async move {
            udp_relay_2022(srv_tr, srv_cfg, router, "mu-in".into()).await;
        });
        for upsk in [&upsk1, &upsk2] {
            let cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"mu-out","server":"127.0.0.1","server_port":40002,
                    "method":"2022-blake3-aes-128-gcm",
                    "password":format!("{ipsk}:{upsk}")
                }),
                true,
            )
            .unwrap();
            let sess = Ss2022UdpSession {
                cfg,
                transport: cli_tr.clone(),
                server: srv_addr,
                session_id: rand::random::<u64>(),
                next_packet_id: AtomicU64::new(0),
                server_replay: tokio::sync::Mutex::new(None),
            };
            let dest = Addr::Socket("127.0.0.1:5301".parse().unwrap());
            sess.send(&dest, b"mu-udp").await.unwrap();
            let (from, got) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, dest);
            assert_eq!(got, b"mu-udp");
        }
        srv.abort();

        // classic AEAD users
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let router = direct_router();
        let inbound_cfg = json!({
            "type":"shadowsocks","tag":"classic-mu","listen":"127.0.0.1",
            "listen_port":port,"network":"tcp","method":"aes-256-gcm",
            "users":[{"name":"alice","password":"pw-alice"},{"name":"bob","password":"pw-bob"}]
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(inbound_cfg, router).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        for pw in ["pw-alice", "pw-bob"] {
            let ob = build_outbound(
                &json!({
                    "type":"shadowsocks","tag":"o","server":"127.0.0.1","server_port":port,
                    "method":"aes-256-gcm","password":pw
                }),
                &Registry::default(),
            )
            .unwrap()
            .unwrap();
            let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
            stream.write_all(b"classic-mu").await.unwrap();
            let mut got = [0u8; 10];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got, b"classic-mu");
        }
        srv.abort();
    }
    // ---------- TASK2: packet-level / relay / concurrency / replay / timestamp ----------

    fn psk_b64(v: u8, kl: usize) -> String {
        STANDARD.encode(vec![v; kl])
    }

    #[test]
    fn ss2022_udp_packet_roundtrip_multiuser_both_directions() {
        for (method, kl) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
        ] {
            let ipsk = psk_b64(0x11, kl);
            let upsk = psk_b64(0x22, kl);
            let srv_cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"s","method":method,"password":ipsk,
                    "users":[{"name":"alice","password":upsk}]
                }),
                false,
            )
            .unwrap();
            let cli_cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"c","server":"127.0.0.1","server_port":1,
                    "method":method,"password":format!("{ipsk}:{upsk}")
                }),
                true,
            )
            .unwrap();
            let dest = Addr::Domain("example.test".into(), 53);
            let pkt = ss2022_udp_encode_packet(
                &cli_cfg,
                false,
                4242,
                0,
                None,
                now_secs(),
                &dest,
                b"hello-payload",
            )
            .unwrap();
            let dec = ss2022_udp_decode_packet(&srv_cfg, false, &pkt).unwrap();
            assert_eq!(dec.user.as_ref().unwrap().name, "alice");
            assert_eq!(dec.addr, dest);
            assert_eq!(dec.payload, b"hello-payload");
            // server -> client
            let reply_cfg = srv_cfg.for_user(upsk_bytes_for_test(&srv_cfg));
            let spkt = ss2022_udp_encode_packet(
                &reply_cfg,
                true,
                9999,
                0,
                Some(4242),
                now_secs(),
                &dest,
                b"reply-data",
            )
            .unwrap();
            let sdec = ss2022_udp_decode_packet(&cli_cfg, true, &spkt).unwrap();
            assert_eq!(sdec.client_session_id, Some(4242));
            assert_eq!(sdec.payload, b"reply-data");
            assert_eq!(sdec.addr, dest);
        }
    }

    fn upsk_bytes_for_test(cfg: &SsConfig) -> Vec<u8> {
        cfg.users[0].key_material.clone()
    }

    #[test]
    fn ss2022_udp_relay_transform_packet_level() {
        for (method, kl) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
        ] {
            let i1 = psk_b64(0x11, kl);
            let i2 = psk_b64(0x22, kl);
            let upsk = psk_b64(0x33, kl);
            let relay_cfg = config_from_value(&json!({
                "type":"shadowsocks","tag":"r","method":method,"password":i1,
                "destinations":[{"name":"final","server":"127.0.0.1","server_port":8388,"password":i2}]
            }), false).unwrap();
            let final_cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"f","method":method,"password":i2,
                    "users":[{"name":"carol","password":upsk}]
                }),
                false,
            )
            .unwrap();
            let cli_cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"c","server":"127.0.0.1","server_port":1,
                    "method":method,"password":format!("{i1}:{i2}:{upsk}")
                }),
                true,
            )
            .unwrap();
            let dest = Addr::Socket("127.0.0.1:9999".parse().unwrap());
            let pkt = ss2022_udp_encode_packet(
                &cli_cfg,
                false,
                777,
                3,
                None,
                now_secs(),
                &dest,
                b"relayed",
            )
            .unwrap();
            let (idx, fwd) = ss2022_udp_relay_transform(&relay_cfg, &pkt).unwrap();
            assert_eq!(idx, 0);
            // sep_hdr plaintext preserved: final server sees same sid/pid
            let dec = ss2022_udp_decode_packet(&final_cfg, false, &fwd).unwrap();
            assert_eq!(dec.user.as_ref().unwrap().name, "carol");
            assert_eq!(dec.session_id, 777);
            assert_eq!(dec.packet_id, 3);
            assert_eq!(dec.payload, b"relayed");
            // unknown identity drops
            let bad_cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"c2","server":"127.0.0.1","server_port":1,
                    "method":method,"password":format!("{}:{}:{}", psk_b64(0x99, kl), i2, upsk)
                }),
                true,
            )
            .unwrap();
            let badpkt =
                ss2022_udp_encode_packet(&bad_cfg, false, 1, 0, None, now_secs(), &dest, b"x")
                    .unwrap();
            assert!(ss2022_udp_relay_transform(&relay_cfg, &badpkt).is_err());
        }
    }

    #[test]
    fn ss2022_timestamp_boundary_udp_and_helper() {
        let now = 1_700_000_000u64;
        assert!(ss2022_check_timestamp(now - 30, now).is_ok());
        assert!(ss2022_check_timestamp(now + 30, now).is_ok());
        assert!(ss2022_check_timestamp(now - 31, now).is_err());
        assert!(ss2022_check_timestamp(now + 31, now).is_err());
        let cfg = SsConfig {
            tag: "t".into(),
            server: Addr::Domain(String::new(), 0),
            cipher: Cipher::Aes128Gcm,
            is2022: true,
            key_material: vec![9u8; 16],
            identity_psks: Vec::new(),
            users: Vec::new(),
            destinations: Vec::new(),
            uot_version: None,
            network: None,
            udp_timeout: SS_UDP_TIMEOUT_DEFAULT,
            plugin: SsPlugin::None,
        };
        let dest = Addr::Socket("127.0.0.1:9999".parse().unwrap());
        for (ts, ok) in [
            (now - 30, true),
            (now + 30, true),
            (now - 31, false),
            (now + 31, false),
        ] {
            let pkt = ss2022_udp_encode_packet(&cfg, false, 42, 0, None, ts, &dest, b"hi").unwrap();
            assert_eq!(
                ss2022_udp_decode_at(&cfg, false, &pkt, now).is_ok(),
                ok,
                "ts={ts}"
            );
        }
    }

    #[tokio::test]
    async fn ss2022_multilayer_relay_tcp_udp_loopback() {
        for (method, kl) in [
            ("2022-blake3-aes-128-gcm", 16usize),
            ("2022-blake3-aes-256-gcm", 32usize),
        ] {
            let i1 = psk_b64(0x11, kl);
            let i2 = psk_b64(0x22, kl);
            let upsk = psk_b64(0x33, kl);
            let echo = spawn_tcp_echo().await;
            let relay_port = reserve_port().await;
            let final_port = reserve_port().await;
            let router_final = direct_router();
            let final_cfg = json!({
                "type":"shadowsocks","tag":"final","listen":"127.0.0.1","listen_port":final_port,
                "method":method,"password":i2,"users":[{"name":"u1","password":upsk}]
            });
            let srv_final = tokio::spawn(async move {
                let _ = serve_inbound(final_cfg, router_final).await;
            });
            let router_relay = direct_router();
            let relay_cfg = json!({
                "type":"shadowsocks","tag":"relay","listen":"127.0.0.1","listen_port":relay_port,
                "method":method,"password":i1,
                "destinations":[{"name":"final","server":"127.0.0.1","server_port":final_port,"password":i2}]
            });
            let srv_relay = tokio::spawn(async move {
                let _ = serve_inbound(relay_cfg, router_relay).await;
            });
            tokio::time::sleep(Duration::from_millis(120)).await;
            // TCP echo through relay
            let ob = build_outbound(
                &json!({
                    "type":"shadowsocks","tag":"c","server":"127.0.0.1","server_port":relay_port,
                    "method":method,"password":format!("{i1}:{i2}:{upsk}")
                }),
                &Registry::default(),
            )
            .unwrap()
            .unwrap();
            let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
            stream.write_all(b"relay-tcp-works").await.unwrap();
            let mut got = [0u8; 15];
            tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got, b"relay-tcp-works");
            drop(stream);
            // UDP echo through relay. Client->relay uses memory
            // transport (sandbox seccomp blocks unconnected sendto,
            // which the production server reply path uses; connected
            // sockets and memory transports are unaffected). The
            // relay's real upstream connected socket talks to a fake
            // final server that decodes with the real final config,
            // echoes, and replies via connected socket.
            let final_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let final_udp_addr = final_udp.local_addr().unwrap();
            let final_cfg_udp = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"final","method":method,"password":i2,
                    "users":[{"name":"u1","password":upsk}]
                }),
                false,
            )
            .unwrap();
            let fake_final = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut server_pid = 0u64;
                loop {
                    let Ok((n, src)) = final_udp.recv_from(&mut buf).await else {
                        break;
                    };
                    let Ok(dec) = ss2022_udp_decode_packet(&final_cfg_udp, false, &buf[..n]) else {
                        continue;
                    };
                    let reply_cfg = final_cfg_udp.for_user(dec.user.unwrap().key_material);
                    let pkt = ss2022_udp_encode_packet(
                        &reply_cfg,
                        true,
                        4242,
                        server_pid,
                        Some(dec.session_id),
                        now_secs(),
                        &dec.addr,
                        &dec.payload,
                    )
                    .unwrap();
                    server_pid += 1;
                    // Reply on the same socket via connect+send:
                    // sandbox blocks unconnected sendto, and the
                    // relay upstream is connected to this address so
                    // the reply source must match it.
                    if final_udp.connect(src).await.is_ok() {
                        let _ = final_udp.send(&pkt).await;
                    }
                }
            });
            let relay_cfg_udp = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"relay","method":method,"password":i1,
                    "destinations":[{"name":"final","server":"127.0.0.1","server_port":final_udp_addr.port(),"password":i2}]
                }),
                false,
            )
            .unwrap();
            let (cli_tr, relay_tr, relay_addr) = make_dgram_pair();
            let relay_task = tokio::spawn(async move {
                udp_relay_2022(relay_tr, relay_cfg_udp, direct_router(), "relay".into()).await;
            });
            let cli_cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"c2","server":"127.0.0.1","server_port":relay_addr.port(),
                    "method":method,"password":format!("{i1}:{i2}:{upsk}")
                }),
                true,
            )
            .unwrap();
            let dest = Addr::Socket("127.0.0.1:5301".parse().unwrap());
            let sess = Ss2022UdpSession {
                cfg: cli_cfg,
                transport: cli_tr.clone(),
                server: relay_addr,
                session_id: rand::random::<u64>(),
                next_packet_id: AtomicU64::new(0),
                server_replay: tokio::sync::Mutex::new(None),
            };
            sess.send(&dest, b"relay-udp").await.unwrap();
            let (from, got2) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, dest);
            assert_eq!(got2, b"relay-udp");
            // wrong iPSK2 fails: TCP no echo
            let wrong_i2 = psk_b64(0x77, kl);
            let obb = build_outbound(
                &json!({
                    "type":"shadowsocks","tag":"bad","server":"127.0.0.1","server_port":relay_port,
                    "method":method,"password":format!("{i1}:{wrong_i2}:{upsk}")
                }),
                &Registry::default(),
            )
            .unwrap()
            .unwrap();
            let mut bs = obb.dial_tcp(&Addr::Socket(echo)).await.unwrap();
            let _ = bs.write_all(b"relay-tcp-works").await;
            let mut bg = [0u8; 15];
            assert!(
                tokio::time::timeout(Duration::from_secs(2), bs.read_exact(&mut bg))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true),
                "wrong iPSK2 must fail"
            );
            // wrong iPSK2 UDP: no reply (memory transport session)
            let bad_cfg = config_from_value(
                &json!({
                    "type":"shadowsocks","tag":"bad2","server":"127.0.0.1","server_port":relay_addr.port(),
                    "method":method,"password":format!("{i1}:{wrong_i2}:{upsk}")
                }),
                true,
            )
            .unwrap();
            let bsess = Ss2022UdpSession {
                cfg: bad_cfg,
                transport: cli_tr.clone(),
                server: relay_addr,
                session_id: rand::random::<u64>(),
                next_packet_id: AtomicU64::new(0),
                server_replay: tokio::sync::Mutex::new(None),
            };
            let _ = bsess.send(&dest, b"relay-udp").await;
            assert!(
                tokio::time::timeout(Duration::from_millis(600), bsess.recv())
                    .await
                    .is_err(),
                "wrong iPSK2 UDP must get no reply"
            );
            relay_task.abort();
            fake_final.abort();
            srv_relay.abort();
            srv_final.abort();
        }
        // config errors
        let (m, kl) = ("2022-blake3-aes-128-gcm", 16usize);
        let i1 = psk_b64(0x11, kl);
        let i2 = psk_b64(0x22, kl);
        let upsk = psk_b64(0x33, kl);
        // users+destinations
        assert!(config_from_value(
            &json!({
                "type":"shadowsocks","tag":"x","method":m,"password":i1,
                "users":[{"name":"a","password":upsk}],
                "destinations":[{"name":"f","server":"127.0.0.1","server_port":1,"password":i2}]
            }),
            false
        )
        .is_err());
        // chain in users[].password
        assert!(config_from_value(
            &json!({
                "type":"shadowsocks","tag":"x","method":m,"password":i1,
                "users":[{"name":"a","password":format!("{i2}:{upsk}")}]
            }),
            false
        )
        .is_err());
        // classic destinations
        assert!(config_from_value(
            &json!({
                "type":"shadowsocks","tag":"x","method":"aes-128-gcm","password":"pw",
                "destinations":[{"name":"f","server":"127.0.0.1","server_port":1,"password":"pw2"}]
            }),
            false
        )
        .is_err());
        // chacha destinations
        let p32 = psk_b64(0x11, 32);
        assert!(config_from_value(&json!({
            "type":"shadowsocks","tag":"x","method":"2022-blake3-chacha20-poly1305","password":p32,
            "destinations":[{"name":"f","server":"127.0.0.1","server_port":1,"password":p32}]
        }), false).is_err());
        // outbound destinations
        assert!(config_from_value(&json!({
            "type":"shadowsocks","tag":"x","server":"127.0.0.1","server_port":1,"method":m,"password":i1,
            "destinations":[{"name":"f","server":"127.0.0.1","server_port":1,"password":i2}]
        }), true).is_err());
        // duplicate destination PSK
        assert!(config_from_value(
            &json!({
                "type":"shadowsocks","tag":"x","method":m,"password":i1,
                "destinations":[
                    {"name":"a","server":"127.0.0.1","server_port":1,"password":i2},
                    {"name":"b","server":"127.0.0.1","server_port":2,"password":i2}]
            }),
            false
        )
        .is_err());
        // missing server in destination
        assert!(config_from_value(
            &json!({
                "type":"shadowsocks","tag":"x","method":m,"password":i1,
                "destinations":[{"name":"a","password":i2}]
            }),
            false
        )
        .is_err());
        // plugin+destinations
        assert!(config_from_value(&json!({
            "type":"shadowsocks","tag":"x","method":m,"password":i1,"plugin":"obfs-server","plugin_opts":"obfs=http",
            "destinations":[{"name":"a","server":"127.0.0.1","server_port":1,"password":i2}]
        }), false).is_err());
    }

    #[tokio::test]
    async fn ss2022_wrong_key_rejection_udp_and_tcp() {
        let (method, kl) = ("2022-blake3-aes-128-gcm", 16usize);
        let ipsk = psk_b64(0x11, kl);
        let upsk = psk_b64(0x22, kl);
        let srv_cfg = config_from_value(
            &json!({
                "type":"shadowsocks","tag":"s","method":method,"password":ipsk,
                "users":[{"name":"alice","password":upsk}]
            }),
            false,
        )
        .unwrap();
        let (cli_tr, srv_tr, srv_addr) = make_dgram_pair();
        let srv = tokio::spawn(async move {
            udp_relay_2022(srv_tr, srv_cfg, udp_echo_router(), "wr-in".into()).await;
        });
        let dest = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        // wrong uPSK
        let bad_u = config_from_value(
            &json!({
                "type":"shadowsocks","tag":"c","server":"127.0.0.1","server_port":1,"method":method,
                "password":format!("{ipsk}:{}", psk_b64(0x99, kl))
            }),
            true,
        )
        .unwrap();
        let pkt = ss2022_udp_encode_packet(&bad_u, false, 1, 0, None, now_secs(), &dest, b"nope")
            .unwrap();
        cli_tr.send_to(&pkt, srv_addr).await.unwrap();
        let mut rbuf = [0u8; 2048];
        assert!(
            tokio::time::timeout(Duration::from_millis(400), cli_tr.recv_from(&mut rbuf))
                .await
                .is_err(),
            "wrong uPSK UDP must be dropped"
        );
        // wrong iPSK
        let bad_i = config_from_value(
            &json!({
                "type":"shadowsocks","tag":"c","server":"127.0.0.1","server_port":1,"method":method,
                "password":format!("{}:{upsk}", psk_b64(0x88, kl))
            }),
            true,
        )
        .unwrap();
        let pkt2 = ss2022_udp_encode_packet(&bad_i, false, 2, 0, None, now_secs(), &dest, b"nope2")
            .unwrap();
        cli_tr.send_to(&pkt2, srv_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(400), cli_tr.recv_from(&mut rbuf))
                .await
                .is_err(),
            "wrong iPSK UDP must be dropped"
        );
        srv.abort();
        // wrong-iPSK TCP fails (unknown user already covered; wrong iPSK here)
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let inbound_cfg = json!({
            "type":"shadowsocks","tag":"in","listen":"127.0.0.1","listen_port":port,
            "method":method,"password":ipsk,"users":[{"name":"alice","password":upsk}]
        });
        let srv2 = tokio::spawn(async move {
            let _ = serve_inbound(inbound_cfg, direct_router()).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        let ob = build_outbound(&json!({
            "type":"shadowsocks","tag":"o","server":"127.0.0.1","server_port":port,"method":method,
            "password":format!("{}:{upsk}", psk_b64(0x88, kl))
        }), &Registry::default()).unwrap().unwrap();
        let mut stream = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
        let _ = stream.write_all(b"hello-wrong-ipsk").await;
        let mut got = [0u8; 16];
        assert!(
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut got))
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
        );
        srv2.abort();
    }

    #[tokio::test]
    async fn ss2022_concurrent_multiuser_tcp_udp() {
        let (method, kl) = ("2022-blake3-aes-256-gcm", 32usize);
        let ipsk = psk_b64(0x11, kl);
        let users_b64: Vec<String> = (0..4).map(|i| psk_b64(0x22 + i as u8, kl)).collect();
        let echo = spawn_tcp_echo().await;
        let port = reserve_port().await;
        let users_json: Vec<Value> = users_b64
            .iter()
            .enumerate()
            .map(|(i, u)| json!({"name":format!("user{i}"),"password":u}))
            .collect();
        let inbound_cfg = json!({
            "type":"shadowsocks","tag":"in","listen":"127.0.0.1","listen_port":port,
            "method":method,"password":ipsk,"users":users_json.clone()
        });
        let srv = tokio::spawn(async move {
            let _ = serve_inbound(inbound_cfg, direct_router()).await;
        });
        let srv_addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let client_addrs: Vec<SocketAddr> = (0..4)
            .map(|i| format!("127.0.0.1:{}", 40010 + i).parse().unwrap())
            .collect();
        let mut hub = make_hub(
            &std::iter::once(srv_addr)
                .chain(client_addrs.iter().copied())
                .collect::<Vec<_>>(),
        )
        .into_iter();
        let srv_tr = hub.next().unwrap();
        let client_trs: Vec<Arc<dyn Ss2022UdpTransport>> = hub.collect();
        let udp_srv_cfg = config_from_value(
            &json!({
                "type":"shadowsocks","tag":"in-udp","method":method,"password":ipsk,
                "users":users_json
            }),
            false,
        )
        .unwrap();
        let udp_srv = tokio::spawn(async move {
            udp_relay_2022(srv_tr, udp_srv_cfg, udp_echo_router(), "in-udp".into()).await;
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut handles = Vec::new();
        for (i, upsk) in users_b64.iter().enumerate() {
            let ob = build_outbound(&json!({
                "type":"shadowsocks","tag":format!("o{i}"),"server":"127.0.0.1","server_port":port,
                "method":method,"password":format!("{ipsk}:{upsk}")
            }), &Registry::default()).unwrap().unwrap();
            let msg = format!("user-{i}-tcp-payload");
            handles.push(tokio::spawn(async move {
                let mut s = ob.dial_tcp(&Addr::Socket(echo)).await.unwrap();
                s.write_all(msg.as_bytes()).await.unwrap();
                let mut got = vec![0u8; msg.len()];
                tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(got, msg.as_bytes());
            }));
            // UDP concurrently via memory transport (sandbox blocks
            // unconnected sendto used by real server replies)
            let ucfg = config_from_value(&json!({
                "type":"shadowsocks","tag":format!("u{i}"),"server":"127.0.0.1","server_port":40002,
                "method":method,"password":format!("{ipsk}:{upsk}")
            }), true).unwrap();
            let dest = Addr::Socket("127.0.0.1:5301".parse().unwrap());
            let umsg = format!("user-{i}-udp-payload");
            let cli_tr = client_trs[i].clone();
            handles.push(tokio::spawn(async move {
                let sess = Ss2022UdpSession {
                    cfg: ucfg,
                    transport: cli_tr,
                    server: srv_addr,
                    session_id: rand::random::<u64>(),
                    next_packet_id: AtomicU64::new(0),
                    server_replay: tokio::sync::Mutex::new(None),
                };
                sess.send(&dest, umsg.as_bytes()).await.unwrap();
                let (_f, got) = tokio::time::timeout(Duration::from_secs(5), sess.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(got, umsg.as_bytes());
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        srv.abort();
        udp_srv.abort();
    }

    #[tokio::test]
    async fn ss2022_client_replay_via_session_memory_transport() {
        let psk = psk_b64(0x22, 16);
        let cfg = config_from_value(
            &json!({
                "type":"shadowsocks","tag":"c","server":"127.0.0.1","server_port":1,
                "method":"2022-blake3-aes-128-gcm","password":psk
            }),
            true,
        )
        .unwrap();
        let (cli_tr, srv_tr, srv_addr) = make_dgram_pair();
        let sess = Arc::new(Ss2022UdpSession {
            cfg: cfg.clone(),
            transport: cli_tr,
            server: srv_addr,
            session_id: 555,
            next_packet_id: AtomicU64::new(0),
            server_replay: tokio::sync::Mutex::new(None),
        });
        let dest = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let p0 =
            ss2022_udp_encode_packet(&cfg, true, 111, 0, Some(555), now_secs(), &dest, b"first")
                .unwrap();
        srv_tr.send_to(&p0, srv_addr).await.unwrap();
        let (_a, got) = tokio::time::timeout(Duration::from_secs(2), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"first");
        // replay same packet: recv must drop it (no duplicate within timeout)
        srv_tr.send_to(&p0, srv_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(400), sess.recv())
                .await
                .is_err(),
            "replayed server packet must be dropped client-side"
        );
        // fresh packet_id returns
        // (the timed-out recv future was dropped; replay state persists in sess)
        let p1 =
            ss2022_udp_encode_packet(&cfg, true, 111, 1, Some(555), now_secs(), &dest, b"second")
                .unwrap();
        srv_tr.send_to(&p1, srv_addr).await.unwrap();
        let (_a2, got2) = tokio::time::timeout(Duration::from_secs(2), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got2, b"second");
    }

    #[tokio::test]
    async fn ss2022_session_id_collision_different_users_same_sid_ok_same_user_replay_dropped() {
        // Two different users using SAME client session_id concurrently
        // both get correct replies (server session key includes user).
        // Same user+same sid+same packet_id from a second source is
        // dropped as replay.
        let (method, kl) = ("2022-blake3-aes-128-gcm", 16usize);
        let ipsk = psk_b64(0x11, kl);
        let upsk1 = psk_b64(0x22, kl);
        let upsk2 = psk_b64(0x33, kl);
        let srv_cfg = config_from_value(
            &json!({
                "type":"shadowsocks","tag":"s","method":method,"password":ipsk,
                "users":[{"name":"a","password":upsk1},{"name":"b","password":upsk2}]
            }),
            false,
        )
        .unwrap();
        let (cli_tr, srv_tr, srv_addr) = make_dgram_pair();
        let srv = tokio::spawn(async move {
            udp_relay_2022(srv_tr, srv_cfg, udp_echo_router(), "coll-in".into()).await;
        });
        let dest = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let mk = |upsk: &str| {
            config_from_value(&json!({
            "type":"shadowsocks","tag":"c","server":"127.0.0.1","server_port":1,"method":method,
            "password":format!("{ipsk}:{upsk}")
        }), true).unwrap()
        };
        let (c1, c2) = (mk(&upsk1), mk(&upsk2));
        // same session_id 777 for both users, packet_id 0 for both: both valid (different user keys)
        for (cc, payload) in [(&c1, b"from-a".as_slice()), (&c2, b"from-b".as_slice())] {
            let pkt = ss2022_udp_encode_packet(cc, false, 777, 0, None, now_secs(), &dest, payload)
                .unwrap();
            cli_tr.send_to(&pkt, srv_addr).await.unwrap();
            let mut rbuf = [0u8; 4096];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli_tr.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            let by_user = if payload == b"from-a" { &c1 } else { &c2 };
            // reply cfg: decode with the sending user's outbound cfg (key_material = uPSK)
            let dec = ss2022_udp_decode_packet(by_user, true, &rbuf[..n]).unwrap();
            assert_eq!(dec.payload, payload.to_vec());
            assert_eq!(dec.client_session_id, Some(777));
        }
        // same user + same sid + same pid from second source dropped as replay:
        let pkt = ss2022_udp_encode_packet(&c1, false, 777, 0, None, now_secs(), &dest, b"from-a")
            .unwrap();
        cli_tr.send_to(&pkt, srv_addr).await.unwrap();
        let mut rbuf = [0u8; 4096];
        assert!(
            tokio::time::timeout(Duration::from_millis(400), cli_tr.recv_from(&mut rbuf))
                .await
                .is_err(),
            "same user+sid+pid replay must be dropped"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn ss_strict_config_type_and_range_validation() {
        let mut reg = Registry::default();
        let d = crate::outbound_basic::build(&json!({"type": "direct", "tag": "det"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("det".into());
        reg.outbounds.insert("det".into(), d);
        let psk16 = STANDARD.encode([1u8; 16]);
        let psk16_b = STANDARD.encode([2u8; 16]);

        // Outbound: wrong types (incl. default-like), wraps, detour+wrong-type server
        let bad_outbounds: Vec<(&str, Value)> = vec![
            (
                "plugin_opts",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw", "plugin": "obfs-local", "plugin_opts": false}),
            ),
            (
                "plugin_opts",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw", "plugin_opts": 123}),
            ),
            (
                "plugin",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw", "plugin": false}),
            ),
            (
                "method",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": 123, "password": "pw"}),
            ),
            (
                "password",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": 123}),
            ),
            (
                "detour",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw", "detour": false}),
            ),
            (
                "server",
                json!({"type": "shadowsocks", "tag": "ss", "detour": "det", "server": 123, "method": "aes-128-gcm", "password": "pw"}),
            ),
            (
                "server_port",
                json!({"type": "shadowsocks", "tag": "ss", "detour": "det", "server_port": 65537, "method": "aes-128-gcm", "password": "pw"}),
            ),
            (
                "server_port",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 65537, "method": "aes-128-gcm", "password": "pw"}),
            ),
            (
                "server_port",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 0, "method": "aes-128-gcm", "password": "pw"}),
            ),
            (
                "version",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw", "udp_over_tcp": {"enabled": true, "version": 257}}),
            ),
            (
                "multiplex",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw", "multiplex": []}),
            ),
            (
                "managed",
                json!({"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw", "managed": 0}),
            ),
        ];
        for (field, cfg) in bad_outbounds {
            let err = build_outbound(&cfg, &reg)
                .err()
                .unwrap_or_else(|| panic!("expected outbound error for {field}: {cfg}"));
            assert!(
                err.to_string().contains(field),
                "expected outbound error mentioning {field}, got: {err}"
            );
        }

        // Valid detour-without-server still succeeds
        assert!(build_outbound(
            &json!({"type": "shadowsocks", "tag": "ss", "detour": "det", "method": "aes-128-gcm", "password": "pw"}),
            &reg
        )
        .is_ok());

        // Inbound: users[], destinations[], listen/listen_port wrap, wrong types
        let bad_inbounds: Vec<(&str, Value)> = vec![
            (
                "destinations[0]",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": psk16, "destinations": ["not-obj"]}),
            ),
            (
                "name",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": psk16, "destinations": [{"name": 123, "server": "127.0.0.1", "server_port": 8389, "password": psk16_b}]}),
            ),
            (
                "password",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": psk16, "destinations": [{"name": "d", "server": "127.0.0.1", "server_port": 8389, "password": false}]}),
            ),
            (
                "server_port",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": psk16, "destinations": [{"name": "d", "server": "127.0.0.1", "server_port": 65537, "password": psk16_b}]}),
            ),
            (
                "users[0]",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": psk16, "users": [null]}),
            ),
            (
                "name",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": psk16, "users": [{"name": false, "password": psk16_b}]}),
            ),
            (
                "password",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": psk16, "users": [{"name": "u", "password": 123}]}),
            ),
            (
                "users[0]",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "aes-128-gcm", "password": "pw", "users": ["not-obj"]}),
            ),
            (
                "name",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "aes-128-gcm", "password": "pw", "users": [{"name": 42, "password": "p1"}]}),
            ),
            (
                "password",
                json!({"type": "shadowsocks", "tag": "ssi", "listen_port": 8388, "method": "aes-128-gcm", "password": "pw", "users": [{"name": "u", "password": false}]}),
            ),
            (
                "listen",
                json!({"type": "shadowsocks", "tag": "ssi", "listen": 123, "listen_port": 8388, "method": "aes-128-gcm", "password": "pw"}),
            ),
            (
                "listen_port",
                json!({"type": "shadowsocks", "tag": "ssi", "listen": "127.0.0.1", "listen_port": 65537, "method": "aes-128-gcm", "password": "pw"}),
            ),
            (
                "listen_port",
                json!({"type": "shadowsocks", "tag": "ssi", "listen": "127.0.0.1", "listen_port": "", "method": "aes-128-gcm", "password": "pw"}),
            ),
            (
                "network",
                json!({"type": "shadowsocks", "tag": "ssi", "listen": "127.0.0.1", "listen_port": 8388, "method": "aes-128-gcm", "password": "pw", "network": false}),
            ),
        ];
        let router = direct_router();
        for (field, cfg) in bad_inbounds {
            let err = validate_inbound(&cfg)
                .err()
                .unwrap_or_else(|| panic!("expected validate_inbound error for {field}: {cfg}"));
            assert!(
                err.to_string().contains(field),
                "validate_inbound error should mention {field}, got: {err}"
            );
            let err_srv = serve_inbound(cfg.clone(), router.clone())
                .await
                .err()
                .unwrap_or_else(|| panic!("expected serve_inbound error for {field}: {cfg}"));
            assert!(
                err_srv.to_string().contains(field),
                "serve_inbound error should mention {field}, got: {err_srv}"
            );
        }
    }
}

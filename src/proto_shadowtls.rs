//! ShadowTLS v1 / v2 / v3 inbound and outbound transport wrapper, implemented
//! from public sing-box config semantics and the ShadowTLS wire protocol.
//!
//! Implemented scope:
//! - Outbound (`type: "shadowtls"`): versions 1, 2, and 3 (default 3); `detour`
//!   chaining; TLS camouflage with `server_name`, `insecure`, `alpn`, custom CA
//!   PEM (`certificate` / `certificate_path`); TCP only (`dial_udp` returns an
//!   explicit error; destination passed to `dial_tcp` is ignored per sing-box
//!   transport-wrapper semantics).
//!   - v3 client: hand-written TLS 1.3 (RFC 8446) over X25519 with AES-128-GCM,
//!     AES-256-GCM, and ChaCha20-Poly1305; ClientHello `session_id` HMAC-SHA1
//!     authentication; full `CertificateVerify` + WebPKI/custom-CA chain + SNI
//!     verification unless `tls.insecure == true`; handles both strict-mode
//!     (`hmac_sr` XOR+tag transformed) and lossy-mode raw handshake records and
//!     post-handshake residue (e.g. `NewSessionTicket`).
//!   - v2 client: manual `rustls` TLS 1.2/1.3 handshake capturing raw server
//!     records into HMAC-SHA1, sending 8-byte switch tag, then TLS Application
//!     Data record framing.
//!   - v1 client: manual `rustls` TLS 1.2-only handshake, then raw TCP relay.
//! - Inbound (`type: "shadowtls"`): versions 1, 2, and 3 (default 3);
//!   `handshake` + SNI-based `handshake_for_server_name` (exact & `*.suffix`);
//!   multi-user `users` / single `password` (v2/v3); v3 `strict_mode`;
//!   unauthenticated probe fallback to the real handshake server; `detour`
//!   stream injection via `InjectFn`.
//!
//! Honest limits / unverified interop:
//! - Interop with upstream `sing-box` / `shadow-tls` binaries has not been
//!   verified in this build; v3 uses the XOR (`SHA256(password || server_random)`)
//!   + chained 4-byte HMAC-SHA1 framing specified for this kernel.
//! - v3 client supports TLS 1.3 + X25519 only (no TLS 1.2 fallback, no
//!   HelloRetryRequest, no PSK resumption, no post-quantum key shares).
//! - `tls.utls` is validated at config check time, though ShadowTLS uses its
//!   own handshake client rather than uTLS fingerprint mimicry; `tls.reality`
//!   and `tls.ech`
//!   return explicit unsupported errors.
//! - `strict_mode: true` is rejected on v1/v2 inbounds.
//! - Handshake phases enforce a 15-second timeout; TLS records are capped at
//!   18,432 bytes.

use crate::core::*;
use crate::route::Router;
use crate::tls_util::parse_pem;
use crate::transport::{bridged, PrefixStream};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use futures::future::BoxFuture;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde_json::Value;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::{Sha256, Sha384};
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Callback invoked by ShadowTLS inbound to hand an extracted inner stream to
/// its configured `detour` inbound.
pub type InjectFn =
    Arc<dyn Fn(Value, BoxStream, Arc<Router>) -> BoxFuture<'static, Result<()>> + Send + Sync>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TLS_RECORD_PAYLOAD: usize = 18_432;
const MAX_DATA_CHUNK: usize = 16_384;
const MAX_HANDSHAKE_MSG_LEN: usize = 256 * 1024;
const MAX_V2_SNAPSHOTS: usize = 128;

const REC_CCS: u8 = 0x14;
const REC_ALERT: u8 = 0x15;
const REC_HANDSHAKE: u8 = 0x16;
const REC_APPDATA: u8 = 0x17;

/// RFC 8446 Section 4.1.3 HelloRetryRequest special random value.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

// ============================================================================
// Cloneable HMAC-SHA1
// ============================================================================

#[derive(Clone)]
struct HmacSha1 {
    inner: Sha1,
    outer_pad: [u8; 64],
}

impl HmacSha1 {
    fn new(key: &[u8], initial_data: &[u8]) -> Self {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            let digest = Sha1::digest(key);
            k[..20].copy_from_slice(&digest);
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner_pad = [0u8; 64];
        let mut outer_pad = [0u8; 64];
        for i in 0..64 {
            inner_pad[i] = k[i] ^ 0x36;
            outer_pad[i] = k[i] ^ 0x5c;
        }
        let mut inner = Sha1::new();
        inner.update(inner_pad);
        if !initial_data.is_empty() {
            inner.update(initial_data);
        }
        Self { inner, outer_pad }
    }

    fn update(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.inner.update(data);
        }
    }

    fn finalize_cloned(&self) -> [u8; 20] {
        let inner_hash = self.inner.clone().finalize();
        let mut outer = Sha1::new();
        outer.update(self.outer_pad);
        outer.update(inner_hash);
        let out = outer.finalize();
        let mut arr = [0u8; 20];
        arr.copy_from_slice(&out);
        arr
    }

    fn tag4(&self) -> [u8; 4] {
        let full = self.finalize_cloned();
        [full[0], full[1], full[2], full[3]]
    }

    fn tag8(&self) -> [u8; 8] {
        let full = self.finalize_cloned();
        let mut out = [0u8; 8];
        out.copy_from_slice(&full[..8]);
        out
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn xor_with_key(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i & 31])
        .collect()
}

fn derive_v3_xor_key(password: &str, server_random: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(password.as_bytes());
    h.update(server_random);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn init_v3_hmacs(password: &str, server_random: &[u8; 32]) -> (HmacSha1, HmacSha1, HmacSha1) {
    let pwd = password.as_bytes();
    let hmac_sr = HmacSha1::new(pwd, server_random);
    let mut sr_c = [0u8; 33];
    sr_c[..32].copy_from_slice(server_random);
    sr_c[32] = b'C';
    let hmac_c = HmacSha1::new(pwd, &sr_c);
    let mut sr_s = [0u8; 33];
    sr_s[..32].copy_from_slice(server_random);
    sr_s[32] = b'S';
    let hmac_s = HmacSha1::new(pwd, &sr_s);
    (hmac_sr, hmac_c, hmac_s)
}

/// Try verifying a ShadowTLS v3 `tag4 || xored` payload against `state`.
/// Commits `state.update(xored)` ONLY on tag match.
fn v3_verify_and_commit(state: &mut HmacSha1, payload: &[u8]) -> bool {
    if payload.len() < 4 {
        return false;
    }
    let (tag, xored) = payload.split_at(4);
    let mut trial = state.clone();
    trial.update(xored);
    if ct_eq(&trial.tag4(), tag) {
        *state = trial;
        true
    } else {
        false
    }
}

/// Produce a ShadowTLS v3 `tag4 || xored` frame payload and advance `state`.
fn v3_seal_payload(state: &mut HmacSha1, xor_key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    let xored = xor_with_key(plain, xor_key);
    state.update(&xored);
    let tag = state.tag4();
    let mut out = Vec::with_capacity(4 + xored.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&xored);
    out
}

// ============================================================================
// TLS Record Helpers (Cancel-Safe Reader + Writer + Hello Parsers)
// ============================================================================

struct RecordReader<R> {
    r: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    fn new(r: R) -> Self {
        Self {
            r,
            buf: Vec::with_capacity(8192),
        }
    }

    fn into_parts(self) -> (Vec<u8>, R) {
        (self.buf, self.r)
    }

    /// Cancel-safe TLS record reader. Returns `Ok(None)` on clean EOF.
    async fn next_record(&mut self) -> Result<Option<(u8, [u8; 2], Vec<u8>)>> {
        loop {
            if self.buf.len() >= 5 {
                let len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
                if len > MAX_TLS_RECORD_PAYLOAD {
                    return Err(anyhow!(
                        "tls record payload length {len} exceeds cap {MAX_TLS_RECORD_PAYLOAD}"
                    ));
                }
                let total = 5 + len;
                if self.buf.len() >= total {
                    let rec_type = self.buf[0];
                    let ver = [self.buf[1], self.buf[2]];
                    let payload = self.buf[5..total].to_vec();
                    self.buf.drain(..total);
                    return Ok(Some((rec_type, ver, payload)));
                }
            }
            let mut tmp = [0u8; 8192];
            let n = self.r.read(&mut tmp).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(anyhow!(
                    "unexpected EOF mid-TLS record ({} trailing bytes)",
                    self.buf.len()
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

fn encode_record_ver(rec_type: u8, ver: [u8; 2], payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_TLS_RECORD_PAYLOAD {
        return Err(anyhow!(
            "tls record write length {} exceeds cap {MAX_TLS_RECORD_PAYLOAD}",
            payload.len()
        ));
    }
    let len = u16::try_from(payload.len())
        .map_err(|_| anyhow!("tls record length overflow: {}", payload.len()))?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(rec_type);
    out.extend_from_slice(&ver);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

async fn write_record_ver<W: AsyncWrite + Unpin>(
    w: &mut W,
    rec_type: u8,
    ver: [u8; 2],
    payload: &[u8],
) -> Result<()> {
    let raw = encode_record_ver(rec_type, ver, payload)?;
    w.write_all(&raw).await?;
    w.flush().await?;
    Ok(())
}

async fn write_record<W: AsyncWrite + Unpin>(
    w: &mut W,
    rec_type: u8,
    payload: &[u8],
) -> Result<()> {
    write_record_ver(w, rec_type, [0x03, 0x03], payload).await
}

struct ClientHelloInfo {
    sni: Option<String>,
    session_id_range: Range<usize>,
}

fn parse_client_hello(payload: &[u8]) -> Option<ClientHelloInfo> {
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let body_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let end = 4usize.checked_add(body_len)?;
    if end > payload.len() {
        return None;
    }
    let mut pos = 4usize;
    // legacy_version (2) + random (32)
    pos = pos.checked_add(34)?;
    if pos >= end {
        return None;
    }
    let sid_len = *payload.get(pos)? as usize;
    pos += 1;
    let sid_end = pos.checked_add(sid_len)?;
    if sid_end > end {
        return None;
    }
    let session_id_range = pos..sid_end;
    pos = sid_end;

    // cipher_suites
    let cs_len = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    if pos > end {
        return None;
    }

    // compression_methods
    let cm_len = *payload.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(cm_len)?;
    if pos > end {
        return None;
    }

    if pos == end {
        return Some(ClientHelloInfo {
            sni: None,
            session_id_range,
        });
    }

    // extensions
    let ext_total = u16::from_be_bytes([*payload.get(pos)?, *payload.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > end {
        return None;
    }

    let mut sni = None;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        let next_pos = pos.checked_add(ext_len)?;
        if next_pos > ext_end {
            return None;
        }
        if ext_type == 0x0000 {
            let ext_data = &payload[pos..next_pos];
            if ext_data.len() >= 2 {
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                if 2 + list_len <= ext_data.len() {
                    let mut p = 2usize;
                    let list_end = 2 + list_len;
                    while p + 3 <= list_end {
                        let name_type = ext_data[p];
                        let name_len =
                            u16::from_be_bytes([ext_data[p + 1], ext_data[p + 2]]) as usize;
                        p += 3;
                        if p + name_len > list_end {
                            break;
                        }
                        if name_type == 0x00 {
                            if let Ok(host) = std::str::from_utf8(&ext_data[p..p + name_len]) {
                                sni = Some(host.to_string());
                                break;
                            }
                        }
                        p += name_len;
                    }
                }
            }
        }
        pos = next_pos;
    }

    Some(ClientHelloInfo {
        sni,
        session_id_range,
    })
}

fn parse_server_hello_random(payload: &[u8]) -> Option<[u8; 32]> {
    if payload.len() < 38 || payload[0] != 0x02 {
        return None;
    }
    let body_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let end = 4usize.checked_add(body_len)?;
    if end > payload.len() || body_len < 34 {
        return None;
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(&payload[6..38]);
    Some(random)
}

// ============================================================================
// Config Parsing (Outbound & Inbound)
// ============================================================================

#[derive(Clone)]
struct ClientTlsCfg {
    server_name: String,
    insecure: bool,
    alpn: Vec<Vec<u8>>,
    custom_ca_ders: Vec<Vec<u8>>,
}

fn parse_alpn(cfg: &Value) -> Result<Vec<Vec<u8>>> {
    match cfg.get("alpn") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(x)) => Ok(vec![x.as_bytes().to_vec()]),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for (idx, item) in a.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    anyhow!("shadowtls tls alpn[{idx}] must be a string, got {item}")
                })?;
                out.push(s.as_bytes().to_vec());
            }
            Ok(out)
        }
        Some(other) => Err(anyhow!(
            "shadowtls tls alpn must be a string or array of strings, got {other}"
        )),
    }
}

fn load_ca_ders(cfg: &Value) -> Result<Vec<Vec<u8>>> {
    let cert_path = s_strict(cfg, "certificate_path", "shadowtls tls")?;
    let cert_inline = match cfg.get("certificate") {
        None | Some(Value::Null) => None,
        Some(Value::String(x)) => {
            if x.is_empty() {
                None
            } else {
                Some(x.clone())
            }
        }
        Some(Value::Array(a)) => {
            let mut parts = Vec::with_capacity(a.len());
            for (idx, item) in a.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    anyhow!("shadowtls tls certificate[{idx}] must be a string, got {item}")
                })?;
                parts.push(s);
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join("\n"))
            }
        }
        Some(other) => {
            return Err(anyhow!(
                "shadowtls tls certificate must be a string or array of strings, got {other}"
            ));
        }
    };
    let pem_text = if let Some(path) = cert_path.filter(|x| !x.is_empty()) {
        Some(
            std::fs::read_to_string(path)
                .map_err(|e| anyhow!("shadowtls tls.certificate_path '{path}': {e}"))?,
        )
    } else {
        cert_inline
    };
    let mut ders = Vec::new();
    if let Some(pem) = pem_text {
        for (label, der) in parse_pem(&pem) {
            if label == "CERTIFICATE" {
                ders.push(der);
            }
        }
        if ders.is_empty() {
            return Err(anyhow!(
                "shadowtls tls.certificate/certificate_path contains no CERTIFICATE PEM blocks"
            ));
        }
    }
    Ok(ders)
}

fn parse_client_tls(v: &Value, default_sni: &str) -> Result<ClientTlsCfg> {
    let tls_val = v.get("tls");
    match tls_val {
        None | Some(Value::Null) => {
            if default_sni.is_empty() {
                return Err(anyhow!("shadowtls outbound: empty server_name"));
            }
            Ok(ClientTlsCfg {
                server_name: default_sni.to_string(),
                insecure: false,
                alpn: Vec::new(),
                custom_ca_ders: Vec::new(),
            })
        }
        Some(tls) => {
            if !tls.is_object() {
                return Err(anyhow!(
                    "shadowtls outbound: tls must be an object, got {tls}"
                ));
            }
            b_strict(tls, "enabled", "shadowtls tls")?;
            if matches!(tls.get("enabled"), Some(Value::Bool(false))) {
                return Err(anyhow!(
                    "shadowtls outbound: tls.enabled=false unsupported (shadowtls requires TLS camouflage)"
                ));
            }
            if let Some(r) = tls.get("reality").filter(|x| !x.is_null()) {
                if b_strict(r, "enabled", "shadowtls tls.reality")? {
                    return Err(anyhow!(
                        "shadowtls outbound: tls.reality unsupported in shadowtls"
                    ));
                }
            }
            if let Some(e) = tls.get("ech").filter(|x| !x.is_null()) {
                if b_strict(e, "enabled", "shadowtls tls.ech")? {
                    return Err(anyhow!(
                        "shadowtls outbound: tls.ech unsupported in this kernel"
                    ));
                }
            }
            crate::tls_util::validate_utls(tls)?;
            let server_name = s_strict(tls, "server_name", "shadowtls tls")?
                .filter(|x| !x.is_empty())
                .unwrap_or(default_sni)
                .to_string();
            if server_name.is_empty() {
                return Err(anyhow!(
                    "shadowtls outbound: tls.server_name missing and server host empty"
                ));
            }
            check_server_name(&server_name, "shadowtls outbound tls.server_name")?;
            let insecure = b_strict(tls, "insecure", "shadowtls tls")?;
            let alpn = parse_alpn(tls)?;
            let custom_ca_ders = load_ca_ders(tls)?;
            Ok(ClientTlsCfg {
                server_name,
                insecure,
                alpn,
                custom_ca_ders,
            })
        }
    }
}

#[derive(Clone)]
struct ShadowTlsOutbound {
    tag: String,
    server: Addr,
    version: u8,
    password: String,
    tls: ClientTlsCfg,
    detour: Option<OutboundRef>,
}

struct ParsedOutboundCfg {
    tag: String,
    server: Addr,
    version: u8,
    password: String,
    tls: ClientTlsCfg,
    detour_tag: Option<String>,
}

fn parse_outbound_cfg(v: &Value) -> Result<ParsedOutboundCfg> {
    let tag = s_strict(v, "tag", "shadowtls outbound")?
        .unwrap_or("")
        .to_string();
    let server = server_addr(v).map_err(|e| anyhow!("shadowtls outbound '{tag}': {e}"))?;
    if server.port() == 0 {
        return Err(anyhow!(
            "shadowtls outbound '{tag}': server_port must be in 1..=65535, got 0"
        ));
    }
    let version = u_strict_range(v, "version", "shadowtls outbound", 1, 3)?.unwrap_or(3);
    let password = s_strict(v, "password", "shadowtls outbound")?
        .unwrap_or("")
        .to_string();
    if version >= 2 && password.is_empty() {
        return Err(anyhow!(
            "shadowtls outbound '{tag}': password is required for version {version}"
        ));
    }
    let tls = parse_client_tls(v, &server.host())?;
    let detour_tag = s_strict(v, "detour", "shadowtls outbound")?
        .filter(|x| !x.is_empty())
        .map(str::to_string);
    Ok(ParsedOutboundCfg {
        tag,
        server,
        version: version as u8,
        password,
        tls,
        detour_tag,
    })
}

/// `validate_config` entry point (outbound): shares `parse_outbound_cfg`
/// with `build_outbound` so required `server`/`server_port`/`password`,
/// `tls.enabled=false` rejection, `tls.reality` rejection, and
/// `tls.certificate`/`certificate_path` PEM checks cannot drift.
pub(crate) fn validate_outbound_semantics(v: &Value) -> Result<()> {
    parse_outbound_cfg(v).map(|_| ())
}

/// Build a ShadowTLS outbound (`type == "shadowtls"`). Returns `Ok(None)` for
/// other outbound types.
pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "shadowtls" {
        return Ok(None);
    }
    let parsed = parse_outbound_cfg(v)?;
    crate::validate::validate_outbound_schema_for_kind("shadowtls", v, "shadowtls outbound")?;
    let detour = match parsed.detour_tag.as_deref() {
        Some(d) => Some(reg.get(d)?),
        None => None,
    };
    Ok(Some(Arc::new(ShadowTlsOutbound {
        tag: parsed.tag,
        server: parsed.server,
        version: parsed.version,
        password: parsed.password,
        tls: parsed.tls,
        detour,
    })))
}

#[async_trait]
impl Outbound for ShadowTlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "shadowtls"
    }
    async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
        let base_stream: BoxStream = match &self.detour {
            Some(ob) => ob.dial_tcp(&self.server).await?,
            None => {
                let sa = self.server.resolve().await?;
                Box::pin(connect_tcp(sa).await?)
            }
        };
        match self.version {
            3 => v3_client_handshake(base_stream, &self.password, &self.tls).await,
            2 => v2_client_handshake(base_stream, &self.password, &self.tls).await,
            1 => v1_client_handshake(base_stream, &self.tls).await,
            v => Err(anyhow!("unsupported shadowtls version {v}")),
        }
    }
}

#[derive(Clone)]
struct ShadowTlsInboundCfg {
    tag: String,
    listen: IpAddr,
    listen_port: u16,
    version: u8,
    passwords: Vec<String>,
    handshake: Addr,
    handshake_for_sni: HashMap<String, Addr>,
    strict_mode: bool,
    detour: String,
}

impl ShadowTlsInboundCfg {
    fn pick_handshake(&self, sni: Option<&str>) -> &Addr {
        let Some(host) = sni.filter(|x| !x.is_empty()) else {
            return &self.handshake;
        };
        let lower = host.to_ascii_lowercase();
        if let Some(addr) = self.handshake_for_sni.get(&lower) {
            return addr;
        }
        // Longest matching `*.suffix` wildcard
        let mut best: Option<(usize, &Addr)> = None;
        for (pat, addr) in &self.handshake_for_sni {
            if let Some(suffix) = pat.strip_prefix("*.") {
                if !suffix.is_empty()
                    && lower.len() > suffix.len() + 1
                    && lower.ends_with(suffix)
                    && lower.as_bytes()[lower.len() - suffix.len() - 1] == b'.'
                    && best.map(|(l, _)| suffix.len() > l).unwrap_or(true)
                {
                    best = Some((suffix.len(), addr));
                }
            }
        }
        best.map(|(_, a)| a).unwrap_or(&self.handshake)
    }
}

fn parse_inbound_cfg(v: &Value) -> Result<ShadowTlsInboundCfg> {
    if !v.is_object() {
        return Err(anyhow!("shadowtls inbound must be an object, got {v}"));
    }
    if kind_of(v) != "shadowtls" {
        return Err(anyhow!(
            "shadowtls inbound: expected type 'shadowtls', got '{}'",
            kind_of(v)
        ));
    }
    let tag = s_strict(v, "tag", "shadowtls inbound")?
        .unwrap_or("")
        .to_string();
    let listen = parse_listen_ip(v, "shadowtls inbound", "0.0.0.0")?;
    let listen_port = u16_strict(v, "listen_port", "shadowtls inbound")?
        .ok_or_else(|| anyhow!("shadowtls inbound '{tag}': missing listen_port"))?;

    let version = u_strict_range(v, "version", "shadowtls inbound", 1, 3)?.unwrap_or(3);

    let strict_mode = b_strict(v, "strict_mode", "shadowtls inbound")?;
    if strict_mode && version != 3 {
        return Err(anyhow!(
            "shadowtls inbound '{tag}': strict_mode is only supported for version 3 (got version {version})"
        ));
    }

    let detour = s_strict(v, "detour", "shadowtls inbound")?
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("shadowtls inbound '{tag}': missing detour"))?
        .to_string();

    let hs_val = match v.get("handshake") {
        None | Some(Value::Null) => {
            return Err(anyhow!(
                "shadowtls inbound '{tag}': missing handshake object"
            ));
        }
        Some(o) if o.is_object() => o,
        Some(other) => {
            return Err(anyhow!(
                "shadowtls inbound '{tag}': handshake must be an object, got {other}"
            ));
        }
    };
    let handshake =
        server_addr(hs_val).map_err(|e| anyhow!("shadowtls inbound '{tag}': handshake {e}"))?;
    if handshake.port() == 0 {
        return Err(anyhow!(
            "shadowtls inbound '{tag}': handshake server_port must be in 1..=65535, got 0"
        ));
    }

    let mut handshake_for_sni = HashMap::new();
    if let Some(map) = v.get("handshake_for_server_name").filter(|x| !x.is_null()) {
        let obj = map.as_object().ok_or_else(|| {
            anyhow!(
                "shadowtls inbound '{tag}': handshake_for_server_name must be an object, got {map}"
            )
        })?;
        for (k, hs) in obj {
            check_sni_map_key(k, "shadowtls inbound handshake_for_server_name")?;
            if !hs.is_object() {
                return Err(anyhow!(
                    "shadowtls inbound '{tag}': handshake_for_server_name['{k}'] must be an object, got {hs}"
                ));
            }
            let addr = server_addr(hs).map_err(|e| {
                anyhow!("shadowtls inbound '{tag}': handshake_for_server_name['{k}'] {e}")
            })?;
            if addr.port() == 0 {
                return Err(anyhow!(
                    "shadowtls inbound '{tag}': handshake_for_server_name['{k}'] server_port must be in 1..=65535, got 0"
                ));
            }
            handshake_for_sni.insert(k.to_ascii_lowercase(), addr);
        }
    }

    let mut passwords = Vec::new();
    if let Some(pwd) = s_strict(v, "password", "shadowtls inbound")?.filter(|x| !x.is_empty()) {
        passwords.push(pwd.to_string());
    }
    for (idx, u_val) in arr_strict(v, "users", "shadowtls inbound")?
        .into_iter()
        .enumerate()
    {
        if !u_val.is_object() {
            return Err(anyhow!(
                "shadowtls inbound users[{idx}] must be an object, got {u_val}"
            ));
        }
        let user_ctx = format!("shadowtls inbound users[{idx}]");
        let _ = s_strict(u_val, "name", &user_ctx)?;
        if let Some(pwd) = s_strict(u_val, "password", &user_ctx)?.filter(|x| !x.is_empty()) {
            if !passwords.iter().any(|p| p == pwd) {
                passwords.push(pwd.to_string());
            }
        }
    }
    if version >= 2 && passwords.is_empty() {
        return Err(anyhow!(
            "shadowtls inbound '{tag}': password or users required for version {version}"
        ));
    }

    Ok(ShadowTlsInboundCfg {
        tag,
        listen,
        listen_port,
        version: version as u8,
        passwords,
        handshake,
        handshake_for_sni,
        strict_mode,
        detour,
    })
}

/// `validate_config` entry point (inbound): shares `parse_inbound_cfg`
/// with `validate_inbound` and `serve_inbound`.
pub(crate) fn validate_inbound_semantics(v: &Value) -> Result<()> {
    let _ = parse_inbound_cfg(v)?;
    Ok(())
}

/// Validate a ShadowTLS inbound configuration.
pub fn validate_inbound(v: &Value) -> Result<()> {
    let _ = parse_inbound_cfg(v)?;
    crate::validate::validate_inbound_schema_for_kind("shadowtls", v, "shadowtls inbound")?;
    Ok(())
}

/// Serve a ShadowTLS inbound listener, accepting connections and injecting
/// authenticated streams into its configured `detour` inbound.
pub async fn serve_inbound(
    v: Value,
    router: Arc<Router>,
    inbounds_by_tag: Arc<HashMap<String, Value>>,
    inject: InjectFn,
) -> Result<()> {
    serve_inbound_with_deadline(v, router, inbounds_by_tag, inject, None).await
}

async fn serve_inbound_with_deadline(
    v: Value,
    router: Arc<Router>,
    inbounds_by_tag: Arc<HashMap<String, Value>>,
    inject: InjectFn,
    pending_deadline: Option<Duration>,
) -> Result<()> {
    let cfg = Arc::new(parse_inbound_cfg(&v)?);
    crate::validate::validate_inbound_schema_for_kind("shadowtls", &v, "shadowtls inbound")?;
    let inner_cfg = inbounds_by_tag.get(&cfg.detour).cloned().ok_or_else(|| {
        anyhow!(
            "shadowtls inbound '{}': detour inbound '{}' not found",
            cfg.tag,
            cfg.detour
        )
    })?;
    let bind_addr = SocketAddr::new(cfg.listen, cfg.listen_port);
    let listener = TcpListener::bind(&bind_addr)
        .await
        .map_err(|e| anyhow!("shadowtls inbound '{}': bind {bind_addr}: {e}", cfg.tag))?;

    loop {
        let (stream, _peer) = listener.accept().await?;
        let Some(pending) = crate::relay::try_acquire_pending() else {
            drop(stream);
            continue;
        };
        let cfg = cfg.clone();
        let router = router.clone();
        let inner_cfg = inner_cfg.clone();
        let inject = inject.clone();
        let handler = async move {
            let res = match cfg.version {
                3 => serve_v3_conn(stream, cfg, inner_cfg, router, inject).await,
                2 => serve_v2_conn(stream, cfg, inner_cfg, router, inject).await,
                1 => serve_v1_conn(stream, cfg, inner_cfg, router, inject).await,
                ver => Err(anyhow!("unsupported shadowtls version {ver}")),
            };
            if let Err(e) = res {
                tracing::debug!("shadowtls inbound conn error: {e:#}");
            }
        };
        match pending_deadline {
            Some(d) => {
                tokio::spawn(crate::relay::with_pending_deadline(pending, handler, d));
            }
            None => {
                tokio::spawn(crate::relay::with_pending(pending, handler));
            }
        }
    }
}

// ============================================================================
// TLS 1.3 Primitives for ShadowTLS v3 Client (RFC 8446)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        if self.is_sha384() {
            let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
            prk.to_vec()
        } else {
            let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
            prk.to_vec()
        }
    }

    fn hkdf_expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>> {
        let full_label_len = 6 + label.len();
        if full_label_len > 255 || context.len() > 255 || len > u16::MAX as usize {
            return Err(anyhow!("tls13 hkdf label/context length overflow"));
        }
        let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_label_len as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);

        let mut out = vec![0u8; len];
        if self.is_sha384() {
            let hk = Hkdf::<Sha384>::from_prk(secret)
                .map_err(|_| anyhow!("tls13 hkdf-sha384 invalid prk"))?;
            hk.expand(&info, &mut out)
                .map_err(|_| anyhow!("tls13 hkdf-sha384 expand failed"))?;
        } else {
            let hk = Hkdf::<Sha256>::from_prk(secret)
                .map_err(|_| anyhow!("tls13 hkdf-sha256 invalid prk"))?;
            hk.expand(&info, &mut out)
                .map_err(|_| anyhow!("tls13 hkdf-sha256 expand failed"))?;
        }
        Ok(out)
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.hash_len())
    }

    fn hmac_verify_data(self, key: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
        if self.is_sha384() {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
                .map_err(|_| anyhow!("hmac-sha384 key error"))?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        } else {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                .map_err(|_| anyhow!("hmac-sha256 key error"))?;
            mac.update(transcript_hash);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

enum TranscriptHash {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl TranscriptHash {
    fn new(cipher: Tls13Cipher) -> Self {
        if cipher.is_sha384() {
            Self::Sha384(Sha384::new())
        } else {
            Self::Sha256(Sha256::new())
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => sha2::Digest::update(h, data),
            Self::Sha384(h) => sha2::Digest::update(h, data),
        }
    }

    fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => sha2::Digest::finalize(h.clone()).to_vec(),
            Self::Sha384(h) => sha2::Digest::finalize(h.clone()).to_vec(),
        }
    }

    fn empty_hash(cipher: Tls13Cipher) -> Vec<u8> {
        if cipher.is_sha384() {
            <Sha384 as sha2::Digest>::digest([]).to_vec()
        } else {
            <Sha256 as sha2::Digest>::digest([]).to_vec()
        }
    }
}

struct TrafficKeys {
    cipher: Tls13Cipher,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_secret(cipher: Tls13Cipher, secret: &[u8]) -> Result<Self> {
        let key = cipher.hkdf_expand_label(secret, b"key", &[], cipher.key_len())?;
        let iv_vec = cipher.hkdf_expand_label(secret, b"iv", &[], 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Ok(Self {
            cipher,
            key,
            iv,
            seq: 0,
        })
    }

    fn make_nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        nonce
    }

    fn decrypt_record(&mut self, ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        if ciphertext.len() < 17 || ciphertext.len() > MAX_TLS_RECORD_PAYLOAD {
            return Err(anyhow!(
                "tls13 ciphertext invalid length {}",
                ciphertext.len()
            ));
        }
        let nonce = self.make_nonce();
        let len_be = (ciphertext.len() as u16).to_be_bytes();
        let aad = [REC_APPDATA, 0x03, 0x03, len_be[0], len_be[1]];
        let payload = Payload {
            msg: ciphertext,
            aad: &aad,
        };
        let plain = match self.cipher {
            Tls13Cipher::Aes128GcmSha256 => {
                let aead = aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                    .map_err(|e| anyhow!("aes128 key: {e}"))?;
                aead.decrypt(aes_gcm::Nonce::from_slice(&nonce), payload)
                    .map_err(|_| anyhow!("tls13 aes-128-gcm decrypt failed"))?
            }
            Tls13Cipher::Aes256GcmSha384 => {
                let aead = aes_gcm::Aes256Gcm::new_from_slice(&self.key)
                    .map_err(|e| anyhow!("aes256 key: {e}"))?;
                aead.decrypt(aes_gcm::Nonce::from_slice(&nonce), payload)
                    .map_err(|_| anyhow!("tls13 aes-256-gcm decrypt failed"))?
            }
            Tls13Cipher::ChaCha20Poly1305Sha256 => {
                let aead = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|e| anyhow!("chacha key: {e}"))?;
                aead.decrypt(chacha20poly1305::Nonce::from_slice(&nonce), payload)
                    .map_err(|_| anyhow!("tls13 chacha20-poly1305 decrypt failed"))?
            }
        };
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("tls13 sequence number overflow"))?;

        // Strip trailing zero padding per RFC 8446 Section 5.4
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(anyhow!("tls13 inner plaintext missing content type"));
        }
        let inner_type = plain[end - 1];
        Ok((inner_type, plain[..end - 1].to_vec()))
    }

    fn encrypt_record(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(inner_type);
        let out_len = inner.len() + 16;
        let len_be = u16::try_from(out_len)
            .map_err(|_| anyhow!("tls13 encrypt record too large"))?
            .to_be_bytes();
        let aad = [REC_APPDATA, 0x03, 0x03, len_be[0], len_be[1]];
        let nonce = self.make_nonce();
        let payload = Payload {
            msg: &inner,
            aad: &aad,
        };
        let ct = match self.cipher {
            Tls13Cipher::Aes128GcmSha256 => {
                let aead = aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                    .map_err(|e| anyhow!("aes128 key: {e}"))?;
                aead.encrypt(aes_gcm::Nonce::from_slice(&nonce), payload)
                    .map_err(|_| anyhow!("tls13 aes-128-gcm encrypt failed"))?
            }
            Tls13Cipher::Aes256GcmSha384 => {
                let aead = aes_gcm::Aes256Gcm::new_from_slice(&self.key)
                    .map_err(|e| anyhow!("aes256 key: {e}"))?;
                aead.encrypt(aes_gcm::Nonce::from_slice(&nonce), payload)
                    .map_err(|_| anyhow!("tls13 aes-256-gcm encrypt failed"))?
            }
            Tls13Cipher::ChaCha20Poly1305Sha256 => {
                let aead = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|e| anyhow!("chacha key: {e}"))?;
                aead.encrypt(chacha20poly1305::Nonce::from_slice(&nonce), payload)
                    .map_err(|_| anyhow!("tls13 chacha20-poly1305 encrypt failed"))?
            }
        };
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("tls13 sequence number overflow"))?;
        Ok(ct)
    }
}

fn build_v3_client_hello(
    password: &str,
    tls: &ClientTlsCfg,
    x25519_pub: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let mut session_id = [0u8; 32];
    rng.fill_bytes(&mut session_id[..28]);
    // Last 4 bytes remain zero for HMAC computation.

    let mut exts = Vec::with_capacity(256);

    // 1. server_name (0x0000), unless server_name is an IP address
    if !tls.server_name.is_empty() && tls.server_name.parse::<IpAddr>().is_err() {
        let name = tls.server_name.as_bytes();
        let name_len =
            u16::try_from(name.len()).map_err(|_| anyhow!("shadowtls v3: server_name too long"))?;
        let list_len = name_len + 3;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&name_len.to_be_bytes());
        exts.extend_from_slice(name);
    }

    // 2. supported_versions (0x002b): [0x0304]
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 3. supported_groups (0x000a): [x25519 = 0x001d]
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);

    // 4. signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let sig_list_len = (sig_algs.len() * 2) as u16;
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&(sig_list_len + 2).to_be_bytes());
    exts.extend_from_slice(&sig_list_len.to_be_bytes());
    for alg in sig_algs {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    // 5. key_share (0x0033): x25519 (0x001d) + 32-byte public key
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes()); // ext len = 2 + 2 + 2 + 32
    exts.extend_from_slice(&36u16.to_be_bytes()); // client_shares len
    exts.extend_from_slice(&0x001du16.to_be_bytes()); // x25519
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(x25519_pub);

    // 6. psk_key_exchange_modes (0x002d): [psk_dhe_ke = 1]
    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    // 7. ALPN (0x0010), if configured
    if !tls.alpn.is_empty() {
        let mut proto_list = Vec::new();
        for p in &tls.alpn {
            if p.is_empty() || p.len() > 255 {
                return Err(anyhow!("shadowtls v3: invalid ALPN protocol entry"));
            }
            proto_list.push(p.len() as u8);
            proto_list.extend_from_slice(p);
        }
        let list_len = u16::try_from(proto_list.len())
            .map_err(|_| anyhow!("shadowtls v3: ALPN list too long"))?;
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(list_len + 2).to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.extend_from_slice(&proto_list);
    }

    let mut body = Vec::with_capacity(96 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&random);
    body.push(32); // session_id len
    let sid_tag_offset = 4 + body.len() + 28;
    body.extend_from_slice(&session_id);
    // cipher_suites: 0x1301, 0x1302, 0x1303
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    // legacy_compression_methods: [0]
    body.extend_from_slice(&[0x01, 0x00]);
    let exts_len = u16::try_from(exts.len())
        .map_err(|_| anyhow!("shadowtls v3: ClientHello extensions too large"))?;
    body.extend_from_slice(&exts_len.to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(0x01); // ClientHello
    msg.push(((body_len >> 16) & 0xff) as u8);
    msg.push(((body_len >> 8) & 0xff) as u8);
    msg.push((body_len & 0xff) as u8);
    msg.extend_from_slice(&body);

    // Stamp last 4 bytes of session_id with HMAC-SHA1(password, handshake_msg_with_zeros)
    let tag = HmacSha1::new(password.as_bytes(), &msg).tag4();
    msg[sid_tag_offset..sid_tag_offset + 4].copy_from_slice(&tag);
    Ok(msg)
}

struct ParsedServerHello {
    msg_bytes: Vec<u8>,
    server_random: [u8; 32],
    cipher: Tls13Cipher,
    server_x25519_pub: [u8; 32],
}

fn parse_tls13_server_hello(payload: &[u8]) -> Result<ParsedServerHello> {
    if payload.len() < 4 || payload[0] != 0x02 {
        return Err(anyhow!(
            "shadowtls v3: expected ServerHello handshake message"
        ));
    }
    let body_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let end = 4usize
        .checked_add(body_len)
        .ok_or_else(|| anyhow!("shadowtls v3: ServerHello length overflow"))?;
    if end > payload.len() || body_len < 38 {
        return Err(anyhow!("shadowtls v3: truncated ServerHello"));
    }

    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&payload[6..38]);
    if server_random == HRR_RANDOM {
        return Err(anyhow!(
            "shadowtls v3: server sent HelloRetryRequest (unsupported)"
        ));
    }

    let mut pos = 38usize;
    let sid_len = *payload
        .get(pos)
        .ok_or_else(|| anyhow!("shadowtls v3: truncated ServerHello session_id"))?
        as usize;
    pos += 1;
    pos = pos
        .checked_add(sid_len)
        .filter(|&p| p + 3 <= end)
        .ok_or_else(|| anyhow!("shadowtls v3: ServerHello session_id out of bounds"))?;

    let cipher_id = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    pos += 2;
    let compression = payload[pos];
    pos += 1;
    if compression != 0 {
        return Err(anyhow!(
            "shadowtls v3: non-zero ServerHello compression method {compression}"
        ));
    }

    let mut supported_version: Option<u16> = None;
    let mut server_x25519_pub: Option<[u8; 32]> = None;

    if pos + 2 <= end {
        let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos
            .checked_add(ext_total)
            .filter(|&e| e <= end)
            .ok_or_else(|| anyhow!("shadowtls v3: ServerHello extensions out of bounds"))?;
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
            let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
            pos += 4;
            let next_pos = pos
                .checked_add(ext_len)
                .filter(|&p| p <= ext_end)
                .ok_or_else(|| anyhow!("shadowtls v3: ServerHello extension truncated"))?;
            let data = &payload[pos..next_pos];
            match ext_type {
                0x002b => {
                    if data.len() == 2 {
                        supported_version = Some(u16::from_be_bytes([data[0], data[1]]));
                    }
                }
                0x0033 if data.len() == 36 => {
                    let group = u16::from_be_bytes([data[0], data[1]]);
                    let klen = u16::from_be_bytes([data[2], data[3]]) as usize;
                    if group == 0x001d && klen == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&data[4..36]);
                        server_x25519_pub = Some(pk);
                    }
                }
                _ => {}
            }
            pos = next_pos;
        }
    }

    if supported_version != Some(0x0304) {
        return Err(anyhow!(
            "shadowtls v3 client requires TLS 1.3 handshake server"
        ));
    }
    let cipher = Tls13Cipher::from_u16(cipher_id)
        .ok_or_else(|| anyhow!("shadowtls v3: unsupported cipher suite 0x{cipher_id:04x}"))?;
    let server_x25519_pub = server_x25519_pub
        .ok_or_else(|| anyhow!("shadowtls v3: ServerHello missing x25519 key_share"))?;

    Ok(ParsedServerHello {
        msg_bytes: payload[..end].to_vec(),
        server_random,
        cipher,
        server_x25519_pub,
    })
}

fn parse_tls13_certificate(body: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    if body.is_empty() {
        return Err(anyhow!("shadowtls v3: empty Certificate message"));
    }
    let ctx_len = body[0] as usize;
    let mut pos = 1usize
        .checked_add(ctx_len)
        .filter(|&p| p + 3 <= body.len())
        .ok_or_else(|| anyhow!("shadowtls v3: truncated Certificate context"))?;
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
    pos += 3;
    let list_end = pos
        .checked_add(list_len)
        .filter(|&e| e <= body.len())
        .ok_or_else(|| anyhow!("shadowtls v3: Certificate list out of bounds"))?;
    let mut certs = Vec::new();
    while pos < list_end {
        if pos + 3 > list_end {
            return Err(anyhow!("shadowtls v3: truncated Certificate entry length"));
        }
        let cert_len = ((body[pos] as usize) << 16)
            | ((body[pos + 1] as usize) << 8)
            | (body[pos + 2] as usize);
        pos += 3;
        let cert_end = pos
            .checked_add(cert_len)
            .filter(|&e| e + 2 <= list_end)
            .ok_or_else(|| anyhow!("shadowtls v3: truncated Certificate entry"))?;
        certs.push(CertificateDer::from(body[pos..cert_end].to_vec()));
        pos = cert_end;
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos = pos
            .checked_add(2)
            .and_then(|p| p.checked_add(ext_len))
            .filter(|&e| e <= list_end)
            .ok_or_else(|| anyhow!("shadowtls v3: truncated Certificate entry extensions"))?;
    }
    Ok(certs)
}

fn verify_v3_cert_and_sig(
    certs: &[CertificateDer<'static>],
    tls: &ClientTlsCfg,
    sig_scheme_u16: u16,
    sig: &[u8],
    transcript_hash_before_cv: &[u8],
) -> Result<()> {
    if certs.is_empty() {
        return Err(anyhow!("shadowtls v3: server sent empty certificate chain"));
    }
    let provider = crate::tls_util::ring_provider();
    let algs = &provider.signature_verification_algorithms;
    let ee = webpki::EndEntityCert::try_from(&certs[0])
        .map_err(|e| anyhow!("shadowtls v3: invalid server leaf cert: {e:?}"))?;

    // 1. Verify CertificateVerify signature
    let mut signed_content = Vec::with_capacity(64 + 33 + 1 + transcript_hash_before_cv.len());
    signed_content.extend_from_slice(&[0x20u8; 64]);
    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed_content.push(0x00);
    signed_content.extend_from_slice(transcript_hash_before_cv);

    let scheme = SignatureScheme::from(sig_scheme_u16);
    let alg = algs
        .mapping
        .iter()
        .find(|(s, _)| *s == scheme)
        .and_then(|(_, list)| list.first().copied())
        .ok_or_else(|| {
            anyhow!(
                "shadowtls v3: unsupported CertificateVerify signature scheme 0x{sig_scheme_u16:04x}"
            )
        })?;
    ee.verify_signature(alg, &signed_content, sig)
        .map_err(|e| anyhow!("shadowtls v3: CertificateVerify signature invalid: {e:?}"))?;

    // 2. Verify certificate chain against webpki-roots + custom CA PEM anchors
    let mut anchors: Vec<TrustAnchor<'static>> = webpki_roots::TLS_SERVER_ROOTS.to_vec();
    for ca_der in &tls.custom_ca_ders {
        let cert_der = CertificateDer::from(ca_der.as_slice());
        let anchor = webpki::anchor_from_trusted_cert(&cert_der)
            .map_err(|e| anyhow!("shadowtls v3: invalid custom CA cert: {e:?}"))?
            .to_owned();
        anchors.push(anchor);
    }
    let now = UnixTime::since_unix_epoch(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    );
    ee.verify_for_usage(
        algs.all,
        &anchors,
        &certs[1..],
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| anyhow!("shadowtls v3: cert chain verification failed: {e:?}"))?;

    // 3. Verify subject name
    let server_name = ServerName::try_from(tls.server_name.clone())
        .map_err(|_| anyhow!("shadowtls v3: invalid server_name '{}'", tls.server_name))?;
    ee.verify_is_valid_for_subject_name(&server_name)
        .map_err(|e| {
            anyhow!(
                "shadowtls v3: cert hostname mismatch for '{}': {e:?}",
                tls.server_name
            )
        })?;

    Ok(())
}

// ============================================================================
// ShadowTLS v3 Client
// ============================================================================

async fn v3_client_handshake(
    stream: BoxStream,
    password: &str,
    tls: &ClientTlsCfg,
) -> Result<BoxStream> {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = RecordReader::new(rd);

    let (xor_key, mut hmac_sr, mut hmac_c, mut hmac_s, mut s_app_keys) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        async {
            // 1. Ephemeral X25519 key pair + ClientHello
            let mut sk_bytes = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut sk_bytes);
            let client_secret = x25519_dalek::StaticSecret::from(sk_bytes);
            let client_pub = x25519_dalek::PublicKey::from(&client_secret).to_bytes();

            let ch_msg = build_v3_client_hello(password, tls, &client_pub)?;
            write_record_ver(&mut wr, REC_HANDSHAKE, [0x03, 0x01], &ch_msg).await?;

            // 2. Read ServerHello
            let sh = loop {
                let Some((rec_type, _ver, payload)) = reader.next_record().await? else {
                    return Err(anyhow!("shadowtls v3: EOF waiting for ServerHello"));
                };
                match rec_type {
                    REC_HANDSHAKE => break parse_tls13_server_hello(&payload)?,
                    REC_ALERT => {
                        return Err(anyhow!(
                            "shadowtls v3: TLS alert waiting for ServerHello: {:02x?}",
                            payload
                        ));
                    }
                    REC_CCS => continue,
                    other => {
                        return Err(anyhow!(
                            "shadowtls v3: unexpected record type 0x{other:02x} waiting for ServerHello"
                        ));
                    }
                }
            };

            let cipher = sh.cipher;
            let shared = client_secret
                .diffie_hellman(&x25519_dalek::PublicKey::from(sh.server_x25519_pub));
            if !shared.was_contributory() {
                return Err(anyhow!("shadowtls v3: non-contributory x25519 key share"));
            }

            // 3. Init ShadowTLS v3 crypto + TLS 1.3 handshake key schedule
            let xor_key = derive_v3_xor_key(password, &sh.server_random);
            let (mut hmac_sr, mut hmac_c, hmac_s) = init_v3_hmacs(password, &sh.server_random);

            let mut transcript = TranscriptHash::new(cipher);
            transcript.update(&ch_msg);
            transcript.update(&sh.msg_bytes);

            let hash_len = cipher.hash_len();
            let zeros = vec![0u8; hash_len];
            let empty_hash = TranscriptHash::empty_hash(cipher);

            let early_secret = cipher.hkdf_extract(&zeros, &zeros);
            let derived_early = cipher.derive_secret(&early_secret, b"derived", &empty_hash)?;
            let handshake_secret = cipher.hkdf_extract(&derived_early, shared.as_bytes());

            let th_ch_sh = transcript.current_hash();
            let c_hs_traffic =
                cipher.derive_secret(&handshake_secret, b"c hs traffic", &th_ch_sh)?;
            let s_hs_traffic =
                cipher.derive_secret(&handshake_secret, b"s hs traffic", &th_ch_sh)?;

            let mut s_hs_keys = TrafficKeys::from_secret(cipher, &s_hs_traffic)?;
            let mut c_hs_keys = TrafficKeys::from_secret(cipher, &c_hs_traffic)?;

            // 4. Process server encrypted handshake flight
            let mut hs_buf: Vec<u8> = Vec::new();
            let mut server_certs: Vec<CertificateDer<'static>> = Vec::new();
            let mut cert_verify_seen = false;
            let mut cert_requested = false;
            let mut server_finished_verified = false;

            while !server_finished_verified {
                let Some((rec_type, _ver, payload)) = reader.next_record().await? else {
                    return Err(anyhow!("shadowtls v3: EOF during server handshake flight"));
                };
                match rec_type {
                    REC_CCS => continue,
                    REC_ALERT => {
                        return Err(anyhow!(
                            "shadowtls v3: plaintext alert during handshake: {:02x?}",
                            payload
                        ));
                    }
                    REC_APPDATA => {
                        // Try (a) strict-transformed residue on clone; on tag mismatch try (b) raw TLS 1.3
                        let (inner_type, inner_plain) = if payload.len() >= 4 {
                            let mut trial = hmac_sr.clone();
                            trial.update(&payload[4..]);
                            if ct_eq(&trial.tag4(), &payload[..4]) {
                                let raw_tls = xor_with_key(&payload[4..], &xor_key);
                                let dec = s_hs_keys.decrypt_record(&raw_tls).map_err(|e| {
                                    anyhow!(
                                        "shadowtls v3: strict handshake record decrypt failed (possible hijack): {e}"
                                    )
                                })?;
                                hmac_sr = trial;
                                dec
                            } else {
                                s_hs_keys.decrypt_record(&payload).map_err(|e| {
                                    anyhow!(
                                        "shadowtls v3: handshake record decrypt failed (possible hijack or wrong password): {e}"
                                    )
                                })?
                            }
                        } else {
                            return Err(anyhow!(
                                "shadowtls v3: short AppData record ({}B) during handshake",
                                payload.len()
                            ));
                        };

                        match inner_type {
                            REC_HANDSHAKE => {
                                if hs_buf.len() + inner_plain.len() > MAX_HANDSHAKE_MSG_LEN * 2 {
                                    return Err(anyhow!(
                                        "shadowtls v3: handshake buffer exceeded cap"
                                    ));
                                }
                                hs_buf.extend_from_slice(&inner_plain);
                            }
                            REC_ALERT => {
                                return Err(anyhow!(
                                    "shadowtls v3: encrypted TLS alert during handshake: {:02x?}",
                                    inner_plain
                                ));
                            }
                            _ => {}
                        }
                    }
                    other => {
                        return Err(anyhow!(
                            "shadowtls v3: unexpected record type 0x{other:02x} during handshake"
                        ));
                    }
                }

                // Parse complete handshake messages from hs_buf
                while hs_buf.len() >= 4 {
                    let msg_type = hs_buf[0];
                    let msg_len = ((hs_buf[1] as usize) << 16)
                        | ((hs_buf[2] as usize) << 8)
                        | (hs_buf[3] as usize);
                    if msg_len > MAX_HANDSHAKE_MSG_LEN {
                        return Err(anyhow!(
                            "shadowtls v3: handshake message length {msg_len} exceeds cap"
                        ));
                    }
                    if hs_buf.len() < 4 + msg_len {
                        break;
                    }
                    let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                    let body = &msg[4..];
                    match msg_type {
                        0x08 => {
                            // EncryptedExtensions
                            transcript.update(&msg);
                        }
                        0x0d => {
                            // CertificateRequest
                            cert_requested = true;
                            transcript.update(&msg);
                        }
                        0x0b => {
                            // Certificate
                            server_certs = parse_tls13_certificate(body)?;
                            transcript.update(&msg);
                        }
                        0x0f => {
                            // CertificateVerify
                            if body.len() < 4 {
                                return Err(anyhow!("shadowtls v3: truncated CertificateVerify"));
                            }
                            let sig_scheme = u16::from_be_bytes([body[0], body[1]]);
                            let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                            if 4 + sig_len != body.len() {
                                return Err(anyhow!(
                                    "shadowtls v3: malformed CertificateVerify signature length"
                                ));
                            }
                            if !tls.insecure {
                                let th_before_cv = transcript.current_hash();
                                verify_v3_cert_and_sig(
                                    &server_certs,
                                    tls,
                                    sig_scheme,
                                    &body[4..],
                                    &th_before_cv,
                                )?;
                            }
                            cert_verify_seen = true;
                            transcript.update(&msg);
                        }
                        0x14 => {
                            // Finished
                            let th_before_fin = transcript.current_hash();
                            let s_fin_key =
                                cipher.hkdf_expand_label(&s_hs_traffic, b"finished", &[], hash_len)?;
                            let expected = cipher.hmac_verify_data(&s_fin_key, &th_before_fin)?;
                            if !ct_eq(body, &expected) {
                                return Err(anyhow!(
                                    "shadowtls v3: server Finished verify_data mismatch"
                                ));
                            }
                            if !tls.insecure && !cert_verify_seen {
                                return Err(anyhow!(
                                    "shadowtls v3: server Finished arrived without CertificateVerify"
                                ));
                            }
                            transcript.update(&msg);
                            server_finished_verified = true;
                            break;
                        }
                        other => {
                            return Err(anyhow!(
                                "shadowtls v3: unexpected handshake message type 0x{other:02x}"
                            ));
                        }
                    }
                }
            }

            // 5. Derive application traffic secrets (for dropping late raw tickets in lossy mode)
            let th_after_sfin = transcript.current_hash();
            let derived_hs = cipher.derive_secret(&handshake_secret, b"derived", &empty_hash)?;
            let master_secret = cipher.hkdf_extract(&derived_hs, &zeros);
            let _c_app_traffic =
                cipher.derive_secret(&master_secret, b"c ap traffic", &th_after_sfin)?;
            let s_app_traffic =
                cipher.derive_secret(&master_secret, b"s ap traffic", &th_after_sfin)?;
            let s_app_keys = TrafficKeys::from_secret(cipher, &s_app_traffic)?;

            // 6. Build CCS + Client (optional empty Cert +) Finished + empty v3 switch frame
            let mut out_flight = Vec::with_capacity(128);
            out_flight.extend_from_slice(&encode_record_ver(REC_CCS, [0x03, 0x03], &[0x01])?);

            let mut client_hs_plain = Vec::new();
            if cert_requested {
                let empty_cert = [0x0bu8, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
                transcript.update(&empty_cert);
                client_hs_plain.extend_from_slice(&empty_cert);
            }
            let th_for_cfin = transcript.current_hash();
            let c_fin_key = cipher.hkdf_expand_label(&c_hs_traffic, b"finished", &[], hash_len)?;
            let c_verify = cipher.hmac_verify_data(&c_fin_key, &th_for_cfin)?;
            let mut c_fin_msg = Vec::with_capacity(4 + c_verify.len());
            c_fin_msg.push(0x14);
            c_fin_msg.push(0x00);
            c_fin_msg.push(0x00);
            c_fin_msg.push(c_verify.len() as u8);
            c_fin_msg.extend_from_slice(&c_verify);
            client_hs_plain.extend_from_slice(&c_fin_msg);

            let c_fin_ct = c_hs_keys.encrypt_record(REC_HANDSHAKE, &client_hs_plain)?;
            out_flight.extend_from_slice(&encode_record_ver(
                REC_APPDATA,
                [0x03, 0x03],
                &c_fin_ct,
            )?);

            // Empty v3 data frame (tag only) to trigger server switch
            let switch_payload = v3_seal_payload(&mut hmac_c, &xor_key, &[]);
            out_flight.extend_from_slice(&encode_record_ver(
                REC_APPDATA,
                [0x03, 0x03],
                &switch_payload,
            )?);

            wr.write_all(&out_flight).await?;
            wr.flush().await?;

            Ok::<_, anyhow::Error>((xor_key, hmac_sr, hmac_c, hmac_s, s_app_keys))
        },
    )
    .await
    .map_err(|_| anyhow!("shadowtls v3 client handshake timed out"))??;

    // 7. Bridged data-phase stream
    Ok(bridged(move |far| async move {
        let (mut far_rd, mut far_wr) = tokio::io::split(far);
        let write_task = async move {
            let mut buf = vec![0u8; MAX_DATA_CHUNK];
            loop {
                match far_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let frame = v3_seal_payload(&mut hmac_c, &xor_key, &buf[..n]);
                        if write_record(&mut wr, REC_APPDATA, &frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = wr.shutdown().await;
        };

        let read_task = async move {
            loop {
                match reader.next_record().await {
                    Ok(None) | Err(_) => break,
                    Ok(Some((REC_CCS, _, _))) => continue,
                    Ok(Some((REC_ALERT, _, _))) => break,
                    Ok(Some((REC_APPDATA, _, payload))) => {
                        if v3_verify_and_commit(&mut hmac_s, &payload) {
                            let plain = xor_with_key(&payload[4..], &xor_key);
                            if !plain.is_empty() && far_wr.write_all(&plain).await.is_err() {
                                break;
                            }
                        } else if v3_verify_and_commit(&mut hmac_sr, &payload) {
                            // Late strict-mode handshake residue (e.g. NewSessionTicket) -> drop
                            continue;
                        } else if s_app_keys.decrypt_record(&payload).is_ok() {
                            // Late raw TLS 1.3 post-handshake record (lossy mode) -> drop
                            continue;
                        } else {
                            tracing::debug!(
                                "shadowtls v3 client: unauthenticated data-phase record, closing"
                            );
                            break;
                        }
                    }
                    Ok(Some(_)) => break,
                }
            }
            let _ = far_wr.shutdown().await;
        };

        let _ = tokio::join!(write_task, read_task);
    }))
}

// ============================================================================
// ShadowTLS v3 Server
// ============================================================================

struct V3ServerCrypto {
    xor_key: [u8; 32],
    hmac_sr: HmacSha1,
    hmac_c: HmacSha1,
    hmac_s: HmacSha1,
}

async fn serve_v3_conn(
    client: TcpStream,
    cfg: Arc<ShadowTlsInboundCfg>,
    inner_cfg: Value,
    router: Arc<Router>,
    inject: InjectFn,
) -> Result<()> {
    let (c_rd, mut c_wr) = tokio::io::split(client);
    let mut c_reader = RecordReader::new(c_rd);

    // Read first record within handshake timeout
    let first_rec = tokio::time::timeout(HANDSHAKE_TIMEOUT, c_reader.next_record())
        .await
        .map_err(|_| anyhow!("shadowtls v3 server: timeout reading ClientHello"))??;
    let Some((rec_type, ver, payload)) = first_rec else {
        return Ok(());
    };
    if rec_type != REC_HANDSHAKE {
        return Err(anyhow!(
            "shadowtls v3 server: first record not Handshake (0x{rec_type:02x})"
        ));
    }

    let ch_info = parse_client_hello(&payload);
    let hs_addr = cfg.pick_handshake(ch_info.as_ref().and_then(|c| c.sni.as_deref()));

    // Check password match against ClientHello session_id last 4 bytes
    let matched_pwd: Option<String> = ch_info.and_then(|info| {
        if info.session_id_range.len() < 4 {
            return None;
        }
        let tag_start = info.session_id_range.end - 4;
        let client_tag = &payload[tag_start..info.session_id_range.end];
        let mut zeroed = payload.clone();
        zeroed[tag_start..info.session_id_range.end].fill(0);
        cfg.passwords
            .iter()
            .find(|pwd| ct_eq(&HmacSha1::new(pwd.as_bytes(), &zeroed).tag4(), client_tag))
            .cloned()
    });

    // Established quota before dialling the handshake server: the
    // unauthenticated splice is a metered relay, and the dial
    // itself must be counted. Authenticated conns drop this permit
    // below; the inner inbound takes its own via route_and_copy.
    let permit = crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    // Dial handshake server & forward ClientHello
    let hs_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let sa = hs_addr.resolve().await?;
        let mut hs = connect_tcp(sa).await?;
        write_record_ver(&mut hs, rec_type, ver, &payload).await?;
        Ok::<_, anyhow::Error>(hs)
    })
    .await
    .map_err(|_| anyhow!("shadowtls v3 server: handshake dial timeout"))??;

    // Unauthenticated probe -> raw bidirectional fallback to real handshake server
    let Some(password) = matched_pwd else {
        let (leftover, c_rd) = c_reader.into_parts();
        let (mut h_rd, mut h_wr) = tokio::io::split(hs_stream);
        let mut c_rd_prefixed =
            tokio::io::AsyncReadExt::chain(std::io::Cursor::new(leftover), c_rd);
        // Unauthenticated splice: metered relay (quota + half-close/idle
        // bounds), same as reality splice.
        let _ = crate::relay::relay_split_with_permit(
            &mut c_rd_prefixed,
            &mut c_wr,
            &mut h_rd,
            &mut h_wr,
            permit,
        )
        .await;
        return Ok(());
    };
    drop(permit);

    // Authenticated v3 relay until client switch frame
    let (h_rd, mut h_wr) = tokio::io::split(hs_stream);
    let mut h_reader = RecordReader::new(h_rd);
    let strict_mode = cfg.strict_mode;

    let switch_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut crypto: Option<V3ServerCrypto> = None;
        let mut server_hello_seen = false;

        loop {
            tokio::select! {
                biased;
                c_res = c_reader.next_record() => {
                    let Some((ct, cver, cpayload)) = c_res? else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    if ct == REC_APPDATA {
                        if let Some(ref mut st) = crypto {
                            if v3_verify_and_commit(&mut st.hmac_c, &cpayload) {
                                let first_plain = xor_with_key(&cpayload[4..], &st.xor_key);
                                return Ok(Some((first_plain, crypto.take().unwrap())));
                            }
                        }
                    }
                    write_record_ver(&mut h_wr, ct, cver, &cpayload).await?;
                }
                h_res = h_reader.next_record() => {
                    let Some((ht, hver, hpayload)) = h_res? else {
                        return Ok(None);
                    };
                    if !server_hello_seen && ht == REC_HANDSHAKE {
                        if let Some(sr) = parse_server_hello_random(&hpayload) {
                            if sr != HRR_RANDOM {
                                server_hello_seen = true;
                                let xor_key = derive_v3_xor_key(&password, &sr);
                                let (hmac_sr, hmac_c, hmac_s) = init_v3_hmacs(&password, &sr);
                                crypto = Some(V3ServerCrypto {
                                    xor_key,
                                    hmac_sr,
                                    hmac_c,
                                    hmac_s,
                                });
                            }
                        }
                        write_record_ver(&mut c_wr, ht, hver, &hpayload).await?;
                    } else if ht == REC_APPDATA && strict_mode {
                        if let Some(ref mut st) = crypto {
                            let transformed =
                                v3_seal_payload(&mut st.hmac_sr, &st.xor_key, &hpayload);
                            write_record_ver(&mut c_wr, REC_APPDATA, hver, &transformed).await?;
                        } else {
                            write_record_ver(&mut c_wr, ht, hver, &hpayload).await?;
                        }
                    } else {
                        write_record_ver(&mut c_wr, ht, hver, &hpayload).await?;
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("shadowtls v3 server: handshake relay timeout"))??;

    // Drop handshake server connection immediately on switch or EOF
    drop(h_reader);
    drop(h_wr);

    let Some((first_plain, mut st)) = switch_res else {
        return Ok(());
    };

    // Authenticated switch: inner inbound runs in a spawned task where
    // the pending task-local does not propagate, and it meters itself
    // (established/UDP quotas). Release here or the 180s pending
    // deadline would kill every authenticated connection.
    crate::relay::release_pending();
    // Inject extracted stream into inner inbound
    let (near, far) = tokio::io::duplex(65536);
    let inject_fut = (inject)(inner_cfg, Box::pin(far), router);
    let _inject = crate::transport::AbortOnDrop(tokio::spawn(async move {
        if let Err(e) = inject_fut.await {
            tracing::debug!("shadowtls v3 inner inbound error: {e:#}");
        }
    }));

    let (mut near_rd, mut near_wr) = tokio::io::split(near);
    if !first_plain.is_empty() {
        near_wr.write_all(&first_plain).await?;
    }

    let xor_key = st.xor_key;
    let c2n = async move {
        loop {
            match c_reader.next_record().await {
                Ok(None) | Err(_) => break,
                Ok(Some((REC_CCS, _, _))) => continue,
                Ok(Some((REC_ALERT, _, _))) => break,
                Ok(Some((REC_APPDATA, _, payload))) => {
                    if !v3_verify_and_commit(&mut st.hmac_c, &payload) {
                        tracing::debug!("shadowtls v3 server: bad client HMAC, closing");
                        break;
                    }
                    let plain = xor_with_key(&payload[4..], &xor_key);
                    if !plain.is_empty() && near_wr.write_all(&plain).await.is_err() {
                        break;
                    }
                }
                Ok(Some(_)) => break,
            }
        }
        let _ = near_wr.shutdown().await;
    };

    let n2c = async move {
        let mut buf = vec![0u8; MAX_DATA_CHUNK];
        loop {
            match near_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = v3_seal_payload(&mut st.hmac_s, &xor_key, &buf[..n]);
                    if write_record(&mut c_wr, REC_APPDATA, &frame).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = c_wr.shutdown().await;
    };

    // Half-close grace, not join-forever: when one direction
    // ends the other gets the relay half-close bound to drain,
    // then the handler (and its sockets) are released.
    tokio::pin!(c2n);
    tokio::pin!(n2c);
    tokio::select! {
        _ = &mut c2n => {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(120),
                &mut n2c,
            )
            .await;
        }
        _ = &mut n2c => {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(120),
                &mut c2n,
            )
            .await;
        }
    }
    Ok(())
}

// ============================================================================
// Rustls Helper for v1 / v2 Clients
// ============================================================================

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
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

fn build_rustls_client_config(tls: &ClientTlsCfg, tls12_only: bool) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(crate::tls_util::ring_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone());
    let builder = if tls12_only {
        builder
            .with_protocol_versions(&[&rustls::version::TLS12])
            .map_err(|e| anyhow!("shadowtls v1 tls12 config: {e}"))?
    } else {
        builder
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("shadowtls v2 tls config: {e}"))?
    };

    let mut config = if tls.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for der in &tls.custom_ca_ders {
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|e| anyhow!("shadowtls custom CA cert: {e}"))?;
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    if !tls.alpn.is_empty() {
        config.alpn_protocols = tls.alpn.clone();
    }
    Ok(Arc::new(config))
}

fn drain_rustls_plaintext(conn: &mut ClientConnection) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match conn.reader().read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => break,
        }
    }
    out
}

// ============================================================================
// ShadowTLS v2 Client & Server
// ============================================================================

async fn v2_client_handshake(
    stream: BoxStream,
    password: &str,
    tls: &ClientTlsCfg,
) -> Result<BoxStream> {
    let config = build_rustls_client_config(tls, false)?;
    let server_name = ServerName::try_from(tls.server_name.clone())
        .map_err(|_| anyhow!("shadowtls v2: invalid server_name '{}'", tls.server_name))?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| anyhow!("shadowtls v2 rustls init: {e}"))?;

    let (rd, mut wr) = tokio::io::split(stream);
    let mut reader = RecordReader::new(rd);

    let buffered_plain = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut hmac = HmacSha1::new(password.as_bytes(), &[]);
        let mut out_buf = Vec::new();

        while conn.is_handshaking() {
            while conn.wants_write() {
                out_buf.clear();
                conn.write_tls(&mut out_buf)?;
                if !out_buf.is_empty() {
                    wr.write_all(&out_buf).await?;
                }
            }
            wr.flush().await?;
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let Some((rec_type, ver, payload)) = reader.next_record().await? else {
                    return Err(anyhow!("shadowtls v2: EOF during TLS handshake"));
                };
                let raw_rec = encode_record_ver(rec_type, ver, &payload)?;
                hmac.update(&raw_rec);
                let mut cur = Cursor::new(&raw_rec);
                while (cur.position() as usize) < raw_rec.len() {
                    let n = conn.read_tls(&mut cur)?;
                    if n == 0 {
                        break;
                    }
                    conn.process_new_packets()
                        .map_err(|e| anyhow!("shadowtls v2 TLS handshake failed: {e}"))?;
                }
            }
        }

        // Flush final client TLS flight + empty 8-byte HMAC switch frame together
        let mut final_flight = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut final_flight)?;
        }
        let tag8 = hmac.tag8();
        final_flight.extend_from_slice(&encode_record_ver(REC_APPDATA, [0x03, 0x03], &tag8)?);
        wr.write_all(&final_flight).await?;
        wr.flush().await?;

        Ok::<_, anyhow::Error>(drain_rustls_plaintext(&mut conn))
    })
    .await
    .map_err(|_| anyhow!("shadowtls v2 client handshake timed out"))??;

    let data_stream = bridged(move |far| async move {
        let (mut far_rd, mut far_wr) = tokio::io::split(far);
        let write_task = async move {
            let mut buf = vec![0u8; MAX_DATA_CHUNK];
            loop {
                match far_rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if write_record(&mut wr, REC_APPDATA, &buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = wr.shutdown().await;
        };

        let read_task = async move {
            loop {
                match reader.next_record().await {
                    Ok(None) | Err(_) => break,
                    Ok(Some((REC_CCS, _, _))) => continue,
                    Ok(Some((REC_ALERT, _, _))) => break,
                    Ok(Some((REC_APPDATA, _, payload))) => {
                        if !payload.is_empty() && far_wr.write_all(&payload).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(_)) => break,
                }
            }
            let _ = far_wr.shutdown().await;
        };

        let _ = tokio::join!(write_task, read_task);
    });

    Ok(PrefixStream::wrap(buffered_plain, data_stream))
}

async fn serve_v2_conn(
    client: TcpStream,
    cfg: Arc<ShadowTlsInboundCfg>,
    inner_cfg: Value,
    router: Arc<Router>,
    inject: InjectFn,
) -> Result<()> {
    let (c_rd, mut c_wr) = tokio::io::split(client);
    let mut c_reader = RecordReader::new(c_rd);

    let first_rec = tokio::time::timeout(HANDSHAKE_TIMEOUT, c_reader.next_record())
        .await
        .map_err(|_| anyhow!("shadowtls v2 server: timeout reading ClientHello"))??;
    let Some((rec_type, ver, payload)) = first_rec else {
        return Ok(());
    };
    if rec_type != REC_HANDSHAKE {
        return Err(anyhow!(
            "shadowtls v2 server: first record not Handshake (0x{rec_type:02x})"
        ));
    }

    let ch_info = parse_client_hello(&payload);
    let hs_addr = cfg.pick_handshake(ch_info.as_ref().and_then(|c| c.sni.as_deref()));

    let hs_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let sa = hs_addr.resolve().await?;
        let mut hs = connect_tcp(sa).await?;
        write_record_ver(&mut hs, rec_type, ver, &payload).await?;
        Ok::<_, anyhow::Error>(hs)
    })
    .await
    .map_err(|_| anyhow!("shadowtls v2 server: handshake dial timeout"))??;

    let (h_rd, mut h_wr) = tokio::io::split(hs_stream);
    let mut h_reader = RecordReader::new(h_rd);

    // Track per-password HMAC-SHA1 state + tag8 snapshots at every server record boundary
    let mut states: Vec<(HmacSha1, Vec<[u8; 8]>)> = cfg
        .passwords
        .iter()
        .map(|p| (HmacSha1::new(p.as_bytes(), &[]), Vec::new()))
        .collect();

    let switched: Option<Vec<u8>> = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            tokio::select! {
                biased;
                c_res = c_reader.next_record() => {
                    let Some((ct, cver, cpayload)) = c_res? else {
                        return Ok::<_, anyhow::Error>(None);
                    };
                    if ct == REC_APPDATA && cpayload.len() >= 8 {
                        let candidate = &cpayload[..8];
                        let matched = states.iter().any(|(_, snaps)| {
                            snaps.iter().any(|s| ct_eq(s, candidate))
                        });
                        if matched {
                            return Ok(Some(cpayload[8..].to_vec()));
                        }
                    }
                    write_record_ver(&mut h_wr, ct, cver, &cpayload).await?;
                }
                h_res = h_reader.next_record() => {
                    let Some((ht, hver, hpayload)) = h_res? else {
                        return Ok(None);
                    };
                    let raw = encode_record_ver(ht, hver, &hpayload)?;
                    for (hmac, snaps) in &mut states {
                        hmac.update(&raw);
                        if snaps.len() < MAX_V2_SNAPSHOTS {
                            snaps.push(hmac.tag8());
                        }
                    }
                    c_wr.write_all(&raw).await?;
                    c_wr.flush().await?;
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("shadowtls v2 server: handshake relay timeout"))??;

    drop(h_reader);
    drop(h_wr);

    let Some(first_plain) = switched else {
        return Ok(());
    };
    crate::relay::release_pending(); // see v3: inner task meters itself

    let (near, far) = tokio::io::duplex(65536);
    let inject_fut = (inject)(inner_cfg, Box::pin(far), router);
    let _inject = crate::transport::AbortOnDrop(tokio::spawn(async move {
        if let Err(e) = inject_fut.await {
            tracing::debug!("shadowtls v2 inner inbound error: {e:#}");
        }
    }));

    let (mut near_rd, mut near_wr) = tokio::io::split(near);
    if !first_plain.is_empty() {
        near_wr.write_all(&first_plain).await?;
    }

    let c2n = async move {
        loop {
            match c_reader.next_record().await {
                Ok(None) | Err(_) => break,
                Ok(Some((REC_CCS, _, _))) => continue,
                Ok(Some((REC_ALERT, _, _))) => break,
                Ok(Some((REC_APPDATA, _, payload))) => {
                    if !payload.is_empty() && near_wr.write_all(&payload).await.is_err() {
                        break;
                    }
                }
                Ok(Some(_)) => break,
            }
        }
        let _ = near_wr.shutdown().await;
    };

    let n2c = async move {
        let mut buf = vec![0u8; MAX_DATA_CHUNK];
        loop {
            match near_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if write_record(&mut c_wr, REC_APPDATA, &buf[..n])
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = c_wr.shutdown().await;
    };

    // Half-close grace, not join-forever: when one direction
    // ends the other gets the relay half-close bound to drain,
    // then the handler (and its sockets) are released.
    tokio::pin!(c2n);
    tokio::pin!(n2c);
    tokio::select! {
        _ = &mut c2n => {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(120),
                &mut n2c,
            )
            .await;
        }
        _ = &mut n2c => {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(120),
                &mut c2n,
            )
            .await;
        }
    }
    Ok(())
}

// ============================================================================
// ShadowTLS v1 Client & Server
// ============================================================================

async fn v1_client_handshake(stream: BoxStream, tls: &ClientTlsCfg) -> Result<BoxStream> {
    let config = build_rustls_client_config(tls, true)?;
    let server_name = ServerName::try_from(tls.server_name.clone())
        .map_err(|_| anyhow!("shadowtls v1: invalid server_name '{}'", tls.server_name))?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| anyhow!("shadowtls v1 rustls init: {e}"))?;

    let mut reader = RecordReader::new(stream);
    let buffered_plain = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut out_buf = Vec::new();
        while conn.is_handshaking() {
            while conn.wants_write() {
                out_buf.clear();
                conn.write_tls(&mut out_buf)?;
                if !out_buf.is_empty() {
                    reader.r.write_all(&out_buf).await?;
                }
            }
            reader.r.flush().await?;
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let Some((rec_type, ver, payload)) = reader.next_record().await? else {
                    return Err(anyhow!("shadowtls v1: EOF during TLS 1.2 handshake"));
                };
                let raw_rec = encode_record_ver(rec_type, ver, &payload)?;
                let mut cur = Cursor::new(&raw_rec);
                while (cur.position() as usize) < raw_rec.len() {
                    let n = conn.read_tls(&mut cur)?;
                    if n == 0 {
                        break;
                    }
                    conn.process_new_packets()
                        .map_err(|e| anyhow!("shadowtls v1 TLS 1.2 handshake failed: {e}"))?;
                }
            }
        }
        while conn.wants_write() {
            out_buf.clear();
            conn.write_tls(&mut out_buf)?;
            if !out_buf.is_empty() {
                reader.r.write_all(&out_buf).await?;
            }
        }
        reader.r.flush().await?;
        Ok::<_, anyhow::Error>(drain_rustls_plaintext(&mut conn))
    })
    .await
    .map_err(|_| anyhow!("shadowtls v1 client handshake timed out"))??;

    let (leftover, stream) = reader.into_parts();
    let mut prefix = buffered_plain;
    prefix.extend_from_slice(&leftover);
    Ok(PrefixStream::wrap(prefix, stream))
}

async fn serve_v1_conn(
    client: TcpStream,
    cfg: Arc<ShadowTlsInboundCfg>,
    inner_cfg: Value,
    router: Arc<Router>,
    inject: InjectFn,
) -> Result<()> {
    let (c_rd, mut c_wr) = tokio::io::split(client);
    let mut c_reader = RecordReader::new(c_rd);

    let first_rec = tokio::time::timeout(HANDSHAKE_TIMEOUT, c_reader.next_record())
        .await
        .map_err(|_| anyhow!("shadowtls v1 server: timeout reading ClientHello"))??;
    let Some((rec_type, ver, payload)) = first_rec else {
        return Ok(());
    };
    if rec_type != REC_HANDSHAKE {
        return Err(anyhow!(
            "shadowtls v1 server: first record not Handshake (0x{rec_type:02x})"
        ));
    }

    let ch_info = parse_client_hello(&payload);
    let hs_addr = cfg.pick_handshake(ch_info.as_ref().and_then(|c| c.sni.as_deref()));

    let hs_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let sa = hs_addr.resolve().await?;
        let mut hs = connect_tcp(sa).await?;
        write_record_ver(&mut hs, rec_type, ver, &payload).await?;
        Ok::<_, anyhow::Error>(hs)
    })
    .await
    .map_err(|_| anyhow!("shadowtls v1 server: handshake dial timeout"))??;

    let (h_rd, mut h_wr) = tokio::io::split(hs_stream);
    let mut h_reader = RecordReader::new(h_rd);

    let switched = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut server_ccs = false;
        let mut server_fin = false;
        let mut client_ccs = false;
        let mut client_fin = false;

        loop {
            tokio::select! {
                c_res = c_reader.next_record() => {
                    let Some((ct, cver, cpayload)) = c_res? else {
                        return Ok::<_, anyhow::Error>(false);
                    };
                    write_record_ver(&mut h_wr, ct, cver, &cpayload).await?;
                    if ct == REC_CCS {
                        client_ccs = true;
                    } else if client_ccs && (ct == REC_HANDSHAKE || ct == REC_APPDATA) {
                        client_fin = true;
                    }
                    if client_fin && server_fin {
                        return Ok(true);
                    }
                }
                h_res = h_reader.next_record() => {
                    let Some((ht, hver, hpayload)) = h_res? else {
                        return Ok(false);
                    };
                    write_record_ver(&mut c_wr, ht, hver, &hpayload).await?;
                    if ht == REC_CCS {
                        server_ccs = true;
                    } else if server_ccs && (ht == REC_HANDSHAKE || ht == REC_APPDATA) {
                        server_fin = true;
                    }
                    if client_fin && server_fin {
                        return Ok(true);
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("shadowtls v1 server: handshake relay timeout"))??;

    drop(h_reader);
    drop(h_wr);

    if !switched {
        return Ok(());
    }
    crate::relay::release_pending(); // see v3: inner task meters itself

    let (leftover, c_rd) = c_reader.into_parts();
    let (near, far) = tokio::io::duplex(65536);
    let inject_fut = (inject)(inner_cfg, Box::pin(far), router);
    tokio::spawn(async move {
        if let Err(e) = inject_fut.await {
            tracing::debug!("shadowtls v1 inner inbound error: {e:#}");
        }
    });

    let (mut near_rd, mut near_wr) = tokio::io::split(near);
    let mut c_rd_prefixed = tokio::io::AsyncReadExt::chain(std::io::Cursor::new(leftover), c_rd);
    // Inner inbound meters via route_and_copy; unmetered here to avoid
    // double-counting, same lifetime bounds.
    let _ = crate::relay::relay_split_unmetered(
        &mut c_rd_prefixed,
        &mut c_wr,
        &mut near_rd,
        &mut near_wr,
    )
    .await;
    Ok(())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    }

    fn make_test_router() -> Arc<Router> {
        let mut reg = Registry::default();
        let direct =
            crate::outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
                .unwrap()
                .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct);
        Arc::new(Router::new(&json!({}), reg).unwrap())
    }

    /// Spawn a real TCP echo destination on 127.0.0.1:0.
    async fn spawn_tcp_echo() -> Addr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(&mut s);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        Addr::Socket(addr)
    }

    /// Spawn a real TLS handshake server using `tls_util::tls_acceptor` that
    /// completes TLS and replies `"HS-OK"` when a real TLS client writes data.
    async fn spawn_tls_handshake_server(tls_cfg: Value) -> u16 {
        let acceptor = crate::tls_util::tls_acceptor(&tls_cfg)
            .unwrap()
            .expect("tls acceptor");
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = l.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = tls.read(&mut buf).await {
                            if n > 0 {
                                let _ = tls.write_all(b"HS-OK").await;
                                let _ = tls.flush().await;
                            }
                        }
                        // Hold briefly so ShadowTLS server sees handshake complete cleanly
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                });
            }
        });
        port
    }

    fn make_echo_inject(echo_dest: Addr) -> InjectFn {
        Arc::new(move |_inner_cfg, stream, router| {
            let dest = echo_dest.clone();
            Box::pin(async move {
                crate::proto_ss::route_and_copy(&router, "inner", &dest, stream).await
            })
        })
    }

    async fn wait_port_ready(port: u16) {
        for _ in 0..50 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn test_hmac_sha1_matches_crate() {
        for key in [&b"short"[..], &[0xABu8; 100][..]] {
            let mut mine = HmacSha1::new(key, b"hello ");
            mine.update(b"world");
            let mut ref_mac = <Hmac<Sha1> as Mac>::new_from_slice(key).unwrap();
            ref_mac.update(b"hello world");
            let expected = ref_mac.finalize().into_bytes();
            assert_eq!(&mine.finalize_cloned()[..], &expected[..]);
            assert_eq!(&mine.tag4()[..], &expected[..4]);
            assert_eq!(&mine.tag8()[..], &expected[..8]);
        }
    }

    #[test]
    fn test_validate_inbound_errors() {
        // Unsupported version 4
        let err = validate_inbound(&json!({
            "type": "shadowtls",
            "tag": "st-in",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "version": 4,
            "password": "pw",
            "handshake": {"server": "127.0.0.1", "server_port": 443},
            "detour": "inner"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("version"), "unexpected: {err}");

        // Missing detour
        let err = validate_inbound(&json!({
            "type": "shadowtls",
            "tag": "st-in",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "version": 3,
            "password": "pw",
            "handshake": {"server": "127.0.0.1", "server_port": 443}
        }))
        .unwrap_err();
        assert!(err.to_string().contains("detour"), "unexpected: {err}");

        // Missing handshake
        let err = validate_inbound(&json!({
            "type": "shadowtls",
            "tag": "st-in",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "version": 3,
            "password": "pw",
            "detour": "inner"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("handshake"), "unexpected: {err}");

        // Missing password/users for v3
        let err = validate_inbound(&json!({
            "type": "shadowtls",
            "tag": "st-in",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "version": 3,
            "handshake": {"server": "127.0.0.1", "server_port": 443},
            "detour": "inner"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("password"), "unexpected: {err}");

        // strict_mode on v2
        let err = validate_inbound(&json!({
            "type": "shadowtls",
            "tag": "st-in",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "version": 2,
            "strict_mode": true,
            "password": "pw",
            "handshake": {"server": "127.0.0.1", "server_port": 443},
            "detour": "inner"
        }))
        .unwrap_err();
        assert!(err.to_string().contains("strict_mode"), "unexpected: {err}");

        // Outbound tls.enabled=false error
        let reg = Registry::default();
        let err = build_outbound(
            &json!({
                "type": "shadowtls",
                "tag": "st-out",
                "server": "127.0.0.1",
                "server_port": 8443,
                "version": 3,
                "password": "pw",
                "tls": {"enabled": false}
            }),
            &reg,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("tls.enabled"), "unexpected: {err}");
    }

    #[tokio::test]
    async fn test_v3_strict_loopback_echo_and_100kb() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo_dest = spawn_tcp_echo().await;
            let hs_port = spawn_tls_handshake_server(json!({
                "enabled": true,
                "server_name": "localhost"
            }))
            .await;
            let st_port = free_port().await;

            let mut inbounds_by_tag = HashMap::new();
            inbounds_by_tag.insert(
                "inner".to_string(),
                json!({"type": "inner", "tag": "inner"}),
            );
            let router = make_test_router();
            let inbound_cfg = json!({
                "type": "shadowtls",
                "tag": "st-in",
                "listen": "127.0.0.1",
                "listen_port": st_port,
                "version": 3,
                "strict_mode": true,
                "users": [{"name": "alice", "password": "secret-v3-strict"}],
                "handshake": {"server": "127.0.0.1", "server_port": hs_port},
                "detour": "inner"
            });
            let inject = make_echo_inject(echo_dest);
            tokio::spawn(serve_inbound(
                inbound_cfg,
                router,
                Arc::new(inbounds_by_tag),
                inject,
            ));
            wait_port_ready(st_port).await;

            let reg = Registry::default();
            let ob = build_outbound(
                &json!({
                    "type": "shadowtls",
                    "tag": "st-out",
                    "server": "127.0.0.1",
                    "server_port": st_port,
                    "version": 3,
                    "password": "secret-v3-strict",
                    "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                }),
                &reg,
            )
            .unwrap()
            .unwrap();

            // Small echo
            let mut s = ob
                .dial_tcp(&Addr::Domain("ignored.invalid".into(), 1))
                .await
                .unwrap();
            s.write_all(b"hello shadowtls v3 strict").await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; 25];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello shadowtls v3 strict");

            // Large 100KB payload across multiple records & chained HMAC
            let big: Vec<u8> = (0..102_400).map(|i| (i % 251) as u8).collect();
            let (mut r, mut w) = tokio::io::split(s);
            let big_clone = big.clone();
            let writer = tokio::spawn(async move {
                w.write_all(&big_clone).await.unwrap();
                w.flush().await.unwrap();
            });
            let mut got_big = vec![0u8; big.len()];
            r.read_exact(&mut got_big).await.unwrap();
            writer.await.unwrap();
            assert_eq!(got_big, big);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_v3_lossy_loopback_echo() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo_dest = spawn_tcp_echo().await;
            let hs_port = spawn_tls_handshake_server(json!({
                "enabled": true,
                "server_name": "localhost"
            }))
            .await;
            let st_port = free_port().await;

            let mut inbounds_by_tag = HashMap::new();
            inbounds_by_tag.insert(
                "inner".to_string(),
                json!({"type": "inner", "tag": "inner"}),
            );
            let router = make_test_router();
            let inbound_cfg = json!({
                "type": "shadowtls",
                "tag": "st-in",
                "listen": "127.0.0.1",
                "listen_port": st_port,
                "version": 3,
                "strict_mode": false,
                "password": "secret-v3-lossy",
                "handshake": {"server": "127.0.0.1", "server_port": hs_port},
                "detour": "inner"
            });
            let inject = make_echo_inject(echo_dest);
            tokio::spawn(serve_inbound(
                inbound_cfg,
                router,
                Arc::new(inbounds_by_tag),
                inject,
            ));
            wait_port_ready(st_port).await;

            let reg = Registry::default();
            let ob = build_outbound(
                &json!({
                    "type": "shadowtls",
                    "tag": "st-out",
                    "server": "127.0.0.1",
                    "server_port": st_port,
                    "version": 3,
                    "password": "secret-v3-lossy",
                    "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                }),
                &reg,
            )
            .unwrap()
            .unwrap();

            let mut s = ob
                .dial_tcp(&Addr::Domain("ignored".into(), 1))
                .await
                .unwrap();
            s.write_all(b"hello v3 lossy").await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; 14];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello v3 lossy");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_v3_wrong_password_and_raw_tls_fallback() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo_dest = spawn_tcp_echo().await;
            let hs_port = spawn_tls_handshake_server(json!({
                "enabled": true,
                "server_name": "localhost"
            }))
            .await;
            let st_port = free_port().await;

            let mut inbounds_by_tag = HashMap::new();
            inbounds_by_tag.insert(
                "inner".to_string(),
                json!({"type": "inner", "tag": "inner"}),
            );
            let router = make_test_router();
            let inbound_cfg = json!({
                "type": "shadowtls",
                "tag": "st-in",
                "listen": "127.0.0.1",
                "listen_port": st_port,
                "version": 3,
                "strict_mode": true,
                "users": [{"name": "alice", "password": "right-password"}],
                "handshake": {"server": "127.0.0.1", "server_port": hs_port},
                "detour": "inner"
            });
            let inject = make_echo_inject(echo_dest);
            tokio::spawn(serve_inbound(
                inbound_cfg,
                router,
                Arc::new(inbounds_by_tag),
                inject,
            ));
            wait_port_ready(st_port).await;

            // 1. Wrong password client: dial fails or echo never arrives
            let reg = Registry::default();
            let bad_ob = build_outbound(
                &json!({
                    "type": "shadowtls",
                    "tag": "st-bad",
                    "server": "127.0.0.1",
                    "server_port": st_port,
                    "version": 3,
                    "password": "wrong-password",
                    "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                }),
                &reg,
            )
            .unwrap()
            .unwrap();

            if let Ok(mut s) = bad_ob.dial_tcp(&Addr::Domain("ignored".into(), 1)).await {
                let _ = s.write_all(b"should-not-echo").await;
                let _ = s.flush().await;
                let mut buf = [0u8; 15];
                let res = tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await;
                if let Ok(Ok(n)) = res {
                    assert_eq!(n, 0, "wrong password must not receive echo data");
                }
            }

            // 2. Raw TLS client (probe) completes handshake directly with handshake server
            let tcp: BoxStream =
                Box::pin(TcpStream::connect(("127.0.0.1", st_port)).await.unwrap());
            let mut tls = crate::tls_util::tls_client(
                tcp,
                &json!({"enabled": true, "server_name": "localhost", "insecure": true}),
                "localhost",
            )
            .await
            .unwrap();
            tls.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = [0u8; 5];
            tls.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"HS-OK");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_v3_strict_custom_ca_verification() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let cert_pem = signed.cert.pem();
            let key_pem = signed.key_pair.serialize_pem();

            let echo_dest = spawn_tcp_echo().await;
            let hs_port = spawn_tls_handshake_server(json!({
                "enabled": true,
                "certificate": cert_pem,
                "key": key_pem
            }))
            .await;
            let st_port = free_port().await;

            let mut inbounds_by_tag = HashMap::new();
            inbounds_by_tag.insert(
                "inner".to_string(),
                json!({"type": "inner", "tag": "inner"}),
            );
            let router = make_test_router();
            let inbound_cfg = json!({
                "type": "shadowtls",
                "tag": "st-in",
                "listen": "127.0.0.1",
                "listen_port": st_port,
                "version": 3,
                "strict_mode": true,
                "password": "ca-verified-pw",
                "handshake": {"server": "127.0.0.1", "server_port": hs_port},
                "detour": "inner"
            });
            tokio::spawn(serve_inbound(
                inbound_cfg,
                router,
                Arc::new(inbounds_by_tag),
                make_echo_inject(echo_dest),
            ));
            wait_port_ready(st_port).await;

            let reg = Registry::default();
            let ob = build_outbound(
                &json!({
                    "type": "shadowtls",
                    "tag": "st-out",
                    "server": "127.0.0.1",
                    "server_port": st_port,
                    "version": 3,
                    "password": "ca-verified-pw",
                    "tls": {
                        "enabled": true,
                        "server_name": "localhost",
                        "insecure": false,
                        "certificate": cert_pem
                    }
                }),
                &reg,
            )
            .unwrap()
            .unwrap();

            let mut s = ob
                .dial_tcp(&Addr::Domain("ignored".into(), 1))
                .await
                .unwrap();
            s.write_all(b"verified-ca").await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; 11];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"verified-ca");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_v2_loopback_echo() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo_dest = spawn_tcp_echo().await;
            let hs_port = spawn_tls_handshake_server(json!({
                "enabled": true,
                "server_name": "localhost"
            }))
            .await;
            let st_port = free_port().await;

            let mut inbounds_by_tag = HashMap::new();
            inbounds_by_tag.insert(
                "inner".to_string(),
                json!({"type": "inner", "tag": "inner"}),
            );
            let router = make_test_router();
            let inbound_cfg = json!({
                "type": "shadowtls",
                "tag": "st-in",
                "listen": "127.0.0.1",
                "listen_port": st_port,
                "version": 2,
                "password": "secret-v2",
                "handshake": {"server": "127.0.0.1", "server_port": hs_port},
                "detour": "inner"
            });
            tokio::spawn(serve_inbound(
                inbound_cfg,
                router,
                Arc::new(inbounds_by_tag),
                make_echo_inject(echo_dest),
            ));
            wait_port_ready(st_port).await;

            let reg = Registry::default();
            let ob = build_outbound(
                &json!({
                    "type": "shadowtls",
                    "tag": "st-out",
                    "server": "127.0.0.1",
                    "server_port": st_port,
                    "version": 2,
                    "password": "secret-v2",
                    "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                }),
                &reg,
            )
            .unwrap()
            .unwrap();

            let mut s = ob
                .dial_tcp(&Addr::Domain("ignored".into(), 1))
                .await
                .unwrap();
            s.write_all(b"hello shadowtls v2").await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; 18];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello shadowtls v2");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_v1_loopback_echo() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo_dest = spawn_tcp_echo().await;
            let hs_port = spawn_tls_handshake_server(json!({
                "enabled": true,
                "server_name": "localhost"
            }))
            .await;
            let st_port = free_port().await;

            let mut inbounds_by_tag = HashMap::new();
            inbounds_by_tag.insert(
                "inner".to_string(),
                json!({"type": "inner", "tag": "inner"}),
            );
            let router = make_test_router();
            let inbound_cfg = json!({
                "type": "shadowtls",
                "tag": "st-in",
                "listen": "127.0.0.1",
                "listen_port": st_port,
                "version": 1,
                "handshake": {"server": "127.0.0.1", "server_port": hs_port},
                "detour": "inner"
            });
            tokio::spawn(serve_inbound(
                inbound_cfg,
                router,
                Arc::new(inbounds_by_tag),
                make_echo_inject(echo_dest),
            ));
            wait_port_ready(st_port).await;

            let reg = Registry::default();
            let ob = build_outbound(
                &json!({
                    "type": "shadowtls",
                    "tag": "st-out",
                    "server": "127.0.0.1",
                    "server_port": st_port,
                    "version": 1,
                    "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
                }),
                &reg,
            )
            .unwrap()
            .unwrap();

            let mut s = ob
                .dial_tcp(&Addr::Domain("ignored".into(), 1))
                .await
                .unwrap();
            s.write_all(b"hello shadowtls v1").await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; 18];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello shadowtls v1");
        })
        .await
        .unwrap();
    }

    async fn authenticated_conn_survives_pending_deadline(version: u8) {
        // Regression: inner inbound is spawned (pending task-local does
        // not propagate); if the outer handler does not release pending
        // at switch, the deadline kills authenticated conns at 180s.
        // Covers v1/v2/v3 switch paths (same pattern, separate code).
        tokio::time::timeout(Duration::from_secs(10), async {
            let echo_dest = spawn_tcp_echo().await;
            let hs_port = spawn_tls_handshake_server(json!({
                "enabled": true,
                "server_name": "localhost"
            }))
            .await;
            let st_port = free_port().await;
            let mut inbounds_by_tag = HashMap::new();
            inbounds_by_tag.insert(
                "inner".to_string(),
                json!({"type": "inner", "tag": "inner"}),
            );
            let mut inbound_cfg = json!({
                "type": "shadowtls", "tag": "st-in", "listen": "127.0.0.1",
                "listen_port": st_port, "version": version,
                "handshake": {"server": "127.0.0.1", "server_port": hs_port},
                "detour": "inner"
            });
            let mut outbound_cfg = json!({
                "type": "shadowtls", "tag": "st-out", "server": "127.0.0.1",
                "server_port": st_port, "version": version,
                "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
            });
            if version >= 2 {
                inbound_cfg["password"] = json!("secret-deadline");
                outbound_cfg["password"] = json!("secret-deadline");
            }
            tokio::spawn(serve_inbound_with_deadline(
                inbound_cfg,
                make_test_router(),
                Arc::new(inbounds_by_tag),
                make_echo_inject(echo_dest),
                Some(Duration::from_millis(300)),
            ));
            wait_port_ready(st_port).await;
            let reg = Registry::default();
            let ob = build_outbound(&outbound_cfg, &reg).unwrap().unwrap();
            let mut s = ob
                .dial_tcp(&Addr::Domain("ignored".into(), 1))
                .await
                .unwrap();
            s.write_all(b"before").await.unwrap();
            s.flush().await.unwrap();
            let mut got = vec![0u8; 6];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"before");
            tokio::time::sleep(Duration::from_millis(700)).await;
            s.write_all(b"after!").await.unwrap();
            s.flush().await.unwrap();
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"after!");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_v1_authenticated_conn_survives_pending_deadline() {
        authenticated_conn_survives_pending_deadline(1).await;
    }

    #[tokio::test]
    async fn test_v2_authenticated_conn_survives_pending_deadline() {
        authenticated_conn_survives_pending_deadline(2).await;
    }

    #[tokio::test]
    async fn test_v3_authenticated_conn_survives_pending_deadline() {
        authenticated_conn_survives_pending_deadline(3).await;
    }

    #[test]
    fn test_shadowtls_strict_config_type_and_range_validation() {
        let reg = Registry::default();

        // Outbound: wrong types (incl. default-like), nested objects, listables, wraps
        let bad_outbounds: Vec<(&str, Value)> = vec![
            (
                "version",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": "3", "password": "pw"}),
            ),
            (
                "version",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": "", "password": "pw"}),
            ),
            (
                "version",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 259, "password": "pw"}),
            ),
            (
                "password",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": 1234}),
            ),
            (
                "detour",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "detour": false}),
            ),
            (
                "server_port",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 65537, "version": 3, "password": "pw"}),
            ),
            (
                "server_port",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 0, "version": 3, "password": "pw"}),
            ),
            (
                "tls",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": []}),
            ),
            (
                "insecure",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"insecure": 0}}),
            ),
            (
                "server_name",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"server_name": false}}),
            ),
            (
                "certificate_path",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"certificate_path": 123}}),
            ),
            (
                "certificate",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"certificate": [123]}}),
            ),
            (
                "alpn",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"alpn": false}}),
            ),
            (
                "alpn",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"alpn": ["h2", 42]}}),
            ),
            (
                "reality",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"reality": []}}),
            ),
            (
                "ech",
                json!({"type": "shadowtls", "tag": "st", "server": "127.0.0.1", "server_port": 443, "version": 3, "password": "pw", "tls": {"ech": []}}),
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

        // Inbound: wrong types, non-object users[], handshake/listen_port wraps
        let bad_inbounds: Vec<(&str, Value)> = vec![
            (
                "version",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": "3", "password": "pw", "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "version",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 259, "password": "pw", "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "strict_mode",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "strict_mode": 0, "password": "pw", "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "listen",
                json!({"type": "shadowtls", "tag": "sti", "listen": false, "listen_port": 8443, "version": 3, "password": "pw", "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "listen_port",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 65537, "version": 3, "password": "pw", "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "detour",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "password": "pw", "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": 123}),
            ),
            (
                "password",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "password": false, "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "users",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "users": {}, "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "users[0]",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "users": ["pw"], "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "password",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "users": [{"password": "ok"}, {"password": 99}], "handshake": {"server": "127.0.0.1", "server_port": 443}, "detour": "inner"}),
            ),
            (
                "handshake",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "password": "pw", "handshake": [], "detour": "inner"}),
            ),
            (
                "handshake_for_server_name",
                json!({"type": "shadowtls", "tag": "sti", "listen": "127.0.0.1", "listen_port": 8443, "version": 3, "password": "pw", "handshake": {"server": "127.0.0.1", "server_port": 443}, "handshake_for_server_name": {"a.com": []}, "detour": "inner"}),
            ),
        ];
        for (field, cfg) in bad_inbounds {
            let err = validate_inbound(&cfg)
                .err()
                .unwrap_or_else(|| panic!("expected inbound error for {field}: {cfg}"));
            assert!(
                err.to_string().contains(field),
                "expected inbound error mentioning {field}, got: {err}"
            );
        }
    }
}

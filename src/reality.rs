//! REALITY client + server on stock rustls 0.23.49 (no fork, no new deps).
//!
//! Design: `evidence/REALITY_SPEC.md` + `evidence/REALITY_IMPL_OPTIONS.md`.
//!
//! Client: two-pass ClientHello. A thread-local "predetermined" cell feeds a
//! custom `SecureRandom` (session_id, extension-order seed, client random, in
//! that fill order) and custom kx groups (fixed X25519 ephemeral, fixed
//! ML-KEM seed) only around the synchronous `ClientConnection::new` /
//! tokio-rustls `connect()` construction (tokio-rustls 0.26.6 `connect_impl`
//! creates the session synchronously, before any await). Pass 1 uses a zero
//! session_id and is drained + asserted byte-for-byte; the sealed session_id
//! (AES-256-GCM, AAD = pass-1 hello) is then used in pass 2, whose hello is
//! identical except session_id, so rustls' transcript matches the wire.
//! Key shares are `[X25519MLKEM768, X25519]` (hybrid component is the same
//! X25519 ephemeral), version bytes `[26, 3, 27]`, TLS 1.3 only, resumption
//! disabled, ALPN none accepted. Cert verification is the REALITY HMAC check
//! only; on failure the handshake errors (no spider, no dest-cert fallback).
//!
//! Server: peek/parse the ClientHello (fragmentation, 64 KiB cap, raw bytes
//! kept), authenticate (SNI, key share plain-X25519-preferred else hybrid
//! component, HKDF/AES-GCM open, short_id set, optional time window). Any
//! failure dials the handshake dest, replays the raw bytes and splices
//! bidirectionally, reporting `Proxied` so callers never run proxy parsing.
//! Success terminates TLS 1.3 with a per-connection rustls config (kx groups
//! restricted to groups the client actually sent shares for, so no HRR is
//! forced on plain-X25519-only clients; hybrid is preferred when both shares
//! are present), a temp Ed25519 cert (rcgen, SAN = server_name) whose
//! trailing 64-byte signature is patched with HMAC-SHA512(authKey, pubkey),
//! no ALPN selection, and a forced-Ed25519 `SigningKey` wrapper (official
//! clients' browser profiles do not offer ed25519 in signature_algorithms,
//! but REALITY servers always sign CertificateVerify with Ed25519).
//!
//! Honest limits: REALITY keeps its fixed two-pass stock-rustls ClientHello
//! (`tls.utls` is validated and warns once when enabled, without reshaping the
//! REALITY hello), no dest ServerHello/record-length
//! mimicry, no spider, no ML-DSA-65 (config requiring it is rejected),
//! Vision `CommandPaddingDirect (0x02)` emit + receive-side unwrap over
//! REALITY is implemented via the record-gated extractable wires
//! (`client_vision` / `server_vision`, see `proto_vless_trojan`).
//! `tls.utls.fingerprint` is currently IGNORED (rustls-shaped hello):
//! approximate, not browser-fingerprint equivalent; loud-fail / uTLS
//! backend is tracked on the merge branch, do not claim L4 here.

use crate::core::{
    b, b_strict, check_server_name, is_valid_bare_host, s_strict, u_strict_range, Addr, BoxStream,
};
use crate::tls_util::{RecordGatedStream, VisionWire};
use anyhow::{anyhow, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    Ciphertext as MlKemCiphertext, DecapsulationKey, EncapsulationKey, Key as MlKemKey, MlKem768,
    Seed as MlKemSeed,
};
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{KeyShareSelection, KeyShareSelector, Resumption};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, GetRandomFailed, SecureRandom,
    SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, NamedGroup, ProtocolVersion,
    ServerConfig, SignatureAlgorithm, SignatureScheme,
};
use serde_json::Value;
use sha2::{Sha256, Sha512};
use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

pub const CLIENT_VERSION: [u8; 3] = [26, 3, 27];
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519MLKEM768: u16 = 0x11ec;
const MAX_CLIENT_HELLO: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

pub fn reality_enabled(tls_cfg: &Value) -> bool {
    tls_cfg
        .get("reality")
        .map(|r| b(r, "enabled"))
        .unwrap_or(false)
}

pub fn reality_enabled_strict(tls_cfg: &Value) -> Result<bool> {
    if tls_cfg.is_null() {
        return Ok(false);
    }
    if !tls_cfg.is_object() {
        return Err(anyhow!("tls must be an object, got {tls_cfg}"));
    }
    match tls_cfg.get("reality") {
        None | Some(Value::Null) => Ok(false),
        Some(r) => {
            if !r.is_object() {
                return Err(anyhow!("tls.reality must be an object, got {r}"));
            }
            b_strict(r, "enabled", "tls.reality")
        }
    }
}

fn reality_cfg(tls_cfg: &Value) -> Result<&Value> {
    if !b_strict(tls_cfg, "enabled", "tls")? {
        return Err(anyhow!("tls.reality.enabled requires tls.enabled = true"));
    }
    if !reality_enabled_strict(tls_cfg)? {
        return Err(anyhow!("tls.reality is not enabled"));
    }
    let r = tls_cfg
        .get("reality")
        .ok_or_else(|| anyhow!("tls.reality is not enabled"))?;
    for k in [
        "mldsa65_verify",
        "mldsa65_seed",
        "mldsa65Verify",
        "mldsa65Seed",
    ] {
        if let Some(v) = r.get(k) {
            let non_empty = match v {
                Value::String(x) => !x.trim().is_empty(),
                Value::Null => false,
                _ => true,
            };
            if non_empty {
                return Err(anyhow!(
                    "tls.reality.{k}: ML-DSA-65 REALITY is unsupported in this kernel"
                ));
            }
        }
    }
    Ok(r)
}

pub fn decode_key32(value: &str, field: &str) -> Result<[u8; 32]> {
    let v = value.trim();
    if v.is_empty() {
        return Err(anyhow!("tls.reality.{field}: missing"));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(v)
        .or_else(|_| URL_SAFE.decode(v))
        .or_else(|_| STANDARD.decode(v))
        .map_err(|_| anyhow!("tls.reality.{field}: not valid base64url"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow!("tls.reality.{field}: must decode to exactly 32 bytes"))
}

/// Hex short_id (even length, <= 16 chars), left-aligned, zero-padded right.
pub fn parse_short_id(value: &str) -> Result<[u8; 8]> {
    let v = value.trim();
    if v.len() > 16 {
        return Err(anyhow!(
            "tls.reality.short_id: '{v}' is longer than 16 hex chars"
        ));
    }
    if !v.len().is_multiple_of(2) {
        return Err(anyhow!(
            "tls.reality.short_id: '{v}' must have even hex length"
        ));
    }
    let bytes =
        hex::decode(v).map_err(|_| anyhow!("tls.reality.short_id: '{v}' is not valid hex"))?;
    let mut out = [0u8; 8];
    out[..bytes.len()].copy_from_slice(&bytes);
    Ok(out)
}

/// Go-style duration string ("1m", "30s", "1m30s", "500ms"); empty / zero
/// means disabled.
pub fn parse_duration(value: &str) -> Result<Option<Duration>> {
    let v = value.trim();
    if v.is_empty() || v == "0" {
        return Ok(None);
    }
    let mut rest = v;
    let mut total = Duration::ZERO;
    while !rest.is_empty() {
        let num_len = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .ok_or_else(|| anyhow!("tls.reality.max_time_difference: bad duration '{v}'"))?;
        if num_len == 0 {
            return Err(anyhow!(
                "tls.reality.max_time_difference: bad duration '{v}'"
            ));
        }
        let (num, after) = rest.split_at(num_len);
        let n: f64 = num
            .parse()
            .map_err(|_| anyhow!("tls.reality.max_time_difference: bad duration '{v}'"))?;
        let (unit_secs, unit_len) = if let Some(a) = after.strip_prefix("ns") {
            let _ = a;
            (1e-9, 2)
        } else if after.starts_with("us") || after.starts_with("µs") || after.starts_with("μs") {
            (1e-6, if after.starts_with("us") { 2 } else { 3 })
        } else if after.starts_with("ms") {
            (1e-3, 2)
        } else if after.starts_with('s') {
            (1.0, 1)
        } else if after.starts_with('m') {
            (60.0, 1)
        } else if after.starts_with('h') {
            (3600.0, 1)
        } else {
            return Err(anyhow!(
                "tls.reality.max_time_difference: bad duration '{v}'"
            ));
        };
        let part = crate::core::duration_from_secs_f64(n * unit_secs)
            .map_err(|_| anyhow!("tls.reality.max_time_difference: bad duration '{v}'"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| anyhow!("tls.reality.max_time_difference: duration overflow '{v}'"))?;
        rest = &after[unit_len..];
    }
    if total.is_zero() {
        Ok(None)
    } else {
        Ok(Some(total))
    }
}

#[derive(Clone, Debug)]
pub struct ClientCfg {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
}

pub fn parse_client_cfg(tls_cfg: &Value) -> Result<ClientCfg> {
    crate::tls_util::validate_tls_fields(tls_cfg)?;
    let r = reality_cfg(tls_cfg)?;
    let public_key = decode_key32(
        s_strict(r, "public_key", "tls.reality")?
            .ok_or_else(|| anyhow!("tls.reality.public_key: missing"))?,
        "public_key",
    )?;
    let short_id = match r.get("short_id") {
        None | Some(Value::Null) => [0u8; 8],
        Some(Value::String(x)) => parse_short_id(x)?,
        Some(_) => {
            return Err(anyhow!(
                "tls.reality.short_id: client short_id must be a hex string"
            ))
        }
    };
    let alpn = crate::tls_util::alpn_list_strict(tls_cfg)?;
    if let Some(name) = s_strict(tls_cfg, "server_name", "tls")? {
        check_server_name(name, "tls.server_name")?;
    }
    Ok(ClientCfg {
        public_key,
        short_id,
        server_name: s_strict(tls_cfg, "server_name", "tls")?
            .filter(|x| !x.is_empty())
            .map(|x| x.to_string()),
        alpn: if alpn.is_empty() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            alpn
        },
    })
}

#[derive(Clone, Debug)]
pub struct ServerCfg {
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub dest_host: String,
    pub dest_port: u16,
    pub server_name: String,
    pub max_time_difference: Option<Duration>,
}

pub fn parse_server_cfg(tls_cfg: &Value) -> Result<ServerCfg> {
    crate::tls_util::validate_tls_fields_for(tls_cfg, true)?;
    crate::tls_util::validate_server_utls(tls_cfg)?;
    let r = reality_cfg(tls_cfg)?;
    for k in ["certificate_path", "key_path"] {
        if s_strict(tls_cfg, k, "tls")?
            .map(|x| !x.trim().is_empty())
            .unwrap_or(false)
        {
            return Err(anyhow!(
                "tls.{k} must not be combined with tls.reality (server)"
            ));
        }
    }
    for k in ["certificate", "key"] {
        let non_empty = match tls_cfg.get(k) {
            None | Some(Value::Null) => false,
            Some(Value::String(x)) => !x.trim().is_empty(),
            Some(Value::Array(a)) => a
                .iter()
                .any(|item| item.as_str().map(|x| !x.trim().is_empty()).unwrap_or(false)),
            Some(_) => false, // already rejected by validate_tls_fields
        };
        if non_empty {
            return Err(anyhow!(
                "tls.{k} must not be combined with tls.reality (server)"
            ));
        }
    }
    if let Some(a) = tls_cfg.get("acme").filter(|v| !v.is_null()) {
        if !a.is_object() {
            return Err(anyhow!("tls.acme must be an object, got {a}"));
        }
        if crate::acme::acme_requested_or_active(tls_cfg, "tls")? {
            return Err(anyhow!(
                "tls.acme must not be combined with tls.reality (server)"
            ));
        }
    }
    let private_key = decode_key32(
        s_strict(r, "private_key", "tls.reality")?
            .ok_or_else(|| anyhow!("tls.reality.private_key: missing"))?,
        "private_key",
    )?;
    let short_ids = match r.get("short_id") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(x)) => vec![parse_short_id(x)?],
        Some(Value::Array(a)) => {
            let mut out = Vec::new();
            for item in a {
                let x = item
                    .as_str()
                    .ok_or_else(|| anyhow!("tls.reality.short_id: entries must be hex strings"))?;
                out.push(parse_short_id(x)?);
            }
            out
        }
        Some(_) => {
            return Err(anyhow!(
                "tls.reality.short_id: server short_id must be a list of hex strings"
            ))
        }
    };
    let handshake = match r.get("handshake") {
        None | Some(Value::Null) => {
            return Err(anyhow!(
                "tls.reality.handshake: missing (dest server/server_port)"
            ))
        }
        Some(h) if h.is_object() => h,
        Some(other) => {
            return Err(anyhow!(
                "tls.reality.handshake must be an object, got {other}"
            ))
        }
    };
    let dest_host = s_strict(handshake, "server", "tls.reality.handshake")?
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("tls.reality.handshake.server: missing"))?
        .to_string();
    if !is_valid_bare_host(&dest_host) {
        return Err(anyhow!(
            "tls.reality.handshake.server '{dest_host}' is not a valid host"
        ));
    }
    let dest_port = u_strict_range(
        handshake,
        "server_port",
        "tls.reality.handshake",
        1,
        u16::MAX as u64,
    )?
    .map(|p| p as u16)
    .unwrap_or(443);
    let server_name = s_strict(tls_cfg, "server_name", "tls")?
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("tls.server_name: required for REALITY server (accepted SNI)"))?
        .to_string();
    check_server_name(&server_name, "tls.server_name")?;
    let max_time_difference = match r.get("max_time_difference") {
        None | Some(Value::Null) => None,
        Some(Value::String(x)) => parse_duration(x)?,
        Some(_) => {
            return Err(anyhow!(
                "tls.reality.max_time_difference: must be a duration string like \"1m\""
            ))
        }
    };
    Ok(ServerCfg {
        private_key,
        short_ids,
        dest_host,
        dest_port,
        server_name,
        max_time_difference,
    })
}

fn validate_no_transport(v: &Value) -> Result<()> {
    // Xray: REALITY only supports RAW, XHTTP and gRPC.
    if let Some(tr) = v.get("transport").filter(|x| !x.is_null()) {
        if !tr.is_object() {
            return Err(anyhow!("transport must be an object, got {tr}"));
        }
        let t = s_strict(tr, "type", "transport")?
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if !t.is_empty() && !matches!(t.as_str(), "tcp" | "raw" | "xhttp" | "splithttp" | "grpc") {
            return Err(anyhow!(
                "tls.reality with transport '{t}' is unsupported (REALITY only supports raw TCP, xhttp and grpc)"
            ));
        }
    }
    Ok(())
}

/// Validate an outbound value if it carries REALITY; reject REALITY on
/// outbound kinds that would otherwise silently ignore it.
pub fn validate_outbound(v: &Value) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("outbound must be an object, got {v}"));
    }
    let tls = v.get("tls").cloned().unwrap_or(Value::Null);
    if !reality_enabled_strict(&tls)? {
        return Ok(());
    }
    let kind = s_strict(v, "type", "outbound")?.unwrap_or("");
    match kind {
        "vless" | "trojan" | "vmess" | "anytls" => {}
        other => {
            return Err(anyhow!(
                "outbound {} ({other}): tls.reality is only supported on vless/trojan/vmess/anytls outbounds",
                crate::core::tag_of(v)
            ))
        }
    }
    validate_no_transport(v)?;
    parse_client_cfg(&tls)?;
    Ok(())
}

/// Validate an inbound value if it carries REALITY; reject REALITY on
/// inbound kinds that would otherwise silently ignore it.
pub fn validate_inbound(v: &Value) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("inbound must be an object, got {v}"));
    }
    let tls = v.get("tls").cloned().unwrap_or(Value::Null);
    if !reality_enabled_strict(&tls)? {
        return Ok(());
    }
    let kind = s_strict(v, "type", "inbound")?.unwrap_or("");
    match kind {
        "vless" | "trojan" | "vmess" | "anytls" => {}
        other => {
            return Err(anyhow!(
                "inbound {} ({other}): tls.reality is only supported on vless/trojan/vmess/anytls inbounds",
                crate::core::tag_of(v)
            ))
        }
    }
    validate_no_transport(v)?;
    parse_server_cfg(&tls)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// REALITY crypto primitives
// ---------------------------------------------------------------------------

fn x25519_shared(priv_key: [u8; 32], pub_key: [u8; 32]) -> Option<[u8; 32]> {
    let shared = x25519(priv_key, pub_key);
    if shared == [0u8; 32] {
        None
    } else {
        Some(shared)
    }
}

pub fn auth_key(shared: &[u8; 32], client_random: &[u8; 32]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(&client_random[..20]), shared);
    let mut out = [0u8; 32];
    hkdf.expand(b"REALITY", &mut out)
        .expect("HKDF-SHA256 expand 32 bytes");
    out
}

pub fn session_plaintext(unix_secs: u32, short_id: [u8; 8]) -> [u8; 16] {
    let mut pt = [0u8; 16];
    pt[..3].copy_from_slice(&CLIENT_VERSION);
    pt[3] = 0;
    pt[4..8].copy_from_slice(&unix_secs.to_be_bytes());
    pt[8..16].copy_from_slice(&short_id);
    pt
}

fn aes_gcm(auth: &[u8; 32]) -> aes_gcm::Aes256Gcm {
    use aes_gcm::aead::KeyInit;
    aes_gcm::Aes256Gcm::new(aes_gcm::Key::<aes_gcm::Aes256Gcm>::from_slice(auth))
}

/// Seal the 16-byte plaintext into the 32-byte session_id. `hello_zeroed` is
/// the complete ClientHello handshake message with session_id zeroed (AAD).
pub fn seal_session_id(
    auth: &[u8; 32],
    client_random: &[u8; 32],
    plaintext: &[u8; 16],
    hello_zeroed: &[u8],
) -> [u8; 32] {
    use aes_gcm::aead::{Aead, Payload};
    let ct = aes_gcm(auth)
        .encrypt(
            aes_gcm::Nonce::from_slice(&client_random[20..32]),
            Payload {
                msg: plaintext,
                aad: hello_zeroed,
            },
        )
        .expect("AES-256-GCM seal 16 bytes");
    ct.try_into().expect("16 byte plaintext + 16 byte tag")
}

pub fn open_session_id(
    auth: &[u8; 32],
    client_random: &[u8; 32],
    session_id: &[u8],
    hello_zeroed: &[u8],
) -> Option<[u8; 16]> {
    use aes_gcm::aead::{Aead, Payload};
    if session_id.len() != 32 {
        return None;
    }
    let pt = aes_gcm(auth)
        .decrypt(
            aes_gcm::Nonce::from_slice(&client_random[20..32]),
            Payload {
                msg: session_id,
                aad: hello_zeroed,
            },
        )
        .ok()?;
    pt.try_into().ok()
}

pub fn hmac_sha512(key: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Predetermined randomness / kx (thread-local, synchronous construction only)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Predetermined {
    session_id: [u8; 32],
    seed: [u8; 2],
    random: [u8; 32],
    x25519_priv: [u8; 32],
    mlkem_seed: [u8; 64],
}

struct PredState {
    queue: [u8; 66], // session_id || seed || random, in rustls fill order
    offset: usize,
    overflow: bool,
    hybrid_starts: usize,
    x25519_starts: usize,
    x25519_priv: [u8; 32],
    mlkem_seed: [u8; 64],
}

thread_local! {
    static PREDETERMINED: RefCell<Option<PredState>> = const { RefCell::new(None) };
}

struct PredGuard {
    prev: Option<PredState>,
}

impl PredGuard {
    fn install(p: &Predetermined) -> Self {
        let mut queue = [0u8; 66];
        queue[..32].copy_from_slice(&p.session_id);
        queue[32..34].copy_from_slice(&p.seed);
        queue[34..66].copy_from_slice(&p.random);
        let state = PredState {
            queue,
            offset: 0,
            overflow: false,
            hybrid_starts: 0,
            x25519_starts: 0,
            x25519_priv: p.x25519_priv,
            mlkem_seed: p.mlkem_seed,
        };
        let prev = PREDETERMINED.with(|c| c.borrow_mut().replace(state));
        Self { prev }
    }

    /// (queue fully consumed exactly, hybrid started, overflowed)
    fn stats(&self) -> (bool, bool, bool) {
        PREDETERMINED.with(|c| match &*c.borrow() {
            Some(st) => (st.offset == 66, st.hybrid_starts > 0, st.overflow),
            None => (false, false, true),
        })
    }
}

impl Drop for PredGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        PREDETERMINED.with(|c| *c.borrow_mut() = prev);
    }
}

#[derive(Debug)]
struct RealityRandom;
static REALITY_RANDOM: RealityRandom = RealityRandom;

impl SecureRandom for RealityRandom {
    fn fill(&self, buf: &mut [u8]) -> std::result::Result<(), GetRandomFailed> {
        let served = PREDETERMINED.with(|c| {
            let mut cell = c.borrow_mut();
            match &mut *cell {
                Some(st) => {
                    if st.offset + buf.len() <= st.queue.len() {
                        buf.copy_from_slice(&st.queue[st.offset..st.offset + buf.len()]);
                        st.offset += buf.len();
                        Some(Ok(()))
                    } else {
                        // Unexpected extra fill during ClientHello
                        // construction: fail closed instead of silently
                        // breaking two-pass determinism.
                        st.overflow = true;
                        Some(Err(GetRandomFailed))
                    }
                }
                None => None,
            }
        });
        match served {
            Some(r) => r,
            None => {
                rand::rngs::OsRng.fill_bytes(buf);
                Ok(())
            }
        }
    }
}

fn predetermined_kx(hybrid: bool) -> Option<([u8; 32], [u8; 64])> {
    PREDETERMINED.with(|c| {
        let mut cell = c.borrow_mut();
        cell.as_mut().map(|st| {
            if hybrid {
                st.hybrid_starts += 1;
            } else {
                st.x25519_starts += 1;
            }
            (st.x25519_priv, st.mlkem_seed)
        })
    })
}

fn fresh_x25519_priv() -> [u8; 32] {
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

// --- X25519 group -----------------------------------------------------------

#[derive(Debug)]
struct X25519Group;
static X25519_GROUP: X25519Group = X25519Group;

struct ActiveX25519 {
    priv_key: [u8; 32],
    pub_key: [u8; 32],
}

impl ActiveKeyExchange for ActiveX25519 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| rustls::Error::General("x25519: bad peer share length".into()))?;
        let shared = x25519_shared(self.priv_key, peer)
            .ok_or_else(|| rustls::Error::General("x25519: non-contributory peer share".into()))?;
        Ok(SharedSecret::from(&shared[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let priv_key = predetermined_kx(false)
            .map(|(x, _)| x)
            .unwrap_or_else(fresh_x25519_priv);
        Ok(Box::new(ActiveX25519 {
            pub_key: x25519(priv_key, X25519_BASEPOINT_BYTES),
            priv_key,
        }))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
}

// --- X25519MLKEM768 hybrid group --------------------------------------------

#[derive(Debug)]
struct HybridGroup;
static HYBRID_GROUP: HybridGroup = HybridGroup;

struct ActiveHybrid {
    mlkem_seed: [u8; 64],
    x25519_priv: [u8; 32],
    x25519_pub: [u8; 32],
    pub_key: Vec<u8>, // ML-KEM ek (1184) || X25519 pub (32)
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        if peer_pub_key.len() != 1088 + 32 {
            return Err(rustls::Error::General(
                "X25519MLKEM768: bad server share length".into(),
            ));
        }
        let ct = MlKemCiphertext::<MlKem768>::try_from(&peer_pub_key[..1088])
            .map_err(|_| rustls::Error::General("X25519MLKEM768: bad ciphertext".into()))?;
        let dk = DecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(self.mlkem_seed));
        let mlkem_ss = dk.decapsulate(&ct);
        let peer_x: [u8; 32] = peer_pub_key[1088..].try_into().unwrap();
        let x_ss = x25519_shared(self.x25519_priv, peer_x).ok_or_else(|| {
            rustls::Error::General("X25519MLKEM768: non-contributory X25519 share".into())
        })?;
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(mlkem_ss.as_slice());
        secret.extend_from_slice(&x_ss);
        Ok(SharedSecret::from(&secret[..]))
    }
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.x25519_pub))
    }
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| rustls::Error::General("x25519: bad peer share length".into()))?;
        let shared = x25519_shared(self.x25519_priv, peer)
            .ok_or_else(|| rustls::Error::General("x25519: non-contributory peer share".into()))?;
        Ok(SharedSecret::from(&shared[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl SupportedKxGroup for HybridGroup {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let (x25519_priv, mlkem_seed) = predetermined_kx(true).unwrap_or_else(|| {
            let mut seed = [0u8; 64];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            (fresh_x25519_priv(), seed)
        });
        let dk = DecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(mlkem_seed));
        let ek = dk.encapsulation_key().to_bytes();
        let x25519_pub = x25519(x25519_priv, X25519_BASEPOINT_BYTES);
        let mut pub_key = Vec::with_capacity(1184 + 32);
        pub_key.extend_from_slice(ek.as_slice());
        pub_key.extend_from_slice(&x25519_pub);
        Ok(Box::new(ActiveHybrid {
            mlkem_seed,
            x25519_priv,
            x25519_pub,
            pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, rustls::Error> {
        // Server side: encapsulate to the client's ek, fresh X25519.
        if peer_pub_key.len() != 1184 + 32 {
            return Err(rustls::Error::General(
                "X25519MLKEM768: bad client share length".into(),
            ));
        }
        let ek_arr = MlKemKey::<EncapsulationKey<MlKem768>>::try_from(&peer_pub_key[..1184])
            .map_err(|_| rustls::Error::General("X25519MLKEM768: bad encapsulation key".into()))?;
        let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| {
            rustls::Error::General("X25519MLKEM768: invalid encapsulation key".into())
        })?;
        let (ct, mlkem_ss) = ek.encapsulate();
        let x25519_priv = fresh_x25519_priv();
        let x25519_pub = x25519(x25519_priv, X25519_BASEPOINT_BYTES);
        let peer_x: [u8; 32] = peer_pub_key[1184..].try_into().unwrap();
        let x_ss = x25519_shared(x25519_priv, peer_x).ok_or_else(|| {
            rustls::Error::General("X25519MLKEM768: non-contributory X25519 share".into())
        })?;
        let mut pub_key = Vec::with_capacity(1088 + 32);
        pub_key.extend_from_slice(ct.as_slice());
        pub_key.extend_from_slice(&x25519_pub);
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(mlkem_ss.as_slice());
        secret.extend_from_slice(&x_ss);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(&secret[..]),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

#[allow(deprecated)] // ring provider + our own X25519MLKEM768 group
fn provider_with_groups(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    let mut p = crate::tls_util::ring_provider();
    p.kx_groups = groups;
    p.secure_random = &REALITY_RANDOM;
    Arc::new(p)
}

fn client_provider() -> Arc<CryptoProvider> {
    provider_with_groups(vec![&HYBRID_GROUP, &X25519_GROUP])
}

#[derive(Debug)]
struct BothShares;
static BOTH_SHARES: BothShares = BothShares;

impl KeyShareSelector for BothShares {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        // Always both shares, hybrid first (provider order). A kx hint must
        // not drop the hybrid share: current Xray servers require it.
        KeyShareSelection::new().with(0).with(1)
    }
}

// ---------------------------------------------------------------------------
// Leaf cert DER parsing / temp cert
// ---------------------------------------------------------------------------

struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    /// Read one TLV, returning (tag, content, full_tlv).
    fn tlv(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let start = self.pos;
        let tag = *self.buf.get(self.pos)?;
        self.pos += 1;
        let first_len = *self.buf.get(self.pos)?;
        self.pos += 1;
        let len = if first_len & 0x80 == 0 {
            first_len as usize
        } else {
            let n = (first_len & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            let mut l = 0usize;
            for _ in 0..n {
                l = (l << 8) | *self.buf.get(self.pos)? as usize;
                self.pos += 1;
            }
            l
        };
        let content = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some((tag, content, &self.buf[start..self.pos]))
    }
}

/// Extract (Ed25519 public key, outer signature) from a leaf cert DER.
/// Returns None unless SPKI algorithm is Ed25519 (OID 1.3.101.112) with a
/// 32-byte key and the outer signature is a 64-byte BIT STRING.
pub fn parse_leaf_ed25519(der: &[u8]) -> Option<([u8; 32], [u8; 64])> {
    let mut top = DerReader::new(der);
    let (tag, cert_body, _) = top.tlv()?;
    if tag != 0x30 || top.pos != der.len() {
        return None;
    }
    let mut cert = DerReader::new(cert_body);
    let (tag, tbs, _) = cert.tlv()?;
    if tag != 0x30 {
        return None;
    }
    let (_tag, _alg, _) = cert.tlv()?; // signature algorithm
    let (tag, sig_bits, _) = cert.tlv()?;
    if tag != 0x03 || sig_bits.len() != 65 || sig_bits[0] != 0 {
        return None;
    }
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&sig_bits[1..]);

    // TBSCertificate: [0] version (optional), serial, signature, issuer,
    // validity, subject, subjectPublicKeyInfo, ...
    let mut t = DerReader::new(tbs);
    let (mut tag, mut content, _) = t.tlv()?;
    if tag == 0xa0 {
        let next = t.tlv()?;
        tag = next.0;
        content = next.1;
    }
    if tag != 0x02 {
        return None; // serial
    }
    let _ = content;
    t.tlv()?; // signature alg
    t.tlv()?; // issuer
    t.tlv()?; // validity
    t.tlv()?; // subject
    let (tag, spki, _) = t.tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut sp = DerReader::new(spki);
    let (tag, alg, _) = sp.tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut a = DerReader::new(alg);
    let (tag, oid, _) = a.tlv()?;
    // 1.3.101.112 encoded: 2b 65 70
    if tag != 0x06 || oid != [0x2b, 0x65, 0x70] {
        return None;
    }
    let (tag, key_bits, _) = sp.tlv()?;
    if tag != 0x03 || key_bits.len() != 33 || key_bits[0] != 0 {
        return None;
    }
    let mut pub_key = [0u8; 32];
    pub_key.copy_from_slice(&key_bits[1..]);
    Some((pub_key, signature))
}

/// Build the per-connection temp Ed25519 cert with its outer signature
/// patched to HMAC-SHA512(auth, pubkey). Returns (cert DER, PKCS#8 key DER).
pub fn make_temp_cert(auth: &[u8; 32], server_name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .map_err(|e| anyhow!("reality temp key: {e}"))?;
    let mut params =
        rcgen::CertificateParams::new(vec![server_name.to_string()]).unwrap_or_else(|_| {
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("empty SAN params")
        });
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, server_name);
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow!("reality temp cert: {e}"))?;
    let mut der = cert.der().to_vec();
    let pub_key: [u8; 32] = key_pair
        .public_key_raw()
        .try_into()
        .map_err(|_| anyhow!("reality temp key: unexpected public key length"))?;
    let patched = hmac_sha512(auth, &pub_key);
    if der.len() < 64 {
        return Err(anyhow!("reality temp cert: DER too short"));
    }
    let n = der.len();
    der[n - 64..].copy_from_slice(&patched);
    // Self-check: the patched DER must parse back to (pubkey, HMAC).
    match parse_leaf_ed25519(&der) {
        Some((p, sig)) if p == pub_key && ct_eq(&sig, &patched) => {}
        _ => return Err(anyhow!("reality temp cert: DER patch self-check failed")),
    }
    Ok((der, key_pair.serialize_der()))
}

// ---------------------------------------------------------------------------
// Client cert verifier
// ---------------------------------------------------------------------------

struct RealityVerifier {
    auth: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for RealityVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some((pub_key, signature)) = parse_leaf_ed25519(end_entity.as_ref()) {
            if ct_eq(&hmac_sha512(&self.auth, &pub_key), &signature) {
                return Ok(ServerCertVerified::assertion());
            }
        }
        // Real dest cert (auth failed / MITM): no spider, just error, and
        // never send proxy traffic over this connection.
        Err(rustls::Error::General(
            "REALITY verification failed (server did not prove REALITY auth; spider unsupported)"
                .into(),
        ))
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
            &self.provider.signature_verification_algorithms,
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
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self
            .provider
            .signature_verification_algorithms
            .supported_schemes();
        if !schemes.contains(&SignatureScheme::ED25519) {
            schemes.push(SignatureScheme::ED25519);
        }
        schemes
    }
}

// ---------------------------------------------------------------------------
// ClientHello parsing (server peek + client pass-1 assertion)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct ClientHello {
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub supported_versions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub key_shares: Vec<(u16, Vec<u8>)>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], String> {
        let out = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or_else(|| "clienthello: truncated".to_string())?;
        self.pos += n;
        Ok(out)
    }
    fn u8(&mut self) -> std::result::Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> std::result::Result<u16, String> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec_u8(&mut self) -> std::result::Result<&'a [u8], String> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec_u16(&mut self) -> std::result::Result<&'a [u8], String> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

/// Parse a complete ClientHello handshake message (type byte + 3-byte length
/// + body).
pub fn parse_client_hello(hs: &[u8]) -> std::result::Result<ClientHello, String> {
    if hs.len() < 4 || hs[0] != 1 {
        return Err("clienthello: not a ClientHello handshake message".into());
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if body_len + 4 != hs.len() {
        return Err("clienthello: handshake length mismatch".into());
    }
    let mut r = Reader::new(&hs[4..]);
    let _legacy_version = r.u16()?;
    let mut ch = ClientHello::default();
    ch.random.copy_from_slice(r.take(32)?);
    ch.session_id = r.vec_u8()?.to_vec();
    let suites = r.vec_u16()?;
    let (suite_chunks, suite_rem) = suites.as_chunks::<2>();
    if !suite_rem.is_empty() {
        return Err("clienthello: odd cipher_suites length".into());
    }
    ch.cipher_suites = suite_chunks
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    let _compression = r.vec_u8()?;
    if r.remaining() == 0 {
        return Ok(ch); // pre-TLS1.3 hello without extensions
    }
    let exts = r.vec_u16()?;
    let mut er = Reader::new(exts);
    let mut seen: Vec<u16> = Vec::new();
    while er.remaining() > 0 {
        let ext_type = er.u16()?;
        let data = er.vec_u16()?;
        if seen.contains(&ext_type) {
            return Err(format!("clienthello: duplicate extension {ext_type}"));
        }
        seen.push(ext_type);
        match ext_type {
            0 => {
                // server_name: list len u16, entries type u8 + name vec_u16
                let mut sr = Reader::new(data);
                let list = sr.vec_u16()?;
                let mut lr = Reader::new(list);
                while lr.remaining() > 0 {
                    let name_type = lr.u8()?;
                    let name = lr.vec_u16()?;
                    if name_type == 0 && ch.sni.is_none() {
                        ch.sni = Some(
                            String::from_utf8(name.to_vec())
                                .map_err(|_| "clienthello: SNI is not UTF-8".to_string())?,
                        );
                    }
                }
            }
            10 => {
                let mut gr = Reader::new(data);
                let list = gr.vec_u16()?;
                let (chunks, rem) = list.as_chunks::<2>();
                if !rem.is_empty() {
                    return Err("clienthello: odd supported_groups length".into());
                }
                ch.supported_groups = chunks.iter().map(|c| u16::from_be_bytes(*c)).collect();
            }
            13 => {
                let mut gr = Reader::new(data);
                let list = gr.vec_u16()?;
                let (chunks, rem) = list.as_chunks::<2>();
                if !rem.is_empty() {
                    return Err("clienthello: odd signature_algorithms length".into());
                }
                ch.signature_algorithms = chunks.iter().map(|c| u16::from_be_bytes(*c)).collect();
            }
            16 => {
                let mut ar = Reader::new(data);
                let list = ar.vec_u16()?;
                let mut lr = Reader::new(list);
                while lr.remaining() > 0 {
                    ch.alpn.push(lr.vec_u8()?.to_vec());
                }
            }
            43 => {
                let mut vr = Reader::new(data);
                let list = vr.vec_u8()?;
                let (chunks, rem) = list.as_chunks::<2>();
                if !rem.is_empty() {
                    return Err("clienthello: odd supported_versions length".into());
                }
                ch.supported_versions = chunks.iter().map(|c| u16::from_be_bytes(*c)).collect();
            }
            51 => {
                let mut kr = Reader::new(data);
                let list = kr.vec_u16()?;
                let mut lr = Reader::new(list);
                while lr.remaining() > 0 {
                    let group = lr.u16()?;
                    let share = lr.vec_u16()?.to_vec();
                    ch.key_shares.push((group, share));
                }
            }
            _ => {}
        }
    }
    Ok(ch)
}

enum Assembly {
    Complete(Vec<u8>),
    Incomplete,
    Invalid,
}

/// Try to assemble a complete ClientHello handshake message from raw TLS
/// records (handles fragmentation across records).
fn try_assemble(raw: &[u8]) -> Assembly {
    let mut hs: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    loop {
        if hs.len() >= 4 {
            if hs[0] != 1 {
                return Assembly::Invalid;
            }
            let total = 4 + (((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize);
            if total > MAX_CLIENT_HELLO {
                return Assembly::Invalid;
            }
            if hs.len() >= total {
                hs.truncate(total);
                return Assembly::Complete(hs);
            }
        }
        if raw.len() - pos < 5 {
            return Assembly::Incomplete;
        }
        let rec_type = raw[pos];
        let rec_ver_major = raw[pos + 1];
        let rec_len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        if rec_type != 22 || rec_ver_major != 3 || rec_len > 18432 {
            return Assembly::Invalid;
        }
        if raw.len() - pos - 5 < rec_len {
            return Assembly::Incomplete;
        }
        hs.extend_from_slice(&raw[pos + 5..pos + 5 + rec_len]);
        pos += 5 + rec_len;
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

struct PreparedClient {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    predetermined: Predetermined,
}

fn build_client_config(cfg: &ClientCfg, auth: [u8; 32]) -> Result<Arc<ClientConfig>> {
    let provider = client_provider();
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("reality tls versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RealityVerifier { auth, provider }))
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.kx_selector = &BOTH_SHARES;
    config.alpn_protocols = cfg.alpn.clone();
    // Accept no-ALPN (REALITY server selects none); still reject an ALPN we
    // did not offer.
    config.check_selected_alpn = true;
    Ok(Arc::new(config))
}

/// Drain the ClientHello handshake message out of a throwaway connection.
fn drain_client_hello(conn: &mut ClientConnection) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    while conn.wants_write() {
        let n = conn
            .write_tls(&mut raw)
            .map_err(|e| anyhow!("reality pass-1 write_tls: {e}"))?;
        if n == 0 {
            break;
        }
    }
    match try_assemble(&raw) {
        Assembly::Complete(hs) => Ok(hs),
        _ => Err(anyhow!(
            "reality: pass-1 ClientHello did not assemble from rustls output"
        )),
    }
}

fn prepare_client(cfg: &ClientCfg, default_sni: &str) -> Result<PreparedClient> {
    let sni = cfg
        .server_name
        .clone()
        .unwrap_or_else(|| default_sni.to_string());
    if sni.is_empty() {
        return Err(anyhow!("tls.reality: empty server_name and no default SNI"));
    }
    let server_name =
        ServerName::try_from(sni.clone()).map_err(|_| anyhow!("tls.reality: bad SNI {sni}"))?;

    let x25519_priv = fresh_x25519_priv();
    let x25519_pub = x25519(x25519_priv, X25519_BASEPOINT_BYTES);
    let mut mlkem_seed = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut mlkem_seed);
    let mut random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let mut seed = [0u8; 2];
    rand::rngs::OsRng.fill_bytes(&mut seed);

    let shared = x25519_shared(x25519_priv, cfg.public_key)
        .ok_or_else(|| anyhow!("tls.reality.public_key: non-contributory X25519 public key"))?;
    let auth = auth_key(&shared, &random);
    let config = build_client_config(cfg, auth)?;

    // Pass 1: zero session_id, drain + assert the exact hello rustls emits.
    let pass1 = Predetermined {
        session_id: [0u8; 32],
        seed,
        random,
        x25519_priv,
        mlkem_seed,
    };
    let hello_zeroed = {
        let guard = PredGuard::install(&pass1);
        let mut conn = ClientConnection::new(config.clone(), server_name.clone())
            .map_err(|e| anyhow!("reality pass-1 ClientConnection: {e}"))?;
        let (consumed, hybrid_started, overflow) = guard.stats();
        if !consumed || !hybrid_started || overflow {
            return Err(anyhow!(
                "reality: rustls ClientHello construction changed (predetermined randomness not consumed as expected); refusing to continue"
            ));
        }
        drain_client_hello(&mut conn)?
    };
    // Assert pass-1 hello contents (fail closed on rustls changes).
    if hello_zeroed.len() < 71 || hello_zeroed[38] != 32 || hello_zeroed[39..71] != [0u8; 32] {
        return Err(anyhow!(
            "reality: pass-1 session_id is not 32 zero bytes at offset 39"
        ));
    }
    let parsed = parse_client_hello(&hello_zeroed)
        .map_err(|e| anyhow!("reality: pass-1 ClientHello parse failed: {e}"))?;
    if parsed.random != random {
        return Err(anyhow!("reality: pass-1 client random mismatch"));
    }
    if parsed.supported_versions != [0x0304] {
        return Err(anyhow!(
            "reality: pass-1 supported_versions is not TLS 1.3 only: {:04x?}",
            parsed.supported_versions
        ));
    }
    let share_groups: Vec<u16> = parsed.key_shares.iter().map(|(g, _)| *g).collect();
    if share_groups != [GROUP_X25519MLKEM768, GROUP_X25519] {
        return Err(anyhow!(
            "reality: pass-1 key shares are not [X25519MLKEM768, X25519]: {share_groups:04x?}"
        ));
    }
    let hybrid_share = &parsed.key_shares[0].1;
    let plain_share = &parsed.key_shares[1].1;
    if hybrid_share.len() != 1184 + 32 || plain_share.len() != 32 {
        return Err(anyhow!("reality: pass-1 key share lengths wrong"));
    }
    if hybrid_share[1184..] != x25519_pub || plain_share[..] != x25519_pub {
        return Err(anyhow!(
            "reality: pass-1 hybrid component / plain share is not the predetermined X25519 ephemeral"
        ));
    }
    if !parsed.signature_algorithms.contains(&0x0807) {
        return Err(anyhow!(
            "reality: pass-1 signature_algorithms does not include ed25519"
        ));
    }
    if let Some(hello_sni) = &parsed.sni {
        if hello_sni != &sni {
            return Err(anyhow!("reality: pass-1 SNI mismatch"));
        }
    }

    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let plaintext = session_plaintext(unix_secs, cfg.short_id);
    let session_id = seal_session_id(&auth, &random, &plaintext, &hello_zeroed);

    Ok(PreparedClient {
        config,
        server_name,
        predetermined: Predetermined {
            session_id,
            seed,
            random,
            x25519_priv,
            mlkem_seed,
        },
    })
}

async fn client_connect<IO>(
    stream: IO,
    tls_cfg: &Value,
    default_sni: &str,
) -> Result<tokio_rustls::client::TlsStream<IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    crate::tls_util::validate_utls(tls_cfg)?;
    crate::tls_util::warn_utls_reality_if_enabled(tls_cfg);
    let cfg = parse_client_cfg(tls_cfg)?;
    let prepared = prepare_client(&cfg, default_sni)?;
    let connector = tokio_rustls::TlsConnector::from(prepared.config);
    // tokio-rustls connect() builds the ClientConnection synchronously, so
    // the predetermined guard only needs to cover this call, not the await.
    let (connect_fut, stats) = {
        let guard = PredGuard::install(&prepared.predetermined);
        let fut = connector.connect(prepared.server_name, stream);
        let stats = guard.stats();
        (fut, stats)
    };
    let (consumed, hybrid_started, overflow) = stats;
    if !consumed || !hybrid_started || overflow {
        return Err(anyhow!(
            "reality: rustls ClientHello construction changed on the real pass; refusing to continue"
        ));
    }
    connect_fut
        .await
        .map_err(|e| anyhow!("reality client handshake: {e}"))
}

/// REALITY client handshake over an already-connected stream.
pub async fn client(stream: BoxStream, tls_cfg: &Value, default_sni: &str) -> Result<BoxStream> {
    Ok(Box::pin(
        client_connect(stream, tls_cfg, default_sni).await?,
    ))
}

/// REALITY client handshake for VLESS Vision: rustls over a record-gated
/// reader, extractable for `CommandPaddingDirect (0x02)` raw splice.
pub async fn client_vision(
    stream: BoxStream,
    tls_cfg: &Value,
    default_sni: &str,
) -> Result<VisionWire> {
    let tls = client_connect(RecordGatedStream::new(stream), tls_cfg, default_sni).await?;
    Ok(VisionWire::Client(tls))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub enum ServerOutcome {
    /// Authenticated: TLS terminated, proxy protocol may run on this stream.
    Stream(BoxStream),
    /// Unauthenticated: connection was spliced to the dest and has ended.
    /// Caller must not run any proxy parsing.
    Proxied,
}

/// Force Ed25519 CertificateVerify signing even when the client did not
/// offer ed25519 (browser uTLS profiles omit it; REALITY always uses it).
#[derive(Debug)]
struct ForceEd25519(Arc<dyn SigningKey>);

impl SigningKey for ForceEd25519 {
    fn choose_scheme(&self, _offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        self.0.choose_scheme(&[SignatureScheme::ED25519])
    }
    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

/// Authenticate a parsed ClientHello; returns the auth key on success.
fn authenticate(cfg: &ServerCfg, ch: &ClientHello, hs: &[u8]) -> Option<[u8; 32]> {
    if !ch.supported_versions.contains(&0x0304) {
        return None;
    }
    if ch.sni.as_deref() != Some(cfg.server_name.as_str()) {
        return None;
    }
    if ch.session_id.len() != 32 {
        return None;
    }
    // Key-share selection: plain X25519 preferred, else hybrid component.
    // Duplicate plain or duplicate hybrid share is an auth failure.
    let mut plain: Option<&[u8]> = None;
    let mut hybrid: Option<&[u8]> = None;
    for (group, share) in &ch.key_shares {
        match *group {
            GROUP_X25519 => {
                if plain.is_some() {
                    return None;
                }
                plain = Some(share);
            }
            GROUP_X25519MLKEM768 => {
                if hybrid.is_some() {
                    return None;
                }
                hybrid = Some(share);
            }
            _ => {}
        }
    }
    if let Some(h) = hybrid {
        if h.len() != 1184 + 32 {
            return None;
        }
    }
    let selected_pub: [u8; 32] = match plain {
        Some(p) => p.try_into().ok()?,
        None => hybrid?[1184..].try_into().ok()?,
    };
    let shared = x25519_shared(cfg.private_key, selected_pub)?;
    let auth = auth_key(&shared, &ch.random);
    let mut hello_zeroed = hs.to_vec();
    if hello_zeroed.len() < 71 || hello_zeroed[38] != 32 {
        return None;
    }
    hello_zeroed[39..71].fill(0);
    let plaintext = open_session_id(&auth, &ch.random, &ch.session_id, &hello_zeroed)?;
    // plaintext: version[3], reserved, time BE u32, short_id[8]
    if let Some(max_diff) = cfg.max_time_difference {
        let client_time = u32::from_be_bytes(plaintext[4..8].try_into().unwrap()) as i64;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if (now - client_time).unsigned_abs() > max_diff.as_secs() {
            return None;
        }
    }
    let short_id = &plaintext[8..16];
    if !cfg.short_ids.iter().any(|id| ct_eq(id, short_id)) {
        return None;
    }
    Some(auth)
}

async fn splice_to_dest(mut client: BoxStream, raw: Vec<u8>, cfg: &ServerCfg) -> Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    let dest = if let Ok(ip) = cfg.dest_host.parse::<std::net::IpAddr>() {
        Addr::Socket(std::net::SocketAddr::new(ip, cfg.dest_port))
    } else {
        Addr::Domain(cfg.dest_host.clone(), cfg.dest_port)
    };
    let permit = crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    let addr = dest
        .resolve()
        .await
        .map_err(|e| anyhow!("reality dest resolve {}: {e}", cfg.dest_host))?;
    let mut upstream = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| anyhow!("reality dest dial {} timed out", cfg.dest_host))?
    .map_err(|e| anyhow!("reality dest dial {}: {e}", cfg.dest_host))?;
    upstream.write_all(&raw).await?;
    upstream.flush().await?;
    match crate::relay::relay_bidirectional_with_permit(&mut client, &mut upstream, permit).await {
        Ok(_) => {}
        Err(e) => tracing::debug!("reality splice ended: {e}"),
    }
    Ok(())
}

enum ServerPrepare {
    /// Unauthenticated: already spliced to the dest and ended.
    Proxied,
    /// Authenticated: terminate TLS with this acceptor over
    /// `PrefixStream(raw, stream)`.
    Accept {
        acceptor: tokio_rustls::TlsAcceptor,
        raw: Vec<u8>,
        stream: BoxStream,
    },
}

/// Peek + authenticate + build the per-connection acceptor. Shared by
/// [`server`] and [`server_vision`]; only the stream handed to rustls
/// differs (plain prefix stream vs record-gated prefix stream).
async fn server_prepare(mut stream: BoxStream, tls_cfg: &Value) -> Result<ServerPrepare> {
    let cfg = parse_server_cfg(tls_cfg)?;

    // Peek until a full ClientHello is assembled (cap 64 KiB, keep raw).
    let mut raw: Vec<u8> = Vec::new();
    let mut hello: Option<Vec<u8>> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        match try_assemble(&raw) {
            Assembly::Complete(hs) => {
                hello = Some(hs);
                break;
            }
            Assembly::Invalid => break,
            Assembly::Incomplete => {
                if raw.len() >= MAX_CLIENT_HELLO {
                    break;
                }
            }
        }
        let mut buf = [0u8; 8192];
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break, // EOF
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            Ok(Err(_)) => break, // read error: splice what we have
            Err(_) => break,     // timeout: splice what we have
        }
    }

    let parsed = hello
        .as_ref()
        .and_then(|hs| parse_client_hello(hs).ok().map(|ch| (ch, hs.clone())));
    let auth = parsed
        .as_ref()
        .and_then(|(ch, hs)| authenticate(&cfg, ch, hs));

    let (ch, auth) = match (parsed, auth) {
        (Some((ch, _hs)), Some(auth)) => (ch, auth),
        _ => {
            splice_to_dest(stream, raw, &cfg).await?;
            return Ok(ServerPrepare::Proxied);
        }
    };

    // Authenticated: terminate TLS ourselves.
    let (cert_der, key_der) = make_temp_cert(&auth, &cfg.server_name)?;
    // Restrict kx groups to shares the client actually sent, so rustls
    // never forces HelloRetryRequest for a group without a share (e.g.
    // plain-X25519-only sing-box client whose supported_groups lists the
    // hybrid). When both shares are present, rustls rank prefers hybrid.
    let mut groups: Vec<&'static dyn SupportedKxGroup> = Vec::new();
    if ch
        .key_shares
        .iter()
        .any(|(g, _)| *g == GROUP_X25519MLKEM768)
    {
        groups.push(&HYBRID_GROUP);
    }
    if ch.key_shares.iter().any(|(g, _)| *g == GROUP_X25519) {
        groups.push(&X25519_GROUP);
    }
    if groups.is_empty() {
        // authenticate() already required a usable share; defensive.
        splice_to_dest(stream, raw, &cfg).await?;
        return Ok(ServerPrepare::Proxied);
    }
    let provider = provider_with_groups(groups);
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)))
        .map_err(|e| anyhow!("reality temp key load: {e}"))?;
    let certified = CertifiedKey::new(
        vec![CertificateDer::from(cert_der)],
        Arc::new(ForceEd25519(signing_key)),
    );
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("reality tls versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    config.alpn_protocols = Vec::new(); // REALITY server selects no ALPN
    config.send_tls13_tickets = 0;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    Ok(ServerPrepare::Accept {
        acceptor,
        raw,
        stream,
    })
}

/// REALITY server handshake over an accepted stream.
pub async fn server(stream: BoxStream, tls_cfg: &Value) -> Result<ServerOutcome> {
    match server_prepare(stream, tls_cfg).await? {
        ServerPrepare::Proxied => Ok(ServerOutcome::Proxied),
        ServerPrepare::Accept {
            acceptor,
            raw,
            stream,
        } => {
            let prefix = crate::transport::PrefixStream::wrap(raw, stream);
            let tls = tokio::time::timeout(Duration::from_secs(15), acceptor.accept(prefix))
                .await
                .map_err(|_| anyhow!("reality server handshake timed out"))?
                .map_err(|e| anyhow!("reality server handshake: {e}"))?;
            Ok(ServerOutcome::Stream(Box::pin(tls)))
        }
    }
}

pub enum ServerOutcomeVision {
    /// Authenticated: TLS terminated, extractable for Vision direct splice.
    Stream(Box<VisionWire>),
    /// Unauthenticated: connection was spliced to the dest and has ended.
    Proxied,
}

/// REALITY server handshake for VLESS Vision: rustls over a record-gated
/// prefix stream. The peeked ClientHello bytes replay through the gate;
/// any prefix bytes rustls has not consumed stay in the extracted raw
/// stream (prefix yields them before the socket), so extraction is exact.
pub async fn server_vision(stream: BoxStream, tls_cfg: &Value) -> Result<ServerOutcomeVision> {
    match server_prepare(stream, tls_cfg).await? {
        ServerPrepare::Proxied => Ok(ServerOutcomeVision::Proxied),
        ServerPrepare::Accept {
            acceptor,
            raw,
            stream,
        } => {
            let prefix = crate::transport::PrefixStream::wrap(raw, stream);
            let gated = RecordGatedStream::new(prefix);
            let tls = tokio::time::timeout(Duration::from_secs(15), acceptor.accept(gated))
                .await
                .map_err(|_| anyhow!("reality server handshake timed out"))?
                .map_err(|e| anyhow!("reality server handshake: {e}"))?;
            Ok(ServerOutcomeVision::Stream(Box::new(VisionWire::Server(
                tls,
            ))))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests (in-process only; no external network)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_keypair() -> ([u8; 32], [u8; 32]) {
        let priv_key = [7u8; 32];
        (priv_key, x25519(priv_key, X25519_BASEPOINT_BYTES))
    }

    fn client_tls(pub_key: [u8; 32], short_id: &str) -> Value {
        json!({
            "enabled": true,
            "server_name": "example.com",
            "utls": {"enabled": true, "fingerprint": "chrome"},
            "reality": {
                "enabled": true,
                "public_key": URL_SAFE_NO_PAD.encode(pub_key),
                "short_id": short_id
            }
        })
    }

    fn server_tls(priv_key: [u8; 32], short_ids: Vec<&str>, dest_port: u16) -> Value {
        json!({
            "enabled": true,
            "server_name": "example.com",
            "reality": {
                "enabled": true,
                "handshake": {"server": "127.0.0.1", "server_port": dest_port},
                "private_key": URL_SAFE_NO_PAD.encode(priv_key),
                "short_id": short_ids,
                "max_time_difference": "1m"
            }
        })
    }

    #[test]
    fn short_id_padding_and_validation() {
        assert_eq!(parse_short_id("").unwrap(), [0u8; 8]);
        assert_eq!(
            parse_short_id("abcd").unwrap(),
            [0xab, 0xcd, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            parse_short_id("0123456789abcdef").unwrap(),
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert!(parse_short_id("abc").is_err()); // odd length
        assert!(parse_short_id("0123456789abcdef00").is_err()); // > 16 chars
        assert!(parse_short_id("zz").is_err()); // non-hex
    }

    #[test]
    fn key_and_duration_validation() {
        assert!(decode_key32(&URL_SAFE_NO_PAD.encode([1u8; 32]), "public_key").is_ok());
        assert!(decode_key32(&URL_SAFE_NO_PAD.encode([1u8; 31]), "public_key").is_err());
        assert!(decode_key32("!!!", "public_key").is_err());
        assert!(decode_key32("", "public_key").is_err());
        assert_eq!(parse_duration("").unwrap(), None);
        assert_eq!(parse_duration("0s").unwrap(), None);
        assert_eq!(parse_duration("1m").unwrap(), Some(Duration::from_secs(60)));
        assert_eq!(
            parse_duration("1m30s").unwrap(),
            Some(Duration::from_secs(90))
        );
        assert_eq!(
            parse_duration("500ms").unwrap(),
            Some(Duration::from_millis(500))
        );
        assert!(parse_duration("1x").is_err());
        assert!(parse_duration("m").is_err());
    }

    #[test]
    fn seal_open_roundtrip_and_tamper() {
        let (priv_key, pub_key) = test_keypair();
        let eph_priv = [9u8; 32];
        let eph_pub = x25519(eph_priv, X25519_BASEPOINT_BYTES);
        let random = [3u8; 32];
        let client_auth = auth_key(&x25519_shared(eph_priv, pub_key).unwrap(), &random);
        let server_auth = auth_key(&x25519_shared(priv_key, eph_pub).unwrap(), &random);
        assert_eq!(client_auth, server_auth);

        let hello = vec![1u8, 0, 0, 100];
        let pt = session_plaintext(1_700_000_000, parse_short_id("abcd").unwrap());
        assert_eq!(&pt[..3], &[26, 3, 27]);
        assert_eq!(pt[3], 0);
        assert_eq!(&pt[4..8], &1_700_000_000u32.to_be_bytes());
        let sealed = seal_session_id(&client_auth, &random, &pt, &hello);
        assert_eq!(
            open_session_id(&server_auth, &random, &sealed, &hello),
            Some(pt)
        );
        // Tampered AAD / ciphertext / auth all fail.
        assert_eq!(
            open_session_id(&server_auth, &random, &sealed, &[1u8, 0, 0, 101]),
            None
        );
        let mut bad = sealed;
        bad[0] ^= 1;
        assert_eq!(open_session_id(&server_auth, &random, &bad, &hello), None);
        assert_eq!(open_session_id(&[0u8; 32], &random, &sealed, &hello), None);
    }

    #[test]
    fn config_validation() {
        let (priv_key, pub_key) = test_keypair();
        assert!(parse_client_cfg(&client_tls(pub_key, "abcd")).is_ok());
        assert!(parse_server_cfg(&server_tls(priv_key, vec!["abcd"], 443)).is_ok());
        // Bad public key / short_id.
        let mut bad = client_tls(pub_key, "abcd");
        bad["reality"]["public_key"] = json!("AAAA");
        assert!(parse_client_cfg(&bad).is_err());
        assert!(parse_client_cfg(&client_tls(pub_key, "xyz")).is_err());
        // Server: missing handshake dest / server_name / private_key.
        let mut bad = server_tls(priv_key, vec!["abcd"], 443);
        bad["reality"].as_object_mut().unwrap().remove("handshake");
        assert!(parse_server_cfg(&bad).is_err());
        let mut bad = server_tls(priv_key, vec!["abcd"], 443);
        bad.as_object_mut().unwrap().remove("server_name");
        assert!(parse_server_cfg(&bad).is_err());
        let mut bad = server_tls(priv_key, vec!["abcd"], 443);
        bad["reality"]["max_time_difference"] = json!("soon");
        assert!(parse_server_cfg(&bad).is_err());
        // tls.enabled=false + reality.enabled=true is an error, not a bypass.
        let mut bad = client_tls(pub_key, "");
        bad["enabled"] = json!(false);
        assert!(parse_client_cfg(&bad).is_err());
        // ML-DSA requirement rejected explicitly.
        let mut bad = client_tls(pub_key, "");
        bad["reality"]["mldsa65_verify"] = json!("AAAA");
        assert!(parse_client_cfg(&bad).is_err());
        // Transport + kind validation.
        let v = json!({"type":"vless","tag":"out","tls":client_tls(pub_key,""),
                       "transport":{"type":"ws"}});
        assert!(validate_outbound(&v).is_err());
        let v = json!({"type":"vless","tag":"out","tls":client_tls(pub_key,"")});
        assert!(validate_outbound(&v).is_ok());
        let v = json!({"type":"shadowsocks","tag":"out","tls":client_tls(pub_key,"")});
        assert!(validate_outbound(&v).is_err());
        // Xray: REALITY supports raw/xhttp/grpc transports only.
        for tr in ["grpc", "xhttp", "splithttp", "tcp"] {
            let v = json!({"type":"vless","tag":"in","tls":server_tls(priv_key,vec![""],443),
                           "transport":{"type":tr}});
            assert!(validate_inbound(&v).is_ok(), "transport {tr}");
        }
        for tr in ["ws", "httpupgrade"] {
            let v = json!({"type":"vless","tag":"in","tls":server_tls(priv_key,vec![""],443),
                           "transport":{"type":tr}});
            assert!(validate_inbound(&v).is_err(), "transport {tr}");
        }
        let v = json!({"type":"socks","tag":"in","tls":server_tls(priv_key,vec![""],443)});
        assert!(validate_inbound(&v).is_err());
    }

    #[test]
    fn cert_der_parse_and_patch() {
        let auth = [5u8; 32];
        let (der, _key) = make_temp_cert(&auth, "example.com").unwrap();
        let (pub_key, signature) = parse_leaf_ed25519(&der).unwrap();
        assert_eq!(signature, hmac_sha512(&auth, &pub_key));
        assert_eq!(&der[der.len() - 64..], &signature[..]);
        // Wrong auth does not verify; garbage does not parse.
        assert_ne!(signature, hmac_sha512(&[6u8; 32], &pub_key));
        assert!(parse_leaf_ed25519(&[0x30, 0x00]).is_none());
        assert!(parse_leaf_ed25519(&[]).is_none());
    }

    /// Build a synthetic ClientHello handshake message for parser/auth tests.
    fn synthetic_hello(
        random: [u8; 32],
        session_id: [u8; 32],
        sni: &str,
        shares: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&random);
        body.push(32);
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
        body.extend_from_slice(&[0x01, 0x00]);
        let mut exts = Vec::new();
        // SNI
        let mut sni_ext = Vec::new();
        let name = sni.as_bytes();
        let list_len = 1 + 2 + name.len();
        sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        // supported_versions
        exts.extend_from_slice(&43u16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.extend_from_slice(&[2, 0x03, 0x04]);
        // key_share
        let mut ks = Vec::new();
        for (group, share) in shares {
            ks.extend_from_slice(&group.to_be_bytes());
            ks.extend_from_slice(&(share.len() as u16).to_be_bytes());
            ks.extend_from_slice(share);
        }
        exts.extend_from_slice(&51u16.to_be_bytes());
        exts.extend_from_slice(&((ks.len() + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        exts.extend_from_slice(&ks);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![1u8];
        let len = body.len();
        hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn clienthello_parser_and_auth_selection() {
        let (priv_key, pub_key) = test_keypair();
        let cfg = parse_server_cfg(&server_tls(priv_key, vec!["abcd"], 443)).unwrap();
        let eph_priv = [11u8; 32];
        let eph_pub = x25519(eph_priv, X25519_BASEPOINT_BYTES);
        let random = [4u8; 32];
        let auth = auth_key(&x25519_shared(eph_priv, pub_key).unwrap(), &random);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let pt = session_plaintext(now, parse_short_id("abcd").unwrap());

        // Plain share only.
        let shares = vec![(GROUP_X25519, eph_pub.to_vec())];
        let hello_zero = synthetic_hello(random, [0u8; 32], "example.com", &shares);
        let sealed = seal_session_id(&auth, &random, &pt, &hello_zero);
        let hello = synthetic_hello(random, sealed, "example.com", &shares);
        let ch = parse_client_hello(&hello).unwrap();
        assert_eq!(ch.sni.as_deref(), Some("example.com"));
        assert_eq!(ch.random, random);
        assert_eq!(ch.session_id, sealed);
        assert_eq!(ch.key_shares.len(), 1);
        assert_eq!(authenticate(&cfg, &ch, &hello), Some(auth));

        // Hybrid only: X25519 component is the last 32 bytes.
        let mut hybrid_share = vec![0xabu8; 1184];
        hybrid_share.extend_from_slice(&eph_pub);
        let shares = vec![(GROUP_X25519MLKEM768, hybrid_share)];
        let hello_zero = synthetic_hello(random, [0u8; 32], "example.com", &shares);
        let sealed = seal_session_id(&auth, &random, &pt, &hello_zero);
        let hello = synthetic_hello(random, sealed, "example.com", &shares);
        let ch = parse_client_hello(&hello).unwrap();
        assert_eq!(authenticate(&cfg, &ch, &hello), Some(auth));

        // Both shares: plain wins for auth (hybrid component differs).
        let mut hybrid_share = vec![0xabu8; 1184];
        hybrid_share.extend_from_slice(&[0x42u8; 32]);
        let shares = vec![
            (GROUP_X25519MLKEM768, hybrid_share),
            (GROUP_X25519, eph_pub.to_vec()),
        ];
        let hello_zero = synthetic_hello(random, [0u8; 32], "example.com", &shares);
        let sealed = seal_session_id(&auth, &random, &pt, &hello_zero);
        let hello = synthetic_hello(random, sealed, "example.com", &shares);
        let ch = parse_client_hello(&hello).unwrap();
        assert_eq!(authenticate(&cfg, &ch, &hello), Some(auth));

        // Duplicate plain share, wrong SNI, wrong short_id, stale time.
        let shares = vec![
            (GROUP_X25519, eph_pub.to_vec()),
            (GROUP_X25519, eph_pub.to_vec()),
        ];
        let hello = synthetic_hello(random, sealed, "example.com", &shares);
        let ch = parse_client_hello(&hello).unwrap();
        assert_eq!(authenticate(&cfg, &ch, &hello), None);

        let shares = vec![(GROUP_X25519, eph_pub.to_vec())];
        let hello_zero = synthetic_hello(random, [0u8; 32], "other.com", &shares);
        let sealed2 = seal_session_id(&auth, &random, &pt, &hello_zero);
        let hello = synthetic_hello(random, sealed2, "other.com", &shares);
        let ch = parse_client_hello(&hello).unwrap();
        assert_eq!(authenticate(&cfg, &ch, &hello), None);

        let bad_pt = session_plaintext(now, parse_short_id("1234").unwrap());
        let hello_zero = synthetic_hello(random, [0u8; 32], "example.com", &shares);
        let sealed3 = seal_session_id(&auth, &random, &bad_pt, &hello_zero);
        let hello = synthetic_hello(random, sealed3, "example.com", &shares);
        let ch = parse_client_hello(&hello).unwrap();
        assert_eq!(authenticate(&cfg, &ch, &hello), None);

        let stale_pt = session_plaintext(now - 3600, parse_short_id("abcd").unwrap());
        let sealed4 = seal_session_id(&auth, &random, &stale_pt, &hello_zero);
        let hello = synthetic_hello(random, sealed4, "example.com", &shares);
        let ch = parse_client_hello(&hello).unwrap();
        assert_eq!(authenticate(&cfg, &ch, &hello), None);
    }

    #[test]
    fn two_pass_hello_is_deterministic() {
        let (_priv, pub_key) = test_keypair();
        let cfg = parse_client_cfg(&client_tls(pub_key, "abcd")).unwrap();
        let prepared = prepare_client(&cfg, "example.com").unwrap();
        // Rebuild pass 1 twice from the same predetermined values: identical.
        let mut pass1 = prepared.predetermined.clone();
        pass1.session_id = [0u8; 32];
        let mut hellos = Vec::new();
        for _ in 0..2 {
            let guard = PredGuard::install(&pass1);
            let mut conn =
                ClientConnection::new(prepared.config.clone(), prepared.server_name.clone())
                    .unwrap();
            assert_eq!(guard.stats(), (true, true, false));
            hellos.push(drain_client_hello(&mut conn).unwrap());
        }
        assert_eq!(hellos[0], hellos[1]);
        let ch = parse_client_hello(&hellos[0]).unwrap();
        assert_eq!(
            ch.key_shares.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
            vec![GROUP_X25519MLKEM768, GROUP_X25519]
        );
        assert_eq!(ch.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(ch.signature_algorithms.contains(&0x0807));
    }

    #[test]
    fn kx_hybrid_and_plain_component_roundtrip() {
        // Hybrid: client start -> server start_and_complete -> client complete.
        let client_kx = HYBRID_GROUP.start().unwrap();
        assert_eq!(client_kx.pub_key().len(), 1184 + 32);
        assert_eq!(client_kx.group(), NamedGroup::X25519MLKEM768);
        let (comp_group, comp_pub) = client_kx.hybrid_component().unwrap();
        assert_eq!(comp_group, NamedGroup::X25519);
        assert_eq!(comp_pub, &client_kx.pub_key()[1184..]);
        let server_done = HYBRID_GROUP
            .start_and_complete(client_kx.pub_key())
            .unwrap();
        assert_eq!(server_done.pub_key.len(), 1088 + 32);
        let client_secret = client_kx.complete(&server_done.pub_key).unwrap();
        assert_eq!(
            client_secret.secret_bytes(),
            server_done.secret.secret_bytes()
        );
        assert_eq!(client_secret.secret_bytes().len(), 64);

        // Plain component: server picks X25519, client completes via
        // complete_hybrid_component with the same ephemeral.
        let client_kx = HYBRID_GROUP.start().unwrap();
        let server_done = X25519_GROUP
            .start_and_complete(&client_kx.pub_key()[1184..])
            .unwrap();
        let client_secret = client_kx
            .complete_hybrid_component(&server_done.pub_key)
            .unwrap();
        assert_eq!(
            client_secret.secret_bytes(),
            server_done.secret.secret_bytes()
        );
        assert_eq!(client_secret.secret_bytes().len(), 32);
    }

    #[tokio::test]
    async fn loopback_client_server_handshake_and_echo() {
        let (priv_key, pub_key) = test_keypair();
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let outcome = server(
                Box::pin(srv_raw) as BoxStream,
                &server_tls(priv_key, vec!["abcd"], 443),
            )
            .await
            .unwrap();
            match outcome {
                ServerOutcome::Stream(mut s) => {
                    let mut buf = [0u8; 5];
                    s.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"hello");
                    s.write_all(b"world").await.unwrap();
                    s.flush().await.unwrap();
                }
                ServerOutcome::Proxied => panic!("authenticated client must not be proxied"),
            }
        });
        let mut tls = client(
            Box::pin(cli_raw) as BoxStream,
            &client_tls(pub_key, "abcd"),
            "example.com",
        )
        .await
        .unwrap();
        tls.write_all(b"hello").await.unwrap();
        tls.flush().await.unwrap();
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        drop(tls);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_short_id_client_is_spliced_to_dest() {
        // Dest: a plain TCP echo-ish server that records what it receives.
        // The REALITY client with a wrong short_id must be spliced there and
        // fail its handshake (dest is not a REALITY server), while the
        // server side reports Proxied.
        let (priv_key, pub_key) = test_keypair();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = listener.local_addr().unwrap().port();
        let dest = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 100);
            assert_eq!(buf[0], 22); // TLS handshake record replayed verbatim
                                    // Close: client handshake then fails.
            drop(sock);
        });
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            server(
                Box::pin(srv_raw) as BoxStream,
                &server_tls(priv_key, vec!["abcd"], dest_port),
            )
            .await
            .unwrap()
        });
        let client_result = client(
            Box::pin(cli_raw) as BoxStream,
            &client_tls(pub_key, "1234"),
            "example.com",
        )
        .await;
        assert!(client_result.is_err());
        match server.await.unwrap() {
            ServerOutcome::Proxied => {}
            ServerOutcome::Stream(_) => panic!("wrong short_id must be proxied"),
        }
        dest.await.unwrap();
    }

    #[tokio::test]
    async fn plain_x25519_only_client_handshakes() {
        // Simulate a sing-box-style client: plain X25519 share only, but
        // supported_groups also lists the hybrid. Server must not force
        // HelloRetryRequest for the hybrid group.
        let (priv_key, pub_key) = test_keypair();
        let cfg = parse_client_cfg(&client_tls(pub_key, "abcd")).unwrap();
        // Build a client config with only the X25519 group; prepare_client
        // asserts both shares, so construct manually here.
        let x_priv = fresh_x25519_priv();
        let mut random = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let auth = auth_key(&x25519_shared(x_priv, pub_key).unwrap(), &random);
        let provider = provider_with_groups(vec![&X25519_GROUP]);
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(RealityVerifier { auth, provider }))
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.alpn_protocols = cfg.alpn.clone();
        let config = Arc::new(config);
        let server_name = ServerName::try_from("example.com".to_string()).unwrap();
        let pass1 = Predetermined {
            session_id: [0u8; 32],
            seed: [1, 2],
            random,
            x25519_priv: x_priv,
            mlkem_seed: [0u8; 64],
        };
        let hello_zero = {
            let _guard = PredGuard::install(&pass1);
            let mut conn = ClientConnection::new(config.clone(), server_name.clone()).unwrap();
            drain_client_hello(&mut conn).unwrap()
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let sealed = seal_session_id(
            &auth,
            &random,
            &session_plaintext(now, cfg.short_id),
            &hello_zero,
        );
        let pass2 = Predetermined {
            session_id: sealed,
            ..pass1
        };
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            match server(
                Box::pin(srv_raw) as BoxStream,
                &server_tls(priv_key, vec!["abcd"], 443),
            )
            .await
            .unwrap()
            {
                ServerOutcome::Stream(mut s) => {
                    s.write_all(b"ok").await.unwrap();
                    s.flush().await.unwrap();
                }
                ServerOutcome::Proxied => panic!("plain-only client must authenticate"),
            }
        });
        let connector = tokio_rustls::TlsConnector::from(config);
        let fut = {
            let _guard = PredGuard::install(&pass2);
            connector.connect(server_name, Box::pin(cli_raw) as BoxStream)
        };
        let mut tls = fut.await.unwrap();
        let mut buf = [0u8; 2];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        drop(tls);
        server.await.unwrap();
    }

    #[test]
    fn reality_strict_rejects_wrong_types_non_objects_and_port_wrap() {
        use serde_json::json;
        let (priv_key, pub_key) = test_keypair();
        let priv_b64 = URL_SAFE_NO_PAD.encode(priv_key);
        let pub_b64 = URL_SAFE_NO_PAD.encode(pub_key);

        // Non-object tls / reality / wrong-typed enabled at validate_outbound/inbound
        for (bad, expect) in [
            (json!({"type": "vless", "tls": true}), "tls"),
            (json!({"type": "vless", "tls": []}), "tls"),
            (
                json!({"type": "vless", "tls": {"reality": true}}),
                "reality",
            ),
            (json!({"type": "vless", "tls": {"reality": []}}), "reality"),
            (
                json!({"type": "vless", "tls": {"reality": {"enabled": "true"}}}),
                "enabled",
            ),
            (
                json!({"type": "vless", "tls": {"reality": {"enabled": 0}}}),
                "enabled",
            ),
        ] {
            let err = validate_outbound(&bad).unwrap_err();
            assert!(err.to_string().contains(expect), "outbound {bad}: {err}");
            let err = validate_inbound(&bad).unwrap_err();
            assert!(err.to_string().contains(expect), "inbound {bad}: {err}");
        }

        // Client wrong-typed fields
        for (bad, expect) in [
            (
                json!({"enabled": "true", "reality": {"enabled": true, "public_key": pub_b64}}),
                "enabled",
            ),
            (
                json!({"enabled": true, "reality": {"enabled": true, "public_key": false}}),
                "public_key",
            ),
            (
                json!({"enabled": true, "reality": {"enabled": true, "public_key": 123}}),
                "public_key",
            ),
            (
                json!({"enabled": true, "server_name": false, "reality": {"enabled": true, "public_key": pub_b64}}),
                "server_name",
            ),
            (
                json!({"enabled": true, "alpn": 123, "reality": {"enabled": true, "public_key": pub_b64}}),
                "alpn",
            ),
            (
                json!({"enabled": true, "reality": {"enabled": true, "public_key": pub_b64, "short_id": 123}}),
                "short_id",
            ),
        ] {
            let err = parse_client_cfg(&bad).unwrap_err();
            assert!(err.to_string().contains(expect), "client {bad}: {err}");
        }

        // Server wrong-typed fields, non-object handshake/acme, and port wrap/overflow
        for (bad, expect) in [
            (
                json!({"enabled": true, "server_name": "example.com", "acme": true,
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": "example.com"}}}),
                "acme",
            ),
            (
                json!({"enabled": true, "server_name": "example.com", "acme": {"enabled": "true"},
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": "example.com"}}}),
                "enabled",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": false, "handshake": {"server": "example.com"}}}),
                "private_key",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": "example.com:443"}}),
                "handshake",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": []}}),
                "handshake",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": 123}}}),
                "server",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": "example.com", "server_port": "443"}}}),
                "server_port",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": "example.com", "server_port": false}}}),
                "server_port",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": "example.com", "server_port": 0}}}),
                "server_port",
            ),
            (
                json!({"enabled": true, "server_name": "example.com",
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": "example.com", "server_port": 65537}}}),
                "server_port",
            ),
            (
                json!({"enabled": true, "server_name": false,
                       "reality": {"enabled": true, "private_key": priv_b64, "handshake": {"server": "example.com"}}}),
                "server_name",
            ),
        ] {
            let err = parse_server_cfg(&bad).unwrap_err();
            assert!(err.to_string().contains(expect), "server {bad}: {err}");
        }

        // Transport non-object or wrong-typed `type` under REALITY
        let bad_tr_non_obj = json!({
            "type": "vless",
            "transport": "ws",
            "tls": {"enabled": true, "reality": {"enabled": true, "public_key": pub_b64}}
        });
        assert!(validate_outbound(&bad_tr_non_obj)
            .unwrap_err()
            .to_string()
            .contains("transport"));
        let bad_tr_type = json!({
            "type": "vless",
            "transport": {"type": false},
            "tls": {"enabled": true, "reality": {"enabled": true, "public_key": pub_b64}}
        });
        assert!(validate_outbound(&bad_tr_type)
            .unwrap_err()
            .to_string()
            .contains("type"));
    }
}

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
//! disabled, ALPN none accepted. Cert verification is the REALITY HMAC check;
//! without `spider_x`, failure errors immediately (no dest-cert fallback).
//!
//! Spider (`tls.reality.spider_x`, approximate): on REALITY auth mismatch the
//! client completes TLS to the destination (verified with webpki roots, or any
//! dest cert when `tls.insecure` is set for the crawl only), sends one bounded
//! HTTP/1.1 `GET <spider_x>` with the SNI as Host, drains a bounded response
//! and always errors; an unauthenticated connection never carries proxy
//! traffic. This is a minimal single-GET HTTP/1.1 approximation, not Xray's
//! HTTP/2 recursive `href` link crawler or SpiderY `p/c/t/i/r` scheduler. When
//! spider is set and `tls.alpn` is unset the client offers only `http/1.1`; if
//! the peer negotiates another ALPN the GET is skipped and the connection
//! errors. Without `spider_x` the old fail-without-spider behaviour is
//! unchanged.
//!
//! Server: peek/parse the ClientHello (fragmentation, 64 KiB cap, raw bytes
//! kept), authenticate (SNI, key share plain-X25519-preferred else hybrid
//! component, HKDF/AES-GCM open, short_id set, optional time window). Any
//! failure dials the handshake dest, replays the raw bytes and splices
//! bidirectionally, reporting `Proxied` so callers never run proxy parsing.
//! `tls.reality.limit_fallback_upload` / `limit_fallback_download` (camelCase
//! aliases accepted, server-only) apply Xray-style limit-fallback to that
//! unverified splice: after `after_bytes` transmitted in that direction, a
//! byte token bucket with capacity `burst_bytes_per_sec` when greater than
//! `bytes_per_sec` (otherwise `bytes_per_sec`) starts full and refills at
//! `bytes_per_sec` tokens/sec; upload counts the replayed raw ClientHello
//! bytes. `bytes_per_sec == 0` disables a direction. Limited splice writes are
//! chunked to <= 64 KiB and sleep until tokens exist (no busy-wait).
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
//! REALITY hello), no dest ServerHello/record-length mimicry, no ML-DSA-65
//! (config requiring it is rejected after base64url/size validation; Xray
//! embeds the ML-DSA-65 signature in the camouflage certificate flight and our
//! server does not mimic that flight length, and no Xray interop evidence
//! exists — the pure-Rust `ml-kem` family works, and an `ml-dsa` crate 0.1.3 is
//! present in the local cargo cache, so the crypto primitive is feasible but
//! the wire embedding + interop test is the blocker), Vision
//! `CommandPaddingDirect (0x02)` emit + receive-side unwrap over REALITY is
//! implemented via the record-gated extractable wires (`client_vision` /
//! `server_vision`, see `proto_vless_trojan`). Spider HTTP request headers are
//! deliberately minimal (Host/User-Agent/Accept/Connection), not a browser
//! byte template. `tls.utls.fingerprint` is IGNORED for REALITY hellos
//! (rustls-shaped hello): approximate, not browser-fingerprint equivalent.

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
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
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

fn mldsa_field_str<'a>(r: &'a Value, k: &str) -> Result<Option<&'a str>> {
    match r.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x)) => {
            if x.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(x.as_str()))
            }
        }
        Some(_) => Err(anyhow!("tls.reality.{k} must be a string")),
    }
}

const MLDSA_UNSUPPORTED_REASON: &str = "ML-DSA-65 REALITY is unsupported in this kernel: the key material decodes with the expected size, but Xray embeds the ML-DSA-65 signature in the camouflage certificate flight and this kernel's REALITY server does not mimic the dest certificate flight length; there is no interop evidence against Xray (a pure-Rust ml-dsa crate is present in the local cargo cache, so the crypto primitive is feasible, but wire embedding + an Xray interop test is the blocker)";

fn decode_mldsa_b64url(
    value: &str,
    field: &str,
    expected_len: usize,
    what: &str,
) -> Result<Vec<u8>> {
    let v = value.trim();
    let decoded = URL_SAFE_NO_PAD
        .decode(v)
        .or_else(|_| URL_SAFE.decode(v))
        .map_err(|_| anyhow!("tls.reality.{field}: not valid base64url"))?;
    if decoded.len() != expected_len {
        return Err(anyhow!(
            "tls.reality.{field}: {what} must decode to exactly {expected_len} bytes, got {} bytes",
            decoded.len()
        ));
    }
    Ok(decoded)
}

fn check_mldsa_dual_spelling(r: &Value) -> Result<()> {
    let Some(robj) = r.as_object() else {
        return Ok(());
    };
    let _ = get_alias(robj, "mldsa65_verify", "mldsa65Verify", "tls.reality")?;
    let _ = get_alias(robj, "mldsa65_seed", "mldsa65Seed", "tls.reality")?;
    Ok(())
}

fn check_mldsa_client(r: &Value) -> Result<()> {
    check_mldsa_dual_spelling(r)?;
    for k in ["mldsa65_seed", "mldsa65Seed"] {
        if r.get(k).is_some_and(|v| !v.is_null()) {
            return Err(anyhow!(
                "tls.reality.{k}: mldsa65_seed is a server-only field and must not be set in a client config"
            ));
        }
    }
    for k in ["mldsa65_verify", "mldsa65Verify"] {
        if let Some(v) = mldsa_field_str(r, k)? {
            decode_mldsa_b64url(v, k, 1952, "ML-DSA-65 verification key")?;
            return Err(anyhow!("tls.reality.{k}: {MLDSA_UNSUPPORTED_REASON}"));
        }
    }
    Ok(())
}

fn check_mldsa_server(r: &Value) -> Result<()> {
    check_mldsa_dual_spelling(r)?;
    for k in ["mldsa65_verify", "mldsa65Verify"] {
        if r.get(k).is_some_and(|v| !v.is_null()) {
            return Err(anyhow!(
                "tls.reality.{k}: mldsa65_verify is a client-only field and must not be set in a server config"
            ));
        }
    }
    for k in ["mldsa65_seed", "mldsa65Seed"] {
        if let Some(v) = mldsa_field_str(r, k)? {
            decode_mldsa_b64url(v, k, 32, "ML-DSA-65 seed")?;
            return Err(anyhow!("tls.reality.{k}: {MLDSA_UNSUPPORTED_REASON}"));
        }
    }
    Ok(())
}

const MAX_SPIDER_PATH_LEN: usize = 1024;

/// Fetch a canonical field or its camelCase alias, rejecting a config that
/// sets both spellings at once.
fn get_alias<'a>(
    obj: &'a serde_json::Map<String, Value>,
    canonical: &'static str,
    alias: &'static str,
    ctx: &str,
) -> Result<Option<&'a Value>> {
    if obj.contains_key(canonical) && obj.contains_key(alias) {
        return Err(anyhow!(
            "{ctx}: both '{canonical}' and '{alias}' are set; use one spelling"
        ));
    }
    match obj.get(canonical).filter(|v| !v.is_null()) {
        Some(v) => Ok(Some(v)),
        None => Ok(obj.get(alias).filter(|v| !v.is_null())),
    }
}

fn parse_limit_fallback(
    r: &Value,
    canonical: &'static str,
    alias: &'static str,
) -> Result<LimitFallback> {
    let robj = r
        .as_object()
        .ok_or_else(|| anyhow!("tls.reality must be an object, got {r}"))?;
    let ctx = format!("tls.reality.{canonical}");
    let Some(v) = get_alias(robj, canonical, alias, "tls.reality")? else {
        return Ok(LimitFallback::default());
    };
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be an object, got {v}"))?;
    for k in obj.keys() {
        if !matches!(
            k.as_str(),
            "after_bytes"
                | "afterBytes"
                | "bytes_per_sec"
                | "bytesPerSec"
                | "burst_bytes_per_sec"
                | "burstBytesPerSec"
        ) {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
    }
    let after = get_alias(obj, "after_bytes", "afterBytes", &ctx)?;
    let rate = get_alias(obj, "bytes_per_sec", "bytesPerSec", &ctx)?;
    let burst = get_alias(obj, "burst_bytes_per_sec", "burstBytesPerSec", &ctx)?;
    let read_u64 = |v: Option<&Value>, name: &str| -> Result<u64> {
        match v {
            None => Ok(0),
            Some(x) => x
                .as_u64()
                .ok_or_else(|| anyhow!("{ctx}.{name} must be a non-negative integer, got {x}")),
        }
    };
    Ok(LimitFallback {
        after_bytes: read_u64(after, "after_bytes")?,
        bytes_per_sec: read_u64(rate, "bytes_per_sec")?,
        burst_bytes_per_sec: read_u64(burst, "burst_bytes_per_sec")?,
    })
}

fn parse_spider_x(r: &Value) -> Result<Option<String>> {
    let robj = r
        .as_object()
        .ok_or_else(|| anyhow!("tls.reality must be an object, got {r}"))?;
    let Some(v) = get_alias(robj, "spider_x", "spiderX", "tls.reality")? else {
        return Ok(None);
    };
    let s = v
        .as_str()
        .ok_or_else(|| anyhow!("tls.reality.spider_x must be a string, got {v}"))?;
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > MAX_SPIDER_PATH_LEN {
        return Err(anyhow!(
            "tls.reality.spider_x: path is {} bytes, maximum is {MAX_SPIDER_PATH_LEN}",
            s.len()
        ));
    }
    if !s.starts_with('/') {
        return Err(anyhow!(
            "tls.reality.spider_x: path must start with '/', got '{s}'"
        ));
    }
    if !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(anyhow!(
            "tls.reality.spider_x: path must contain only visible ASCII (no spaces, control chars, or CR/LF)"
        ));
    }
    Ok(Some(s.to_string()))
}

/// Direction-agnostic subfield and alias validation for `tls.reality`, called
/// from `validate::validate_tls` even when `reality.enabled == false` so
/// bogus subfields or dual spellings are never silently swallowed.
pub(crate) fn validate_reality_subfields(r: &Value) -> Result<()> {
    check_mldsa_dual_spelling(r)?;
    parse_limit_fallback(r, "limit_fallback_upload", "limitFallbackUpload")?;
    parse_limit_fallback(r, "limit_fallback_download", "limitFallbackDownload")?;
    parse_spider_x(r)?;
    Ok(())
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LimitFallback {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

impl LimitFallback {
    /// `bytes_per_sec == 0` disables the limiter even when after/burst are set.
    pub fn enabled(&self) -> bool {
        self.bytes_per_sec > 0
    }

    /// Token bucket capacity in bytes. Xray: `burst_bytes_per_sec` only has an
    /// effect when greater than `bytes_per_sec`; when `burst <= rate` we treat
    /// capacity as `bytes_per_sec` (bucket starts full either way).
    fn capacity(&self) -> u64 {
        if self.burst_bytes_per_sec > self.bytes_per_sec {
            self.burst_bytes_per_sec
        } else {
            self.bytes_per_sec
        }
    }
}

#[derive(Clone, Debug)]
pub struct ClientCfg {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub spider_x: Option<String>,
    /// `tls.insecure` — used only to accept any destination certificate during
    /// an unauthenticated spider crawl; never bypasses REALITY auth.
    pub spider_insecure: bool,
    /// Trust roots used to verify the destination certificate for a spider
    /// crawl when `tls.insecure` is false (webpki roots + `tls.certificate`).
    pub spider_roots: Option<rustls::RootCertStore>,
}

pub fn parse_client_cfg(tls_cfg: &Value) -> Result<ClientCfg> {
    crate::tls_util::validate_tls_client_fields(tls_cfg)?;
    let r = reality_cfg(tls_cfg)?;
    // Server-only fields must loud-fail on a client, never be swallowed.
    for k in [
        "limit_fallback_upload",
        "limit_fallback_download",
        "limitFallbackUpload",
        "limitFallbackDownload",
    ] {
        if r.get(k).is_some_and(|v| !v.is_null()) {
            return Err(anyhow!(
                "tls.reality.{k}: limit fallback is server-only and must not be set in a client config"
            ));
        }
    }
    for k in ["private_key", "handshake", "max_time_difference"] {
        if r.get(k).is_some_and(|v| !v.is_null()) {
            return Err(anyhow!(
                "tls.reality.{k}: server-only field must not be set in a client config"
            ));
        }
    }
    check_mldsa_client(r)?;
    let spider_x = parse_spider_x(r)?;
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
    let explicit_alpn = crate::tls_util::alpn_list_strict(tls_cfg)?;
    let alpn = if explicit_alpn.is_empty() {
        if spider_x.is_some() {
            // Make the spider HTTP/1.1 GET valid when the user did not pick ALPN.
            vec![b"http/1.1".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        }
    } else {
        explicit_alpn
    };
    let (spider_insecure, spider_roots) = if spider_x.is_some() {
        if b_strict(tls_cfg, "insecure", "tls")? {
            crate::tls_util::validate_client_ca(tls_cfg)?;
            (true, None)
        } else {
            (
                false,
                Some(crate::tls_util::client_root_cert_store(tls_cfg)?),
            )
        }
    } else {
        (false, None)
    };
    if let Some(name) = s_strict(tls_cfg, "server_name", "tls")? {
        check_server_name(name, "tls.server_name")?;
    }
    Ok(ClientCfg {
        public_key,
        short_id,
        server_name: s_strict(tls_cfg, "server_name", "tls")?
            .filter(|x| !x.is_empty())
            .map(|x| x.to_string()),
        alpn,
        spider_x,
        spider_insecure,
        spider_roots,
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
    pub limit_fallback_upload: LimitFallback,
    pub limit_fallback_download: LimitFallback,
}

pub fn parse_server_cfg(tls_cfg: &Value) -> Result<ServerCfg> {
    crate::tls_util::validate_tls_server_fields(tls_cfg)?;
    crate::tls_util::validate_server_utls(tls_cfg)?;
    let r = reality_cfg(tls_cfg)?;
    // Client-only fields must loud-fail on a server, never be swallowed.
    for k in ["spider_x", "spiderX"] {
        if r.get(k).is_some_and(|v| !v.is_null()) {
            return Err(anyhow!(
                "tls.reality.{k}: spider is client-only and must not be set in a server config"
            ));
        }
    }
    if r.get("public_key").is_some_and(|v| !v.is_null()) {
        return Err(anyhow!(
            "tls.reality.public_key: client-only field must not be set in a server config"
        ));
    }
    check_mldsa_server(r)?;
    let limit_fallback_upload =
        parse_limit_fallback(r, "limit_fallback_upload", "limitFallbackUpload")?;
    let limit_fallback_download =
        parse_limit_fallback(r, "limit_fallback_download", "limitFallbackDownload")?;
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
        limit_fallback_upload,
        limit_fallback_download,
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

#[derive(Default)]
struct SpiderOutcome {
    authenticated: AtomicBool,
}

enum SpiderDest {
    /// `tls.insecure = true`: accept any destination certificate for the
    /// unauthenticated spider crawl only (still never yields a proxy stream).
    AcceptAny,
    /// Verify the destination certificate with webpki roots (+ custom CA).
    Verify(Arc<dyn ServerCertVerifier>),
}

struct RealityVerifier {
    auth: [u8; 32],
    provider: Arc<CryptoProvider>,
    outcome: Arc<SpiderOutcome>,
    spider_dest: Option<SpiderDest>,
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
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some((pub_key, signature)) = parse_leaf_ed25519(end_entity.as_ref()) {
            if ct_eq(&hmac_sha512(&self.auth, &pub_key), &signature) {
                self.outcome.authenticated.store(true, Ordering::SeqCst);
                return Ok(ServerCertVerified::assertion());
            }
        }
        // Real dest cert (auth failed / MITM). If spider is enabled, accept the
        // destination cert for the crawl (outcome stays unauthenticated, so
        // client_connect sends a spider GET and errors; the stream is never
        // handed out). Otherwise fail exactly as before.
        match &self.spider_dest {
            None => Err(rustls::Error::General(
                "REALITY verification failed (server did not prove REALITY auth; spider unsupported)"
                    .into(),
            )),
            Some(SpiderDest::AcceptAny) => Ok(ServerCertVerified::assertion()),
            Some(SpiderDest::Verify(v)) => {
                v.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
        }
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
    sni: String,
    predetermined: Predetermined,
    outcome: Arc<SpiderOutcome>,
}

fn build_client_config(
    cfg: &ClientCfg,
    auth: [u8; 32],
) -> Result<(Arc<ClientConfig>, Arc<SpiderOutcome>)> {
    let provider = client_provider();
    let outcome = Arc::new(SpiderOutcome::default());
    let spider_dest = if cfg.spider_x.is_some() {
        if cfg.spider_insecure {
            Some(SpiderDest::AcceptAny)
        } else {
            let roots = cfg
                .spider_roots
                .clone()
                .ok_or_else(|| anyhow!("reality spider: missing destination trust roots"))?;
            let v = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .map_err(|e| anyhow!("reality spider dest verifier: {e}"))?;
            let v: Arc<dyn ServerCertVerifier> = v;
            Some(SpiderDest::Verify(v))
        }
    } else {
        None
    };
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("reality tls versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RealityVerifier {
            auth,
            provider,
            outcome: outcome.clone(),
            spider_dest,
        }))
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.kx_selector = &BOTH_SHARES;
    config.alpn_protocols = cfg.alpn.clone();
    // Accept no-ALPN (REALITY server selects none); still reject an ALPN we
    // did not offer.
    config.check_selected_alpn = true;
    Ok((Arc::new(config), outcome))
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
    let (config, outcome) = build_client_config(cfg, auth)?;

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
        sni,
        outcome,
        predetermined: Predetermined {
            session_id,
            seed,
            random,
            x25519_priv,
            mlkem_seed,
        },
    })
}

/// Unauthenticated spider crawl: send one bounded HTTP/1.1 GET for `path`
/// (Host = SNI), drain a bounded response with a timeout, and return. The
/// caller always returns an error afterwards; the stream is never exposed.
async fn spider_crawl<IO>(
    tls: &mut tokio_rustls::client::TlsStream<IO>,
    path: &str,
    sni: &str,
) -> Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(alpn) = tls
        .get_ref()
        .1
        .alpn_protocol()
        .filter(|a| *a != b"http/1.1")
        .map(|a| String::from_utf8_lossy(a).into_owned())
    {
        let _ = tokio::time::timeout(Duration::from_millis(500), tls.shutdown()).await;
        return Err(anyhow!(
            "negotiated ALPN '{alpn}' is not http/1.1; skipping spider GET"
        ));
    }
    let host = if sni.contains(':') && !sni.starts_with('[') {
        format!("[{sni}]")
    } else {
        sni.to_string()
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    const MAX_SPIDER_RESP_BYTES: usize = 16 * 1024;
    tokio::time::timeout(Duration::from_secs(5), async {
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        let mut total = 0usize;
        let mut buf = [0u8; 4096];
        while total < MAX_SPIDER_RESP_BYTES {
            let to_read = (MAX_SPIDER_RESP_BYTES - total).min(buf.len());
            let n = tls.read(&mut buf[..to_read]).await?;
            if n == 0 {
                break;
            }
            total += n;
        }
        let _ = tls.shutdown().await;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow!("spider GET timed out"))??;
    Ok(())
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
    let mut tls = tokio::time::timeout(Duration::from_secs(30), connect_fut)
        .await
        .map_err(|_| anyhow!("reality client handshake timeout"))?
        .map_err(|e| anyhow!("reality client handshake: {e}"))?;
    if !prepared.outcome.authenticated.load(Ordering::SeqCst) {
        let path = cfg.spider_x.as_deref().ok_or_else(|| {
            anyhow!("reality: server did not prove REALITY auth (no spider_x configured)")
        })?;
        spider_crawl(&mut tls, path, &prepared.sni)
            .await
            .map_err(|e| {
                anyhow!("reality: unauthenticated (REALITY auth failed); spider crawl: {e}")
            })?;
        return Err(anyhow!(
            "reality: server did not prove REALITY auth; sent spider GET {path} and closed without proxying"
        ));
    }
    Ok(tls)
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
        // Compare full Duration without truncating sub-second max_time_difference
        // (aligned with XTLS/reality `abs(t.Unix()-clientTime)*1000 > MaxTimeDiff`).
        if Duration::from_secs((now - client_time).unsigned_abs()) > max_diff {
            return None;
        }
    }
    let short_id = &plaintext[8..16];
    if !cfg.short_ids.iter().any(|id| ct_eq(id, short_id)) {
        return None;
    }
    Some(auth)
}

const NANOS_PER_SEC: u128 = 1_000_000_000;
const MAX_LIMITED_WRITE_CHUNK: usize = 64 * 1024;

/// Per-direction Xray limit-fallback token bucket with an injectable
/// nanosecond clock (unit-testable without wall time).
#[derive(Clone, Debug)]
struct FallbackLimiter {
    cfg: LimitFallback,
    capacity_nano: u128,
    tokens_nano: u128,
    seen: u64,
    last_nanos: u128,
}

impl FallbackLimiter {
    fn new(cfg: LimitFallback) -> Self {
        let capacity_nano = (cfg.capacity() as u128).saturating_mul(NANOS_PER_SEC);
        Self {
            cfg,
            capacity_nano,
            tokens_nano: capacity_nano,
            seen: 0,
            last_nanos: 0,
        }
    }

    fn enabled(&self) -> bool {
        self.cfg.enabled()
    }

    fn advance(&mut self, now_nanos: u128) {
        if !self.enabled() {
            self.last_nanos = now_nanos;
            return;
        }
        if now_nanos > self.last_nanos {
            let elapsed = now_nanos - self.last_nanos;
            self.last_nanos = now_nanos;
            let add = elapsed.saturating_mul(self.cfg.bytes_per_sec as u128);
            self.tokens_nano = self.tokens_nano.saturating_add(add).min(self.capacity_nano);
        }
    }

    /// Bytes that may be written now from `want` (capped at `max_chunk` while
    /// limited). Zero means wait via `wait_until_token`.
    fn allowable(&mut self, now_nanos: u128, want: usize, max_chunk: usize) -> usize {
        if !self.enabled() {
            return want;
        }
        self.advance(now_nanos);
        let cap = want.min(max_chunk);
        if self.seen < self.cfg.after_bytes {
            return (self.cfg.after_bytes - self.seen).min(cap as u64) as usize;
        }
        (self.tokens_nano / NANOS_PER_SEC).min(cap as u128) as usize
    }

    fn consume(&mut self, now_nanos: u128, n: usize) {
        if n == 0 {
            return;
        }
        self.advance(now_nanos);
        let mut remaining = n as u64;
        if !self.enabled() {
            self.seen = self.seen.saturating_add(remaining);
            return;
        }
        if self.seen < self.cfg.after_bytes {
            let free = (self.cfg.after_bytes - self.seen).min(remaining);
            self.seen = self.seen.saturating_add(free);
            remaining -= free;
        }
        if remaining > 0 {
            let cost = (remaining as u128).saturating_mul(NANOS_PER_SEC);
            self.tokens_nano = self.tokens_nano.saturating_sub(cost);
            self.seen = self.seen.saturating_add(remaining);
        }
    }

    /// Account bytes already transmitted before the relay started (the
    /// replayed raw ClientHello bytes count toward upload's `after_bytes`).
    fn seed_transmitted(&mut self, n: usize) {
        self.consume(0, n);
    }

    fn wait_until_token(&mut self, now_nanos: u128) -> Duration {
        if !self.enabled() {
            return Duration::ZERO;
        }
        self.advance(now_nanos);
        if self.seen < self.cfg.after_bytes {
            return Duration::ZERO;
        }
        if self.tokens_nano >= NANOS_PER_SEC {
            return Duration::ZERO;
        }
        let need = NANOS_PER_SEC - self.tokens_nano;
        let rate = self.cfg.bytes_per_sec as u128;
        let nanos = need.div_ceil(rate);
        Duration::from_nanos(nanos.min(u64::MAX as u128) as u64)
    }
}

/// Async stream wrapper that rate-limits only the write side; reads, flush,
/// and shutdown pass straight through to `inner` so relay half-close
/// semantics are preserved.
struct LimitedIo<S> {
    inner: S,
    limiter: FallbackLimiter,
    epoch: tokio::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> LimitedIo<S> {
    fn new(inner: S, limiter: FallbackLimiter) -> Self {
        Self {
            inner,
            limiter,
            epoch: tokio::time::Instant::now(),
            sleep: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for LimitedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LimitedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if !this.limiter.enabled() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        loop {
            let now = this.epoch.elapsed().as_nanos();
            let allowed = this
                .limiter
                .allowable(now, buf.len(), MAX_LIMITED_WRITE_CHUNK);
            if allowed > 0 {
                this.sleep = None;
                match Pin::new(&mut this.inner).poll_write(cx, &buf[..allowed]) {
                    Poll::Ready(Ok(n)) => {
                        let n = n.min(allowed);
                        this.limiter.consume(now, n);
                        return Poll::Ready(Ok(n));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if let Some(sleep) = this.sleep.as_mut() {
                if !sleep.is_elapsed() {
                    match Future::poll(sleep.as_mut(), cx) {
                        Poll::Ready(()) => continue,
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            let wait = this.limiter.wait_until_token(now);
            let wait = if wait.is_zero() {
                Duration::from_nanos(1)
            } else {
                wait
            };
            let deadline = tokio::time::Instant::now() + wait;
            let sleep = if let Some(s) = this.sleep.as_mut() {
                s.as_mut().reset(deadline);
                s
            } else {
                this.sleep
                    .insert(Box::pin(tokio::time::sleep_until(deadline)))
            };
            match Future::poll(sleep.as_mut(), cx) {
                Poll::Ready(()) => continue,
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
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
    if cfg.limit_fallback_upload.enabled() || cfg.limit_fallback_download.enabled() {
        let mut upload = FallbackLimiter::new(cfg.limit_fallback_upload);
        upload.seed_transmitted(raw.len());
        let download = FallbackLimiter::new(cfg.limit_fallback_download);
        // relay(a, b): a->b = client->dest = upload, b->a = dest->client =
        // download. LimitedIo limits writes only, so wrap each writer side.
        let mut client_lim = LimitedIo::new(client, download);
        let mut upstream_lim = LimitedIo::new(upstream, upload);
        match crate::relay::relay_bidirectional_with_permit(
            &mut client_lim,
            &mut upstream_lim,
            permit,
        )
        .await
        {
            Ok(_) => {}
            Err(e) => tracing::debug!("reality limited splice ended: {e}"),
        }
    } else {
        match crate::relay::relay_bidirectional_with_permit(&mut client, &mut upstream, permit)
            .await
        {
            Ok(_) => {}
            Err(e) => tracing::debug!("reality splice ended: {e}"),
        }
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
            .with_custom_certificate_verifier(Arc::new(RealityVerifier {
                auth,
                provider,
                outcome: Arc::new(SpiderOutcome::default()),
                spider_dest: None,
            }))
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

    #[test]
    fn limit_fallback_limiter_math_with_injected_time() {
        let mut lim = FallbackLimiter::new(LimitFallback {
            after_bytes: 10,
            bytes_per_sec: 5,
            burst_bytes_per_sec: 20,
        });
        // First after_bytes are free (gate), chunk-capped.
        assert_eq!(lim.allowable(0, 1000, MAX_LIMITED_WRITE_CHUNK), 10);
        lim.consume(0, 10);
        assert_eq!(lim.seen, 10);
        // Bucket starts full at capacity = burst (> rate) = 20.
        assert_eq!(lim.allowable(0, 1000, MAX_LIMITED_WRITE_CHUNK), 20);
        lim.consume(0, 20);
        assert_eq!(lim.allowable(0, 1000, MAX_LIMITED_WRITE_CHUNK), 0);
        // 1 token at 5 B/s = 200ms.
        assert_eq!(lim.wait_until_token(0), Duration::from_millis(200));
        // 0.5s refills 2.5 bytes -> 2 whole bytes usable.
        assert_eq!(lim.allowable(500_000_000, 1000, MAX_LIMITED_WRITE_CHUNK), 2);
        lim.consume(500_000_000, 2);
        // 0.5 byte carried + 2.5 refilled by 1.0s = 3.0 bytes.
        assert_eq!(
            lim.allowable(1_000_000_000, 1000, MAX_LIMITED_WRITE_CHUNK),
            3
        );

        // burst <= rate => capacity = rate.
        let mut low_burst = FallbackLimiter::new(LimitFallback {
            after_bytes: 0,
            bytes_per_sec: 10,
            burst_bytes_per_sec: 3,
        });
        assert_eq!(low_burst.allowable(0, 1000, 64), 10);
        // burst > rate => capacity = burst, chunk cap still respected.
        let mut big = FallbackLimiter::new(LimitFallback {
            after_bytes: 0,
            bytes_per_sec: 10,
            burst_bytes_per_sec: 100_000,
        });
        assert_eq!(big.allowable(0, 200_000, 64 * 1024), 64 * 1024);
        // A single huge write cannot exceed capacity even below chunk cap.
        let mut small_burst = FallbackLimiter::new(LimitFallback {
            after_bytes: 0,
            bytes_per_sec: 10,
            burst_bytes_per_sec: 100,
        });
        assert_eq!(small_burst.allowable(0, 1000, 64 * 1024), 100);

        // bytes_per_sec == 0 disables even with after/burst set.
        let mut off = FallbackLimiter::new(LimitFallback {
            after_bytes: 0,
            bytes_per_sec: 0,
            burst_bytes_per_sec: 999,
        });
        assert!(!off.enabled());
        assert_eq!(off.allowable(0, 12_345, 16), 12_345);
        assert_eq!(off.wait_until_token(0), Duration::ZERO);
        off.consume(0, 12_345);

        // Seeded pre-transmitted bytes (raw ClientHello) count toward the
        // after_bytes gate and consume excess from the bucket.
        let mut seeded = FallbackLimiter::new(LimitFallback {
            after_bytes: 4,
            bytes_per_sec: 10,
            burst_bytes_per_sec: 10,
        });
        seeded.seed_transmitted(14);
        assert_eq!(seeded.seen, 14);
        assert_eq!(seeded.allowable(0, 1000, MAX_LIMITED_WRITE_CHUNK), 0);
        assert_eq!(seeded.wait_until_token(0), Duration::from_millis(100));
    }

    #[test]
    fn limit_fallback_config_aliases_types_and_server_only() {
        let (priv_key, pub_key) = test_keypair();
        // canonical snake_case
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_upload"] = json!({
            "after_bytes": 100,
            "bytes_per_sec": 500,
            "burst_bytes_per_sec": 1000
        });
        let cfg = parse_server_cfg(&s).unwrap();
        assert_eq!(
            cfg.limit_fallback_upload,
            LimitFallback {
                after_bytes: 100,
                bytes_per_sec: 500,
                burst_bytes_per_sec: 1000
            }
        );
        assert_eq!(cfg.limit_fallback_download, LimitFallback::default());

        // camelCase top-level + camelCase subfields
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limitFallbackDownload"] = json!({
            "afterBytes": 7,
            "bytesPerSec": 9,
            "burstBytesPerSec": 11
        });
        let cfg = parse_server_cfg(&s).unwrap();
        assert_eq!(
            cfg.limit_fallback_download,
            LimitFallback {
                after_bytes: 7,
                bytes_per_sec: 9,
                burst_bytes_per_sec: 11
            }
        );

        // missing subfields default 0; null object treated as absent
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_upload"] = json!({});
        assert_eq!(
            parse_server_cfg(&s).unwrap().limit_fallback_upload,
            LimitFallback::default()
        );
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_upload"] = Value::Null;
        assert_eq!(
            parse_server_cfg(&s).unwrap().limit_fallback_upload,
            LimitFallback::default()
        );

        // Both spellings rejected at top level and per subfield.
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_upload"] = json!({"bytes_per_sec": 10});
        s["reality"]["limitFallbackUpload"] = json!({"bytes_per_sec": 10});
        assert!(parse_server_cfg(&s).is_err());
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_upload"] = json!({
            "after_bytes": 1, "afterBytes": 2, "bytes_per_sec": 10
        });
        assert!(parse_server_cfg(&s).is_err());
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_download"] = json!({
            "bytes_per_sec": 1, "bytesPerSec": 2
        });
        assert!(parse_server_cfg(&s).is_err());
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_download"] = json!({
            "burst_bytes_per_sec": 1, "burstBytesPerSec": 2
        });
        assert!(parse_server_cfg(&s).is_err());

        // Non-object rejected by schema validation (expected an object).
        for bad in [json!("x"), json!([]), json!(true), json!(5)] {
            let mut s = server_tls(priv_key, vec!["abcd"], 443);
            s["reality"]["limit_fallback_upload"] = bad;
            let err = parse_server_cfg(&s).unwrap_err().to_string();
            assert!(err.contains("expected an object"), "{err}");
        }
        // Unknown subfield rejected.
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["limit_fallback_upload"] = json!({"bogus": 1});
        let err = parse_server_cfg(&s).unwrap_err().to_string();
        assert!(err.contains("unknown field 'bogus'"), "{err}");
        // Negative / float / string / bool subfield values rejected.
        for bad in [json!(-1), json!(1.5), json!("10"), json!(true)] {
            for key in ["after_bytes", "bytes_per_sec", "burst_bytes_per_sec"] {
                let mut s = server_tls(priv_key, vec!["abcd"], 443);
                s["reality"]["limit_fallback_upload"] = json!({ key: bad.clone() });
                let err = parse_server_cfg(&s).unwrap_err().to_string();
                assert!(
                    err.contains("non-negative integer"),
                    "key {key} bad {bad}: {err}"
                );
            }
        }

        // Client carrying limit_fallback_* must loud-fail.
        for key in [
            "limit_fallback_upload",
            "limit_fallback_download",
            "limitFallbackUpload",
            "limitFallbackDownload",
        ] {
            let mut c = client_tls(pub_key, "abcd");
            c["reality"][key] = json!({"bytes_per_sec": 1});
            let err = parse_client_cfg(&c).unwrap_err().to_string();
            assert!(err.contains("server-only"), "key {key}: {err}");
        }
    }

    #[test]
    fn spider_x_config_aliases_path_validation_and_client_only() {
        let (priv_key, pub_key) = test_keypair();
        // Default without spider keeps h2 + http/1.1.
        let cfg = parse_client_cfg(&client_tls(pub_key, "abcd")).unwrap();
        assert_eq!(cfg.spider_x, None);
        assert_eq!(cfg.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

        // spider_x set with no explicit alpn => http/1.1 only.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["spider_x"] = json!("/spider");
        let cfg = parse_client_cfg(&c).unwrap();
        assert_eq!(cfg.spider_x.as_deref(), Some("/spider"));
        assert_eq!(cfg.alpn, vec![b"http/1.1".to_vec()]);

        // camelCase alias accepted; explicit alpn preserved.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["spiderX"] = json!("/abc?x=1");
        c["alpn"] = json!("h2");
        let cfg = parse_client_cfg(&c).unwrap();
        assert_eq!(cfg.spider_x.as_deref(), Some("/abc?x=1"));
        assert_eq!(cfg.alpn, vec![b"h2".to_vec()]);

        // Empty string disables.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["spider_x"] = json!("");
        let cfg = parse_client_cfg(&c).unwrap();
        assert_eq!(cfg.spider_x, None);
        assert_eq!(cfg.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

        // Both spellings rejected.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["spider_x"] = json!("/a");
        c["reality"]["spiderX"] = json!("/b");
        assert!(parse_client_cfg(&c).is_err());

        // Wrong type / bad paths / length cap.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["spider_x"] = json!(123);
        assert!(parse_client_cfg(&c).is_err());
        for bad in [
            json!("spider"),
            json!("/has space"),
            json!("/cr\r\nlf"),
            json!("/tab\there"),
            json!("/ctrl\u{0007}"),
            json!(format!("/{}", "a".repeat(MAX_SPIDER_PATH_LEN))),
        ] {
            let mut c = client_tls(pub_key, "abcd");
            c["reality"]["spider_x"] = bad.clone();
            let err = parse_client_cfg(&c).unwrap_err().to_string();
            assert!(err.contains("spider_x"), "bad {bad}: {err}");
        }

        // Server-side spider_x/spiderX presence loud-fails.
        for key in ["spider_x", "spiderX"] {
            let mut s = server_tls(priv_key, vec!["abcd"], 443);
            s["reality"][key] = json!("/spider");
            let err = parse_server_cfg(&s).unwrap_err().to_string();
            assert!(err.contains("client-only"), "key {key}: {err}");
        }
        // validate_outbound accepts spider_x; validate_inbound rejects it.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["spider_x"] = json!("/spider");
        let v = json!({"type":"vless","tag":"out","tls":c});
        assert!(validate_outbound(&v).is_ok());
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["spider_x"] = json!("/spider");
        let v = json!({"type":"vless","tag":"in","tls":s});
        assert!(validate_inbound(&v).is_err());
    }

    #[test]
    fn mldsa_validation_precise_sizes_before_unsupported() {
        let (priv_key, pub_key) = test_keypair();
        let seed32 = URL_SAFE_NO_PAD.encode([3u8; 32]);
        let vk1952 = URL_SAFE_NO_PAD.encode(vec![4u8; 1952]);

        // Client: verify key base64url/size checks, then unsupported reason.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65_verify"] = json!("!!!");
        let err = parse_client_cfg(&c).unwrap_err().to_string();
        assert!(err.contains("base64url"), "{err}");
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65_verify"] = json!("AAAA");
        let err = parse_client_cfg(&c).unwrap_err().to_string();
        assert!(err.contains("1952 bytes"), "{err}");
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65_verify"] = json!(vk1952);
        let err = parse_client_cfg(&c).unwrap_err().to_string();
        assert!(err.contains("ML-DSA-65 REALITY is unsupported"), "{err}");
        // Client seed is the wrong side (server-only) loud-fail.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65_seed"] = json!(seed32);
        let err = parse_client_cfg(&c).unwrap_err().to_string();
        assert!(err.contains("server-only"), "{err}");

        // Server: seed base64url/size checks, then unsupported reason.
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65_seed"] = json!("!!!");
        let err = parse_server_cfg(&s).unwrap_err().to_string();
        assert!(err.contains("base64url"), "{err}");
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65_seed"] = json!("AAAA");
        let err = parse_server_cfg(&s).unwrap_err().to_string();
        assert!(err.contains("32 bytes"), "{err}");
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65_seed"] = json!(seed32);
        let err = parse_server_cfg(&s).unwrap_err().to_string();
        assert!(err.contains("ML-DSA-65 REALITY is unsupported"), "{err}");
        // Same-side empty string means unset (accepted); wrong-side empty string is rejected.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65_verify"] = json!("");
        assert!(parse_client_cfg(&c).is_ok());
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65_seed"] = json!("");
        assert!(parse_server_cfg(&s).is_ok());
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65_seed"] = json!("");
        assert!(parse_client_cfg(&c)
            .unwrap_err()
            .to_string()
            .contains("server-only"));
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65_verify"] = json!("");
        assert!(parse_server_cfg(&s)
            .unwrap_err()
            .to_string()
            .contains("client-only"));
        // Server verify key is the wrong side (client-only) loud-fail.
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65_verify"] = json!(vk1952);
        let err = parse_server_cfg(&s).unwrap_err().to_string();
        assert!(err.contains("client-only"), "{err}");
        // camelCase spellings are covered too.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65Verify"] = json!(vk1952);
        assert!(parse_client_cfg(&c)
            .unwrap_err()
            .to_string()
            .contains("unsupported"));
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65Seed"] = json!(seed32);
        assert!(parse_server_cfg(&s)
            .unwrap_err()
            .to_string()
            .contains("unsupported"));
    }

    #[tokio::test]
    async fn spider_sends_http_get_and_never_returns_stream() {
        let (_priv, pub_key) = test_keypair();
        let acc = crate::tls_util::tls_acceptor(&json!({
            "enabled": true,
            "server_name": "example.com"
        }))
        .unwrap()
        .unwrap();
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let mut tls = match tokio::time::timeout(
                Duration::from_secs(5),
                acc.accept(Box::pin(srv_raw) as BoxStream),
            )
            .await
            {
                Ok(Ok(t)) => t,
                _ => return Vec::new(),
            };
            let mut buf = vec![0u8; 4096];
            let mut got = Vec::new();
            loop {
                let n = match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await
                {
                    Ok(Ok(n)) => n,
                    _ => break,
                };
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                    break;
                }
            }
            got
        });
        let mut tls_cfg = client_tls(pub_key, "abcd");
        tls_cfg["insecure"] = json!(true);
        tls_cfg["reality"]["spider_x"] = json!("/spider");
        let res = client(Box::pin(cli_raw) as BoxStream, &tls_cfg, "example.com").await;
        assert!(res.is_err(), "spider must never return a proxy stream");
        let got = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&got);
        assert!(
            text.starts_with("GET /spider HTTP/1.1\r\n"),
            "expected spider GET, got {text:?}"
        );
        assert!(text.contains("Host: example.com\r\n"), "got {text:?}");
    }

    #[tokio::test]
    async fn no_spider_errors_without_sending_http_get() {
        let (_priv, pub_key) = test_keypair();
        let acc = crate::tls_util::tls_acceptor(&json!({
            "enabled": true,
            "server_name": "example.com"
        }))
        .unwrap()
        .unwrap();
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let mut got = Vec::new();
            if let Ok(Ok(mut tls)) = tokio::time::timeout(
                Duration::from_secs(3),
                acc.accept(Box::pin(srv_raw) as BoxStream),
            )
            .await
            {
                let mut buf = vec![0u8; 2048];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(400), tls.read(&mut buf)).await
                {
                    got.extend_from_slice(&buf[..n]);
                }
            }
            got
        });
        let mut tls_cfg = client_tls(pub_key, "abcd");
        tls_cfg["insecure"] = json!(true);
        let res = client(Box::pin(cli_raw) as BoxStream, &tls_cfg, "example.com").await;
        assert!(res.is_err());
        let got = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&got).contains("GET "),
            "no spider_x must not send an HTTP GET: {:?}",
            String::from_utf8_lossy(&got)
        );
    }

    #[tokio::test]
    async fn limited_splice_delivers_intact_both_ways_and_throttles_upload() {
        let (priv_key, _pub_key) = test_keypair();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = listener.local_addr().unwrap().port();
        let raw = b"RAWHELLO!!".to_vec();
        let payload: Vec<u8> = (0..12_288usize).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let dest_payload = payload.clone();
        let raw_len = raw.len();
        let dest_raw = raw.clone();
        let dest = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_raw = vec![0u8; raw_len];
            sock.read_exact(&mut got_raw).await.unwrap();
            assert_eq!(got_raw, dest_raw);
            let mut got = vec![0u8; dest_payload.len()];
            sock.read_exact(&mut got).await.unwrap();
            assert_eq!(got, dest_payload);
            sock.write_all(&got).await.unwrap();
            sock.shutdown().await.unwrap();
        });
        let mut s = server_tls(priv_key, vec!["abcd"], dest_port);
        // Upload ~8 KiB/s with 8 KiB burst over 12 KiB payload => ~0.5s;
        // download much faster so echo stays intact but is still limited.
        s["reality"]["limit_fallback_upload"] = json!({
            "after_bytes": 0,
            "bytes_per_sec": 8192,
            "burst_bytes_per_sec": 8192
        });
        s["reality"]["limit_fallback_download"] = json!({
            "after_bytes": 0,
            "bytes_per_sec": 65536,
            "burst_bytes_per_sec": 65536
        });
        let cfg = parse_server_cfg(&s).unwrap();
        let (client_side, server_side) = tokio::io::duplex(65536);
        let start = tokio::time::Instant::now();
        let splice = tokio::spawn(async move {
            splice_to_dest(Box::pin(server_side) as BoxStream, raw, &cfg)
                .await
                .unwrap();
        });
        let (mut rd, mut wr) = tokio::io::split(client_side);
        let write_payload = payload.clone();
        let writer = tokio::spawn(async move {
            wr.write_all(&write_payload).await.unwrap();
            wr.shutdown().await.unwrap();
        });
        let mut echoed = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        let elapsed = start.elapsed();
        writer.await.unwrap();
        splice.await.unwrap();
        dest.await.unwrap();
        assert_eq!(echoed, expected);
        assert!(
            elapsed >= Duration::from_millis(300),
            "limited splice did not delay throttled upload: {elapsed:?}"
        );
    }

    #[test]
    fn reality_wrong_side_fields_dual_mldsa_and_disabled_subfields_loud_fail() {
        let (priv_key, pub_key) = test_keypair();
        let priv_b64 = URL_SAFE_NO_PAD.encode(priv_key);
        let pub_b64 = URL_SAFE_NO_PAD.encode(pub_key);
        let seed32 = URL_SAFE_NO_PAD.encode([3u8; 32]);
        let vk1952 = URL_SAFE_NO_PAD.encode(vec![4u8; 1952]);

        // Server-only fields on client must loud-fail.
        for (k, v) in [
            ("private_key", json!(priv_b64)),
            (
                "handshake",
                json!({"server": "example.com", "server_port": 443}),
            ),
            ("max_time_difference", json!("1m")),
        ] {
            let mut c = client_tls(pub_key, "abcd");
            c["reality"][k] = v;
            let err = parse_client_cfg(&c).unwrap_err().to_string();
            assert!(err.contains("server-only"), "client {k}: {err}");
        }

        // Client-only public_key on server must loud-fail.
        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["public_key"] = json!(pub_b64);
        let err = parse_server_cfg(&s).unwrap_err().to_string();
        assert!(err.contains("client-only"), "server public_key: {err}");

        // Dual spellings for mldsa65 fields must loud-fail.
        let mut c = client_tls(pub_key, "abcd");
        c["reality"]["mldsa65_verify"] = json!(vk1952);
        c["reality"]["mldsa65Verify"] = json!(vk1952);
        assert!(parse_client_cfg(&c)
            .unwrap_err()
            .to_string()
            .contains("both"));

        let mut s = server_tls(priv_key, vec!["abcd"], 443);
        s["reality"]["mldsa65_seed"] = json!(seed32);
        s["reality"]["mldsa65Seed"] = json!(seed32);
        assert!(parse_server_cfg(&s)
            .unwrap_err()
            .to_string()
            .contains("both"));

        // Disabled reality still validates limit_fallback subfields & spider_x path via validate_tls.
        let disabled_bad_lf = json!({
            "enabled": true,
            "reality": {
                "enabled": false,
                "limit_fallback_upload": {"bogus": 1}
            }
        });
        assert!(crate::validate::validate_tls(&disabled_bad_lf, "tls", true).is_err());

        let disabled_bad_spider = json!({
            "enabled": true,
            "reality": {
                "enabled": false,
                "spider_x": "no-leading-slash"
            }
        });
        assert!(crate::validate::validate_tls(&disabled_bad_spider, "tls", false).is_err());

        // Inbound with disabled reality carrying client-only spider_x loud-fails in validate_tls.
        let inbound_spider = json!({
            "enabled": true,
            "reality": {
                "enabled": false,
                "spider_x": "/spider"
            }
        });
        assert!(crate::validate::validate_tls(&inbound_spider, "tls", true)
            .unwrap_err()
            .to_string()
            .contains("client-only"));

        // Outbound with disabled reality carrying server-only fields loud-fails in validate_tls.
        for (k, v) in [
            ("limit_fallback_upload", json!({"bytes_per_sec": 10})),
            ("limitFallbackDownload", json!({"bytesPerSec": 10})),
            ("private_key", json!(priv_b64)),
            (
                "handshake",
                json!({"server": "example.com", "server_port": 443}),
            ),
            ("max_time_difference", json!("1m")),
            ("mldsa65_seed", json!("")),
        ] {
            let outbound_bad = json!({
                "enabled": true,
                "reality": {
                    "enabled": false,
                    k: v
                }
            });
            let err = crate::validate::validate_tls(&outbound_bad, "tls", false)
                .unwrap_err()
                .to_string();
            assert!(err.contains("server-only"), "outbound {k}: {err}");
        }
    }

    #[tokio::test]
    async fn spider_with_verified_custom_ca_and_untrusted_dest_behavior() {
        let (_priv, pub_key) = test_keypair();
        let signed = rcgen::generate_simple_self_signed(vec!["example.com".to_string()]).unwrap();
        let cert_pem = signed.cert.pem();
        let key_pem = signed.key_pair.serialize_pem();
        let acc = crate::tls_util::tls_acceptor(&json!({
            "enabled": true,
            "server_name": "example.com",
            "certificate": cert_pem,
            "key": key_pem,
            "alpn": ["http/1.1"]
        }))
        .unwrap()
        .unwrap();

        // 1) Untrusted dest with insecure=false: fails cert verification BEFORE sending GET.
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let acc1 = acc.clone();
        let srv1 = tokio::spawn(async move {
            let mut got = Vec::new();
            if let Ok(Ok(mut tls)) = tokio::time::timeout(
                Duration::from_secs(3),
                acc1.accept(Box::pin(srv_raw) as BoxStream),
            )
            .await
            {
                let mut buf = vec![0u8; 1024];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(300), tls.read(&mut buf)).await
                {
                    got.extend_from_slice(&buf[..n]);
                }
            }
            got
        });
        let mut tls_untrusted = client_tls(pub_key, "abcd");
        tls_untrusted["reality"]["spider_x"] = json!("/spider");
        assert!(client(
            Box::pin(cli_raw) as BoxStream,
            &tls_untrusted,
            "example.com"
        )
        .await
        .is_err());
        let got1 = tokio::time::timeout(Duration::from_secs(5), srv1)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&got1).contains("GET "),
            "untrusted MITM must not receive GET"
        );

        // 2) Trusted custom CA with insecure=false: completes TLS, sends GET, still errors.
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let acc2 = acc.clone();
        let srv2 = tokio::spawn(async move {
            let mut tls = acc2.accept(Box::pin(srv_raw) as BoxStream).await.unwrap();
            let mut got = Vec::new();
            let mut buf = vec![0u8; 2048];
            loop {
                let n = tls.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                    break;
                }
            }
            got
        });
        let mut tls_trusted = client_tls(pub_key, "abcd");
        tls_trusted["certificate"] = json!(cert_pem);
        tls_trusted["reality"]["spider_x"] = json!("/verified");
        let err = client(Box::pin(cli_raw) as BoxStream, &tls_trusted, "example.com")
            .await
            .err()
            .expect("spider must always error");
        assert!(
            err.to_string().contains("sent spider GET /verified"),
            "{err}"
        );
        let got2 = tokio::time::timeout(Duration::from_secs(5), srv2)
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&got2).starts_with("GET /verified HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn spider_skips_get_on_h2_alpn_and_vision_path_never_returns_wire() {
        let (_priv, pub_key) = test_keypair();
        // Explicit h2 ALPN negotiated by dest => skip GET and error.
        let h2_acc = crate::tls_util::tls_acceptor(&json!({
            "enabled": true,
            "server_name": "example.com",
            "alpn": ["h2"]
        }))
        .unwrap()
        .unwrap();
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let srv = tokio::spawn(async move {
            match h2_acc.accept(Box::pin(srv_raw) as BoxStream).await {
                Ok(mut tls) => {
                    let mut buf = vec![0u8; 512];
                    match tokio::time::timeout(Duration::from_millis(300), tls.read(&mut buf)).await
                    {
                        Ok(Ok(n)) => buf[..n].to_vec(),
                        _ => Vec::new(),
                    }
                }
                // Client closes as soon as it sees h2 ALPN; under TLS 1.3 the server's
                // post-handshake NewSessionTicket flush in accept() can hit BrokenPipe/EOF.
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    Vec::new()
                }
                Err(e) => panic!("unexpected h2 accept error: {e:?}"),
            }
        });
        let mut tls_h2 = client_tls(pub_key, "abcd");
        tls_h2["insecure"] = json!(true);
        tls_h2["alpn"] = json!(["h2"]);
        tls_h2["reality"]["spider_x"] = json!("/spider");
        let err = client(Box::pin(cli_raw) as BoxStream, &tls_h2, "example.com")
            .await
            .err()
            .expect("h2 spider must error");
        assert!(err.to_string().contains("not http/1.1"), "{err}");
        let got = tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .unwrap()
            .unwrap();
        assert!(!String::from_utf8_lossy(&got).contains("GET "));

        // Vision client path with spider_x also crawls and errors (never returns VisionWire).
        let h1_acc = crate::tls_util::tls_acceptor(&json!({
            "enabled": true,
            "server_name": "example.com",
            "alpn": ["http/1.1"]
        }))
        .unwrap()
        .unwrap();
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let srv = tokio::spawn(async move {
            let mut tls = h1_acc.accept(Box::pin(srv_raw) as BoxStream).await.unwrap();
            let mut got = Vec::new();
            let mut buf = vec![0u8; 2048];
            loop {
                let n = tls.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                    break;
                }
            }
            got
        });
        let mut tls_vis = client_tls(pub_key, "abcd");
        tls_vis["insecure"] = json!(true);
        tls_vis["reality"]["spider_x"] = json!("/vision-spider");
        assert!(
            client_vision(Box::pin(cli_raw) as BoxStream, &tls_vis, "example.com")
                .await
                .is_err()
        );
        let got = tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&got).starts_with("GET /vision-spider HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn spider_configured_still_allows_authenticated_reality_handshake() {
        let (priv_key, pub_key) = test_keypair();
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
                    let mut buf = [0u8; 4];
                    s.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"ping");
                    s.write_all(b"pong").await.unwrap();
                    s.flush().await.unwrap();
                }
                ServerOutcome::Proxied => panic!("authenticated client must not be proxied"),
            }
        });
        let mut cli_cfg = client_tls(pub_key, "abcd");
        cli_cfg["reality"]["spider_x"] = json!("/spider");
        let mut tls = client(Box::pin(cli_raw) as BoxStream, &cli_cfg, "example.com")
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(tls);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn limited_splice_throttles_download_and_counts_seeded_raw_toward_after_bytes() {
        let (priv_key, _pub_key) = test_keypair();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = listener.local_addr().unwrap().port();
        // Raw ClientHello (512 bytes) consumes the entire upload after_bytes gate (512),
        // leaving download throttled after its own 1024-byte gate.
        let raw = vec![0x16u8; 512];
        let down_payload: Vec<u8> = (0..14_336usize).map(|i| ((i * 7) % 251) as u8).collect();
        let expected_down = down_payload.clone();
        let raw_len = raw.len();
        let dest = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got_raw = vec![0u8; raw_len];
            sock.read_exact(&mut got_raw).await.unwrap();
            sock.write_all(&down_payload).await.unwrap();
            sock.shutdown().await.unwrap();
        });
        let mut s = server_tls(priv_key, vec!["abcd"], dest_port);
        // Upload disabled (bytes_per_sec=0); download has after_bytes=1024, rate=8192 B/s,
        // burst=4096 (<= rate, so capacity = rate = 8192).
        // Remaining throttled bytes = 14336 - 1024 - 8192 = 5120 B @ 8192 B/s => ~625 ms.
        s["reality"]["limit_fallback_upload"] = json!({
            "after_bytes": 512,
            "bytes_per_sec": 0,
            "burst_bytes_per_sec": 100
        });
        s["reality"]["limit_fallback_download"] = json!({
            "after_bytes": 1024,
            "bytes_per_sec": 8192,
            "burst_bytes_per_sec": 4096
        });
        let cfg = parse_server_cfg(&s).unwrap();
        let (client_side, server_side) = tokio::io::duplex(65536);
        let start = tokio::time::Instant::now();
        let splice = tokio::spawn(async move {
            splice_to_dest(Box::pin(server_side) as BoxStream, raw, &cfg)
                .await
                .unwrap();
        });
        let (mut rd, mut wr) = tokio::io::split(client_side);
        wr.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        let elapsed = start.elapsed();
        splice.await.unwrap();
        dest.await.unwrap();
        assert_eq!(got, expected_down);
        assert!(
            elapsed >= Duration::from_millis(300),
            "limited splice did not delay throttled download: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn spider_bounds_oversized_response_and_errors() {
        let (_priv, pub_key) = test_keypair();
        let acc = crate::tls_util::tls_acceptor(&json!({
            "enabled": true,
            "server_name": "example.com",
            "alpn": ["http/1.1"]
        }))
        .unwrap()
        .unwrap();
        let (cli_raw, srv_raw) = tokio::io::duplex(65536);
        let server = tokio::spawn(async move {
            let mut tls = acc.accept(Box::pin(srv_raw) as BoxStream).await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            // Stream way more than the 16 KiB spider cap; client must stop and close.
            let chunk = vec![b'A'; 8192];
            let mut sent = 0usize;
            for _ in 0..64 {
                match tls.write(&chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sent += n,
                }
            }
            sent
        });
        let mut tls_cfg = client_tls(pub_key, "abcd");
        tls_cfg["insecure"] = json!(true);
        tls_cfg["reality"]["spider_x"] = json!("/huge");
        let err = client(Box::pin(cli_raw) as BoxStream, &tls_cfg, "example.com")
            .await
            .err()
            .expect("spider must error even on huge response");
        assert!(err.to_string().contains("sent spider GET /huge"), "{err}");
        let sent = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        // Server should stop well short of writing all 512 KiB once client closes after 16 KiB.
        assert!(sent < 256 * 1024, "client drained too much: {sent} bytes");
    }

    #[test]
    fn validate_config_wires_reality_subfields_mldsa_and_sides() {
        let (priv_key, pub_key) = test_keypair();
        let seed32 = URL_SAFE_NO_PAD.encode([3u8; 32]);
        let vk1952 = URL_SAFE_NO_PAD.encode(vec![4u8; 1952]);

        // Valid inbound with limit_fallback_upload/download + valid outbound with spider_x.
        let mut srv = server_tls(priv_key, vec!["abcd"], 443);
        srv["reality"]["limit_fallback_upload"] =
            json!({"after_bytes": 100, "bytes_per_sec": 1024});
        srv["reality"]["limitFallbackDownload"] = json!({"bytesPerSec": 2048});
        let mut cli = client_tls(pub_key, "abcd");
        cli["reality"]["spider_x"] = json!("/spider");
        let ok_cfg = json!({
            "inbounds": [{
                "type": "vless", "tag": "in-vless", "listen": "127.0.0.1", "listen_port": 443,
                "users": [{"uuid": "00000000-0000-0000-0000-000000000001"}],
                "tls": srv
            }],
            "outbounds": [{
                "type": "vless", "tag": "out-vless", "server": "127.0.0.1", "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "tls": cli
            }]
        });
        assert!(
            crate::validate::validate_config(&ok_cfg).is_ok(),
            "{:?}",
            crate::validate::validate_config(&ok_cfg)
        );

        // Enabled REALITY outbound with valid ML-DSA-65 verify key loud-fails in validate_config.
        let mut bad_mldsa_out = ok_cfg.clone();
        bad_mldsa_out["outbounds"][0]["tls"]["reality"]["mldsa65_verify"] = json!(vk1952);
        let err = crate::validate::validate_config(&bad_mldsa_out)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ML-DSA-65 REALITY is unsupported"), "{err}");

        // Enabled REALITY inbound with valid ML-DSA-65 seed loud-fails in validate_config.
        let mut bad_mldsa_in = ok_cfg.clone();
        bad_mldsa_in["inbounds"][0]["tls"]["reality"]["mldsa65_seed"] = json!(seed32);
        let err = crate::validate::validate_config(&bad_mldsa_in)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ML-DSA-65 REALITY is unsupported"), "{err}");

        // Wrong-side limit_fallback on outbound loud-fails in validate_config.
        let mut bad_side_out = ok_cfg.clone();
        bad_side_out["outbounds"][0]["tls"]["reality"]["limit_fallback_upload"] =
            json!({"bytes_per_sec": 10});
        assert!(crate::validate::validate_config(&bad_side_out).is_err());

        // Wrong-side spider_x on inbound loud-fails in validate_config.
        let mut bad_side_in = ok_cfg.clone();
        bad_side_in["inbounds"][0]["tls"]["reality"]["spider_x"] = json!("/x");
        assert!(crate::validate::validate_config(&bad_side_in).is_err());
    }

    #[tokio::test]
    async fn expired_max_time_difference_falls_back_verbatim_to_dest() {
        let (priv_key, pub_key) = test_keypair();
        let dest_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest_ln.local_addr().unwrap().port();
        let dest_reply = b"REALITY-DEST-FALLBACK-OK-200\r\n";

        let dest_task = tokio::spawn(async move {
            let (mut sock, _) = dest_ln.accept().await.unwrap();
            let mut got = vec![0u8; 4096];
            let n = sock.read(&mut got).await.unwrap();
            got.truncate(n);
            sock.write_all(dest_reply).await.unwrap();
            sock.shutdown().await.unwrap();
            got
        });

        let mut srv_cfg = server_tls(priv_key, vec!["abcd"], dest_port);
        srv_cfg["reality"]["max_time_difference"] = json!("500ms");

        // Build a valid REALITY ClientHello encrypted with a timestamp 2s in the past
        // (> 500ms max_time_difference) and verify verbatim c2s+s2c transparent splice.
        let cli_cfg = parse_client_cfg(&client_tls(pub_key, "abcd")).unwrap();
        let mut raw_ch = {
            let (a, mut b) = tokio::io::duplex(16 * 1024);
            let c_task = tokio::spawn(async move {
                let _ = client(Box::pin(a), &client_tls(pub_key, "abcd"), "example.com").await;
            });
            let mut buf = vec![0u8; 8192];
            let n = b.read(&mut buf).await.unwrap();
            c_task.abort();
            buf.truncate(n);
            buf
        };
        assert!(!raw_ch.is_empty());
        // Wait >1s so the ClientHello's embedded Unix-second timestamp exceeds 500ms max_time_difference.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let _ = cli_cfg;

        let (mut cli_end, srv_end) = tokio::io::duplex(16 * 1024);
        let srv_task = tokio::spawn(async move { server(Box::pin(srv_end), &srv_cfg).await });

        cli_end.write_all(&raw_ch).await.unwrap();
        cli_end.shutdown().await.unwrap();
        let mut s2c = Vec::new();
        cli_end.read_to_end(&mut s2c).await.unwrap();

        let outcome = srv_task.await.unwrap().unwrap();
        assert!(
            matches!(outcome, ServerOutcome::Proxied),
            "expired max_time_difference must transparently splice to dest"
        );
        let dest_got = dest_task.await.unwrap();
        assert_eq!(
            dest_got, raw_ch,
            "c2s bytes forwarded to dest must match ClientHello verbatim"
        );
        assert_eq!(
            s2c, dest_reply,
            "s2c bytes returned from dest must reach client verbatim"
        );
        raw_ch.clear();
    }
}

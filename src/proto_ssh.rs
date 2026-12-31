//! SSH client outbound (`type: "ssh"`, direct-tcpip channel forwarding)
//! matching upstream sing-box v1.14.11 (`option/ssh.go` +
//! `protocol/ssh/outbound.go`).
//!
//! ## Dependency / feature choice (`Cargo.toml`)
//! Uses `russh = "0.66.2"` (pure-Rust SSH protocol implementation, already
//! pinned in `Cargo.lock` via `psiphon-rust`) with `default-features = false`
//! and `ring` (already in tree via `rustls`) rather than `aws-lc-rs` to avoid
//! CMake / `aws-lc-sys` binary bloat, plus `flate2` (already in tree) and the
//! AES / DH / ECDH / ML-KEM / SHA-1 / RSA / ECDSA / encrypted-key feature set
//! needed to cover upstream Go SSH key and algorithm options.
//!
//! ## Scope, defaults & honest limits
//! - TCP only: `dial_udp` returns an explicit `"ssh outbound does not support
//!   UDP"` error (matching upstream).
//! - Algorithm defaults when `cipher` / `mac` / `key_exchange` /
//!   `host_key_algorithms` are omitted use `russh::Preferred::DEFAULT`, which
//!   is an approximation relative to upstream Go `golang.org/x/crypto/ssh`
//!   defaults. Any explicitly requested algorithm that `russh` cannot honour
//!   fails loudly at config check/build time rather than being silently dropped.
//! - Interoperability against OpenSSH `sshd` and upstream `sing-box` 1.14.11
//!   has not yet been verified (no `sshd` in the test sandbox); loopback tests
//!   exercise an in-process `russh::server`.

use crate::core::*;
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rand::Rng;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{cipher, kex, mac, Preferred, SshId};
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

const DEFAULT_SSH_PORT: u16 = 22;
const DEFAULT_SSH_USER: &str = "root";
const SSH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const SSH_CHANNEL_TIMEOUT: Duration = Duration::from_secs(20);
const RFC4253_MAX_CLIENT_VERSION_LEN: usize = 253; // + "\r\n" == 255 bytes

// ============================================================================
// Configuration & validation
// ============================================================================

struct SshOutboundCfg {
    tag: String,
    server: Addr,
    user: String,
    password: Option<String>,
    private_key: Option<Arc<PrivateKey>>,
    /// Raw SSH public key wire blobs allowed for server host-key verification.
    /// Empty means accept any host key (upstream behaviour).
    host_keys: Vec<Vec<u8>>,
    /// Explicit client identification string (`None` = generate random version).
    client_version: Option<String>,
    preferred: Preferred,
}

/// Parse a sing-box `Listable[string]` field strictly:
/// - Absent or `null` -> `Ok(None)`
/// - String `""` -> `Ok(None)`
/// - Non-empty string -> `Ok(Some(vec![s]))`
/// - Empty array `[]` -> `Ok(None)`
/// - Non-empty array of strings -> `Ok(Some(vec))`
/// - Any wrong type (or non-string array element) -> loud error.
fn listable_strings_strict(v: &Value, k: &str, ctx: &str) -> Result<Option<Vec<String>>> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(vec![s.clone()]))
            }
        }
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Ok(None);
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow!("{ctx}: {k}[{idx}] must be a string, got {item}"))?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        Some(other) => Err(anyhow!(
            "{ctx}: {k} must be a string or array of strings, got {other}"
        )),
    }
}

/// Expand leading `~` / `~/` and `$HOME` / `${HOME}` in `private_key_path`.
fn expand_home_path(raw: &str) -> Result<PathBuf> {
    let needs_home =
        raw == "~" || raw.starts_with("~/") || raw.contains("${HOME}") || contains_dollar_home(raw);
    if !needs_home {
        return Ok(PathBuf::from(raw));
    }
    let home = std::env::var("HOME").map_err(|_| {
        anyhow!("ssh outbound: private_key_path '{raw}' references HOME, but HOME is not set")
    })?;
    let mut s = if raw == "~" {
        home.clone()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else {
        raw.to_string()
    };
    s = s.replace("${HOME}", &home);
    s = replace_dollar_home(&s, &home);
    Ok(PathBuf::from(s))
}

fn is_env_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_dollar_home(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 5] == b"$HOME"
            && (i + 5 == bytes.len() || !is_env_ident_byte(bytes[i + 5]))
        {
            return true;
        }
        i += 1;
    }
    false
}

fn replace_dollar_home(s: &str, home: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 5 <= bytes.len()
            && &bytes[i..i + 5] == b"$HOME"
            && (i + 5 == bytes.len() || !is_env_ident_byte(bytes[i + 5]))
        {
            out.push_str(home);
            i += 5;
        } else {
            // Safe: advance by full UTF-8 char from current char boundary.
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Validate `client_version` per RFC 4253 §4.2:
/// `SSH-protoversion-softwareversion[ SP comments]` (without trailing CR LF).
fn validate_client_version(ver: &str) -> Result<()> {
    let rest = ver
        .strip_prefix("SSH-2.0-")
        .or_else(|| ver.strip_prefix("SSH-1.99-"))
        .ok_or_else(|| {
            anyhow!(
                "ssh outbound: invalid client_version '{ver}': must start with 'SSH-2.0-' or 'SSH-1.99-'"
            )
        })?;
    if ver.len() > RFC4253_MAX_CLIENT_VERSION_LEN {
        return Err(anyhow!(
            "ssh outbound: client_version exceeds RFC 4253 maximum length ({} > {RFC4253_MAX_CLIENT_VERSION_LEN} bytes)",
            ver.len()
        ));
    }
    if ver.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(anyhow!(
            "ssh outbound: invalid client_version '{ver}': must not contain CR, LF, or NUL"
        ));
    }
    if ver.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
        return Err(anyhow!(
            "ssh outbound: invalid client_version '{ver}': must contain only printable US-ASCII characters"
        ));
    }
    if rest.is_empty() {
        return Err(anyhow!(
            "ssh outbound: invalid client_version '{ver}': missing software version"
        ));
    }
    if rest.starts_with(' ') || rest.ends_with(' ') {
        return Err(anyhow!(
            "ssh outbound: invalid client_version '{ver}': invalid leading or trailing space"
        ));
    }
    // RFC 4253 §4.2: softwareversion MUST NOT contain whitespace; an optional
    // single SP may separate softwareversion from non-empty comments.
    if let Some((software, comments)) = rest.split_once(' ') {
        if software.is_empty() || comments.is_empty() || comments.starts_with(' ') {
            return Err(anyhow!(
                "ssh outbound: invalid client_version '{ver}': malformed softwareversion/comments spacing"
            ));
        }
    }
    Ok(())
}

/// Generate a plausible OpenSSH client version matching upstream sing-box
/// `protocol/ssh/outbound.go::randomVersion()`.
fn random_client_version() -> String {
    let mut rng = rand::thread_rng();
    if rng.gen_bool(0.5) {
        format!("SSH-2.0-OpenSSH_7.{}", rng.gen_range(0..10))
    } else {
        format!("SSH-2.0-OpenSSH_8.{}", rng.gen_range(0..9))
    }
}

fn map_cipher(name: &str) -> Result<cipher::Name> {
    match name {
        "chacha20-poly1305@openssh.com" => Ok(cipher::CHACHA20_POLY1305),
        "aes128-gcm@openssh.com" => Ok(cipher::AES_128_GCM),
        "aes256-gcm@openssh.com" => Ok(cipher::AES_256_GCM),
        "aes128-ctr" => Ok(cipher::AES_128_CTR),
        "aes192-ctr" => Ok(cipher::AES_192_CTR),
        "aes256-ctr" => Ok(cipher::AES_256_CTR),
        "aes128-cbc" => Ok(cipher::AES_128_CBC),
        "aes192-cbc" => Ok(cipher::AES_192_CBC),
        "aes256-cbc" => Ok(cipher::AES_256_CBC),
        other => Err(anyhow!(
            "ssh outbound: unsupported cipher algorithm '{other}'"
        )),
    }
}

fn map_mac(name: &str) -> Result<mac::Name> {
    match name {
        "hmac-sha2-256-etm@openssh.com" => Ok(mac::HMAC_SHA256_ETM),
        "hmac-sha2-512-etm@openssh.com" => Ok(mac::HMAC_SHA512_ETM),
        "hmac-sha2-256" => Ok(mac::HMAC_SHA256),
        "hmac-sha2-512" => Ok(mac::HMAC_SHA512),
        "hmac-sha1-etm@openssh.com" => Ok(mac::HMAC_SHA1_ETM),
        "hmac-sha1" => Ok(mac::HMAC_SHA1),
        other => Err(anyhow!("ssh outbound: unsupported mac algorithm '{other}'")),
    }
}

fn map_kex(name: &str) -> Result<kex::Name> {
    match name {
        "mlkem768x25519-sha256" => Ok(kex::MLKEM768X25519_SHA256),
        "mlkem768nistp256-sha256" => Ok(kex::MLKEM768NISTP256_SHA256),
        "mlkem1024nistp384-sha384" => Ok(kex::MLKEM1024NISTP384_SHA384),
        "curve25519-sha256" => Ok(kex::CURVE25519),
        "curve25519-sha256@libssh.org" => Ok(kex::CURVE25519_PRE_RFC_8731),
        "ecdh-sha2-nistp256" => Ok(kex::ECDH_SHA2_NISTP256),
        "ecdh-sha2-nistp384" => Ok(kex::ECDH_SHA2_NISTP384),
        "ecdh-sha2-nistp521" => Ok(kex::ECDH_SHA2_NISTP521),
        "diffie-hellman-group14-sha256" => Ok(kex::DH_G14_SHA256),
        "diffie-hellman-group15-sha512" => Ok(kex::DH_G15_SHA512),
        "diffie-hellman-group16-sha512" => Ok(kex::DH_G16_SHA512),
        "diffie-hellman-group17-sha512" => Ok(kex::DH_G17_SHA512),
        "diffie-hellman-group18-sha512" => Ok(kex::DH_G18_SHA512),
        "diffie-hellman-group-exchange-sha256" => Ok(kex::DH_GEX_SHA256),
        "diffie-hellman-group14-sha1" => Ok(kex::DH_G14_SHA1),
        "diffie-hellman-group1-sha1" => Ok(kex::DH_G1_SHA1),
        "diffie-hellman-group-exchange-sha1" => Ok(kex::DH_GEX_SHA1),
        other => Err(anyhow!(
            "ssh outbound: unsupported key_exchange algorithm '{other}'"
        )),
    }
}

fn map_host_key_algorithm(name: &str) -> Result<Algorithm> {
    match name {
        "ssh-ed25519" => Ok(Algorithm::Ed25519),
        "ecdsa-sha2-nistp256" => Ok(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        }),
        "ecdsa-sha2-nistp384" => Ok(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        }),
        "ecdsa-sha2-nistp521" => Ok(Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        }),
        "rsa-sha2-512" => Ok(Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        }),
        "rsa-sha2-256" => Ok(Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        }),
        "ssh-rsa" => Ok(Algorithm::Rsa { hash: None }),
        other => Err(anyhow!(
            "ssh outbound: unsupported host_key_algorithms entry '{other}'"
        )),
    }
}

fn is_supported_key_algorithm(alg: &Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::Ed25519
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521,
            }
            | Algorithm::Rsa { .. }
    )
}

/// Parse one authorized_keys-formatted host_key entry (`"<algo> <base64>[ <comment>]"`)
/// into its canonical SSH wire public-key blob.
fn parse_host_key_entry(entry: &str, idx: usize) -> Result<Vec<u8>> {
    if entry.contains(['\r', '\n']) {
        return Err(anyhow!(
            "ssh outbound: host_key[{idx}] must be a single line (no CR/LF)"
        ));
    }
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("ssh outbound: host_key[{idx}] is empty"));
    }
    let pk = PublicKey::from_openssh(trimmed)
        .map_err(|e| anyhow!("ssh outbound: malformed host_key[{idx}] ('{trimmed}'): {e}"))?;
    if !is_supported_key_algorithm(&pk.algorithm()) {
        return Err(anyhow!(
            "ssh outbound: host_key[{idx}] uses unsupported key type '{}'",
            pk.algorithm().as_str()
        ));
    }
    pk.to_bytes()
        .map_err(|e| anyhow!("ssh outbound: failed to encode host_key[{idx}]: {e}"))
}

fn parse_private_key(pem: &str, passphrase: Option<&str>) -> Result<PrivateKey> {
    let key = russh::keys::decode_secret_key(pem, passphrase).map_err(|e| match e {
        russh::keys::Error::UnsupportedKeyType {
            key_type_string, ..
        } => anyhow!("ssh outbound: unsupported private_key type '{key_type_string}'"),
        russh::keys::Error::KeyIsEncrypted => {
            anyhow!("ssh outbound: private_key is encrypted (set private_key_passphrase)")
        }
        other => anyhow!("ssh outbound: failed to parse private_key: {other}"),
    })?;
    if !is_supported_key_algorithm(&key.algorithm()) {
        return Err(anyhow!(
            "ssh outbound: unsupported private_key algorithm '{}'",
            key.algorithm().as_str()
        ));
    }
    Ok(key)
}

fn parse_outbound_cfg(v: &Value) -> Result<SshOutboundCfg> {
    let ctx = "ssh outbound";
    let tag = s_strict(v, "tag", ctx)?.unwrap_or("").to_string();

    let host = s_strict(v, "server", ctx)?
        .ok_or_else(|| anyhow!("{ctx}: missing required field 'server'"))?;
    if !is_valid_bare_host(host) {
        return Err(anyhow!("{ctx}: server '{host}' is not a valid host"));
    }
    let port = match u_strict_range(v, "server_port", ctx, 1, u16::MAX as u64)? {
        Some(p) => p as u16,
        None => DEFAULT_SSH_PORT,
    };
    let server = if let Ok(ip) = host.parse::<IpAddr>() {
        Addr::Socket(SocketAddr::new(ip, port))
    } else {
        Addr::Domain(host.to_string(), port)
    };

    let user = s_strict(v, "user", ctx)?
        .filter(|x| !x.is_empty())
        .unwrap_or(DEFAULT_SSH_USER)
        .to_string();

    let password = s_strict(v, "password", ctx)?
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string());

    let passphrase = s_strict(v, "private_key_passphrase", ctx)?
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string());

    let private_key_lines = listable_strings_strict(v, "private_key", ctx)?;
    let private_key_path = s_strict(v, "private_key_path", ctx)?
        .filter(|x| !x.is_empty())
        .map(|x| x.to_string());

    let private_key = if let Some(lines) = private_key_lines {
        let joined = lines.join("\n");
        Some(Arc::new(parse_private_key(&joined, passphrase.as_deref())?))
    } else if let Some(raw_path) = private_key_path {
        let path = expand_home_path(&raw_path)?;
        let content = std::fs::read_to_string(&path).map_err(|e| {
            anyhow!(
                "{ctx}: failed to read private_key_path '{}': {e}",
                path.display()
            )
        })?;
        Some(Arc::new(parse_private_key(
            &content,
            passphrase.as_deref(),
        )?))
    } else {
        None
    };

    let host_keys = match listable_strings_strict(v, "host_key", ctx)? {
        Some(entries) => entries
            .iter()
            .enumerate()
            .map(|(i, e)| parse_host_key_entry(e, i))
            .collect::<Result<Vec<_>>>()?,
        None => Vec::new(),
    };

    let client_version = match s_strict(v, "client_version", ctx)?.filter(|x| !x.is_empty()) {
        Some(ver) => {
            validate_client_version(ver)?;
            Some(ver.to_string())
        }
        None => None,
    };

    // Start from russh::Preferred::DEFAULT (labelled approximation vs Go
    // x/crypto/ssh defaults) and override each explicitly configured list.
    let mut preferred = Preferred::DEFAULT;

    if let Some(ciphers) = listable_strings_strict(v, "cipher", ctx)? {
        let mapped = ciphers
            .iter()
            .map(|c| map_cipher(c))
            .collect::<Result<Vec<_>>>()?;
        preferred.cipher = Cow::Owned(mapped);
    }

    if let Some(macs) = listable_strings_strict(v, "mac", ctx)? {
        let mapped = macs
            .iter()
            .map(|m| map_mac(m))
            .collect::<Result<Vec<_>>>()?;
        preferred.mac = Cow::Owned(mapped);
    }

    if let Some(kexes) = listable_strings_strict(v, "key_exchange", ctx)? {
        let mut mapped = kexes
            .iter()
            .map(|k| map_kex(k))
            .collect::<Result<Vec<_>>>()?;
        // Preserve RFC 8308 ext-info (for RSA-SHA2 negotiation) and OpenSSH
        // strict-kex signalling alongside custom KEX selections.
        mapped.push(kex::EXTENSION_SUPPORT_AS_CLIENT);
        mapped.push(kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT);
        preferred.kex = Cow::Owned(mapped);
    }

    if let Some(algos) = listable_strings_strict(v, "host_key_algorithms", ctx)? {
        let mapped = algos
            .iter()
            .map(|a| map_host_key_algorithm(a))
            .collect::<Result<Vec<_>>>()?;
        preferred.key = Cow::Owned(mapped);
    }

    Ok(SshOutboundCfg {
        tag,
        server,
        user,
        password,
        private_key,
        host_keys,
        client_version,
        preferred,
    })
}

/// Shared outbound semantic validator called from `validate.rs`, guaranteeing
/// parity between `validate_config`, `Engine::new`, `check`, and direct
/// `build_outbound`.
pub(crate) fn validate_outbound_semantics(v: &Value) -> Result<()> {
    let _ = s_strict(v, "detour", "ssh outbound")?;
    let _ = parse_outbound_cfg(v)?;
    Ok(())
}

// ============================================================================
// russh client handler & stream wrapper
// ============================================================================

#[derive(Debug)]
enum SshClientError {
    Russh(russh::Error),
    HostKeyMismatch(String),
}

impl fmt::Display for SshClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SshClientError::Russh(e) => write!(f, "{e}"),
            SshClientError::HostKeyMismatch(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for SshClientError {}

impl From<russh::Error> for SshClientError {
    fn from(e: russh::Error) -> Self {
        SshClientError::Russh(e)
    }
}

struct SshClientHandler {
    host_keys: Vec<Vec<u8>>,
}

impl russh::client::Handler for SshClientHandler {
    type Error = SshClientError;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if self.host_keys.is_empty() {
            return Ok(true);
        }
        let pk = server_public_key.public_key();
        let wire_blob = pk.to_bytes().map_err(|e| {
            SshClientError::HostKeyMismatch(format!(
                "ssh host key verification failed: unable to encode server key: {e}"
            ))
        })?;
        if self.host_keys.iter().any(|allowed| allowed == &wire_blob) {
            Ok(true)
        } else {
            Err(SshClientError::HostKeyMismatch(format!(
                "ssh host key mismatch: server presented {} {} which is not in configured host_key list",
                pk.algorithm().as_str(),
                pk.fingerprint(HashAlg::Sha256),
            )))
        }
    }
}

/// Thin wrapper over `russh::ChannelStream` that:
/// - treats zero-length writes as `Ok(0)` (instead of russh's `WriteZero`),
/// - makes `poll_shutdown` idempotent (sends SSH `CHANNEL_EOF` once),
/// - propagates remote `CHANNEL_EOF` as read EOF cleanly for TCP half-close.
struct SshChannelStream {
    inner: russh::ChannelStream<russh::client::Msg>,
    shutdown_done: bool,
}

impl SshChannelStream {
    fn new(inner: russh::ChannelStream<russh::client::Msg>) -> Self {
        Self {
            inner,
            shutdown_done: false,
        }
    }
}

impl AsyncRead for SshChannelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshChannelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                self.shutdown_done = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

// ============================================================================
// Outbound runtime
// ============================================================================

struct SshOutbound {
    cfg: SshOutboundCfg,
    detour: Option<OutboundRef>,
    session: Mutex<Option<Arc<russh::client::Handle<SshClientHandler>>>>,
}

impl SshOutbound {
    fn build_russh_config(&self) -> Arc<russh::client::Config> {
        let client_version = self
            .cfg
            .client_version
            .clone()
            .unwrap_or_else(random_client_version);
        Arc::new(russh::client::Config {
            client_id: SshId::Standard(Cow::Owned(client_version)),
            preferred: self.cfg.preferred.clone(),
            inactivity_timeout: None,
            nodelay: true,
            ..Default::default()
        })
    }

    async fn dial_transport(&self) -> Result<BoxStream> {
        match &self.detour {
            Some(detour_ob) => detour_ob.dial_tcp(&self.cfg.server).await.map_err(|e| {
                anyhow!(
                    "ssh outbound '{}': detour '{}' failed to dial {}: {e}",
                    self.cfg.tag,
                    detour_ob.tag(),
                    self.cfg.server
                )
            }),
            None => {
                let addr = self.cfg.server.resolve().await?;
                let tcp = connect_tcp(addr).await?;
                Ok(Box::pin(tcp))
            }
        }
    }

    async fn connect_and_auth(&self) -> Result<russh::client::Handle<SshClientHandler>> {
        if self.cfg.password.is_none() && self.cfg.private_key.is_none() {
            return Err(anyhow!(
                "ssh outbound '{}': no authentication method configured (set password, private_key, or private_key_path)",
                self.cfg.tag
            ));
        }

        let transport = self.dial_transport().await?;
        let ssh_cfg = self.build_russh_config();
        let handler = SshClientHandler {
            host_keys: self.cfg.host_keys.clone(),
        };

        let mut handle = tokio::time::timeout(
            SSH_HANDSHAKE_TIMEOUT,
            russh::client::connect_stream(ssh_cfg, transport, handler),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "ssh outbound '{}': handshake timeout connecting to {}",
                self.cfg.tag,
                self.cfg.server
            )
        })?
        .map_err(|e| anyhow!("ssh outbound '{}': handshake failed: {e}", self.cfg.tag))?;

        let mut authenticated = false;
        let mut last_err: Option<anyhow::Error> = None;

        // Upstream auth order: password first (if set), then publickey (if set).
        if let Some(password) = &self.cfg.password {
            match tokio::time::timeout(
                SSH_HANDSHAKE_TIMEOUT,
                handle.authenticate_password(self.cfg.user.as_str(), password.as_str()),
            )
            .await
            {
                Ok(Ok(res)) if res.success() => {
                    authenticated = true;
                }
                Ok(Ok(_)) => {
                    last_err = Some(anyhow!("password authentication rejected"));
                }
                Ok(Err(e)) => {
                    last_err = Some(anyhow!("password authentication error: {e}"));
                }
                Err(_) => {
                    return Err(anyhow!(
                        "ssh outbound '{}': password authentication timeout",
                        self.cfg.tag
                    ));
                }
            }
        }

        if !authenticated {
            if let Some(key) = &self.cfg.private_key {
                let hash_alg = if key.algorithm().is_rsa() {
                    tokio::time::timeout(SSH_HANDSHAKE_TIMEOUT, handle.best_supported_rsa_hash())
                        .await
                        .map_err(|_| {
                            anyhow!(
                                "ssh outbound '{}': timeout negotiating RSA hash algorithm",
                                self.cfg.tag
                            )
                        })?
                        .map_err(|e| {
                            anyhow!(
                                "ssh outbound '{}': RSA hash negotiation failed: {e}",
                                self.cfg.tag
                            )
                        })?
                        .flatten()
                } else {
                    None
                };

                let key_with_alg = PrivateKeyWithHashAlg::new(Arc::clone(key), hash_alg);
                match tokio::time::timeout(
                    SSH_HANDSHAKE_TIMEOUT,
                    handle.authenticate_publickey(self.cfg.user.as_str(), key_with_alg),
                )
                .await
                {
                    Ok(Ok(res)) if res.success() => {
                        authenticated = true;
                    }
                    Ok(Ok(_)) => {
                        last_err = Some(anyhow!("publickey authentication rejected"));
                    }
                    Ok(Err(e)) => {
                        last_err = Some(anyhow!("publickey authentication error: {e}"));
                    }
                    Err(_) => {
                        return Err(anyhow!(
                            "ssh outbound '{}': publickey authentication timeout",
                            self.cfg.tag
                        ));
                    }
                }
            }
        }

        if !authenticated {
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, "", "")
                .await;
            let detail = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "authentication failed".to_string());
            return Err(anyhow!(
                "ssh outbound '{}': authentication failed for user '{}': {detail}",
                self.cfg.tag,
                self.cfg.user
            ));
        }

        Ok(handle)
    }

    async fn open_direct_tcpip(
        &self,
        handle: &russh::client::Handle<SshClientHandler>,
        dest: &Addr,
    ) -> Result<BoxStream> {
        let host = dest.host();
        let port = dest.port() as u32;
        let channel = tokio::time::timeout(
            SSH_CHANNEL_TIMEOUT,
            handle.channel_open_direct_tcpip(host, port, "127.0.0.1", 0),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "ssh outbound '{}': direct-tcpip channel open timeout to {dest}",
                self.cfg.tag
            )
        })?
        .map_err(|e| {
            anyhow!(
                "ssh outbound '{}': direct-tcpip channel open to {dest} failed: {e}",
                self.cfg.tag
            )
        })?;
        Ok(Box::pin(SshChannelStream::new(channel.into_stream())))
    }
}

#[async_trait]
impl Outbound for SshOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> &str {
        "ssh"
    }

    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let (handle, was_cached) = {
            let mut guard = self.session.lock().await;
            if let Some(cached) = guard.as_ref().filter(|h| !h.is_closed()) {
                (Arc::clone(cached), true)
            } else {
                *guard = None;
                let fresh = Arc::new(self.connect_and_auth().await?);
                *guard = Some(Arc::clone(&fresh));
                (fresh, false)
            }
        };

        match self.open_direct_tcpip(&handle, dest).await {
            Ok(stream) => Ok(stream),
            Err(first_err) => {
                // Drop the failed cached session (only if still pointing to the
                // same handle so we don't clobber a concurrent reconnect).
                let retry_handle = {
                    let mut guard = self.session.lock().await;
                    if guard.as_ref().is_some_and(|h| Arc::ptr_eq(h, &handle)) {
                        *guard = None;
                    }
                    if !was_cached {
                        return Err(first_err);
                    }
                    if let Some(other) = guard.as_ref().filter(|h| !h.is_closed()) {
                        Arc::clone(other)
                    } else {
                        let fresh = Arc::new(self.connect_and_auth().await?);
                        *guard = Some(Arc::clone(&fresh));
                        fresh
                    }
                };

                match self.open_direct_tcpip(&retry_handle, dest).await {
                    Ok(stream) => Ok(stream),
                    Err(retry_err) => {
                        let mut guard = self.session.lock().await;
                        if guard
                            .as_ref()
                            .is_some_and(|h| Arc::ptr_eq(h, &retry_handle))
                        {
                            *guard = None;
                        }
                        Err(retry_err)
                    }
                }
            }
        }
    }

    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        Err(anyhow!("ssh outbound does not support UDP"))
    }
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "ssh" {
        return Ok(None);
    }
    let detour = match s_strict(v, "detour", "ssh outbound")?.filter(|x| !x.is_empty()) {
        Some(tag) => Some(reg.get(tag).map_err(|_| {
            anyhow!(
                "ssh outbound {}: detour outbound not found: {tag}",
                tag_of(v)
            )
        })?),
        None => None,
    };
    let cfg = parse_outbound_cfg(v)?;
    crate::validate::validate_outbound_schema_for_kind("ssh", v, "ssh outbound")?;
    Ok(Some(Arc::new(SshOutbound {
        cfg,
        detour,
        session: Mutex::new(None),
    })))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::{self, private::Ed25519Keypair, LineEnding};
    use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
    use russh::Channel;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_ed25519_key(seed_byte: u8) -> PrivateKey {
        let kp = Ed25519Keypair::from_seed(&[seed_byte; 32]);
        PrivateKey::from(kp)
    }

    fn key_to_openssh_pem(key: &PrivateKey) -> String {
        key.to_openssh(LineEnding::LF)
            .expect("encode openssh private key")
            .to_string()
    }

    fn pubkey_to_openssh(key: &PrivateKey) -> String {
        key.public_key()
            .to_openssh()
            .expect("encode openssh public key")
    }

    // ------------------------------------------------------------------------
    // Config defaults, parsing & loud-fail unit tests
    // ------------------------------------------------------------------------

    #[test]
    fn defaults_and_explicit_values_honoured() {
        let reg = Registry::default();
        let min = json!({
            "type": "ssh",
            "tag": "ssh-min",
            "server": "127.0.0.1"
        });
        let cfg = parse_outbound_cfg(&min).expect("minimal ssh config parses");
        assert_eq!(cfg.server, Addr::Socket("127.0.0.1:22".parse().unwrap()));
        assert_eq!(cfg.user, "root");
        assert!(cfg.password.is_none());
        assert!(cfg.private_key.is_none());
        assert!(cfg.host_keys.is_empty());
        assert!(cfg.client_version.is_none());
        assert!(build_outbound(&min, &reg).unwrap().is_some());

        let host_k = test_ed25519_key(0x11);
        let client_k = test_ed25519_key(0x22);
        let full = json!({
            "type": "ssh",
            "tag": "ssh-full",
            "server": "ssh.example.com",
            "server_port": 2222,
            "user": "alice",
            "password": "secret",
            "private_key": key_to_openssh_pem(&client_k),
            "host_key": [format!("{} host@test", pubkey_to_openssh(&host_k))],
            "host_key_algorithms": ["ssh-ed25519", "rsa-sha2-256"],
            "client_version": "SSH-2.0-OpenSSH_8.9p1 Custom",
            "cipher": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
            "mac": ["hmac-sha2-256-etm@openssh.com"],
            "key_exchange": ["curve25519-sha256", "diffie-hellman-group14-sha256"]
        });
        let cfg = parse_outbound_cfg(&full).expect("full ssh config parses");
        assert_eq!(cfg.server, Addr::Domain("ssh.example.com".into(), 2222));
        assert_eq!(cfg.user, "alice");
        assert_eq!(cfg.password.as_deref(), Some("secret"));
        assert!(cfg.private_key.is_some());
        assert_eq!(cfg.host_keys.len(), 1);
        assert_eq!(
            cfg.client_version.as_deref(),
            Some("SSH-2.0-OpenSSH_8.9p1 Custom")
        );
        assert_eq!(
            cfg.preferred.cipher.as_ref(),
            &[cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]
        );
        assert_eq!(cfg.preferred.mac.as_ref(), &[mac::HMAC_SHA256_ETM]);
        assert_eq!(
            cfg.preferred.key.as_ref(),
            &[
                Algorithm::Ed25519,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                }
            ]
        );
        assert_eq!(build_outbound(&full, &reg).unwrap().unwrap().kind(), "ssh");

        // Non-ssh kind returns Ok(None).
        assert!(build_outbound(&json!({"type": "direct", "tag": "d"}), &reg)
            .unwrap()
            .is_none());
    }

    #[test]
    fn private_key_array_of_lines_and_path_expansion() {
        let key = test_ed25519_key(0x33);
        let pem = key_to_openssh_pem(&key);
        let lines: Vec<String> = pem.lines().map(|l| l.to_string()).collect();
        assert!(lines.len() >= 3);

        let v = json!({
            "type": "ssh",
            "tag": "ssh-arr",
            "server": "127.0.0.1",
            "private_key": lines
        });
        let cfg = parse_outbound_cfg(&v).expect("array-of-lines private_key parses");
        assert_eq!(
            cfg.private_key.unwrap().public_key().to_bytes().unwrap(),
            key.public_key().to_bytes().unwrap()
        );

        // private_key_path with explicit path and $HOME / ~/ expansion.
        let tmp_dir = std::env::temp_dir().join(format!("singbox-ssh-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let key_file = tmp_dir.join("id_ed25519");
        std::fs::write(&key_file, &pem).unwrap();

        let v_path = json!({
            "type": "ssh",
            "tag": "ssh-path",
            "server": "127.0.0.1",
            "private_key_path": key_file.to_string_lossy()
        });
        assert!(parse_outbound_cfg(&v_path).is_ok());

        // Unit-test path expansion helper with current HOME.
        if let Ok(home) = std::env::var("HOME") {
            assert_eq!(
                expand_home_path("~/.ssh/id_ed25519").unwrap(),
                PathBuf::from(format!("{home}/.ssh/id_ed25519"))
            );
            assert_eq!(
                expand_home_path("$HOME/.ssh/id_ed25519").unwrap(),
                PathBuf::from(format!("{home}/.ssh/id_ed25519"))
            );
            assert_eq!(
                expand_home_path("${HOME}/.ssh/id_ed25519").unwrap(),
                PathBuf::from(format!("{home}/.ssh/id_ed25519"))
            );
            // Must not mangle $HOMEDIR.
            assert_eq!(
                expand_home_path("$HOMEDIR/id_ed25519").unwrap(),
                PathBuf::from("$HOMEDIR/id_ed25519")
            );
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn encrypted_private_key_passphrase_handling() {
        let key = test_ed25519_key(0x44);
        let enc_key = key
            .encrypt_with(
                ssh_key::Cipher::Aes256Ctr,
                ssh_key::Kdf::Bcrypt {
                    salt: vec![0x42u8; 16],
                    rounds: 4,
                },
                0x1234_5678,
                "my-passphrase",
            )
            .expect("encrypt key");
        let pem = key_to_openssh_pem(&enc_key);

        // Missing passphrase -> loud error
        let no_pass = json!({
            "type": "ssh",
            "tag": "s",
            "server": "127.0.0.1",
            "private_key": pem
        });
        assert!(parse_outbound_cfg(&no_pass).is_err());

        // Wrong passphrase -> loud error
        let bad_pass = json!({
            "type": "ssh",
            "tag": "s",
            "server": "127.0.0.1",
            "private_key": pem,
            "private_key_passphrase": "wrong"
        });
        assert!(parse_outbound_cfg(&bad_pass).is_err());

        // Correct passphrase -> succeeds
        let ok_pass = json!({
            "type": "ssh",
            "tag": "s",
            "server": "127.0.0.1",
            "private_key": pem,
            "private_key_passphrase": "my-passphrase"
        });
        assert!(parse_outbound_cfg(&ok_pass).is_ok());
    }

    #[test]
    fn loud_fail_on_invalid_algorithms_keys_version_and_schema() {
        let reg = Registry::default();
        let cases: &[(&str, Value, &str)] = &[
            (
                "unknown cipher",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","cipher":["arcfour256"]}),
                "arcfour256",
            ),
            (
                "none cipher rejected",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","cipher":"none"}),
                "none",
            ),
            (
                "unknown mac",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","mac":["umac-64@openssh.com"]}),
                "umac-64@openssh.com",
            ),
            (
                "unknown key_exchange",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","key_exchange":["bogus-kex"]}),
                "bogus-kex",
            ),
            (
                "unknown host_key_algorithms",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","host_key_algorithms":["ssh-dss"]}),
                "ssh-dss",
            ),
            (
                "malformed host_key",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","host_key":["not-a-valid-key"]}),
                "host_key",
            ),
            (
                "empty host_key array element",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","host_key":[""]}),
                "host_key",
            ),
            (
                "bad private_key",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","private_key":"-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n-----END OPENSSH PRIVATE KEY-----"}),
                "private_key",
            ),
            (
                "missing private_key_path",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","private_key_path":"/nonexistent/singbox-ssh-key"}),
                "private_key_path",
            ),
            (
                "bad client_version prefix",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","client_version":"SSH-1.0-old"}),
                "SSH-2.0-",
            ),
            (
                "client_version with CRLF",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","client_version":"SSH-2.0-OpenSSH_8.9\r\n"}),
                "CR, LF",
            ),
            (
                "client_version empty software",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","client_version":"SSH-2.0-"}),
                "software version",
            ),
            (
                "client_version trailing space",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","client_version":"SSH-2.0-OpenSSH_8.9 "}),
                "space",
            ),
            (
                "client_version leading space in software",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","client_version":"SSH-2.0- OpenSSH_8.9"}),
                "space",
            ),
            (
                "unknown config field",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","bogus_field":1}),
                "unknown field",
            ),
            (
                "unwired dial field",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","routing_mark":100}),
                "not implemented",
            ),
            (
                "explicit server_port 0",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","server_port":0}),
                "server_port",
            ),
            ("missing server", json!({"type":"ssh","tag":"s"}), "server"),
            (
                "wrong cipher type",
                json!({"type":"ssh","tag":"s","server":"127.0.0.1","cipher":123}),
                "cipher",
            ),
        ];

        for (label, ob, needle) in cases {
            // Direct builder must reject.
            let b_err = build_outbound(ob, &reg)
                .err()
                .unwrap_or_else(|| panic!("build_outbound must fail for {label}"));
            assert!(
                b_err.to_string().contains(needle),
                "build_outbound({label}) expected '{needle}' in: {b_err}"
            );

            // Full config validate + Engine::new must also reject (parity!).
            let full = json!({"outbounds": [ob]});
            let v_err = crate::validate::validate_config(&full)
                .err()
                .unwrap_or_else(|| panic!("validate_config must fail for {label}"));
            assert!(
                v_err.to_string().contains(needle),
                "validate_config({label}) expected '{needle}' in: {v_err}"
            );
            assert!(
                crate::engine::Engine::new(&full).is_err(),
                "Engine::new must fail for {label}"
            );
        }

        // Overlong client_version (> 253 bytes)
        let long_ver = format!("SSH-2.0-{}", "a".repeat(250));
        let long_ob =
            json!({"type":"ssh","tag":"s","server":"127.0.0.1","client_version": long_ver});
        assert!(build_outbound(&long_ob, &reg).is_err());
        assert!(crate::validate::validate_config(&json!({"outbounds":[long_ob]})).is_err());
    }

    #[test]
    fn validate_and_engine_parity_with_detour() {
        let cfg = json!({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "ssh",
                    "tag": "ssh-via-direct",
                    "server": "127.0.0.1",
                    "server_port": 2222,
                    "user": "bob",
                    "password": "pw",
                    "detour": "direct"
                }
            ]
        });
        crate::validate::validate_config(&cfg).expect("validate_config passes");
        let eng = crate::engine::Engine::new(&cfg).expect("Engine::new passes");
        assert!(eng.registry.get("ssh-via-direct").is_ok());

        // Missing detour target fails both validate and Engine::new.
        let bad_detour = json!({
            "outbounds": [
                {
                    "type": "ssh",
                    "tag": "ssh-bad-detour",
                    "server": "127.0.0.1",
                    "detour": "missing"
                }
            ]
        });
        assert!(crate::validate::validate_config(&bad_detour).is_err());
        assert!(crate::engine::Engine::new(&bad_detour).is_err());
    }

    #[test]
    fn random_client_version_is_rfc4253_valid() {
        for _ in 0..20 {
            let v = random_client_version();
            validate_client_version(&v).unwrap_or_else(|e| panic!("invalid generated '{v}': {e}"));
        }
    }

    // ------------------------------------------------------------------------
    // In-process russh server + loopback echo integration tests
    // ------------------------------------------------------------------------

    struct TestSshServerState {
        expected_user: String,
        expected_password: Option<String>,
        expected_pubkey_bytes: Option<Vec<u8>>,
        connections: AtomicUsize,
        channels_opened: AtomicUsize,
        /// When set true, the first opened direct-tcpip channel triggers a
        /// server-side disconnect right after the channel closes (or rejects
        /// next open) to test reconnect-once behaviour.
        drop_session_on_second_channel: AtomicBool,
        dropped_once: AtomicBool,
    }

    #[derive(Clone)]
    struct TestSshHandler {
        state: Arc<TestSshServerState>,
    }

    impl server::Handler for TestSshHandler {
        type Error = anyhow::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == self.state.expected_user
                && self.state.expected_password.as_deref() == Some(password)
            {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            if user == self.state.expected_user {
                if let Some(expected) = &self.state.expected_pubkey_bytes {
                    if key.public_key.to_bytes().ok().as_deref() == Some(expected.as_slice()) {
                        return Ok(Auth::Accept);
                    }
                }
            }
            Ok(Auth::reject())
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: ChannelOpenHandle,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let n = self.state.channels_opened.fetch_add(1, Ordering::SeqCst);
            if n == 1
                && self
                    .state
                    .drop_session_on_second_channel
                    .load(Ordering::SeqCst)
                && !self.state.dropped_once.swap(true, Ordering::SeqCst)
            {
                // Simulate a dead session by disconnecting instead of accepting.
                let _ = session.disconnect(russh::Disconnect::ConnectionLost, "dropped", "");
                return Ok(());
            }

            let target =
                tokio::net::TcpStream::connect((host_to_connect, port_to_connect as u16)).await;
            match target {
                Ok(mut target_tcp) => {
                    reply.accept().await;
                    tokio::spawn(async move {
                        let mut ch_stream = channel.into_stream();
                        let _ =
                            tokio::io::copy_bidirectional(&mut ch_stream, &mut target_tcp).await;
                    });
                }
                Err(_) => {
                    // Dropping `reply` rejects the channel open.
                }
            }
            Ok(())
        }
    }

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }
        });
        addr
    }

    async fn spawn_test_ssh_server(
        host_key: PrivateKey,
        state: Arc<TestSshServerState>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                state.connections.fetch_add(1, Ordering::SeqCst);
                let cfg = Arc::clone(&config);
                let handler = TestSshHandler {
                    state: Arc::clone(&state),
                };
                tokio::spawn(async move {
                    if let Ok(running) = server::run_stream(cfg, tcp, handler).await {
                        let _ = running.await;
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn loopback_password_roundtrip_reuse_halfclose_udp_and_no_auth() {
        let echo_addr = spawn_echo_server().await;
        let host_key = test_ed25519_key(0x55);
        let state = Arc::new(TestSshServerState {
            expected_user: "root".into(),
            expected_password: Some("s3cr3t".into()),
            expected_pubkey_bytes: None,
            connections: AtomicUsize::new(0),
            channels_opened: AtomicUsize::new(0),
            drop_session_on_second_channel: AtomicBool::new(false),
            dropped_once: AtomicBool::new(false),
        });
        let ssh_addr = spawn_test_ssh_server(host_key.clone(), Arc::clone(&state)).await;

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "ssh",
                "tag": "ssh-pw",
                "server": "127.0.0.1",
                "server_port": ssh_addr.port(),
                "password": "s3cr3t",
                "client_version": "SSH-2.0-SingBoxTest_1.0"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        // UDP must fail loudly with explicit error.
        let udp_err = ob
            .dial_udp(&Addr::Socket(echo_addr))
            .await
            .err()
            .expect("dial_udp must fail");
        assert_eq!(udp_err.to_string(), "ssh outbound does not support UDP");

        // First dial_tcp: write + half-close shutdown -> read echoed payload to EOF.
        let mut s1 = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s1.write_all(b"hello over ssh direct-tcpip").await.unwrap();
        s1.shutdown().await.unwrap();
        // Second shutdown must be idempotent.
        s1.shutdown().await.unwrap();
        let mut got1 = Vec::new();
        s1.read_to_end(&mut got1).await.unwrap();
        assert_eq!(got1, b"hello over ssh direct-tcpip");

        // Second dial_tcp: must reuse the same cached SSH session.
        let mut s2 = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s2.write_all(b"second channel reused").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut got2 = Vec::new();
        s2.read_to_end(&mut got2).await.unwrap();
        assert_eq!(got2, b"second channel reused");

        assert_eq!(
            state.connections.load(Ordering::SeqCst),
            1,
            "second dial must reuse cached SSH session"
        );
        assert_eq!(state.channels_opened.load(Ordering::SeqCst), 2);

        // Wrong password fails.
        let bad_pw = build_outbound(
            &json!({
                "type": "ssh",
                "tag": "ssh-bad-pw",
                "server": "127.0.0.1",
                "server_port": ssh_addr.port(),
                "password": "wrong"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        let err = bad_pw
            .dial_tcp(&Addr::Socket(echo_addr))
            .await
            .err()
            .expect("wrong password must fail");
        assert!(
            err.to_string().contains("authentication failed"),
            "unexpected wrong-password error: {err}"
        );

        // No auth configured: builds cleanly, fails loudly on dial.
        let no_auth = build_outbound(
            &json!({
                "type": "ssh",
                "tag": "ssh-no-auth",
                "server": "127.0.0.1",
                "server_port": ssh_addr.port()
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        let err = no_auth
            .dial_tcp(&Addr::Socket(echo_addr))
            .await
            .err()
            .expect("no auth must fail at dial");
        assert!(
            err.to_string().contains("no authentication method"),
            "unexpected no-auth error: {err}"
        );
    }

    #[tokio::test]
    async fn loopback_host_key_verification_and_ed25519_key_auth() {
        let echo_addr = spawn_echo_server().await;
        let host_key = test_ed25519_key(0x66);
        let wrong_host_key = test_ed25519_key(0x77);
        let client_key = test_ed25519_key(0x88);

        let state = Arc::new(TestSshServerState {
            expected_user: "alice".into(),
            expected_password: None,
            expected_pubkey_bytes: Some(client_key.public_key().to_bytes().unwrap()),
            connections: AtomicUsize::new(0),
            channels_opened: AtomicUsize::new(0),
            drop_session_on_second_channel: AtomicBool::new(false),
            dropped_once: AtomicBool::new(false),
        });
        let ssh_addr = spawn_test_ssh_server(host_key.clone(), Arc::clone(&state)).await;
        let reg = Registry::default();
        let client_key_lines: Vec<String> = key_to_openssh_pem(&client_key)
            .lines()
            .map(|l| l.to_string())
            .collect();

        // Host key mismatch rejected loudly.
        let mismatch = build_outbound(
            &json!({
                "type": "ssh",
                "tag": "ssh-hk-bad",
                "server": "127.0.0.1",
                "server_port": ssh_addr.port(),
                "user": "alice",
                "private_key": client_key_lines,
                "host_key": [pubkey_to_openssh(&wrong_host_key)]
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        let err = mismatch
            .dial_tcp(&Addr::Socket(echo_addr))
            .await
            .err()
            .expect("host_key mismatch must fail");
        assert!(
            err.to_string().contains("host key mismatch"),
            "expected host key mismatch error, got: {err}"
        );

        // Host key match + Ed25519 private_key (array of lines) succeeds!
        let matched = build_outbound(
            &json!({
                "type": "ssh",
                "tag": "ssh-hk-ok",
                "server": "127.0.0.1",
                "server_port": ssh_addr.port(),
                "user": "alice",
                "private_key": client_key_lines,
                "host_key": [format!("{} server@local", pubkey_to_openssh(&host_key))],
                "host_key_algorithms": ["ssh-ed25519"]
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        let mut s = matched.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s.write_all(b"ed25519-auth-ok").await.unwrap();
        s.shutdown().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"ed25519-auth-ok");

        // Incompatible host_key_algorithms fails handshake (server only has ssh-ed25519).
        let bad_hk_alg = build_outbound(
            &json!({
                "type": "ssh",
                "tag": "ssh-hk-alg",
                "server": "127.0.0.1",
                "server_port": ssh_addr.port(),
                "user": "alice",
                "private_key": client_key_lines,
                "host_key_algorithms": ["rsa-sha2-256"]
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        assert!(bad_hk_alg.dial_tcp(&Addr::Socket(echo_addr)).await.is_err());
    }

    #[tokio::test]
    async fn loopback_reconnect_on_dead_session_and_detour_dial() {
        let echo_addr = spawn_echo_server().await;
        let host_key = test_ed25519_key(0x99);
        let state = Arc::new(TestSshServerState {
            expected_user: "root".into(),
            expected_password: Some("pw".into()),
            expected_pubkey_bytes: None,
            connections: AtomicUsize::new(0),
            channels_opened: AtomicUsize::new(0),
            drop_session_on_second_channel: AtomicBool::new(true),
            dropped_once: AtomicBool::new(false),
        });
        let ssh_addr = spawn_test_ssh_server(host_key, Arc::clone(&state)).await;

        struct CountingDetour {
            dials: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl Outbound for CountingDetour {
            fn tag(&self) -> &str {
                "det"
            }
            fn kind(&self) -> &str {
                "direct"
            }
            async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
                self.dials.fetch_add(1, Ordering::SeqCst);
                let addr = dest.resolve().await?;
                Ok(Box::pin(connect_tcp(addr).await?))
            }
            async fn dial_tcp_ctx(
                &self,
                dest: &Addr,
                ctx: &crate::core::DialContext,
            ) -> Result<BoxStream> {
                crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
                self.dial_tcp(dest).await
            }
        }

        let detour_dials = Arc::new(AtomicUsize::new(0));
        let mut reg = Registry::default();
        reg.order.push("det".into());
        reg.outbounds.insert(
            "det".into(),
            Arc::new(CountingDetour {
                dials: Arc::clone(&detour_dials),
            }),
        );

        let ob = build_outbound(
            &json!({
                "type": "ssh",
                "tag": "ssh-detour",
                "server": "127.0.0.1",
                "server_port": ssh_addr.port(),
                "password": "pw",
                "detour": "det"
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        // First dial uses detour once.
        let mut s1 = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s1.write_all(b"first").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut out1 = Vec::new();
        s1.read_to_end(&mut out1).await.unwrap();
        assert_eq!(out1, b"first");
        assert_eq!(detour_dials.load(Ordering::SeqCst), 1);

        // Second dial hits simulated server drop on cached session -> drops
        // cached session and retries once with a fresh connection via detour!
        let mut s2 = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s2.write_all(b"recovered").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        s2.read_to_end(&mut out2).await.unwrap();
        assert_eq!(out2, b"recovered");

        assert_eq!(
            detour_dials.load(Ordering::SeqCst),
            2,
            "reconnect retry must dial through detour a second time"
        );
        assert_eq!(state.connections.load(Ordering::SeqCst), 2);
    }
}

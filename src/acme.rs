//! Native ACME (RFC 8555) client and certificate manager for sing-box `tls.acme`.
//!
//! Hand-rolled directly over existing workspace dependencies (`rcgen`, `rustls` ring
//! provider, `tokio-rustls`, `webpki-roots`, `sha2`, `hmac`, `base64`) with zero
//! additional crates so binary size and dependency footprint remain minimal.
//!
//! Supported scope:
//! - Providers: `letsencrypt` (default), `zerossl` (including auto-EAB via email),
//!   or custom `https://...` directory URL (plus loopback `http://127.0.0.1` /
//!   `http://localhost` / `http://[::1]` for local Pebble / mock-CA testing).
//! - Challenges: HTTP-01 (preferred when enabled) and TLS-ALPN-01 (fallback, or
//!   primary when HTTP-01 is disabled; supports both inbound listener resolver and
//!   dedicated `alternative_tls_port`).
//! - External Account Binding (`external_account: { key_id, mac_key }`).
//! - Existing P-256 account key PEM (`account_key`, borrowed from sing-box 1.14
//!   `certificate_providers[type=acme]`; upstream inline `tls.acme` does not have it).
//! - ACME certificate profile (`profile`, sing-box 1.14 inline field /
//!   draft-ietf-acme-profiles): passed in `newOrder` payload when non-empty
//!   (omitted when unset/empty). Upstream automatic `shortlived` profile
//!   selection for IP identifiers is unreachable because IP identifiers loud-fail.
//! - Persistent account & certificate cache in `data_directory` (0700 dirs, 0600 keys),
//!   automatic background renewal at 2/3 of certificate lifetime (remaining < 1/3).
//!
//! Intentional divergences / labeled gaps:
//! - `dns01_challenge`: loud validation error when non-empty (not implemented).
//! - `key_type`: exists only on sing-box 1.14 `certificate_providers[type=acme]`, not
//!   on inline `tls.acme` (rejected as unknown field on `tls.acme`, matching upstream).
//! - Wildcard domains (`*.example.com`) and IP identifiers: loud validation error.
//! - Combining active `tls.acme` with static `tls.certificate`/`key`/`*_path`: loud
//!   validation error instead of silently ignoring static certs (sing-box lets ACME
//!   take over).
//! - `tls.acme` on outbound/client TLS: loud error (ACME is inbound-only).
//! - On-disk storage layout under `data_directory` uses custom `singbox-acme/`
//!   JSON+PEM files rather than certmagic's native directory structure.

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use hmac::{Hmac, Mac};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tracing::{error, info, warn};

use crate::core::{b_strict, s_strict, u16_strict};
use crate::tls_util::{parse_pem, ring_provider};

pub const LETSENCRYPT_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const ZEROSSL_DIRECTORY: &str = "https://acme.zerossl.com/v2/DV90";
const ZEROSSL_EAB_ENDPOINT: &str = "https://api.zerossl.com/acme/eab-credentials-email";
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";
/// OID 1.3.6.1.5.5.7.1.31 (`id-pe-acmeIdentifier`, RFC 8737).
pub const ACME_IDENTIFIER_OID: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 1, 31];
/// DER-encoded OID bytes for 1.3.6.1.5.5.7.1.31 (value portion, without tag/len).
const ACME_IDENTIFIER_OID_DER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];
/// DER-encoded OID bytes for 2.5.29.17 (`id-ce-subjectAltName`).
const SAN_OID_DER: &[u8] = &[0x55, 0x1d, 0x11];

const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_WAIT_READY_TIMEOUT: Duration = Duration::from_secs(120);
const RENEWAL_CHECK_MAX_SLEEP: Duration = Duration::from_secs(3600);
const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(15);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(3600);

pub const ACME_EXTERNAL_ACCOUNT_KEYS: &[&str] = &["key_id", "mac_key"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcmeProvider {
    LetsEncrypt,
    ZeroSsl,
    Custom(String),
}

impl AcmeProvider {
    pub fn directory_url(&self) -> &str {
        match self {
            AcmeProvider::LetsEncrypt => LETSENCRYPT_DIRECTORY,
            AcmeProvider::ZeroSsl => ZEROSSL_DIRECTORY,
            AcmeProvider::Custom(u) => u.as_str(),
        }
    }

    pub fn slug(&self) -> String {
        match self {
            AcmeProvider::LetsEncrypt => "letsencrypt".to_string(),
            AcmeProvider::ZeroSsl => "zerossl".to_string(),
            AcmeProvider::Custom(u) => {
                let mut h = Sha256::new();
                h.update(u.as_bytes());
                let digest = hex::encode(&h.finalize()[..8]);
                format!("custom-{digest}")
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExternalAccount {
    pub key_id: String,
    pub mac_key: String,
}

impl std::fmt::Debug for ExternalAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAccount")
            .field("key_id", &self.key_id)
            .field("mac_key", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    pub data_directory: PathBuf,
    pub default_server_name: Option<String>,
    pub email: Option<String>,
    pub provider: AcmeProvider,
    pub disable_http_challenge: bool,
    pub disable_tls_alpn_challenge: bool,
    pub alternative_http_port: u16,
    pub alternative_tls_port: u16,
    pub external_account: Option<ExternalAccount>,
    pub account_key: Option<String>,
    pub profile: Option<String>,
}

impl std::fmt::Debug for AcmeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeConfig")
            .field("domains", &self.domains)
            .field("data_directory", &self.data_directory)
            .field("default_server_name", &self.default_server_name)
            .field("email", &self.email)
            .field("provider", &self.provider)
            .field("disable_http_challenge", &self.disable_http_challenge)
            .field(
                "disable_tls_alpn_challenge",
                &self.disable_tls_alpn_challenge,
            )
            .field("alternative_http_port", &self.alternative_http_port)
            .field("alternative_tls_port", &self.alternative_tls_port)
            .field("external_account", &self.external_account)
            .field(
                "account_key",
                &self.account_key.as_ref().map(|_| "<redacted>"),
            )
            .field("profile", &self.profile)
            .finish()
    }
}

impl AcmeConfig {
    /// Resolve the default certmagic data directory (`$XDG_DATA_HOME/certmagic` or
    /// `$HOME/.local/share/certmagic`, matching upstream sing-box/certmagic).
    pub fn default_data_directory() -> PathBuf {
        resolve_default_data_directory(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
    }

    /// Parse and semantically validate `tls.acme` from a sing-box `tls` JSON object.
    ///
    /// Returns `Ok(None)` when `acme` is absent/null, explicitly disabled
    /// (`enabled == false`), or `domain` is absent/empty (matching sing-box semantics:
    /// empty/absent domain disables ACME even if `enabled` is true).
    pub fn parse(tls_cfg: &Value) -> Result<Option<Self>> {
        Self::parse_with_ctx(tls_cfg, "tls")
    }

    pub fn parse_with_ctx(tls_cfg: &Value, ctx: &str) -> Result<Option<Self>> {
        if tls_cfg.is_null() {
            return Ok(None);
        }
        let Some(tls_obj) = tls_cfg.as_object() else {
            bail!("{ctx} must be a JSON object");
        };
        let Some(acme_val) = tls_obj.get("acme").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let Some(acme_obj) = acme_val.as_object() else {
            bail!("{ctx}.acme must be a JSON object");
        };
        let actx = format!("{ctx}.acme");

        // Validate enabled flag strictly.
        let enabled_opt = match acme_obj.get("enabled") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(b)) => Some(*b),
            Some(other) => bail!("{actx}.enabled must be a boolean, got {other}"),
        };

        // Parse and validate ports strictly regardless of active state.
        let alternative_http_port =
            u16_strict(acme_val, "alternative_http_port", &actx)?.unwrap_or(0);
        let alternative_tls_port =
            u16_strict(acme_val, "alternative_tls_port", &actx)?.unwrap_or(0);
        let disable_http_challenge = b_strict(acme_val, "disable_http_challenge", &actx)?;
        let disable_tls_alpn_challenge = b_strict(acme_val, "disable_tls_alpn_challenge", &actx)?;

        // Validate dns01_challenge loudly whenever non-empty object is provided.
        if let Some(dns01) = acme_obj.get("dns01_challenge").filter(|v| !v.is_null()) {
            let Some(dobj) = dns01.as_object() else {
                bail!("{actx}.dns01_challenge must be a JSON object");
            };
            if !dobj.is_empty() {
                bail!(
                    "{actx}.dns01_challenge not implemented (use HTTP-01 or TLS-ALPN-01 challenges)"
                );
            }
        }

        // Parse profile strictly (upstream 1.14 inline field; empty/whitespace = unset).
        let profile = s_strict(acme_val, "profile", &actx)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        // Parse external_account strictly whenever provided.
        let external_account = parse_external_account(acme_obj.get("external_account"), &actx)?;

        // Parse string fields strictly.
        let data_directory_str = s_strict(acme_val, "data_directory", &actx)?
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let default_server_name = s_strict(acme_val, "default_server_name", &actx)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref dsn) = default_server_name {
            validate_acme_domain(dsn, &format!("{actx}.default_server_name"))?;
        }
        let email = s_strict(acme_val, "email", &actx)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let provider_raw = s_strict(acme_val, "provider", &actx)?
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let provider = parse_provider(provider_raw, &actx)?;

        let account_key = s_strict(acme_val, "account_key", &actx)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        // Parse domain (string or list of strings).
        let domains = parse_domains(acme_obj.get("domain"), &actx)?;

        // Disabled if enabled == false or domain is absent/empty.
        if enabled_opt == Some(false) || domains.is_empty() {
            return Ok(None);
        }

        // Active ACME semantic checks:
        if disable_http_challenge && disable_tls_alpn_challenge {
            bail!(
                "{actx}: disable_http_challenge and disable_tls_alpn_challenge cannot both be true (no challenge method left)"
            );
        }

        // Intentional divergence from upstream sing-box (which lets ACME override static cert):
        // reject conflicting static cert/key configuration loudly instead of silently ignoring it.
        if has_static_cert_fields(tls_obj) {
            bail!("{ctx}: tls.acme cannot be combined with static tls certificate/key fields");
        }

        if provider == AcmeProvider::ZeroSsl
            && external_account.is_none()
            && email.is_none()
            && account_key.is_none()
        {
            bail!("{actx}: zerossl provider requires external_account, email, or account_key");
        }

        // Validate account_key PEM eagerly if provided.
        if let Some(ref ak_pem) = account_key {
            let _ = AccountKey::from_pem(ak_pem).map_err(|e| anyhow!("{actx}.account_key: {e}"))?;
        }

        let data_directory = match data_directory_str {
            Some(p) => PathBuf::from(p),
            None => Self::default_data_directory(),
        };

        Ok(Some(AcmeConfig {
            domains,
            data_directory,
            default_server_name,
            email,
            provider,
            disable_http_challenge,
            disable_tls_alpn_challenge,
            alternative_http_port,
            alternative_tls_port,
            external_account,
            account_key,
            profile,
        }))
    }

    /// Canonical cache key for the global `AcmeManager` registry.
    pub fn canonical_key(&self) -> String {
        let mut h = Sha256::new();
        for d in &self.domains {
            h.update(d.as_bytes());
            h.update(b"\x00");
        }
        h.update(b"|");
        h.update(self.provider.directory_url().as_bytes());
        h.update(b"|");
        h.update(self.data_directory.to_string_lossy().as_bytes());
        h.update(b"|");
        if let Some(ref e) = self.email {
            h.update(e.as_bytes());
        }
        h.update(b"|");
        if let Some(ref dsn) = self.default_server_name {
            h.update(dsn.as_bytes());
        }
        h.update(b"|");
        h.update([
            self.disable_http_challenge as u8,
            self.disable_tls_alpn_challenge as u8,
        ]);
        h.update(self.alternative_http_port.to_be_bytes());
        h.update(self.alternative_tls_port.to_be_bytes());
        if let Some(ref eab) = self.external_account {
            h.update(b"|eab:");
            h.update(eab.key_id.as_bytes());
            h.update(b":");
            h.update(eab.mac_key.as_bytes());
        }
        if let Some(ref ak) = self.account_key {
            h.update(b"|ak:");
            h.update(ak.as_bytes());
        }
        if let Some(ref p) = self.profile {
            h.update(b"|profile:");
            h.update(p.as_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn http_challenge_port(&self) -> u16 {
        if self.alternative_http_port != 0 {
            self.alternative_http_port
        } else {
            80
        }
    }

    pub fn tls_alpn_challenge_enabled(&self) -> bool {
        !self.disable_tls_alpn_challenge
    }
}

/// Check whether a `tls` config explicitly enables `acme` (`acme.enabled == true`) or
/// activates it (non-empty `domain` with `enabled != false`). Used to reject `tls.acme`
/// on client/outbound paths and with `tls.reality`.
pub fn acme_requested_or_active(tls_cfg: &Value, ctx: &str) -> Result<bool> {
    if tls_cfg.is_null() {
        return Ok(false);
    }
    let Some(obj) = tls_cfg.as_object() else {
        return Ok(false);
    };
    let Some(acme) = obj.get("acme").filter(|v| !v.is_null()) else {
        return Ok(false);
    };
    let Some(aobj) = acme.as_object() else {
        bail!("{ctx}.acme must be a JSON object");
    };
    if b_strict(acme, "enabled", &format!("{ctx}.acme"))? {
        return Ok(true);
    }
    let disabled = aobj.get("enabled") == Some(&Value::Bool(false));
    if disabled {
        return Ok(false);
    }
    let domains = parse_domains(aobj.get("domain"), &format!("{ctx}.acme"))?;
    Ok(!domains.is_empty())
}

fn has_static_cert_fields(tls_obj: &serde_json::Map<String, Value>) -> bool {
    for k in ["certificate", "certificate_path", "key", "key_path"] {
        if let Some(v) = tls_obj.get(k) {
            match v {
                Value::Null => {}
                Value::String(s) if s.trim().is_empty() => {}
                Value::Array(a) if a.is_empty() => {}
                _ => return true,
            }
        }
    }
    false
}

pub(crate) fn resolve_default_data_directory(
    xdg_data_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> PathBuf {
    if let Some(xdg) = xdg_data_home.filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("certmagic");
    }
    if let Some(h) = home.filter(|s| !s.is_empty()) {
        return PathBuf::from(h)
            .join(".local")
            .join("share")
            .join("certmagic");
    }
    PathBuf::from("certmagic")
}

fn parse_domains(val: Option<&Value>, ctx: &str) -> Result<Vec<String>> {
    let raw: Vec<String> = match val {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_ascii_lowercase()]
            }
        }
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (i, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow!("{ctx}.domain[{i}] must be a string"))?;
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    bail!("{ctx}.domain[{i}] must not be empty");
                }
                out.push(trimmed.to_ascii_lowercase());
            }
            out
        }
        Some(other) => bail!("{ctx}.domain must be a string or list of strings, got {other}"),
    };
    let mut deduped = Vec::with_capacity(raw.len());
    for d in raw {
        validate_acme_domain(&d, &format!("{ctx}.domain"))?;
        if !deduped.contains(&d) {
            deduped.push(d);
        }
    }
    Ok(deduped)
}

fn validate_acme_domain(domain: &str, ctx: &str) -> Result<()> {
    if domain.is_empty() {
        bail!("{ctx}: domain must not be empty");
    }
    if domain.starts_with("*.") {
        bail!(
            "{ctx}: wildcard domain '{domain}' requires dns01_challenge, which is not implemented"
        );
    }
    if domain.parse::<IpAddr>().is_ok() {
        bail!("{ctx}: IP address '{domain}' is not supported for ACME DNS identifiers");
    }
    crate::core::check_server_name(domain, ctx)?;
    Ok(())
}

fn parse_external_account(val: Option<&Value>, ctx: &str) -> Result<Option<ExternalAccount>> {
    let Some(v) = val.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let Some(obj) = v.as_object() else {
        bail!("{ctx}.external_account must be a JSON object");
    };
    for k in obj.keys() {
        if !ACME_EXTERNAL_ACCOUNT_KEYS.contains(&k.as_str()) {
            bail!("{ctx}.external_account: unknown field '{k}'");
        }
    }
    let ectx = format!("{ctx}.external_account");
    let key_id = s_strict(v, "key_id", &ectx)?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mac_key = s_strict(v, "mac_key", &ectx)?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match (key_id, mac_key) {
        (None, None) => Ok(None),
        (Some(kid), Some(mk)) => {
            decode_b64url_flexible(&mk)
                .map_err(|e| anyhow!("{ectx}.mac_key: invalid base64url: {e}"))?;
            Ok(Some(ExternalAccount {
                key_id: kid,
                mac_key: mk,
            }))
        }
        (Some(_), None) => bail!("{ectx}: mac_key is required when key_id is set"),
        (None, Some(_)) => bail!("{ectx}: key_id is required when mac_key is set"),
    }
}

fn parse_provider(raw: Option<&str>, ctx: &str) -> Result<AcmeProvider> {
    let Some(p) = raw else {
        return Ok(AcmeProvider::LetsEncrypt);
    };
    match p {
        "" | "letsencrypt" => Ok(AcmeProvider::LetsEncrypt),
        "zerossl" => Ok(AcmeProvider::ZeroSsl),
        url if url.starts_with("https://") => {
            let parsed = ParsedUrl::parse(url)
                .map_err(|e| anyhow!("{ctx}.provider: invalid URL: {e}"))?;
            if parsed.host.is_empty() {
                bail!("{ctx}.provider: URL host must not be empty");
            }
            Ok(AcmeProvider::Custom(url.to_string()))
        }
        // sing-box docs specify https:// for custom providers; we additionally allow
        // plain http:// strictly on loopback (127.0.0.1 / localhost / [::1]) to enable
        // local Pebble / mock-CA testing without weakening production transport security.
        url if url.starts_with("http://") => {
            let parsed = ParsedUrl::parse(url)
                .map_err(|e| anyhow!("{ctx}.provider: invalid URL: {e}"))?;
            if !is_loopback_host(&parsed.host) {
                bail!(
                    "{ctx}.provider: http:// ACME directory is only allowed on loopback hosts (use https://)"
                );
            }
            Ok(AcmeProvider::Custom(url.to_string()))
        }
        other => bail!(
            "{ctx}.provider: unsupported provider '{other}' (expected 'letsencrypt', 'zerossl', or 'https://...' URL)"
        ),
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']);
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn decode_b64url_flexible(s: &str) -> Result<Vec<u8>> {
    let stripped = s.trim().trim_end_matches('=');
    B64_URL
        .decode(stripped)
        .or_else(|_| B64_STD.decode(s.trim()))
        .map_err(|e| anyhow!("{e}"))
}

// ---------------------------------------------------------------------------
// Minimal URL parser + HTTP/1.1 client over tokio-rustls / loopback TCP
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(url: &str) -> Result<Self> {
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            bail!("unsupported URL scheme (expected https:// or loopback http://)");
        };
        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };
        if authority.is_empty() || authority.contains('@') {
            bail!("invalid URL authority");
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open
                .find(']')
                .ok_or_else(|| anyhow!("unclosed IPv6 bracket in URL"))?;
            let host = after_open[..close].to_string();
            let rem = &after_open[close + 1..];
            let port = if rem.is_empty() {
                default_port
            } else if let Some(pstr) = rem.strip_prefix(':') {
                pstr.parse::<u16>()
                    .map_err(|_| anyhow!("invalid port in URL"))?
            } else {
                bail!("unexpected characters after IPv6 host in URL");
            };
            (host, port)
        } else if let Some(colon) = authority.rfind(':') {
            let host = authority[..colon].to_string();
            let port = authority[colon + 1..]
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid port in URL"))?;
            (host, port)
        } else {
            (authority.to_string(), default_port)
        };
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            bail!("invalid host in URL");
        }
        Ok(ParsedUrl {
            https,
            host,
            port,
            path_and_query,
        })
    }

    fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(|s| s.as_str())
    }
}

#[derive(Clone)]
struct AcmeHttpClient {
    tls_config: Arc<ClientConfig>,
}

impl AcmeHttpClient {
    fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(ring_provider());
        let mut tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("acme tls versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls_config: Arc::new(tls_config),
        })
    }

    async fn request(
        &self,
        method: &str,
        url: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let parsed = ParsedUrl::parse(url)?;
        if !parsed.https && !is_loopback_host(&parsed.host) {
            bail!(
                "refusing plain HTTP ACME request to non-loopback host {}",
                parsed.host
            );
        }
        let addr = format!("{}:{}", parsed.host, parsed.port);
        let tcp = tokio::time::timeout(HTTP_IO_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| anyhow!("acme http connect timeout to {addr}"))?
            .map_err(|e| anyhow!("acme http connect {addr}: {e}"))?;

        if parsed.https {
            let sni = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow!("acme invalid SNI host: {}", parsed.host))?;
            let connector = tokio_rustls::TlsConnector::from(self.tls_config.clone());
            let mut tls = tokio::time::timeout(HTTP_IO_TIMEOUT, connector.connect(sni, tcp))
                .await
                .map_err(|_| anyhow!("acme tls handshake timeout"))?
                .map_err(|e| anyhow!("acme tls handshake: {e}"))?;
            tokio::time::timeout(
                HTTP_IO_TIMEOUT,
                send_and_read_http(&mut tls, method, &parsed, content_type, body),
            )
            .await
            .map_err(|_| anyhow!("acme http I/O timeout"))?
        } else {
            let mut tcp = tcp;
            tokio::time::timeout(
                HTTP_IO_TIMEOUT,
                send_and_read_http(&mut tcp, method, &parsed, content_type, body),
            )
            .await
            .map_err(|_| anyhow!("acme http I/O timeout"))?
        }
    }
}

async fn send_and_read_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    url: &ParsedUrl,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: singbox-native-acme/0.4\r\nAccept: application/json, application/pem-certificate-chain, */*\r\nConnection: close\r\n",
        url.path_and_query,
        url.host_header()
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    if let Some(b) = body {
        stream.write_all(b).await?;
    }
    stream.flush().await?;

    // Read response header + body (up to MAX_HTTP_RESPONSE_BYTES).
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let header_end;
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            bail!("unexpected EOF reading HTTP response headers");
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = find_header_end(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > 64 * 1024 {
            bail!("HTTP response headers exceed 64 KiB");
        }
    }

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| anyhow!("non-UTF-8 HTTP response headers"))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP response"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("malformed HTTP status line: {status_line}"))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body_bytes = raw[header_end + 4..].to_vec();
    if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        body_bytes.clear();
        return Ok(HttpResponse {
            status,
            headers,
            body: body_bytes,
        });
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok());

    if let Some(cl) = content_length {
        if cl > MAX_HTTP_RESPONSE_BYTES {
            bail!("HTTP response exceeds {MAX_HTTP_RESPONSE_BYTES} bytes");
        }
        while body_bytes.len() < cl {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            body_bytes.extend_from_slice(&buf[..n]);
        }
        body_bytes.truncate(cl);
    } else if is_chunked {
        while !is_chunked_complete(&body_bytes) {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if body_bytes.len() + n > MAX_HTTP_RESPONSE_BYTES {
                bail!("HTTP response exceeds {MAX_HTTP_RESPONSE_BYTES} bytes");
            }
            body_bytes.extend_from_slice(&buf[..n]);
        }
    } else {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if body_bytes.len() + n > MAX_HTTP_RESPONSE_BYTES {
                bail!("HTTP response exceeds {MAX_HTTP_RESPONSE_BYTES} bytes");
            }
            body_bytes.extend_from_slice(&buf[..n]);
        }
    }

    let decoded_body = if is_chunked {
        decode_chunked(&body_bytes)?
    } else {
        body_bytes
    };

    Ok(HttpResponse {
        status,
        headers,
        body: decoded_body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_chunked_complete(mut input: &[u8]) -> bool {
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let Ok(size_line) = std::str::from_utf8(&input[..crlf]) else {
            return false;
        };
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            return false;
        };
        input = &input[crlf + 2..];
        if size == 0 {
            return input == b"\r\n"
                || input.starts_with(b"\r\n")
                || input.windows(4).any(|w| w == b"\r\n\r\n");
        }
        let Some(chunk_total) = size.checked_add(2) else {
            return false;
        };
        if input.len() < chunk_total {
            return false;
        }
        input = &input[chunk_total..];
    }
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("malformed chunked encoding: missing size CRLF"))?;
        let size_line =
            std::str::from_utf8(&input[..crlf]).map_err(|_| anyhow!("malformed chunked size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow!("invalid chunk size '{size_hex}'"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        let chunk_total = size
            .checked_add(2)
            .ok_or_else(|| anyhow!("invalid chunk size '{size_hex}': overflow"))?;
        if input.len() < chunk_total {
            bail!("truncated HTTP chunk");
        }
        out.extend_from_slice(&input[..size]);
        input = &input[chunk_total..];
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// ES256 Account Key + JWS + EAB (RFC 7515 / RFC 7638 / RFC 8555)
// ---------------------------------------------------------------------------

struct AccountKey {
    pem: String,
    pkcs8_der: Vec<u8>,
    x: [u8; 32],
    y: [u8; 32],
}

impl AccountKey {
    fn generate() -> Result<Self> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| anyhow!("generate ACME P-256 account key: {e}"))?;
        Self::from_rcgen(kp)
    }

    fn from_pem(pem: &str) -> Result<Self> {
        let kp = rcgen::KeyPair::from_pem(pem)
            .map_err(|e| anyhow!("parse ACME account key PEM: {e}"))?;
        Self::from_rcgen(kp)
    }

    fn from_rcgen(kp: rcgen::KeyPair) -> Result<Self> {
        let raw_pub = kp.public_key_raw();
        if raw_pub.len() != 65 || raw_pub[0] != 0x04 {
            bail!(
                "ACME account key must be an ECDSA P-256 key (got {} byte public key)",
                raw_pub.len()
            );
        }
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&raw_pub[1..33]);
        y.copy_from_slice(&raw_pub[33..65]);
        let pkcs8_der = kp.serialize_der();
        let pem = kp.serialize_pem();
        // Smoke-check that rustls ring provider can load and sign with this key.
        let _ = ring_ecdsa_signer(&pkcs8_der)?;
        Ok(Self {
            pem,
            pkcs8_der,
            x,
            y,
        })
    }

    fn jwk_value(&self) -> Value {
        json!({
            "crv": "P-256",
            "kty": "EC",
            "x": B64_URL.encode(self.x),
            "y": B64_URL.encode(self.y),
        })
    }

    /// RFC 7638 canonical JSON JWK thumbprint (base64url-encoded SHA-256).
    fn thumbprint(&self) -> String {
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            B64_URL.encode(self.x),
            B64_URL.encode(self.y)
        );
        let digest = Sha256::digest(canonical.as_bytes());
        B64_URL.encode(digest)
    }

    fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    fn sign_es256(&self, message: &[u8]) -> Result<[u8; 64]> {
        let signer = ring_ecdsa_signer(&self.pkcs8_der)?;
        let der_sig = signer
            .sign(message)
            .map_err(|e| anyhow!("ES256 sign failed: {e}"))?;
        ecdsa_der_to_raw_p256(&der_sig)
    }

    fn sign_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Result<Vec<u8>> {
        let protected = match kid {
            Some(k) => json!({
                "alg": "ES256",
                "kid": k,
                "nonce": nonce,
                "url": url,
            }),
            None => json!({
                "alg": "ES256",
                "jwk": self.jwk_value(),
                "nonce": nonce,
                "url": url,
            }),
        };
        let protected_b64 = B64_URL.encode(serde_json::to_vec(&protected)?);
        let payload_b64 = match payload {
            Some(p) => B64_URL.encode(serde_json::to_vec(p)?),
            // RFC 8555 §6.3 POST-as-GET uses an empty string payload.
            None => String::new(),
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = self.sign_es256(signing_input.as_bytes())?;
        let jws = json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": B64_URL.encode(sig),
        });
        Ok(serde_json::to_vec(&jws)?)
    }

    fn make_eab(&self, new_account_url: &str, eab: &ExternalAccount) -> Result<Value> {
        let mac_bytes = decode_b64url_flexible(&eab.mac_key)?;
        let protected = json!({
            "alg": "HS256",
            "kid": eab.key_id,
            "url": new_account_url,
        });
        let protected_b64 = B64_URL.encode(serde_json::to_vec(&protected)?);
        let payload_b64 = B64_URL.encode(serde_json::to_vec(&self.jwk_value())?);
        let signing_input = format!("{protected_b64}.{payload_b64}");
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(&mac_bytes)
            .map_err(|e| anyhow!("invalid EAB mac_key: {e}"))?;
        mac.update(signing_input.as_bytes());
        let sig = mac.finalize().into_bytes();
        Ok(json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": B64_URL.encode(sig),
        }))
    }
}

fn ring_ecdsa_signer(pkcs8_der: &[u8]) -> Result<Box<dyn rustls::sign::Signer>> {
    let provider = ring_provider();
    let key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8_der.to_vec(),
        )))
        .map_err(|e| anyhow!("load ECDSA private key: {e}"))?;
    key.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or_else(|| anyhow!("account key does not support ECDSA_NISTP256_SHA256"))
}

/// Convert ASN.1 DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`)
/// to fixed-width 64-byte `r || s` format required by JWS ES256 (RFC 7515).
pub(crate) fn ecdsa_der_to_raw_p256(der: &[u8]) -> Result<[u8; 64]> {
    let (tag, seq_body, rest) = parse_der_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        bail!("invalid ECDSA DER signature SEQUENCE");
    }
    let (r_tag, r_bytes, after_r) = parse_der_tlv(seq_body)?;
    let (s_tag, s_bytes, after_s) = parse_der_tlv(after_r)?;
    if r_tag != 0x02 || s_tag != 0x02 || !after_s.is_empty() {
        bail!("invalid ECDSA DER signature INTEGERs");
    }
    let mut out = [0u8; 64];
    write_be_32(r_bytes, &mut out[..32])?;
    write_be_32(s_bytes, &mut out[32..64])?;
    Ok(out)
}

fn write_be_32(mut int_bytes: &[u8], dst: &mut [u8]) -> Result<()> {
    while int_bytes.len() > 32 && int_bytes[0] == 0 {
        int_bytes = &int_bytes[1..];
    }
    if int_bytes.len() > 32 {
        bail!("ECDSA integer exceeds 32 bytes ({})", int_bytes.len());
    }
    let pad = 32 - int_bytes.len();
    dst[..pad].fill(0);
    dst[pad..].copy_from_slice(int_bytes);
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER + X.509 Validity & SAN / Extension Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedCertInfo {
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub dns_sans: Vec<String>,
    pub acme_identifier: Option<Vec<u8>>,
}

pub(crate) fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        bail!("DER truncated");
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            bail!("invalid DER length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| anyhow!("DER length overflow"))?;
    if input.len() < end {
        bail!("DER value truncated (need {end}, have {})", input.len());
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

pub(crate) fn parse_x509_cert_info(cert_der: &[u8]) -> Result<ParsedCertInfo> {
    let (tag, cert_seq, _) = parse_der_tlv(cert_der)?;
    if tag != 0x30 {
        bail!("X.509 cert: expected SEQUENCE");
    }
    let (tbs_tag, mut tbs, _) = parse_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        bail!("X.509 TBSCertificate: expected SEQUENCE");
    }
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xa0) {
        let (_, _, rest) = parse_der_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber, signature, issuer
    for _ in 0..3 {
        let (_, _, rest) = parse_der_tlv(tbs)?;
        tbs = rest;
    }
    // validity: SEQUENCE { notBefore, notAfter }
    let (val_tag, val_body, rest) = parse_der_tlv(tbs)?;
    if val_tag != 0x30 {
        bail!("X.509 validity: expected SEQUENCE");
    }
    tbs = rest;
    let (nb_tag, nb_bytes, after_nb) = parse_der_tlv(val_body)?;
    let (na_tag, na_bytes, _) = parse_der_tlv(after_nb)?;
    let not_before_unix = parse_asn1_time(nb_tag, nb_bytes)?;
    let not_after_unix = parse_asn1_time(na_tag, na_bytes)?;

    // subject, subjectPublicKeyInfo
    for _ in 0..2 {
        let (_, _, r) = parse_der_tlv(tbs)?;
        tbs = r;
    }

    let mut dns_sans = Vec::new();
    let mut acme_identifier = None;

    // Optional [1] issuerUniqueID, [2] subjectUniqueID, [3] extensions
    while !tbs.is_empty() {
        let (ftag, fbody, r) = parse_der_tlv(tbs)?;
        tbs = r;
        if ftag == 0xa3 {
            let (ext_seq_tag, mut ext_seq, _) = parse_der_tlv(fbody)?;
            if ext_seq_tag != 0x30 {
                bail!("X.509 extensions: expected SEQUENCE");
            }
            while !ext_seq.is_empty() {
                let (etag, ebody, erest) = parse_der_tlv(ext_seq)?;
                ext_seq = erest;
                if etag != 0x30 {
                    continue;
                }
                let (oid_tag, oid_bytes, mut after_oid) = parse_der_tlv(ebody)?;
                if oid_tag != 0x06 {
                    continue;
                }
                // Optional BOOLEAN critical (0x01)
                if after_oid.first() == Some(&0x01) {
                    let (_, _, r2) = parse_der_tlv(after_oid)?;
                    after_oid = r2;
                }
                let (val_tag, ext_octet, _) = parse_der_tlv(after_oid)?;
                if val_tag != 0x04 {
                    continue;
                }
                if oid_bytes == SAN_OID_DER {
                    if let Ok((0x30, mut gnames, _)) = parse_der_tlv(ext_octet) {
                        while !gnames.is_empty() {
                            if let Ok((gtag, gval, grest)) = parse_der_tlv(gnames) {
                                gnames = grest;
                                if gtag == 0x82 {
                                    if let Ok(name) = std::str::from_utf8(gval) {
                                        dns_sans.push(name.to_ascii_lowercase());
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                    }
                } else if oid_bytes == ACME_IDENTIFIER_OID_DER {
                    if let Ok((0x04, digest_bytes, _)) = parse_der_tlv(ext_octet) {
                        acme_identifier = Some(digest_bytes.to_vec());
                    }
                }
            }
        }
    }

    Ok(ParsedCertInfo {
        not_before_unix,
        not_after_unix,
        dns_sans,
        acme_identifier,
    })
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<i64> {
    let s = std::str::from_utf8(bytes).map_err(|_| anyhow!("non-UTF-8 ASN.1 time"))?;
    let s = s
        .strip_suffix('Z')
        .ok_or_else(|| anyhow!("ASN.1 time missing trailing 'Z': {s}"))?;
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSS
        0x17 => {
            if s.len() != 12 {
                bail!("invalid UTCTime length: {s}");
            }
            let yy: i32 = s[0..2].parse()?;
            // RFC 5280 §4.1.2.5.1: 50..=99 -> 1950..=1999, 00..=49 -> 2000..=2049
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &s[2..])
        }
        // GeneralizedTime: YYYYMMDDHHMMSS
        0x18 => {
            if s.len() < 14 {
                bail!("invalid GeneralizedTime length: {s}");
            }
            let y: i32 = s[0..4].parse()?;
            (y, &s[4..14])
        }
        other => bail!("unexpected ASN.1 time tag 0x{other:02x}"),
    };
    let month: u32 = rest[0..2].parse()?;
    let day: u32 = rest[2..4].parse()?;
    let hour: u32 = rest[4..6].parse()?;
    let min: u32 = rest[6..8].parse()?;
    let sec: u32 = rest[8..10].parse()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        bail!("invalid date/time components in ASN.1 time: {s}");
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64))
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = (y as i64) - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Returns `true` if the certificate is within the renewal window (remaining < 1/3
/// of total lifetime, i.e., elapsed >= 2/3 of lifetime, or already expired).
pub(crate) fn needs_renewal(not_before: i64, not_after: i64, now: i64) -> bool {
    if now >= not_after {
        return true;
    }
    let lifetime = (not_after - not_before).max(1);
    let remaining = not_after - now;
    remaining * 3 <= lifetime
}

fn cert_covers_domains(info: &ParsedCertInfo, required_domains: &[String]) -> bool {
    required_domains
        .iter()
        .all(|d| info.dns_sans.iter().any(|san| san.eq_ignore_ascii_case(d)))
}

// ---------------------------------------------------------------------------
// TLS-ALPN-01 Challenge Certificate Generation (RFC 8737)
// ---------------------------------------------------------------------------

pub(crate) fn generate_tls_alpn01_cert(
    domain: &str,
    key_authorization: &str,
) -> Result<(Vec<u8>, Arc<CertifiedKey>)> {
    let digest = Sha256::digest(key_authorization.as_bytes());
    let mut octet_string = Vec::with_capacity(34);
    octet_string.push(0x04); // ASN.1 OCTET STRING
    octet_string.push(0x20); // length = 32
    octet_string.extend_from_slice(&digest);

    let mut ext = rcgen::CustomExtension::from_oid_content(ACME_IDENTIFIER_OID, octet_string);
    ext.set_criticality(true);

    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| anyhow!("tls-alpn-01 cert params: {e}"))?;
    params.custom_extensions.push(ext);

    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| anyhow!("tls-alpn-01 keypair: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow!("tls-alpn-01 self_signed: {e}"))?;

    let cert_der = cert.der().to_vec();
    let certified_key = build_certified_key(
        vec![CertificateDer::from(cert_der.clone())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
    )?;
    Ok((cert_der, certified_key))
}

fn build_certified_key(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>> {
    let provider = ring_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| anyhow!("load cert private key: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

fn certified_key_from_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, Arc<CertifiedKey>)> {
    let certs: Vec<CertificateDer<'static>> = parse_pem(cert_pem)
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        bail!("no CERTIFICATE block in ACME certificate PEM");
    }
    let key = parse_pem(key_pem)
        .into_iter()
        .find_map(|(label, der)| match label.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(
                rustls::pki_types::PrivateSec1KeyDer::from(der),
            )),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(
                rustls::pki_types::PrivatePkcs1KeyDer::from(der),
            )),
            _ => None,
        })
        .ok_or_else(|| anyhow!("no private key block in ACME key PEM"))?;
    let ck = build_certified_key(certs.clone(), key)?;
    Ok((certs, ck))
}

// ---------------------------------------------------------------------------
// Storage (0700 dirs, 0600 keys & account credentials)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory: String,
    account_url: String,
    private_key_pem: String,
}

#[derive(Serialize, Deserialize)]
struct StoredCertMeta {
    domains: Vec<String>,
    not_before: i64,
    not_after: i64,
}

const ACME_TMP_FILE_MAX_ATTEMPTS: usize = 32;

#[cfg(not(unix))]
struct AcmeTempFileGuard(Option<PathBuf>);

#[cfg(not(unix))]
impl AcmeTempFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

#[cfg(not(unix))]
impl Drop for AcmeTempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
struct AcmeTempFileGuardAt<'a> {
    dir_fd: &'a std::os::fd::OwnedFd,
    name: Option<std::ffi::CString>,
}

#[cfg(unix)]
impl<'a> AcmeTempFileGuardAt<'a> {
    fn new(dir_fd: &'a std::os::fd::OwnedFd, name: std::ffi::CString) -> Self {
        Self {
            dir_fd,
            name: Some(name),
        }
    }

    fn disarm(&mut self) {
        self.name = None;
    }
}

#[cfg(unix)]
impl Drop for AcmeTempFileGuardAt<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            use std::os::fd::AsRawFd;
            unsafe {
                libc::unlinkat(self.dir_fd.as_raw_fd(), name.as_ptr(), 0);
            }
        }
    }
}

#[cfg(unix)]
fn c_string_from_os(s: &std::ffi::OsStr, display_path: &Path) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(s.as_bytes()).map_err(|_| {
        anyhow!(
            "ACME path component contains interior NUL byte: {}",
            display_path.display()
        )
    })
}

#[cfg(unix)]
fn open_cwd_dir_fd_unix() -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let raw = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!("open current working directory: {err}"));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(unix)]
fn is_filesystem_root_fd_unix(fd: std::os::fd::RawFd) -> bool {
    let mut fd_st: libc::stat = unsafe { std::mem::zeroed() };
    let mut root_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut fd_st) } != 0 {
        return false;
    }
    if unsafe { libc::stat(c"/".as_ptr(), &mut root_st) } != 0 {
        return false;
    }
    fd_st.st_dev == root_st.st_dev && fd_st.st_ino == root_st.st_ino
}

#[cfg(unix)]
fn classify_dir_open_error_unix(
    parent_fd: std::os::fd::RawFd,
    c_name: &std::ffi::CStr,
    err: std::io::Error,
    display_path: &Path,
) -> anyhow::Error {
    let errno = err.raw_os_error();
    if errno == Some(libc::ELOOP) {
        return anyhow!(
            "refusing to use symlink as ACME directory: {}",
            display_path.display()
        );
    }
    // On Linux, openat(O_DIRECTORY | O_NOFOLLOW) on a symlink may return ENOTDIR
    // instead of ELOOP (and BSDs may return EMLINK/EFTYPE). Inspect the entry
    // relative to the pinned parent dirfd without following symlinks.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent_fd,
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return anyhow!(
                "refusing to use symlink as ACME directory: {}",
                display_path.display()
            );
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return anyhow!(
                "ACME directory path exists and is not a directory: {}",
                display_path.display()
            );
        }
    }
    if errno == Some(libc::ENOTDIR) {
        return anyhow!(
            "ACME directory path exists and is not a directory: {}",
            display_path.display()
        );
    }
    anyhow!("open ACME directory {}: {err}", display_path.display())
}

#[cfg(unix)]
fn open_or_create_dir_component_unix(
    parent_fd: std::os::fd::RawFd,
    comp: &std::ffi::OsStr,
    display_path: &Path,
) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let c_name = c_string_from_os(comp, display_path)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    let raw = unsafe { libc::openat(parent_fd, c_name.as_ptr(), flags) };
    if raw >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ENOENT) {
        return Err(classify_dir_open_error_unix(
            parent_fd,
            &c_name,
            err,
            display_path,
        ));
    }

    // Component missing: create via mkdirat(0700) then re-open with O_DIRECTORY |
    // O_NOFOLLOW so any concurrent symlink/non-directory swap is rejected.
    if unsafe { libc::mkdirat(parent_fd, c_name.as_ptr(), 0o700) } != 0 {
        let mk_err = std::io::Error::last_os_error();
        if mk_err.raw_os_error() != Some(libc::EEXIST) {
            return Err(anyhow!(
                "create ACME directory {}: {mk_err}",
                display_path.display()
            ));
        }
        // EEXIST race: fall through to openat(O_DIRECTORY | O_NOFOLLOW) to verify
        // the existing entry is a real directory and not a symlink.
    }

    let raw = unsafe { libc::openat(parent_fd, c_name.as_ptr(), flags) };
    if raw >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    let reopen_err = std::io::Error::last_os_error();
    Err(classify_dir_open_error_unix(
        parent_fd,
        &c_name,
        reopen_err,
        display_path,
    ))
}

#[cfg(unix)]
fn open_or_create_dir_0700_unix(path: &Path) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Component;

    if path.as_os_str().is_empty() {
        bail!("ACME directory path must not be empty");
    }

    // Walk every component from `/` (absolute) or AT_FDCWD (relative) using
    // openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) so no ancestor or leaf can be
    // redirected via symlinks between check and use.
    let mut cur_fd: Option<OwnedFd> = None;
    let mut traversed = PathBuf::new();

    for comp in path.components() {
        match comp {
            Component::RootDir => {
                let raw = unsafe {
                    libc::openat(
                        libc::AT_FDCWD,
                        c"/".as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if raw < 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(anyhow!("open root directory /: {err}"));
                }
                cur_fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
                traversed.push(Component::RootDir);
            }
            Component::CurDir => {
                if traversed.as_os_str().is_empty() {
                    traversed.push(Component::CurDir);
                }
            }
            Component::ParentDir => {
                let base_fd = cur_fd.as_ref().map_or(libc::AT_FDCWD, |f| f.as_raw_fd());
                traversed.push(Component::ParentDir);
                let raw = unsafe {
                    libc::openat(
                        base_fd,
                        c"..".as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if raw < 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(anyhow!(
                        "open ACME directory {}: {err}",
                        traversed.display()
                    ));
                }
                cur_fd = Some(unsafe { OwnedFd::from_raw_fd(raw) });
            }
            Component::Normal(name) => {
                let base_fd = cur_fd.as_ref().map_or(libc::AT_FDCWD, |f| f.as_raw_fd());
                traversed.push(name);
                let next_fd = open_or_create_dir_component_unix(base_fd, name, &traversed)?;
                cur_fd = Some(next_fd);
            }
            Component::Prefix(_) => {
                bail!(
                    "unsupported path prefix in ACME directory: {}",
                    path.display()
                );
            }
        }
    }

    let dir_fd = match cur_fd {
        Some(fd) => fd,
        None => open_cwd_dir_fd_unix()?,
    };

    if is_filesystem_root_fd_unix(dir_fd.as_raw_fd()) {
        bail!(
            "refusing to use filesystem root as ACME directory: {}",
            path.display()
        );
    }

    if unsafe { libc::fchmod(dir_fd.as_raw_fd(), 0o700) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!(
            "set ACME directory permissions 0700 on {}: {err}",
            path.display()
        ));
    }

    Ok(dir_fd)
}

#[cfg(unix)]
fn ensure_dir_0700(path: &Path) -> Result<()> {
    let _dir_fd = open_or_create_dir_0700_unix(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_dir_0700(path: &Path) -> Result<()> {
    // Normalize trailing slashes / `.` so `symlink_metadata` inspects `path`
    // itself rather than following a symlink leaf via POSIX trailing-slash rules.
    let normalized: PathBuf = path.components().collect();
    let check_path = if normalized.as_os_str().is_empty() {
        path
    } else {
        normalized.as_path()
    };

    match std::fs::symlink_metadata(check_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to use symlink as ACME directory: {}",
                    check_path.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "ACME directory path exists and is not a directory: {}",
                    check_path.display()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(check_path)
                .map_err(|e| anyhow!("create ACME directory {}: {e}", check_path.display()))?;
            let meta = std::fs::symlink_metadata(check_path)
                .map_err(|e| anyhow!("inspect ACME directory {}: {e}", check_path.display()))?;
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing to use symlink as ACME directory: {}",
                    check_path.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "ACME directory path exists and is not a directory: {}",
                    check_path.display()
                );
            }
        }
        Err(e) => {
            return Err(anyhow!(
                "inspect ACME directory {}: {e}",
                check_path.display()
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn open_acme_tmp_file(candidate: &Path, secret: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    let _ = secret;
    opts.open(candidate)
}

#[cfg(unix)]
fn open_acme_tmp_file_at(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
    secret: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    let mode: libc::mode_t = if secret { 0o600 } else { 0o644 };
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, mode as libc::c_uint) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(raw) })
}

fn is_tmp_collision_err(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        return true;
    }
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ELOOP) {
        return true;
    }
    false
}

#[cfg(not(unix))]
fn create_unique_acme_tmp_file_with<F>(
    path: &Path,
    secret: bool,
    mut next_suffix: F,
) -> Result<(PathBuf, std::fs::File)>
where
    F: FnMut() -> String,
{
    for _ in 0..ACME_TMP_FILE_MAX_ATTEMPTS {
        let mut candidate_os = path.as_os_str().to_os_string();
        candidate_os.push(".tmp-");
        candidate_os.push(next_suffix());
        let candidate = PathBuf::from(candidate_os);

        match open_acme_tmp_file(&candidate, secret) {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if is_tmp_collision_err(&e) => continue,
            Err(e) => return Err(anyhow!("open {}: {e}", candidate.display())),
        }
    }
    bail!(
        "failed to create unique ACME temp file for {} after {} attempts",
        path.display(),
        ACME_TMP_FILE_MAX_ATTEMPTS
    )
}

#[cfg(not(unix))]
fn create_unique_acme_tmp_file(path: &Path, secret: bool) -> Result<(PathBuf, std::fs::File)> {
    create_unique_acme_tmp_file_with(path, secret, || {
        let mut rand_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rand_bytes);
        hex::encode(rand_bytes)
    })
}

#[cfg(unix)]
fn create_unique_acme_tmp_file_at_with<F>(
    dir_fd: std::os::fd::RawFd,
    target_name: &std::ffi::OsStr,
    display_path: &Path,
    secret: bool,
    mut next_suffix: F,
) -> Result<(std::ffi::CString, std::fs::File)>
where
    F: FnMut() -> String,
{
    for _ in 0..ACME_TMP_FILE_MAX_ATTEMPTS {
        let mut candidate_os = target_name.to_os_string();
        candidate_os.push(".tmp-");
        candidate_os.push(next_suffix());
        let c_name = c_string_from_os(&candidate_os, display_path)?;

        match open_acme_tmp_file_at(dir_fd, &c_name, secret) {
            Ok(file) => return Ok((c_name, file)),
            Err(e) if is_tmp_collision_err(&e) => continue,
            Err(e) => {
                return Err(anyhow!(
                    "open tmp {} for {}: {e}",
                    Path::new(&candidate_os).display(),
                    display_path.display()
                ));
            }
        }
    }
    bail!(
        "failed to create unique ACME temp file for {} after {} attempts",
        display_path.display(),
        ACME_TMP_FILE_MAX_ATTEMPTS
    )
}

#[cfg(unix)]
fn create_unique_acme_tmp_file_at(
    dir_fd: std::os::fd::RawFd,
    target_name: &std::ffi::OsStr,
    display_path: &Path,
    secret: bool,
) -> Result<(std::ffi::CString, std::fs::File)> {
    create_unique_acme_tmp_file_at_with(dir_fd, target_name, display_path, secret, || {
        let mut rand_bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rand_bytes);
        hex::encode(rand_bytes)
    })
}

#[cfg(unix)]
fn open_parent_dir_for_atomic_write_unix(path: &Path) -> Result<std::os::fd::OwnedFd> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => open_or_create_dir_0700_unix(parent),
        _ => open_cwd_dir_fd_unix(),
    }
}

#[cfg(unix)]
fn write_file_atomic_in_dir_fd_unix(
    dir_fd: &std::os::fd::OwnedFd,
    file_name: &std::ffi::OsStr,
    display_path: &Path,
    content: &[u8],
    secret: bool,
) -> Result<()> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;

    let target_c = c_string_from_os(file_name, display_path)?;
    let (tmp_name, mut f) =
        create_unique_acme_tmp_file_at(dir_fd.as_raw_fd(), file_name, display_path, secret)?;
    let mut tmp_guard = AcmeTempFileGuardAt::new(dir_fd, tmp_name.clone());
    {
        f.write_all(content)
            .map_err(|e| anyhow!("write temp file for {}: {e}", display_path.display()))?;
        f.sync_all()
            .map_err(|e| anyhow!("sync temp file for {}: {e}", display_path.display()))?;
        let mode = if secret { 0o600 } else { 0o644 };
        // Enforce exact mode on the open fd (fchmod) so umask cannot widen
        // permissions and a path swap cannot redirect chmod.
        f.set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(|e| {
                anyhow!(
                    "set permissions on temp file for {}: {e}",
                    display_path.display()
                )
            })?;
    }
    drop(f);
    let rc = unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            tmp_name.as_ptr(),
            dir_fd.as_raw_fd(),
            target_c.as_ptr(),
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(anyhow!(
            "rename temp file -> {}: {err}",
            display_path.display()
        ));
    }
    tmp_guard.disarm();
    Ok(())
}

#[cfg(unix)]
fn write_file_atomic(path: &Path, content: &[u8], secret: bool) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let raw_bytes = path.as_os_str().as_bytes();
    if raw_bytes.is_empty()
        || raw_bytes.ends_with(b"/")
        || raw_bytes == b"."
        || raw_bytes.ends_with(b"/.")
    {
        bail!(
            "ACME target path must name a file, not a directory: {}",
            path.display()
        );
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("ACME target path has no file name: {}", path.display()))?;

    let dir_fd = open_parent_dir_for_atomic_write_unix(path)?;
    write_file_atomic_in_dir_fd_unix(&dir_fd, file_name, path, content, secret)
}

#[cfg(not(unix))]
fn write_file_atomic(path: &Path, content: &[u8], secret: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_0700(parent)?;
        }
    }
    let (tmp, mut f) = create_unique_acme_tmp_file(path, secret)?;
    let mut tmp_guard = AcmeTempFileGuard(Some(tmp.clone()));
    {
        use std::io::Write;
        f.write_all(content)
            .map_err(|e| anyhow!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| anyhow!("sync {}: {e}", tmp.display()))?;
    }
    drop(f);
    std::fs::rename(&tmp, path)
        .map_err(|e| anyhow!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    tmp_guard.disarm();
    Ok(())
}

// ---------------------------------------------------------------------------
// ACME Protocol Client (RFC 8555)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

struct AcmeSession {
    http: AcmeHttpClient,
    directory: Directory,
    nonce: Option<String>,
    account_key: AccountKey,
    account_url: Option<String>,
}

impl AcmeSession {
    async fn connect(
        directory_url: &str,
        account_key: AccountKey,
        account_url: Option<String>,
    ) -> Result<Self> {
        let http = AcmeHttpClient::new()?;
        let resp = http.request("GET", directory_url, None, None).await?;
        if resp.status != 200 {
            bail!(
                "ACME directory GET {directory_url} failed with HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        let directory: Directory = serde_json::from_slice(&resp.body)
            .map_err(|e| anyhow!("parse ACME directory JSON: {e}"))?;
        let nonce = resp.header("replay-nonce").map(|s| s.to_string());
        Ok(Self {
            http,
            directory,
            nonce,
            account_key,
            account_url,
        })
    }

    async fn take_nonce(&mut self) -> Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let resp = self
            .http
            .request("HEAD", &self.directory.new_nonce, None, None)
            .await?;
        if let Some(n) = resp.header("replay-nonce") {
            return Ok(n.to_string());
        }
        // Fallback GET in case a non-compliant server omits nonce on HEAD.
        let resp = self
            .http
            .request("GET", &self.directory.new_nonce, None, None)
            .await?;
        resp.header("replay-nonce")
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("ACME newNonce response missing Replay-Nonce header"))
    }

    async fn signed_post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        use_jwk: bool,
    ) -> Result<HttpResponse> {
        for attempt in 0..4 {
            let nonce = self.take_nonce().await?;
            let kid = if use_jwk {
                None
            } else {
                Some(
                    self.account_url
                        .as_deref()
                        .ok_or_else(|| anyhow!("ACME account URL not established"))?,
                )
            };
            let jws = self.account_key.sign_jws(url, &nonce, kid, payload)?;
            let resp = self
                .http
                .request("POST", url, Some("application/jose+json"), Some(&jws))
                .await?;
            if let Some(n) = resp.header("replay-nonce") {
                self.nonce = Some(n.to_string());
            }
            if resp.status == 400 && attempt < 3 && is_bad_nonce(&resp.body) {
                warn!(
                    "acme: received badNonce from CA, retrying (attempt {})",
                    attempt + 1
                );
                continue;
            }
            return Ok(resp);
        }
        bail!("ACME request to {url} failed after badNonce retries")
    }

    async fn register_account(
        &mut self,
        email: Option<&str>,
        eab: Option<&ExternalAccount>,
    ) -> Result<String> {
        let mut payload = json!({
            "termsOfServiceAgreed": true,
        });
        if let Some(em) = email {
            payload["contact"] = json!([format!("mailto:{em}")]);
        }
        if let Some(e) = eab {
            let eab_jws = self.account_key.make_eab(&self.directory.new_account, e)?;
            payload["externalAccountBinding"] = eab_jws;
        }
        let new_account_url = self.directory.new_account.clone();
        let resp = self
            .signed_post(&new_account_url, Some(&payload), true)
            .await?;
        if resp.status != 200 && resp.status != 201 {
            bail!(
                "ACME newAccount failed (HTTP {}): {}",
                resp.status,
                summarize_acme_error(&resp.body)
            );
        }
        let location = resp
            .header("location")
            .ok_or_else(|| anyhow!("ACME newAccount response missing Location header"))?
            .to_string();
        self.account_url = Some(location.clone());
        Ok(location)
    }
}

fn is_bad_nonce(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(|t| t.as_str())
                .map(|s| s.to_string())
        })
        .is_some_and(|t| t.ends_with(":badNonce"))
}

fn summarize_acme_error(body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        let ty = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
        let detail = v.get("detail").and_then(|x| x.as_str()).unwrap_or("");
        if !ty.is_empty() || !detail.is_empty() {
            return format!("{ty}: {detail}");
        }
    }
    let s = String::from_utf8_lossy(body);
    s.chars().take(256).collect()
}

/// Request ZeroSSL EAB credentials via email (matching upstream sing-box behavior).
async fn fetch_zerossl_eab(email: &str) -> Result<ExternalAccount> {
    let http = AcmeHttpClient::new()?;
    let encoded_email = url_encode_form(email);
    let body = format!("email={encoded_email}");
    let resp = http
        .request(
            "POST",
            ZEROSSL_EAB_ENDPOINT,
            Some("application/x-www-form-urlencoded"),
            Some(body.as_bytes()),
        )
        .await?;
    if resp.status != 200 {
        bail!(
            "ZeroSSL auto-EAB request failed (HTTP {}): {}",
            resp.status,
            summarize_acme_error(&resp.body)
        );
    }
    let v: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| anyhow!("ZeroSSL auto-EAB invalid JSON: {e}"))?;
    let kid = v
        .get("eab_kid")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("ZeroSSL auto-EAB response missing eab_kid"))?;
    let mac = v
        .get("eab_hmac_key")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("ZeroSSL auto-EAB response missing eab_hmac_key"))?;
    Ok(ExternalAccount {
        key_id: kid.to_string(),
        mac_key: mac.to_string(),
    })
}

fn url_encode_form(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// HTTP-01 & TLS-ALPN-01 Challenge Listeners
// ---------------------------------------------------------------------------

/// Per-listener concurrency cap for ACME HTTP-01 and TLS-ALPN-01 challenge
/// listeners. Legitimate ACME challenge concurrency is very low (a handful of
/// CA multi-perspective validation probes per issuance/renewal), so capping
/// each listener at 32 prevents unbounded task/buffer growth under connection
/// floods without impacting valid challenges.
const MAX_CHALLENGE_CONCURRENT_CONNS: usize = 32;

#[derive(Clone, Debug)]
struct ChallengeConnLimiter {
    inflight: Arc<std::sync::atomic::AtomicUsize>,
    limit: usize,
}

struct ChallengeConnPermit {
    inflight: Arc<std::sync::atomic::AtomicUsize>,
}

impl ChallengeConnLimiter {
    fn new(limit: usize) -> Self {
        Self {
            inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            limit,
        }
    }

    #[cfg(test)]
    fn inflight(&self) -> usize {
        self.inflight.load(std::sync::atomic::Ordering::Acquire)
    }

    fn try_acquire(&self) -> Option<ChallengeConnPermit> {
        use std::sync::atomic::Ordering;
        let mut cur = self.inflight.load(Ordering::Acquire);
        loop {
            if cur >= self.limit {
                return None;
            }
            match self.inflight.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ChallengeConnPermit {
                        inflight: Arc::clone(&self.inflight),
                    })
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ChallengeConnPermit {
    fn drop(&mut self) {
        self.inflight
            .fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) async fn start_http01_listener_on(
    addr: SocketAddr,
    tokens: Arc<RwLock<HashMap<String, String>>>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    start_http01_listener_with_limiter(
        addr,
        tokens,
        ChallengeConnLimiter::new(MAX_CHALLENGE_CONCURRENT_CONNS),
    )
    .await
}

async fn start_http01_listener_with_limiter(
    addr: SocketAddr,
    tokens: Arc<RwLock<HashMap<String, String>>>,
    limiter: ChallengeConnLimiter,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow!("acme http-01 bind {addr}: {e}"))?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Some(permit) = limiter.try_acquire() else {
                        drop(stream);
                        continue;
                    };
                    let tokens = tokens.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_http01_conn(stream, tokens).await;
                    });
                }
                Err(e) => {
                    warn!("acme http-01 accept error on {local_addr}: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });
    Ok((local_addr, handle))
}

const HTTP01_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP01_MAX_REQUEST_BYTES: usize = 8192;

async fn handle_http01_conn(
    mut stream: TcpStream,
    tokens: Arc<RwLock<HashMap<String, String>>>,
) -> Result<()> {
    let mut buf = vec![0u8; HTTP01_MAX_REQUEST_BYTES];
    let mut n = 0usize;
    let mut has_newline = false;
    tokio::time::timeout(HTTP01_READ_TIMEOUT, async {
        while n < buf.len() {
            let read_n = stream.read(&mut buf[n..]).await?;
            if read_n == 0 {
                break;
            }
            let prev = n;
            n += read_n;
            if buf[prev..n].contains(&b'\n') {
                has_newline = true;
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow!("http-01 read timeout"))??;
    if n == 0 {
        return Ok(());
    }

    if has_newline || n < buf.len() {
        let raw_line = match buf[..n].iter().position(|&b| b == b'\n') {
            Some(pos) => &buf[..pos],
            None => &buf[..n],
        };
        let raw_line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let first_line = std::str::from_utf8(raw_line).unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let path = target.split('?').next().unwrap_or(target);

        let challenge_token = path.strip_prefix("/.well-known/acme-challenge/");
        if (method == "GET" || method == "HEAD")
            && challenge_token
                .is_some_and(|t| !t.is_empty() && !t.contains('/') && !t.contains(".."))
        {
            let Some(token) = challenge_token else {
                unreachable!()
            };
            let key_auth = tokens.read().ok().and_then(|map| map.get(token).cloned());
            if let Some(ka) = key_auth {
                let body = if method == "HEAD" { "" } else { ka.as_str() };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ka.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await?;
                let _ = stream.shutdown().await;
                return Ok(());
            }
        }
    }

    let resp = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found";
    stream.write_all(resp.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

pub(crate) async fn start_tls_alpn01_listener_on(
    addr: SocketAddr,
    resolver: Arc<dyn ResolvesServerCert>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    start_tls_alpn01_listener_with_limiter(
        addr,
        resolver,
        ChallengeConnLimiter::new(MAX_CHALLENGE_CONCURRENT_CONNS),
    )
    .await
}

async fn start_tls_alpn01_listener_with_limiter(
    addr: SocketAddr,
    resolver: Arc<dyn ResolvesServerCert>,
    limiter: ChallengeConnLimiter,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let provider = Arc::new(ring_provider());
    let mut sc = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("acme tls-alpn-01 versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    sc.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));

    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow!("acme tls-alpn-01 bind {addr}: {e}"))?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Some(permit) = limiter.try_acquire() else {
                        drop(stream);
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ =
                            tokio::time::timeout(Duration::from_secs(15), acceptor.accept(stream))
                                .await;
                    });
                }
                Err(e) => {
                    warn!("acme tls-alpn-01 accept error on {local_addr}: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    });
    Ok((local_addr, handle))
}

// ---------------------------------------------------------------------------
// AcmeCertResolver (rustls ResolvesServerCert)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct AcmeCertResolver {
    domains: Vec<String>,
    default_server_name: Option<String>,
    current_cert: Arc<RwLock<Option<Arc<CertifiedKey>>>>,
    alpn_certs: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
}

impl AcmeCertResolver {
    fn matches_domain(&self, name: &str) -> bool {
        self.domains.iter().any(|d| d.eq_ignore_ascii_case(name))
    }

    pub(crate) fn resolve_for(
        &self,
        server_name: Option<&str>,
        is_acme_tls_alpn: bool,
    ) -> Option<Arc<CertifiedKey>> {
        if is_acme_tls_alpn {
            let sni = server_name?.to_ascii_lowercase();
            return self.alpn_certs.read().ok()?.get(&sni).cloned();
        }
        let cert = self.current_cert.read().ok()?.clone()?;
        match server_name {
            Some(sni) => {
                if self.matches_domain(sni) {
                    Some(cert)
                } else {
                    None
                }
            }
            None => match self.default_server_name.as_deref() {
                Some(dsn) => {
                    if self.matches_domain(dsn) {
                        Some(cert)
                    } else {
                        None
                    }
                }
                None => Some(cert),
            },
        }
    }
}

impl ResolvesServerCert for AcmeCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let is_acme_alpn = client_hello
            .alpn()
            .is_some_and(|mut iter| iter.any(|p| p == ACME_TLS_ALPN));
        self.resolve_for(client_hello.server_name(), is_acme_alpn)
    }
}

// ---------------------------------------------------------------------------
// AcmeManager & Global Registry
// ---------------------------------------------------------------------------

pub struct AcmeManager {
    config: AcmeConfig,
    current_cert: Arc<RwLock<Option<Arc<CertifiedKey>>>>,
    current_cert_info: Arc<RwLock<Option<ParsedCertInfo>>>,
    alpn_certs: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
    http_tokens: Arc<RwLock<HashMap<String, String>>>,
    ready_notify: Arc<Notify>,
    last_error: Arc<RwLock<Option<String>>>,
    started: Mutex<bool>,
    http_listener_started: tokio::sync::Mutex<bool>,
    tls_listener_started: tokio::sync::Mutex<bool>,
}

impl AcmeManager {
    pub fn new(config: AcmeConfig) -> Arc<Self> {
        let mgr = Arc::new(Self {
            config,
            current_cert: Arc::new(RwLock::new(None)),
            current_cert_info: Arc::new(RwLock::new(None)),
            alpn_certs: Arc::new(RwLock::new(HashMap::new())),
            http_tokens: Arc::new(RwLock::new(HashMap::new())),
            ready_notify: Arc::new(Notify::new()),
            last_error: Arc::new(RwLock::new(None)),
            started: Mutex::new(false),
            http_listener_started: tokio::sync::Mutex::new(false),
            tls_listener_started: tokio::sync::Mutex::new(false),
        });
        // Eagerly load any valid cached cert from disk so immediate connections don't block.
        let _ = mgr.try_load_cached_cert();
        mgr
    }

    pub fn config(&self) -> &AcmeConfig {
        &self.config
    }

    pub fn resolver(&self) -> Arc<dyn ResolvesServerCert> {
        Arc::new(AcmeCertResolver {
            domains: self.config.domains.clone(),
            default_server_name: self.config.default_server_name.clone(),
            current_cert: self.current_cert.clone(),
            alpn_certs: self.alpn_certs.clone(),
        })
    }

    pub fn has_cert(&self) -> bool {
        self.current_cert.read().ok().is_some_and(|g| g.is_some())
    }

    pub fn has_active_inbound_alpn_challenge(&self) -> bool {
        self.config.alternative_tls_port == 0
            && self.alpn_certs.read().ok().is_some_and(|m| !m.is_empty())
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }

    fn set_error(&self, msg: String) {
        if let Ok(mut g) = self.last_error.write() {
            *g = Some(msg);
        }
    }

    fn clear_error(&self) {
        if let Ok(mut g) = self.last_error.write() {
            *g = None;
        }
    }

    /// Start the background ACME obtain/renewal loop if a Tokio runtime is available
    /// and it has not already been started. Safe to call from sync or async contexts.
    pub fn ensure_started(self: &Arc<Self>) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let mut started = self.started.lock().unwrap_or_else(|e| e.into_inner());
            if !*started {
                *started = true;
                let mgr = Arc::clone(self);
                handle.spawn(async move {
                    mgr.background_loop().await;
                });
            }
        }
    }

    /// Wait until a certificate is available or `timeout` elapses.
    /// Ensures the background task is running before awaiting.
    pub async fn wait_ready(self: &Arc<Self>, timeout: Duration) -> Result<()> {
        self.ensure_started();
        if self.has_cert() {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.ready_notify.notified();
            if self.has_cert() {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                let err_detail = self
                    .last_error()
                    .unwrap_or_else(|| "certificate issuance still in progress".to_string());
                bail!(
                    "acme: timed out waiting for certificate for {:?}: {err_detail}",
                    self.config.domains
                );
            }
            let _ = tokio::time::timeout(remaining, notified).await;
            if self.has_cert() {
                return Ok(());
            }
        }
    }

    fn provider_dir(&self) -> PathBuf {
        self.config
            .data_directory
            .join("singbox-acme")
            .join(self.config.provider.slug())
    }

    fn account_path(&self) -> PathBuf {
        let mut h = Sha256::new();
        h.update(self.config.provider.directory_url().as_bytes());
        h.update(b"|");
        if let Some(ref e) = self.config.email {
            h.update(e.as_bytes());
        }
        if let Some(ref ak) = self.config.account_key {
            h.update(b"|ak:");
            h.update(ak.as_bytes());
        }
        let id = hex::encode(&h.finalize()[..8]);
        self.provider_dir().join(format!("account-{id}.json"))
    }

    fn cert_dir(&self) -> PathBuf {
        let mut h = Sha256::new();
        for d in &self.config.domains {
            h.update(d.as_bytes());
            h.update(b"\x00");
        }
        if let Some(ref p) = self.config.profile {
            h.update(b"|profile:");
            h.update(p.as_bytes());
        }
        let id = hex::encode(&h.finalize()[..8]);
        let primary = self
            .config
            .domains
            .first()
            .map(|s| {
                s.replace(
                    |c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-',
                    "_",
                )
            })
            .unwrap_or_else(|| "cert".to_string());
        self.provider_dir()
            .join("certs")
            .join(format!("{primary}-{id}"))
    }

    /// Try to load a cached certificate from disk. Returns `true` if a valid cert
    /// covering all configured domains was loaded (even if it is due for renewal,
    /// as long as it is not yet expired).
    fn try_load_cached_cert(&self) -> bool {
        let dir = self.cert_dir();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let Ok(cert_pem) = std::fs::read_to_string(&cert_path) else {
            return false;
        };
        let Ok(key_pem) = std::fs::read_to_string(&key_path) else {
            return false;
        };
        let Ok((certs, ck)) = certified_key_from_pem(&cert_pem, &key_pem) else {
            return false;
        };
        let Some(leaf) = certs.first() else {
            return false;
        };
        let Ok(info) = parse_x509_cert_info(leaf.as_ref()) else {
            return false;
        };
        let now = now_unix();
        if now >= info.not_after_unix {
            return false;
        }
        if !cert_covers_domains(&info, &self.config.domains) {
            return false;
        }
        if let Ok(mut g) = self.current_cert.write() {
            *g = Some(ck);
        }
        if let Ok(mut g) = self.current_cert_info.write() {
            *g = Some(info);
        }
        self.ready_notify.notify_waiters();
        true
    }

    async fn ensure_http01_listener(&self) -> Result<()> {
        let mut guard = self.http_listener_started.lock().await;
        if *guard {
            return Ok(());
        }
        let port = self.config.http_challenge_port();
        let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let (bound_v4, _) = start_http01_listener_on(v4_addr, self.http_tokens.clone()).await?;
        info!("acme: HTTP-01 challenge listener bound on {bound_v4}");
        // Best-effort IPv6 listener too (ignore AddrInUse/EAFNOSUPPORT if dual-stack or no IPv6).
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
        if let Ok((bound_v6, _)) = start_http01_listener_on(v6_addr, self.http_tokens.clone()).await
        {
            info!("acme: HTTP-01 challenge listener also bound on {bound_v6}");
        }
        *guard = true;
        Ok(())
    }

    async fn ensure_tls_alpn01_listener(&self) -> Result<()> {
        if self.config.alternative_tls_port == 0 {
            return Ok(());
        }
        let mut guard = self.tls_listener_started.lock().await;
        if *guard {
            return Ok(());
        }
        let port = self.config.alternative_tls_port;
        let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let (bound_v4, _) = start_tls_alpn01_listener_on(v4_addr, self.resolver()).await?;
        info!("acme: TLS-ALPN-01 challenge listener bound on {bound_v4}");
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
        if let Ok((bound_v6, _)) = start_tls_alpn01_listener_on(v6_addr, self.resolver()).await {
            info!("acme: TLS-ALPN-01 challenge listener also bound on {bound_v6}");
        }
        *guard = true;
        Ok(())
    }

    async fn background_loop(self: Arc<Self>) {
        let mut backoff = INITIAL_RETRY_BACKOFF;
        loop {
            let needs_obtain = {
                let info_guard = self.current_cert_info.read().ok();
                match info_guard.as_deref().and_then(|o| o.as_ref()) {
                    Some(info) => {
                        !cert_covers_domains(info, &self.config.domains)
                            || needs_renewal(info.not_before_unix, info.not_after_unix, now_unix())
                    }
                    None => true,
                }
            };

            if needs_obtain {
                info!(
                    "acme: obtaining certificate for {:?} via {}",
                    self.config.domains,
                    self.config.provider.directory_url()
                );
                match self.obtain_once().await {
                    Ok(()) => {
                        self.clear_error();
                        backoff = INITIAL_RETRY_BACKOFF;
                        info!("acme: obtained certificate for {:?}", self.config.domains);
                    }
                    Err(e) => {
                        let msg = format!("{e}");
                        error!(
                            "acme: failed to obtain certificate for {:?}: {msg} (retrying in {}s)",
                            self.config.domains,
                            backoff.as_secs()
                        );
                        self.set_error(msg);
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(MAX_RETRY_BACKOFF);
                        continue;
                    }
                }
            }

            // Sleep until renewal time (capped at 1h so clock jumps or early expiry are caught).
            let sleep_dur = {
                let info_guard = self.current_cert_info.read().ok();
                match info_guard.as_deref().and_then(|o| o.as_ref()) {
                    Some(info) => {
                        let lifetime = (info.not_after_unix - info.not_before_unix).max(60);
                        let renew_at = info.not_after_unix - (lifetime / 3);
                        let wait_secs = (renew_at - now_unix()).max(10) as u64;
                        Duration::from_secs(wait_secs).min(RENEWAL_CHECK_MAX_SLEEP)
                    }
                    None => INITIAL_RETRY_BACKOFF,
                }
            };
            tokio::time::sleep(sleep_dur).await;
        }
    }

    /// Run one full ACME obtain cycle: account setup -> order -> challenges -> finalize -> persist.
    pub(crate) async fn obtain_once(&self) -> Result<()> {
        ensure_dir_0700(&self.provider_dir())?;

        // 1. Load or create account key + account URL.
        let acc_path = self.account_path();
        let loaded_account: Option<StoredAccount> = std::fs::read_to_string(&acc_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .filter(|a: &StoredAccount| a.directory == self.config.provider.directory_url());

        let (account_key, cached_account_url) = if let Some(ref ak_pem) = self.config.account_key {
            let key = AccountKey::from_pem(ak_pem)?;
            let url = loaded_account
                .filter(|a| a.private_key_pem.trim() == key.pem.trim())
                .map(|a| a.account_url);
            (key, url)
        } else if let Some(stored) = loaded_account {
            match AccountKey::from_pem(&stored.private_key_pem) {
                Ok(key) => (key, Some(stored.account_url)),
                Err(_) => (AccountKey::generate()?, None),
            }
        } else {
            (AccountKey::generate()?, None)
        };

        let mut session = AcmeSession::connect(
            self.config.provider.directory_url(),
            account_key,
            cached_account_url.clone(),
        )
        .await?;

        if session.account_url.is_none() {
            let eab = match (&self.config.external_account, &self.config.provider) {
                (Some(e), _) => Some(e.clone()),
                (None, AcmeProvider::ZeroSsl) => {
                    if let Some(ref email) = self.config.email {
                        info!("acme: requesting ZeroSSL EAB credentials via email");
                        Some(fetch_zerossl_eab(email).await?)
                    } else {
                        None
                    }
                }
                (None, _) => None,
            };
            let acc_url = session
                .register_account(self.config.email.as_deref(), eab.as_ref())
                .await?;
            let stored = StoredAccount {
                directory: self.config.provider.directory_url().to_string(),
                account_url: acc_url,
                private_key_pem: session.account_key.pem.clone(),
            };
            write_file_atomic(&acc_path, &serde_json::to_vec_pretty(&stored)?, true)?;
        }

        // 2. Create order.
        let order_payload =
            build_new_order_payload(&self.config.domains, self.config.profile.as_deref());
        let new_order_url = session.directory.new_order.clone();
        let order_resp = session
            .signed_post(&new_order_url, Some(&order_payload), false)
            .await?;
        if order_resp.status != 201 && order_resp.status != 200 {
            bail!(
                "ACME newOrder failed (HTTP {}): {}",
                order_resp.status,
                summarize_acme_error(&order_resp.body)
            );
        }
        let order_url = order_resp
            .header("location")
            .ok_or_else(|| anyhow!("ACME newOrder response missing Location header"))?
            .to_string();
        let order_json: Value = serde_json::from_slice(&order_resp.body)
            .map_err(|e| anyhow!("parse ACME order JSON: {e}"))?;
        let finalize_url = order_json
            .get("finalize")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("ACME order missing finalize URL"))?
            .to_string();
        let authz_urls: Vec<String> = order_json
            .get("authorizations")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow!("ACME order missing authorizations"))?
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();

        // 3. Fulfill each authorization challenge.
        for authz_url in &authz_urls {
            self.fulfill_authorization(&mut session, authz_url).await?;
        }

        // 4. Generate CSR + P-256 cert keypair and finalize order (unless already valid).
        let cert_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| anyhow!("generate cert P-256 keypair: {e}"))?;
        let mut order_state: Value = if order_json.get("status").and_then(|v| v.as_str())
            == Some("valid")
            && order_json
                .get("certificate")
                .and_then(|v| v.as_str())
                .is_some()
        {
            order_json
        } else {
            let cert_params = rcgen::CertificateParams::new(self.config.domains.clone())
                .map_err(|e| anyhow!("build CSR params: {e}"))?;
            let csr = cert_params
                .serialize_request(&cert_key)
                .map_err(|e| anyhow!("serialize CSR: {e}"))?;
            let finalize_payload = json!({ "csr": B64_URL.encode(csr.der()) });
            let fin_resp = session
                .signed_post(&finalize_url, Some(&finalize_payload), false)
                .await?;
            if fin_resp.status != 200 && fin_resp.status != 201 {
                bail!(
                    "ACME finalize failed (HTTP {}): {}",
                    fin_resp.status,
                    summarize_acme_error(&fin_resp.body)
                );
            }
            serde_json::from_slice(&fin_resp.body).unwrap_or_else(|_| json!({}))
        };

        // 5. Poll order until valid and certificate URL is ready (bounded retries).
        let mut cert_url_opt = None;
        for _ in 0..60 {
            let status = order_state
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if status == "valid" {
                if let Some(url) = order_state.get("certificate").and_then(|v| v.as_str()) {
                    cert_url_opt = Some(url.to_string());
                    break;
                }
            }
            if status == "invalid" {
                bail!(
                    "ACME order became invalid: {}",
                    summarize_acme_error(&serde_json::to_vec(&order_state).unwrap_or_default())
                );
            }
            let poll_resp = session.signed_post(&order_url, None, false).await?;
            if poll_resp.status != 200 {
                bail!(
                    "ACME order poll failed (HTTP {}): {}",
                    poll_resp.status,
                    summarize_acme_error(&poll_resp.body)
                );
            }
            let wait = poll_resp
                .header("retry-after")
                .and_then(|s| s.parse::<u64>().ok())
                .map(|s| s.clamp(1, 10))
                .unwrap_or(2);
            order_state = serde_json::from_slice(&poll_resp.body)
                .map_err(|e| anyhow!("parse ACME order poll JSON: {e}"))?;
            if order_state.get("status").and_then(|v| v.as_str()) == Some("valid") {
                if let Some(url) = order_state.get("certificate").and_then(|v| v.as_str()) {
                    cert_url_opt = Some(url.to_string());
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
        let cert_url = cert_url_opt
            .ok_or_else(|| anyhow!("ACME order timed out waiting for certificate URL"))?;

        // 6. Download certificate chain PEM.
        let cert_resp = session.signed_post(&cert_url, None, false).await?;
        if cert_resp.status != 200 {
            bail!(
                "ACME certificate download failed (HTTP {}): {}",
                cert_resp.status,
                summarize_acme_error(&cert_resp.body)
            );
        }
        let cert_pem = std::str::from_utf8(&cert_resp.body)
            .map_err(|_| anyhow!("ACME certificate chain is not UTF-8 PEM"))?;
        let key_pem = cert_key.serialize_pem();
        let (certs, ck) = certified_key_from_pem(cert_pem, &key_pem)?;
        let leaf = certs
            .first()
            .ok_or_else(|| anyhow!("empty ACME certificate chain"))?;
        let info = parse_x509_cert_info(leaf.as_ref())?;

        // 7. Persist cert.pem, key.pem (0600), and meta.json, then swap live cert.
        let cdir = self.cert_dir();
        write_file_atomic(&cdir.join("cert.pem"), cert_pem.as_bytes(), false)?;
        write_file_atomic(&cdir.join("key.pem"), key_pem.as_bytes(), true)?;
        let meta = StoredCertMeta {
            domains: self.config.domains.clone(),
            not_before: info.not_before_unix,
            not_after: info.not_after_unix,
        };
        write_file_atomic(
            &cdir.join("meta.json"),
            &serde_json::to_vec_pretty(&meta)?,
            false,
        )?;

        if let Ok(mut g) = self.current_cert.write() {
            *g = Some(ck);
        }
        if let Ok(mut g) = self.current_cert_info.write() {
            *g = Some(info);
        }
        self.ready_notify.notify_waiters();
        Ok(())
    }

    async fn fulfill_authorization(
        &self,
        session: &mut AcmeSession,
        authz_url: &str,
    ) -> Result<()> {
        let resp = session.signed_post(authz_url, None, false).await?;
        if resp.status != 200 {
            bail!(
                "ACME authz fetch {authz_url} failed (HTTP {}): {}",
                resp.status,
                summarize_acme_error(&resp.body)
            );
        }
        let authz: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| anyhow!("parse ACME authz JSON: {e}"))?;
        if authz.get("status").and_then(|v| v.as_str()) == Some("valid") {
            return Ok(());
        }
        let domain = authz
            .get("identifier")
            .and_then(|i| i.get("value"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("ACME authz missing identifier.value"))?
            .to_ascii_lowercase();
        let challenges = authz
            .get("challenges")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow!("ACME authz missing challenges"))?;

        // Deterministic challenge preference: HTTP-01 first when enabled, then TLS-ALPN-01.
        let find_chal = |kind: &str| {
            challenges
                .iter()
                .find(|c| c.get("type").and_then(|t| t.as_str()) == Some(kind))
        };
        let chosen = if !self.config.disable_http_challenge {
            find_chal("http-01").or_else(|| {
                if !self.config.disable_tls_alpn_challenge {
                    find_chal("tls-alpn-01")
                } else {
                    None
                }
            })
        } else if !self.config.disable_tls_alpn_challenge {
            find_chal("tls-alpn-01")
        } else {
            None
        }
        .ok_or_else(|| {
            anyhow!(
                "ACME authz for '{domain}' offered no enabled challenge type (http_disabled={}, tls_alpn_disabled={})",
                self.config.disable_http_challenge,
                self.config.disable_tls_alpn_challenge
            )
        })?;

        let chal_type = chosen.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let chal_url = chosen
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("ACME challenge missing url"))?
            .to_string();
        let token = chosen
            .get("token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("ACME challenge missing token"))?
            .to_string();

        let key_auth = session.account_key.key_authorization(&token);

        match chal_type {
            "http-01" => {
                self.ensure_http01_listener().await?;
                if let Ok(mut map) = self.http_tokens.write() {
                    map.insert(token.clone(), key_auth);
                }
            }
            "tls-alpn-01" => {
                let (_, chal_ck) = generate_tls_alpn01_cert(&domain, &key_auth)?;
                if let Ok(mut map) = self.alpn_certs.write() {
                    map.insert(domain.clone(), chal_ck);
                }
                self.ensure_tls_alpn01_listener().await?;
            }
            other => bail!("unsupported ACME challenge type '{other}'"),
        }

        // Trigger challenge validation and poll authorization until valid/invalid.
        let result = async {
            let empty_obj = json!({});
            let trig = session
                .signed_post(&chal_url, Some(&empty_obj), false)
                .await?;
            if trig.status != 200 && trig.status != 201 {
                bail!(
                    "ACME challenge trigger {chal_url} failed (HTTP {}): {}",
                    trig.status,
                    summarize_acme_error(&trig.body)
                );
            }
            for _ in 0..60 {
                let poll = session.signed_post(authz_url, None, false).await?;
                if poll.status != 200 {
                    bail!(
                        "ACME authz poll failed (HTTP {}): {}",
                        poll.status,
                        summarize_acme_error(&poll.body)
                    );
                }
                let state: Value = serde_json::from_slice(&poll.body)
                    .map_err(|e| anyhow!("parse ACME authz poll: {e}"))?;
                match state.get("status").and_then(|v| v.as_str()).unwrap_or("") {
                    "valid" => return Ok(()),
                    "invalid" | "revoked" | "expired" | "deactivated" => {
                        let detail = state
                            .get("challenges")
                            .and_then(|c| c.as_array())
                            .and_then(|arr| {
                                arr.iter()
                                    .find_map(|c| c.get("error"))
                                    .map(|e| e.to_string())
                            })
                            .unwrap_or_else(|| state.to_string());
                        bail!("ACME {chal_type} challenge failed for '{domain}': {detail}");
                    }
                    _ => {
                        let wait = poll
                            .header("retry-after")
                            .and_then(|s| s.parse::<u64>().ok())
                            .map(|s| s.clamp(1, 10))
                            .unwrap_or(2);
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                    }
                }
            }
            bail!("ACME {chal_type} authorization timed out for '{domain}'")
        }
        .await;

        // Clean up challenge response regardless of outcome.
        match chal_type {
            "http-01" => {
                if let Ok(mut map) = self.http_tokens.write() {
                    map.remove(&token);
                }
            }
            "tls-alpn-01" => {
                if let Ok(mut map) = self.alpn_certs.write() {
                    map.remove(&domain);
                }
            }
            _ => {}
        }

        result
    }
}

fn build_new_order_payload(domains: &[String], profile: Option<&str>) -> Value {
    let identifiers: Vec<Value> = domains
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    let mut map = serde_json::Map::new();
    map.insert("identifiers".to_string(), Value::Array(identifiers));
    if let Some(p) = profile.map(str::trim).filter(|s| !s.is_empty()) {
        map.insert("profile".to_string(), Value::String(p.to_string()));
    }
    Value::Object(map)
}

static ACME_REGISTRY: OnceLock<Mutex<HashMap<String, Arc<AcmeManager>>>> = OnceLock::new();

#[cfg(test)]
pub(crate) fn has_registered_manager_for_domain(domain: &str) -> bool {
    let Some(reg) = ACME_REGISTRY.get() else {
        return false;
    };
    let map = reg.lock().unwrap_or_else(|e| e.into_inner());
    map.keys().any(|k| k.contains(domain))
}

/// Look up or create the process-wide `AcmeManager` for `cfg`, starting its
/// background obtain/renewal loop when called inside a Tokio runtime.
pub fn manager_for(cfg: AcmeConfig) -> Result<Arc<AcmeManager>> {
    let key = cfg.canonical_key();
    let reg = ACME_REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mgr = {
        let mut map = reg.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(key)
            .or_insert_with(|| AcmeManager::new(cfg))
            .clone()
    };
    mgr.ensure_started();
    Ok(mgr)
}

/// Accept a server TLS stream with ACME awareness via `LazyConfigAcceptor`:
/// - Reads and parses the real TLS ClientHello.
/// - If the client offers ALPN `acme-tls/1` and TLS-ALPN-01 is enabled on the
///   ACME config, completes the TLS-ALPN-01 challenge handshake immediately
///   (bypassing `wait_ready`, so both initial issuance and renewal work without
///   deadlocking) using a dedicated `ServerConfig` with `alpn_protocols = [b"acme-tls/1"]`,
///   then returns `Ok(None)` so callers do not run proxy protocol parsing on the probe.
/// - Otherwise waits up to `DEFAULT_WAIT_READY_TIMEOUT` (120s) for a certificate if
///   none is loaded yet, then completes the handshake with a normal `ServerConfig`
///   whose `alpn_protocols` contains ONLY the user's configured `tls.alpn` (empty
///   if unset, so clients offering e.g. `h2`/`http/1.1` never hit
///   `NoApplicationProtocol`).
pub async fn accept_tls<IO>(
    io: IO,
    mgr: &Arc<AcmeManager>,
    user_alpn: Vec<Vec<u8>>,
) -> Result<Option<tokio_rustls::server::TlsStream<IO>>>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let lazy = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
    let start = tokio::time::timeout(Duration::from_secs(30), lazy)
        .await
        .map_err(|_| anyhow!("tls server handshake timeout"))??;

    let is_acme_alpn = start
        .client_hello()
        .alpn()
        .is_some_and(|mut iter| iter.any(|p| p == ACME_TLS_ALPN));

    if is_acme_alpn && mgr.config().tls_alpn_challenge_enabled() {
        let provider = Arc::new(ring_provider());
        let mut alpn_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("acme tls-alpn-01 versions: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(mgr.resolver());
        alpn_cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        // RFC 8737 §3: CA may close immediately after verifying the challenge cert.
        let _ = tokio::time::timeout(
            Duration::from_secs(15),
            start.into_stream(Arc::new(alpn_cfg)),
        )
        .await;
        return Ok(None);
    }

    if !mgr.has_cert() {
        mgr.wait_ready(DEFAULT_WAIT_READY_TIMEOUT).await?;
    }

    let provider = Arc::new(ring_provider());
    let mut normal_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("tls versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(mgr.resolver());
    if !user_alpn.is_empty() {
        normal_cfg.alpn_protocols = user_alpn;
    }
    let tls = tokio::time::timeout(
        Duration::from_secs(30),
        start.into_stream(Arc::new(normal_cfg)),
    )
    .await
    .map_err(|_| anyhow!("tls server handshake timeout"))??;
    Ok(Some(tls))
}

// ---------------------------------------------------------------------------
// Unit & Mock-CA Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn parse_disabled_and_empty_domain() {
        // Absent acme -> None
        assert!(AcmeConfig::parse(&json!({"enabled": true}))
            .unwrap()
            .is_none());
        // Empty domain -> disabled even if enabled: true (sing-box semantics)
        assert!(AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": { "enabled": true, "domain": [] }
        }))
        .unwrap()
        .is_none());
        assert!(AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": { "enabled": true }
        }))
        .unwrap()
        .is_none());
        // enabled: false -> disabled even if domain set
        assert!(AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": { "enabled": false, "domain": ["example.com"] }
        }))
        .unwrap()
        .is_none());
    }

    #[test]
    fn parse_domain_string_and_list() {
        let c1 = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": { "domain": "Example.COM" }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(c1.domains, vec!["example.com"]);
        assert_eq!(c1.provider, AcmeProvider::LetsEncrypt);
        assert_eq!(c1.http_challenge_port(), 80);

        let c2 = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": ["a.example.com", "B.example.com", "a.example.com"],
                "email": "admin@example.com",
                "default_server_name": "a.example.com",
                "alternative_http_port": 8080,
                "alternative_tls_port": 8443
            }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(c2.domains, vec!["a.example.com", "b.example.com"]);
        assert_eq!(c2.http_challenge_port(), 8080);
        assert_eq!(c2.alternative_tls_port, 8443);
        assert_eq!(c2.default_server_name.as_deref(), Some("a.example.com"));
    }

    #[test]
    fn parse_provider_validation() {
        let le = AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "provider": "letsencrypt" }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(le.provider, AcmeProvider::LetsEncrypt);

        let zssl = AcmeConfig::parse(&json!({
            "acme": {
                "domain": "example.com",
                "provider": "zerossl",
                "email": "ops@example.com"
            }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(zssl.provider, AcmeProvider::ZeroSsl);

        // ZeroSSL without email/eab/account_key must loud-fail
        let err = AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "provider": "zerossl" }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("zerossl"));

        // Custom https URL accepted
        let custom = AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "provider": "https://ca.example.com/dir" }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(
            custom.provider,
            AcmeProvider::Custom("https://ca.example.com/dir".to_string())
        );

        // Loopback http allowed for local Pebble/mock CA testing
        assert!(AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "provider": "http://127.0.0.1:14000/dir" }
        }))
        .unwrap()
        .is_some());

        // Non-loopback http rejected
        let err = AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "provider": "http://ca.example.com/dir" }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("loopback"));

        // Garbage provider rejected
        assert!(AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "provider": "buypass" }
        }))
        .is_err());
    }

    #[test]
    fn parse_errors_ports_challenges_eab_dns01_static_conflict() {
        // Port out of range
        assert!(AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "alternative_http_port": 70000 }
        }))
        .is_err());
        assert!(AcmeConfig::parse(&json!({
            "acme": { "domain": "example.com", "alternative_tls_port": 65536 }
        }))
        .is_err());

        // Both challenges disabled
        let err = AcmeConfig::parse(&json!({
            "acme": {
                "domain": "example.com",
                "disable_http_challenge": true,
                "disable_tls_alpn_challenge": true
            }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("no challenge method left"));

        // dns01_challenge loud-fail
        let err = AcmeConfig::parse(&json!({
            "acme": {
                "domain": "example.com",
                "dns01_challenge": { "provider": "cloudflare", "api_token": "tok" }
            }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("dns01_challenge not implemented"));

        // profile non-string rejected
        assert!(AcmeConfig::parse(&json!({
            "acme": {
                "domain": "example.com",
                "profile": 123
            }
        }))
        .is_err());

        // Wildcard domain & IP identifier loud-fail
        let err = AcmeConfig::parse(&json!({
            "acme": { "domain": ["*.example.com"] }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("wildcard domain"));
        let err = AcmeConfig::parse(&json!({
            "acme": { "domain": ["1.2.3.4"] }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("IP address"));

        // external_account unknown field / incomplete pair
        assert!(AcmeConfig::parse(&json!({
            "acme": {
                "domain": "example.com",
                "external_account": { "key_id": "k", "mac_key": "YWJj", "extra": 1 }
            }
        }))
        .is_err());
        assert!(AcmeConfig::parse(&json!({
            "acme": {
                "domain": "example.com",
                "external_account": { "key_id": "k" }
            }
        }))
        .is_err());

        // Conflict with static cert/key
        let err = AcmeConfig::parse(&json!({
            "enabled": true,
            "certificate_path": "/tmp/cert.pem",
            "key_path": "/tmp/key.pem",
            "acme": { "domain": "example.com" }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("static tls certificate/key"));
    }

    #[test]
    fn parse_and_build_order_payload_with_profile() {
        // Non-empty profile is trimmed and stored; empty / whitespace / absent -> None
        let with_profile = AcmeConfig::parse(&json!({
            "acme": {
                "domain": ["a.example.com", "b.example.com"],
                "profile": " shortlived "
            }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(with_profile.profile.as_deref(), Some("shortlived"));

        let empty_profile = AcmeConfig::parse(&json!({
            "acme": {
                "domain": ["a.example.com", "b.example.com"],
                "profile": ""
            }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(empty_profile.profile, None);

        let ws_profile = AcmeConfig::parse(&json!({
            "acme": {
                "domain": ["a.example.com", "b.example.com"],
                "profile": "   "
            }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(ws_profile.profile, None);

        let absent_profile = AcmeConfig::parse(&json!({
            "acme": {
                "domain": ["a.example.com", "b.example.com"]
            }
        }))
        .unwrap()
        .unwrap();
        assert_eq!(absent_profile.profile, None);

        // canonical_key differentiates profile vs unset
        assert_ne!(with_profile.canonical_key(), absent_profile.canonical_key());
        assert_eq!(
            empty_profile.canonical_key(),
            absent_profile.canonical_key()
        );

        // newOrder payload includes "profile" when non-empty and omits it when None/empty
        let p_set = build_new_order_payload(&with_profile.domains, with_profile.profile.as_deref());
        assert_eq!(
            p_set,
            json!({
                "identifiers": [
                    { "type": "dns", "value": "a.example.com" },
                    { "type": "dns", "value": "b.example.com" }
                ],
                "profile": "shortlived"
            })
        );

        let p_none = build_new_order_payload(&absent_profile.domains, None);
        assert!(p_none.get("profile").is_none());
        assert_eq!(
            p_none,
            json!({
                "identifiers": [
                    { "type": "dns", "value": "a.example.com" },
                    { "type": "dns", "value": "b.example.com" }
                ]
            })
        );

        let p_empty = build_new_order_payload(&absent_profile.domains, Some(""));
        assert!(p_empty.get("profile").is_none());
    }

    #[test]
    fn default_data_directory_resolution() {
        assert_eq!(
            resolve_default_data_directory(
                Some(OsString::from("/var/lib/xdg")),
                Some(OsString::from("/home/u"))
            ),
            PathBuf::from("/var/lib/xdg/certmagic")
        );
        assert_eq!(
            resolve_default_data_directory(None, Some(OsString::from("/home/u"))),
            PathBuf::from("/home/u/.local/share/certmagic")
        );
        assert_eq!(
            resolve_default_data_directory(
                Some(OsString::from("")),
                Some(OsString::from("/home/u"))
            ),
            PathBuf::from("/home/u/.local/share/certmagic")
        );
        assert_eq!(
            resolve_default_data_directory(None, None),
            PathBuf::from("certmagic")
        );
    }

    #[test]
    fn x509_validity_and_san_and_acme_extension_parsing() {
        // Regular multi-SAN cert via rcgen
        let cert = rcgen::generate_simple_self_signed(vec![
            "alpha.example.com".to_string(),
            "beta.example.com".to_string(),
        ])
        .unwrap();
        let info = parse_x509_cert_info(cert.cert.der()).unwrap();
        assert!(info.not_after_unix > info.not_before_unix);
        assert!(cert_covers_domains(
            &info,
            &[
                "alpha.example.com".to_string(),
                "beta.example.com".to_string()
            ]
        ));
        assert!(!cert_covers_domains(
            &info,
            &["gamma.example.com".to_string()]
        ));
        assert!(info.acme_identifier.is_none());

        // Renewal window checks (2/3 lifetime rule)
        assert!(!needs_renewal(1000, 4000, 2500)); // 50% elapsed
        assert!(needs_renewal(1000, 4000, 3000)); // 66.7% elapsed -> renew
        assert!(needs_renewal(1000, 4000, 4001)); // expired -> renew

        // TLS-ALPN-01 challenge cert contains critical acmeIdentifier OID with SHA-256(key_auth)
        let key_auth = "tok123.thumb456";
        let expected_digest = Sha256::digest(key_auth.as_bytes()).to_vec();
        let (chal_der, _ck) = generate_tls_alpn01_cert("chal.example.com", key_auth).unwrap();
        let chal_info = parse_x509_cert_info(&chal_der).unwrap();
        assert_eq!(chal_info.dns_sans, vec!["chal.example.com".to_string()]);
        assert_eq!(chal_info.acme_identifier, Some(expected_digest));
    }

    #[test]
    fn account_key_jws_and_eab_signing() {
        let ak = AccountKey::generate().unwrap();
        let ak2 = AccountKey::from_pem(&ak.pem).unwrap();
        assert_eq!(ak.thumbprint(), ak2.thumbprint());

        let jws_bytes = ak
            .sign_jws(
                "https://acme.test/new-acct",
                "nonce-123",
                None,
                Some(&json!({"termsOfServiceAgreed": true})),
            )
            .unwrap();
        let jws: Value = serde_json::from_slice(&jws_bytes).unwrap();
        let sig_raw = B64_URL.decode(jws["signature"].as_str().unwrap()).unwrap();
        assert_eq!(sig_raw.len(), 64);

        let eab = ExternalAccount {
            key_id: "test-kid".to_string(),
            mac_key: B64_URL.encode(b"super-secret-mac-key-for-unit-test"),
        };
        let eab_val = ak.make_eab("https://acme.test/new-acct", &eab).unwrap();
        assert!(eab_val["protected"].as_str().is_some());
        assert!(eab_val["payload"].as_str().is_some());
        assert_eq!(
            B64_URL
                .decode(eab_val["signature"].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn resolver_sni_default_server_name_and_alpn_challenge() {
        let cert_main =
            rcgen::generate_simple_self_signed(vec!["a.example.com".to_string()]).unwrap();
        let ck_main = build_certified_key(
            vec![CertificateDer::from(cert_main.cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert_main.key_pair.serialize_der())),
        )
        .unwrap();
        let (_, ck_chal) = generate_tls_alpn01_cert("a.example.com", "token.thumb").unwrap();

        let current_cert = Arc::new(RwLock::new(Some(ck_main.clone())));
        let mut alpn_map = HashMap::new();
        alpn_map.insert("a.example.com".to_string(), ck_chal.clone());
        let alpn_certs = Arc::new(RwLock::new(alpn_map));

        let resolver = AcmeCertResolver {
            domains: vec!["a.example.com".to_string()],
            default_server_name: Some("a.example.com".to_string()),
            current_cert: current_cert.clone(),
            alpn_certs: alpn_certs.clone(),
        };

        // Matching SNI -> main cert
        let got = resolver.resolve_for(Some("A.EXAMPLE.COM"), false).unwrap();
        assert_eq!(got.cert[0].as_ref(), ck_main.cert[0].as_ref());

        // Non-matching SNI -> None
        assert!(resolver
            .resolve_for(Some("other.example.com"), false)
            .is_none());

        // Empty SNI with matching default_server_name -> main cert
        let got_default = resolver.resolve_for(None, false).unwrap();
        assert_eq!(got_default.cert[0].as_ref(), ck_main.cert[0].as_ref());

        // acme-tls/1 ALPN -> challenge cert, never main cert
        let got_chal = resolver.resolve_for(Some("a.example.com"), true).unwrap();
        assert_eq!(got_chal.cert[0].as_ref(), ck_chal.cert[0].as_ref());
        assert!(resolver
            .resolve_for(Some("unknown.example.com"), true)
            .is_none());

        // No cert yet -> None for normal TLS, still serves challenge cert for acme-tls/1
        *current_cert.write().unwrap() = None;
        assert!(resolver.resolve_for(Some("a.example.com"), false).is_none());
        assert!(resolver.resolve_for(Some("a.example.com"), true).is_some());
    }

    #[tokio::test]
    async fn http01_listener_serves_token_and_404() {
        let tokens = Arc::new(RwLock::new(HashMap::new()));
        tokens
            .write()
            .unwrap()
            .insert("tok_abc".to_string(), "tok_abc.thumb_xyz".to_string());
        let (addr, handle) =
            start_http01_listener_on(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), tokens)
                .await
                .unwrap();

        let client = AcmeHttpClient::new().unwrap();
        let ok_resp = client
            .request(
                "GET",
                &format!(
                    "http://127.0.0.1:{}/.well-known/acme-challenge/tok_abc",
                    addr.port()
                ),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status, 200);
        assert_eq!(ok_resp.body, b"tok_abc.thumb_xyz");

        let miss_resp = client
            .request(
                "GET",
                &format!(
                    "http://127.0.0.1:{}/.well-known/acme-challenge/missing",
                    addr.port()
                ),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(miss_resp.status, 404);

        handle.abort();
    }

    #[tokio::test]
    async fn full_obtain_flow_against_local_mock_acme_ca() {
        // Reserve an ephemeral port for the HTTP-01 listener by binding/dropping, or
        // pick a free local port cleanly.
        let tmp_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http01_port = tmp_probe.local_addr().unwrap().port();
        drop(tmp_probe);

        let ca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ca_port = ca_listener.local_addr().unwrap().port();
        let ca_base = format!("http://127.0.0.1:{ca_port}");

        // Generate a real PEM cert that the mock CA will issue on download.
        let issued =
            rcgen::generate_simple_self_signed(vec!["mock.example.test".to_string()]).unwrap();
        let issued_pem = issued.cert.pem();

        let http01_verified = Arc::new(AtomicUsize::new(0));
        let http01_verified_bg = http01_verified.clone();
        let seen_order_profile = Arc::new(Mutex::new(None::<String>));
        let seen_order_profile_bg = seen_order_profile.clone();
        let ca_base_bg = ca_base.clone();
        let issued_pem_bg = issued_pem.clone();

        // Minimal RFC 8555 mock CA server that actually verifies the HTTP-01 challenge
        // against our manager's HTTP-01 listener!
        let ca_task = tokio::spawn(async move {
            let mut nonce_counter = 0u64;
            let mut authz_valid = false;
            let mut order_valid = false;
            let http_client = AcmeHttpClient::new().unwrap();

            loop {
                let Ok((mut s, _)) = ca_listener.accept().await else {
                    break;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 8192];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let he = pos + 4;
                            header_end = Some(he);
                            let hdrs = String::from_utf8_lossy(&raw[..he]);
                            for line in hdrs.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        if raw.len() >= he + content_len {
                            break;
                        }
                    }
                }
                if raw.is_empty() {
                    continue;
                }
                let req_str = String::from_utf8_lossy(&raw);
                let first = req_str.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("/");
                let req_body = header_end
                    .map(|he| &raw[he..raw.len().min(he + content_len)])
                    .unwrap_or(&[]);

                nonce_counter += 1;
                let nonce = format!("mock-nonce-{nonce_counter}");

                let (status, ct, extra_hdr, body) = match (method, path) {
                    ("GET", "/dir") => (
                        "200 OK",
                        "application/json",
                        String::new(),
                        json!({
                            "newNonce": format!("{ca_base_bg}/nonce"),
                            "newAccount": format!("{ca_base_bg}/acct"),
                            "newOrder": format!("{ca_base_bg}/order"),
                        })
                        .to_string(),
                    ),
                    ("HEAD", "/nonce") | ("GET", "/nonce") => {
                        ("200 OK", "text/plain", String::new(), String::new())
                    }
                    ("POST", "/acct") => (
                        "201 Created",
                        "application/json",
                        format!("Location: {ca_base_bg}/acct/1\r\n"),
                        json!({"status": "valid"}).to_string(),
                    ),
                    ("POST", "/order") => {
                        if let Ok(jws) = serde_json::from_slice::<Value>(req_body) {
                            if let Some(p_b64) = jws.get("payload").and_then(|v| v.as_str()) {
                                if let Ok(p_bytes) = B64_URL.decode(p_b64) {
                                    if let Ok(p_json) = serde_json::from_slice::<Value>(&p_bytes) {
                                        if let Some(prof) =
                                            p_json.get("profile").and_then(|v| v.as_str())
                                        {
                                            *seen_order_profile_bg.lock().unwrap() =
                                                Some(prof.to_string());
                                        }
                                    }
                                }
                            }
                        }
                        (
                            "201 Created",
                            "application/json",
                            format!("Location: {ca_base_bg}/order/1\r\n"),
                            json!({
                                "status": "pending",
                                "authorizations": [format!("{ca_base_bg}/authz/1")],
                                "finalize": format!("{ca_base_bg}/finalize/1"),
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/authz/1") => {
                        let st = if authz_valid { "valid" } else { "pending" };
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            json!({
                                "status": st,
                                "identifier": {"type": "dns", "value": "mock.example.test"},
                                "challenges": [{
                                    "type": "http-01",
                                    "url": format!("{ca_base_bg}/chal/1"),
                                    "token": "mock-token-999",
                                    "status": st
                                }]
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/chal/1") => {
                        // Mock CA fetches HTTP-01 token from our manager's listener!
                        let check = http_client
                            .request(
                                "GET",
                                &format!(
                                    "http://127.0.0.1:{http01_port}/.well-known/acme-challenge/mock-token-999"
                                ),
                                None,
                                None,
                            )
                            .await
                            .unwrap();
                        assert_eq!(check.status, 200);
                        let ka = String::from_utf8(check.body).unwrap();
                        assert!(ka.starts_with("mock-token-999."));
                        http01_verified_bg.fetch_add(1, Ordering::SeqCst);
                        authz_valid = true;
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            json!({"status": "valid"}).to_string(),
                        )
                    }
                    ("POST", "/finalize/1") => {
                        order_valid = true;
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            json!({
                                "status": "valid",
                                "certificate": format!("{ca_base_bg}/cert/1")
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/order/1") => {
                        let st = if order_valid { "valid" } else { "pending" };
                        (
                            "200 OK",
                            "application/json",
                            String::new(),
                            json!({
                                "status": st,
                                "certificate": format!("{ca_base_bg}/cert/1")
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/cert/1") => (
                        "200 OK",
                        "application/pem-certificate-chain",
                        String::new(),
                        issued_pem_bg.clone(),
                    ),
                    _ => (
                        "404 Not Found",
                        "text/plain",
                        String::new(),
                        "not found".to_string(),
                    ),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nReplay-Nonce: {nonce}\r\nContent-Type: {ct}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let data_dir = std::env::temp_dir().join(format!(
            "singbox-acme-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let cfg = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": ["mock.example.test"],
                "email": "test@example.test",
                "provider": format!("{ca_base}/dir"),
                "data_directory": data_dir.to_string_lossy(),
                "alternative_http_port": http01_port,
                "profile": "tlsserver"
            }
        }))
        .unwrap()
        .unwrap();

        let mgr = AcmeManager::new(cfg.clone());
        assert!(!mgr.has_cert());
        mgr.obtain_once().await.unwrap();
        assert!(mgr.has_cert());
        assert_eq!(http01_verified.load(Ordering::SeqCst), 1);
        assert_eq!(
            seen_order_profile.lock().unwrap().as_deref(),
            Some("tlsserver")
        );

        // Verify disk cache reload works on a fresh manager without touching the CA.
        let mgr2 = AcmeManager::new(cfg);
        assert!(mgr2.has_cert());

        ca_task.abort();
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn account_key_pem_validation_and_non_p256_rejection() {
        let p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cfg = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": "example.com",
                "account_key": p256.serialize_pem()
            }
        }))
        .unwrap()
        .unwrap();
        assert!(cfg.account_key.is_some());

        // Ed25519 key is not P-256 -> loud fail
        let ed = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let err = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": "example.com",
                "account_key": ed.serialize_pem()
            }
        }))
        .unwrap_err();
        assert!(err.to_string().contains("P-256"));

        // Invalid PEM -> loud fail
        assert!(AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": "example.com",
                "account_key": "not-a-pem"
            }
        }))
        .is_err());

        // Debug must redact secrets (account_key + mac_key)
        let cfg_eab = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": "example.com",
                "account_key": p256.serialize_pem(),
                "external_account": {
                    "key_id": "kid-visible",
                    "mac_key": B64_URL.encode(b"top-secret-mac-value")
                }
            }
        }))
        .unwrap()
        .unwrap();
        let dbg = format!("{cfg_eab:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
        assert!(!dbg.contains(&B64_URL.encode(b"top-secret-mac-value")));
    }

    static TEST_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[test]
    fn ensure_dir_0700_enforces_mode_on_new_and_existing_dirs() {
        let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "singbox-acme-dir-perms-{}-{seq}",
            std::process::id()
        ));
        let fresh = base.join("fresh");
        let existing = base.join("existing");

        ensure_dir_0700(&fresh).unwrap();
        assert!(fresh.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        std::fs::create_dir_all(&existing).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        ensure_dir_0700(&existing).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn chunked_transfer_encoding_helpers() {
        assert!(!is_chunked_complete(b"5\r\nhello\r\n"));
        assert!(is_chunked_complete(b"5\r\nhello\r\n0\r\n\r\n"));
        let decoded = decode_chunked(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").unwrap();
        assert_eq!(decoded, b"hello world");
    }

    #[test]
    fn chunked_transfer_encoding_rejects_overflowing_chunk_size() {
        for payload in [
            b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n".as_slice(),
            b"fffffffffffffffe\r\nhello\r\n0\r\n\r\n".as_slice(),
        ] {
            assert!(!is_chunked_complete(payload));
            assert!(decode_chunked(payload).is_err());
        }
        for size in [usize::MAX, usize::MAX - 1] {
            let payload = format!("{size:x}\r\nhello\r\n0\r\n\r\n");
            assert!(!is_chunked_complete(payload.as_bytes()));
            assert!(decode_chunked(payload.as_bytes()).is_err());
        }
        assert!(parse_der_tlv(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[tokio::test]
    async fn accept_tls_handles_normal_alpn_and_acme_tls_alpn01_probes() {
        let cfg = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": ["alpn.example.test"],
                "data_directory": "/tmp/singbox-acme-unused-alpn-test"
            }
        }))
        .unwrap()
        .unwrap();
        let mgr = AcmeManager::new(cfg);

        // Insert a TLS-ALPN-01 challenge cert while main cert is NOT yet ready.
        let key_auth = "probe-token.probe-thumb";
        let expected_digest = Sha256::digest(key_auth.as_bytes()).to_vec();
        let (_, chal_ck) = generate_tls_alpn01_cert("alpn.example.test", key_auth).unwrap();
        mgr.alpn_certs
            .write()
            .unwrap()
            .insert("alpn.example.test".to_string(), chal_ck);

        // Test-only verifier: rustls' signature check parses the peer cert
        // with webpki, which rejects the RFC 8737 critical acmeIdentifier
        // extension (UnsupportedCriticalExtension) even under NoVerify.
        // The real TLS-ALPN-01 validator is the CA, which expects that
        // critical extension; here we assert its digest separately below.
        #[derive(Debug)]
        struct AcmeProbeVerifier;
        impl rustls::client::danger::ServerCertVerifier for AcmeProbeVerifier {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
            {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let build_insecure_client = |alpns: Vec<Vec<u8>>| {
            let provider = Arc::new(ring_provider());
            let mut cc = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcmeProbeVerifier))
                .with_no_client_auth();
            cc.alpn_protocols = alpns;
            tokio_rustls::TlsConnector::from(Arc::new(cc))
        };

        // 1. Initial issuance: acme-tls/1 probe succeeds immediately (no wait_ready deadlock)
        //    and returns Ok(None) on the server side.
        {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let mgr_srv = mgr.clone();
            let srv = tokio::spawn(async move { accept_tls(server_io, &mgr_srv, vec![]).await });

            let conn = build_insecure_client(vec![ACME_TLS_ALPN.to_vec()]);
            let sni = ServerName::try_from("alpn.example.test".to_string()).unwrap();
            let tls_cli = conn.connect(sni, client_io).await.unwrap();
            assert_eq!(tls_cli.get_ref().1.alpn_protocol(), Some(ACME_TLS_ALPN));
            let peer_certs = tls_cli.get_ref().1.peer_certificates().unwrap();
            let info = parse_x509_cert_info(peer_certs[0].as_ref()).unwrap();
            assert_eq!(info.acme_identifier, Some(expected_digest.clone()));
            drop(tls_cli);

            assert!(srv.await.unwrap().unwrap().is_none());
        }

        // Now install a normal cert (simulating obtained cert / renewal state).
        let main =
            rcgen::generate_simple_self_signed(vec!["alpn.example.test".to_string()]).unwrap();
        let main_ck = build_certified_key(
            vec![CertificateDer::from(main.cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(main.key_pair.serialize_der())),
        )
        .unwrap();
        *mgr.current_cert.write().unwrap() = Some(main_ck);

        // 2. Normal client offering ["h2", "http/1.1"] with empty user_alpn must SUCCEED
        //    (regression test: must NOT fail with NoApplicationProtocol!).
        {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let mgr_srv = mgr.clone();
            let srv = tokio::spawn(async move {
                let mut tls = accept_tls(server_io, &mgr_srv, vec![])
                    .await
                    .unwrap()
                    .expect("normal client should return Some(TlsStream)");
                let mut buf = [0u8; 4];
                tls.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                tls.write_all(b"pong").await.unwrap();
                tls.flush().await.unwrap();
            });

            let conn = build_insecure_client(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
            let sni = ServerName::try_from("alpn.example.test".to_string()).unwrap();
            let mut tls_cli = conn.connect(sni, client_io).await.unwrap();
            assert_eq!(tls_cli.get_ref().1.alpn_protocol(), None);
            let peer_certs = tls_cli.get_ref().1.peer_certificates().unwrap();
            let info = parse_x509_cert_info(peer_certs[0].as_ref()).unwrap();
            assert!(info.acme_identifier.is_none());
            tls_cli.write_all(b"ping").await.unwrap();
            tls_cli.flush().await.unwrap();
            let mut reply = [0u8; 4];
            tls_cli.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            srv.await.unwrap();
        }

        // 3. Renewal: while main cert IS present, acme-tls/1 probe STILL gets the challenge cert!
        {
            let (client_io, server_io) = tokio::io::duplex(16384);
            let mgr_srv = mgr.clone();
            let srv = tokio::spawn(async move { accept_tls(server_io, &mgr_srv, vec![]).await });

            let conn = build_insecure_client(vec![ACME_TLS_ALPN.to_vec()]);
            let sni = ServerName::try_from("alpn.example.test".to_string()).unwrap();
            let tls_cli = conn.connect(sni, client_io).await.unwrap();
            assert_eq!(tls_cli.get_ref().1.alpn_protocol(), Some(ACME_TLS_ALPN));
            let peer_certs = tls_cli.get_ref().1.peer_certificates().unwrap();
            let info = parse_x509_cert_info(peer_certs[0].as_ref()).unwrap();
            assert_eq!(info.acme_identifier, Some(expected_digest));
            drop(tls_cli);

            assert!(srv.await.unwrap().unwrap().is_none());
        }
    }

    #[test]
    fn challenge_conn_limiter_caps_concurrency_and_recovers_on_drop() {
        let zero = ChallengeConnLimiter::new(0);
        assert!(zero.try_acquire().is_none());
        assert_eq!(zero.inflight(), 0);

        let limiter = ChallengeConnLimiter::new(MAX_CHALLENGE_CONCURRENT_CONNS);
        let mut permits = Vec::with_capacity(MAX_CHALLENGE_CONCURRENT_CONNS);
        for expected in 1..=MAX_CHALLENGE_CONCURRENT_CONNS {
            permits.push(limiter.try_acquire().expect("permit within cap"));
            assert_eq!(limiter.inflight(), expected);
        }
        assert!(limiter.try_acquire().is_none());
        assert_eq!(limiter.inflight(), MAX_CHALLENGE_CONCURRENT_CONNS);

        // Dropping one permit frees exactly one slot.
        permits.pop();
        assert_eq!(limiter.inflight(), MAX_CHALLENGE_CONCURRENT_CONNS - 1);
        let recovered = limiter.try_acquire().expect("permit after release");
        assert_eq!(limiter.inflight(), MAX_CHALLENGE_CONCURRENT_CONNS);
        assert!(limiter.try_acquire().is_none());

        drop(recovered);
        drop(permits);
        assert_eq!(limiter.inflight(), 0);
    }

    #[tokio::test]
    async fn challenge_listeners_reject_over_cap_and_recover_after_release() {
        // 1. HTTP-01 listener with cap = 1: saturating the limiter closes new
        //    connections immediately without spawning, and releasing recovers 200 OK.
        let tokens = Arc::new(RwLock::new(HashMap::new()));
        tokens
            .write()
            .unwrap()
            .insert("tok_cap".to_string(), "tok_cap.thumb_cap".to_string());
        let http_limiter = ChallengeConnLimiter::new(1);
        let (http_addr, http_handle) = start_http01_listener_with_limiter(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tokens,
            http_limiter.clone(),
        )
        .await
        .unwrap();

        let held_http = http_limiter.try_acquire().expect("saturate http-01 cap");
        assert_eq!(http_limiter.inflight(), 1);
        {
            let mut rejected = TcpStream::connect(http_addr).await.unwrap();
            let mut buf = [0u8; 64];
            let read_res = tokio::time::timeout(Duration::from_secs(2), rejected.read(&mut buf))
                .await
                .expect("over-cap http-01 conn should close promptly");
            match read_res {
                Ok(0) | Err(_) => {}
                Ok(n) => panic!("expected immediate close on over-cap http-01, got {n} bytes"),
            }
            assert_eq!(http_limiter.inflight(), 1);
        }

        drop(held_http);
        assert_eq!(http_limiter.inflight(), 0);

        let client = AcmeHttpClient::new().unwrap();
        let ok_resp = client
            .request(
                "GET",
                &format!(
                    "http://127.0.0.1:{}/.well-known/acme-challenge/tok_cap",
                    http_addr.port()
                ),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status, 200);
        assert_eq!(ok_resp.body, b"tok_cap.thumb_cap");

        for _ in 0..50 {
            if http_limiter.inflight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(http_limiter.inflight(), 0);
        http_handle.abort();
        assert_eq!(http_limiter.inflight(), 0);

        // 2. TLS-ALPN-01 listener with cap = 1: saturating the limiter closes new
        //    connections immediately; releasing allows a real acme-tls/1 handshake
        //    and returns inflight count to 0.
        let cfg = AcmeConfig::parse(&json!({
            "enabled": true,
            "acme": {
                "domain": ["cap-alpn.example.test"],
                "alternative_tls_port": 0
            }
        }))
        .unwrap()
        .unwrap();
        let mgr = AcmeManager::new(cfg);
        let key_auth = "cap-token.cap-thumb";
        let (_, chal_ck) = generate_tls_alpn01_cert("cap-alpn.example.test", key_auth).unwrap();
        mgr.alpn_certs
            .write()
            .unwrap()
            .insert("cap-alpn.example.test".to_string(), chal_ck);

        let tls_limiter = ChallengeConnLimiter::new(1);
        let (tls_addr, tls_handle) = start_tls_alpn01_listener_with_limiter(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mgr.resolver(),
            tls_limiter.clone(),
        )
        .await
        .unwrap();

        let held_tls = tls_limiter.try_acquire().expect("saturate tls-alpn-01 cap");
        assert_eq!(tls_limiter.inflight(), 1);
        {
            let mut rejected = TcpStream::connect(tls_addr).await.unwrap();
            let mut buf = [0u8; 64];
            let read_res = tokio::time::timeout(Duration::from_secs(2), rejected.read(&mut buf))
                .await
                .expect("over-cap tls-alpn-01 conn should close promptly");
            match read_res {
                Ok(0) | Err(_) => {}
                Ok(n) => {
                    panic!("expected immediate close on over-cap tls-alpn-01, got {n} bytes")
                }
            }
            assert_eq!(tls_limiter.inflight(), 1);
        }

        drop(held_tls);
        assert_eq!(tls_limiter.inflight(), 0);

        #[derive(Debug)]
        struct NoVerifyAlpn;
        impl rustls::client::danger::ServerCertVerifier for NoVerifyAlpn {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
            {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::ECDSA_NISTP256_SHA256]
            }
        }

        let provider = Arc::new(ring_provider());
        let mut cc = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyAlpn))
            .with_no_client_auth();
        cc.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cc));
        let tcp = TcpStream::connect(tls_addr).await.unwrap();
        let sni = ServerName::try_from("cap-alpn.example.test".to_string()).unwrap();
        let tls_cli = connector.connect(sni, tcp).await.unwrap();
        assert_eq!(tls_cli.get_ref().1.alpn_protocol(), Some(ACME_TLS_ALPN));
        drop(tls_cli);

        for _ in 0..50 {
            if tls_limiter.inflight() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(tls_limiter.inflight(), 0);
        tls_handle.abort();
        assert_eq!(tls_limiter.inflight(), 0);
    }

    #[tokio::test]
    async fn http01_accumulates_fragmented_request_line_and_rejects_oversized() {
        let tokens = Arc::new(RwLock::new(HashMap::new()));
        tokens
            .write()
            .unwrap()
            .insert("tok_split".to_string(), "tok_split.thumb_999".to_string());
        let (addr, handle) =
            start_http01_listener_on(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), tokens)
                .await
                .unwrap();

        // 1. Send request line in two delayed segments; server must accumulate until \r\n
        //    and respond 200 OK with the key authorization.
        {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(b"GET /.well-known/acme-").await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            stream
                .write_all(b"challenge/tok_split HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();

            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp))
                .await
                .expect("http-01 fragmented request response timed out")
                .unwrap();
            let resp_str = String::from_utf8(resp).unwrap();
            assert!(
                resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
                "expected 200 OK, got: {resp_str}"
            );
            assert!(
                resp_str.ends_with("\r\n\r\ntok_split.thumb_999"),
                "expected key authorization body, got: {resp_str}"
            );
        }

        // 2. Request line exceeding 8192 bytes without a newline must return 404.
        {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let mut oversized = b"GET /.well-known/acme-challenge/tok_split ".to_vec();
            oversized.resize(HTTP01_MAX_REQUEST_BYTES + 64, b'A');
            stream.write_all(&oversized).await.unwrap();
            stream.flush().await.unwrap();

            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp))
                .await
                .expect("http-01 oversized request response timed out")
                .unwrap();
            let resp_str = String::from_utf8(resp).unwrap();
            assert!(
                resp_str.starts_with("HTTP/1.1 404 Not Found\r\n"),
                "expected 404 Not Found for oversized line, got: {resp_str}"
            );
        }

        handle.abort();
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_refuses_symlinks_retries_collisions_and_cleans_up_on_error() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "singbox-acme-atomic-symlink-{}-{seq}",
            std::process::id()
        ));
        let dir = base.join("acme");
        std::fs::create_dir_all(&dir).unwrap();

        let victim = base.join("victim.txt");
        let victim_bytes = b"ORIGINAL_VICTIM_CONTENT_MUST_NOT_CHANGE";
        std::fs::write(&victim, victim_bytes).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();

        let key_path = dir.join("key.pem");
        let cert_path = dir.join("cert.pem");

        // 1. Pre-planted predictable tmp symlinks must never be followed or modified.
        let legacy_link = key_path.with_extension(format!("tmp.{}.0", std::process::id()));
        let fixed_link = dir.join("key.pem.tmp");
        symlink(&victim, &legacy_link).unwrap();
        symlink(&victim, &fixed_link).unwrap();

        let secret_key = b"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n";
        write_file_atomic(&key_path, secret_key, true).unwrap();
        assert_eq!(std::fs::read(&key_path).unwrap(), secret_key);
        assert_eq!(
            std::fs::symlink_metadata(&key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&victim).unwrap(), victim_bytes);
        assert!(std::fs::symlink_metadata(&legacy_link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(std::fs::symlink_metadata(&fixed_link)
            .unwrap()
            .file_type()
            .is_symlink());

        // Non-secret file keeps 0644 mode.
        let cert_bytes = b"-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n";
        write_file_atomic(&cert_path, cert_bytes, false).unwrap();
        assert_eq!(std::fs::read(&cert_path).unwrap(), cert_bytes);
        assert_eq!(
            std::fs::symlink_metadata(&cert_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        // 2. Direct candidate collision with both a live symlink and a dangling
        //    symlink: openat(O_CREAT | O_EXCL | O_NOFOLLOW) must refuse both and
        //    retry to a fresh name.
        use std::os::fd::AsRawFd;
        let colliding_live = dir.join("key.pem.tmp-collide-live");
        let colliding_dangling = dir.join("key.pem.tmp-collide-dangling");
        let dangling_target = base.join("never-created.txt");
        symlink(&victim, &colliding_live).unwrap();
        symlink(&dangling_target, &colliding_dangling).unwrap();

        let dir_fd = open_or_create_dir_0700_unix(&dir).unwrap();
        assert!(
            open_acme_tmp_file_at(dir_fd.as_raw_fd(), c"key.pem.tmp-collide-live", true).is_err()
        );
        assert!(
            open_acme_tmp_file_at(dir_fd.as_raw_fd(), c"key.pem.tmp-collide-dangling", true)
                .is_err()
        );
        assert_eq!(std::fs::read(&victim).unwrap(), victim_bytes);
        assert!(!dangling_target.exists());

        let mut suffixes = ["collide-live", "collide-dangling", "fresh-winner"].into_iter();
        let (created_name, created_file) = create_unique_acme_tmp_file_at_with(
            dir_fd.as_raw_fd(),
            std::ffi::OsStr::new("key.pem"),
            &key_path,
            true,
            || suffixes.next().unwrap().to_string(),
        )
        .unwrap();
        drop(created_file);
        assert_eq!(created_name.to_str().unwrap(), "key.pem.tmp-fresh-winner");
        let created_path = dir.join(created_name.to_str().unwrap());
        assert!(created_path.exists());
        assert_eq!(std::fs::read(&victim).unwrap(), victim_bytes);
        assert!(!dangling_target.exists());
        std::fs::remove_file(&created_path).unwrap();

        // Exhausting all retry attempts on repeated collisions returns an error.
        let err = create_unique_acme_tmp_file_at_with(
            dir_fd.as_raw_fd(),
            std::ffi::OsStr::new("key.pem"),
            &key_path,
            true,
            || "collide-live".to_string(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("after 32 attempts"),
            "unexpected error: {err}"
        );

        // 3. Failure cleanup: when renameat fails (target is an existing directory),
        //    the temp file must be removed automatically via unlinkat.
        let dir_target = dir.join("is-a-directory");
        std::fs::create_dir(&dir_target).unwrap();
        assert!(write_file_atomic(&dir_target, b"should-fail", true).is_err());
        let leftover = std::fs::read_dir(&dir).unwrap().any(|entry| {
            entry
                .ok()
                .and_then(|e| e.file_name().into_string().ok())
                .is_some_and(|n| n.starts_with("is-a-directory.tmp-"))
        });
        assert!(!leftover, "failed write_file_atomic must clean up tmp file");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_dir_0700_rejects_symlink_directories() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "singbox-acme-dir-symlink-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&base).unwrap();

        // 1. Symlink pointing to an existing directory (mode 0755) must be rejected
        //    without altering the target directory's permissions.
        let target_dir = base.join("real-target");
        std::fs::create_dir(&target_dir).unwrap();
        std::fs::set_permissions(&target_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dir_symlink = base.join("dir-link");
        symlink(&target_dir, &dir_symlink).unwrap();

        let err = ensure_dir_0700(&dir_symlink).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink rejection, got: {err}"
        );
        // Trailing-slash form must also be rejected instead of resolving the symlink.
        let with_slash = PathBuf::from(format!("{}/", dir_symlink.display()));
        assert!(ensure_dir_0700(&with_slash).is_err());
        // Target directory mode must remain untouched (still 0755).
        assert_eq!(
            std::fs::metadata(&target_dir).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // 2. Dangling symlink must be rejected without creating its target.
        let dangling_target = base.join("dangling-target");
        let dangling_link = base.join("dangling-link");
        symlink(&dangling_target, &dangling_link).unwrap();
        assert!(ensure_dir_0700(&dangling_link).is_err());
        assert!(!dangling_target.exists());

        // 3. write_file_atomic targeting a file under a symlink parent directory
        //    must fail cleanly without creating files inside the target directory.
        assert!(write_file_atomic(&dir_symlink.join("key.pem"), b"secret", true).is_err());
        assert!(!target_dir.join("key.pem").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_and_write_reject_symlink_ancestors_and_preserve_targets() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "singbox-acme-ancestor-symlink-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&base).unwrap();

        // 1. Live directory symlink as an ancestor (both non-existent and pre-existing
        //    descendants beneath the target): ensure_dir_0700 and write_file_atomic
        //    must fail without creating subdirs, writing files, or altering modes.
        let real_target = base.join("real-target");
        let existing_sub = real_target.join("existing-sub");
        std::fs::create_dir_all(&existing_sub).unwrap();
        std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&existing_sub, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ancestor_link = base.join("ancestor-link");
        symlink(&real_target, &ancestor_link).unwrap();

        let nested_new = ancestor_link.join("nested").join("leaf");
        let err = ensure_dir_0700(&nested_new).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink ancestor rejection, got: {err}"
        );
        assert!(!real_target.join("nested").exists());

        let err = write_file_atomic(&nested_new.join("key.pem"), b"secret", true).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink ancestor rejection on write, got: {err}"
        );
        assert!(!real_target.join("nested").exists());

        let via_existing_sub = ancestor_link.join("existing-sub");
        let err = ensure_dir_0700(&via_existing_sub).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink ancestor rejection on existing sub, got: {err}"
        );
        assert_eq!(
            std::fs::metadata(&existing_sub)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        let err =
            write_file_atomic(&via_existing_sub.join("key.pem"), b"secret", true).unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink ancestor rejection on write into existing sub, got: {err}"
        );
        assert!(!existing_sub.join("key.pem").exists());
        assert_eq!(
            std::fs::metadata(&real_target)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );

        // 2. Dangling symlink as an ancestor must be rejected without creating its target.
        let dangling_target = base.join("dangling-ancestor-target");
        let dangling_ancestor = base.join("dangling-ancestor");
        symlink(&dangling_target, &dangling_ancestor).unwrap();
        assert!(ensure_dir_0700(&dangling_ancestor.join("a").join("b")).is_err());
        assert!(write_file_atomic(
            &dangling_ancestor.join("a").join("b").join("cert.pem"),
            b"c",
            false
        )
        .is_err());
        assert!(!dangling_target.exists());

        // 3. Regular file as an ancestor must be rejected without modifying the file.
        let file_ancestor = base.join("file-ancestor");
        std::fs::write(&file_ancestor, b"untouched").unwrap();
        assert!(ensure_dir_0700(&file_ancestor.join("sub")).is_err());
        assert!(write_file_atomic(&file_ancestor.join("sub").join("key.pem"), b"x", true).is_err());
        assert_eq!(std::fs::read(&file_ancestor).unwrap(), b"untouched");

        // 4. `..` traversal through a symlink ancestor must still be rejected.
        let through_dotdot = ancestor_link.join("..").join("escaped-dir");
        assert!(ensure_dir_0700(&through_dotdot).is_err());
        assert!(write_file_atomic(&through_dotdot.join("key.pem"), b"x", true).is_err());
        assert!(!base.join("escaped-dir").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_nested_creation_and_boundary_paths() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "singbox-acme-nested-create-{}-{seq}",
            std::process::id()
        ));

        // 1. Nested newly-created directories + atomic writes (secret 0600, cert 0644).
        let leaf_dir = base
            .join("singbox-acme")
            .join("letsencrypt")
            .join("certs")
            .join("d1");
        let key_path = leaf_dir.join("key.pem");
        let cert_path = leaf_dir.join("cert.pem");

        write_file_atomic(&key_path, b"KEY-V1", true).unwrap();
        write_file_atomic(&cert_path, b"CERT-V1", false).unwrap();

        assert_eq!(
            std::fs::metadata(&leaf_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(std::fs::read(&key_path).unwrap(), b"KEY-V1");
        assert_eq!(
            std::fs::symlink_metadata(&key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&cert_path).unwrap(), b"CERT-V1");
        assert_eq!(
            std::fs::symlink_metadata(&cert_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        // Overwrite existing file atomically.
        write_file_atomic(&key_path, b"KEY-V2", true).unwrap();
        assert_eq!(std::fs::read(&key_path).unwrap(), b"KEY-V2");

        // 2. Boundary paths: empty, root, `.`, `..`, trailing slash.
        assert!(ensure_dir_0700(Path::new("")).is_err());
        assert!(ensure_dir_0700(Path::new("/")).is_err());
        assert!(write_file_atomic(Path::new(""), b"x", true).is_err());
        assert!(write_file_atomic(Path::new("/"), b"x", true).is_err());
        assert!(write_file_atomic(Path::new("."), b"x", true).is_err());
        assert!(write_file_atomic(Path::new(".."), b"x", true).is_err());
        assert!(write_file_atomic(
            &PathBuf::from(format!("{}/", leaf_dir.display())),
            b"x",
            true
        )
        .is_err());
        assert!(write_file_atomic(&leaf_dir.join("."), b"x", true).is_err());
        assert!(write_file_atomic(&leaf_dir.join(".."), b"x", true).is_err());

        // 3. Relative single filename: parent is empty -> resolves to cwd fd without
        //    altering cwd permissions, and dirfd-relative write succeeds.
        let cwd_before_mode = std::fs::metadata(".").unwrap().permissions().mode() & 0o777;
        let cwd_fd = open_parent_dir_for_atomic_write_unix(Path::new("single.pem")).unwrap();
        let mut st_fd: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(cwd_fd.as_raw_fd(), &mut st_fd) }, 0);
        let cwd_meta = std::fs::metadata(".").unwrap();
        assert_eq!(st_fd.st_dev, cwd_meta.dev());
        assert_eq!(st_fd.st_ino, cwd_meta.ino());
        assert_eq!(cwd_meta.permissions().mode() & 0o777, cwd_before_mode);

        let isolated_dir = base.join("isolated-single");
        let isolated_fd = open_or_create_dir_0700_unix(&isolated_dir).unwrap();
        write_file_atomic_in_dir_fd_unix(
            &isolated_fd,
            std::ffi::OsStr::new("single.pem"),
            Path::new("single.pem"),
            b"SINGLE-REL",
            true,
        )
        .unwrap();
        assert_eq!(
            std::fs::read(isolated_dir.join("single.pem")).unwrap(),
            b"SINGLE-REL"
        );

        // 4. Relative nested path (starts from AT_FDCWD) inside gitignored `target/`.
        if Path::new("target").is_dir() {
            let rel_root = PathBuf::from(format!(
                "target/singbox-acme-rel-{}-{seq}",
                std::process::id()
            ));
            let rel_file = rel_root.join("nested").join("account.json");
            let res = write_file_atomic(&rel_file, b"{}", true);
            let read_back = std::fs::read(&rel_file).ok();
            let dir_mode = std::fs::metadata(rel_root.join("nested"))
                .ok()
                .map(|m| m.permissions().mode() & 0o777);
            let _ = std::fs::remove_dir_all(&rel_root);
            res.unwrap();
            assert_eq!(read_back.as_deref(), Some(b"{}".as_slice()));
            assert_eq!(dir_mode, Some(0o700));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}

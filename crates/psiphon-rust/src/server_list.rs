/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire format, and state machine semantics are derived from
 * Psiphon Inc.'s `psiphon-tunnel-core` (commit 515c9365b86dda204e0759e870f2ba6690e043f4),
 * which is licensed under the GNU General Public License v3.0 or later.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Official Psiphon server list download, signature verification, parsing,
//! and filtering.
//!
//! Wire format (clean-room behaviour derived from upstream `authPackage.go` /
//! `remoteServerList.go`):
//!
//! * The downloaded file is a zlib-compressed JSON object:
//!   `{"data": "<string>", "signingPublicKeyDigest": "<base64>", "signature": "<base64>"}`.
//! * `signingPublicKeyDigest` is `sha256(public_key_b64)` over the ASCII bytes
//!   of the configured base64 SPKI public key string.
//! * `signature` is an RSA PKCS#1 v1.5 signature over `data`'s bytes with
//!   SHA-256 (standard DigestInfo prefix).
//! * `data` is newline-separated hex-encoded server entries, each in the
//!   [`ServerEntry::decode`] format. Bad lines are skipped and counted rather
//!   than failing the whole list (matching the upstream streaming decoder).
//!
//! Decompression is bounded. Upstream allows up to 1 GiB; this implementation
//! uses a more conservative 64 MiB cap to limit zip-bomb work.

use crate::config::Protocol;
use crate::server_entry::ServerEntry;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use flate2::read::ZlibDecoder;
use rsa::pkcs8::DecodePublicKey;
use rsa::PublicKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Default official server list URL (note the preserved double slash).
pub const DEFAULT_SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";

/// Default RSA signing public key (base64 DER SPKI, 4096-bit).
pub const DEFAULT_SIGNATURE_PUBLIC_KEY: &str = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=";

/// Conservative decompressed-package size limit (upstream uses 1 GiB).
pub const MAX_DECOMPRESSED_SIZE: usize = 64 * 1024 * 1024;

/// Conservative downloaded-response size limit.
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum size of a single HTTP header line / header block.
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Default download timeout.
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum number of `Range` resume requests for a truncated body.
const MAX_RESUME_ATTEMPTS: usize = 4;
/// Maximum number of full restarts when a server ignores `Range` with HTTP 200.
const MAX_RESTART_ATTEMPTS: usize = 1;
/// Maximum number of full retries for a truncated chunked body.
const MAX_CHUNKED_RETRY_ATTEMPTS: usize = 1;

/// Errors from server list download, verification, and parsing.
///
/// `Debug`/`Display` never include server entry fields or secrets.
#[derive(Debug, Error)]
pub enum ServerListError {
    #[error("invalid server list URL: {0}")]
    InvalidUrl(String),
    #[error("failed to download server list: {0}")]
    Io(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("proxy error: {0}")]
    Proxy(String),
    #[error("download timed out")]
    Timeout,
    #[error("HTTP response exceeds the {0} byte limit")]
    ResponseTooLarge(usize),
    #[error("zlib decompression failed: {0}")]
    Decompress(String),
    #[error("decompressed package exceeds the {0} byte limit")]
    DecompressedTooLarge(usize),
    #[error("invalid package JSON: {0}")]
    InvalidJson(String),
    #[error("invalid base64 in package field `{0}`: {1}")]
    InvalidBase64(&'static str, String),
    #[error("invalid signing public key: {0}")]
    InvalidPublicKey(String),
    #[error("signing public key digest mismatch")]
    PublicKeyDigestMismatch,
    #[error("signature verification failed")]
    InvalidSignature,
}

/// Result of verifying and parsing a server list package.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedServerList {
    /// Successfully decoded entries.
    pub entries: Vec<ServerEntry>,
    /// Number of non-empty lines that failed to decode and were skipped.
    pub skipped: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthenticatedDataPackage {
    data: String,
    #[serde(rename = "signingPublicKeyDigest")]
    signing_public_key_digest: String,
    signature: String,
}

/// Verify and parse a (compressed) authenticated server list package.
pub fn verify_and_parse(
    package_bytes: &[u8],
    public_key_b64: &str,
) -> Result<ParsedServerList, ServerListError> {
    let package_json = decompress_package(package_bytes)?;
    parse_package_json(&package_json, public_key_b64)
}

fn decompress_package(package_bytes: &[u8]) -> Result<Vec<u8>, ServerListError> {
    let decoder = ZlibDecoder::new(package_bytes);
    let mut out = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED_SIZE as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| ServerListError::Decompress(e.to_string()))?;
    if out.len() > MAX_DECOMPRESSED_SIZE {
        return Err(ServerListError::DecompressedTooLarge(MAX_DECOMPRESSED_SIZE));
    }
    Ok(out)
}

fn parse_package_json(
    package_json: &[u8],
    public_key_b64: &str,
) -> Result<ParsedServerList, ServerListError> {
    let package: RawAuthenticatedDataPackage = serde_json::from_slice(package_json)
        .map_err(|e| ServerListError::InvalidJson(e.to_string()))?;

    let digest_bytes = BASE64
        .decode(&package.signing_public_key_digest)
        .map_err(|e| ServerListError::InvalidBase64("signingPublicKeyDigest", e.to_string()))?;
    let signature_bytes = BASE64
        .decode(&package.signature)
        .map_err(|e| ServerListError::InvalidBase64("signature", e.to_string()))?;

    let public_key_der = BASE64
        .decode(public_key_b64)
        .map_err(|e| ServerListError::InvalidPublicKey(format!("base64: {e}")))?;
    let public_key = PublicKey::from_public_key_der(&public_key_der)
        .map_err(|e| ServerListError::InvalidPublicKey(e.to_string()))?;

    let expected_digest = Sha256::digest(public_key_b64.as_bytes());
    if digest_bytes.as_slice() != expected_digest.as_slice() {
        return Err(ServerListError::PublicKeyDigestMismatch);
    }

    public_key
        .pkcs1v15_verify::<Sha256>(package.data.as_bytes(), &signature_bytes)
        .map_err(|_| ServerListError::InvalidSignature)?;

    Ok(parse_entries(&package.data))
}

fn parse_entries(data: &str) -> ParsedServerList {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    for line in data.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // Each line uses the same format as `ServerEntry::decode_list`, but a
        // bad line is skipped/counted instead of failing the whole list.
        match ServerEntry::decode(line) {
            Ok(entry) => entries.push(entry),
            Err(_) => skipped += 1,
        }
    }
    ParsedServerList { entries, skipped }
}

/// Filter entries by optional region (case-insensitive exact match) and
/// protocol capability support.
pub fn filter_entries<'a>(
    entries: &'a [ServerEntry],
    egress_region: Option<&str>,
    protocol: Protocol,
) -> Vec<&'a ServerEntry> {
    entries
        .iter()
        .filter(|entry| {
            let region_matches = match egress_region {
                None => true,
                Some(wanted) => entry
                    .region
                    .as_deref()
                    .map(|region| region.eq_ignore_ascii_case(wanted))
                    .unwrap_or(false),
            };
            region_matches && entry.supports_protocol(protocol)
        })
        .collect()
}

/// Optional helper listing regions present in a parsed list (region label ->
/// entry count). Useful for diagnostics without exposing entry secrets.
pub fn region_counts(entries: &[ServerEntry]) -> std::collections::BTreeMap<String, usize> {
    let mut counts = std::collections::BTreeMap::new();
    for entry in entries {
        let region = entry.region.clone().unwrap_or_else(|| "unknown".to_string());
        *counts.entry(region).or_insert(0) += 1;
    }
    counts
}

/// Download the official server list and verify/parse it.
pub async fn download_server_list(
    url: &str,
    public_key_b64: &str,
    timeout: Duration,
) -> Result<ParsedServerList, ServerListError> {
    let bytes = fetch_server_list_bytes(url, timeout).await?;
    verify_and_parse(&bytes, public_key_b64)
}

/// Convenience wrapper using [`DEFAULT_SERVER_LIST_URL`],
/// [`DEFAULT_SIGNATURE_PUBLIC_KEY`], and [`DEFAULT_DOWNLOAD_TIMEOUT`].
pub async fn download_default_server_list() -> Result<ParsedServerList, ServerListError> {
    download_server_list(
        DEFAULT_SERVER_LIST_URL,
        DEFAULT_SIGNATURE_PUBLIC_KEY,
        DEFAULT_DOWNLOAD_TIMEOUT,
    )
    .await
}

/// Parsed `http://[user[:pass]@]host[:port]` proxy URL.
///
/// Credentials are kept private and always redacted from `Debug` output and
/// error messages.
#[derive(Clone)]
struct ProxyConfig {
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "auth",
                &if self.username.is_some() {
                    "<redacted>"
                } else {
                    "<none>"
                },
            )
            .finish()
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(input: &str) -> Result<String, ServerListError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ServerListError::Proxy(
                    "invalid percent-encoding in proxy credentials".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                ServerListError::Proxy("invalid percent-encoding in proxy credentials".into())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                ServerListError::Proxy("invalid percent-encoding in proxy credentials".into())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| ServerListError::Proxy("proxy credentials are not valid UTF-8".into()))
}

fn parse_proxy_url(raw: &str) -> Result<ProxyConfig, ServerListError> {
    let raw = raw.trim();
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| ServerListError::Proxy("proxy URL is missing a scheme".into()))?;
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(ServerListError::Proxy(
            "unsupported proxy URL scheme (only http:// is supported)".into(),
        ));
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return Err(ServerListError::Proxy("proxy URL is missing a host".into()));
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    if hostport.is_empty() {
        return Err(ServerListError::Proxy("proxy URL is missing a host".into()));
    }

    let (host, port_str) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| ServerListError::Proxy("unterminated IPv6 proxy host".into()))?;
        let host = &after_bracket[..end];
        let remainder = &after_bracket[end + 1..];
        let port = if remainder.is_empty() {
            None
        } else if let Some(p) = remainder.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ServerListError::Proxy(
                "malformed IPv6 proxy authority".into(),
            ));
        };
        (host, port)
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        if host.contains(':') {
            return Err(ServerListError::Proxy(
                "malformed proxy authority".into(),
            ));
        }
        (host, Some(port))
    } else {
        (hostport, None)
    };
    if host.is_empty() {
        return Err(ServerListError::Proxy("proxy URL is missing a host".into()));
    }
    let port = match port_str {
        Some(p) if !p.is_empty() => p
            .parse::<u16>()
            .map_err(|_| ServerListError::Proxy("invalid proxy port".into()))?,
        Some(_) => return Err(ServerListError::Proxy("empty proxy port".into())),
        None => 80,
    };
    if port == 0 {
        return Err(ServerListError::Proxy("proxy port 0 is not valid".into()));
    }

    let (username, password) = if let Some(userinfo) = userinfo {
        let (user, pass) = match userinfo.split_once(':') {
            Some((user, pass)) => (user, Some(pass)),
            None => (userinfo, None),
        };
        let user = percent_decode(user)?;
        let pass = pass.map(percent_decode).transpose()?;
        (Some(user), pass)
    } else {
        (None, None)
    };

    Ok(ProxyConfig {
        host: host.to_string(),
        port,
        username,
        password,
    })
}

/// Select the proxy URL for a target scheme. For HTTPS targets, `https_proxy`
/// is preferred; `http_proxy` is accepted as a fallback when `https_proxy` is
/// unset/empty (matching the common single-proxy environment setup).
fn select_proxy_url<'a>(
    target_scheme: &str,
    https_proxy: Option<&'a str>,
    http_proxy: Option<&'a str>,
) -> Option<&'a str> {
    fn nonempty(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    match target_scheme {
        "https" => nonempty(https_proxy).or_else(|| nonempty(http_proxy)),
        "http" => nonempty(http_proxy),
        _ => None,
    }
}

fn no_proxy_matches(host: &str, no_proxy: Option<&str>) -> bool {
    let Some(list) = no_proxy else {
        return false;
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    for raw_entry in list.split(|c: char| c == ',' || c.is_whitespace()) {
        let mut entry = raw_entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if entry.starts_with('[') {
            if let Some(end) = entry.find(']') {
                entry = entry[1..end].to_string();
            }
        } else if entry.matches(':').count() == 1 {
            if let Some((host_part, _)) = entry.rsplit_once(':') {
                entry = host_part.to_string();
            }
        }
        let entry = entry.strip_prefix("*.").unwrap_or(&entry);
        let entry = entry.trim_start_matches('.');
        if entry.is_empty() {
            continue;
        }
        if host == entry || host.ends_with(&format!(".{entry}")) {
            return true;
        }
    }
    false
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn proxy_config_for_host(host: &str) -> Result<Option<ProxyConfig>, ServerListError> {
    let no_proxy = env_nonempty("no_proxy").or_else(|| env_nonempty("NO_PROXY"));
    if no_proxy_matches(host, no_proxy.as_deref()) {
        return Ok(None);
    }
    let https_proxy = env_nonempty("https_proxy").or_else(|| env_nonempty("HTTPS_PROXY"));
    let http_proxy = env_nonempty("http_proxy").or_else(|| env_nonempty("HTTP_PROXY"));
    match select_proxy_url("https", https_proxy.as_deref(), http_proxy.as_deref()) {
        Some(raw) => parse_proxy_url(raw).map(Some),
        None => Ok(None),
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn build_connect_request(proxy: &ProxyConfig, target_host: &str, target_port: u16) -> Vec<u8> {
    let authority = format_host_port(target_host, target_port);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(username) = &proxy.username {
        let password = proxy.password.as_deref().unwrap_or("");
        let mut credentials = Vec::with_capacity(username.len() + 1 + password.len());
        credentials.extend_from_slice(username.as_bytes());
        credentials.push(b':');
        credentials.extend_from_slice(password.as_bytes());
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&BASE64.encode(&credentials));
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    request.into_bytes()
}

async fn proxy_connect<S>(
    stream: &mut S,
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), ServerListError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let request = build_connect_request(proxy, target_host, target_port);
    stream
        .write_all(&request)
        .await
        .map_err(|e| ServerListError::Proxy(format!("failed to write CONNECT request: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| ServerListError::Proxy(format!("failed to flush CONNECT request: {e}")))?;

    // Read byte-by-byte so we never consume TLS bytes that follow the proxy's
    // response headers.
    let mut response = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| ServerListError::Proxy(format!("failed to read CONNECT response: {e}")))?;
        if n == 0 {
            return Err(ServerListError::Proxy(
                "proxy closed connection during CONNECT".into(),
            ));
        }
        response.push(byte[0]);
        if response.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ServerListError::Proxy(
                "CONNECT response headers too large".into(),
            ));
        }
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let text = std::str::from_utf8(&response)
        .map_err(|_| ServerListError::Proxy("invalid CONNECT response".into()))?;
    let status_line = text.lines().next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| ServerListError::Proxy("missing CONNECT status line".into()))?;
    if !version.starts_with("HTTP/") {
        return Err(ServerListError::Proxy(
            "malformed CONNECT status line".into(),
        ));
    }
    let status_code = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| ServerListError::Proxy("malformed CONNECT status code".into()))?;
    if status_code != 200 {
        return Err(ServerListError::Proxy(format!(
            "proxy CONNECT rejected with HTTP status {status_code}"
        )));
    }
    Ok(())
}

async fn connect_tcp_with_proxy(
    target_host: &str,
    target_port: u16,
    proxy: Option<&ProxyConfig>,
) -> Result<TcpStream, ServerListError> {
    match proxy {
        Some(proxy) => {
            let mut tcp = TcpStream::connect((proxy.host.as_str(), proxy.port))
                .await
                .map_err(|e| {
                    ServerListError::Proxy(format!("failed to connect to proxy: {e}"))
                })?;
            let _ = tcp.set_nodelay(true);
            proxy_connect(&mut tcp, proxy, target_host, target_port).await?;
            Ok(tcp)
        }
        None => {
            let tcp = TcpStream::connect((target_host, target_port))
                .await
                .map_err(|e| ServerListError::Io(e.to_string()))?;
            let _ = tcp.set_nodelay(true);
            Ok(tcp)
        }
    }
}

/// Fetch the raw server list package bytes over HTTPS/HTTP/1.1.
pub async fn fetch_server_list_bytes(
    url: &str,
    timeout: Duration,
) -> Result<Vec<u8>, ServerListError> {
    let parsed = parse_https_url(url)?;
    match tokio::time::timeout(timeout, fetch_https(&parsed)).await {
        Ok(result) => result,
        Err(_) => Err(ServerListError::Timeout),
    }
}

#[derive(Debug)]
struct HttpsUrl {
    host: String,
    port: u16,
    host_header: String,
    path: String,
}

fn parse_https_url(url: &str) -> Result<HttpsUrl, ServerListError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| ServerListError::InvalidUrl("only https:// URLs are supported".into()))?;
    if rest.is_empty() {
        return Err(ServerListError::InvalidUrl("missing host".into()));
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(ServerListError::InvalidUrl("missing host".into()));
    }
    if authority.contains('@') || authority.contains('?') || authority.contains('#') {
        return Err(ServerListError::InvalidUrl(
            "userinfo/query/fragment in authority is not supported".into(),
        ));
    }

    let (host, port_str) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| ServerListError::InvalidUrl("unterminated IPv6 host".into()))?;
        let host = &after_bracket[..end];
        let remainder = &after_bracket[end + 1..];
        let port = if remainder.is_empty() {
            None
        } else if let Some(p) = remainder.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ServerListError::InvalidUrl("malformed IPv6 authority".into()));
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, Some(port))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err(ServerListError::InvalidUrl("empty host".into()));
    }
    let port = match port_str {
        Some(p) if !p.is_empty() => p
            .parse::<u16>()
            .map_err(|_| ServerListError::InvalidUrl("invalid port".into()))?,
        Some(_) => return Err(ServerListError::InvalidUrl("empty port".into())),
        None => 443,
    };
    if port == 0 {
        return Err(ServerListError::InvalidUrl("port 0 is not valid".into()));
    }

    Ok(HttpsUrl {
        host: host.to_string(),
        port,
        host_header: authority.to_string(),
        path: path.to_string(),
    })
}

async fn open_https_transport(
    url: &HttpsUrl,
    proxy: Option<&ProxyConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ServerListError> {
    let tcp = connect_tcp_with_proxy(&url.host, url.port, proxy).await?;

    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)] // ring is the crypto backend available in this crate
    let config = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| ServerListError::Tls(e.to_string()))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(url.host.clone())
        .map_err(|e| ServerListError::InvalidUrl(format!("invalid host name: {e}")))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ServerListError::Tls(e.to_string()))
}

fn build_get_request(url: &HttpsUrl, range_start: Option<usize>) -> String {
    let range_header = range_start
        .map(|start| format!("Range: bytes={start}-\r\n"))
        .unwrap_or_default();
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: psiphon-rust\r\nAccept: */*\r\nAccept-Encoding: identity\r\n{}Connection: close\r\n\r\n",
        url.path, url.host_header, range_header
    )
}

fn parse_content_range(value: &str) -> Result<(usize, Option<usize>), ServerListError> {
    let mut parts = value.split_whitespace();
    let unit = parts
        .next()
        .ok_or_else(|| ServerListError::Http("empty Content-Range".into()))?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return Err(ServerListError::Http(format!(
            "unsupported Content-Range unit `{unit}`"
        )));
    }
    let spec = parts
        .next()
        .ok_or_else(|| ServerListError::Http("malformed Content-Range".into()))?;
    if parts.next().is_some() {
        return Err(ServerListError::Http("malformed Content-Range".into()));
    }
    let (range, total_part) = spec
        .split_once('/')
        .ok_or_else(|| ServerListError::Http("malformed Content-Range".into()))?;
    let (start_part, end_part) = range
        .split_once('-')
        .ok_or_else(|| ServerListError::Http("malformed Content-Range".into()))?;
    let start = start_part
        .parse::<usize>()
        .map_err(|_| ServerListError::Http("invalid Content-Range start".into()))?;
    let end = end_part
        .parse::<usize>()
        .map_err(|_| ServerListError::Http("invalid Content-Range end".into()))?;
    if end < start {
        return Err(ServerListError::Http("invalid Content-Range bounds".into()));
    }
    let total = if total_part == "*" {
        None
    } else {
        let total = total_part
            .parse::<usize>()
            .map_err(|_| ServerListError::Http("invalid Content-Range total".into()))?;
        if total <= end {
            return Err(ServerListError::Http(
                "Content-Range total is not greater than end".into(),
            ));
        }
        Some(total)
    };
    Ok((start, total))
}

async fn fetch_https(url: &HttpsUrl) -> Result<Vec<u8>, ServerListError> {
    let proxy = proxy_config_for_host(&url.host)?;
    download_with_resume(url, || open_https_transport(url, proxy.as_ref())).await
}

async fn download_with_resume<F, Fut, S>(
    url: &HttpsUrl,
    open_transport: F,
) -> Result<Vec<u8>, ServerListError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<S, ServerListError>>,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    download_with_resume_bounded(url, open_transport, MAX_RESPONSE_BYTES).await
}

async fn download_with_resume_bounded<F, Fut, S>(
    url: &HttpsUrl,
    mut open_transport: F,
    max_response_bytes: usize,
) -> Result<Vec<u8>, ServerListError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<S, ServerListError>>,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut filled: Vec<u8> = Vec::new();
    let mut resume_attempts = 0usize;
    let mut restart_attempts = 0usize;
    let mut chunked_retry_attempts = 0usize;

    loop {
        let range_start = if filled.is_empty() {
            None
        } else {
            Some(filled.len())
        };
        let mut stream = open_transport().await?;
        let request = build_get_request(url, range_start);
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| ServerListError::Io(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| ServerListError::Io(e.to_string()))?;

        let mut reader = BufReader::new(stream);
        let response =
            read_http_response_framed(&mut reader, max_response_bytes, filled.len()).await?;
        let status_code = response.status_code;
        let content_length = response.content_length;
        let content_range = response.content_range.clone();

        let offset;
        let expected_total;
        match status_code {
            206 => {
                let expected_start = range_start.ok_or_else(|| {
                    ServerListError::Http(
                        "received HTTP 206 for a request without Range".into(),
                    )
                })?;
                let content_range = content_range.as_deref().ok_or_else(|| {
                    ServerListError::Http("HTTP 206 response is missing Content-Range".into())
                })?;
                let (start, total) = parse_content_range(content_range)?;
                if start != expected_start {
                    let total_text = total
                        .map(|total| total.to_string())
                        .unwrap_or_else(|| "unknown".into());
                    return Err(ServerListError::Http(format!(
                        "Content-Range start {start} does not match expected offset {expected_start}: filled={} total={total_text}",
                        filled.len()
                    )));
                }
                offset = expected_start;
                expected_total = match total {
                    Some(t) => {
                        if t > max_response_bytes {
                            return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                        }
                        Some(t)
                    }
                    None => match content_length {
                        Some(len) => {
                            let sum = offset
                                .checked_add(len)
                                .ok_or(ServerListError::ResponseTooLarge(max_response_bytes))?;
                            if sum > max_response_bytes {
                                return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                            }
                            Some(sum)
                        }
                        None => None,
                    },
                };
            }
            200 => {
                if let Some(len) = content_length {
                    if len > max_response_bytes {
                        return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                    }
                }
                if range_start.is_some() {
                    if restart_attempts >= MAX_RESTART_ATTEMPTS {
                        let total_text = content_length
                            .map(|len| filled.len().saturating_add(len).to_string())
                            .unwrap_or_else(|| "unknown".into());
                        return Err(ServerListError::Http(format!(
                            "server returned HTTP 200 instead of 206 after resume: filled={} total={total_text}",
                            filled.len()
                        )));
                    }
                    restart_attempts += 1;
                    filled.clear();
                }
                offset = 0;
                expected_total = content_length;
            }
            status => {
                return Err(ServerListError::Http(format!(
                    "unexpected HTTP status {status}"
                )));
            }
        }

        match response.body {
            HttpBodyRead::Complete(body) => {
                if status_code == 206 {
                    let new_len = filled
                        .len()
                        .checked_add(body.len())
                        .ok_or(ServerListError::ResponseTooLarge(max_response_bytes))?;
                    if new_len > max_response_bytes {
                        return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                    }
                    filled.extend_from_slice(&body);
                } else {
                    if body.len() > max_response_bytes {
                        return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                    }
                    filled = body;
                }
                if let Some(total) = expected_total {
                    if filled.len() < total {
                        if resume_attempts < MAX_RESUME_ATTEMPTS {
                            resume_attempts += 1;
                            continue;
                        }
                        return Err(ServerListError::Io(format!(
                            "server list incomplete: filled={} total={total}",
                            filled.len()
                        )));
                    }
                    if filled.len() > total {
                        return Err(ServerListError::Http(format!(
                            "server list exceeds declared total: filled={} total={total}",
                            filled.len()
                        )));
                    }
                }
                return Ok(filled);
            }
            HttpBodyRead::TruncatedContentLength {
                partial,
                total: response_total,
            } => {
                let total = match expected_total {
                    Some(t) => Some(t),
                    None => {
                        let sum = offset
                            .checked_add(response_total)
                            .ok_or(ServerListError::ResponseTooLarge(max_response_bytes))?;
                        if sum > max_response_bytes {
                            return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                        }
                        Some(sum)
                    }
                };
                if status_code == 206 {
                    let new_len = filled
                        .len()
                        .checked_add(partial.len())
                        .ok_or(ServerListError::ResponseTooLarge(max_response_bytes))?;
                    if new_len > max_response_bytes {
                        return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                    }
                    filled.extend_from_slice(&partial);
                } else {
                    if partial.len() > max_response_bytes {
                        return Err(ServerListError::ResponseTooLarge(max_response_bytes));
                    }
                    filled = partial;
                }
                let total_text = total
                    .map(|total| total.to_string())
                    .unwrap_or_else(|| "unknown".into());
                if filled.is_empty() {
                    return Err(ServerListError::Io(format!(
                        "unexpected EOF: filled=0 total={total_text} body bytes"
                    )));
                }
                if resume_attempts < MAX_RESUME_ATTEMPTS {
                    resume_attempts += 1;
                    continue;
                }
                return Err(ServerListError::Io(format!(
                    "unexpected EOF: filled={} total={total_text} body bytes (resume attempts exhausted)",
                    filled.len()
                )));
            }
            HttpBodyRead::TruncatedChunked { partial } => {
                if chunked_retry_attempts < MAX_CHUNKED_RETRY_ATTEMPTS {
                    chunked_retry_attempts += 1;
                    filled.clear();
                    continue;
                }
                return Err(ServerListError::Io(format!(
                    "unexpected EOF in chunked body: filled={} total=unknown",
                    partial.len()
                )));
            }
        }
    }
}

async fn read_http_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<String, ServerListError> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| ServerListError::Io(e.to_string()))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Err(ServerListError::Http("unexpected EOF".into()));
            }
            break;
        }
        let (chunk_len, consume_len, found_newline) =
            match available.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos + 1, pos + 1, true),
                None => (available.len(), available.len(), false),
            };
        buf.extend_from_slice(&available[..chunk_len]);
        reader.consume(consume_len);
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ServerListError::Http("HTTP line too long".into()));
        }
        if found_newline {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf)
        .trim_end_matches(|c| c == '\r' || c == '\n')
        .to_string())
}

struct ParsedHttpResponse {
    status_code: u16,
    content_length: Option<usize>,
    content_range: Option<String>,
    body: HttpBodyRead,
}

enum HttpBodyRead {
    Complete(Vec<u8>),
    TruncatedContentLength { partial: Vec<u8>, total: usize },
    TruncatedChunked { partial: Vec<u8> },
}

async fn read_http_line_optional<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, ServerListError> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf().await {
            Ok(available) => available,
            Err(err) if is_tls_unexpected_eof(&err) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Err(err) => return Err(ServerListError::Io(err.to_string())),
        };
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (chunk_len, consume_len, found_newline) =
            match available.iter().position(|&b| b == b'\n') {
                Some(pos) => (pos + 1, pos + 1, true),
                None => (available.len(), available.len(), false),
            };
        buf.extend_from_slice(&available[..chunk_len]);
        reader.consume(consume_len);
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ServerListError::Http("HTTP line too long".into()));
        }
        if found_newline {
            break;
        }
    }
    Ok(Some(
        String::from_utf8_lossy(&buf)
            .trim_end_matches(|c| c == '\r' || c == '\n')
            .to_string(),
    ))
}

async fn read_http_response_framed<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_total_bytes: usize,
    existing_filled: usize,
) -> Result<ParsedHttpResponse, ServerListError> {
    let status_line = read_http_line(reader).await?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| ServerListError::Http("missing HTTP status line".into()))?;
    if !version.starts_with("HTTP/") {
        return Err(ServerListError::Http("malformed HTTP status line".into()));
    }
    let status_code = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| ServerListError::Http("malformed HTTP status code".into()))?;

    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut chunked = false;
    let mut content_range: Option<String> = None;
    let mut header_bytes = status_line.len();
    loop {
        let line = read_http_line(reader).await?;
        header_bytes += line.len() + 2;
        if header_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(ServerListError::Http("HTTP headers too large".into()));
        }
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name.as_str() {
                "content-length" => {
                    let parsed = value.parse::<usize>().map_err(|_| {
                        ServerListError::Http("invalid Content-Length".into())
                    })?;
                    if let Some(prev) = content_length {
                        if prev != parsed {
                            return Err(ServerListError::Http(
                                "conflicting Content-Length headers".into(),
                            ));
                        }
                    }
                    content_length = Some(parsed);
                }
                "transfer-encoding" => {
                    has_transfer_encoding = true;
                    chunked = chunked
                        || value
                            .split(',')
                            .any(|token| token.trim().eq_ignore_ascii_case("chunked"));
                }
                "content-range" => {
                    content_range = Some(value.to_string());
                }
                _ => {}
            }
        }
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err(ServerListError::Http(
            "HTTP response contains both Transfer-Encoding and Content-Length".into(),
        ));
    }

    let remaining_budget = if status_code == 206 {
        max_total_bytes.saturating_sub(existing_filled)
    } else {
        max_total_bytes
    };

    let body = if chunked {
        read_chunked_body_partial(reader, remaining_budget, max_total_bytes).await?
    } else if let Some(length) = content_length {
        if length > remaining_budget {
            return Err(ServerListError::ResponseTooLarge(max_total_bytes));
        }
        // Read incrementally rather than upfront-allocating up to 64 MiB so a
        // truncated response cannot pin a large allocation. We stop at exactly
        // Content-Length bytes so a peer that closes without TLS close_notify
        // after completing the body is still accepted.
        let mut body = Vec::with_capacity(length.min(64 * 1024));
        let mut tmp = [0u8; 16 * 1024];
        let mut truncated = false;
        while body.len() < length {
            let want = (length - body.len()).min(tmp.len());
            match reader.read(&mut tmp[..want]).await {
                Ok(0) => {
                    truncated = true;
                    break;
                }
                Ok(n) => body.extend_from_slice(&tmp[..n]),
                Err(err) if is_tls_unexpected_eof(&err) => {
                    truncated = true;
                    break;
                }
                Err(err) => return Err(ServerListError::Io(err.to_string())),
            }
        }
        if truncated {
            body.shrink_to_fit();
            HttpBodyRead::TruncatedContentLength {
                partial: body,
                total: length,
            }
        } else {
            HttpBodyRead::Complete(body)
        }
    } else {
        // Close-delimited body: there is no length framing, so EOF is the only
        // terminator. A missing TLS close_notify (`UnexpectedEof`) is still a
        // normal end-of-body here; other errors are real failures.
        let mut body = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let new_len = body
                        .len()
                        .checked_add(n)
                        .ok_or(ServerListError::ResponseTooLarge(max_total_bytes))?;
                    if new_len > remaining_budget {
                        return Err(ServerListError::ResponseTooLarge(max_total_bytes));
                    }
                    body.extend_from_slice(&buf[..n]);
                }
                Err(err) if is_tls_unexpected_eof(&err) => break,
                Err(err) => return Err(ServerListError::Io(err.to_string())),
            }
        }
        HttpBodyRead::Complete(body)
    };

    Ok(ParsedHttpResponse {
        status_code,
        content_length,
        content_range,
        body,
    })
}

#[cfg(test)]
async fn read_http_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, ServerListError> {
    let response = read_http_response_framed(reader, MAX_RESPONSE_BYTES, 0).await?;
    if response.status_code != 200 {
        return Err(ServerListError::Http(format!(
            "unexpected HTTP status {}",
            response.status_code
        )));
    }
    match response.body {
        HttpBodyRead::Complete(body) => Ok(body),
        HttpBodyRead::TruncatedContentLength { partial, total } => {
            Err(ServerListError::Io(format!(
                "unexpected EOF: filled={} total={} body bytes",
                partial.len(),
                total
            )))
        }
        HttpBodyRead::TruncatedChunked { partial } => Err(ServerListError::Io(format!(
            "unexpected EOF in chunked body: filled={} total=unknown",
            partial.len()
        ))),
    }
}

/// `tokio-rustls` reports a peer that closes without sending a TLS
/// `close_notify` as `UnexpectedEof` ("peer closed connection without sending
/// TLS close_notify"). That is a clean transport close for our one-shot HTTP
/// downloads once the response framing says the body is complete.
fn is_tls_unexpected_eof(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::UnexpectedEof
        || err.to_string().contains("TLS close_notify")
}

async fn read_chunked_body_partial<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    remaining_budget: usize,
    max_total_bytes: usize,
) -> Result<HttpBodyRead, ServerListError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    loop {
        let size_line = match read_http_line_optional(reader).await? {
            Some(line) => line,
            None => {
                out.shrink_to_fit();
                return Ok(HttpBodyRead::TruncatedChunked { partial: out });
            }
        };
        let size_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_part, 16)
            .map_err(|_| ServerListError::Http("invalid chunk size".into()))?;
        if size == 0 {
            // Stop at the terminating zero-length chunk. Trailers (if any)
            // belong to the same connection, but we never reuse it; not
            // reading past this point avoids a spurious TLS close_notify EOF
            // when the peer closes immediately after the terminator.
            return Ok(HttpBodyRead::Complete(out));
        }
        let new_len = out
            .len()
            .checked_add(size)
            .ok_or(ServerListError::ResponseTooLarge(max_total_bytes))?;
        if new_len > remaining_budget {
            return Err(ServerListError::ResponseTooLarge(max_total_bytes));
        }
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(tmp.len());
            match reader.read(&mut tmp[..want]).await {
                Ok(0) => {
                    out.shrink_to_fit();
                    return Ok(HttpBodyRead::TruncatedChunked { partial: out });
                }
                Ok(n) => {
                    out.extend_from_slice(&tmp[..n]);
                    remaining -= n;
                }
                Err(err) if is_tls_unexpected_eof(&err) => {
                    out.shrink_to_fit();
                    return Ok(HttpBodyRead::TruncatedChunked { partial: out });
                }
                Err(err) => return Err(ServerListError::Io(err.to_string())),
            }
        }
        let mut terminator = [0u8; 2];
        let mut filled = 0usize;
        while filled < 2 {
            match reader.read(&mut terminator[filled..]).await {
                Ok(0) => {
                    out.shrink_to_fit();
                    return Ok(HttpBodyRead::TruncatedChunked { partial: out });
                }
                Ok(n) => filled += n,
                Err(err) if is_tls_unexpected_eof(&err) => {
                    out.shrink_to_fit();
                    return Ok(HttpBodyRead::TruncatedChunked { partial: out });
                }
                Err(err) => return Err(ServerListError::Io(err.to_string())),
            }
        }
        if &terminator != b"\r\n" {
            return Err(ServerListError::Http("malformed chunk terminator".into()));
        }
    }
}

/// Build an unsigned JSON package body (used by tests and tooling).
#[allow(dead_code)]
fn encode_entry_line(entry_json: &str) -> String {
    let text = format!("0 0 0 0 {entry_json}");
    hex::encode(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigError;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::PrivateKey;
    use serde_json::json;
    use std::io::Write;
    use std::sync::OnceLock;

    struct TestKey {
        private: PrivateKey,
        public_b64: String,
    }

    fn test_key() -> &'static TestKey {
        static KEY: OnceLock<TestKey> = OnceLock::new();
        KEY.get_or_init(|| {
            let mut rng = rand::rng();
            let private = PrivateKey::new(&mut rng, 2048).unwrap();
            let public_der = private
                .to_public_key()
                .to_public_key_der()
                .unwrap();
            let public_b64 = BASE64.encode(public_der.as_bytes());
            TestKey {
                private,
                public_b64,
            }
        })
    }

    fn build_package_with(
        signed_data: &str,
        embedded_data: &str,
        digest_public_key: &str,
        key: &TestKey,
    ) -> Vec<u8> {
        let signature = key
            .private
            .pkcs1v15_sign::<Sha256>(signed_data.as_bytes())
            .unwrap();
        let digest = Sha256::digest(digest_public_key.as_bytes());
        let package = json!({
            "data": embedded_data,
            "signingPublicKeyDigest": BASE64.encode(digest.as_slice()),
            "signature": BASE64.encode(&signature),
        });
        let json_bytes = serde_json::to_vec(&package).unwrap();
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&json_bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn build_package(data: &str, key: &TestKey) -> Vec<u8> {
        build_package_with(data, data, &key.public_b64, key)
    }

    fn sample_entry_line(ip: &str, region: &str, capabilities: &[&str]) -> String {
        let entry_json = json!({
            "ipAddress": ip,
            "sshObfuscatedPort": 9999,
            "region": region,
            "capabilities": capabilities,
        })
        .to_string();
        encode_entry_line(&entry_json)
    }

    #[test]
    fn verifies_and_parses_valid_package_and_skips_bad_lines() {
        let key = test_key();
        let line1 = sample_entry_line("198.51.100.1", "US", &["OSSH"]);
        let line2 = sample_entry_line(
            "198.51.100.2",
            "DE",
            &["OSSH", "TLS", "UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2"],
        );
        let data = format!("\n{line1}\nnot-valid-hex\n\n{line2}\nzzzz\n");
        let package = build_package(&data, key);
        let parsed = verify_and_parse(&package, &key.public_b64).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert_eq!(parsed.skipped, 2);
        assert_eq!(parsed.entries[0].region.as_deref(), Some("US"));
        assert_eq!(parsed.entries[1].region.as_deref(), Some("DE"));
    }

    #[test]
    fn rejects_tampered_data() {
        let key = test_key();
        let original = sample_entry_line("198.51.100.1", "US", &["OSSH"]);
        let tampered = sample_entry_line("198.51.100.9", "US", &["OSSH"]);
        let package = build_package_with(&original, &tampered, &key.public_b64, key);
        let err = verify_and_parse(&package, &key.public_b64).unwrap_err();
        assert!(matches!(err, ServerListError::InvalidSignature), "{err:?}");
    }

    #[test]
    fn rejects_mismatched_public_key_digest() {
        let key = test_key();
        let data = sample_entry_line("198.51.100.1", "US", &["OSSH"]);
        let package = build_package_with(&data, &data, "some-other-public-key", key);
        let err = verify_and_parse(&package, &key.public_b64).unwrap_err();
        assert!(
            matches!(err, ServerListError::PublicKeyDigestMismatch),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_invalid_public_key() {
        let key = test_key();
        let data = sample_entry_line("198.51.100.1", "US", &["OSSH"]);
        let package = build_package(&data, key);
        let err = verify_and_parse(&package, "not base64!").unwrap_err();
        assert!(matches!(err, ServerListError::InvalidPublicKey(_)), "{err:?}");
    }

    #[test]
    fn filters_by_region_case_insensitively_and_protocol() {
        let us_ossh = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.1","region":"US","capabilities":["OSSH-PASSTHROUGH-v2"]}"#,
        )
        .unwrap();
        let us_tls = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.2","region":"US","capabilities":["TLS-PASSTHROUGH"]}"#,
        )
        .unwrap();
        let de_ossh = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.3","region":"DE","capabilities":["OSSH"]}"#,
        )
        .unwrap();
        let no_region = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.4","capabilities":["OSSH"]}"#,
        )
        .unwrap();
        let special_tls = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.5","region":"US","capabilities":["UNFRONTED-MEEK-SESSION-TICKET-PASSTHROUGH-v2"]}"#,
        )
        .unwrap();
        let us_meek_https_entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"198.51.100.6","region":"US","capabilities":["UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2"]}"#,
        )
        .unwrap();
        let entries = vec![
            us_ossh,
            us_tls,
            de_ossh,
            no_region,
            special_tls,
            us_meek_https_entry,
        ];

        let us_ossh_filtered = filter_entries(&entries, Some("us"), Protocol::Ossh);
        assert_eq!(us_ossh_filtered.len(), 1);
        assert_eq!(us_ossh_filtered[0].ip_address.to_string(), "198.51.100.1");

        let all_ossh = filter_entries(&entries, None, Protocol::Ossh);
        assert_eq!(all_ossh.len(), 3);

        let us_tls_filtered = filter_entries(&entries, Some("US"), Protocol::TlsOssh);
        assert_eq!(us_tls_filtered.len(), 3);

        let de_meek = filter_entries(&entries, Some("DE"), Protocol::UnfrontedMeek);
        assert!(de_meek.is_empty());

        let us_meek_https = filter_entries(&entries, Some("US"), Protocol::UnfrontedMeekHttps);
        assert_eq!(us_meek_https.len(), 1);
        assert_eq!(us_meek_https[0].ip_address.to_string(), "198.51.100.6");
    }

    #[test]
    fn region_counts_groups_entries() {
        let entries = vec![
            ServerEntry::from_json_str(r#"{"ipAddress":"198.51.100.1","region":"US"}"#).unwrap(),
            ServerEntry::from_json_str(r#"{"ipAddress":"198.51.100.2","region":"US"}"#).unwrap(),
            ServerEntry::from_json_str(r#"{"ipAddress":"198.51.100.3","region":"DE"}"#).unwrap(),
            ServerEntry::from_json_str(r#"{"ipAddress":"198.51.100.4"}"#).unwrap(),
        ];
        let counts = region_counts(&entries);
        assert_eq!(counts.get("US"), Some(&2));
        assert_eq!(counts.get("DE"), Some(&1));
        assert_eq!(counts.get("unknown"), Some(&1));
    }

    #[test]
    fn parses_urls_preserving_double_slash_path() {
        let parsed = parse_https_url(DEFAULT_SERVER_LIST_URL).unwrap();
        assert_eq!(parsed.host, "s3.amazonaws.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.host_header, "s3.amazonaws.com");
        assert_eq!(
            parsed.path,
            "//psiphon/web/mjr4-p23r-puwl/server_list_compressed"
        );

        let parsed = parse_https_url("https://example.com:8443/path?q=1").unwrap();
        assert_eq!(parsed.host, "example.com");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.host_header, "example.com:8443");
        assert_eq!(parsed.path, "/path?q=1");

        assert!(matches!(
            parse_https_url("http://example.com/x").unwrap_err(),
            ServerListError::InvalidUrl(_)
        ));
    }

    struct EofAfterData {
        data: Vec<u8>,
        pos: usize,
        fail_with_tls_eof: bool,
    }

    impl tokio::io::AsyncRead for EofAfterData {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            if this.pos < this.data.len() {
                let remaining = &this.data[this.pos..];
                let n = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..n]);
                this.pos += n;
                return std::task::Poll::Ready(Ok(()));
            }
            if this.fail_with_tls_eof {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                )));
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn content_length_body_completes_without_tls_close_notify() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        let source = EofAfterData {
            data: response.to_vec(),
            pos: 0,
            fail_with_tls_eof: true,
        };
        let mut reader = BufReader::new(source);
        let body = read_http_response(&mut reader).await.unwrap();
        assert_eq!(body, b"hello");

        // Truncated Content-Length must still fail, not be mistaken for success.
        let truncated =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhel";
        let source = EofAfterData {
            data: truncated.to_vec(),
            pos: 0,
            fail_with_tls_eof: true,
        };
        let mut reader = BufReader::new(source);
        let err = read_http_response(&mut reader).await.unwrap_err();
        assert!(matches!(err, ServerListError::Io(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("filled=3"), "{text}");
        assert!(text.contains("total=5"), "{text}");
    }

    #[tokio::test]
    async fn chunked_body_stops_at_terminating_chunk_without_tls_close_notify() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let source = EofAfterData {
            data: response.to_vec(),
            pos: 0,
            fail_with_tls_eof: true,
        };
        let mut reader = BufReader::new(source);
        let body = read_http_response(&mut reader).await.unwrap();
        assert_eq!(body, b"hello world");

        // A peer that closes right after the zero-size chunk line (no final
        // trailer CRLF) is also accepted because we never reuse the connection.
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n";
        let source = EofAfterData {
            data: response.to_vec(),
            pos: 0,
            fail_with_tls_eof: true,
        };
        let mut reader = BufReader::new(source);
        let body = read_http_response(&mut reader).await.unwrap();
        assert_eq!(body, b"hello");
    }

    async fn read_request_headers(sock: &mut TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = sock.read(&mut byte).await.unwrap();
            assert_eq!(n, 1, "connection closed before request headers completed");
            buf.push(byte[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(buf).unwrap()
    }

    #[tokio::test]
    async fn download_resumes_truncated_content_length_with_range() {
        use tokio::io::AsyncWriteExt;

        let url = parse_https_url("https://example.test/server_list").unwrap();
        let full: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        let full_len = full.len();
        let first_part = full[..400].to_vec();
        let remaining_part = full[400..].to_vec();

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // First response: promise 1000 bytes, send 400, then close.
            let (mut sock, _) = listener.accept().await.unwrap();
            let request = read_request_headers(&mut sock).await;
            assert!(
                !request.to_ascii_lowercase().contains("range:"),
                "first request must not send Range: {request}"
            );
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {full_len}\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.write_all(&first_part).await.unwrap();
            sock.flush().await.unwrap();
            drop(sock);

            // Second response: Range resume from byte 400 with a 206.
            let (mut sock, _) = listener.accept().await.unwrap();
            let request = read_request_headers(&mut sock).await;
            assert!(
                request.contains("Range: bytes=400-\r\n"),
                "resume request must carry Range header: {request}"
            );
            let header = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes 400-{}/{full_len}\r\nConnection: close\r\n\r\n",
                remaining_part.len(),
                full_len - 1,
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.write_all(&remaining_part).await.unwrap();
            sock.flush().await.unwrap();
        });

        let bytes = download_with_resume(&url, || async move {
            TcpStream::connect(addr)
                .await
                .map_err(|e| ServerListError::Io(e.to_string()))
        })
        .await
        .unwrap();
        assert_eq!(bytes, full);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn download_rejects_mismatched_content_range_offset() {
        use tokio::io::AsyncWriteExt;

        let url = parse_https_url("https://example.test/server_list").unwrap();
        let first_part = vec![b'a'; 40];

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_request_headers(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sock.write_all(&first_part).await.unwrap();
            sock.flush().await.unwrap();
            drop(sock);

            let (mut sock, _) = listener.accept().await.unwrap();
            let request = read_request_headers(&mut sock).await;
            assert!(request.contains("Range: bytes=40-\r\n"), "{request}");
            // Wrong start offset: 50 instead of the expected 40.
            sock.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Length: 50\r\nContent-Range: bytes 50-99/100\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sock.write_all(&vec![b'b'; 50]).await.unwrap();
            sock.flush().await.unwrap();
        });

        let err = download_with_resume(&url, || async move {
            TcpStream::connect(addr)
                .await
                .map_err(|e| ServerListError::Io(e.to_string()))
        })
        .await
        .unwrap_err();
        match err {
            ServerListError::Http(message) => {
                assert!(message.contains("Content-Range"), "{message}");
                assert!(message.contains("50"), "{message}");
                assert!(message.contains("40"), "{message}");
            }
            other => panic!("expected HTTP Content-Range error, got {other:?}"),
        }
        server.await.unwrap();
    }

    #[test]
    fn protocol_parse_unknown_still_fails() {
        assert_eq!(
            Protocol::parse("MEOW").unwrap_err(),
            ConfigError::UnsupportedProtocol("MEOW".into())
        );
    }

    #[test]
    fn parses_proxy_url_without_auth() {
        let proxy = parse_proxy_url("http://proxy.example:3128").unwrap();
        assert_eq!(proxy.host, "proxy.example");
        assert_eq!(proxy.port, 3128);
        assert!(proxy.username.is_none());
        assert!(proxy.password.is_none());
    }

    #[test]
    fn parses_proxy_url_with_auth_and_percent_decoding() {
        let proxy =
            parse_proxy_url("http://user%40name:p%3Ass@127.0.0.1:3128").unwrap();
        assert_eq!(proxy.host, "127.0.0.1");
        assert_eq!(proxy.port, 3128);
        assert_eq!(proxy.username.as_deref(), Some("user@name"));
        assert_eq!(proxy.password.as_deref(), Some("p:ss"));
    }

    #[test]
    fn proxy_debug_and_errors_redact_credentials() {
        let proxy = parse_proxy_url("http://alice:supersecret@proxy.example:3128").unwrap();
        let debug = format!("{proxy:?}");
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("supersecret"));
        assert!(debug.contains("<redacted>"));

        let err = parse_proxy_url("https://alice:supersecret@proxy.example:3128").unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("alice"));
        assert!(!text.contains("supersecret"));

        let err = parse_proxy_url("http://alice:supersecret@proxy.example:notaport").unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("alice"));
        assert!(!text.contains("supersecret"));
    }

    #[test]
    fn builds_connect_request_without_auth() {
        let proxy = parse_proxy_url("http://proxy.example:3128").unwrap();
        let request = String::from_utf8(build_connect_request(
            &proxy,
            "s3.amazonaws.com",
            443,
        ))
        .unwrap();
        assert_eq!(
            request,
            "CONNECT s3.amazonaws.com:443 HTTP/1.1\r\nHost: s3.amazonaws.com:443\r\n\r\n"
        );
    }

    #[test]
    fn builds_connect_request_with_basic_auth() {
        let proxy = parse_proxy_url("http://user:pass@proxy.example:3128").unwrap();
        let request = String::from_utf8(build_connect_request(
            &proxy,
            "s3.amazonaws.com",
            443,
        ))
        .unwrap();
        assert_eq!(
            request,
            "CONNECT s3.amazonaws.com:443 HTTP/1.1\r\nHost: s3.amazonaws.com:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        );
    }

    #[test]
    fn no_proxy_matching_uses_suffix_boundaries() {
        assert!(no_proxy_matches(
            "s3.amazonaws.com",
            Some("s3.amazonaws.com")
        ));
        assert!(no_proxy_matches(
            "sub.s3.amazonaws.com",
            Some(".amazonaws.com")
        ));
        assert!(no_proxy_matches(
            "s3.amazonaws.com",
            Some("localhost, .amazonaws.com")
        ));
        assert!(no_proxy_matches("anything.example", Some("*")));
        assert!(no_proxy_matches("localhost", Some("localhost:8080")));
        assert!(!no_proxy_matches(
            "s3.amazonaws.com",
            Some("example.com,amazonaws.co")
        ));
        assert!(!no_proxy_matches("s3.amazonaws.com", None));
    }

    #[test]
    fn selects_proxy_url_from_env_values() {
        assert_eq!(
            select_proxy_url(
                "https",
                Some("  http://a:3128  "),
                Some("http://b:3128")
            ),
            Some("http://a:3128")
        );
        assert_eq!(
            select_proxy_url("https", Some("   "), Some("http://b:3128")),
            Some("http://b:3128")
        );
        assert_eq!(select_proxy_url("https", None, Some("")), None);
        assert_eq!(
            select_proxy_url("http", Some("http://a:3128"), Some("http://b:3128")),
            Some("http://b:3128")
        );
    }

    #[tokio::test]
    async fn proxy_connect_handshake_succeeds_and_reuses_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let n = sock.read(&mut byte).await.unwrap();
                assert_eq!(n, 1);
                request.push(byte[0]);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            // Verify the tunnel continues on the same TCP connection.
            let mut payload = [0u8; 5];
            sock.read_exact(&mut payload).await.unwrap();
            sock.write_all(&payload).await.unwrap();
            request
        });

        let proxy = parse_proxy_url("http://user:pass@proxy.example:3128").unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        proxy_connect(&mut client, &proxy, "s3.amazonaws.com", 443)
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        let mut echoed = [0u8; 5];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello");

        let request = String::from_utf8(server.await.unwrap()).unwrap();
        assert!(request.starts_with("CONNECT s3.amazonaws.com:443 HTTP/1.1\r\n"));
        assert!(request.contains("Host: s3.amazonaws.com:443\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
    }

    #[tokio::test]
    async fn proxy_connect_non_200_fails_without_leaking_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let proxy = parse_proxy_url("http://alice:supersecret@proxy.example:3128").unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = proxy_connect(&mut client, &proxy, "s3.amazonaws.com", 443)
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("407"), "{text}");
        assert!(!text.contains("alice"));
        assert!(!text.contains("supersecret"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn download_rejects_te_and_huge_cl_without_panic() {
        use tokio::io::AsyncWriteExt;

        let url = parse_https_url("https://example.test/server_list").unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Round 1: truncated 200 giving offset = 10.
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_request_headers(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            drop(sock);

            // Round 2: 206 with Content-Range */unknown total + chunked TE +
            // u64::MAX Content-Length (would overflow offset + len if CL kept).
            let (mut sock, _) = listener.accept().await.unwrap();
            let request = read_request_headers(&mut sock).await;
            assert!(request.contains("Range: bytes=10-\r\n"), "{request}");
            sock.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-20/*\r\nTransfer-Encoding: chunked\r\nContent-Length: 18446744073709551615\r\nConnection: close\r\n\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
        });

        let err = download_with_resume(&url, || async move {
            TcpStream::connect(addr)
                .await
                .map_err(|e| ServerListError::Io(e.to_string()))
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, ServerListError::Http(ref msg) if msg.contains("Transfer-Encoding") && msg.contains("Content-Length")),
            "expected TE+CL rejection, got {err:?}"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn download_rejects_cumulative_resume_exceeding_limit_and_avoids_huge_prealloc() {
        use tokio::io::AsyncWriteExt;

        // 1. Real 64 MiB cap: round 1 gets 10 bytes, round 2 declares 64 MiB.
        let url = parse_https_url("https://example.test/server_list").unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_request_headers(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            drop(sock);

            let (mut sock, _) = listener.accept().await.unwrap();
            let request = read_request_headers(&mut sock).await;
            assert!(request.contains("Range: bytes=10-\r\n"), "{request}");
            let header = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-{}/*\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                10 + MAX_RESPONSE_BYTES - 1,
                MAX_RESPONSE_BYTES
            );
            sock.write_all(header.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
        });

        let err = download_with_resume(&url, || async move {
            TcpStream::connect(addr)
                .await
                .map_err(|e| ServerListError::Io(e.to_string()))
        })
        .await
        .unwrap_err();
        assert!(
            matches!(err, ServerListError::ResponseTooLarge(limit) if limit == MAX_RESPONSE_BYTES),
            "expected ResponseTooLarge({MAX_RESPONSE_BYTES}), got {err:?}"
        );
        server.await.unwrap();

        // 2. Streamed bytes across Range resume exceeding a bounded budget.
        let listener2 = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let _ = read_request_headers(&mut sock).await;
            let part1 = vec![b'a'; 60];
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sock.write_all(&part1).await.unwrap();
            sock.flush().await.unwrap();
            drop(sock);

            let (mut sock, _) = listener2.accept().await.unwrap();
            let request = read_request_headers(&mut sock).await;
            assert!(request.contains("Range: bytes=60-\r\n"), "{request}");
            // Close-delimited 206 streaming 60 more bytes -> 120 > 100 cap.
            let part2 = vec![b'b'; 60];
            sock.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 60-119/*\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sock.write_all(&part2).await.unwrap();
            sock.flush().await.unwrap();
        });

        let err = download_with_resume_bounded(
            &url,
            || async move {
                TcpStream::connect(addr2)
                    .await
                    .map_err(|e| ServerListError::Io(e.to_string()))
            },
            100,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, ServerListError::ResponseTooLarge(100)),
            "expected ResponseTooLarge(100), got {err:?}"
        );
        server2.await.unwrap();

        // 3. Truncated response declaring 64 MiB must not retain a 64 MiB Vec capacity.
        let truncated = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {MAX_RESPONSE_BYTES}\r\nConnection: close\r\n\r\nabc"
        );
        let source = EofAfterData {
            data: truncated.into_bytes(),
            pos: 0,
            fail_with_tls_eof: true,
        };
        let mut reader = BufReader::new(source);
        let parsed = read_http_response_framed(&mut reader, MAX_RESPONSE_BYTES, 0)
            .await
            .unwrap();
        match parsed.body {
            HttpBodyRead::TruncatedContentLength { partial, total } => {
                assert_eq!(total, MAX_RESPONSE_BYTES);
                assert_eq!(partial, b"abc");
                assert!(
                    partial.capacity() < 1024 * 1024,
                    "truncated partial retained excessive capacity: {}",
                    partial.capacity()
                );
            }
            _ => panic!("expected TruncatedContentLength"),
        }
    }
}

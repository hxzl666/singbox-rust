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

//! Unfronted meek transports carrying OSSH.
//!
//! Two variants are provided by [`MeekDialer`]:
//!
//! * plain HTTP (`UNFRONTED-MEEK-OSSH`, `use_https = false`)
//! * HTTPS (`UNFRONTED-MEEK-HTTPS-OSSH`, `use_https = true`), which reuses the
//!   TLS-OSSH TLS dialer: certificate verification is skipped and the TLS
//!   ClientHello random carries the `meekObfuscatedKey` passthrough proof.
//!
//! # Upstream meek-https passthrough semantics (psiphon-tunnel-core@515c9365)
//!
//! * Server capability variants (`server/config.go` capabilities block): when
//!   `Passthrough` is enabled on an unfronted meek HTTPS listener, the server
//!   advertises `UNFRONTED-MEEK-HTTPS-OSSH-PASSTHROUGH-v2` if
//!   `LegacyPassthrough` is false, or `UNFRONTED-MEEK-HTTPS-OSSH-PASSTHROUGH`
//!   if `LegacyPassthrough` is true. With passthrough disabled it advertises
//!   the plain `UNFRONTED-MEEK-HTTPS-OSSH` capability.
//! * Client selection (`common/protocol/serverEntry.go`): `hasCapability`
//!   strips both `-PASSTHROUGH-v2` and `-PASSTHROUGH` suffixes, so all three
//!   variants select `UNFRONTED-MEEK-HTTPS-OSSH`. Only the exact
//!   `-PASSTHROUGH-v2` capability additionally implies TLS-OSSH
//!   (`capabilitySupportsTLSOSSH`). `dialParameters.go` sets
//!   `MeekConfig.LegacyPassthrough = serverEntry.ProtocolUsesLegacyPassthrough(protocol)`,
//!   which checks for the exact legacy `<capability>-PASSTHROUGH` name; the
//!   unsuffixed and `-v2` variants yield `false`.
//! * Client TLS setup (`meekConn.go`): for HTTPS mode, whenever
//!   `MeekObfuscatedKey != ""` (and mode is not plaintext round-trip), the
//!   passthrough message is set unconditionally — regardless of protocol —
//!   because clients do not know whether a given server enables passthrough.
//!   It calls `obfuscator.MakeTLSPassthroughMessage(!meekConfig.LegacyPassthrough,
//!   key)`: `useTimeFactor=true` for unsuffixed/`-v2`, and `false` for legacy
//!   `-PASSTHROUGH` (HKDF salt has no 20-minute rounded time factor).
//!   Server-side verification matches: direct unfronted meek HTTPS uses
//!   `VerifyTLSPassthroughMessage(!LegacyPassthrough, ...)` (`server/meek.go`),
//!   while TLS-OSSH always passes `true` (`server/tlsTunnel.go` and
//!   `tlsTunnelConn.go`).
//! * `dialParameters.go` protocol parameters for unfronted meek HTTPS:
//!   - `usingTLS` is true; a TLS session cache key is derived from the server
//!     entry address (`GetTLSSessionCacheKeyAddress`), and on a fresh
//!     (non-replay) dial the cached entry is removed. Standard TLS 1.2/1.3
//!     session tickets are used; obfuscated session tickets are only enabled
//!     for `UNFRONTED-MEEK-SESSION-TICKET-OSSH`, not plain
//!     `UNFRONTED-MEEK-HTTPS-OSSH`. This Rust client builds a fresh `ClientConfig`
//!     per connection and does not implement TLS session cache replay.
//!   - SNI/Host: `MeekHostHeader` is always a selected hostname (not the
//!     server IP) for HTTPS, with `:<MeekServerPort>` appended when the port is
//!     not 443. `MeekSNIServerName` is the same hostname only when
//!     `TransformHostNameProbability` triggers hostname transformation;
//!     otherwise it is set to the server IP and then cleared because an IP
//!     `ServerName` omits SNI on the wire. So the upstream default is
//!     "no SNI extension; Host header is a hostname".
//!   - URL host: `meek.url = &url.URL{Scheme, Host: meekConfig.HostHeader,
//!     Path: "/"}`, so the HTTP request target/URL host is the same
//!     `MeekHostHeader` value (not the dial address); requests are always
//!     `POST /` to the dialed `MeekDialAddress`.
//!   - ALPN: direct unfronted meek HTTPS server config offers only
//!     `["http/1.1"]` (`server/meek.go` `makeDirectMeekTLSConfig`); this
//!     client offers `http/1.1` by default for meek HTTPS.
//!
//! Meek tunnels an OSSH byte stream through alternating HTTP POST
//! request/response bodies. A session is identified by a single HTTP cookie:
//! an NaCl box (X25519 + XSalsa20-Poly1305, all-zero nonce) containing a small
//! JSON object, wrapped in an OSSH obfuscator preamble + client-to-server RC4
//! stream keyed by `meekObfuscatedKey`.
//!
//! Differences from upstream documented here intentionally:
//! * Polling uses a fixed 100 ms interval (upstream adapts/jitters the poll
//!   interval and backs off);
//! * A failed request is retried up to 3 times with a 200 ms delay (upstream
//!   retries within a deadline with exponential backoff); partial response
//!   bodies resume with `Range: bytes=N-` and accept 206 or 200, and once
//!   response headers are received retries send an empty request body;
//! * A polling task reuses one persistent HTTP/1.1 connection (plain TCP or
//!   TLS) for sequential POSTs, matching upstream keep-alive behaviour. If the
//!   connection fails or the server replies `Connection: close`, it is rebuilt
//!   and the current request is retried (bounded attempts);
//! * Payload padding is disabled (`p` omitted from the cookie);
//! * The cookie starts as the constructed obfuscated cookie and is updated
//!   from a same-name `Set-Cookie` response header as soon as response headers
//!   are parsed (before reading the body), so retries and later polls use the
//!   session ID even if the body fails; if no `Set-Cookie` arrives, the same
//!   fixed cookie is sent on every request.

use crate::config::Protocol;
use crate::instance::{BoxStream, TcpDialFuture, TcpDialer};
use crate::ossh::{
    init_obfuscator_ciphers, make_client_preamble_with_seed, PsiphonPrng, OBFUSCATE_MAX_PADDING,
    PRNG_SEED_LENGTH,
};
use crate::server_entry::ServerEntry;
use crate::tls_ossh::{
    make_passthrough_message, tls_connect_with_options, TlsOsshDialer,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use curve25519_dalek::montgomery::MontgomeryPoint;
use poly1305::universal_hash::KeyInit;
use poly1305::Poly1305;
use salsa20::cipher::consts::U10;
use salsa20::cipher::{KeyIvInit, StreamCipher};
use salsa20::{hsalsa, XSalsa20};
use serde::Serialize;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    DuplexStream, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Meek protocol version written in the encrypted cookie (`v` field).
pub const MEEK_PROTOCOL_VERSION: u8 = 4;
/// Maximum upstream payload bytes carried in one POST body.
pub const MEEK_MAX_REQUEST_PAYLOAD_LENGTH: usize = 65536;
/// Local fixed polling interval when there is no upstream data to send.
pub const MEEK_POLL_INTERVAL: Duration = Duration::from_millis(100);
/// Local per-HTTP-request timeout (connect + TLS + request + response).
pub const MEEK_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Local retry budget per request (including the first attempt).
pub const MEEK_REQUEST_ATTEMPTS: usize = 3;
/// Local delay between request attempts.
pub const MEEK_RETRY_DELAY: Duration = Duration::from_millis(200);
/// Upper bound on waiting for the polling task to drain buffered writes during shutdown.
pub const MEEK_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound on half-close idle polling after upstream write EOF without downstream data.
pub const MEEK_HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum HTTP response header line/block size accepted from a meek server.
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum response body size accepted from a meek server per request.
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

fn stage_error(
    stage: &str,
    status: Option<u16>,
    kind: io::ErrorKind,
    detail: impl std::fmt::Display,
) -> io::Error {
    let prefix = match status {
        Some(code) => format!("meek {stage} (HTTP {code})"),
        None => format!("meek {stage}"),
    };
    io::Error::new(kind, format!("{prefix}: {detail}"))
}

fn wrap_stage(err: io::Error, stage: &str, status: Option<u16>) -> io::Error {
    let kind = err.kind();
    stage_error(stage, status, kind, err)
}

fn timeout_stage(stage: &str, status: Option<u16>) -> io::Error {
    stage_error(stage, status, io::ErrorKind::TimedOut, "timed out")
}

#[derive(Serialize)]
struct MeekCookieData<'a> {
    #[serde(rename = "v")]
    version: u8,
    #[serde(rename = "p", skip_serializing_if = "is_false")]
    enable_payload_padding: bool,
    #[serde(rename = "t")]
    client_tunnel_protocol: &'a str,
    #[serde(rename = "e", skip_serializing_if = "Option::is_none")]
    endpoint: Option<&'a str>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// NaCl box (curve25519-dalek + HSalsa20/XSalsa20 + Poly1305)
// ---------------------------------------------------------------------------

/// NaCl `crypto_box_beforenm`: `HSalsa20(X25519(private, peer_public), 0^16)`.
fn box_shared_key(peer_public: &[u8; 32], private: &[u8; 32]) -> [u8; 32] {
    let shared_point = MontgomeryPoint(*peer_public).mul_clamped(*private);
    let curve_shared = shared_point.to_bytes();
    let key: salsa20::Key = curve_shared.into();
    let input = [0u8; 16].into();
    let shared = hsalsa::<U10>(&key, &input);
    shared.into()
}

fn poly1305_key_and_stream(key: &[u8; 32], nonce: &[u8; 24]) -> (XSalsa20, [u8; 32]) {
    let key_arr: salsa20::Key = (*key).into();
    let nonce_arr: salsa20::XNonce = (*nonce).into();
    let mut stream = XSalsa20::new(&key_arr, &nonce_arr);
    let mut poly_key = [0u8; 32];
    stream.apply_keystream(&mut poly_key);
    (stream, poly_key)
}

fn poly1305_tag(poly_key: &[u8; 32], ciphertext: &[u8]) -> [u8; 16] {
    let key: poly1305::Key = (*poly_key).into();
    Poly1305::new(&key)
        .compute_unpadded(ciphertext)
        .into()
}

/// `secretbox.Seal` output: 16-byte Poly1305 tag followed by ciphertext.
fn secretbox_seal(plaintext: &[u8], nonce: &[u8; 24], key: &[u8; 32]) -> Vec<u8> {
    let (mut stream, poly_key) = poly1305_key_and_stream(key, nonce);
    let mut ciphertext = plaintext.to_vec();
    stream.apply_keystream(&mut ciphertext);
    let tag = poly1305_tag(&poly_key, &ciphertext);
    let mut out = Vec::with_capacity(16 + ciphertext.len());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    out
}

/// `secretbox.Open`: returns plaintext only if the 16-byte tag matches.
#[cfg(test)]
fn secretbox_open(sealed: &[u8], nonce: &[u8; 24], key: &[u8; 32]) -> Option<Vec<u8>> {
    if sealed.len() < 16 {
        return None;
    }
    let tag = &sealed[..16];
    let ciphertext = &sealed[16..];
    let (mut stream, poly_key) = poly1305_key_and_stream(key, nonce);
    let expected = poly1305_tag(&poly_key, ciphertext);
    let mut diff = 0u8;
    for (a, b) in tag.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    let mut plaintext = ciphertext.to_vec();
    stream.apply_keystream(&mut plaintext);
    Some(plaintext)
}

/// `box.Seal` with a caller-supplied ephemeral private key (used for KATs and
/// the in-process cookie builder). Returns `(ephemeral_public, sealed_box)`.
fn box_seal_with_ephemeral(
    plaintext: &[u8],
    peer_public: &[u8; 32],
    ephemeral_private: &[u8; 32],
) -> ([u8; 32], Vec<u8>) {
    let ephemeral_public = MontgomeryPoint::mul_base_clamped(*ephemeral_private).to_bytes();
    let shared = box_shared_key(peer_public, ephemeral_private);
    let nonce = [0u8; 24];
    let sealed = secretbox_seal(plaintext, &nonce, &shared);
    (ephemeral_public, sealed)
}

/// `box.Open` with the all-zero nonce (meek cookies always use it).
#[cfg(test)]
fn box_open_zero_nonce(
    sealed: &[u8],
    ephemeral_public: &[u8; 32],
    private: &[u8; 32],
) -> Option<Vec<u8>> {
    let shared = box_shared_key(ephemeral_public, private);
    let nonce = [0u8; 24];
    secretbox_open(sealed, &nonce, &shared)
}

// ---------------------------------------------------------------------------
// Cookie construction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MeekCookie {
    name: String,
    value: String,
}

fn make_meek_cookie(entry: &ServerEntry, client_protocol: &str) -> io::Result<MeekCookie> {
    let pubkey_b64 = entry
        .meek_cookie_encryption_public_key
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "server entry has no meekCookieEncryptionPublicKey",
            )
        })?;
    let pubkey_bytes = BASE64.decode(pubkey_b64).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid meekCookieEncryptionPublicKey base64: {e}"),
        )
    })?;
    let peer_public: [u8; 32] = pubkey_bytes.as_slice().try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "meekCookieEncryptionPublicKey must decode to 32 bytes",
        )
    })?;
    let keyword = entry
        .meek_obfuscated_key
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "server entry has no meekObfuscatedKey",
            )
        })?;

    let cookie_data = MeekCookieData {
        version: MEEK_PROTOCOL_VERSION,
        enable_payload_padding: false,
        client_tunnel_protocol: client_protocol,
        endpoint: None,
    };
    let json = serde_json::to_vec(&cookie_data)
        .map_err(|e| io::Error::other(format!("serialize meek cookie: {e}")))?;

    let mut ephemeral_private = [0u8; 32];
    getrandom::fill(&mut ephemeral_private)
        .map_err(|e| io::Error::other(format!("CSPRNG unavailable: {e}")))?;
    let (ephemeral_public, boxed) =
        box_seal_with_ephemeral(&json, &peer_public, &ephemeral_private);
    let mut encrypted = Vec::with_capacity(32 + boxed.len());
    encrypted.extend_from_slice(&ephemeral_public);
    encrypted.extend_from_slice(&boxed);

    // Obfuscate the encrypted cookie with an OSSH preamble + RC4 stream keyed
    // by meekObfuscatedKey (matches obfuscator.NewClientObfuscator +
    // SendPreamble + ObfuscateClientToServer).
    let mut obfuscator_seed = [0u8; crate::ossh::OBFUSCATE_SEED_LENGTH];
    getrandom::fill(&mut obfuscator_seed)
        .map_err(|e| io::Error::other(format!("CSPRNG unavailable: {e}")))?;
    let mut padding_seed = [0u8; PRNG_SEED_LENGTH];
    getrandom::fill(&mut padding_seed)
        .map_err(|e| io::Error::other(format!("CSPRNG unavailable: {e}")))?;
    let mut padding_prng = PsiphonPrng::from_seed(padding_seed);
    let (mut c2s_cipher, _s2c_cipher) = init_obfuscator_ciphers(&obfuscator_seed, keyword)
        .map_err(|e| io::Error::other(format!("init obfuscator ciphers: {e}")))?;
    let preamble = make_client_preamble_with_seed(
        keyword,
        None,
        &mut padding_prng,
        PRNG_SEED_LENGTH,
        OBFUSCATE_MAX_PADDING,
        &obfuscator_seed,
        &mut c2s_cipher,
    )
    .map_err(|e| io::Error::other(format!("make client preamble: {e}")))?;
    c2s_cipher.apply_keystream(&mut encrypted);

    let mut obfuscated = preamble.wire_bytes;
    obfuscated.extend_from_slice(&encrypted);

    // Cookie name: derived from the obfuscator padding seed with salt
    // "meek-cookie-name", matching upstream's GetDerivedPRNG path (the
    // alternate cookie-name probability branch is not implemented).
    let mut name_prng = PsiphonPrng::from_salted_seed(&padding_seed, b"meek-cookie-name");
    let cookie_name = (b'A' + name_prng.intn(26) as u8) as char;

    Ok(MeekCookie {
        name: cookie_name.to_string(),
        value: BASE64.encode(&obfuscated),
    })
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 request/response handling
// ---------------------------------------------------------------------------

async fn read_http_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let (consume, found) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        buf.extend_from_slice(&available[..consume]);
        reader.consume(consume);
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP line too long",
            ));
        }
        if found {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf)
        .trim_end_matches(|c| c == '\r' || c == '\n')
        .to_string();
    Ok(Some(text))
}

async fn read_exact_staged<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
    stage: &str,
    status: Option<u16>,
) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match tokio::time::timeout_at(deadline, reader.read(&mut buf[filled..])).await {
            Ok(Ok(0)) => {
                return Err(stage_error(
                    stage,
                    status,
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF in HTTP body",
                ))
            }
            Ok(Ok(n)) => filled += n,
            Ok(Err(err)) => return Err(wrap_stage(err, stage, status)),
            Err(_) => return Err(timeout_stage(stage, status)),
        }
    }
    Ok(())
}

/// Reads the response body into `out`, enforcing `max_bytes` for this read.
/// On error or deadline expiry, `out` retains every byte successfully received
/// so far so the caller can resume with an HTTP `Range` request instead of
/// dropping a partial payload.
async fn read_response_body_into<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    content_length: Option<usize>,
    chunked: bool,
    deadline: tokio::time::Instant,
    status: u16,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let stage = "read body";
    if chunked {
        let mut tmp = vec![0u8; 16 * 1024];
        loop {
            let size_line = read_http_line_staged(reader, deadline, stage, Some(status))
                .await?
                .ok_or_else(|| {
                    stage_error(
                        stage,
                        Some(status),
                        io::ErrorKind::UnexpectedEof,
                        "truncated chunked body",
                    )
                })?;
            let size_part = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_part, 16).map_err(|_| {
                stage_error(
                    stage,
                    Some(status),
                    io::ErrorKind::InvalidData,
                    "invalid chunk size",
                )
            })?;
            if size == 0 {
                // Consume optional trailer headers and the terminating empty
                // line so a reused keep-alive connection stays in sync.
                let mut trailer_bytes = 0usize;
                loop {
                    let line = read_http_line_staged(reader, deadline, stage, Some(status))
                        .await?
                        .ok_or_else(|| {
                            stage_error(
                                stage,
                                Some(status),
                                io::ErrorKind::UnexpectedEof,
                                "truncated chunked trailer",
                            )
                        })?;
                    if line.is_empty() {
                        break;
                    }
                    trailer_bytes = trailer_bytes.saturating_add(line.len() + 2);
                    if trailer_bytes > MAX_HTTP_HEADER_BYTES {
                        return Err(stage_error(
                            stage,
                            Some(status),
                            io::ErrorKind::InvalidData,
                            "chunked trailer too large",
                        ));
                    }
                }
                return Ok(());
            }
            if out
                .len()
                .checked_add(size)
                .map_or(true, |total| total > max_bytes)
            {
                return Err(stage_error(
                    stage,
                    Some(status),
                    io::ErrorKind::InvalidData,
                    "meek response too large",
                ));
            }
            let mut remaining = size;
            while remaining > 0 {
                let want = remaining.min(tmp.len());
                match tokio::time::timeout_at(deadline, reader.read(&mut tmp[..want])).await {
                    Ok(Ok(0)) => {
                        return Err(stage_error(
                            stage,
                            Some(status),
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF in HTTP body",
                        ))
                    }
                    Ok(Ok(n)) => {
                        out.extend_from_slice(&tmp[..n]);
                        remaining -= n;
                    }
                    Ok(Err(err)) => return Err(wrap_stage(err, stage, Some(status))),
                    Err(_) => return Err(timeout_stage(stage, Some(status))),
                }
            }
            let mut terminator = [0u8; 2];
            read_exact_staged(
                reader,
                &mut terminator,
                deadline,
                stage,
                Some(status),
            )
            .await?;
            if &terminator != b"\r\n" {
                return Err(stage_error(
                    stage,
                    Some(status),
                    io::ErrorKind::InvalidData,
                    "malformed chunk terminator",
                ));
            }
        }
    }
    if let Some(length) = content_length {
        if out
            .len()
            .checked_add(length)
            .map_or(true, |total| total > max_bytes)
        {
            return Err(stage_error(
                stage,
                Some(status),
                io::ErrorKind::InvalidData,
                "meek response too large",
            ));
        }
        let target = out.len() + length;
        let mut tmp = [0u8; 16 * 1024];
        while out.len() < target {
            let want = (target - out.len()).min(tmp.len());
            match tokio::time::timeout_at(deadline, reader.read(&mut tmp[..want])).await {
                Ok(Ok(0)) => {
                    return Err(stage_error(
                        stage,
                        Some(status),
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF in HTTP body",
                    ))
                }
                Ok(Ok(n)) => out.extend_from_slice(&tmp[..n]),
                Ok(Err(err)) => return Err(wrap_stage(err, stage, Some(status))),
                Err(_) => return Err(timeout_stage(stage, Some(status))),
            }
        }
        return Ok(());
    }
    let mut tmp = [0u8; 16 * 1024];
    loop {
        match tokio::time::timeout_at(deadline, reader.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if out
                    .len()
                    .checked_add(n)
                    .map_or(true, |total| total > max_bytes)
                {
                    return Err(stage_error(
                        stage,
                        Some(status),
                        io::ErrorKind::InvalidData,
                        "meek response too large",
                    ));
                }
                out.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(err)) => return Err(wrap_stage(err, stage, Some(status))),
            Err(_) => return Err(timeout_stage(stage, Some(status))),
        }
    }
    Ok(())
}

fn cookie_update_from_headers(headers: &[String], cookie_name: &str) -> Option<String> {
    for header in headers {
        let first = header.split(';').next().unwrap_or("").trim();
        if let Some((name, value)) = first.split_once('=') {
            if name.trim() == cookie_name {
                return Some(value.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

struct MeekResponseHead {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    connection_close: bool,
    close_delimited: bool,
    cookie_update: Option<String>,
    content_range: Option<String>,
}

fn parse_content_range_start(value: &str) -> Option<usize> {
    let mut parts = value.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let range = parts.next()?;
    let (start, _end) = range.split_once('-')?;
    start.trim().parse::<usize>().ok()
}

async fn read_http_line_staged<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    deadline: tokio::time::Instant,
    stage: &str,
    status: Option<u16>,
) -> io::Result<Option<String>> {
    match tokio::time::timeout_at(deadline, read_http_line(reader)).await {
        Ok(Ok(line)) => Ok(line),
        Ok(Err(err)) => Err(wrap_stage(err, stage, status)),
        Err(_) => Err(timeout_stage(stage, status)),
    }
}

async fn read_meek_response_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    cookie_name: &str,
    deadline: tokio::time::Instant,
) -> io::Result<MeekResponseHead> {
    let status_line = read_http_line_staged(reader, deadline, "read status", None)
        .await?
        .ok_or_else(|| {
            stage_error(
                "read status",
                None,
                io::ErrorKind::UnexpectedEof,
                "missing HTTP status line",
            )
        })?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or_else(|| {
        stage_error(
            "read status",
            None,
            io::ErrorKind::InvalidData,
            "missing HTTP version",
        )
    })?;
    if !version.starts_with("HTTP/") {
        return Err(stage_error(
            "read status",
            None,
            io::ErrorKind::InvalidData,
            "malformed HTTP status line",
        ));
    }
    let status_code = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            stage_error(
                "read status",
                None,
                io::ErrorKind::InvalidData,
                "malformed HTTP status code",
            )
        })?;

    let mut content_length = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut storage_cookie_headers = Vec::new();
    let mut content_range = None;
    loop {
        let line = read_http_line_staged(reader, deadline, "read status", Some(status_code))
            .await?
            .ok_or_else(|| {
                stage_error(
                    "read status",
                    Some(status_code),
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP headers",
                )
            })?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let value = value.trim();
            match name_lower.as_str() {
                "content-length" => {
                    content_length = Some(value.parse::<usize>().map_err(|_| {
                        stage_error(
                            "read status",
                            Some(status_code),
                            io::ErrorKind::InvalidData,
                            "invalid Content-Length",
                        )
                    })?);
                }
                "transfer-encoding" => {
                    chunked = value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("chunked"));
                }
                "connection" => {
                    connection_close = value
                        .split(',')
                        .any(|token| token.trim().eq_ignore_ascii_case("close"));
                }
                "content-range" => content_range = Some(value.to_string()),
                "set-cookie" => storage_cookie_headers.push(value.to_string()),
                _ => {}
            }
        }
    }
    let close_delimited = content_length.is_none() && !chunked;
    // Only successful statuses (200/206) are allowed to update the session
    // cookie; the caller applies this update before reading the body so a
    // body failure/retry still uses the new cookie.
    let cookie_update = if status_code == 200 || status_code == 206 {
        cookie_update_from_headers(&storage_cookie_headers, cookie_name)
    } else {
        None
    };
    Ok(MeekResponseHead {
        status: status_code,
        content_length,
        chunked,
        connection_close,
        close_delimited,
        cookie_update,
        content_range,
    })
}

// ---------------------------------------------------------------------------
// Dialer + polling stream
// ---------------------------------------------------------------------------

/// Host header selection for [`MeekDialer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeekHostHeaderMode {
    /// Put the server IP address in the HTTP `Host` header (upstream default
    /// for plain unfronted meek HTTP).
    Ip,
    /// Put the configured SNI host name in the HTTP `Host` header, falling
    /// back to [`TlsOsshDialer::DEFAULT_SNI`] when no SNI is configured
    /// (upstream default for unfronted meek HTTPS, where the Host header is
    /// always a hostname while SNI may be omitted).
    Sni,
}

#[derive(Clone)]
struct MeekRequestConfig {
    entry: Arc<ServerEntry>,
    protocol: Protocol,
    use_https: bool,
    sni: Option<String>,
    host_header: String,
    alpn: Vec<String>,
    cookie_name: String,
    port: u16,
}

fn format_host_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) => format!("[{v6}]"),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

fn host_header_value(
    ip: IpAddr,
    port: u16,
    use_https: bool,
    mode: MeekHostHeaderMode,
    sni: Option<&str>,
) -> String {
    let host = match mode {
        MeekHostHeaderMode::Ip => format_host_ip(ip),
        MeekHostHeaderMode::Sni => sni
            .filter(|s| !s.is_empty())
            .unwrap_or(TlsOsshDialer::DEFAULT_SNI)
            .to_string(),
    };
    let default_port = if use_https { 443 } else { 80 };
    if port == default_port {
        host
    } else {
        format!("{host}:{port}")
    }
}

fn build_post_request(
    config: &MeekRequestConfig,
    cookie_value: &str,
    payload: &[u8],
    range_start: Option<usize>,
) -> Vec<u8> {
    let range_header = match range_start {
        Some(start) => format!("Range: bytes={start}-\r\n"),
        None => String::new(),
    };
    let header = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nCookie: {}={}\r\n{}Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        config.host_header,
        config.cookie_name,
        cookie_value,
        range_header,
        payload.len(),
    );
    let mut request = Vec::with_capacity(header.len() + payload.len());
    request.extend_from_slice(header.as_bytes());
    request.extend_from_slice(payload);
    request
}

struct MeekConnection {
    reader: BufReader<BoxStream>,
}

impl MeekConnection {
    async fn connect(config: &MeekRequestConfig) -> io::Result<Self> {
        let addr = SocketAddr::new(config.entry.ip_address, config.port);
        let connect_stage = if config.use_https {
            "tls handshake"
        } else {
            "connect"
        };
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|err| wrap_stage(err, connect_stage, None))?;
        let _ = tcp.set_nodelay(true);
        let stream: BoxStream = if config.use_https {
            let obfuscated_key = config
                .entry
                .meek_obfuscated_key
                .as_deref()
                .filter(|k| !k.is_empty())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "server entry has no meekObfuscatedKey",
                    )
                })?;
            // Upstream `meekConn.go` sets the passthrough message
            // unconditionally for HTTPS whenever `meekObfuscatedKey` is
            // present, with `useTimeFactor = !LegacyPassthrough`.
            // `LegacyPassthrough` is true only for an exact
            // `UNFRONTED-MEEK-HTTPS-OSSH-PASSTHROUGH` capability; the
            // `-PASSTHROUGH-v2` and unsuffixed capabilities use time factor.
            let use_time_factor = !config
                .entry
                .protocol_uses_legacy_passthrough(config.protocol);
            let message = make_passthrough_message(obfuscated_key, use_time_factor, unix_now());
            let tls = tls_connect_with_options(
                tcp,
                config.sni.as_deref(),
                config.entry.ip_address,
                message,
                &config.alpn,
            )
            .await
            .map_err(|err| wrap_stage(err, "tls handshake", None))?;
            Box::new(tls) as BoxStream
        } else {
            Box::new(tcp) as BoxStream
        };
        Ok(Self {
            reader: BufReader::new(stream),
        })
    }

    async fn write_request(
        &mut self,
        request: &[u8],
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        let stream = self.reader.get_mut();
        match tokio::time::timeout_at(deadline, async {
            stream.write_all(request).await?;
            stream.flush().await
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(wrap_stage(err, "write request", None)),
            Err(_) => Err(timeout_stage("write request", None)),
        }
    }
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    while cancel_rx.changed().await.is_ok() {
        if *cancel_rx.borrow() {
            return;
        }
    }
}

async fn send_meek_post(
    config: &MeekRequestConfig,
    cookie_value: &mut String,
    payload: &[u8],
    connection: &mut Option<MeekConnection>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> io::Result<Vec<u8>> {
    tokio::select! {
        biased;
        () = wait_cancelled(cancel_rx) => {
            *connection = None;
            Err(stage_error(
                "cancelled",
                None,
                io::ErrorKind::Interrupted,
                "meek request cancelled",
            ))
        }
        res = send_meek_post_inner(config, cookie_value, payload, connection) => res,
    }
}

async fn send_meek_post_inner(
    config: &MeekRequestConfig,
    cookie_value: &mut String,
    payload: &[u8],
    connection: &mut Option<MeekConnection>,
) -> io::Result<Vec<u8>> {
    let mut accumulated_body = Vec::new();
    let mut server_acknowledged = false;
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let deadline = tokio::time::Instant::now() + MEEK_REQUEST_TIMEOUT;
        let is_retry = attempt > 1;
        let received_len = accumulated_body.len();
        // Once the server has sent a valid response status line/headers it
        // must have processed (and relayed) the request payload, so retries
        // only send an empty body and resume the response with Range.
        let request_payload: &[u8] = if server_acknowledged { &[] } else { payload };
        let range_start = if is_retry { Some(received_len) } else { None };
        let request =
            build_post_request(config, cookie_value, request_payload, range_start);

        let head_result: io::Result<MeekResponseHead> = async {
            if connection.is_none() {
                match tokio::time::timeout_at(deadline, MeekConnection::connect(config)).await {
                    Ok(Ok(conn)) => *connection = Some(conn),
                    Ok(Err(err)) => return Err(err),
                    Err(_) => {
                        return Err(timeout_stage(
                            if config.use_https {
                                "tls handshake"
                            } else {
                                "connect"
                            },
                            None,
                        ))
                    }
                }
            }
            let conn = connection.as_mut().expect("connection initialized above");
            conn.write_request(&request, deadline).await?;
            read_meek_response_head(&mut conn.reader, &config.cookie_name, deadline).await
        }
        .await;
        let head = match head_result {
            Ok(head) => head,
            Err(err) => {
                // Drop the broken connection so the retry reconnects.
                *connection = None;
                if attempt >= MEEK_REQUEST_ATTEMPTS {
                    return Err(err);
                }
                tokio::time::sleep(MEEK_RETRY_DELAY).await;
                continue;
            }
        };

        let status = head.status;
        let status_ok = if is_retry {
            status == 200 || status == 206
        } else {
            status == 200
        };
        if !status_ok {
            // Non-200/206 (and unexpected status on the first attempt) are not
            // retried: the server/proxy answered definitively.
            *connection = None;
            return Err(stage_error(
                "read status",
                Some(status),
                io::ErrorKind::Other,
                "unexpected status",
            ));
        }
        if status == 206 {
            if let Some(header) = head.content_range.as_deref() {
                match parse_content_range_start(header) {
                    Some(start) if start == received_len => {}
                    Some(start) => {
                        *connection = None;
                        return Err(stage_error(
                            "read status",
                            Some(status),
                            io::ErrorKind::InvalidData,
                            format!(
                                "Content-Range start {start} does not match offset {received_len}"
                            ),
                        ));
                    }
                    None => {
                        *connection = None;
                        return Err(stage_error(
                            "read status",
                            Some(status),
                            io::ErrorKind::InvalidData,
                            "invalid Content-Range header",
                        ));
                    }
                }
            }
            // Note: the Psiphon server returns 206 without Content-Range;
            // validate the header when present, accept its absence (upstream
            // Go only checks the status code).
        }

        // Save the session cookie before reading the body so retries and the
        // next round use it even if the body fails halfway.
        if let Some(update) = head.cookie_update {
            *cookie_value = update;
        }
        server_acknowledged = true;

        let conn = connection.as_mut().expect("connection exists after head");
        let max_body_bytes = if status == 200 && is_retry && received_len > 0 {
            MAX_RESPONSE_BYTES
        } else {
            MAX_RESPONSE_BYTES.saturating_sub(received_len)
        };
        let mut body = Vec::new();
        let body_result = read_response_body_into(
            &mut conn.reader,
            head.content_length,
            head.chunked,
            deadline,
            status,
            max_body_bytes,
            &mut body,
        )
        .await;

        if let Err(err) = &body_result {
            if err.kind() == io::ErrorKind::InvalidData {
                *connection = None;
                return Err(body_result.unwrap_err());
            }
        }

        if status == 200 && is_retry && received_len > 0 {
            // Server ignored Range and sent the full 200 response. Skip the
            // prefix already accumulated to avoid duplicate delivery.
            if body_result.is_ok() && body.len() < received_len {
                *connection = None;
                return Err(stage_error(
                    "read body",
                    Some(status),
                    io::ErrorKind::InvalidData,
                    "200 response shorter than resumed offset",
                ));
            }
            let skip = received_len.min(body.len());
            let new_slice = &body[skip..];
            if accumulated_body
                .len()
                .checked_add(new_slice.len())
                .map_or(true, |total| total > MAX_RESPONSE_BYTES)
            {
                *connection = None;
                return Err(stage_error(
                    "read body",
                    Some(status),
                    io::ErrorKind::InvalidData,
                    "meek response too large",
                ));
            }
            accumulated_body.extend_from_slice(new_slice);
        } else {
            if accumulated_body
                .len()
                .checked_add(body.len())
                .map_or(true, |total| total > MAX_RESPONSE_BYTES)
            {
                *connection = None;
                return Err(stage_error(
                    "read body",
                    Some(status),
                    io::ErrorKind::InvalidData,
                    "meek response too large",
                ));
            }
            accumulated_body.extend_from_slice(&body);
        }

        if let Err(err) = body_result {
            *connection = None;
            if attempt >= MEEK_REQUEST_ATTEMPTS {
                return Err(err);
            }
            tokio::time::sleep(MEEK_RETRY_DELAY).await;
            continue;
        }
        if head.connection_close || head.close_delimited {
            // Server asked to close (or body was close-delimited); rebuild
            // before the next POST.
            *connection = None;
        }
        return Ok(accumulated_body);
    }
}

/// AsyncRead/AsyncWrite adapter over the meek polling task.
///
/// Writes are buffered through a duplex pipe consumed by the background task;
/// reads receive response payload chunks from the task via a channel.
pub struct MeekStream {
    write_half: DuplexStream,
    read_rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    pending_reads: VecDeque<io::Result<Vec<u8>>>,
    read_rx_closed: bool,
    read_buf: Vec<u8>,
    read_pos: usize,
    task: Option<JoinHandle<()>>,
    cancel_tx: watch::Sender<bool>,
    write_drained_rx: Option<oneshot::Receiver<()>>,
    shutdown_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    write_shutdown_done: bool,
    write_drained_done: bool,
}

impl Drop for MeekStream {
    fn drop(&mut self) {
        // Drop means the caller can neither write nor read anymore: signal
        // immediate cancellation and abort the background task so any
        // in-flight connect/TLS/POST/retry terminates promptly. Graceful write
        // draining happens separately via `AsyncWrite::poll_shutdown`.
        let _ = self.cancel_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl AsyncRead for MeekStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let remaining = &this.read_buf[this.read_pos..];
                let n = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if let Some(item) = this.pending_reads.pop_front() {
                match item {
                    Ok(chunk) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        this.read_buf = chunk;
                        this.read_pos = 0;
                        continue;
                    }
                    Err(err) => return Poll::Ready(Err(err)),
                }
            }
            if this.read_rx_closed {
                return Poll::Ready(Ok(()));
            }
            match this.read_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.read_rx_closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    this.read_buf = chunk;
                    this.read_pos = 0;
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
            }
        }
    }
}

impl AsyncWrite for MeekStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.write_half).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.write_half).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_shutdown_done {
            match Pin::new(&mut self.write_half).poll_shutdown(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => self.write_shutdown_done = true,
            }
        }
        if self.write_drained_done {
            return Poll::Ready(Ok(()));
        }
        if self.shutdown_deadline.is_none() {
            self.shutdown_deadline =
                Some(Box::pin(tokio::time::sleep(MEEK_SHUTDOWN_TIMEOUT)));
        }

        // Drain downstream responses into `pending_reads` while waiting for
        // upstream writes to drain so a full `downstream_tx` channel cannot
        // deadlock `meek_task` against `poll_shutdown`.
        if !self.read_rx_closed {
            while let Poll::Ready(item) = self.read_rx.poll_recv(cx) {
                match item {
                    Some(chunk) => self.pending_reads.push_back(chunk),
                    None => {
                        self.read_rx_closed = true;
                        break;
                    }
                }
            }
        }

        if let Some(rx) = self.write_drained_rx.as_mut() {
            if Pin::new(rx).poll(cx).is_ready() {
                self.write_drained_rx = None;
                self.write_drained_done = true;
                self.shutdown_deadline = None;
                return Poll::Ready(Ok(()));
            }
        } else {
            self.write_drained_done = true;
            self.shutdown_deadline = None;
            return Poll::Ready(Ok(()));
        }

        if self
            .shutdown_deadline
            .as_mut()
            .expect("shutdown deadline initialized above")
            .as_mut()
            .poll(cx)
            .is_ready()
        {
            // Upstream write drain did not finish within the drain budget (for
            // example it is stuck in a stalled POST); cancel/abort as last
            // resort.
            let _ = self.cancel_tx.send(true);
            if let Some(task) = self.task.take() {
                task.abort();
            }
            self.write_drained_rx = None;
            self.write_drained_done = true;
            self.shutdown_deadline = None;
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

async fn meek_task(
    config: MeekRequestConfig,
    mut cookie_value: String,
    mut upstream: DuplexStream,
    downstream_tx: mpsc::Sender<io::Result<Vec<u8>>>,
    mut cancel_rx: watch::Receiver<bool>,
    mut write_drained_tx: Option<oneshot::Sender<()>>,
) {
    let mut read_buf = vec![0u8; MEEK_MAX_REQUEST_PAYLOAD_LENGTH];
    let mut connection: Option<MeekConnection> = None;
    let mut upstream_eof = false;
    let mut half_close_idle_since: Option<tokio::time::Instant> = None;

    loop {
        if *cancel_rx.borrow() || downstream_tx.is_closed() {
            break;
        }

        let payload = if !upstream_eof {
            tokio::select! {
                biased;
                () = wait_cancelled(&mut cancel_rx) => break,
                () = downstream_tx.closed() => break,
                read_res = tokio::time::timeout(
                    MEEK_POLL_INTERVAL,
                    upstream.read(&mut read_buf),
                ) => {
                    match read_res {
                        Ok(Ok(0)) => {
                            upstream_eof = true;
                            half_close_idle_since = Some(tokio::time::Instant::now());
                            if let Some(tx) = write_drained_tx.take() {
                                let _ = tx.send(());
                            }
                            continue;
                        }
                        Ok(Ok(n)) => read_buf[..n].to_vec(),
                        Ok(Err(err)) => {
                            tokio::select! {
                                biased;
                                () = wait_cancelled(&mut cancel_rx) => {}
                                _ = downstream_tx.send(Err(err)) => {}
                            }
                            break;
                        }
                        Err(_) => Vec::new(),
                    }
                }
            }
        } else {
            if let Some(since) = half_close_idle_since {
                if since.elapsed() >= MEEK_HALF_CLOSE_IDLE_TIMEOUT {
                    break;
                }
            }
            tokio::select! {
                biased;
                () = wait_cancelled(&mut cancel_rx) => break,
                () = downstream_tx.closed() => break,
                () = tokio::time::sleep(MEEK_POLL_INTERVAL) => {}
            }
            Vec::new()
        };

        let result = tokio::select! {
            biased;
            () = downstream_tx.closed() => break,
            res = send_meek_post(
                &config,
                &mut cookie_value,
                &payload,
                &mut connection,
                &mut cancel_rx,
            ) => res,
        };

        match result {
            Ok(body) => {
                if !body.is_empty() {
                    if upstream_eof {
                        half_close_idle_since = Some(tokio::time::Instant::now());
                    }
                    tokio::select! {
                        biased;
                        () = wait_cancelled(&mut cancel_rx) => break,
                        send_res = downstream_tx.send(Ok(body)) => {
                            if send_res.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            Err(err) => {
                if *cancel_rx.borrow() || downstream_tx.is_closed() {
                    break;
                }
                tokio::select! {
                    biased;
                    () = wait_cancelled(&mut cancel_rx) => {}
                    _ = downstream_tx.send(Err(err)) => {}
                }
                break;
            }
        }
    }
}

/// Unfronted meek dialer implementing [`TcpDialer`].
///
/// `dial_tcp` ignores the destination address and dials
/// `entry.ipAddress:entry.meekServerPort`; plain HTTP or HTTPS is selected by
/// `use_https`. The returned stream carries the OSSH byte stream and the
/// [`crate::instance::Instance`] applies `ObfuscatedSshStream` on top.
///
/// Defaults:
/// * `sni = None` -> dial with the server IP as the TLS `ServerName`, which
///   omits the SNI extension (upstream default for untransformed unfronted
///   meek HTTPS).
/// * `host_mode = Ip` for plain HTTP and `Sni` for HTTPS (upstream unfronted
///   meek HTTPS always uses a hostname Host header; when `sni` is `None`,
///   `host_mode = Sni` falls back to [`TlsOsshDialer::DEFAULT_SNI`]).
/// * `alpn = ["http/1.1"]` (matching the direct unfronted meek HTTPS server
///   `NextProtos: ["http/1.1"]`).
pub struct MeekDialer {
    pub entry: Arc<ServerEntry>,
    pub use_https: bool,
    pub sni: Option<String>,
    pub host_mode: MeekHostHeaderMode,
    pub alpn: Vec<String>,
}

impl MeekDialer {
    /// ALPN protocol offered by default for meek HTTPS.
    pub const DEFAULT_ALPN: &'static str = "http/1.1";

    pub fn new(entry: Arc<ServerEntry>, use_https: bool, sni: Option<String>) -> Self {
        Self {
            entry,
            use_https,
            sni,
            host_mode: if use_https {
                MeekHostHeaderMode::Sni
            } else {
                MeekHostHeaderMode::Ip
            },
            alpn: vec![Self::DEFAULT_ALPN.to_string()],
        }
    }

    pub fn with_host_mode(mut self, host_mode: MeekHostHeaderMode) -> Self {
        self.host_mode = host_mode;
        self
    }

    pub fn with_alpn(mut self, alpn: Vec<String>) -> Self {
        self.alpn = alpn;
        self
    }

    /// Whether passthrough messages use the 20-minute time factor for this
    /// dialer's entry and protocol (`!ProtocolUsesLegacyPassthrough`).
    pub fn passthrough_use_time_factor(&self) -> bool {
        !self
            .entry
            .protocol_uses_legacy_passthrough(self.protocol())
    }

    fn protocol(&self) -> Protocol {
        if self.use_https {
            Protocol::UnfrontedMeekHttps
        } else {
            Protocol::UnfrontedMeek
        }
    }

    async fn dial_inner(&self) -> io::Result<BoxStream> {
        let protocol = self.protocol();
        let port = self.entry.dial_port(protocol).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "server entry has no meek dial port",
            )
        })?;
        let cookie = make_meek_cookie(&self.entry, protocol.as_str())?;
        let sni = self
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let host_header = host_header_value(
            self.entry.ip_address,
            port,
            self.use_https,
            self.host_mode,
            sni.as_deref(),
        );
        let config = MeekRequestConfig {
            entry: Arc::clone(&self.entry),
            protocol,
            use_https: self.use_https,
            sni,
            host_header,
            alpn: self.alpn.clone(),
            cookie_name: cookie.name,
            port,
        };

        let (write_half, task_read_half) = tokio::io::duplex(256 * 1024);
        let (downstream_tx, downstream_rx) = mpsc::channel(32);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (write_drained_tx, write_drained_rx) = oneshot::channel();
        let task = tokio::spawn(meek_task(
            config,
            cookie.value,
            task_read_half,
            downstream_tx,
            cancel_rx,
            Some(write_drained_tx),
        ));
        Ok(Box::new(MeekStream {
            write_half,
            read_rx: downstream_rx,
            pending_reads: VecDeque::new(),
            read_rx_closed: false,
            read_buf: Vec::new(),
            read_pos: 0,
            task: Some(task),
            cancel_tx,
            write_drained_rx: Some(write_drained_rx),
            shutdown_deadline: None,
            write_shutdown_done: false,
            write_drained_done: false,
        }) as BoxStream)
    }
}

impl TcpDialer for MeekDialer {
    fn dial_tcp<'a>(&'a self, _dst: SocketAddr) -> TcpDialFuture<'a> {
        Box::pin(async move { self.dial_inner().await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ossh::parse_client_preamble;

    fn hex_fixed<const N: usize>(value: &str) -> [u8; N] {
        let bytes = hex::decode(value).unwrap();
        bytes.as_slice().try_into().unwrap()
    }

    #[test]
    fn nacl_box_matches_go_known_answer_vectors() {
        // Generated with Go: golang.org/x/crypto/nacl/box, all-zero nonce.
        // Vectors are hard-coded from /tmp/meek_kat.go output.
        struct Vector {
            eph_priv: &'static str,
            eph_pub: &'static str,
            srv_priv: &'static str,
            srv_pub: &'static str,
            plain: &'static str,
            box_hex: &'static str,
        }
        let vectors = [
            Vector {
                eph_priv: "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                eph_pub: "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                srv_priv: "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                srv_pub: "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                plain: r#"{"v":4,"t":"UNFRONTED-MEEK-OSSH"}"#,
                box_hex: "734114207e5d35f59f593840a99456267df2544552f732e65d1e11c48c8d7f0ceb60a5579116a6b54b08b9309ab36d1f57",
            },
            Vector {
                eph_priv: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                eph_pub: "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c",
                srv_priv: "f8efb3e5a1c2d4e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e",
                srv_pub: "f90feb2549e9352e6f62c9d4fc2019d206438ec97a9935128dc234a71ea3da5d",
                plain: "The quick brown fox jumps over the lazy dog, 16-byte tag check!",
                box_hex: "9680e26c35197fd94dacb6192fc0055b198d4b9f7756775b6131de822264b3967c0abf7bb17ac581dc0272434fd221521da59c9dfaef2afa5ccfc16d8001fefeb4cb236e427644f25f8351bdec9010",
            },
        ];
        for vector in vectors {
            let eph_priv: [u8; 32] = hex_fixed(vector.eph_priv);
            let srv_pub: [u8; 32] = hex_fixed(vector.srv_pub);
            let srv_priv: [u8; 32] = hex_fixed(vector.srv_priv);
            let (eph_pub, sealed) =
                box_seal_with_ephemeral(vector.plain.as_bytes(), &srv_pub, &eph_priv);
            assert_eq!(hex::encode(eph_pub), vector.eph_pub);
            assert_eq!(hex::encode(&sealed), vector.box_hex);
            let opened = box_open_zero_nonce(&sealed, &eph_pub, &srv_priv).unwrap();
            assert_eq!(opened, vector.plain.as_bytes());

            // Tampering with the tag must fail authentication.
            let mut tampered = sealed.clone();
            tampered[0] ^= 1;
            assert!(box_open_zero_nonce(&tampered, &eph_pub, &srv_priv).is_none());
        }
    }

    #[test]
    fn cookie_round_trips_through_server_side_decode() {
        let mut srv_priv = [0u8; 32];
        getrandom::fill(&mut srv_priv).unwrap();
        let srv_pub = MontgomeryPoint::mul_base_clamped(srv_priv).to_bytes();
        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","meekServerPort":443,"meekCookieEncryptionPublicKey":"{}","meekObfuscatedKey":"meek-obfuscation-key"}}"#,
            BASE64.encode(srv_pub)
        ))
        .unwrap();

        for (protocol, expected_t) in [
            (Protocol::UnfrontedMeek, "UNFRONTED-MEEK-OSSH"),
            (Protocol::UnfrontedMeekHttps, "UNFRONTED-MEEK-HTTPS-OSSH"),
        ] {
            let cookie = make_meek_cookie(&entry, protocol.as_str()).unwrap();
            assert_eq!(cookie.name.len(), 1);
            assert!(cookie.name.as_bytes()[0].is_ascii_uppercase());

            let decoded = BASE64.decode(&cookie.value).unwrap();
            // Server view: parse OSSH preamble, deobfuscate remainder, split
            // ephemeral public key, then open NaCl box and parse JSON.
            let mut parsed = parse_client_preamble(&decoded, "meek-obfuscation-key").unwrap();
            assert_eq!(parsed.prefix_spec_name, None);
            assert!(parsed.consumed < decoded.len());
            let mut remainder = decoded[parsed.consumed..].to_vec();
            parsed.c2s_cipher.apply_keystream(&mut remainder);
            assert!(remainder.len() > 32 + 16);
            let eph_pub: [u8; 32] = remainder[..32].try_into().unwrap();
            let opened = box_open_zero_nonce(&remainder[32..], &eph_pub, &srv_priv).unwrap();
            let expected_json = format!(r#"{{"v":4,"t":"{expected_t}"}}"#);
            assert_eq!(String::from_utf8(opened.clone()).unwrap(), expected_json);
            let value: serde_json::Value = serde_json::from_slice(&opened).unwrap();
            assert_eq!(value["v"], 4);
            assert_eq!(value["t"], expected_t);
            assert!(value.get("p").is_none());
            assert!(value.get("e").is_none());
        }
    }

    fn test_entry(port: u16) -> ServerEntry {
        let srv_pub = MontgomeryPoint::mul_base_clamped([7u8; 32]).to_bytes();
        ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","meekServerPort":{port},"meekCookieEncryptionPublicKey":"{}","meekObfuscatedKey":"meek-obfuscation-key","capabilities":["UNFRONTED-MEEK","ssh-api-requests"]}}"#,
            BASE64.encode(srv_pub)
        ))
        .unwrap()
    }

    struct TestRequest {
        cookie: String,
        body: Vec<u8>,
        range: Option<String>,
    }

    async fn read_test_request_parts(sock: &mut TcpStream) -> Option<TestRequest> {
        let mut header = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match sock.read(&mut byte).await {
                Ok(0) => return None,
                Ok(_) => header.push(byte[0]),
                Err(_) => return None,
            }
            if header.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&header);
        let mut content_length = 0usize;
        let mut cookie = None;
        let mut range = None;
        for line in text.lines() {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim().to_ascii_lowercase();
                let value = value.trim().to_string();
                if name == "content-length" {
                    content_length = value.parse().unwrap_or(0);
                } else if name == "cookie" {
                    cookie = Some(value);
                } else if name == "range" {
                    range = Some(value);
                }
            }
        }
        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            sock.read_exact(&mut body).await.ok()?;
        }
        Some(TestRequest {
            cookie: cookie.unwrap_or_default(),
            body,
            range,
        })
    }

    async fn read_test_request(sock: &mut TcpStream) -> Option<(String, Vec<u8>)> {
        let request = read_test_request_parts(sock).await?;
        Some((request.cookie, request.body))
    }

    async fn write_test_response(sock: &mut TcpStream, body: &[u8]) {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        );
        sock.write_all(header.as_bytes()).await.unwrap();
        sock.write_all(body).await.unwrap();
        sock.flush().await.unwrap();
    }

    async fn write_partial_test_response(
        sock: &mut TcpStream,
        declared_len: usize,
        partial_body: &[u8],
        extra_headers: &str,
    ) {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {declared_len}\r\n{extra_headers}Connection: keep-alive\r\n\r\n"
        );
        sock.write_all(header.as_bytes()).await.unwrap();
        sock.write_all(partial_body).await.unwrap();
        sock.flush().await.unwrap();
    }

    #[tokio::test]
    async fn meek_stream_round_trips_and_polls_for_delayed_downstream() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Only one connection is ever accepted: every POST in the polling
            // task must reuse this keep-alive connection.
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut seen_cookie: Option<String> = None;
            let mut echo_time: Option<std::time::Instant> = None;
            let mut delayed_sent = false;
            let mut empty_polls = 0usize;
            let mut requests = 0usize;
            loop {
                let Some((cookie, body)) = read_test_request(&mut sock).await else {
                    break;
                };
                requests += 1;
                assert!(!cookie.is_empty(), "every request must carry the cookie");
                match &seen_cookie {
                    Some(previous) => assert_eq!(previous, &cookie, "cookie must stay fixed"),
                    None => seen_cookie = Some(cookie),
                }
                let response_body = if !body.is_empty() {
                    echo_time = Some(std::time::Instant::now());
                    body
                } else if !delayed_sent
                    && empty_polls >= 1
                    && echo_time
                        .map(|t| t.elapsed() >= Duration::from_millis(150))
                        .unwrap_or(false)
                {
                    delayed_sent = true;
                    b"delayed".to_vec()
                } else {
                    if body.is_empty() {
                        empty_polls += 1;
                    }
                    Vec::new()
                };
                write_test_response(&mut sock, &response_body).await;
                if delayed_sent {
                    break;
                }
            }
            requests
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();

        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"hello");

        // No upstream written: the background task's empty polls must fetch
        // the delayed downstream payload.
        let mut delayed = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut delayed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&delayed, b"delayed");

        drop(stream);
        let requests = server.await.unwrap();
        assert!(
            requests >= 3,
            "expected hello POST plus empty polls on the same connection, got {requests}"
        );
    }

    #[tokio::test]
    async fn meek_stream_reconnects_and_retries_request_after_peer_close() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // First connection: answer the first POST, read the next request,
            // then close the connection without responding.
            let (mut sock1, _) = listener.accept().await.unwrap();
            let Some((_cookie, body)) = read_test_request(&mut sock1).await else {
                panic!("missing first request");
            };
            assert_eq!(&body, b"first");
            write_test_response(&mut sock1, b"one").await;
            let next = read_test_request(&mut sock1).await;
            assert!(next.is_some(), "expected a follow-up POST before close");
            drop(sock1);

            // Second connection: accept the retried request and later POSTs.
            let (mut sock2, _) = listener.accept().await.unwrap();
            loop {
                let Some((_cookie, body)) = read_test_request(&mut sock2).await else {
                    break;
                };
                if body.is_empty() {
                    write_test_response(&mut sock2, b"").await;
                } else {
                    write_test_response(&mut sock2, b"two").await;
                    break;
                }
            }
            2usize
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();

        stream.write_all(b"first").await.unwrap();
        stream.flush().await.unwrap();
        let mut first = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first, b"one");

        stream.write_all(b"second").await.unwrap();
        stream.flush().await.unwrap();
        let mut second = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut second))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&second, b"two");

        drop(stream);
        let accepted = server.await.unwrap();
        assert_eq!(accepted, 2);
    }

    #[tokio::test]
    async fn meek_stream_reports_non_200_without_retry() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_test_request(&mut sock).await;
            sock.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            // Confirm the client does not reconnect with a retry.
            let retried = tokio::time::timeout(
                Duration::from_millis(250),
                listener.accept(),
            )
            .await
            .is_ok();
            retried
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap();
        assert!(
            result.is_err(),
            "non-200 must surface as a stream error"
        );
        let err = result.unwrap_err();
        let message = err.to_string();
        assert!(message.contains("read status"), "{message}");
        assert!(message.contains("500"), "{message}");
        drop(stream);
        let retried = server.await.unwrap();
        assert!(!retried, "non-200/206 must not trigger a retry");
    }

    #[tokio::test]
    async fn meek_stream_resumes_partial_body_with_range_206() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock1, _) = listener.accept().await.unwrap();
            let first = read_test_request_parts(&mut sock1).await.unwrap();
            assert_eq!(&first.body, b"hello");
            assert_eq!(first.range, None);
            write_partial_test_response(&mut sock1, 10, b"hello", "").await;
            drop(sock1);

            let (mut sock2, _) = listener.accept().await.unwrap();
            let second = read_test_request_parts(&mut sock2).await.unwrap();
            assert!(
                second.body.is_empty(),
                "retry after response headers must omit request payload"
            );
            assert_eq!(second.range.as_deref(), Some("bytes=5-"));
            sock2
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nworld",
                )
                .await
                .unwrap();
            sock2.flush().await.unwrap();
            2usize
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut resumed = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut resumed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resumed, b"helloworld");
        drop(stream);
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn meek_stream_retry_accepts_200_and_skips_already_received_prefix() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock1, _) = listener.accept().await.unwrap();
            let first = read_test_request_parts(&mut sock1).await.unwrap();
            assert_eq!(&first.body, b"hello");
            write_partial_test_response(&mut sock1, 10, b"hello", "").await;
            drop(sock1);

            let (mut sock2, _) = listener.accept().await.unwrap();
            let second = read_test_request_parts(&mut sock2).await.unwrap();
            assert!(second.body.is_empty());
            assert_eq!(second.range.as_deref(), Some("bytes=5-"));
            // Server ignores Range and returns the full 200 body again.
            let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 10\r\nConnection: keep-alive\r\n\r\n".to_vec();
            response.extend_from_slice(b"helloworld");
            sock2.write_all(&response).await.unwrap();
            sock2.flush().await.unwrap();
            2usize
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut body = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&body, b"helloworld");
        drop(stream);
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn meek_stream_rejects_206_with_mismatched_content_range_start() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock1, _) = listener.accept().await.unwrap();
            let _ = read_test_request_parts(&mut sock1).await.unwrap();
            write_partial_test_response(&mut sock1, 10, b"hello", "").await;
            drop(sock1);

            let (mut sock2, _) = listener.accept().await.unwrap();
            let second = read_test_request_parts(&mut sock2).await.unwrap();
            assert_eq!(second.range.as_deref(), Some("bytes=5-"));
            sock2
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nworld",
                )
                .await
                .unwrap();
            sock2.flush().await.unwrap();
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap();
        let err = result.unwrap_err();
        let message = err.to_string();
        assert!(message.contains("Content-Range start 4"), "{message}");
        drop(stream);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn meek_stream_uses_set_cookie_after_body_failure_for_retry_and_next_round() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock1, _) = listener.accept().await.unwrap();
            let first = read_test_request_parts(&mut sock1).await.unwrap();
            let cookie_name = first.cookie.split_once('=').unwrap().0.to_string();
            assert_eq!(&first.body, b"hello");
            let set_cookie = format!("Set-Cookie: {cookie_name}=session123; Path=/\r\n");
            write_partial_test_response(&mut sock1, 10, b"hello", &set_cookie).await;
            drop(sock1);

            let expected_cookie = format!("{cookie_name}=session123");
            let (mut sock2, _) = listener.accept().await.unwrap();
            let second = read_test_request_parts(&mut sock2).await.unwrap();
            assert_eq!(
                second.cookie, expected_cookie,
                "retry must use the Set-Cookie session value"
            );
            assert!(
                second.body.is_empty(),
                "retry after response headers must omit request payload"
            );
            assert_eq!(second.range.as_deref(), Some("bytes=5-"));
            sock2
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nworld",
                )
                .await
                .unwrap();
            sock2.flush().await.unwrap();

            loop {
                let request = match read_test_request_parts(&mut sock2).await {
                    Some(request) => request,
                    None => break,
                };
                assert_eq!(
                    request.cookie, expected_cookie,
                    "next round must keep the Set-Cookie session value"
                );
                if request.body == b"next" {
                    write_test_response(&mut sock2, b"ok").await;
                    break;
                }
                write_test_response(&mut sock2, b"").await;
            }
            2usize
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut resumed = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut resumed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resumed, b"helloworld");

        stream.write_all(b"next").await.unwrap();
        stream.flush().await.unwrap();
        let mut next = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut next))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&next, b"ok");
        drop(stream);
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn meek_stream_shutdown_drains_current_post_and_buffered_writes() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        let final_received = Arc::new(AtomicBool::new(false));
        let final_received_server = Arc::clone(&final_received);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let first = read_test_request_parts(&mut sock).await.unwrap();
            assert_eq!(&first.body, b"hello");
            write_test_response(&mut sock, b"one").await;
            loop {
                let request = match read_test_request_parts(&mut sock).await {
                    Some(request) => request,
                    None => break,
                };
                if request.body == b"final" {
                    final_received_server.store(true, AtomicOrdering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    write_test_response(&mut sock, b"done").await;
                    break;
                }
                write_test_response(&mut sock, b"").await;
            }
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut first = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first, b"one");

        stream.write_all(b"final").await.unwrap();
        stream.flush().await.unwrap();
        let start = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(3), stream.shutdown())
            .await
            .unwrap()
            .unwrap();
        let elapsed = start.elapsed();
        assert!(
            final_received.load(AtomicOrdering::SeqCst),
            "shutdown must wait for the in-flight POST to be sent"
        );
        assert!(
            elapsed >= Duration::from_millis(150),
            "shutdown must wait for the current POST to complete, elapsed {elapsed:?}"
        );
        // The response from the drained POST is still readable after shutdown.
        let mut done = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut done))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&done, b"done");
        drop(stream);
        server.await.unwrap();
    }

    fn test_entry_with_capability(port: u16, capability: &str) -> ServerEntry {
        let srv_pub = MontgomeryPoint::mul_base_clamped([7u8; 32]).to_bytes();
        ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","meekServerPort":{port},"meekCookieEncryptionPublicKey":"{}","meekObfuscatedKey":"meek-obfuscation-key","capabilities":["{capability}"]}}"#,
            BASE64.encode(srv_pub)
        ))
        .unwrap()
    }

    #[test]
    fn dialer_defaults_and_host_header_modes() {
        let https_v2 = Arc::new(test_entry_with_capability(
            443,
            "UNFRONTED-MEEK-HTTPS-PASSTHROUGH-v2",
        ));
        let dialer = MeekDialer::new(Arc::clone(&https_v2), true, None);
        assert_eq!(dialer.host_mode, MeekHostHeaderMode::Sni);
        assert_eq!(dialer.alpn, vec!["http/1.1".to_string()]);
        assert!(dialer.passthrough_use_time_factor());

        let https_legacy = Arc::new(test_entry_with_capability(
            443,
            "UNFRONTED-MEEK-HTTPS-PASSTHROUGH",
        ));
        let legacy = MeekDialer::new(https_legacy, true, None);
        assert!(!legacy.passthrough_use_time_factor());

        let https_plain =
            Arc::new(test_entry_with_capability(443, "UNFRONTED-MEEK-HTTPS"));
        let plain = MeekDialer::new(https_plain, true, None);
        assert!(plain.passthrough_use_time_factor());

        let http = MeekDialer::new(Arc::new(test_entry(80)), false, None);
        assert_eq!(http.host_mode, MeekHostHeaderMode::Ip);
        assert_eq!(http.alpn, vec!["http/1.1".to_string()]);
        assert!(http.passthrough_use_time_factor());

        let custom = MeekDialer::new(Arc::new(test_entry(443)), true, Some("sni.example".into()))
            .with_host_mode(MeekHostHeaderMode::Ip)
            .with_alpn(vec!["h2".into(), "http/1.1".into()]);
        assert_eq!(custom.host_mode, MeekHostHeaderMode::Ip);
        assert_eq!(custom.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);

        assert_eq!(
            host_header_value(
                "127.0.0.1".parse().unwrap(),
                443,
                true,
                MeekHostHeaderMode::Sni,
                None
            ),
            TlsOsshDialer::DEFAULT_SNI
        );
        assert_eq!(
            host_header_value(
                "127.0.0.1".parse().unwrap(),
                8443,
                true,
                MeekHostHeaderMode::Sni,
                Some("name.example")
            ),
            "name.example:8443"
        );
        assert_eq!(
            host_header_value(
                "127.0.0.1".parse().unwrap(),
                8443,
                true,
                MeekHostHeaderMode::Ip,
                Some("name.example")
            ),
            "127.0.0.1:8443"
        );
        assert_eq!(
            host_header_value(
                "127.0.0.1".parse().unwrap(),
                80,
                false,
                MeekHostHeaderMode::Ip,
                None
            ),
            "127.0.0.1"
        );
    }

    async fn write_chunked_response(sock: &mut TcpStream, chunks: &[&[u8]]) {
        let mut response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
                .to_vec();
        for chunk in chunks {
            response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            response.extend_from_slice(chunk);
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"0\r\nX-Trailer: ignored\r\n\r\n");
        sock.write_all(&response).await.unwrap();
        sock.flush().await.unwrap();
    }

    #[tokio::test]
    async fn meek_stream_reuses_connection_after_chunked_response_with_trailer() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (_, body) = read_test_request(&mut sock).await.unwrap();
            assert_eq!(&body, b"one");
            write_chunked_response(&mut sock, &[b"he", b"llo"]).await;
            let (_, body) = read_test_request(&mut sock).await.unwrap();
            assert_eq!(&body, b"two");
            write_chunked_response(&mut sock, &[b"wor", b"ld"]).await;
            2usize
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();

        stream.write_all(b"one").await.unwrap();
        stream.flush().await.unwrap();
        let mut first = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first, b"hello");

        stream.write_all(b"two").await.unwrap();
        stream.flush().await.unwrap();
        let mut second = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut second))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&second, b"world");

        drop(stream);
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn meek_truncated_body_error_reports_read_body_and_status() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..MEEK_REQUEST_ATTEMPTS {
                let (mut sock, _) = listener.accept().await.unwrap();
                if read_test_request(&mut sock).await.is_none() {
                    continue;
                }
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\nshort",
                )
                .await
                .unwrap();
                sock.flush().await.unwrap();
                drop(sock);
            }
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .unwrap();
        let err = result.unwrap_err();
        let message = err.to_string();
        assert!(message.contains("read body"), "{message}");
        assert!(message.contains("HTTP 200"), "{message}");
        drop(stream);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn meek_write_failure_reports_write_request_stage() {
        let (client, peer) = tokio::io::duplex(64);
        drop(peer);
        let mut conn = MeekConnection {
            reader: BufReader::new(Box::new(client) as BoxStream),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let err = conn
            .write_request(b"POST / HTTP/1.1\r\nHost: x\r\n\r\n", deadline)
            .await
            .err()
            .unwrap();
        let message = err.to_string();
        assert!(message.contains("write request"), "{message}");
    }

    #[tokio::test]
    async fn meek_tls_handshake_failure_reports_stage() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            drop(sock);
        });
        let entry = Arc::new(test_entry(addr.port()));
        let config = MeekRequestConfig {
            entry,
            protocol: Protocol::UnfrontedMeekHttps,
            use_https: true,
            sni: None,
            host_header: "www.example.com".to_string(),
            alpn: vec!["http/1.1".to_string()],
            cookie_name: "A".to_string(),
            port: addr.port(),
        };
        let err = MeekConnection::connect(&config).await.err().unwrap();
        let message = err.to_string();
        assert!(message.contains("tls handshake"), "{message}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn meek_stream_drop_cancels_blackhole_request_promptly() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (req_seen_tx, req_seen_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_test_request_parts(&mut sock).await.unwrap();
            assert_eq!(&req.body, b"hello");
            let _ = req_seen_tx.send(());
            // Blackhole: never respond; wait until the client closes the TCP
            // connection because the background task was cancelled on Drop.
            let mut buf = [0u8; 16];
            let closed_at = match tokio::time::timeout(
                Duration::from_secs(2),
                sock.read(&mut buf),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => std::time::Instant::now(),
                other => panic!("expected blackhole socket EOF after Drop, got {other:?}"),
            };
            // Ensure no orphan retry reconnects after Drop.
            let retried = tokio::time::timeout(
                Duration::from_millis(300),
                listener.accept(),
            )
            .await
            .is_ok();
            (closed_at, retried)
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), req_seen_rx)
            .await
            .unwrap()
            .unwrap();
        let dropped_at = std::time::Instant::now();
        drop(stream);

        let (closed_at, retried) = server.await.unwrap();
        let elapsed = closed_at.saturating_duration_since(dropped_at);
        assert!(
            elapsed < Duration::from_millis(500),
            "Drop must cancel in-flight blackhole POST promptly, elapsed {elapsed:?}"
        );
        assert!(!retried, "Drop must not spawn orphan retry connections");
    }

    #[tokio::test]
    async fn meek_stream_shutdown_does_not_deadlock_when_downstream_full() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (ack_tx, mut ack_rx) = mpsc::unbounded_channel::<usize>();
        let expected = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let expected_server = Arc::clone(&expected);

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut seq = 0usize;
            loop {
                let Some(req) = read_test_request_parts(&mut sock).await else {
                    break;
                };
                if req.body == b"final" {
                    let resp = b"DONE".to_vec();
                    expected_server.lock().unwrap().extend_from_slice(&resp);
                    write_test_response(&mut sock, &resp).await;
                    break;
                }
                let resp = format!("m{seq:03}").into_bytes();
                expected_server.lock().unwrap().extend_from_slice(&resp);
                write_test_response(&mut sock, &resp).await;
                let _ = ack_tx.send(seq);
                seq += 1;
            }
            seq
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();

        // Pump 33 responses without calling `stream.read(...)` so all 32 slots
        // of the downstream channel are filled and response #33 blocks
        // `meek_task` inside `downstream_tx.send(...)`.
        for _ in 0..33 {
            stream.write_all(b"p").await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), ack_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
        // Let response #33 enter `downstream_tx.send(...)`.
        tokio::time::sleep(Duration::from_millis(20)).await;

        stream.write_all(b"final").await.unwrap();
        stream.flush().await.unwrap();
        let start = std::time::Instant::now();
        // Must complete well below MEEK_SHUTDOWN_TIMEOUT (5s) without deadlocking.
        tokio::time::timeout(Duration::from_secs(2), stream.shutdown())
            .await
            .expect("shutdown deadlocked while downstream channel was full")
            .unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "shutdown took too long: {:?}",
            start.elapsed()
        );

        let sent_count = server.await.unwrap();
        assert!(sent_count >= 33);
        let want = expected.lock().unwrap().clone();
        assert!(want.ends_with(b"DONE"));
        let mut got = vec![0u8; want.len()];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, want, "buffered downstream data must not be lost");
        drop(stream);
    }

    #[tokio::test]
    async fn meek_stream_half_close_receives_delayed_response_after_shutdown() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown_done = Arc::new(tokio::sync::Notify::new());
        let shutdown_done_server = Arc::clone(&shutdown_done);

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let first = read_test_request_parts(&mut sock).await.unwrap();
            assert_eq!(&first.body, b"req");
            write_test_response(&mut sock, b"ack").await;

            // Wait until the client's `shutdown()` has already returned, then
            // reply with a delayed payload on the next empty poll.
            shutdown_done_server.notified().await;
            let poll = read_test_request_parts(&mut sock).await.unwrap();
            assert!(poll.body.is_empty());
            write_test_response(&mut sock, b"delayed-after-eof").await;
        });

        let entry = Arc::new(test_entry(addr.port()));
        let dialer = MeekDialer::new(entry, false, None);
        let mut stream = dialer.dial_tcp(addr).await.unwrap();

        stream.write_all(b"req").await.unwrap();
        stream.flush().await.unwrap();
        let mut ack = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ack, b"ack");

        tokio::time::timeout(Duration::from_secs(2), stream.shutdown())
            .await
            .unwrap()
            .unwrap();
        shutdown_done.notify_one();

        let mut delayed = [0u8; 17];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut delayed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&delayed, b"delayed-after-eof");
        drop(stream);
        server.await.unwrap();
    }

    struct MockCloseDelimitedStream {
        response: Vec<u8>,
        pos: usize,
        fail_with_unexpected_eof: bool,
    }

    impl AsyncRead for MockCloseDelimitedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.pos < this.response.len() {
                let remaining = &this.response[this.pos..];
                let n = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.fail_with_unexpected_eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed connection without sending TLS close_notify",
                )));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for MockCloseDelimitedStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn meek_close_delimited_unexpected_eof_triggers_range_retry() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let retry = read_test_request_parts(&mut sock).await.unwrap();
            assert!(retry.body.is_empty());
            assert_eq!(retry.range.as_deref(), Some("bytes=5-"));
            sock.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: close\r\n\r\nworld",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
        });

        let entry = Arc::new(test_entry(addr.port()));
        let config = MeekRequestConfig {
            entry,
            protocol: Protocol::UnfrontedMeek,
            use_https: false,
            sni: None,
            host_header: format!("127.0.0.1:{}", addr.port()),
            alpn: vec!["http/1.1".to_string()],
            cookie_name: "A".to_string(),
            port: addr.port(),
        };
        let mock = MockCloseDelimitedStream {
            response: b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello".to_vec(),
            pos: 0,
            fail_with_unexpected_eof: true,
        };
        let mut connection = Some(MeekConnection {
            reader: BufReader::new(Box::new(mock) as BoxStream),
        });
        let mut cookie = "cookie".to_string();
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);

        let body = send_meek_post(&config, &mut cookie, b"hi", &mut connection, &mut cancel_rx)
            .await
            .unwrap();
        assert_eq!(body, b"helloworld");
        server.await.unwrap();

        // Contrast: clean Ok(0) on a close-delimited body completes without error.
        let clean_mock = MockCloseDelimitedStream {
            response: b"hello".to_vec(),
            pos: 0,
            fail_with_unexpected_eof: false,
        };
        let mut reader = BufReader::new(clean_mock);
        let mut out = Vec::new();
        read_response_body_into(
            &mut reader,
            None,
            false,
            tokio::time::Instant::now() + Duration::from_secs(1),
            200,
            MAX_RESPONSE_BYTES,
            &mut out,
        )
        .await
        .unwrap();
        assert_eq!(out, b"hello");
    }

    #[tokio::test]
    async fn meek_range_retry_rejects_cumulative_body_over_max_response_bytes() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Attempt 1: send 10 bytes of a 100-byte response, then drop.
            let (mut sock1, _) = listener.accept().await.unwrap();
            let _ = read_test_request_parts(&mut sock1).await.unwrap();
            write_partial_test_response(&mut sock1, 100, b"0123456789", "").await;
            drop(sock1);

            // Attempt 2: return 206 declaring MAX_RESPONSE_BYTES (valid on its
            // own, but 10 + MAX_RESPONSE_BYTES exceeds the 16 MiB cumulative cap).
            let (mut sock2, _) = listener.accept().await.unwrap();
            let retry = read_test_request_parts(&mut sock2).await.unwrap();
            assert_eq!(retry.range.as_deref(), Some("bytes=10-"));
            let header = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                10 + MAX_RESPONSE_BYTES - 1,
                10 + MAX_RESPONSE_BYTES,
                MAX_RESPONSE_BYTES
            );
            sock2.write_all(header.as_bytes()).await.unwrap();
            sock2.flush().await.unwrap();
        });

        let entry = Arc::new(test_entry(addr.port()));
        let config = MeekRequestConfig {
            entry,
            protocol: Protocol::UnfrontedMeek,
            use_https: false,
            sni: None,
            host_header: format!("127.0.0.1:{}", addr.port()),
            alpn: vec!["http/1.1".to_string()],
            cookie_name: "A".to_string(),
            port: addr.port(),
        };
        let mut connection = None;
        let mut cookie = "cookie".to_string();
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);

        let err = send_meek_post(&config, &mut cookie, b"hi", &mut connection, &mut cancel_rx)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("meek response too large"),
            "{err}"
        );
        server.await.unwrap();
    }
}

/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, framing, cookie metadata schema, polling backoff, and
 * retry semantics are derived from Psiphon Inc.'s `psiphon-tunnel-core`
 * (GPL-3.0), specifically `psiphon/meekConn.go`, `psiphon/server/meek.go`,
 * `psiphon/common/protocol/meek.go`, `psiphon/common/protocol/protocol.go`,
 * `psiphon/common/protocol/serverEntry.go`,
 * `psiphon/common/parameters/parameters.go`, and
 * `psiphon/common/parameters/frontingSpec.go`.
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

//! Domain-fronting Psiphon `meek` transport state machine and request/response
//! codec.
//!
//! # Implementation Status
//!
//! - **Real implementation**:
//!   - Fronting configuration & validation (decoupled `dial_address`, TLS
//!     `sni_server_name` / `disable_sni`, HTTP `Host` header, certificate
//!     verification invariants, HTTP method/path validation).
//!   - Psiphon `MeekCookieData` (`v`, `p`, `t`, `e`) JSON encode/decode and
//!     `ServerEntry` meek endpoint configuration parser (`MeekEndpointConfig`)
//!     plus `FrontingSpec` validation.
//!   - Session ID generation & validation (Psiphon's variable-length 8..20 byte
//!     unpadded Base64 cookie session IDs, plus optional Tor-style
//!     `X-Session-Id` header mode) and `Set-Cookie` extraction.
//!   - HTTP request construction (method, path, `Host`, `Content-Type`,
//!     `Content-Length`, `Cookie` / `X-Session-Id`,
//!     `X-Psiphon-Fronting-Address`, `Range: bytes=<offset>-`, non-clobbering
//!     additional headers) and HTTP/1.1 head serialization.
//!   - Payload fragmentation (`<= 65536` bytes), partial-response reassembly
//!     across `206 Partial Content` / `200 OK` retries (200 replaces the
//!     accumulated response buffer; 206 validates `Content-Range` start), and
//!     Psiphon v4 payload padding (`MeekPaddingCodec` integrated into
//!     `MeekClient::relay_step` with `AesCtrPaddingCipher`, HKDF-SHA256 +
//!     AES-256-CTR; enabling padding without a derivable cipher fails closed).
//!   - Polling interval exponential backoff with jitter and retry deadline
//!     scheduler.
//!   - Error classification (`is_retryable`, `is_fatal`).
//! - **Skeleton (trait-injected)**:
//!   - [`Dialer`], [`HttpTransport`], [`CookieSealer`], [`StreamCipher`], and
//!     [`MeekClient`] tested end-to-end against an in-memory fake transport &
//!     fake meek server.
//! - **Stub / Unverified**:
//!   - [`RealTlsDialerStub`] (real TLS/uTLS dialing with SNI override & pin
//!     verification is unverified).
//!   - [`RealHttpTransportStub`] (live HTTP/1.1, HTTP/2, HTTP/3-QUIC round-trip
//!     is unverified).
//!   - [`NaclCookieSealerStub`] (real NaCl `crypto_box` + OSSH-style obfuscator
//!     cookie encryption is unverified; pure `std` crate has no crypto_box).
//!   - [`AesCtrPaddingCipherStub`] (legacy placeholder; [`AesCtrPaddingCipher`]
//!     is the real HKDF-SHA256 + AES-256-CTR implementation used by
//!     `MeekClient`).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Upstream protocol constants (provenance documented in PARAMS.md)
// ---------------------------------------------------------------------------

/// Current Psiphon meek protocol version (supports v4 payload padding).
/// Source: `psiphon/meekConn.go:63`, `psiphon/server/meek.go:88`.
pub const MEEK_PROTOCOL_VERSION: u8 = 4;
pub const MEEK_PROTOCOL_VERSION_1: u8 = 1;
pub const MEEK_PROTOCOL_VERSION_2: u8 = 2;
pub const MEEK_PROTOCOL_VERSION_3: u8 = 3;
pub const MEEK_PROTOCOL_VERSION_4: u8 = 4;

/// Maximum upstream HTTP POST request payload length (64 KiB).
/// Source: `psiphon/meekConn.go:64`, `psiphon/server/meek.go:90`.
pub const MEEK_MAX_REQUEST_PAYLOAD_LENGTH: usize = 65_536;

/// Padding prefix size in bytes for v4 payload padding mode.
/// Source: `psiphon/common/protocol/meek.go:47`.
pub const MEEK_PAYLOAD_PADDING_PREFIX_SIZE: usize = 1;

/// Padding prefix byte indicating an unpadded data payload (`0`).
/// Source: `psiphon/common/protocol/meek.go:36`.
pub const MEEK_PAYLOAD_PADDING_PREFIX_NO_PADDING: u8 = 0;

/// Padding prefix byte indicating a 2-byte big-endian length + padding bytes (`1`).
/// Source: `psiphon/common/protocol/meek.go:37`.
pub const MEEK_PAYLOAD_PADDING_PREFIX_PADDING: u8 = 1;

/// Maximum padding length (`65536 - 3 = 65533` bytes).
/// Source: `psiphon/common/protocol/meek.go:138`, `psiphon/common/parameters/parameters.go:1332`.
pub const MEEK_PAYLOAD_PADDING_MAX_SIZE: usize = 65_533;

/// HKDF info label for client->server payload padding cipher stream.
/// Source: `psiphon/common/protocol/meek.go:39`.
pub const MEEK_PADDING_DIRECTION_REQUESTS: &str = "meek-payload-padding-requests";

/// HKDF info label for server->client payload padding cipher stream.
/// Source: `psiphon/common/protocol/meek.go:40`.
pub const MEEK_PADDING_DIRECTION_RESPONSES: &str = "meek-payload-padding-responses";

/// Minimum raw random byte length of a Psiphon meek session ID (inclusive).
/// Source: `psiphon/server/meek.go:91`.
pub const MEEK_MIN_SESSION_ID_BYTES: usize = 8;

/// Upper bound of raw random byte length of a Psiphon meek session ID.
/// Note: upstream `makeMeekSessionID` computes `8 + Intn(20 - 8)` -> `8..=19`
/// raw bytes (`[8, 20)`), encoded with unpadded standard Base64 (`RawStdEncoding`).
/// Source: `psiphon/server/meek.go:92`, `psiphon/server/meek.go:2592-2605`.
pub const MEEK_MAX_SESSION_ID_BYTES: usize = 20;

/// Default maximum padding bytes added to the obfuscated meek cookie preamble.
/// Source: `psiphon/common/parameters/parameters.go:865`.
pub const MEEK_DEFAULT_COOKIE_MAX_PADDING: usize = 256;

/// Default full receive buffer length (4 MiB) and read chunk size (64 KiB).
/// Source: `psiphon/common/parameters/parameters.go:866-869`.
pub const MEEK_DEFAULT_FULL_RECEIVE_BUFFER_LENGTH: usize = 4_194_304;
pub const MEEK_DEFAULT_READ_PAYLOAD_CHUNK_LENGTH: usize = 65_536;
pub const MEEK_LIMITED_FULL_RECEIVE_BUFFER_LENGTH: usize = 131_072;
pub const MEEK_LIMITED_READ_PAYLOAD_CHUNK_LENGTH: usize = 4_096;

/// Default polling interval backoff parameters.
/// Source: `psiphon/common/parameters/parameters.go:870-878`.
pub const MEEK_DEFAULT_MIN_POLL_INTERVAL: Duration = Duration::from_millis(100);
pub const MEEK_DEFAULT_MIN_POLL_INTERVAL_JITTER: f64 = 0.3;
pub const MEEK_DEFAULT_MAX_POLL_INTERVAL: Duration = Duration::from_secs(5);
pub const MEEK_DEFAULT_MAX_POLL_INTERVAL_JITTER: f64 = 0.1;
pub const MEEK_DEFAULT_POLL_INTERVAL_MULTIPLIER: f64 = 1.5;
pub const MEEK_DEFAULT_POLL_INTERVAL_JITTER: f64 = 0.1;
pub const MEEK_DEFAULT_APPLY_POLL_MULTIPLIER_PROB: f64 = 0.5;

/// Default round-trip retry & timeout parameters.
/// Source: `psiphon/common/parameters/parameters.go:879-883`.
pub const MEEK_DEFAULT_RETRY_DEADLINE: Duration = Duration::from_secs(5);
pub const MEEK_DEFAULT_RETRY_MIN_DELAY: Duration = Duration::from_millis(50);
pub const MEEK_DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(1);
pub const MEEK_DEFAULT_RETRY_MULTIPLIER: f64 = 2.0;
pub const MEEK_DEFAULT_ROUND_TRIP_TIMEOUT: Duration = Duration::from_secs(20);

/// Default server-side inactive session expiration timeout (45s).
/// Source: `psiphon/server/meek.go:96`.
pub const MEEK_DEFAULT_MAX_SESSION_STALENESS: Duration = Duration::from_secs(45);

/// Fronting transport identifiers.
/// Source: `psiphon/common/protocol/protocol.go:54-56`.
pub const FRONTING_TRANSPORT_HTTPS: &str = "FRONTED-HTTPS";
pub const FRONTING_TRANSPORT_HTTP: &str = "FRONTED-HTTP";
pub const FRONTING_TRANSPORT_QUIC: &str = "FRONTED-QUIC";

/// Fronted meek tunnel protocol identifiers.
/// Source: `psiphon/common/protocol/protocol.go:40-46`.
pub const TUNNEL_PROTOCOL_FRONTED_MEEK_OSSH: &str = "FRONTED-MEEK-OSSH";
pub const TUNNEL_PROTOCOL_FRONTED_MEEK_HTTP_OSSH: &str = "FRONTED-MEEK-HTTP-OSSH";
pub const TUNNEL_PROTOCOL_FRONTED_MEEK_QUIC_OSSH: &str = "FRONTED-MEEK-QUIC-OSSH";

/// Custom header carrying the fronting dial host when configured.
/// Source: `psiphon/meekConn.go:187`, `psiphon/meekConn.go:732`.
pub const HEADER_PSIPHON_FRONTING_ADDRESS: &str = "X-Psiphon-Fronting-Address";

/// Optional Tor-meek compatible session ID header (Psiphon itself uses HTTP
/// `Cookie` / `Set-Cookie`; `X-Session-Id` is supported as an optional
/// session-header mode for interoperability / custom frontends).
pub const HEADER_X_SESSION_ID: &str = "X-Session-Id";

/// Default Content-Type used for meek requests when alternate content-type
/// obfuscation is not triggered.
/// Source: `psiphon/meekConn.go:2038`.
pub const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

// ---------------------------------------------------------------------------
// Error types & classification
// ---------------------------------------------------------------------------

/// Errors returned by the fronted meek state machine, configuration parser,
/// framing codecs, and injected transport layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeekError {
    /// Invalid fronting/meek configuration or invariant violation.
    InvalidConfig(String),
    /// Invalid meek cookie JSON, endpoint config, or key encoding.
    InvalidCookie(String),
    /// Invalid session ID format or length.
    InvalidSessionId(String),
    /// Request payload exceeds the configured or protocol maximum.
    PayloadTooLarge { len: usize, max: usize },
    /// Receive buffer exceeded maximum capacity during reassembly.
    ReceiveBufferOverflow { current: usize, added: usize, max: usize },
    /// Server returned an unexpected HTTP status code (fatal; upstream does not retry).
    UnexpectedStatus { expected: u16, actual: u16 },
    /// A 206 `Content-Range` header did not match the resumed response offset.
    InvalidContentRange(String),
    /// Corrupt or unknown v4 payload padding prefix/state.
    InvalidPadding(String),
    /// Retryable transport/socket/HTTP round-trip failure.
    TransportIo(String),
    /// Per-request round-trip timeout expired (retryable).
    Timeout(String),
    /// All retries exhausted before completing the round-trip.
    RetryExhausted { attempts: u32, last_error: String },
    /// Connection has been closed; no further I/O permitted.
    Closed,
    /// Operation unsupported in the configured [`MeekMode`].
    UnsupportedMode(&'static str),
    /// Explicitly unimplemented real TLS/HTTP/crypto stub.
    UnimplementedStub(&'static str),
}

impl MeekError {
    /// Whether this error is transient and eligible for meek `Range` retry.
    ///
    /// Mirrors upstream `meekConn.go:1690-1774`: network/transport I/O and
    /// timeouts are retried; unexpected HTTP status codes, config errors,
    /// unknown padding prefixes, and closed states are fatal.
    pub fn is_retryable(&self) -> bool {
        matches!(self, MeekError::TransportIo(_) | MeekError::Timeout(_))
    }

    /// Whether this error is fatal to the current round-trip or session.
    pub fn is_fatal(&self) -> bool {
        !self.is_retryable()
    }
}

impl fmt::Display for MeekError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MeekError::InvalidConfig(m) => write!(f, "invalid meek config: {m}"),
            MeekError::InvalidCookie(m) => write!(f, "invalid meek cookie/endpoint: {m}"),
            MeekError::InvalidSessionId(m) => write!(f, "invalid meek session id: {m}"),
            MeekError::PayloadTooLarge { len, max } => {
                write!(f, "meek payload length {len} exceeds maximum {max}")
            }
            MeekError::ReceiveBufferOverflow {
                current,
                added,
                max,
            } => write!(
                f,
                "meek receive buffer overflow ({current} + {added} > {max})"
            ),
            MeekError::UnexpectedStatus { expected, actual } => {
                write!(f, "unexpected HTTP status {actual} (expected {expected})")
            }
            MeekError::InvalidContentRange(m) => write!(f, "invalid Content-Range: {m}"),
            MeekError::InvalidPadding(m) => write!(f, "invalid meek payload padding: {m}"),
            MeekError::TransportIo(m) => write!(f, "meek transport I/O error: {m}"),
            MeekError::Timeout(m) => write!(f, "meek round-trip timeout: {m}"),
            MeekError::RetryExhausted {
                attempts,
                last_error,
            } => write!(
                f,
                "meek round-trip failed after {attempts} attempts: {last_error}"
            ),
            MeekError::Closed => write!(f, "meek connection is closed"),
            MeekError::UnsupportedMode(m) => write!(f, "unsupported meek mode: {m}"),
            MeekError::UnimplementedStub(m) => write!(f, "unimplemented stub: {m}"),
        }
    }
}

impl std::error::Error for MeekError {}

// ---------------------------------------------------------------------------
// Deterministic / injectable RNG source (pure std)
// ---------------------------------------------------------------------------

/// Injectable randomness source for deterministic testing of session IDs,
/// jittered polling intervals, and padding lengths.
pub trait RngSource {
    /// Fill `dest` with random bytes.
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), MeekError>;

    /// Uniform `f64` in `[0.0, 1.0)`.
    fn next_f64(&mut self) -> Result<f64, MeekError> {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf)?;
        let bits = u64::from_le_bytes(buf) >> 11;
        Ok((bits as f64) * (1.0 / ((1u64 << 53) as f64)))
    }

    /// Uniform `usize` in `0..upper` (requires `upper > 0`).
    fn next_usize(&mut self, upper: usize) -> Result<usize, MeekError> {
        if upper == 0 {
            return Ok(0);
        }
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf)?;
        Ok((u64::from_le_bytes(buf) as usize) % upper)
    }
}

/// Deterministic XorShift64* PRNG for repeatable unit tests (NOT cryptographically secure).
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    pub fn seeded(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

impl RngSource for DeterministicRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), MeekError> {
        let mut i = 0;
        while i < dest.len() {
            let chunk = self.next_u64().to_le_bytes();
            let take = (dest.len() - i).min(8);
            dest[i..i + take].copy_from_slice(&chunk[..take]);
            i += take;
        }
        Ok(())
    }
}

/// OS entropy source backed by `/dev/urandom` on Unix (pure `std`).
#[cfg(unix)]
#[derive(Debug, Default)]
pub struct OsEntropyRng;

#[cfg(unix)]
impl RngSource for OsEntropyRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), MeekError> {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom")
            .map_err(|e| MeekError::TransportIo(format!("open /dev/urandom: {e}")))?;
        f.read_exact(dest)
            .map_err(|e| MeekError::TransportIo(format!("read /dev/urandom: {e}")))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Minimal pure-std Base64 (StdEncoding + RawStdEncoding)
// ---------------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes to standard Base64, with or without `=` padding.
pub fn base64_encode(input: &[u8], padded: bool) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        } else if padded {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(n & 0x3F) as usize] as char);
        } else if padded {
            out.push('=');
        }
    }
    out
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode standard Base64; when `require_unpadded` is true, `=` is rejected
/// (matching Go `base64.RawStdEncoding`).
pub fn base64_decode(input: &str, require_unpadded: bool) -> Result<Vec<u8>, &'static str> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let trimmed = if require_unpadded {
        if bytes.contains(&b'=') {
            return Err("unexpected base64 padding");
        }
        bytes
    } else {
        if !bytes.len().is_multiple_of(4) {
            return Err("padded base64 length must be a multiple of 4");
        }
        let pad = bytes.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 {
            return Err("too many base64 padding characters");
        }
        let body = &bytes[..bytes.len() - pad];
        if body.contains(&b'=') {
            return Err("misplaced base64 padding");
        }
        body
    };

    if trimmed.len() % 4 == 1 {
        return Err("invalid base64 length");
    }

    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= trimmed.len() {
        let v0 = b64_val(trimmed[i]).ok_or("invalid base64 character")? as u32;
        let v1 = b64_val(trimmed[i + 1]).ok_or("invalid base64 character")? as u32;
        let v2 = b64_val(trimmed[i + 2]).ok_or("invalid base64 character")? as u32;
        let v3 = b64_val(trimmed[i + 3]).ok_or("invalid base64 character")? as u32;
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }

    let rem = trimmed.len() - i;
    if rem == 2 {
        let v0 = b64_val(trimmed[i]).ok_or("invalid base64 character")? as u32;
        let v1 = b64_val(trimmed[i + 1]).ok_or("invalid base64 character")? as u32;
        if (v1 & 0x0F) != 0 {
            return Err("non-canonical trailing base64 bits");
        }
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
    } else if rem == 3 {
        let v0 = b64_val(trimmed[i]).ok_or("invalid base64 character")? as u32;
        let v1 = b64_val(trimmed[i + 1]).ok_or("invalid base64 character")? as u32;
        let v2 = b64_val(trimmed[i + 2]).ok_or("invalid base64 character")? as u32;
        if (v2 & 0x03) != 0 {
            return Err("non-canonical trailing base64 bits");
        }
        out.push(((v0 << 2) | (v1 >> 4)) as u8);
        out.push((((v1 & 0x0F) << 4) | (v2 >> 2)) as u8);
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Minimal pure-std JSON parser & string escaper for cookie/endpoint configs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

const MAX_JSON_DEPTH: usize = 128;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(mut self) -> Result<JsonVal, String> {
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true").map(|_| JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|_| JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null").map(|_| JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(c) => Err(format!("unexpected byte '{}' at {}", c as char, self.pos)),
            None => Err("unexpected EOF in JSON".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds {MAX_JSON_DEPTH}"));
        }
        self.depth += 1;
        let result = self.parse_object_inner();
        self.depth -= 1;
        result
    }

    fn parse_object_inner(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeds {MAX_JSON_DEPTH}"));
        }
        self.depth += 1;
        let result = self.parse_array_inner();
        self.depth -= 1;
        result
    }

    fn parse_array_inner(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape sequence".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\uXXXX escape".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid utf-8 in \\u escape".to_string())?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| "invalid hex in \\u escape".to_string())?;
                            self.pos += 4;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| "invalid unicode scalar in \\u escape".to_string())?;
                            out.push(ch);
                        }
                        _ => return Err(format!("unknown JSON escape \\{}", esc as char)),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string".to_string()),
                _ => {
                    // Decode exactly one UTF-8 scalar from the leading byte to
                    // avoid re-validating the entire remaining input per char
                    // (the old approach was O(n^2) on long strings).
                    let start = self.pos - 1;
                    let width = match b {
                        0x00..=0x7F => 1,
                        0xC2..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        0xF0..=0xF4 => 4,
                        _ => return Err("invalid UTF-8 in JSON string".to_string()),
                    };
                    if start + width > self.bytes.len() {
                        return Err("invalid UTF-8 in JSON string".to_string());
                    }
                    let s = std::str::from_utf8(&self.bytes[start..start + width])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = s.chars().next().unwrap();
                    out.push(ch);
                    self.pos = start + width;
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_int(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("invalid number at {start}"));
        }
        // Skip fractional/exponent tokens if present on ignored ServerEntry fields
        if self.peek() == Some(b'.') || self.peek() == Some(b'e') || self.peek() == Some(b'E') {
            while self.pos < self.bytes.len()
                && matches!(
                    self.bytes[self.pos],
                    b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
                )
            {
                self.pos += 1;
            }
            let raw = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("");
            let f: f64 = raw
                .parse()
                .map_err(|_| format!("invalid float '{raw}' at {start}"))?;
            return Ok(JsonVal::Int(f as i64));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap_or("");
        let v: i64 = raw
            .parse()
            .map_err(|_| format!("invalid integer '{raw}' at {start}"))?;
        Ok(JsonVal::Int(v))
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Meek mode, fronting transport, cookie & endpoint configuration
// ---------------------------------------------------------------------------

/// Operating mode of a meek connection.
/// Source: `psiphon/meekConn.go:69-115`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeekMode {
    /// Bidirectional tunnel stream relay over HTTP request/response bodies.
    Relay,
    /// Single obfuscated round-trip carrying an encrypted endpoint in the cookie.
    ObfuscatedRoundTrip,
    /// Plaintext HTTP round-tripper; requires HTTPS + cert verification (unless
    /// `disable_system_root_cas` is set).
    PlaintextRoundTrip,
    /// Plaintext HTTP round-tripper where the inner payload has its own security
    /// layer, allowing certificate verification to be skipped.
    WrappedPlaintextRoundTrip,
}

/// Domain-fronting transport protocol variant.
/// Source: `psiphon/common/protocol/protocol.go:54-56`, `630-655`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrontingTransport {
    Https,
    Http,
    Quic,
}

impl FrontingTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            FrontingTransport::Https => FRONTING_TRANSPORT_HTTPS,
            FrontingTransport::Http => FRONTING_TRANSPORT_HTTP,
            FrontingTransport::Quic => FRONTING_TRANSPORT_QUIC,
        }
    }

    pub fn parse(s: &str) -> Result<Self, MeekError> {
        match s {
            FRONTING_TRANSPORT_HTTPS => Ok(FrontingTransport::Https),
            FRONTING_TRANSPORT_HTTP => Ok(FrontingTransport::Http),
            FRONTING_TRANSPORT_QUIC => Ok(FrontingTransport::Quic),
            other => Err(MeekError::InvalidConfig(format!(
                "invalid fronting transport `{other}`"
            ))),
        }
    }

    /// Equivalent tunnel protocol name used for tactics selection.
    /// Source: `psiphon/common/protocol/protocol.go:646-655`.
    pub fn equivalent_tunnel_protocol(self) -> &'static str {
        match self {
            FrontingTransport::Https => TUNNEL_PROTOCOL_FRONTED_MEEK_OSSH,
            FrontingTransport::Http => TUNNEL_PROTOCOL_FRONTED_MEEK_HTTP_OSSH,
            FrontingTransport::Quic => TUNNEL_PROTOCOL_FRONTED_MEEK_QUIC_OSSH,
        }
    }
}

/// How the meek session identifier is transported in HTTP requests.
///
/// Upstream Psiphon uses an HTTP `Cookie` (e.g. `A=<base64>`) rotated via
/// `Set-Cookie`. Tor-style meek uses `X-Session-Id`. Both are supported here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionTransportMode {
    /// Psiphon standard: HTTP `Cookie: <name>=<value>` + `Set-Cookie` update.
    Cookie { name: String },
    /// Tor-meek style header: `<header_name>: <session_id>` (default `X-Session-Id`).
    Header { name: String },
    /// Send both a Psiphon cookie and an `X-Session-Id`-class header.
    Both {
        cookie_name: String,
        header_name: String,
    },
}

impl Default for SessionTransportMode {
    fn default() -> Self {
        SessionTransportMode::Cookie {
            name: "A".to_string(),
        }
    }
}

/// Plaintext metadata serialized into the initial Psiphon meek cookie before
/// NaCl-box encryption and stream obfuscation.
///
/// Wire JSON schema (`psiphon/common/protocol/protocol.go:999-1004`):
/// `{"v":4,"p":true,"t":"FRONTED-MEEK-OSSH","e":"tactics"}` (with `omitempty`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeekCookieData {
    /// `v`: meek protocol version (`1..=4`, current `4`).
    pub version: u8,
    /// `p`: enable v4 payload padding (`true` only valid for `v >= 4`).
    pub enable_payload_padding: bool,
    /// `t`: client tunnel protocol (e.g. `"FRONTED-MEEK-OSSH"`).
    pub client_tunnel_protocol: Option<String>,
    /// `e`: endpoint name for `ObfuscatedRoundTrip` (e.g. `"tactics"`), empty for relay.
    pub endpoint: Option<String>,
}

impl MeekCookieData {
    pub fn new_relay(client_tunnel_protocol: impl Into<String>, enable_payload_padding: bool) -> Self {
        Self {
            version: MEEK_PROTOCOL_VERSION,
            enable_payload_padding,
            client_tunnel_protocol: Some(client_tunnel_protocol.into()),
            endpoint: None,
        }
    }

    pub fn new_endpoint(
        client_tunnel_protocol: impl Into<String>,
        endpoint: impl Into<String>,
    ) -> Self {
        Self {
            version: MEEK_PROTOCOL_VERSION,
            enable_payload_padding: false,
            client_tunnel_protocol: Some(client_tunnel_protocol.into()),
            endpoint: Some(endpoint.into()),
        }
    }

    pub fn validate(&self) -> Result<(), MeekError> {
        if !(MEEK_PROTOCOL_VERSION_1..=MEEK_PROTOCOL_VERSION_4).contains(&self.version) {
            return Err(MeekError::InvalidCookie(format!(
                "unsupported meek protocol version {}",
                self.version
            )));
        }
        if self.enable_payload_padding && self.version < MEEK_PROTOCOL_VERSION_4 {
            return Err(MeekError::InvalidCookie(
                "payload padding requires meek protocol version >= 4".to_string(),
            ));
        }
        if let Some(ref proto) = self.client_tunnel_protocol {
            if proto.is_empty() {
                return Err(MeekError::InvalidCookie(
                    "client_tunnel_protocol must not be empty when set".to_string(),
                ));
            }
        }
        if let Some(ref ep) = self.endpoint {
            if ep.is_empty() {
                return Err(MeekError::InvalidCookie(
                    "endpoint must not be empty when set".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Serialize to compact JSON matching Go `encoding/json` with `omitempty`.
    pub fn to_json(&self) -> Result<String, MeekError> {
        self.validate()?;
        let mut parts = Vec::new();
        if self.version != 0 {
            parts.push(format!("\"v\":{}", self.version));
        }
        if self.enable_payload_padding {
            parts.push("\"p\":true".to_string());
        }
        if let Some(ref t) = self.client_tunnel_protocol {
            if !t.is_empty() {
                parts.push(format!("\"t\":{}", json_escape(t)));
            }
        }
        if let Some(ref e) = self.endpoint {
            if !e.is_empty() {
                parts.push(format!("\"e\":{}", json_escape(e)));
            }
        }
        Ok(format!("{{{}}}", parts.join(",")))
    }

    /// Parse from JSON string (`{"v":4,"p":true,"t":"...","e":"..."}`).
    pub fn from_json(json: &str) -> Result<Self, MeekError> {
        let root = JsonParser::new(json)
            .parse_root()
            .map_err(MeekError::InvalidCookie)?;
        let JsonVal::Object(obj) = root else {
            return Err(MeekError::InvalidCookie(
                "meek cookie payload must be a JSON object".to_string(),
            ));
        };

        let version = match obj.get("v") {
            None | Some(JsonVal::Null) => MEEK_PROTOCOL_VERSION_1,
            Some(JsonVal::Int(v)) if (1..=255).contains(v) => *v as u8,
            Some(_) => {
                return Err(MeekError::InvalidCookie(
                    "field `v` must be an integer in 1..=255".to_string(),
                ))
            }
        };
        let enable_payload_padding = match obj.get("p") {
            None | Some(JsonVal::Null) => false,
            Some(JsonVal::Bool(b)) => *b,
            Some(_) => {
                return Err(MeekError::InvalidCookie(
                    "field `p` must be a boolean".to_string(),
                ))
            }
        };
        let client_tunnel_protocol = match obj.get("t") {
            None | Some(JsonVal::Null) => None,
            Some(JsonVal::Str(s)) if s.is_empty() => None,
            Some(JsonVal::Str(s)) => Some(s.clone()),
            Some(_) => {
                return Err(MeekError::InvalidCookie(
                    "field `t` must be a string".to_string(),
                ))
            }
        };
        let endpoint = match obj.get("e") {
            None | Some(JsonVal::Null) => None,
            Some(JsonVal::Str(s)) if s.is_empty() => None,
            Some(JsonVal::Str(s)) => Some(s.clone()),
            Some(_) => {
                return Err(MeekError::InvalidCookie(
                    "field `e` must be a string".to_string(),
                ))
            }
        };

        let data = Self {
            version,
            enable_payload_padding,
            client_tunnel_protocol,
            endpoint,
        };
        data.validate()?;
        Ok(data)
    }
}

/// Domain-fronting specification matching `psiphon/common/parameters/frontingSpec.go`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontingSpec {
    pub fronting_provider_id: String,
    pub transports: Vec<FrontingTransport>,
    pub addresses: Vec<String>,
    pub disable_sni: bool,
    pub skip_verify: bool,
    pub verify_server_name: Option<String>,
    pub verify_pins: Vec<String>,
    pub host: String,
}

impl FrontingSpec {
    /// Validate fronting spec invariants (`frontingSpec.go:118-166`).
    pub fn validate(&self, allow_skip_verify: bool) -> Result<(), MeekError> {
        if self.fronting_provider_id.is_empty() {
            return Err(MeekError::InvalidConfig(
                "empty fronting_provider_id".to_string(),
            ));
        }
        if self.addresses.is_empty() {
            return Err(MeekError::InvalidConfig(
                "missing fronting addresses".to_string(),
            ));
        }
        for addr in &self.addresses {
            if addr.is_empty() {
                return Err(MeekError::InvalidConfig(
                    "empty fronting address entry".to_string(),
                ));
            }
        }
        if self.skip_verify {
            if !allow_skip_verify {
                return Err(MeekError::InvalidConfig(
                    "skip_verify not permitted for this fronting spec".to_string(),
                ));
            }
            if self.verify_server_name.as_deref().is_some_and(|s| !s.is_empty()) {
                return Err(MeekError::InvalidConfig(
                    "verify_server_name must not be set when skip_verify is true".to_string(),
                ));
            }
            if !self.verify_pins.is_empty() {
                return Err(MeekError::InvalidConfig(
                    "verify_pins must not be set when skip_verify is true".to_string(),
                ));
            }
        } else {
            if self
                .verify_server_name
                .as_deref()
                .map_or(true, |s| s.is_empty())
            {
                return Err(MeekError::InvalidConfig(
                    "verify_server_name required when skip_verify is false".to_string(),
                ));
            }
            for pin in &self.verify_pins {
                if pin.is_empty() {
                    return Err(MeekError::InvalidConfig(
                        "empty verify_pins entry".to_string(),
                    ));
                }
            }
        }
        if self.host.is_empty() {
            return Err(MeekError::InvalidConfig("empty fronting host".to_string()));
        }
        Ok(())
    }

    /// Derive `(dial_address, sni_server_name)` for a chosen address candidate.
    ///
    /// Mirrors `frontingSpec.go:99-102` and `frontingDialParameters.go:137-141`:
    /// defaults port to `443` when omitted, and omits SNI (`None`) if
    /// `disable_sni` is set or if the host part is a literal IP address.
    pub fn resolve_dial_and_sni(&self, addr_index: usize) -> Result<(String, Option<String>), MeekError> {
        let raw = self
            .addresses
            .get(addr_index)
            .ok_or_else(|| MeekError::InvalidConfig("fronting address index out of range".into()))?;
        let (host, port) = split_host_port_default(raw, 443)?;
        let dial_address = format_host_port(&host, port);
        let sni = if self.disable_sni || host.parse::<IpAddr>().is_ok() {
            None
        } else {
            Some(host)
        };
        Ok((dial_address, sni))
    }
}

/// Meek-relevant fields extracted from a Psiphon `ServerEntry` JSON document.
/// Source: `psiphon/common/protocol/serverEntry.go:70-80`.
#[derive(Clone, PartialEq, Eq)]
pub struct MeekEndpointConfig {
    pub fronting_provider_id: Option<String>,
    pub meek_server_port: Option<u16>,
    pub meek_cookie_encryption_public_key: Option<String>,
    pub meek_obfuscated_key: Option<String>,
    pub meek_fronting_host: Option<String>,
    pub meek_fronting_hosts: Vec<String>,
    pub meek_fronting_domain: Option<String>,
    pub meek_fronting_addresses: Vec<String>,
    pub meek_fronting_addresses_regex: Option<String>,
    pub meek_fronting_disable_sni: bool,
    pub capabilities: Vec<String>,
}

impl fmt::Debug for MeekEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeekEndpointConfig")
            .field("fronting_provider_id", &self.fronting_provider_id)
            .field("meek_server_port", &self.meek_server_port)
            .field(
                "meek_cookie_encryption_public_key",
                &self
                    .meek_cookie_encryption_public_key
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field(
                "meek_obfuscated_key",
                &self.meek_obfuscated_key.as_ref().map(|_| "<redacted>"),
            )
            .field("meek_fronting_host", &self.meek_fronting_host)
            .field("meek_fronting_hosts", &self.meek_fronting_hosts)
            .field("meek_fronting_domain", &self.meek_fronting_domain)
            .field("meek_fronting_addresses", &self.meek_fronting_addresses)
            .field(
                "meek_fronting_addresses_regex",
                &self.meek_fronting_addresses_regex,
            )
            .field("meek_fronting_disable_sni", &self.meek_fronting_disable_sni)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

impl MeekEndpointConfig {
    /// Parse meek configuration fields from a `ServerEntry` JSON object.
    /// Unknown ServerEntry fields are ignored safely.
    pub fn from_json_str(json: &str) -> Result<Self, MeekError> {
        let root = JsonParser::new(json)
            .parse_root()
            .map_err(MeekError::InvalidCookie)?;
        let JsonVal::Object(obj) = root else {
            return Err(MeekError::InvalidCookie(
                "endpoint config JSON must be an object".to_string(),
            ));
        };

        let opt_str = |k: &str| -> Result<Option<String>, MeekError> {
            match obj.get(k) {
                None | Some(JsonVal::Null) => Ok(None),
                Some(JsonVal::Str(s)) if s.is_empty() => Ok(None),
                Some(JsonVal::Str(s)) => Ok(Some(s.clone())),
                Some(_) => Err(MeekError::InvalidCookie(format!(
                    "field `{k}` must be a string"
                ))),
            }
        };

        let opt_str_list = |k: &str| -> Result<Vec<String>, MeekError> {
            match obj.get(k) {
                None | Some(JsonVal::Null) => Ok(Vec::new()),
                Some(JsonVal::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for item in items {
                        let JsonVal::Str(s) = item else {
                            return Err(MeekError::InvalidCookie(format!(
                                "field `{k}` elements must be strings"
                            )));
                        };
                        if !s.is_empty() {
                            out.push(s.clone());
                        }
                    }
                    Ok(out)
                }
                Some(_) => Err(MeekError::InvalidCookie(format!(
                    "field `{k}` must be an array of strings"
                ))),
            }
        };

        let meek_server_port = match obj.get("meekServerPort") {
            None | Some(JsonVal::Null) => None,
            Some(JsonVal::Int(p)) if (0..=u16::MAX as i64).contains(p) => {
                if *p == 0 {
                    None
                } else {
                    Some(*p as u16)
                }
            }
            Some(_) => {
                return Err(MeekError::InvalidCookie(
                    "field `meekServerPort` must be a valid port integer".to_string(),
                ))
            }
        };

        let meek_fronting_disable_sni = match obj.get("meekFrontingDisableSNI") {
            None | Some(JsonVal::Null) => false,
            Some(JsonVal::Bool(b)) => *b,
            Some(_) => {
                return Err(MeekError::InvalidCookie(
                    "field `meekFrontingDisableSNI` must be a boolean".to_string(),
                ))
            }
        };

        let cfg = Self {
            fronting_provider_id: opt_str("frontingProviderID")?,
            meek_server_port,
            meek_cookie_encryption_public_key: opt_str("meekCookieEncryptionPublicKey")?,
            meek_obfuscated_key: opt_str("meekObfuscatedKey")?,
            meek_fronting_host: opt_str("meekFrontingHost")?,
            meek_fronting_hosts: opt_str_list("meekFrontingHosts")?,
            meek_fronting_domain: opt_str("meekFrontingDomain")?,
            meek_fronting_addresses: opt_str_list("meekFrontingAddresses")?,
            meek_fronting_addresses_regex: opt_str("meekFrontingAddressesRegex")?,
            meek_fronting_disable_sni,
            capabilities: opt_str_list("capabilities")?,
        };
        if let Some(ref pubkey) = cfg.meek_cookie_encryption_public_key {
            validate_nacl_public_key_b64(pubkey)?;
        }
        Ok(cfg)
    }

    /// Select the HTTP `Host` header: prefers `meekFrontingHosts`, falling back
    /// to legacy `meekFrontingHost`.
    pub fn select_host_header(&self, index: usize) -> Result<String, MeekError> {
        if !self.meek_fronting_hosts.is_empty() {
            return Ok(self.meek_fronting_hosts[index % self.meek_fronting_hosts.len()].clone());
        }
        self.meek_fronting_host
            .clone()
            .ok_or_else(|| MeekError::InvalidCookie("missing meekFrontingHost(s)".to_string()))
    }

    /// Resolve `(dial_address, sni_server_name)` pairs for fronted HTTPS (default
    /// port 443) or fronted HTTP (port 80).
    pub fn resolve_fronting_endpoints(
        &self,
        use_https: bool,
    ) -> Result<Vec<(String, Option<String>)>, MeekError> {
        let default_port = if use_https { 443 } else { 80 };
        let mut raw_addrs = self.meek_fronting_addresses.clone();
        if raw_addrs.is_empty() {
            if let Some(ref domain) = self.meek_fronting_domain {
                raw_addrs.push(domain.clone());
            }
        }
        if raw_addrs.is_empty() {
            return Err(MeekError::InvalidCookie(
                "missing meekFrontingAddresses and meekFrontingDomain".to_string(),
            ));
        }
        let mut out = Vec::with_capacity(raw_addrs.len());
        for raw in &raw_addrs {
            let (host, port) = split_host_port_default(raw, default_port)?;
            let dial = format_host_port(&host, port);
            let sni = if !use_https || self.meek_fronting_disable_sni || host.parse::<IpAddr>().is_ok()
            {
                None
            } else {
                Some(host)
            };
            out.push((dial, sni));
        }
        Ok(out)
    }

    /// Build a validated [`MeekConfig`] for fronted relay mode from this endpoint.
    pub fn to_fronted_relay_config(
        &self,
        endpoint_index: usize,
        host_index: usize,
        use_https: bool,
    ) -> Result<MeekConfig, MeekError> {
        let endpoints = self.resolve_fronting_endpoints(use_https)?;
        let (dial_address, sni_server_name) = endpoints[endpoint_index % endpoints.len()].clone();
        let host_header = self.select_host_header(host_index)?;
        let protocol = if use_https {
            TUNNEL_PROTOCOL_FRONTED_MEEK_OSSH
        } else {
            TUNNEL_PROTOCOL_FRONTED_MEEK_HTTP_OSSH
        };
        // Default certificate verification target: prefer the TLS SNI
        // (fronting host) and fall back to the HTTP Host origin domain.
        let verify_server_name = sni_server_name.clone().or_else(|| {
            let host = host_header.split(':').next().unwrap_or("").to_string();
            if host.is_empty() || host.parse::<IpAddr>().is_ok() {
                None
            } else {
                Some(host)
            }
        });
        let cfg = MeekConfig {
            mode: MeekMode::Relay,
            dial_address,
            use_https,
            use_quic: false,
            sni_server_name,
            host_header,
            method: "POST".to_string(),
            path: "/".to_string(),
            add_psiphon_fronting_header: false,
            verify_server_name,
            verify_pins: Vec::new(),
            disable_system_root_cas: false,
            client_tunnel_protocol: protocol.to_string(),
            cookie_encryption_public_key: self.meek_cookie_encryption_public_key.clone(),
            obfuscated_key: self.meek_obfuscated_key.clone(),
            session_mode: SessionTransportMode::default(),
            content_type: DEFAULT_CONTENT_TYPE.to_string(),
            additional_headers: Vec::new(),
            limit_request_payload_length: MEEK_MAX_REQUEST_PAYLOAD_LENGTH,
            max_receive_buffer_length: MEEK_DEFAULT_FULL_RECEIVE_BUFFER_LENGTH,
            enable_payload_padding: false,
            polling: PollingPolicy::default(),
            retry: RetryPolicy::default(),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

fn validate_nacl_public_key_b64(key_b64: &str) -> Result<[u8; 32], MeekError> {
    let raw = base64_decode(key_b64, false)
        .map_err(|e| MeekError::InvalidCookie(format!("invalid base64 public key: {e}")))?;
    if raw.len() != 32 {
        return Err(MeekError::InvalidCookie(format!(
            "meekCookieEncryptionPublicKey must decode to 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Session ID generation & validation
// ---------------------------------------------------------------------------

/// Validated meek session ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

impl SessionId {
    /// Generate a Psiphon-compatible session ID: random length in `[8, 20)`
    /// bytes (`8..=19`), encoded with unpadded standard Base64 (`RawStdEncoding`).
    ///
    /// Source: `psiphon/server/meek.go:2592-2605`.
    pub fn generate_psiphon(rng: &mut impl RngSource) -> Result<Self, MeekError> {
        let span = MEEK_MAX_SESSION_ID_BYTES - MEEK_MIN_SESSION_ID_BYTES;
        let len = MEEK_MIN_SESSION_ID_BYTES + rng.next_usize(span)?;
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw)?;
        let encoded = base64_encode(&raw, false);
        Ok(Self(encoded))
    }

    /// Validate a Psiphon cookie session ID (unpadded standard Base64 decoding
    /// to `8..20` bytes, no whitespace/header delimiters).
    pub fn validate_psiphon(value: &str) -> Result<Self, MeekError> {
        if value.is_empty() || value.bytes().any(|b| b <= 0x20 || b == b';' || b == b'=') {
            return Err(MeekError::InvalidSessionId(
                "session id contains invalid cookie/padding characters".to_string(),
            ));
        }
        let raw = base64_decode(value, true).map_err(|e| {
            MeekError::InvalidSessionId(format!("invalid unpadded base64 session id: {e}"))
        })?;
        if !(MEEK_MIN_SESSION_ID_BYTES..MEEK_MAX_SESSION_ID_BYTES).contains(&raw.len()) {
            return Err(MeekError::InvalidSessionId(format!(
                "decoded session id byte length {} outside [{}..{})",
                raw.len(),
                MEEK_MIN_SESSION_ID_BYTES,
                MEEK_MAX_SESSION_ID_BYTES
            )));
        }
        Ok(Self(value.to_string()))
    }

    /// Validate a Tor-style `X-Session-Id` header token (8..=128 visible ASCII
    /// non-delimiter token chars).
    pub fn validate_header_token(value: &str) -> Result<Self, MeekError> {
        if !(8..=128).contains(&value.len()) {
            return Err(MeekError::InvalidSessionId(format!(
                "X-Session-Id length {} outside 8..=128",
                value.len()
            )));
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'.'))
        {
            return Err(MeekError::InvalidSessionId(
                "X-Session-Id contains disallowed characters".to_string(),
            ));
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Extract cookie value for `cookie_name` from a `Set-Cookie` header value
/// (e.g. `A=abcDEF12345; Path=/; HttpOnly`).
pub fn parse_set_cookie_value(set_cookie: &str, cookie_name: &str) -> Option<String> {
    let first_pair = set_cookie.split(';').next()?.trim();
    let (name, val) = first_pair.split_once('=')?;
    if name.trim() == cookie_name {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Fronted Meek configuration & validation
// ---------------------------------------------------------------------------

/// Polling interval backoff configuration.
/// Source: `psiphon/common/parameters/parameters.go:870-878`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PollingPolicy {
    pub min_interval: Duration,
    pub min_interval_jitter: f64,
    pub max_interval: Duration,
    pub max_interval_jitter: f64,
    pub multiplier: f64,
    pub interval_jitter: f64,
    pub apply_multiplier_probability: f64,
}

impl Default for PollingPolicy {
    fn default() -> Self {
        Self {
            min_interval: MEEK_DEFAULT_MIN_POLL_INTERVAL,
            min_interval_jitter: MEEK_DEFAULT_MIN_POLL_INTERVAL_JITTER,
            max_interval: MEEK_DEFAULT_MAX_POLL_INTERVAL,
            max_interval_jitter: MEEK_DEFAULT_MAX_POLL_INTERVAL_JITTER,
            multiplier: MEEK_DEFAULT_POLL_INTERVAL_MULTIPLIER,
            interval_jitter: MEEK_DEFAULT_POLL_INTERVAL_JITTER,
            apply_multiplier_probability: MEEK_DEFAULT_APPLY_POLL_MULTIPLIER_PROB,
        }
    }
}

impl PollingPolicy {
    pub fn validate(&self) -> Result<(), MeekError> {
        if self.min_interval.is_zero() || self.max_interval < self.min_interval {
            return Err(MeekError::InvalidConfig(
                "invalid polling min/max interval".to_string(),
            ));
        }
        if self.multiplier < 1.0 || !self.multiplier.is_finite() {
            return Err(MeekError::InvalidConfig(
                "polling multiplier must be finite and >= 1.0".to_string(),
            ));
        }
        for (name, v) in [
            ("min_interval_jitter", self.min_interval_jitter),
            ("max_interval_jitter", self.max_interval_jitter),
            ("interval_jitter", self.interval_jitter),
            ("apply_multiplier_probability", self.apply_multiplier_probability),
        ] {
            if !(0.0..=1.0).contains(&v) {
                return Err(MeekError::InvalidConfig(format!(
                    "{name} must be in 0.0..=1.0"
                )));
            }
        }
        Ok(())
    }
}

/// Round-trip retry configuration.
/// Source: `psiphon/common/parameters/parameters.go:879-883`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RetryPolicy {
    pub deadline: Duration,
    pub min_delay: Duration,
    pub max_delay: Duration,
    pub multiplier: f64,
    pub round_trip_timeout: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            deadline: MEEK_DEFAULT_RETRY_DEADLINE,
            min_delay: MEEK_DEFAULT_RETRY_MIN_DELAY,
            max_delay: MEEK_DEFAULT_RETRY_MAX_DELAY,
            multiplier: MEEK_DEFAULT_RETRY_MULTIPLIER,
            round_trip_timeout: MEEK_DEFAULT_ROUND_TRIP_TIMEOUT,
        }
    }
}

impl RetryPolicy {
    pub fn validate(&self) -> Result<(), MeekError> {
        if self.deadline.is_zero() || self.round_trip_timeout.is_zero() {
            return Err(MeekError::InvalidConfig(
                "retry deadline and round_trip_timeout must be > 0".to_string(),
            ));
        }
        if self.max_delay < self.min_delay {
            return Err(MeekError::InvalidConfig(
                "retry max_delay must be >= min_delay".to_string(),
            ));
        }
        if self.multiplier < 1.0 || !self.multiplier.is_finite() {
            return Err(MeekError::InvalidConfig(
                "retry multiplier must be finite and >= 1.0".to_string(),
            ));
        }
        Ok(())
    }
}

/// Configuration for a fronted or direct meek connection.
/// Mirrors `MeekConfig` in `psiphon/meekConn.go:75-245`.
#[derive(Clone, PartialEq)]
pub struct MeekConfig {
    pub mode: MeekMode,
    /// Network address to dial (`host:port`), e.g. CDN edge domain or IP.
    pub dial_address: String,
    pub use_https: bool,
    pub use_quic: bool,
    /// TLS/QUIC SNI `server_name` (`None` omits SNI). Decoupled from `host_header`.
    pub sni_server_name: Option<String>,
    /// HTTP `Host` header routed by the CDN to the Psiphon origin.
    pub host_header: String,
    /// HTTP method (`POST` by default).
    pub method: String,
    /// HTTP request path (`/` by default).
    pub path: String,
    /// Adds `X-Psiphon-Fronting-Address: <dial_host>` when true.
    pub add_psiphon_fronting_header: bool,
    /// Server certificate domain to verify (`None` skips cert verification).
    pub verify_server_name: Option<String>,
    /// Base64 SHA-256 public key pins (requires `verify_server_name`).
    pub verify_pins: Vec<String>,
    /// Disables system root CAs; forbids `verify_server_name` and `verify_pins`.
    pub disable_system_root_cas: bool,
    pub client_tunnel_protocol: String,
    pub cookie_encryption_public_key: Option<String>,
    pub obfuscated_key: Option<String>,
    pub session_mode: SessionTransportMode,
    pub content_type: String,
    pub additional_headers: Vec<(String, String)>,
    pub limit_request_payload_length: usize,
    pub max_receive_buffer_length: usize,
    pub enable_payload_padding: bool,
    pub polling: PollingPolicy,
    pub retry: RetryPolicy,
}

impl fmt::Debug for MeekConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeekConfig")
            .field("mode", &self.mode)
            .field("dial_address", &self.dial_address)
            .field("use_https", &self.use_https)
            .field("use_quic", &self.use_quic)
            .field("sni_server_name", &self.sni_server_name)
            .field("host_header", &self.host_header)
            .field("method", &self.method)
            .field("path", &self.path)
            .field("add_psiphon_fronting_header", &self.add_psiphon_fronting_header)
            .field("verify_server_name", &self.verify_server_name)
            .field("verify_pins_count", &self.verify_pins.len())
            .field("disable_system_root_cas", &self.disable_system_root_cas)
            .field("client_tunnel_protocol", &self.client_tunnel_protocol)
            .field(
                "cookie_encryption_public_key",
                &self.cookie_encryption_public_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "obfuscated_key",
                &self.obfuscated_key.as_ref().map(|_| "<redacted>"),
            )
            .field("session_mode", &self.session_mode)
            .field("limit_request_payload_length", &self.limit_request_payload_length)
            .field("enable_payload_padding", &self.enable_payload_padding)
            .finish()
    }
}

impl MeekConfig {
    /// Validate fronting separation, TLS verification invariants, HTTP syntax,
    /// and payload/polling/retry policies (`psiphon/meekConn.go:305-349`).
    pub fn validate(&self) -> Result<(), MeekError> {
        if self.use_quic && self.use_https {
            return Err(MeekError::InvalidConfig(
                "only one of use_quic or use_https may be set".to_string(),
            ));
        }

        let has_verify_name = self
            .verify_server_name
            .as_deref()
            .is_some_and(|s| !s.is_empty());
        let has_verify_pins = !self.verify_pins.is_empty();

        if self.use_quic && (has_verify_name || has_verify_pins) {
            return Err(MeekError::InvalidConfig(
                "verify_server_name and verify_pins are not supported with use_quic".to_string(),
            ));
        }

        if has_verify_pins && !has_verify_name {
            return Err(MeekError::InvalidConfig(
                "verify_server_name must be set when verify_pins is non-empty".to_string(),
            ));
        }

        if self.disable_system_root_cas && (has_verify_name || has_verify_pins) {
            return Err(MeekError::InvalidConfig(
                "verify_server_name and verify_pins must not be set when disable_system_root_cas is true"
                    .to_string(),
            ));
        }

        if self.mode == MeekMode::PlaintextRoundTrip
            && (!self.use_https || (!has_verify_name && !self.disable_system_root_cas))
        {
            return Err(MeekError::InvalidConfig(
                "PlaintextRoundTrip requires use_https and verify_server_name (unless disable_system_root_cas)"
                    .to_string(),
            ));
        }

        // Fail-closed TLS/QUIC verification invariant: any TLS or QUIC
        // transport other than WrappedPlaintextRoundTrip must either pin the
        // expected certificate server name or explicitly disable the system
        // root CAs (verify_server_name=None must never silently skip
        // verification). Mirrors upstream meekConn.go VerifyServerName rules.
        if self.mode != MeekMode::WrappedPlaintextRoundTrip
            && (self.use_https || self.use_quic)
            && !has_verify_name
            && !self.disable_system_root_cas
        {
            return Err(MeekError::InvalidConfig(
                "use_https/use_quic requires verify_server_name or disable_system_root_cas"
                    .to_string(),
            ));
        }

        // Validate dial_address is host:port
        let (_dial_host, _dial_port) = split_host_port_strict(&self.dial_address)?;

        // Validate HTTP Host header
        if self.host_header.is_empty() || has_header_ctl(&self.host_header) {
            return Err(MeekError::InvalidConfig(
                "invalid or empty host_header".to_string(),
            ));
        }

        // Validate SNI (if set): must not be an IP address (RFC 6066 / upstream)
        if let Some(ref sni) = self.sni_server_name {
            if sni.is_empty() || has_header_ctl(sni) {
                return Err(MeekError::InvalidConfig(
                    "invalid sni_server_name".to_string(),
                ));
            }
            if sni.parse::<IpAddr>().is_ok() {
                return Err(MeekError::InvalidConfig(
                    "sni_server_name must not be an IP literal; use None to omit SNI".to_string(),
                ));
            }
            if !self.use_https && !self.use_quic {
                return Err(MeekError::InvalidConfig(
                    "sni_server_name set while neither use_https nor use_quic is enabled"
                        .to_string(),
                ));
            }
        }

        // Validate HTTP method & path
        if self.method.is_empty() || !self.method.bytes().all(is_http_token_byte) {
            return Err(MeekError::InvalidConfig(format!(
                "invalid HTTP method `{}`",
                self.method
            )));
        }
        if !self.path.starts_with('/')
            || self
                .path
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F)
        {
            return Err(MeekError::InvalidConfig(format!(
                "invalid HTTP path `{}`",
                self.path
            )));
        }

        if self.content_type.is_empty() || has_header_ctl(&self.content_type) {
            return Err(MeekError::InvalidConfig("invalid content_type".to_string()));
        }

        for (k, v) in &self.additional_headers {
            if k.is_empty() || !k.bytes().all(is_http_token_byte) || has_header_ctl(v) {
                return Err(MeekError::InvalidConfig(format!(
                    "invalid additional header `{k}`"
                )));
            }
        }

        // Validate session header/cookie name
        match &self.session_mode {
            SessionTransportMode::Cookie { name } => validate_cookie_name(name)?,
            SessionTransportMode::Header { name } => validate_header_name(name)?,
            SessionTransportMode::Both {
                cookie_name,
                header_name,
            } => {
                validate_cookie_name(cookie_name)?;
                validate_header_name(header_name)?;
            }
        }

        // Validate payload limits
        let min_limit = if self.enable_payload_padding {
            MEEK_PAYLOAD_PADDING_PREFIX_SIZE + 1
        } else {
            1
        };
        if !(min_limit..=MEEK_MAX_REQUEST_PAYLOAD_LENGTH).contains(&self.limit_request_payload_length)
        {
            return Err(MeekError::InvalidConfig(format!(
                "limit_request_payload_length {} outside {}..={}",
                self.limit_request_payload_length, min_limit, MEEK_MAX_REQUEST_PAYLOAD_LENGTH
            )));
        }
        if self.max_receive_buffer_length < 1024 {
            return Err(MeekError::InvalidConfig(
                "max_receive_buffer_length must be >= 1024".to_string(),
            ));
        }

        if let Some(ref pubkey) = self.cookie_encryption_public_key {
            validate_nacl_public_key_b64(pubkey)?;
        }

        self.polling.validate()?;
        self.retry.validate()?;
        Ok(())
    }

    /// Returns `true` when the HTTP `Host` header is decoupled from the dialed
    /// address or TLS SNI (classic domain fronting).
    pub fn is_domain_fronted(&self) -> bool {
        let dial_host = split_host_port_strict(&self.dial_address)
            .map(|(h, _)| h)
            .unwrap_or_default();
        let host_only = self
            .host_header
            .split(':')
            .next()
            .unwrap_or(&self.host_header);
        if !dial_host.eq_ignore_ascii_case(host_only) {
            return true;
        }
        match &self.sni_server_name {
            Some(sni) => !sni.eq_ignore_ascii_case(host_only),
            None => self.use_https || self.use_quic,
        }
    }

    pub fn scheme(&self) -> &'static str {
        if self.use_https || self.use_quic {
            "https"
        } else {
            "http"
        }
    }

    pub fn dial_host(&self) -> Result<String, MeekError> {
        split_host_port_strict(&self.dial_address).map(|(h, _)| h)
    }
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

fn has_header_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn validate_cookie_name(name: &str) -> Result<(), MeekError> {
    if name.is_empty() || !name.bytes().all(is_http_token_byte) {
        return Err(MeekError::InvalidConfig(format!(
            "invalid cookie name `{name}`"
        )));
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<(), MeekError> {
    if name.is_empty() || !name.bytes().all(is_http_token_byte) {
        return Err(MeekError::InvalidConfig(format!(
            "invalid header name `{name}`"
        )));
    }
    Ok(())
}

fn split_host_port_strict(addr: &str) -> Result<(String, u16), MeekError> {
    let (host, port_str) = if let Some(rest) = addr.strip_prefix('[') {
        let (h, tail) = rest
            .split_once("]:")
            .ok_or_else(|| MeekError::InvalidConfig(format!("invalid IPv6 dial_address `{addr}`")))?;
        (h, tail)
    } else {
        addr.rsplit_once(':')
            .ok_or_else(|| MeekError::InvalidConfig(format!("dial_address `{addr}` missing :port")))?
    };
    if host.is_empty() || has_header_ctl(host) {
        return Err(MeekError::InvalidConfig(format!(
            "empty/invalid host in `{addr}`"
        )));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| MeekError::InvalidConfig(format!("invalid port in `{addr}`")))?;
    if port == 0 {
        return Err(MeekError::InvalidConfig(
            "dial_address port must be non-zero".to_string(),
        ));
    }
    Ok((host.to_string(), port))
}

fn split_host_port_default(addr: &str, default_port: u16) -> Result<(String, u16), MeekError> {
    if addr.starts_with('[') && addr.contains("]:") {
        return split_host_port_strict(addr);
    }
    if addr.parse::<IpAddr>().is_ok() {
        return Ok((addr.to_string(), default_port));
    }
    if addr.contains(':') {
        split_host_port_strict(addr)
    } else {
        if addr.is_empty() || has_header_ctl(addr) {
            return Err(MeekError::InvalidConfig(format!(
                "invalid host `{addr}`"
            )));
        }
        Ok((addr.to_string(), default_port))
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// ---------------------------------------------------------------------------
// HTTP Request / Response types & Request Builder
// ---------------------------------------------------------------------------

/// Constructed domain-fronted meek HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeekHttpRequest {
    pub method: String,
    pub path: String,
    pub scheme: &'static str,
    pub dial_address: String,
    pub sni_server_name: Option<String>,
    pub host_header: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl MeekHttpRequest {
    /// Look up the first header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Render the HTTP/1.1 request line and headers (excluding body) for
    /// wire inspection or HTTP/1.1 framing.
    pub fn render_http1_head(&self) -> Vec<u8> {
        let mut s = format!("{} {} HTTP/1.1\r\n", self.method, self.path);
        s.push_str(&format!("Host: {}\r\n", self.host_header));
        for (k, v) in &self.headers {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("\r\n");
        s.into_bytes()
    }
}

/// HTTP response returned by an [`HttpTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeekHttpResponse {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Simulates or reports a mid-body read interruption after `body` bytes were
    /// already delivered, enabling `Range: bytes=<offset>-` retry resumption.
    pub body_interrupted_error: Option<String>,
}

impl MeekHttpResponse {
    pub fn ok(body: Vec<u8>) -> Self {
        Self {
            status_code: 200,
            headers: Vec::new(),
            body,
            body_interrupted_error: None,
        }
    }

    pub fn partial(body: Vec<u8>) -> Self {
        Self {
            status_code: 206,
            headers: Vec::new(),
            body,
            body_interrupted_error: None,
        }
    }

    /// All values for header `name` (case-insensitive).
    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Construct a domain-fronted meek HTTP request from `config`, the active
/// session/cookie credential, payload bytes, and optional retry resume offset.
pub fn build_meek_request(
    config: &MeekConfig,
    session_value: Option<&str>,
    body: Vec<u8>,
    retry_range_offset: Option<usize>,
) -> Result<MeekHttpRequest, MeekError> {
    config.validate()?;
    if body.len() > config.limit_request_payload_length {
        return Err(MeekError::PayloadTooLarge {
            len: body.len(),
            max: config.limit_request_payload_length,
        });
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut set_if_absent = |name: &str, value: String| {
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            headers.push((name.to_string(), value));
        }
    };

    // Content-Type & Content-Length
    set_if_absent("Content-Type", config.content_type.clone());
    if !body.is_empty() {
        set_if_absent("Content-Length", body.len().to_string());
    }

    // Session token: Cookie, X-Session-Id header, or both
    if let Some(val) = session_value {
        match &config.session_mode {
            SessionTransportMode::Cookie { name } => {
                set_if_absent("Cookie", format!("{name}={val}"));
            }
            SessionTransportMode::Header { name } => {
                set_if_absent(name, val.to_string());
            }
            SessionTransportMode::Both {
                cookie_name,
                header_name,
            } => {
                set_if_absent("Cookie", format!("{cookie_name}={val}"));
                set_if_absent(header_name, val.to_string());
            }
        }
    }

    // Optional fronting address diagnostic header (meekConn.go:727-733)
    if config.add_psiphon_fronting_header {
        let dial_host = config.dial_host()?;
        set_if_absent(HEADER_PSIPHON_FRONTING_ADDRESS, dial_host);
    }

    // Retry Range header (meekConn.go:1671-1674)
    if let Some(offset) = retry_range_offset {
        set_if_absent("Range", format!("bytes={offset}-"));
    }

    // Additional headers are ignored if already present (meekConn.go:735-741)
    for (k, v) in &config.additional_headers {
        if !k.eq_ignore_ascii_case("Host") {
            set_if_absent(k, v.clone());
        }
    }

    Ok(MeekHttpRequest {
        method: config.method.clone(),
        path: config.path.clone(),
        scheme: config.scheme(),
        dial_address: config.dial_address.clone(),
        sni_server_name: config.sni_server_name.clone(),
        host_header: config.host_header.clone(),
        headers,
        body,
    })
}

// ---------------------------------------------------------------------------
// Polling interval backoff & retry scheduler state machines
// ---------------------------------------------------------------------------

/// Stateful meek polling interval scheduler implementing Psiphon's geometric
/// backoff with jitter (`psiphon/meekConn.go:1505-1542`).
#[derive(Debug, Clone)]
pub struct PollingScheduler {
    policy: PollingPolicy,
    current_interval: Duration,
}

impl PollingScheduler {
    pub fn new(policy: PollingPolicy, rng: &mut impl RngSource) -> Result<Self, MeekError> {
        policy.validate()?;
        let initial = jitter_duration(policy.min_interval, policy.min_interval_jitter, rng)?;
        Ok(Self {
            policy,
            current_interval: initial,
        })
    }

    pub fn current_interval(&self) -> Duration {
        self.current_interval
    }

    /// Advance the polling interval after a completed round-trip.
    ///
    /// - If non-padding data was received OR any data was sent: reset interval to `0`.
    /// - Else if previous interval was `0`: jump to jittered `min_interval`.
    /// - Else: multiply by `multiplier` with `apply_multiplier_probability`,
    ///   apply `interval_jitter`, and clamp to jittered `max_interval`.
    pub fn on_exchange(
        &mut self,
        sent_bytes: usize,
        received_non_padding_bytes: usize,
        rng: &mut impl RngSource,
    ) -> Result<Duration, MeekError> {
        if received_non_padding_bytes > 0 || sent_bytes > 0 {
            self.current_interval = Duration::ZERO;
        } else if self.current_interval.is_zero() {
            self.current_interval =
                jitter_duration(self.policy.min_interval, self.policy.min_interval_jitter, rng)?;
        } else {
            let mut next = self.current_interval;
            if rng.next_f64()? < self.policy.apply_multiplier_probability {
                let scaled = (next.as_secs_f64() * self.policy.multiplier).max(0.0);
                next = Duration::from_secs_f64(scaled);
            }
            next = jitter_duration(next, self.policy.interval_jitter, rng)?;
            if next >= self.policy.max_interval {
                next = jitter_duration(
                    self.policy.max_interval,
                    self.policy.max_interval_jitter,
                    rng,
                )?;
            }
            self.current_interval = next;
        }
        Ok(self.current_interval)
    }
}

fn jitter_duration(
    base: Duration,
    jitter_factor: f64,
    rng: &mut impl RngSource,
) -> Result<Duration, MeekError> {
    if jitter_factor <= 0.0 || base.is_zero() {
        return Ok(base);
    }
    // Uniform multiplier in [1 - jitter, 1 + jitter]
    let u = rng.next_f64()?;
    let mult = (1.0 - jitter_factor) + (2.0 * jitter_factor * u);
    let secs = (base.as_secs_f64() * mult).max(0.0);
    Ok(Duration::from_secs_f64(secs))
}

/// Stateful retry backoff controller (`psiphon/meekConn.go:1615-1792`).
#[derive(Debug, Clone)]
pub struct RetrySchedule {
    policy: RetryPolicy,
    retries: u32,
    next_delay: Duration,
}

impl RetrySchedule {
    pub fn new(policy: RetryPolicy) -> Result<Self, MeekError> {
        policy.validate()?;
        Ok(Self {
            next_delay: policy.min_delay,
            policy,
            retries: 0,
        })
    }

    pub fn retries_so_far(&self) -> u32 {
        self.retries
    }

    /// Given total `elapsed` time since the round-trip began, decide whether
    /// another retry is permitted and return the backoff delay to sleep.
    ///
    /// Upstream always allows at least 1 retry (`retries == 0`), then continues
    /// while `elapsed < deadline` and `deadline - elapsed > next_delay`.
    pub fn next_retry_delay(&mut self, elapsed: Duration) -> Option<Duration> {
        if self.retries >= 1
            && (elapsed >= self.policy.deadline
                || self.policy.deadline.saturating_sub(elapsed) <= self.next_delay)
        {
            return None;
        }
        self.retries += 1;
        let delay = self.next_delay;
        let scaled = Duration::from_secs_f64(
            (self.next_delay.as_secs_f64() * self.policy.multiplier).max(0.0),
        );
        self.next_delay = scaled.min(self.policy.max_delay);
        Some(delay)
    }
}

// ---------------------------------------------------------------------------
// Payload fragmentation, response reassembly, and v4 padding framing
// ---------------------------------------------------------------------------

/// Upstream payload queue & chunk fragmenter enforcing `limit_request_payload_length`.
#[derive(Debug, Clone)]
pub struct PayloadFragmenter {
    queue: VecDeque<u8>,
    max_chunk_size: usize,
}

impl PayloadFragmenter {
    pub fn new(max_chunk_size: usize) -> Result<Self, MeekError> {
        if !(1..=MEEK_MAX_REQUEST_PAYLOAD_LENGTH).contains(&max_chunk_size) {
            return Err(MeekError::InvalidConfig(format!(
                "invalid fragment max_chunk_size {max_chunk_size}"
            )));
        }
        Ok(Self {
            queue: VecDeque::new(),
            max_chunk_size,
        })
    }

    pub fn push(&mut self, data: &[u8]) {
        self.queue.extend(data);
    }

    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Pop the next upstream chunk of at most `max_chunk_size` bytes.
    pub fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.queue.is_empty() {
            return None;
        }
        let take = self.queue.len().min(self.max_chunk_size);
        let chunk: Vec<u8> = self.queue.drain(..take).collect();
        Some(chunk)
    }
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

/// Reassembles a single meek HTTP response body across `Range: bytes=<offset>-`
/// retries, enforcing status-code rules (`200` on try 0, `206` or `200` on retry)
/// and receive buffer bounds (`meekConn.go:1691-1761`).
#[derive(Debug, Clone)]
pub struct ResponseReassembler {
    buf: Vec<u8>,
    max_buffer_len: usize,
    server_ack_request: bool,
    updated_session_id: Option<String>,
}

impl ResponseReassembler {
    pub fn new(max_buffer_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_buffer_len,
            server_ack_request: false,
            updated_session_id: None,
        }
    }

    /// Number of response bytes already received (used for `Range: bytes=<n>-`).
    pub fn received_offset(&self) -> usize {
        self.buf.len()
    }

    /// Whether the server already acknowledged the request payload (so retries
    /// must omit the request body).
    pub fn server_acknowledged_request(&self) -> bool {
        self.server_ack_request
    }

    /// Updated session ID extracted from `Set-Cookie` (if any).
    pub fn updated_session_id(&self) -> Option<&str> {
        self.updated_session_id.as_deref()
    }

    /// Feed a transport response for attempt `try_index`.
    /// Returns `Ok(true)` if the full response is complete, `Ok(false)` if the
    /// body was interrupted and should be resumed via `Range`, or `Err` on fatal
    /// status/overflow.
    ///
    /// Retry semantics:
    /// - A retried `200 OK` is a complete response from byte 0 (the server
    ///   ignored `Range`). It replaces the accumulated buffer rather than being
    ///   appended, preventing duplicated stream bytes. This matches HTTP/1.1
    ///   semantics and the main crate `meek.rs` 200 retry handling (which skips
    ///   the already-received prefix of the full body; resetting to the full
    ///   body yields the same result when that prefix is byte-identical).
    ///   Tradeoff note: some intermediaries rewrite a `206 Partial Content`
    ///   status to `200 OK` while leaving only the partial suffix body. Such a
    ///   rewrite is indistinguishable from a true full 200 response; we follow
    ///   the HTTP/psiphond contract (200 means full response) rather than
    ///   silently truncating the prefix.
    /// - A retried `206 Partial Content` is appended at the current offset; if
    ///   a `Content-Range` header is present, its start must equal the current
    ///   buffer length (upstream `psiphond` may omit `Content-Range`).
    pub fn feed_response(
        &mut self,
        try_index: u32,
        resp: &MeekHttpResponse,
        cookie_name: Option<&str>,
    ) -> Result<bool, MeekError> {
        let expected = if try_index == 0 { 200 } else { 206 };
        let status_ok = resp.status_code == expected
            || (expected == 206 && resp.status_code == 200);
        if !status_ok {
            return Err(MeekError::UnexpectedStatus {
                expected,
                actual: resp.status_code,
            });
        }

        // Status code received -> server acknowledged our request payload.
        self.server_ack_request = true;

        let reset_buffer = try_index > 0 && resp.status_code == 200;

        if !reset_buffer && resp.status_code == 206 {
            if let Some(header) = resp.header_values("Content-Range").next() {
                match parse_content_range_start(header) {
                    Some(start) if start == self.buf.len() => {}
                    Some(start) => {
                        return Err(MeekError::InvalidContentRange(format!(
                            "Content-Range start {start} does not match offset {}",
                            self.buf.len()
                        )));
                    }
                    None => {
                        return Err(MeekError::InvalidContentRange(format!(
                            "invalid Content-Range header `{header}`"
                        )));
                    }
                }
            }
        }

        if let Some(cname) = cookie_name {
            for val in resp.header_values("Set-Cookie") {
                if let Some(new_sid) = parse_set_cookie_value(val, cname) {
                    self.updated_session_id = Some(new_sid);
                    break;
                }
            }
        }

        let base_len = if reset_buffer { 0 } else { self.buf.len() };
        if base_len.saturating_add(resp.body.len()) > self.max_buffer_len {
            return Err(MeekError::ReceiveBufferOverflow {
                current: base_len,
                added: resp.body.len(),
                max: self.max_buffer_len,
            });
        }
        if reset_buffer {
            self.buf.clear();
        }
        self.buf.extend_from_slice(&resp.body);

        Ok(resp.body_interrupted_error.is_none())
    }

    pub fn into_body(self) -> Vec<u8> {
        self.buf
    }
}

/// Injectable stream cipher for Psiphon v4 payload padding header obfuscation.
/// Upstream derives a 32-byte key via HKDF-SHA256(`meekObfuscatedKey`,
/// `obfuscatedMeekCookie`, direction) and applies AES-256-CTR with an all-zero IV.
pub trait StreamCipher: Send {
    fn xor_keystream(&mut self, data: &mut [u8]);
}

impl<T: StreamCipher + ?Sized> StreamCipher for Box<T> {
    fn xor_keystream(&mut self, data: &mut [u8]) {
        (**self).xor_keystream(data);
    }
}

/// Real HKDF-SHA256 + AES-256-CTR stream cipher for Psiphon v4 payload
/// padding (`psiphon/common/protocol/meek.go:162-182`).
///
/// Derives a per-flow/per-direction 32-byte key with HKDF-SHA256
/// (`salt = obfuscatedMeekCookie`, `ikm = obfuscatedMeekKey`,
/// `info = direction`) and encrypts the padding header stream with AES-256-CTR
/// and an all-zero IV.
pub struct AesCtrPaddingCipher {
    cipher: ctr::Ctr128BE<aes::Aes256>,
}

impl AesCtrPaddingCipher {
    pub fn new(
        direction: &str,
        obfuscated_key: &str,
        obfuscated_cookie: &str,
    ) -> Result<Self, MeekError> {
        if obfuscated_key.is_empty() {
            return Err(MeekError::InvalidPadding(
                "empty obfuscated_key for padding cipher".into(),
            ));
        }
        let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(
            Some(obfuscated_cookie.as_bytes()),
            obfuscated_key.as_bytes(),
        );
        let mut key = [0u8; 32];
        hkdf.expand(direction.as_bytes(), &mut key)
            .map_err(|_| MeekError::InvalidPadding("padding HKDF expand failed".into()))?;
        let iv = [0u8; 16];
        let cipher = <ctr::Ctr128BE<aes::Aes256> as ctr::cipher::KeyIvInit>::new(
            (&key).into(),
            (&iv).into(),
        );
        Ok(Self { cipher })
    }
}

impl StreamCipher for AesCtrPaddingCipher {
    fn xor_keystream(&mut self, data: &mut [u8]) {
        <ctr::Ctr128BE<aes::Aes256> as ctr::cipher::StreamCipher>::apply_keystream(
            &mut self.cipher,
            data,
        );
    }
}

/// **STUB / UNVERIFIED**: Placeholder for HKDF-SHA256 + AES-256-CTR cipher used
/// in Psiphon v4 payload padding (`psiphon/common/protocol/meek.go:162-182`).
/// Pure `std` crate does not include AES/HKDF; wire to `aes`/`ctr`/`hkdf`/`sha2`
/// when integrating into `psiphon-rust`.
#[derive(Debug, Clone)]
pub struct AesCtrPaddingCipherStub;

impl AesCtrPaddingCipherStub {
    pub fn new_unverified(
        _direction: &str,
        _obfuscated_key: &str,
        _obfuscated_cookie: &str,
    ) -> Result<Self, MeekError> {
        Err(MeekError::UnimplementedStub(
            "HKDF-SHA256 + AES-256-CTR meek payload padding cipher is not implemented in std-only crate (unverified)",
        ))
    }
}

/// Receiver state for byte-at-a-time v4 payload padding consumption.
/// Source: `psiphon/common/protocol/meek.go:42-46`, `253-376`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PaddingConsumeState {
    Prefix,
    SizeByte1,
    SizeByte2,
    Padding { remaining: usize },
}

/// Outcome of consuming a v4 payload padding header from a response chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaddingConsumeOutcome {
    /// Complete unpadded payload prefix consumed; `offset` is start of real data.
    NoPadding { consumed: usize },
    /// Complete padding header + padding bytes consumed; `offset` is start of real data.
    PaddingConsumed { consumed: usize, padding_len: usize },
    /// Caller must supply more bytes (partial read across a retry boundary).
    NeedMore { consumed: usize },
    /// Empty body (`0` bytes at Prefix state -> omit-padding special case).
    ImmediateEof,
}

/// Psiphon v4 payload padding encoder/decoder state machine.
/// Matches `MeekPayloadPaddingState` in `psiphon/common/protocol/meek.go`.
pub struct MeekPaddingCodec<C: StreamCipher> {
    cipher: C,
    omit_probability: f64,
    min_size: usize,
    max_size: usize,
    rx_state: PaddingConsumeState,
    rx_size_hi: u8,
    rx_current_padding_len: usize,
}

impl<C: StreamCipher> MeekPaddingCodec<C> {
    pub fn new(
        cipher: C,
        omit_probability: f64,
        min_size: usize,
        max_size: usize,
    ) -> Result<Self, MeekError> {
        if min_size > max_size || max_size > MEEK_PAYLOAD_PADDING_MAX_SIZE {
            return Err(MeekError::InvalidPadding(format!(
                "invalid padding range {min_size}..={max_size} (max {MEEK_PAYLOAD_PADDING_MAX_SIZE})"
            )));
        }
        if !(0.0..=1.0).contains(&omit_probability) {
            return Err(MeekError::InvalidPadding(
                "omit_probability must be in 0.0..=1.0".to_string(),
            ));
        }
        Ok(Self {
            cipher,
            omit_probability,
            min_size,
            max_size,
            rx_state: PaddingConsumeState::Prefix,
            rx_size_hi: 0,
            rx_current_padding_len: 0,
        })
    }

    /// Encode the next padding header/bytes (`add_padding = false` emits the
    /// 1-byte NoPadding prefix; `add_padding = true` emits either empty vec on
    /// omit or `1-byte prefix || 2-byte BE len || random padding`).
    pub fn encode_next_padding(
        &mut self,
        add_padding: bool,
        rng: &mut impl RngSource,
    ) -> Result<Vec<u8>, MeekError> {
        if add_padding && rng.next_f64()? < self.omit_probability {
            return Ok(Vec::new());
        }
        if !add_padding {
            let mut prefix = [MEEK_PAYLOAD_PADDING_PREFIX_NO_PADDING];
            self.cipher.xor_keystream(&mut prefix);
            return Ok(prefix.to_vec());
        }
        let span = self.max_size - self.min_size + 1;
        let pad_len = self.min_size + rng.next_usize(span)?;
        let mut preamble = [
            MEEK_PAYLOAD_PADDING_PREFIX_PADDING,
            ((pad_len >> 8) & 0xFF) as u8,
            (pad_len & 0xFF) as u8,
        ];
        self.cipher.xor_keystream(&mut preamble);
        let mut out = vec![0u8; 3 + pad_len];
        out[0..3].copy_from_slice(&preamble);
        rng.fill_bytes(&mut out[3..])?;
        Ok(out)
    }

    /// Consume padding bytes from `input`, resuming cleanly across 1-byte or
    /// arbitrary partial reads.
    pub fn consume_padding(&mut self, input: &[u8]) -> Result<PaddingConsumeOutcome, MeekError> {
        if input.is_empty() && self.rx_state == PaddingConsumeState::Prefix {
            return Ok(PaddingConsumeOutcome::ImmediateEof);
        }
        let mut pos = 0usize;
        while pos < input.len() {
            match self.rx_state {
                PaddingConsumeState::Prefix => {
                    let mut b = [input[pos]];
                    pos += 1;
                    self.cipher.xor_keystream(&mut b);
                    match b[0] {
                        MEEK_PAYLOAD_PADDING_PREFIX_NO_PADDING => {
                            return Ok(PaddingConsumeOutcome::NoPadding { consumed: pos });
                        }
                        MEEK_PAYLOAD_PADDING_PREFIX_PADDING => {
                            self.rx_state = PaddingConsumeState::SizeByte1;
                        }
                        other => {
                            return Err(MeekError::InvalidPadding(format!(
                                "unknown padding prefix byte 0x{other:02x}"
                            )));
                        }
                    }
                }
                PaddingConsumeState::SizeByte1 => {
                    let mut b = [input[pos]];
                    pos += 1;
                    self.cipher.xor_keystream(&mut b);
                    self.rx_size_hi = b[0];
                    self.rx_state = PaddingConsumeState::SizeByte2;
                }
                PaddingConsumeState::SizeByte2 => {
                    let mut b = [input[pos]];
                    pos += 1;
                    self.cipher.xor_keystream(&mut b);
                    let pad_len = u16::from_be_bytes([self.rx_size_hi, b[0]]) as usize;
                    self.rx_current_padding_len = pad_len;
                    if pad_len == 0 {
                        self.rx_state = PaddingConsumeState::Prefix;
                        return Ok(PaddingConsumeOutcome::PaddingConsumed {
                            consumed: pos,
                            padding_len: 0,
                        });
                    }
                    self.rx_state = PaddingConsumeState::Padding { remaining: pad_len };
                }
                PaddingConsumeState::Padding { remaining } => {
                    let avail = input.len() - pos;
                    let take = avail.min(remaining);
                    pos += take;
                    let left = remaining - take;
                    if left == 0 {
                        self.rx_state = PaddingConsumeState::Prefix;
                        return Ok(PaddingConsumeOutcome::PaddingConsumed {
                            consumed: pos,
                            padding_len: self.rx_current_padding_len,
                        });
                    }
                    self.rx_state = PaddingConsumeState::Padding { remaining: left };
                }
            }
        }
        Ok(PaddingConsumeOutcome::NeedMore { consumed: pos })
    }
}

// ---------------------------------------------------------------------------
// Injectable transport, dialer & cookie-sealer traits + stubs
// ---------------------------------------------------------------------------

/// Dialing parameters passed to an injected [`Dialer`] (separating network
/// destination from TLS SNI and verification constraints).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialParams {
    pub dial_address: String,
    pub use_tls: bool,
    pub sni_server_name: Option<String>,
    pub verify_server_name: Option<String>,
    pub verify_pins: Vec<String>,
    pub disable_system_root_cas: bool,
}

/// Abstract bidirectional stream returned by [`Dialer`].
pub trait TransportConn: Send {
    fn negotiated_alpn(&self) -> Option<&str>;
    fn close(&mut self) -> Result<(), MeekError>;
}

/// Injectable TCP/TLS dialer skeleton for fronted meek connections.
pub trait Dialer: Send + Sync {
    fn dial(&self, params: &DialParams) -> Result<Box<dyn TransportConn>, MeekError>;
}

/// Injectable HTTP round-tripper skeleton for fronted meek connections.
pub trait HttpTransport: Send + Sync {
    fn round_trip(&self, request: &MeekHttpRequest) -> Result<MeekHttpResponse, MeekError>;
    fn close_idle_connections(&self) {}
}

/// Injectable cookie sealer encoding [`MeekCookieData`] into the initial cookie
/// value string sent on the first request.
pub trait CookieSealer: Send + Sync {
    fn seal_cookie(&self, data: &MeekCookieData) -> Result<String, MeekError>;
}

/// **STUB / UNVERIFIED**: Real TLS/uTLS dialer with domain-fronting SNI
/// separation and certificate pin verification.
///
/// Intentionally returns [`MeekError::UnimplementedStub`]; no live network or
/// TLS handshake is performed in this crate.
#[derive(Debug, Default, Clone)]
pub struct RealTlsDialerStub;

impl Dialer for RealTlsDialerStub {
    fn dial(&self, params: &DialParams) -> Result<Box<dyn TransportConn>, MeekError> {
        let _ = params;
        Err(MeekError::UnimplementedStub(
            "RealTlsDialerStub: real TLS/uTLS fronting dialer is not implemented (unverified)",
        ))
    }
}

/// **STUB / UNVERIFIED**: Real HTTP/1.1, HTTP/2, or HTTP/3-QUIC transport.
///
/// Intentionally returns [`MeekError::UnimplementedStub`]; live HTTP round-trip
/// over CDN edges is unverified here.
#[derive(Debug, Default, Clone)]
pub struct RealHttpTransportStub;

impl HttpTransport for RealHttpTransportStub {
    fn round_trip(&self, _request: &MeekHttpRequest) -> Result<MeekHttpResponse, MeekError> {
        Err(MeekError::UnimplementedStub(
            "RealHttpTransportStub: real HTTP/HTTPS/QUIC transport is not implemented (unverified)",
        ))
    }
}

/// **STUB / UNVERIFIED**: Real Psiphon NaCl `crypto_box` + obfuscator-preamble
/// cookie sealer (`psiphon/meekConn.go:1966-2026`).
///
/// Upstream encrypts [`MeekCookieData`] JSON with NaCl box (all-zero 24-byte
/// nonce, ephemeral Curve25519 keypair + server's 32-byte
/// `meekCookieEncryptionPublicKey`), prepends the 32-byte ephemeral public key,
/// wraps with an OSSH-style obfuscator preamble keyed by `meekObfuscatedKey`,
/// and Base64-encodes the result. Pure `std` does not implement Curve25519 /
/// XSalsa20-Poly1305.
#[derive(Debug, Clone)]
pub struct NaclCookieSealerStub {
    pub public_key_b64: String,
    pub obfuscated_key: String,
}

impl CookieSealer for NaclCookieSealerStub {
    fn seal_cookie(&self, _data: &MeekCookieData) -> Result<String, MeekError> {
        Err(MeekError::UnimplementedStub(
            "NaclCookieSealerStub: NaCl crypto_box + obfuscator cookie sealing not implemented in std-only crate (unverified)",
        ))
    }
}

// ---------------------------------------------------------------------------
// MeekClient state machine driving fragmentation, retries, polling & sessions
// ---------------------------------------------------------------------------

/// Summary of one completed relay round-trip exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayExchangeOutcome {
    pub sent_bytes: usize,
    pub received_bytes: Vec<u8>,
    pub attempts: u32,
    pub next_poll_interval: Duration,
    pub session_rotated: bool,
}

/// Stateful fronted meek client operating over an injected [`HttpTransport`].
pub struct MeekClient<T: HttpTransport, R: RngSource> {
    config: MeekConfig,
    transport: T,
    rng: R,
    fragmenter: PayloadFragmenter,
    polling: PollingScheduler,
    active_session_token: Option<String>,
    request_padding: Option<MeekPaddingCodec<Box<dyn StreamCipher>>>,
    response_padding: Option<MeekPaddingCodec<Box<dyn StreamCipher>>>,
    closed: bool,
}

impl<T: HttpTransport, R: RngSource> MeekClient<T, R> {
    /// Create a new [`MeekClient`], validating `config` and sealing the initial
    /// cookie/session credential when in `Relay` mode.
    ///
    /// When `enable_payload_padding` is enabled, the client refuses to start
    /// unless a real padding cipher can be derived from a sealed relay cookie
    /// and `obfuscated_key` (fail-closed: no "p=true without codec" path).
    pub fn new(
        config: MeekConfig,
        transport: T,
        mut rng: R,
        sealer: Option<&dyn CookieSealer>,
    ) -> Result<Self, MeekError> {
        config.validate()?;
        let chunk_overhead = if config.enable_payload_padding {
            MEEK_PAYLOAD_PADDING_PREFIX_SIZE
        } else {
            0
        };
        let fragmenter = PayloadFragmenter::new(
            config
                .limit_request_payload_length
                .saturating_sub(chunk_overhead),
        )?;
        let polling = PollingScheduler::new(config.polling, &mut rng)?;

        let active_session_token = match config.mode {
            MeekMode::Relay => {
                if let Some(s) = sealer {
                    let cookie_data = MeekCookieData::new_relay(
                        config.client_tunnel_protocol.clone(),
                        config.enable_payload_padding,
                    );
                    Some(s.seal_cookie(&cookie_data)?)
                } else {
                    // When no cookie sealer is provided (e.g. X-Session-Id header mode),
                    // generate a validated Psiphon-format session ID directly.
                    Some(SessionId::generate_psiphon(&mut rng)?.as_str().to_string())
                }
            }
            MeekMode::ObfuscatedRoundTrip
            | MeekMode::PlaintextRoundTrip
            | MeekMode::WrappedPlaintextRoundTrip => None,
        };

        let (request_padding, response_padding) = if config.enable_payload_padding {
            if config.mode != MeekMode::Relay {
                return Err(MeekError::UnsupportedMode(
                    "payload padding requires Relay mode",
                ));
            }
            let obfuscated_key = config
                .obfuscated_key
                .as_deref()
                .filter(|k| !k.is_empty())
                .ok_or(MeekError::UnsupportedMode(
                    "payload padding requires obfuscated_key for cipher derivation",
                ))?;
            if sealer.is_none() {
                return Err(MeekError::UnsupportedMode(
                    "payload padding requires a cookie sealer so the obfuscated cookie/cipher is initialized",
                ));
            }
            let cookie_value = active_session_token
                .as_deref()
                .filter(|v| !v.is_empty())
                .ok_or(MeekError::UnsupportedMode(
                    "payload padding requires an initialized obfuscated cookie",
                ))?;
            let max_pad =
                MEEK_PAYLOAD_PADDING_MAX_SIZE.min(config.limit_request_payload_length.saturating_sub(3));
            let req_cipher = AesCtrPaddingCipher::new(
                MEEK_PADDING_DIRECTION_REQUESTS,
                obfuscated_key,
                cookie_value,
            )?;
            let resp_cipher = AesCtrPaddingCipher::new(
                MEEK_PADDING_DIRECTION_RESPONSES,
                obfuscated_key,
                cookie_value,
            )?;
            (
                Some(MeekPaddingCodec::new(
                    Box::new(req_cipher) as Box<dyn StreamCipher>,
                    0.0,
                    0,
                    max_pad,
                )?),
                Some(MeekPaddingCodec::new(
                    Box::new(resp_cipher) as Box<dyn StreamCipher>,
                    0.0,
                    0,
                    0,
                )?),
            )
        } else {
            (None, None)
        };

        Ok(Self {
            config,
            transport,
            rng,
            fragmenter,
            polling,
            active_session_token,
            request_padding,
            response_padding,
            closed: false,
        })
    }

    pub fn config(&self) -> &MeekConfig {
        &self.config
    }

    pub fn active_session_token(&self) -> Option<&str> {
        self.active_session_token.as_deref()
    }

    pub fn pending_send_bytes(&self) -> usize {
        self.fragmenter.pending_len()
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn close(&mut self) {
        self.closed = true;
        self.transport.close_idle_connections();
    }

    /// Enqueue upstream payload bytes to be fragmented into `<= limit_request_payload_length`
    /// POST requests.
    pub fn enqueue_write(&mut self, data: &[u8]) -> Result<(), MeekError> {
        if self.closed {
            return Err(MeekError::Closed);
        }
        if self.config.mode != MeekMode::Relay {
            return Err(MeekError::UnsupportedMode("enqueue_write requires Relay mode"));
        }
        self.fragmenter.push(data);
        Ok(())
    }

    /// Execute one relay round-trip step: pops up to `limit_request_payload_length`
    /// queued upstream bytes (or sends an empty poll), retries transient I/O or
    /// partial responses using `Range: bytes=<offset>-`, updates the session
    /// cookie if rotated via `Set-Cookie`, and advances the polling interval.
    ///
    /// Note: simulated retry elapsed time advances by the scheduled retry delay
    /// without calling `std::thread::sleep`, keeping unit tests instantaneous
    /// and deterministic.
    pub fn relay_step(&mut self) -> Result<RelayExchangeOutcome, MeekError> {
        if self.closed {
            return Err(MeekError::Closed);
        }
        if self.config.mode != MeekMode::Relay {
            return Err(MeekError::UnsupportedMode("relay_step requires Relay mode"));
        }

        let chunk = self.fragmenter.next_chunk().unwrap_or_default();
        let sent_bytes = chunk.len();
        let request_body = if let Some(codec) = self.request_padding.as_mut() {
            let add_padding = chunk.is_empty();
            let header = codec.encode_next_padding(add_padding, &mut self.rng)?;
            let mut body = header;
            body.extend_from_slice(&chunk);
            body
        } else {
            chunk.clone()
        };
        let mut reassembler = ResponseReassembler::new(self.config.max_receive_buffer_length);
        let mut retry_sched = RetrySchedule::new(self.config.retry)?;
        let mut simulated_elapsed = Duration::ZERO;
        let cookie_name = match &self.config.session_mode {
            SessionTransportMode::Cookie { name }
            | SessionTransportMode::Both {
                cookie_name: name, ..
            } => Some(name.as_str()),
            SessionTransportMode::Header { .. } => None,
        };

        let mut try_index: u32 = 0;
        loop {
            let req_body = if reassembler.server_acknowledged_request() {
                Vec::new()
            } else {
                request_body.clone()
            };
            let range_offset = if try_index > 0 {
                Some(reassembler.received_offset())
            } else {
                None
            };
            let req = build_meek_request(
                &self.config,
                self.active_session_token.as_deref(),
                req_body,
                range_offset,
            )?;

            match self.transport.round_trip(&req) {
                Ok(resp) => {
                    let complete = reassembler.feed_response(try_index, &resp, cookie_name)?;
                    if complete {
                        break;
                    }
                    // Body interrupted mid-stream -> retryable with Range header
                    let err_msg = resp
                        .body_interrupted_error
                        .unwrap_or_else(|| "truncated response body".to_string());
                    match retry_sched.next_retry_delay(simulated_elapsed) {
                        Some(delay) => {
                            simulated_elapsed += delay;
                            try_index += 1;
                            continue;
                        }
                        None => {
                            return Err(MeekError::RetryExhausted {
                                attempts: try_index + 1,
                                last_error: err_msg,
                            });
                        }
                    }
                }
                Err(err) if err.is_retryable() => {
                    match retry_sched.next_retry_delay(simulated_elapsed) {
                        Some(delay) => {
                            simulated_elapsed += delay;
                            try_index += 1;
                            continue;
                        }
                        None => {
                            return Err(MeekError::RetryExhausted {
                                attempts: try_index + 1,
                                last_error: err.to_string(),
                            });
                        }
                    }
                }
                Err(fatal) => return Err(fatal),
            }
        }

        let mut session_rotated = false;
        if let Some(new_sid) = reassembler.updated_session_id() {
            if self.active_session_token.as_deref() != Some(new_sid) {
                self.active_session_token = Some(new_sid.to_string());
                session_rotated = true;
            }
        }

        let received_bytes = reassembler.into_body();
        let received_bytes = if let Some(codec) = self.response_padding.as_mut() {
            match codec.consume_padding(&received_bytes)? {
                PaddingConsumeOutcome::ImmediateEof => Vec::new(),
                PaddingConsumeOutcome::NoPadding { consumed }
                | PaddingConsumeOutcome::PaddingConsumed { consumed, .. } => {
                    if consumed > received_bytes.len() {
                        return Err(MeekError::InvalidPadding(format!(
                            "padding consumption {consumed} exceeds response length {}",
                            received_bytes.len()
                        )));
                    }
                    received_bytes[consumed..].to_vec()
                }
                PaddingConsumeOutcome::NeedMore { consumed } => {
                    return Err(MeekError::InvalidPadding(format!(
                        "truncated response padding after {consumed} bytes"
                    )));
                }
            }
        } else {
            received_bytes
        };
        let next_poll_interval =
            self.polling
                .on_exchange(sent_bytes, received_bytes.len(), &mut self.rng)?;

        Ok(RelayExchangeOutcome {
            sent_bytes,
            received_bytes,
            attempts: try_index + 1,
            next_poll_interval,
            session_rotated,
        })
    }

    /// Execute a single `ObfuscatedRoundTrip` request targeting `endpoint`
    /// (e.g. `"tactics"`).
    pub fn obfuscated_round_trip(
        &mut self,
        endpoint: &str,
        request_body: Vec<u8>,
        sealer: &dyn CookieSealer,
    ) -> Result<Vec<u8>, MeekError> {
        if self.closed {
            return Err(MeekError::Closed);
        }
        if self.config.mode != MeekMode::ObfuscatedRoundTrip {
            return Err(MeekError::UnsupportedMode(
                "obfuscated_round_trip requires ObfuscatedRoundTrip mode",
            ));
        }
        let cookie_data =
            MeekCookieData::new_endpoint(self.config.client_tunnel_protocol.clone(), endpoint);
        let sealed = sealer.seal_cookie(&cookie_data)?;
        let req = build_meek_request(&self.config, Some(&sealed), request_body, None)?;
        let resp = self.transport.round_trip(&req)?;
        if resp.status_code != 200 {
            return Err(MeekError::UnexpectedStatus {
                expected: 200,
                actual: resp.status_code,
            });
        }
        if let Some(err_msg) = resp.body_interrupted_error {
            return Err(MeekError::TransportIo(err_msg));
        }
        Ok(resp.body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn sample_fronted_config() -> MeekConfig {
        MeekConfig {
            mode: MeekMode::Relay,
            dial_address: "cdn-edge.example.net:443".to_string(),
            use_https: true,
            use_quic: false,
            sni_server_name: Some("front.example.net".to_string()),
            host_header: "origin.psiphon-test.invalid".to_string(),
            method: "POST".to_string(),
            path: "/".to_string(),
            add_psiphon_fronting_header: true,
            verify_server_name: Some("front.example.net".to_string()),
            verify_pins: Vec::new(),
            disable_system_root_cas: false,
            client_tunnel_protocol: TUNNEL_PROTOCOL_FRONTED_MEEK_OSSH.to_string(),
            cookie_encryption_public_key: Some(base64_encode(&[0x11; 32], true)),
            obfuscated_key: Some("0011223344556677".to_string()),
            session_mode: SessionTransportMode::Cookie {
                name: "Q".to_string(),
            },
            content_type: DEFAULT_CONTENT_TYPE.to_string(),
            additional_headers: vec![("User-Agent".to_string(), "TestAgent/1.0".to_string())],
            limit_request_payload_length: MEEK_MAX_REQUEST_PAYLOAD_LENGTH,
            max_receive_buffer_length: MEEK_DEFAULT_FULL_RECEIVE_BUFFER_LENGTH,
            enable_payload_padding: false,
            polling: PollingPolicy::default(),
            retry: RetryPolicy::default(),
        }
    }

    struct PlaintextTestSealer;
    impl CookieSealer for PlaintextTestSealer {
        fn seal_cookie(&self, data: &MeekCookieData) -> Result<String, MeekError> {
            Ok(base64_encode(data.to_json()?.as_bytes(), true))
        }
    }

    struct RepeatingXorCipher {
        key: Vec<u8>,
        pos: usize,
    }
    impl RepeatingXorCipher {
        fn new(key: &[u8]) -> Self {
            Self {
                key: key.to_vec(),
                pos: 0,
            }
        }
    }
    impl StreamCipher for RepeatingXorCipher {
        fn xor_keystream(&mut self, data: &mut [u8]) {
            for b in data.iter_mut() {
                *b ^= self.key[self.pos % self.key.len()];
                self.pos += 1;
            }
        }
    }

    struct ScriptedTransport {
        requests: Mutex<Vec<MeekHttpRequest>>,
        responses: Mutex<VecDeque<Result<MeekHttpResponse, MeekError>>>,
    }

    impl ScriptedTransport {
        fn new(responses: Vec<Result<MeekHttpResponse, MeekError>>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses.into()),
            }
        }

        fn recorded_requests(&self) -> Vec<MeekHttpRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl HttpTransport for ScriptedTransport {
        fn round_trip(&self, request: &MeekHttpRequest) -> Result<MeekHttpResponse, MeekError> {
            self.requests.lock().unwrap().push(request.clone());
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(MeekHttpResponse::ok(Vec::new())))
        }
    }

    #[test]
    fn config_validation_and_fronting_separation() {
        let cfg = sample_fronted_config();
        assert!(cfg.validate().is_ok());
        assert!(cfg.is_domain_fronted());

        // Mutual exclusion: use_quic && use_https
        let mut bad = cfg.clone();
        bad.use_quic = true;
        assert!(matches!(bad.validate(), Err(MeekError::InvalidConfig(_))));

        // VerifyPins requires VerifyServerName
        let mut bad = cfg.clone();
        bad.verify_server_name = None;
        bad.verify_pins = vec!["pin123".to_string()];
        assert!(matches!(bad.validate(), Err(MeekError::InvalidConfig(_))));

        // DisableSystemRootCAs forbids VerifyServerName
        let mut bad = cfg.clone();
        bad.disable_system_root_cas = true;
        bad.verify_server_name = Some("front.example.net".to_string());
        assert!(matches!(bad.validate(), Err(MeekError::InvalidConfig(_))));

        // PlaintextRoundTrip requires HTTPS + VerifyServerName (unless DisableSystemRootCAs)
        let mut pt = cfg.clone();
        pt.mode = MeekMode::PlaintextRoundTrip;
        pt.verify_server_name = None;
        assert!(matches!(pt.validate(), Err(MeekError::InvalidConfig(_))));
        pt.verify_server_name = Some("front.example.net".to_string());
        assert!(pt.validate().is_ok());

        // SNI must not be an IP address literal
        let mut bad_sni = cfg.clone();
        bad_sni.sni_server_name = Some("151.101.1.1".to_string());
        assert!(matches!(bad_sni.validate(), Err(MeekError::InvalidConfig(_))));

        // CRLF injection in host_header rejected
        let mut bad_host = cfg.clone();
        bad_host.host_header = "evil.example\r\nX-Injected: 1".to_string();
        assert!(matches!(bad_host.validate(), Err(MeekError::InvalidConfig(_))));

        // Debug redacts sensitive keys
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("0011223344556677"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn meek_cookie_data_and_endpoint_config_json_roundtrip() {
        let cookie = MeekCookieData::new_relay(TUNNEL_PROTOCOL_FRONTED_MEEK_OSSH, true);
        let json = cookie.to_json().unwrap();
        assert_eq!(json, r#"{"v":4,"p":true,"t":"FRONTED-MEEK-OSSH"}"#);
        let parsed = MeekCookieData::from_json(&json).unwrap();
        assert_eq!(parsed, cookie);

        // Padding on v3 rejected
        assert!(matches!(
            MeekCookieData::from_json(r#"{"v":3,"p":true}"#),
            Err(MeekError::InvalidCookie(_))
        ));

        // Parse ServerEntry meek fields while ignoring unknown fields
        let key_b64 = base64_encode(&[0x22; 32], true);
        let se_json = format!(
            r#"{{
                "ipAddress": "198.51.100.10",
                "frontingProviderID": "fastly-1",
                "meekServerPort": 443,
                "meekCookieEncryptionPublicKey": "{key_b64}",
                "meekObfuscatedKey": "deadbeef",
                "meekFrontingHosts": ["origin1.example.invalid", "origin2.example.invalid"],
                "meekFrontingAddresses": ["edge.fastly.example", "151.101.1.5:8443"],
                "meekFrontingDisableSNI": false,
                "capabilities": ["FRONTED-MEEK-OSSH"]
            }}"#
        );
        let ep = MeekEndpointConfig::from_json_str(&se_json).unwrap();
        assert_eq!(ep.fronting_provider_id.as_deref(), Some("fastly-1"));
        let resolved = ep.resolve_fronting_endpoints(true).unwrap();
        assert_eq!(
            resolved,
            vec![
                (
                    "edge.fastly.example:443".to_string(),
                    Some("edge.fastly.example".to_string())
                ),
                ("151.101.1.5:8443".to_string(), None), // IP address omits SNI
            ]
        );

        let meek_cfg = ep.to_fronted_relay_config(0, 1, true).unwrap();
        assert_eq!(meek_cfg.host_header, "origin2.example.invalid");
        assert_eq!(meek_cfg.sni_server_name.as_deref(), Some("edge.fastly.example"));
        assert_eq!(
            meek_cfg.verify_server_name.as_deref(),
            Some("edge.fastly.example")
        );
        assert!(meek_cfg.is_domain_fronted());
    }

    #[test]
    fn meek_config_tls_verification_is_fail_closed() {
        let base = sample_fronted_config();

        // HTTPS relay with neither verify_server_name nor disable_system_root_cas
        // must be rejected (no silent skip-verification path).
        let mut fail_open = base.clone();
        fail_open.verify_server_name = None;
        fail_open.disable_system_root_cas = false;
        assert!(matches!(
            fail_open.validate(),
            Err(MeekError::InvalidConfig(_))
        ));

        // Explicit disable_system_root_cas is an allowed opt-out.
        let mut disabled = fail_open.clone();
        disabled.disable_system_root_cas = true;
        assert!(disabled.validate().is_ok());

        // WrappedPlaintextRoundTrip has its own inner security layer and may omit verify.
        let mut wrapped = fail_open.clone();
        wrapped.mode = MeekMode::WrappedPlaintextRoundTrip;
        assert!(wrapped.validate().is_ok());

        // QUIC cannot use verify_server_name/pins, so it requires explicit
        // disable_system_root_cas; otherwise reject.
        let mut quic = base.clone();
        quic.use_https = false;
        quic.use_quic = true;
        quic.sni_server_name = None;
        quic.verify_server_name = None;
        quic.disable_system_root_cas = false;
        assert!(matches!(quic.validate(), Err(MeekError::InvalidConfig(_))));
        quic.disable_system_root_cas = true;
        assert!(quic.validate().is_ok());

        // Plaintext HTTP (no TLS) is unaffected by the TLS verification rule.
        let mut plain_http = base.clone();
        plain_http.use_https = false;
        plain_http.sni_server_name = None;
        plain_http.verify_server_name = None;
        assert!(plain_http.validate().is_ok());
    }

    #[test]
    fn json_parser_rejects_excessive_nesting_and_parses_unicode() {
        let deep = format!("{}0{}", "[".repeat(200_000), "]".repeat(200_000));
        assert!(matches!(
            MeekCookieData::from_json(&deep),
            Err(MeekError::InvalidCookie(_))
        ));
        let deep_obj = format!("{}{}", "{\"a\":".repeat(200), "0".to_string() + &"}".repeat(200));
        assert!(matches!(
            MeekEndpointConfig::from_json_str(&deep_obj),
            Err(MeekError::InvalidCookie(_))
        ));
        // Exactly at the 128-level boundary is accepted.
        let ok_depth = format!("{}0{}", "[".repeat(128), "]".repeat(128));
        assert!(JsonParser::new(&ok_depth).parse_root().is_ok());
        let too_deep = format!("{}0{}", "[".repeat(129), "]".repeat(129));
        assert!(JsonParser::new(&too_deep).parse_root().is_err());

        let parsed = MeekCookieData::from_json(
            r#"{"v":4,"p":true,"t":"FRONTED-MEEK-OSSH","e":"tactics-\u4e2d\u6587"}"#,
        )
        .unwrap();
        assert_eq!(parsed.endpoint.as_deref(), Some("tactics-中文"));
        let cookie = MeekCookieData::from_json(
            "{\"v\":4,\"t\":\"FRONTED-MEEK-OSSH\",\"e\":\"a-日本語-é-🙂\"}",
        )
        .unwrap();
        assert_eq!(cookie.endpoint.as_deref(), Some("a-日本語-é-🙂"));
    }

    #[test]
    fn fronting_spec_validation_and_sni_resolution() {
        let spec = FrontingSpec {
            fronting_provider_id: "p1".to_string(),
            transports: vec![FrontingTransport::Https],
            addresses: vec!["front.cdn.example".to_string(), "151.101.0.1".to_string()],
            disable_sni: false,
            skip_verify: false,
            verify_server_name: Some("front.cdn.example".to_string()),
            verify_pins: vec!["pinA".to_string()],
            host: "origin.example".to_string(),
        };
        assert!(spec.validate(false).is_ok());
        assert_eq!(
            spec.resolve_dial_and_sni(0).unwrap(),
            (
                "front.cdn.example:443".to_string(),
                Some("front.cdn.example".to_string())
            )
        );
        assert_eq!(
            spec.resolve_dial_and_sni(1).unwrap(),
            ("151.101.0.1:443".to_string(), None)
        );

        let mut bad_skip = spec.clone();
        bad_skip.skip_verify = true;
        assert!(bad_skip.validate(false).is_err());
        assert!(bad_skip.validate(true).is_err()); // verify_server_name still set
    }

    #[test]
    fn session_id_generation_validation_and_set_cookie_parsing() {
        let mut rng = DeterministicRng::seeded(42);
        for _ in 0..32 {
            let sid = SessionId::generate_psiphon(&mut rng).unwrap();
            let validated = SessionId::validate_psiphon(sid.as_str()).unwrap();
            assert_eq!(validated, sid);
            assert!(!sid.as_str().contains('='));
        }

        // Too short (7 bytes -> 10 base64 chars)
        let short = base64_encode(&[1u8; 7], false);
        assert!(SessionId::validate_psiphon(&short).is_err());
        // Too long (20 bytes)
        let long = base64_encode(&[1u8; 20], false);
        assert!(SessionId::validate_psiphon(&long).is_err());
        // Padded base64 rejected for Psiphon session ID
        let padded = base64_encode(&[1u8; 8], true);
        assert!(SessionId::validate_psiphon(&padded).is_err());

        // X-Session-Id header token validation
        assert!(SessionId::validate_header_token("abcd1234EFGH5678").is_ok());
        assert!(SessionId::validate_header_token("short").is_err());
        assert!(SessionId::validate_header_token("bad;header\r\n").is_err());

        assert_eq!(
            parse_set_cookie_value("Q=newSessionVal123; Path=/; HttpOnly", "Q").as_deref(),
            Some("newSessionVal123")
        );
        assert_eq!(parse_set_cookie_value("Other=val", "Q"), None);
    }

    #[test]
    fn request_builder_handles_host_sni_cookie_x_session_id_and_range() {
        let mut cfg = sample_fronted_config();
        cfg.session_mode = SessionTransportMode::Both {
            cookie_name: "M".to_string(),
            header_name: HEADER_X_SESSION_ID.to_string(),
        };
        // Attempt to override Content-Type via additional_headers should be ignored
        cfg.additional_headers
            .push(("Content-Type".to_string(), "text/plain".to_string()));
        cfg.additional_headers
            .push(("X-Custom".to_string(), "val".to_string()));

        let req = build_meek_request(&cfg, Some("sessionTok99"), b"abc".to_vec(), Some(128))
            .unwrap();
        assert_eq!(req.host_header, "origin.psiphon-test.invalid");
        assert_eq!(req.sni_server_name.as_deref(), Some("front.example.net"));
        assert_eq!(req.dial_address, "cdn-edge.example.net:443");
        assert_eq!(req.header("Cookie"), Some("M=sessionTok99"));
        assert_eq!(req.header(HEADER_X_SESSION_ID), Some("sessionTok99"));
        assert_eq!(
            req.header(HEADER_PSIPHON_FRONTING_ADDRESS),
            Some("cdn-edge.example.net")
        );
        assert_eq!(req.header("Range"), Some("bytes=128-"));
        assert_eq!(req.header("Content-Type"), Some(DEFAULT_CONTENT_TYPE));
        assert_eq!(req.header("X-Custom"), Some("val"));

        let head = String::from_utf8(req.render_http1_head()).unwrap();
        assert!(head.starts_with("POST / HTTP/1.1\r\nHost: origin.psiphon-test.invalid\r\n"));
    }

    #[test]
    fn polling_backoff_and_retry_schedule_state_machines() {
        let policy = PollingPolicy {
            min_interval: Duration::from_millis(100),
            min_interval_jitter: 0.0,
            max_interval: Duration::from_millis(500),
            max_interval_jitter: 0.0,
            multiplier: 2.0,
            interval_jitter: 0.0,
            apply_multiplier_probability: 1.0,
        };
        let mut rng = DeterministicRng::seeded(7);
        let mut sched = PollingScheduler::new(policy, &mut rng).unwrap();
        assert_eq!(sched.current_interval(), Duration::from_millis(100));

        // Data exchanged -> resets to 0
        assert_eq!(sched.on_exchange(10, 0, &mut rng).unwrap(), Duration::ZERO);
        // Empty exchange after 0 -> jumps to min_interval (100ms)
        assert_eq!(
            sched.on_exchange(0, 0, &mut rng).unwrap(),
            Duration::from_millis(100)
        );
        // Subsequent idle polls double up to max_interval (500ms)
        assert_eq!(
            sched.on_exchange(0, 0, &mut rng).unwrap(),
            Duration::from_millis(200)
        );
        assert_eq!(
            sched.on_exchange(0, 0, &mut rng).unwrap(),
            Duration::from_millis(400)
        );
        assert_eq!(
            sched.on_exchange(0, 0, &mut rng).unwrap(),
            Duration::from_millis(500)
        );
        // Receiving data resets back to 0
        assert_eq!(sched.on_exchange(0, 5, &mut rng).unwrap(), Duration::ZERO);

        // Retry schedule: always allows at least 1 retry even past deadline
        let rpol = RetryPolicy {
            deadline: Duration::from_millis(200),
            min_delay: Duration::from_millis(50),
            max_delay: Duration::from_millis(120),
            multiplier: 2.0,
            round_trip_timeout: Duration::from_secs(5),
        };
        let mut rs = RetrySchedule::new(rpol).unwrap();
        assert_eq!(
            rs.next_retry_delay(Duration::from_millis(500)),
            Some(Duration::from_millis(50))
        );
        // Second retry past deadline denied
        assert_eq!(rs.next_retry_delay(Duration::from_millis(550)), None);
    }

    #[test]
    fn v4_payload_padding_codec_byte_by_byte_and_immediate_eof() {
        let mut tx = MeekPaddingCodec::new(RepeatingXorCipher::new(b"secret-key"), 0.0, 4, 8)
            .unwrap();
        let mut rx = MeekPaddingCodec::new(RepeatingXorCipher::new(b"secret-key"), 0.0, 4, 8)
            .unwrap();
        let mut rng = DeterministicRng::seeded(99);

        // 1) Immediate EOF -> omitted padding
        assert_eq!(rx.consume_padding(&[]).unwrap(), PaddingConsumeOutcome::ImmediateEof);

        // 2) Unpadded payload prefix + data
        let mut msg1 = tx.encode_next_padding(false, &mut rng).unwrap();
        assert_eq!(msg1.len(), 1);
        msg1.extend_from_slice(b"SSH-2.0");
        assert_eq!(
            rx.consume_padding(&msg1).unwrap(),
            PaddingConsumeOutcome::NoPadding { consumed: 1 }
        );

        // 3) Padded empty payload consumed 1 byte at a time
        let padded = tx.encode_next_padding(true, &mut rng).unwrap();
        assert!(padded.len() >= 7 && padded.len() <= 11);
        let mut final_outcome = None;
        for (idx, &byte) in padded.iter().enumerate() {
            let outcome = rx.consume_padding(&[byte]).unwrap();
            if idx + 1 < padded.len() {
                assert_eq!(outcome, PaddingConsumeOutcome::NeedMore { consumed: 1 });
            } else {
                final_outcome = Some(outcome);
            }
        }
        assert_eq!(
            final_outcome,
            Some(PaddingConsumeOutcome::PaddingConsumed {
                consumed: 1,
                padding_len: padded.len() - 3,
            })
        );
    }

    #[test]
    fn meek_client_fragmentation_partial_retry_reassembly_and_session_rotation() {
        let mut cfg = sample_fronted_config();
        cfg.limit_request_payload_length = 4; // Force fragmentation of 6-byte write into 4 + 2

        let rotated_sid = SessionId::generate_psiphon(&mut DeterministicRng::seeded(123))
            .unwrap()
            .as_str()
            .to_string();

        // Script for chunk 1 ("ABCD"):
        // - Attempt 0: transient TransportIo error -> resend "ABCD" with Range: bytes=0-
        // - Attempt 1: 206 Partial with Set-Cookie rotation + "part1-" + body_interrupted_error
        // - Attempt 2: server already acked body, so client omits body and sends Range: bytes=6-;
        //   server responds 200 OK (upstream tolerates 200 when expecting 206) with the
        //   complete response body from byte 0.
        // Script for chunk 2 ("EF"):
        // - Attempt 0: 200 OK with "done", using rotated session cookie!
        let transport = ScriptedTransport::new(vec![
            Err(MeekError::TransportIo("reset by peer".to_string())),
            Ok(MeekHttpResponse {
                status_code: 206,
                headers: vec![("Set-Cookie".to_string(), format!("Q={rotated_sid}; Path=/"))],
                body: b"part1-".to_vec(),
                body_interrupted_error: Some("eof mid-body".to_string()),
            }),
            Ok(MeekHttpResponse::ok(b"part1-part2".to_vec())),
            Ok(MeekHttpResponse::ok(b"done".to_vec())),
        ]);

        let mut client = MeekClient::new(
            cfg,
            transport,
            DeterministicRng::seeded(5),
            Some(&PlaintextTestSealer),
        )
        .unwrap();

        let initial_cookie = client.active_session_token().unwrap().to_string();
        client.enqueue_write(b"ABCDEF").unwrap();
        assert_eq!(client.pending_send_bytes(), 6);

        let r1 = client.relay_step().unwrap();
        assert_eq!(r1.sent_bytes, 4);
        assert_eq!(r1.received_bytes, b"part1-part2");
        assert_eq!(r1.attempts, 3);
        assert!(r1.session_rotated);
        assert_eq!(r1.next_poll_interval, Duration::ZERO);
        assert_eq!(client.active_session_token(), Some(rotated_sid.as_str()));

        let r2 = client.relay_step().unwrap();
        assert_eq!(r2.sent_bytes, 2);
        assert_eq!(r2.received_bytes, b"done");
        assert_eq!(r2.attempts, 1);
        assert!(!r2.session_rotated);

        let reqs = client.transport.recorded_requests();
        assert_eq!(reqs.len(), 4);
        // Attempt 0: full chunk, no Range, initial cookie
        assert_eq!(reqs[0].body, b"ABCD");
        assert_eq!(reqs[0].header("Range"), None);
        assert_eq!(reqs[0].header("Cookie"), Some(format!("Q={initial_cookie}").as_str()));
        // Attempt 1: resend chunk (server hadn't acked yet), Range: bytes=0-
        assert_eq!(reqs[1].body, b"ABCD");
        assert_eq!(reqs[1].header("Range"), Some("bytes=0-"));
        // Attempt 2: server acked -> empty body, Range: bytes=6-
        assert!(reqs[2].body.is_empty());
        assert_eq!(reqs[2].header("Range"), Some("bytes=6-"));
        // Next chunk: rotated session ID in Cookie!
        assert_eq!(reqs[3].body, b"EF");
        assert_eq!(reqs[3].header("Cookie"), Some(format!("Q={rotated_sid}").as_str()));
    }

    #[test]
    fn response_reassembler_retry_200_resets_and_206_checks_content_range() {
        // Golden retry-200 semantics: server ignores Range and returns one complete
        // response from byte 0. The reassembler must replace (not append to) the
        // partial buffer, so the stream is not corrupted by duplicated bytes.
        let mut reasm = ResponseReassembler::new(1024);
        let first = MeekHttpResponse {
            status_code: 200,
            headers: vec![],
            body: b"ABCDEF".to_vec(),
            body_interrupted_error: Some("partial body before retry".into()),
        };
        assert_eq!(reasm.feed_response(0, &first, None).unwrap(), false);
        assert_eq!(reasm.received_offset(), 6);

        let retry_full = MeekHttpResponse::ok(b"ABCDEFGHIJ".to_vec());
        assert_eq!(reasm.feed_response(1, &retry_full, None).unwrap(), true);
        assert_eq!(reasm.into_body(), b"ABCDEFGHIJ");

        // A shorter complete 200 still replaces the stale prefix.
        let mut reasm2 = ResponseReassembler::new(1024);
        assert_eq!(
            reasm2
                .feed_response(0, &MeekHttpResponse::ok(b"partial".to_vec()), None)
                .unwrap(),
            true
        );
        assert_eq!(
            reasm2
                .feed_response(1, &MeekHttpResponse::ok(b"REPLACED".to_vec()), None)
                .unwrap(),
            true
        );
        assert_eq!(reasm2.into_body(), b"REPLACED");

        // 206 with matching Content-Range start resumes at the right offset.
        let mut reasm3 = ResponseReassembler::new(1024);
        let partial = MeekHttpResponse {
            status_code: 206,
            headers: vec![("Content-Range".into(), "bytes 0-2/6".into())],
            body: b"abc".to_vec(),
            body_interrupted_error: Some("cut".into()),
        };
        assert_eq!(reasm3.feed_response(0, &partial, None).is_err(), true); // try 0 requires 200

        let mut reasm4 = ResponseReassembler::new(1024);
        let first_200 = MeekHttpResponse {
            status_code: 200,
            headers: vec![],
            body: b"abc".to_vec(),
            body_interrupted_error: Some("cut".into()),
        };
        assert_eq!(reasm4.feed_response(0, &first_200, None).unwrap(), false);
        let resume_206 = MeekHttpResponse {
            status_code: 206,
            headers: vec![("Content-Range".into(), "bytes 3-5/6".into())],
            body: b"def".to_vec(),
            body_interrupted_error: None,
        };
        assert_eq!(reasm4.feed_response(1, &resume_206, None).unwrap(), true);
        assert_eq!(reasm4.into_body(), b"abcdef");

        // 206 with mismatched/unparseable Content-Range must be rejected.
        let mut reasm5 = ResponseReassembler::new(1024);
        assert_eq!(reasm5.feed_response(0, &first_200, None).unwrap(), false);
        let bad_range = MeekHttpResponse {
            status_code: 206,
            headers: vec![("Content-Range".into(), "bytes 2-5/6".into())],
            body: b"cdef".to_vec(),
            body_interrupted_error: None,
        };
        assert!(matches!(
            reasm5.feed_response(1, &bad_range, None),
            Err(MeekError::InvalidContentRange(_))
        ));
        let bad_format = MeekHttpResponse {
            status_code: 206,
            headers: vec![("Content-Range".into(), "items 0-2/6".into())],
            body: b"def".to_vec(),
            body_interrupted_error: None,
        };
        assert!(matches!(
            reasm5.feed_response(1, &bad_format, None),
            Err(MeekError::InvalidContentRange(_))
        ));
    }

    #[test]
    fn meek_client_payload_padding_roundtrip_is_stripped_and_fail_closed() {
        let mut cfg = sample_fronted_config();
        cfg.enable_payload_padding = true;
        let obf_key = cfg.obfuscated_key.clone().unwrap();
        let cookie_json = MeekCookieData::new_relay(
            cfg.client_tunnel_protocol.clone(),
            true,
        )
        .to_json()
        .unwrap();
        let cookie_value = base64_encode(cookie_json.as_bytes(), true);

        // Simulate the server side with the same derived cipher streams.
        let mut srv_rx = MeekPaddingCodec::new(
            AesCtrPaddingCipher::new(
                MEEK_PADDING_DIRECTION_REQUESTS,
                &obf_key,
                &cookie_value,
            )
            .unwrap(),
            0.0,
            0,
            0,
        )
        .unwrap();
        let mut srv_tx = MeekPaddingCodec::new(
            AesCtrPaddingCipher::new(
                MEEK_PADDING_DIRECTION_RESPONSES,
                &obf_key,
                &cookie_value,
            )
            .unwrap(),
            0.0,
            0,
            0,
        )
        .unwrap();
        let server_body = {
            let mut hdr = srv_tx.encode_next_padding(false, &mut DeterministicRng::seeded(7)).unwrap();
            hdr.extend_from_slice(b"server-payload");
            hdr
        };
        let transport = ScriptedTransport::new(vec![Ok(MeekHttpResponse::ok(server_body))]);
        let mut client = MeekClient::new(
            cfg.clone(),
            transport,
            DeterministicRng::seeded(5),
            Some(&PlaintextTestSealer),
        )
        .unwrap();
        client.enqueue_write(b"client-payload").unwrap();
        let outcome = client.relay_step().unwrap();
        // Response padding prefix (1 byte) is consumed and stripped.
        assert_eq!(outcome.received_bytes, b"server-payload");
        assert_eq!(outcome.sent_bytes, b"client-payload".len());

        // Request body carried encoded padding prefix + payload, and server consumes it cleanly.
        let reqs = client.transport.recorded_requests();
        assert_eq!(reqs.len(), 1);
        let sent = &reqs[0].body;
        assert_ne!(sent.as_slice(), b"client-payload");
        match srv_rx.consume_padding(sent).unwrap() {
            PaddingConsumeOutcome::NoPadding { consumed } => {
                assert_eq!(consumed, 1);
                assert_eq!(&sent[consumed..], b"client-payload");
            }
            other => panic!("expected NoPadding, got {other:?}"),
        }

        // Fail-closed: advertising p=true without an injected/derivable cipher is rejected.
        let mut no_key = cfg.clone();
        no_key.obfuscated_key = None;
        let err = match MeekClient::new(
            no_key,
            ScriptedTransport::new(vec![]),
            DeterministicRng::seeded(1),
            Some(&PlaintextTestSealer),
        ) {
            Ok(_) => panic!("padding without obfuscated_key must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, MeekError::UnsupportedMode(_)));

        let err = match MeekClient::new(
            cfg.clone(),
            ScriptedTransport::new(vec![]),
            DeterministicRng::seeded(1),
            None,
        ) {
            Ok(_) => panic!("padding without cookie sealer must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, MeekError::UnsupportedMode(_)));
    }

    #[test]
    fn error_classification_and_fatal_status_stops_retry() {
        assert!(MeekError::TransportIo("x".into()).is_retryable());
        assert!(MeekError::Timeout("x".into()).is_retryable());
        assert!(MeekError::UnexpectedStatus {
            expected: 200,
            actual: 404
        }
        .is_fatal());

        let cfg = sample_fronted_config();
        let transport = ScriptedTransport::new(vec![Ok(MeekHttpResponse {
            status_code: 404,
            headers: Vec::new(),
            body: Vec::new(),
            body_interrupted_error: None,
        })]);
        let mut client =
            MeekClient::new(cfg, transport, DeterministicRng::seeded(1), None).unwrap();
        let err = client.relay_step().unwrap_err();
        assert_eq!(
            err,
            MeekError::UnexpectedStatus {
                expected: 200,
                actual: 404
            }
        );
        // Fatal 404 must not trigger retries
        assert_eq!(client.transport.recorded_requests().len(), 1);
    }

    #[test]
    fn stubs_explicitly_report_unimplemented() {
        let dialer = RealTlsDialerStub;
        let params = DialParams {
            dial_address: "example.com:443".into(),
            use_tls: true,
            sni_server_name: Some("example.com".into()),
            verify_server_name: None,
            verify_pins: Vec::new(),
            disable_system_root_cas: false,
        };
        assert!(matches!(
            dialer.dial(&params),
            Err(MeekError::UnimplementedStub(_))
        ));

        let http = RealHttpTransportStub;
        let req = build_meek_request(&sample_fronted_config(), None, Vec::new(), None).unwrap();
        assert!(matches!(
            http.round_trip(&req),
            Err(MeekError::UnimplementedStub(_))
        ));

        let sealer = NaclCookieSealerStub {
            public_key_b64: String::new(),
            obfuscated_key: String::new(),
        };
        let cd = MeekCookieData::new_relay(TUNNEL_PROTOCOL_FRONTED_MEEK_OSSH, false);
        assert!(matches!(
            sealer.seal_cookie(&cd),
            Err(MeekError::UnimplementedStub(_))
        ));
        assert!(matches!(
            AesCtrPaddingCipherStub::new_unverified(MEEK_PADDING_DIRECTION_REQUESTS, "k", "c"),
            Err(MeekError::UnimplementedStub(_))
        ));
    }

    #[test]
    fn obfuscated_round_trip_mode_and_closed_receive_overflow_errors() {
        let mut cfg = sample_fronted_config();
        cfg.mode = MeekMode::ObfuscatedRoundTrip;
        let transport = ScriptedTransport::new(vec![Ok(MeekHttpResponse::ok(b"tactics-ok".to_vec()))]);
        let mut client =
            MeekClient::new(cfg, transport, DeterministicRng::seeded(3), None).unwrap();

        // Relay ops rejected in ObfuscatedRoundTrip mode
        assert!(matches!(
            client.enqueue_write(b"hi"),
            Err(MeekError::UnsupportedMode(_))
        ));

        let resp = client
            .obfuscated_round_trip("tactics", b"req-body".to_vec(), &PlaintextTestSealer)
            .unwrap();
        assert_eq!(resp, b"tactics-ok");
        let reqs = client.transport.recorded_requests();
        assert_eq!(reqs.len(), 1);
        let cookie_hdr = reqs[0].header("Cookie").unwrap();
        let b64_val = cookie_hdr.strip_prefix("Q=").unwrap();
        let decoded_json = String::from_utf8(base64_decode(b64_val, false).unwrap()).unwrap();
        let parsed = MeekCookieData::from_json(&decoded_json).unwrap();
        assert_eq!(parsed.endpoint.as_deref(), Some("tactics"));

        // Closed client rejects operations
        client.close();
        assert!(client.is_closed());
        assert_eq!(
            client
                .obfuscated_round_trip("tactics", Vec::new(), &PlaintextTestSealer)
                .unwrap_err(),
            MeekError::Closed
        );

        // Receive buffer overflow detection
        let mut reasm = ResponseReassembler::new(8);
        let err = reasm
            .feed_response(0, &MeekHttpResponse::ok(vec![0u8; 9]), None)
            .unwrap_err();
        assert_eq!(
            err,
            MeekError::ReceiveBufferOverflow {
                current: 0,
                added: 9,
                max: 8
            }
        );
    }
}

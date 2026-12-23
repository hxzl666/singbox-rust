/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire formats, parameter schemas, and merge semantics in
 * this file are derived from Psiphon Inc.'s `psiphon-tunnel-core`
 * (`psiphon/common/tactics/`, `psiphon/common/parameters/parameters.go`,
 * `psiphon/common/protocol/protocol.go`, GPL-3.0-or-later) via clean-room
 * specification analysis.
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

//! Psiphon tactics minimum subset.
//!
//! ## Implementation Status
//! - **Real implementation**:
//!   - Tactics config, filter, `SpeedTestSample`, `Tactics`, `TacticsPayload`
//!     (JSON + CBOR keys `1..=3`, zlib decompression, MD5 tag derivation), and
//!     `TacticsRecord` parsing and serialization (`tactics.go`).
//!   - Go-compatible duration parsing (`parse_go_duration`).
//!   - Parameter key, type, minimum-value, and tunnel-protocol validation in both
//!     [`ValidationMode::Strict`] and [`ValidationMode::SkipOnError`] modes for
//!     the core dial/tactics/protocol/inproxy parameter subset (`parameters.go`).
//!   - GeoIP, `*`-wildcard API parameter, client feature, version range, and
//!     speed-test RTT (`Minimum` / `Maximum` / `Median`) filter evaluation and
//!     ordered merge (`DefaultTactics` + matching `FilteredTactics`).
//!   - Expiry and refresh decision engine (`evaluate_refresh`) + payload
//!     application (`apply_tactics_payload`, including tag-unchanged TTL
//!     extension and concurrent-tag-mismatch guard).
//!   - Pure, deterministic mapping from effective tactics to concrete dial
//!     parameters (`resolve_dial_plan`: latency-scaled timeouts, retry/backoff
//!     settings, worker pool sizes, OSSH padding, and protocol ordering).
//! - **Stubs**:
//!   - Untunneled meek HTTP round-tripper and NaCl `box` + obfuscator request/
//!     response framing (`boxPayload`/`unboxPayload`) are **STUBBED** behind
//!     [`TacticsFetcher`].
//!   - Server-side payload authentication/signature verification (note: upstream
//!     relies on NaCl `box` to the server's `RequestPublicKey` or an authenticated
//!     SSH/Noise channel rather than detached signatures on `Payload`) is
//!     abstracted via [`TacticsPayloadAuthenticator`] as an explicit stub hook.
//! - **Unverified**:
//!   - Not tested against a live `psiphond` tactics endpoint or real server config.

use crate::cbor::{self, CborError, CborValue, IntMapEncoder};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use md5::{Digest as Md5Digest, Md5};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::time::Duration;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Upstream constants (tactics.go, parameters.go, protocol.go, utils.go)
// ---------------------------------------------------------------------------

pub const SPEED_TEST_END_POINT: &str = "speedtest";
pub const TACTICS_END_POINT: &str = "tactics";
pub const MAX_REQUEST_BODY_SIZE: usize = 65_536;
pub const TACTICS_PADDING_MAX_SIZE: usize = 256;
pub const TACTICS_OBFUSCATED_KEY_SIZE: usize = 32;
pub const SPEED_TEST_SAMPLES_PARAM: &str = "speed_test_samples";
pub const APPLIED_TACTICS_TAG_PARAM: &str = "applied_tactics_tag";
pub const STORED_TACTICS_TAG_PARAM: &str = "stored_tactics_tag";
pub const TACTICS_REQUEST_NONCE: &[u8] = &[1];
pub const TACTICS_RESPONSE_NONCE: &[u8] = &[2];

pub const COMPRESSION_NONE: i32 = 0;
pub const COMPRESSION_ZLIB: i32 = 1;

pub const OBFUSCATE_MAX_PADDING: i64 = 8_192;

/// Defensive upper bound for the server-controlled `NetworkLatencyMultiplier`.
/// Upstream only enforces a minimum of 1.0; capping prevents unscaled float
/// overflow in scaled duration calculations.
pub const MAX_NETWORK_LATENCY_MULTIPLIER: f64 = 100.0;

/// Upstream base tunnel protocols (`psiphon/common/protocol/protocol.go:236-254`).
pub const BASE_TUNNEL_PROTOCOLS: &[&str] = &[
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "QUIC-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
    "TAPDANCE-OSSH",
    "CONJURE-OSSH",
    "SHADOWSOCKS-OSSH",
    "LIGHT-TLS-TLS-SSH",
    "LIGHT-TLS-QUIC-SSH",
    "LIGHT-QUIC-TLS-SSH",
    "LIGHT-QUIC-QUIC-SSH",
];

/// Disabled tunnel protocols (`protocol.go:275-286`): rejected in tactics.
pub const DISABLED_TUNNEL_PROTOCOLS: &[&str] = &["TAPDANCE-OSSH"];
pub const INPROXY_PROTOCOL_PREFIX: &str = "INPROXY-WEBRTC-";

/// Check whether a protocol name is valid and enabled per `protocol.go:150-158, 292-304`.
pub fn is_valid_tunnel_protocol(name: &str) -> bool {
    let base = name.strip_prefix(INPROXY_PROTOCOL_PREFIX).unwrap_or(name);
    if DISABLED_TUNNEL_PROTOCOLS.contains(&base) {
        return false;
    }
    if name.starts_with(INPROXY_PROTOCOL_PREFIX) {
        // TapDance, Conjure, and Light protocols cannot be wrapped with INPROXY-WEBRTC.
        if base == "CONJURE-OSSH"
            || base == "TAPDANCE-OSSH"
            || base.starts_with("LIGHT-")
        {
            return false;
        }
    }
    BASE_TUNNEL_PROTOCOLS.contains(&base)
}

/// Errors produced by tactics parsing, validation, merging, and payload application.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TacticsError {
    #[error("invalid JSON: {0}")]
    InvalidJson(String),
    #[error("invalid CBOR: {0}")]
    InvalidCbor(#[from] CborError),
    #[error("invalid duration `{0}`")]
    InvalidDuration(String),
    #[error("invalid TTL: {0}")]
    InvalidTtl(String),
    #[error("invalid RTT range filter: {0}")]
    InvalidRange(String),
    #[error("unknown tactics parameter `{0}`")]
    UnknownParameter(String),
    #[error("parameter `{name}` has wrong type: expected {expected}")]
    WrongParameterType {
        name: String,
        expected: &'static str,
    },
    #[error("parameter `{name}` value out of bounds: {detail}")]
    ParameterOutOfBounds { name: String, detail: String },
    #[error("invalid tunnel protocol `{0}`")]
    InvalidTunnelProtocol(String),
    #[error("invalid tactics payload tag")]
    InvalidTag,
    #[error("tactics payload too large: {0}")]
    PayloadTooLarge(String),
    #[error("missing tactics data for new tag")]
    MissingTacticsForNewTag,
    #[error("unknown compression algorithm: {0}")]
    UnknownCompression(i32),
    #[error("decompression error: {0}")]
    Decompression(String),
    #[error("authentication error: {0}")]
    Authentication(String),
    #[error("fetcher error: {0}")]
    Fetch(String),
}

// ---------------------------------------------------------------------------
// Go time.ParseDuration subset parser
// ---------------------------------------------------------------------------

/// Parse a Go `time.ParseDuration` string (e.g. `"24h"`, `"2m10s"`, `"250ms"`,
/// `"1.5s"`, `"500us"`, `"100ns"`). Returns error on negative or malformed durations.
pub fn parse_go_duration(input: &str) -> Result<Duration, TacticsError> {
    let s = input.trim();
    if s.is_empty() || s.starts_with('-') {
        return Err(TacticsError::InvalidDuration(input.to_owned()));
    }
    if s == "0" {
        return Ok(Duration::ZERO);
    }

    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_nanos: f64 = 0.0;

    while i < bytes.len() {
        let num_start = i;
        let mut saw_dot = false;
        let mut saw_digit = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                saw_digit = true;
                i += 1;
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        if !saw_digit {
            return Err(TacticsError::InvalidDuration(input.to_owned()));
        }
        let num: f64 = s[num_start..i]
            .parse()
            .map_err(|_| TacticsError::InvalidDuration(input.to_owned()))?;
        if !num.is_finite() || num < 0.0 {
            return Err(TacticsError::InvalidDuration(input.to_owned()));
        }

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            _ => return Err(TacticsError::InvalidDuration(input.to_owned())),
        };
        total_nanos += num * mult_ns;
    }

    if !total_nanos.is_finite() || total_nanos < 0.0 || total_nanos > (u64::MAX as f64) {
        return Err(TacticsError::InvalidDuration(input.to_owned()));
    }
    Ok(Duration::from_nanos(total_nanos.round() as u64))
}

// ---------------------------------------------------------------------------
// Core Tactics Data Structures (tactics.go)
// ---------------------------------------------------------------------------

/// RTT aggregation mode (`tactics.go:195-197`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RttAggregation {
    Minimum,
    Maximum,
    Median,
}

/// Speed test RTT range filter (`tactics.go:276-288`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttRange {
    #[serde(rename = "Aggregation")]
    pub aggregation: RttAggregation,
    #[serde(rename = "AtLeast", default)]
    pub at_least: Option<i32>,
    #[serde(rename = "AtMost", default)]
    pub at_most: Option<i32>,
}

impl RttRange {
    pub fn validate(&self) -> Result<(), TacticsError> {
        if self.at_least.is_none() && self.at_most.is_none() {
            return Err(TacticsError::InvalidRange(
                "at least one of AtLeast/AtMost must be set".into(),
            ));
        }
        if let (Some(lo), Some(hi)) = (self.at_least, self.at_most) {
            if lo > hi {
                return Err(TacticsError::InvalidRange("AtLeast > AtMost".into()));
            }
        }
        Ok(())
    }
}

/// Filter criteria for a `FilteredTactics` entry (`tactics.go:235-268`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TacticsFilter {
    #[serde(rename = "Regions", default)]
    pub regions: Vec<String>,
    #[serde(rename = "ISPs", default)]
    pub isps: Vec<String>,
    #[serde(rename = "ASNs", default)]
    pub asns: Vec<String>,
    #[serde(rename = "Cities", default)]
    pub cities: Vec<String>,
    #[serde(rename = "APIParameters", default)]
    pub api_parameters: BTreeMap<String, Vec<String>>,
    #[serde(rename = "ClientFeatures", default)]
    pub client_features: Vec<String>,
    #[serde(rename = "MinClientVersion", default)]
    pub min_client_version: Option<i32>,
    #[serde(rename = "MaxClientVersion", default)]
    pub max_client_version: Option<i32>,
    #[serde(rename = "SpeedTestRTTMilliseconds", default)]
    pub speed_test_rtt_milliseconds: Option<RttRange>,
}

/// Core tactics object (`tactics.go:309-327`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Tactics {
    #[serde(rename = "TTL", default)]
    pub ttl: String,
    #[serde(rename = "Probability", default)]
    pub probability: f64,
    #[serde(rename = "Parameters", default)]
    pub parameters: BTreeMap<String, Value>,
}

/// Filter + tactics pair (`tactics.go:212-215`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilteredTactics {
    #[serde(rename = "Filter", default)]
    pub filter: TacticsFilter,
    #[serde(rename = "Tactics")]
    pub tactics: Tactics,
}

/// Server-side tactics configuration document (`tactics.go:203-216`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TacticsConfig {
    #[serde(rename = "DefaultTactics")]
    pub default_tactics: Tactics,
    #[serde(rename = "FilteredTactics", default)]
    pub filtered_tactics: Vec<FilteredTactics>,
}

/// Compact speed test sample matching JSON tags in `tactics.go:334-358`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedTestSample {
    #[serde(rename = "s")]
    pub timestamp_rfc3339: String,
    #[serde(rename = "r")]
    pub endpoint_region: String,
    #[serde(rename = "p")]
    pub endpoint_protocol: String,
    #[serde(rename = "t")]
    pub rtt_milliseconds: i32,
    #[serde(rename = "u")]
    pub bytes_up: i32,
    #[serde(rename = "d")]
    pub bytes_down: i32,
}

/// Wire payload returned by tactics/handshake/broker responses (`tactics.go:292-304`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TacticsPayload {
    pub tag: String,
    pub tactics_bytes: Option<Vec<u8>>,
    pub tactics_compression: i32,
}

impl TacticsPayload {
    /// Encode to compact CBOR (`1:Tag, 2:Tactics, 3:TacticsCompression`).
    pub fn to_cbor_bytes(&self) -> Vec<u8> {
        let mut m = IntMapEncoder::new();
        m.insert_text_if_nonempty(1, &self.tag);
        if let Some(bytes) = &self.tactics_bytes {
            m.insert_bytes_if_nonempty(2, bytes);
        }
        m.insert_i32_if_nonzero(3, self.tactics_compression);
        m.encode()
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, TacticsError> {
        if bytes.len() > MAX_REQUEST_BODY_SIZE {
            return Err(TacticsError::PayloadTooLarge(format!(
                "CBOR payload {} bytes exceeds {MAX_REQUEST_BODY_SIZE}",
                bytes.len()
            )));
        }
        let mut m = cbor::decode(bytes)?.into_int_map()?;
        let tag = match m.remove(&1) {
            Some(v) => v.as_text()?.to_owned(),
            None => String::new(),
        };
        let tactics_bytes = match m.remove(&2) {
            Some(CborValue::Null) => None,
            Some(v) => Some(v.as_bytes()?.to_vec()),
            None => None,
        };
        let tactics_compression = match m.remove(&3) {
            Some(v) => v.as_i32()?,
            None => COMPRESSION_NONE,
        };
        Ok(Self {
            tag,
            tactics_bytes,
            tactics_compression,
        })
    }

    /// Build a payload from `Tactics`, optionally zlib-compressing its JSON encoding.
    pub fn from_tactics(tactics: &Tactics, compress: bool) -> Result<Self, TacticsError> {
        let raw_json = marshal_tactics_go_json(tactics);
        let tag = compute_tactics_tag(&raw_json);
        let (tactics_bytes, tactics_compression) = if compress {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&raw_json)
                .map_err(|e| TacticsError::Decompression(e.to_string()))?;
            let compressed = enc
                .finish()
                .map_err(|e| TacticsError::Decompression(e.to_string()))?;
            (Some(compressed), COMPRESSION_ZLIB)
        } else {
            (Some(raw_json), COMPRESSION_NONE)
        };
        Ok(Self {
            tag,
            tactics_bytes,
            tactics_compression,
        })
    }

    /// Decompress and parse the inner `Tactics` JSON if present.
    pub fn decode_tactics(&self) -> Result<Option<Tactics>, TacticsError> {
        let Some(raw) = &self.tactics_bytes else {
            return Ok(None);
        };
        if raw.is_empty() || raw == b"null" {
            return Ok(None);
        }
        let json_bytes = match self.tactics_compression {
            COMPRESSION_NONE => {
                if raw.len() > MAX_REQUEST_BODY_SIZE {
                    return Err(TacticsError::Decompression(format!(
                        "tactics JSON exceeds {MAX_REQUEST_BODY_SIZE} byte limit"
                    )));
                }
                raw.clone()
            }
            COMPRESSION_ZLIB => {
                let dec = ZlibDecoder::new(raw.as_slice());
                let mut out = Vec::new();
                dec.take((MAX_REQUEST_BODY_SIZE as u64).saturating_add(1))
                    .read_to_end(&mut out)
                    .map_err(|e| TacticsError::Decompression(e.to_string()))?;
                if out.len() > MAX_REQUEST_BODY_SIZE {
                    return Err(TacticsError::Decompression(format!(
                        "decompressed tactics exceeds {MAX_REQUEST_BODY_SIZE} byte limit"
                    )));
                }
                out
            }
            other => return Err(TacticsError::UnknownCompression(other)),
        };
        let tactics: Tactics = serde_json::from_slice(&json_bytes)
            .map_err(|e| TacticsError::InvalidJson(e.to_string()))?;
        Ok(Some(tactics))
    }
}

/// Stored client tactics record per network ID (`tactics.go:307-318`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TacticsRecord {
    pub tag: String,
    pub expiry_unix_secs: i64,
    pub tactics: Tactics,
}

/// Compute upstream MD5 hex tag of marshaled tactics JSON (`tactics.go:879-883`).
pub fn compute_tactics_tag(marshaled_json: &[u8]) -> String {
    hex::encode(Md5::digest(marshaled_json))
}

/// Go `encoding/json` compatible string escaping (with default HTML escaping).
fn go_json_escape_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Format an f64 exactly like Go `encoding/json`'s float encoder
/// (`strconv.FormatFloat` with `'f'` for `[1e-6, 1e21)` and `'e'` otherwise,
/// precision -1, plus the `e-0X` -> `e-X` cleanup).
fn go_json_format_f64(f: f64) -> String {
    if !f.is_finite() {
        return "null".to_string();
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0".to_string()
        } else {
            "0".to_string()
        };
    }
    let abs = f.abs();
    if abs < 1e-6 || abs >= 1e21 {
        let s = format!("{f:e}");
        if let Some((mantissa, exp)) = s.split_once('e') {
            if let Ok(e) = exp.parse::<i32>() {
                if e >= 0 {
                    return format!("{mantissa}e+{e}");
                } else {
                    return format!("{mantissa}e-{}", -e);
                }
            }
        }
        s
    } else {
        format!("{f}")
    }
}

fn go_json_write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&go_json_format_f64(f));
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => go_json_escape_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                go_json_write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (idx, key) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                go_json_escape_string(key, out);
                out.push(':');
                go_json_write_value(&map[*key], out);
            }
            out.push('}');
        }
    }
}

/// Serialize [`Tactics`] byte-for-byte like Go `json.Marshal` (used for the
/// MD5 tag and payload bytes in `tactics.go:newTacticsData`):
/// - field order `TTL`, `Probability`, `Parameters`;
/// - integers/floats follow Go `encoding/json` float formatting (`1.0` -> `1`);
/// - map keys sorted bytewise;
/// - `<`, `>`, `&`, U+2028/U+2029 escaped as Go's default HTML-safe encoder;
/// - `Parameters` values are raw JSON values (`map[string]interface{}` after
///   `json.Unmarshal`: float64/string/bool/[]interface{}/map[string]interface{}).
pub fn marshal_tactics_go_json(tactics: &Tactics) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("{\"TTL\":");
    go_json_escape_string(&tactics.ttl, &mut out);
    out.push_str(",\"Probability\":");
    out.push_str(&go_json_format_f64(tactics.probability));
    out.push_str(",\"Parameters\":{");
    for (idx, (key, value)) in tactics.parameters.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        go_json_escape_string(key, &mut out);
        out.push(':');
        go_json_write_value(value, &mut out);
    }
    out.push_str("}}");
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// Parameter Schema, Validation & Effective Parameter Table (parameters.go)
// ---------------------------------------------------------------------------

/// Validation strictness matching `parameters.ValidationSkipOnError` vs strict server validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    /// Reject unknown keys, type mismatches, below-minimum values, and invalid protocols.
    Strict,
    /// Skip unknown/invalid parameters and prune invalid protocols (forward-compatible client).
    SkipOnError,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ParamValue {
    Duration(Duration),
    Int(i64),
    Float(f64),
    Bool(bool),
    ProtocolList(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParamKind {
    Duration {
        min_ms: u64,
        scaled: bool,
    },
    Int {
        min: i64,
    },
    Float {
        min_bits: u64,
        allow_zero_off: bool,
    },
    Bool,
    ProtocolList,
}

struct ParamSpec {
    name: &'static str,
    kind: ParamKind,
    server_side_only: bool,
}

const PARAM_SPECS: &[ParamSpec] = &[
    // Network latency multiplier (`parameters.go:680-683`)
    ParamSpec {
        name: "NetworkLatencyMultiplier",
        kind: ParamKind::Float {
            min_bits: 1.0_f64.to_bits(),
            allow_zero_off: true,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "NetworkLatencyMultiplierMin",
        kind: ParamKind::Float {
            min_bits: 1.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "NetworkLatencyMultiplierMax",
        kind: ParamKind::Float {
            min_bits: 1.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "NetworkLatencyMultiplierLambda",
        kind: ParamKind::Float {
            min_bits: 0.001_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    // Tactics timing (`parameters.go:685-689, 778, 1284`)
    ParamSpec {
        name: "TacticsWaitPeriod",
        kind: ParamKind::Duration {
            min_ms: 0,
            scaled: true,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "TacticsRetryPeriod",
        kind: ParamKind::Duration {
            min_ms: 1,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "TacticsRetryPeriodMax",
        kind: ParamKind::Duration {
            min_ms: 1,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "TacticsRetryPeriodJitter",
        kind: ParamKind::Float {
            min_bits: 0.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "TacticsTimeout",
        kind: ParamKind::Duration {
            min_ms: 1_000,
            scaled: true,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "CompressTactics",
        kind: ParamKind::Bool,
        server_side_only: false,
    },
    ParamSpec {
        name: "SpeedTestMaxSampleCount",
        kind: ParamKind::Int { min: 1 },
        server_side_only: false,
    },
    // Dial & retry (`parameters.go:691-708`)
    ParamSpec {
        name: "ConnectionWorkerPoolSize",
        kind: ParamKind::Int { min: 1 },
        server_side_only: false,
    },
    ParamSpec {
        name: "TunnelPoolSize",
        kind: ParamKind::Int { min: 1 },
        server_side_only: false,
    },
    ParamSpec {
        name: "TunnelConnectTimeout",
        kind: ParamKind::Duration {
            min_ms: 1_000,
            scaled: true,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "EstablishTunnelTimeout",
        kind: ParamKind::Duration {
            min_ms: 0,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "EstablishTunnelWorkTime",
        kind: ParamKind::Duration {
            min_ms: 1_000,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "EstablishTunnelPausePeriod",
        kind: ParamKind::Duration {
            min_ms: 1,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "EstablishTunnelNoServersPausePeriod",
        kind: ParamKind::Duration {
            min_ms: 1,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "EstablishTunnelPausePeriodJitter",
        kind: ParamKind::Float {
            min_bits: 0.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "TunnelPortForwardDialTimeout",
        kind: ParamKind::Duration {
            min_ms: 1,
            scaled: true,
        },
        server_side_only: false,
    },
    // Protocol selection/prioritization (`parameters.go:713-723`)
    ParamSpec {
        name: "PrioritizeTunnelProtocolsProbability",
        kind: ParamKind::Float {
            min_bits: 0.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "PrioritizeTunnelProtocols",
        kind: ParamKind::ProtocolList,
        server_side_only: false,
    },
    ParamSpec {
        name: "PrioritizeTunnelProtocolsCandidateCount",
        kind: ParamKind::Int { min: 0 },
        server_side_only: false,
    },
    ParamSpec {
        name: "InitialLimitTunnelProtocolsProbability",
        kind: ParamKind::Float {
            min_bits: 0.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "InitialLimitTunnelProtocols",
        kind: ParamKind::ProtocolList,
        server_side_only: false,
    },
    ParamSpec {
        name: "InitialLimitTunnelProtocolsCandidateCount",
        kind: ParamKind::Int { min: 0 },
        server_side_only: false,
    },
    ParamSpec {
        name: "LimitTunnelProtocolsProbability",
        kind: ParamKind::Float {
            min_bits: 0.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "LimitTunnelProtocols",
        kind: ParamKind::ProtocolList,
        server_side_only: false,
    },
    // OSSH padding (`parameters.go:764-765`)
    ParamSpec {
        name: "ObfuscatedSSHMinPadding",
        kind: ParamKind::Int { min: 0 },
        server_side_only: false,
    },
    ParamSpec {
        name: "ObfuscatedSSHMaxPadding",
        kind: ParamKind::Int { min: 0 },
        server_side_only: false,
    },
    // Inproxy subset (`parameters.go:1132-1231`)
    ParamSpec {
        name: "InproxyAllowProxy",
        kind: ParamKind::Bool,
        server_side_only: false,
    },
    ParamSpec {
        name: "InproxyAllowClient",
        kind: ParamKind::Bool,
        server_side_only: true,
    },
    ParamSpec {
        name: "InproxyProxyAnnounceDelay",
        kind: ParamKind::Duration {
            min_ms: 0,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "InproxyProxyAnnounceMaxBackoffDelay",
        kind: ParamKind::Duration {
            min_ms: 0,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "InproxyProxyAnnounceDelayJitter",
        kind: ParamKind::Float {
            min_bits: 0.0_f64.to_bits(),
            allow_zero_off: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "InproxyClientOfferRequestTimeout",
        kind: ParamKind::Duration {
            min_ms: 0,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "InproxyClientOfferRequestPersonalTimeout",
        kind: ParamKind::Duration {
            min_ms: 0,
            scaled: false,
        },
        server_side_only: false,
    },
    ParamSpec {
        name: "InproxyWebRTCAnswerTimeout",
        kind: ParamKind::Duration {
            min_ms: 0,
            scaled: true,
        },
        server_side_only: false,
    },
];

fn lookup_spec(name: &str) -> Option<&'static ParamSpec> {
    PARAM_SPECS.iter().find(|s| s.name == name)
}

pub fn is_server_side_only_param(name: &str) -> bool {
    lookup_spec(name).map(|s| s.server_side_only).unwrap_or(false)
}

/// Validated effective parameter snapshot initialized with upstream defaults (`parameters.go`).
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveParameters {
    values: BTreeMap<String, ParamValue>,
}

impl Default for EffectiveParameters {
    fn default() -> Self {
        let mut v = BTreeMap::new();
        let ins = |m: &mut BTreeMap<String, ParamValue>, k: &str, val: ParamValue| {
            m.insert(k.to_owned(), val);
        };
        ins(&mut v, "NetworkLatencyMultiplier", ParamValue::Float(0.0));
        ins(&mut v, "NetworkLatencyMultiplierMin", ParamValue::Float(1.0));
        ins(&mut v, "NetworkLatencyMultiplierMax", ParamValue::Float(3.0));
        ins(&mut v, "NetworkLatencyMultiplierLambda", ParamValue::Float(2.0));

        ins(&mut v, "TacticsWaitPeriod", ParamValue::Duration(Duration::from_secs(5)));
        ins(&mut v, "TacticsRetryPeriod", ParamValue::Duration(Duration::from_secs(2)));
        ins(&mut v, "TacticsRetryPeriodMax", ParamValue::Duration(Duration::from_secs(300)));
        ins(&mut v, "TacticsRetryPeriodJitter", ParamValue::Float(0.3));
        ins(&mut v, "TacticsTimeout", ParamValue::Duration(Duration::from_secs(120)));
        ins(&mut v, "CompressTactics", ParamValue::Bool(true));
        ins(&mut v, "SpeedTestMaxSampleCount", ParamValue::Int(5));

        ins(&mut v, "ConnectionWorkerPoolSize", ParamValue::Int(10));
        ins(&mut v, "TunnelPoolSize", ParamValue::Int(1));
        ins(&mut v, "TunnelConnectTimeout", ParamValue::Duration(Duration::from_secs(20)));
        ins(&mut v, "EstablishTunnelTimeout", ParamValue::Duration(Duration::from_secs(300)));
        ins(&mut v, "EstablishTunnelWorkTime", ParamValue::Duration(Duration::from_secs(60)));
        ins(&mut v, "EstablishTunnelPausePeriod", ParamValue::Duration(Duration::from_secs(2)));
        ins(
            &mut v,
            "EstablishTunnelNoServersPausePeriod",
            ParamValue::Duration(Duration::from_millis(250)),
        );
        ins(&mut v, "EstablishTunnelPausePeriodJitter", ParamValue::Float(0.1));
        ins(
            &mut v,
            "TunnelPortForwardDialTimeout",
            ParamValue::Duration(Duration::from_secs(10)),
        );

        ins(&mut v, "PrioritizeTunnelProtocolsProbability", ParamValue::Float(1.0));
        ins(&mut v, "PrioritizeTunnelProtocols", ParamValue::ProtocolList(Vec::new()));
        ins(&mut v, "PrioritizeTunnelProtocolsCandidateCount", ParamValue::Int(10));
        ins(&mut v, "InitialLimitTunnelProtocolsProbability", ParamValue::Float(1.0));
        ins(&mut v, "InitialLimitTunnelProtocols", ParamValue::ProtocolList(Vec::new()));
        ins(&mut v, "InitialLimitTunnelProtocolsCandidateCount", ParamValue::Int(0));
        ins(&mut v, "LimitTunnelProtocolsProbability", ParamValue::Float(1.0));
        ins(&mut v, "LimitTunnelProtocols", ParamValue::ProtocolList(Vec::new()));

        ins(&mut v, "ObfuscatedSSHMinPadding", ParamValue::Int(0));
        ins(&mut v, "ObfuscatedSSHMaxPadding", ParamValue::Int(OBFUSCATE_MAX_PADDING));

        ins(&mut v, "InproxyAllowProxy", ParamValue::Bool(false));
        ins(&mut v, "InproxyAllowClient", ParamValue::Bool(false));
        ins(
            &mut v,
            "InproxyProxyAnnounceDelay",
            ParamValue::Duration(Duration::from_millis(100)),
        );
        ins(
            &mut v,
            "InproxyProxyAnnounceMaxBackoffDelay",
            ParamValue::Duration(Duration::from_secs(60)),
        );
        ins(&mut v, "InproxyProxyAnnounceDelayJitter", ParamValue::Float(0.5));
        ins(
            &mut v,
            "InproxyClientOfferRequestTimeout",
            ParamValue::Duration(Duration::from_secs(20)),
        );
        ins(
            &mut v,
            "InproxyClientOfferRequestPersonalTimeout",
            ParamValue::Duration(Duration::from_secs(15)),
        );
        ins(
            &mut v,
            "InproxyWebRTCAnswerTimeout",
            ParamValue::Duration(Duration::from_secs(20)),
        );
        Self { values: v }
    }
}

impl EffectiveParameters {
    /// Apply a sequence of parameter override maps on top of defaults (later maps win).
    /// Returns the count of parameters applied per layer (`parameters.go:Parameters.Set`).
    pub fn from_layers(
        layers: &[&BTreeMap<String, Value>],
        mode: ValidationMode,
    ) -> Result<(Self, Vec<usize>), TacticsError> {
        let mut effective = Self::default();
        let mut counts = Vec::with_capacity(layers.len());

        for layer in layers {
            let mut applied = 0usize;
            for (name, raw) in *layer {
                match validate_and_parse_param(name, raw, mode) {
                    Ok(parsed) => {
                        effective.values.insert(name.clone(), parsed);
                        applied += 1;
                    }
                    Err(err) => {
                        if mode == ValidationMode::Strict {
                            return Err(err);
                        }
                    }
                }
            }
            counts.push(applied);
        }
        Ok((effective, counts))
    }

    /// Return duration parameter, scaling by `NetworkLatencyMultiplier` when flagged
    /// and multiplier >= 1.0 (`parameters.go:2233-2258`).
    pub fn duration(&self, name: &str) -> Duration {
        let base = match self.values.get(name) {
            Some(ParamValue::Duration(d)) => *d,
            _ => Duration::ZERO,
        };
        let is_scaled = lookup_spec(name)
            .map(|s| matches!(s.kind, ParamKind::Duration { scaled: true, .. }))
            .unwrap_or(false);
        if is_scaled && !base.is_zero() {
            let mult = self.float("NetworkLatencyMultiplier");
            if mult >= 1.0 {
                let product = base.as_secs_f64() * mult;
                return if product.is_finite() && product >= 0.0 {
                    Duration::try_from_secs_f64(product).unwrap_or(Duration::MAX)
                } else {
                    Duration::MAX
                };
            }
        }
        base
    }

    pub fn int(&self, name: &str) -> i64 {
        match self.values.get(name) {
            Some(ParamValue::Int(v)) => *v,
            _ => 0,
        }
    }

    pub fn float(&self, name: &str) -> f64 {
        match self.values.get(name) {
            Some(ParamValue::Float(v)) => *v,
            _ => 0.0,
        }
    }

    pub fn bool(&self, name: &str) -> bool {
        match self.values.get(name) {
            Some(ParamValue::Bool(v)) => *v,
            _ => false,
        }
    }

    pub fn protocols(&self, name: &str) -> &[String] {
        match self.values.get(name) {
            Some(ParamValue::ProtocolList(v)) => v.as_slice(),
            _ => &[],
        }
    }
}

fn validate_and_parse_param(
    name: &str,
    raw: &Value,
    mode: ValidationMode,
) -> Result<ParamValue, TacticsError> {
    let spec = lookup_spec(name).ok_or_else(|| TacticsError::UnknownParameter(name.to_owned()))?;
    match spec.kind {
        ParamKind::Duration { min_ms, .. } => {
            let dur = match raw {
                Value::String(s) => parse_go_duration(s)?,
                Value::Number(n) => {
                    // Go `time.Duration` marshals as integer nanoseconds.
                    let ns = n.as_i64().ok_or_else(|| TacticsError::WrongParameterType {
                        name: name.to_owned(),
                        expected: "duration string or integer nanoseconds",
                    })?;
                    if ns < 0 {
                        return Err(TacticsError::ParameterOutOfBounds {
                            name: name.to_owned(),
                            detail: "negative duration".into(),
                        });
                    }
                    Duration::from_nanos(ns as u64)
                }
                _ => {
                    return Err(TacticsError::WrongParameterType {
                        name: name.to_owned(),
                        expected: "duration string or integer nanoseconds",
                    })
                }
            };
            let min = Duration::from_millis(min_ms);
            if dur < min {
                return Err(TacticsError::ParameterOutOfBounds {
                    name: name.to_owned(),
                    detail: format!("{dur:?} < minimum {min:?}"),
                });
            }
            Ok(ParamValue::Duration(dur))
        }
        ParamKind::Int { min } => {
            let v = raw
                .as_i64()
                .ok_or_else(|| TacticsError::WrongParameterType {
                    name: name.to_owned(),
                    expected: "integer",
                })?;
            if v < min {
                return Err(TacticsError::ParameterOutOfBounds {
                    name: name.to_owned(),
                    detail: format!("{v} < minimum {min}"),
                });
            }
            Ok(ParamValue::Int(v))
        }
        ParamKind::Float {
            min_bits,
            allow_zero_off,
        } => {
            let v = raw
                .as_f64()
                .ok_or_else(|| TacticsError::WrongParameterType {
                    name: name.to_owned(),
                    expected: "number",
                })?;
            if !v.is_finite() {
                return Err(TacticsError::ParameterOutOfBounds {
                    name: name.to_owned(),
                    detail: "non-finite float".into(),
                });
            }
            let min = f64::from_bits(min_bits);
            if !(allow_zero_off && v == 0.0) && v < min {
                return Err(TacticsError::ParameterOutOfBounds {
                    name: name.to_owned(),
                    detail: format!("{v} < minimum {min}"),
                });
            }
            if name == "NetworkLatencyMultiplier" && v > MAX_NETWORK_LATENCY_MULTIPLIER {
                return Err(TacticsError::ParameterOutOfBounds {
                    name: name.to_owned(),
                    detail: format!("{v} > maximum {MAX_NETWORK_LATENCY_MULTIPLIER}"),
                });
            }
            Ok(ParamValue::Float(v))
        }
        ParamKind::Bool => {
            let v = raw
                .as_bool()
                .ok_or_else(|| TacticsError::WrongParameterType {
                    name: name.to_owned(),
                    expected: "boolean",
                })?;
            Ok(ParamValue::Bool(v))
        }
        ParamKind::ProtocolList => {
            let arr = raw
                .as_array()
                .ok_or_else(|| TacticsError::WrongParameterType {
                    name: name.to_owned(),
                    expected: "array of protocol strings",
                })?;
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| TacticsError::WrongParameterType {
                        name: name.to_owned(),
                        expected: "array of protocol strings",
                    })?;
                if is_valid_tunnel_protocol(s) {
                    list.push(s.to_owned());
                } else if mode == ValidationMode::Strict {
                    return Err(TacticsError::InvalidTunnelProtocol(s.to_owned()));
                }
            }
            Ok(ParamValue::ProtocolList(list))
        }
    }
}

// ---------------------------------------------------------------------------
// Config Validation, Filter Matching & Ordered Merge
// ---------------------------------------------------------------------------

impl TacticsConfig {
    pub fn from_json_str(json: &str) -> Result<Self, TacticsError> {
        let mut cfg: Self =
            serde_json::from_str(json).map_err(|e| TacticsError::InvalidJson(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate default tactics (must have positive TTL), every filtered tactics
    /// entry, and all parameter definitions (`tactics.go:539-656`).
    pub fn validate(&mut self) -> Result<(), TacticsError> {
        let default_ttl = parse_go_duration(&self.default_tactics.ttl)
            .map_err(|_| TacticsError::InvalidTtl("DefaultTactics requires valid positive TTL".into()))?;
        if default_ttl.is_zero() {
            return Err(TacticsError::InvalidTtl(
                "DefaultTactics TTL must be > 0".into(),
            ));
        }
        let _ = EffectiveParameters::from_layers(
            &[&self.default_tactics.parameters],
            ValidationMode::Strict,
        )?;

        for ft in &mut self.filtered_tactics {
            if !ft.tactics.ttl.is_empty() {
                let d = parse_go_duration(&ft.tactics.ttl)?;
                if d.is_zero() {
                    ft.tactics.ttl.clear();
                }
            }
            if let Some(range) = &ft.filter.speed_test_rtt_milliseconds {
                range.validate()?;
            }
            let _ = EffectiveParameters::from_layers(
                &[&self.default_tactics.parameters, &ft.tactics.parameters],
                ValidationMode::Strict,
            )?;
        }
        Ok(())
    }

    /// Select all matching filters for `ctx` and merge into a fresh `Tactics`
    /// plus its canonical MD5 tag (`tactics.go:903-1085`).
    pub fn select_and_merge(
        &self,
        ctx: &NetworkContext,
        include_server_side_only: bool,
    ) -> Result<(Tactics, String), TacticsError> {
        let mut merged = clone_tactics(&self.default_tactics, include_server_side_only);
        for ft in &self.filtered_tactics {
            if filter_matches(&ft.filter, ctx) {
                merge_tactics(&mut merged, &ft.tactics, include_server_side_only);
            }
        }
        // Legacy client compatibility (`tactics.go:1076`).
        merged.probability = 1.0;

        let json = marshal_tactics_go_json(&merged);
        let tag = compute_tactics_tag(&json);
        Ok((merged, tag))
    }
}

/// Client/network attributes evaluated against `TacticsFilter`.
#[derive(Debug, Clone, Default)]
pub struct NetworkContext {
    pub region: String,
    pub isp: String,
    pub asn: String,
    pub city: String,
    pub api_parameters: BTreeMap<String, String>,
    pub client_features: Vec<String>,
    pub client_version: Option<i32>,
    pub speed_test_samples: Vec<SpeedTestSample>,
}

/// Glob wildcard match supporting `*` matching zero or more chars (`common/wildcard`).
pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut match_vi = 0usize;

    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            match_vi = vi;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_vi += 1;
            vi = match_vi;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Aggregate speed test RTT samples matching `tactics.go:1182-1255`.
pub fn aggregate_rtt_ms(agg: RttAggregation, samples: &[SpeedTestSample]) -> Option<i32> {
    if samples.is_empty() {
        return None;
    }
    match agg {
        RttAggregation::Minimum => samples.iter().map(|s| s.rtt_milliseconds).min(),
        RttAggregation::Maximum => samples.iter().map(|s| s.rtt_milliseconds).max(),
        RttAggregation::Median => {
            let mut rtts: Vec<i32> = samples.iter().map(|s| s.rtt_milliseconds).collect();
            rtts.sort_unstable();
            let mid = rtts.len() / 2;
            if rtts.len() % 2 == 1 {
                Some(rtts[mid])
            } else {
                Some(((rtts[mid - 1] as i64 + rtts[mid] as i64) / 2) as i32)
            }
        }
    }
}

fn filter_matches(filter: &TacticsFilter, ctx: &NetworkContext) -> bool {
    if !filter.regions.is_empty() && !filter.regions.iter().any(|r| r == &ctx.region) {
        return false;
    }
    if !filter.isps.is_empty() && !filter.isps.iter().any(|s| s == &ctx.isp) {
        return false;
    }
    if !filter.asns.is_empty() && !filter.asns.iter().any(|a| a == &ctx.asn) {
        return false;
    }
    if !filter.cities.is_empty() && !filter.cities.iter().any(|c| c == &ctx.city) {
        return false;
    }
    for (param_name, allowed_patterns) in &filter.api_parameters {
        let Some(actual) = ctx.api_parameters.get(param_name) else {
            return false;
        };
        if !allowed_patterns
            .iter()
            .any(|pat| wildcard_match(pat, actual))
        {
            return false;
        }
    }
    if !filter.client_features.is_empty()
        && !ctx
            .client_features
            .iter()
            .any(|f| filter.client_features.iter().any(|allowed| allowed == f))
    {
        return false;
    }
    if filter.min_client_version.is_some() || filter.max_client_version.is_some() {
        let Some(ver) = ctx.client_version else {
            return false;
        };
        if let Some(min) = filter.min_client_version {
            if ver < min {
                return false;
            }
        }
        if let Some(max) = filter.max_client_version {
            if ver > max {
                return false;
            }
        }
    }
    if let Some(range) = &filter.speed_test_rtt_milliseconds {
        let Some(agg_val) = aggregate_rtt_ms(range.aggregation, &ctx.speed_test_samples) else {
            return false;
        };
        if let Some(lo) = range.at_least {
            if agg_val < lo {
                return false;
            }
        }
        if let Some(hi) = range.at_most {
            if agg_val > hi {
                return false;
            }
        }
    }
    true
}

fn clone_tactics(t: &Tactics, include_server_side_only: bool) -> Tactics {
    let mut params = BTreeMap::new();
    for (k, v) in &t.parameters {
        if include_server_side_only || !is_server_side_only_param(k) {
            params.insert(k.clone(), v.clone());
        }
    }
    Tactics {
        ttl: t.ttl.clone(),
        probability: t.probability,
        parameters: params,
    }
}

fn merge_tactics(base: &mut Tactics, overlay: &Tactics, include_server_side_only: bool) {
    if !overlay.ttl.is_empty() {
        base.ttl = overlay.ttl.clone();
    }
    for (k, v) in &overlay.parameters {
        if include_server_side_only || !is_server_side_only_param(k) {
            base.parameters.insert(k.clone(), v.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// Expiry, Refresh Decision & Payload Application
// ---------------------------------------------------------------------------

/// Reason a tactics refresh is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshReason {
    NoRecord,
    EmptyTag,
    Expired,
    NetworkChanged,
}

/// Decision returned by [`evaluate_refresh`] (`tactics.go:UseStoredTactics`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshDecision {
    UseStored,
    FetchRequired(RefreshReason),
}

/// Pure expiry and refresh decision check (`tactics.go:1606-1620`).
pub fn evaluate_refresh(
    record: Option<&TacticsRecord>,
    now_unix_secs: i64,
    network_changed: bool,
) -> RefreshDecision {
    if network_changed {
        return RefreshDecision::FetchRequired(RefreshReason::NetworkChanged);
    }
    let Some(rec) = record else {
        return RefreshDecision::FetchRequired(RefreshReason::NoRecord);
    };
    if rec.tag.is_empty() {
        return RefreshDecision::FetchRequired(RefreshReason::EmptyTag);
    }
    if rec.expiry_unix_secs <= now_unix_secs {
        return RefreshDecision::FetchRequired(RefreshReason::Expired);
    }
    RefreshDecision::UseStored
}

/// Outcome of applying a server [`TacticsPayload`] to a stored [`TacticsRecord`].
#[derive(Debug, Clone, PartialEq)]
pub enum ApplyOutcome {
    /// Tag unchanged: stored tactics retained and expiry extended.
    Extended(TacticsRecord),
    /// Tag changed: new tactics parsed, validated, and stored with new expiry.
    Updated(TacticsRecord),
}

/// Apply a received [`TacticsPayload`] to `current`, matching `tactics.go:applyTacticsPayload`.
pub fn apply_tactics_payload(
    current: Option<&TacticsRecord>,
    payload: &TacticsPayload,
    now_unix_secs: i64,
    validation_mode: ValidationMode,
) -> Result<ApplyOutcome, TacticsError> {
    if payload.tag.is_empty() {
        return Err(TacticsError::InvalidTag);
    }

    let current_tag = current.map(|r| r.tag.as_str()).unwrap_or("");
    let (mut record, changed) = if payload.tag == current_tag {
        let existing = current
            .cloned()
            .ok_or(TacticsError::MissingTacticsForNewTag)?;
        (existing, false)
    } else {
        let new_tactics = payload
            .decode_tactics()?
            .ok_or(TacticsError::MissingTacticsForNewTag)?;
        // Validate parameter layer before accepting new tactics.
        let _ = EffectiveParameters::from_layers(&[&new_tactics.parameters], validation_mode)?;
        (
            TacticsRecord {
                tag: payload.tag.clone(),
                expiry_unix_secs: 0,
                tactics: new_tactics,
            },
            true,
        )
    };

    let ttl = parse_go_duration(&record.tactics.ttl)?;
    if ttl.is_zero() {
        return Err(TacticsError::InvalidTtl("TTL must be > 0".into()));
    }
    record.expiry_unix_secs = now_unix_secs.saturating_add(ttl.as_secs() as i64);

    if changed {
        Ok(ApplyOutcome::Updated(record))
    } else {
        Ok(ApplyOutcome::Extended(record))
    }
}

// ---------------------------------------------------------------------------
// Pure Mapping: Effective Tactics -> Dial Parameters
// ---------------------------------------------------------------------------

/// Retry & worker-pool dial policy derived from effective tactics.
#[derive(Debug, Clone, PartialEq)]
pub struct DialRetryPolicy {
    pub worker_pool_size: usize,
    pub tunnel_pool_size: usize,
    pub establish_pause_period: Duration,
    pub no_servers_pause_period: Duration,
    pub establish_pause_jitter: f64,
    pub tactics_retry_period: Duration,
    pub tactics_retry_max: Duration,
    pub tactics_retry_jitter: f64,
}

/// Complete dial plan produced by [`resolve_dial_plan`].
#[derive(Debug, Clone, PartialEq)]
pub struct DialPlan {
    pub tunnel_connect_timeout: Duration,
    pub establish_tunnel_timeout: Duration,
    pub establish_tunnel_work_time: Duration,
    pub port_forward_dial_timeout: Duration,
    pub tactics_wait_period: Duration,
    pub tactics_timeout: Duration,
    pub retry_policy: DialRetryPolicy,
    /// Final ordered list of protocols to attempt.
    pub protocol_order: Vec<String>,
    /// Initial-phase restricted protocol subset, if `InitialLimitTunnelProtocols` triggered.
    pub initial_protocol_limit: Option<(Vec<String>, usize)>,
    pub ossh_padding_range: (usize, usize),
}

/// Pure function mapping [`EffectiveParameters`] + available/configured protocols +
/// deterministic probability draw `roll` in `[0.0, 1.0)` into a concrete [`DialPlan`].
///
/// Protocol selection precedence:
/// 1. Start with `config_protocols` intersected with `available_protocols` (preserving config order);
///    if `config_protocols` is empty, use `available_protocols`.
/// 2. If `LimitTunnelProtocols` is non-empty and `roll < LimitTunnelProtocolsProbability`,
///    filter to the intersection with `LimitTunnelProtocols` (preserving order).
/// 3. If `InitialLimitTunnelProtocols` is non-empty and `roll < InitialLimitTunnelProtocolsProbability`,
///    record `initial_protocol_limit` and move those protocols to the front of `protocol_order`.
/// 4. Else if `PrioritizeTunnelProtocols` is non-empty and `roll < PrioritizeTunnelProtocolsProbability`,
///    move prioritized protocols to the front of `protocol_order`.
pub fn resolve_dial_plan(
    params: &EffectiveParameters,
    available_protocols: &[&str],
    config_protocols: &[&str],
    roll: f64,
) -> DialPlan {
    let available_set: HashSet<&str> = available_protocols.iter().copied().collect();
    let mut protocols: Vec<String> = if config_protocols.is_empty() {
        available_protocols.iter().map(|s| (*s).to_owned()).collect()
    } else {
        config_protocols
            .iter()
            .copied()
            .filter(|p| available_set.contains(p))
            .map(ToOwned::to_owned)
            .collect()
    };

    // 1. LimitTunnelProtocols gate
    let limit_list = params.protocols("LimitTunnelProtocols");
    let limit_prob = params.float("LimitTunnelProtocolsProbability");
    if !limit_list.is_empty() && roll < limit_prob {
        let limit_set: HashSet<&str> = limit_list.iter().map(String::as_str).collect();
        protocols.retain(|p| limit_set.contains(p.as_str()));
    }

    // 2. InitialLimitTunnelProtocols / PrioritizeTunnelProtocols ordering
    let mut initial_protocol_limit = None;
    let init_list = params.protocols("InitialLimitTunnelProtocols");
    let init_prob = params.float("InitialLimitTunnelProtocolsProbability");
    let init_count = params.int("InitialLimitTunnelProtocolsCandidateCount").max(0) as usize;

    if !init_list.is_empty() && roll < init_prob {
        let init_set: HashSet<&str> = init_list.iter().map(String::as_str).collect();
        let matched_init: Vec<String> = protocols
            .iter()
            .filter(|p| init_set.contains(p.as_str()))
            .cloned()
            .collect();
        if !matched_init.is_empty() {
            protocols = promote_front(&protocols, &init_set);
            initial_protocol_limit = Some((matched_init, init_count));
        }
    } else {
        let prio_list = params.protocols("PrioritizeTunnelProtocols");
        let prio_prob = params.float("PrioritizeTunnelProtocolsProbability");
        if !prio_list.is_empty() && roll < prio_prob {
            let prio_set: HashSet<&str> = prio_list.iter().map(String::as_str).collect();
            protocols = promote_front(&protocols, &prio_set);
        }
    }

    let min_pad = params.int("ObfuscatedSSHMinPadding").clamp(0, OBFUSCATE_MAX_PADDING) as usize;
    let max_pad = params
        .int("ObfuscatedSSHMaxPadding")
        .clamp(min_pad as i64, OBFUSCATE_MAX_PADDING) as usize;

    DialPlan {
        tunnel_connect_timeout: params.duration("TunnelConnectTimeout"),
        establish_tunnel_timeout: params.duration("EstablishTunnelTimeout"),
        establish_tunnel_work_time: params.duration("EstablishTunnelWorkTime"),
        port_forward_dial_timeout: params.duration("TunnelPortForwardDialTimeout"),
        tactics_wait_period: params.duration("TacticsWaitPeriod"),
        tactics_timeout: params.duration("TacticsTimeout"),
        retry_policy: DialRetryPolicy {
            worker_pool_size: params.int("ConnectionWorkerPoolSize").max(1) as usize,
            tunnel_pool_size: params.int("TunnelPoolSize").max(1) as usize,
            establish_pause_period: params.duration("EstablishTunnelPausePeriod"),
            no_servers_pause_period: params.duration("EstablishTunnelNoServersPausePeriod"),
            establish_pause_jitter: params.float("EstablishTunnelPausePeriodJitter"),
            tactics_retry_period: params.duration("TacticsRetryPeriod"),
            tactics_retry_max: params.duration("TacticsRetryPeriodMax"),
            tactics_retry_jitter: params.float("TacticsRetryPeriodJitter"),
        },
        protocol_order: protocols,
        initial_protocol_limit,
        ossh_padding_range: (min_pad, max_pad),
    }
}

fn promote_front(list: &[String], prioritized: &HashSet<&str>) -> Vec<String> {
    let mut front = Vec::with_capacity(list.len());
    let mut rest = Vec::new();
    for item in list {
        if prioritized.contains(item.as_str()) {
            front.push(item.clone());
        } else {
            rest.push(item.clone());
        }
    }
    front.extend(rest);
    front
}

// ---------------------------------------------------------------------------
// STUB BOUNDARIES: Server Delivery & Payload Authentication
// ---------------------------------------------------------------------------

/// **STUB BOUNDARY** for untunneled/meek tactics fetching (`tactics.go:FetchTactics`).
/// Real meek HTTP round-trip, NaCl `box`, and obfuscator framing are NOT wired.
pub trait TacticsFetcher {
    fn fetch(
        &self,
        network_id: &str,
        stored_tag: Option<&str>,
    ) -> Result<TacticsPayload, TacticsError>;
}

/// **STUB BOUNDARY** for authenticating a received [`TacticsPayload`].
/// In upstream `psiphon-tunnel-core`, authenticity comes from NaCl `box` (with
/// the server's `RequestPublicKey`) or an authenticated SSH/Noise session rather
/// than a detached signature inside `Payload`.
pub trait TacticsPayloadAuthenticator {
    fn authenticate(&self, payload: &TacticsPayload) -> Result<(), TacticsError>;
}

/// **TEST STUB** authenticator that verifies the payload's `tag` matches `MD5(json)`
/// when tactics bytes are present. Does NOT verify cryptographic origin/signatures!
pub struct StubTagChecksumAuthenticator;

impl TacticsPayloadAuthenticator for StubTagChecksumAuthenticator {
    fn authenticate(&self, payload: &TacticsPayload) -> Result<(), TacticsError> {
        if payload.tag.is_empty() {
            return Err(TacticsError::InvalidTag);
        }
        let Some(tactics) = payload.decode_tactics()? else {
            return Err(TacticsError::Authentication(
                "no tactics bytes to authenticate".into(),
            ));
        };
        let re_json = marshal_tactics_go_json(&tactics);
        let expected = compute_tactics_tag(&re_json);
        if expected != payload.tag {
            return Err(TacticsError::Authentication(format!(
                "tag checksum mismatch: expected {expected}, got {}",
                payload.tag
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CONFIG_JSON: &str = r#"{
        "DefaultTactics": {
            "TTL": "24h",
            "Parameters": {
                "NetworkLatencyMultiplier": 1.5,
                "TunnelConnectTimeout": "20s",
                "ConnectionWorkerPoolSize": 8
            }
        },
        "FilteredTactics": [
            {
                "Filter": {
                    "Regions": ["IR", "CN"],
                    "APIParameters": { "client_platform": ["Android_*"] },
                    "SpeedTestRTTMilliseconds": {
                        "Aggregation": "Median",
                        "AtLeast": 200
                    }
                },
                "Tactics": {
                    "TTL": "6h",
                    "Parameters": {
                        "NetworkLatencyMultiplier": 2.0,
                        "LimitTunnelProtocols": ["TLS-OSSH", "OSSH", "INPROXY-WEBRTC-OSSH"],
                        "InitialLimitTunnelProtocols": ["INPROXY-WEBRTC-OSSH"],
                        "InitialLimitTunnelProtocolsCandidateCount": 3
                    }
                }
            },
            {
                "Filter": {
                    "Regions": ["IR"],
                    "ASNs": ["58224"],
                    "ClientFeatures": ["inproxy-v2"],
                    "MinClientVersion": 100,
                    "MaxClientVersion": 200
                },
                "Tactics": {
                    "Parameters": {
                        "ConnectionWorkerPoolSize": 4,
                        "InproxyAllowClient": true
                    }
                }
            }
        ]
    }"#;

    #[test]
    fn parses_go_durations_and_rejects_bad_ones() {
        assert_eq!(parse_go_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_go_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_go_duration("2m10s").unwrap(), Duration::from_secs(130));
        assert_eq!(parse_go_duration("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_go_duration("1.5s").unwrap(), Duration::from_millis(1500));
        assert_eq!(parse_go_duration("500µs").unwrap(), Duration::from_micros(500));
        assert!(parse_go_duration("").is_err());
        assert!(parse_go_duration("-5s").is_err());
        assert!(parse_go_duration("10days").is_err());
    }

    #[test]
    fn strict_vs_skip_on_error_parameter_validation() {
        let mut layer = BTreeMap::new();
        layer.insert("UnknownFutureParam".into(), Value::from(42));
        layer.insert(
            "LimitTunnelProtocols".into(),
            serde_json::json!(["OSSH", "TAPDANCE-OSSH", "FUTURE-PROTO"]),
        );
        layer.insert("TunnelConnectTimeout".into(), Value::from("15s"));

        // Strict mode rejects unknown param when isolated, and rejects disabled protocol.
        let mut unknown_only = BTreeMap::new();
        unknown_only.insert("UnknownFutureParam".into(), Value::from(42));
        assert!(matches!(
            EffectiveParameters::from_layers(&[&unknown_only], ValidationMode::Strict),
            Err(TacticsError::UnknownParameter(_))
        ));
        assert!(matches!(
            EffectiveParameters::from_layers(&[&layer], ValidationMode::Strict),
            Err(TacticsError::InvalidTunnelProtocol(_))
        ));

        // SkipOnError ignores unknown param and prunes disabled/unknown protocols.
        let (eff, counts) =
            EffectiveParameters::from_layers(&[&layer], ValidationMode::SkipOnError).unwrap();
        assert_eq!(counts, vec![2]);
        assert_eq!(eff.duration("TunnelConnectTimeout"), Duration::from_secs(15));
        assert_eq!(eff.protocols("LimitTunnelProtocols"), &["OSSH"]);

        // Strict mode rejects below-minimum values and wrong types.
        let mut bad_min = BTreeMap::new();
        bad_min.insert("TunnelConnectTimeout".into(), Value::from("500ms"));
        assert!(matches!(
            EffectiveParameters::from_layers(&[&bad_min], ValidationMode::Strict),
            Err(TacticsError::ParameterOutOfBounds { .. })
        ));

        let mut bad_type = BTreeMap::new();
        bad_type.insert("ConnectionWorkerPoolSize".into(), Value::from("ten"));
        assert!(matches!(
            EffectiveParameters::from_layers(&[&bad_type], ValidationMode::Strict),
            Err(TacticsError::WrongParameterType { .. })
        ));
    }

    #[test]
    fn filter_matching_rtt_aggregation_and_ordered_merge() {
        let cfg = TacticsConfig::from_json_str(SAMPLE_CONFIG_JSON).unwrap();

        let samples = vec![
            SpeedTestSample {
                timestamp_rfc3339: "2026-01-01T00:00:00Z".into(),
                endpoint_region: "DE".into(),
                endpoint_protocol: "OSSH".into(),
                rtt_milliseconds: 100,
                bytes_up: 32,
                bytes_down: 64,
            },
            SpeedTestSample {
                timestamp_rfc3339: "2026-01-01T00:00:00Z".into(),
                endpoint_region: "DE".into(),
                endpoint_protocol: "OSSH".into(),
                rtt_milliseconds: 300,
                bytes_up: 32,
                bytes_down: 64,
            },
            SpeedTestSample {
                timestamp_rfc3339: "2026-01-01T00:00:00Z".into(),
                endpoint_region: "DE".into(),
                endpoint_protocol: "OSSH".into(),
                rtt_milliseconds: 500,
                bytes_up: 32,
                bytes_down: 64,
            },
        ];
        assert_eq!(aggregate_rtt_ms(RttAggregation::Minimum, &samples), Some(100));
        assert_eq!(aggregate_rtt_ms(RttAggregation::Maximum, &samples), Some(500));
        assert_eq!(aggregate_rtt_ms(RttAggregation::Median, &samples), Some(300));
        assert_eq!(
            aggregate_rtt_ms(RttAggregation::Median, &samples[..2]),
            Some(200)
        );

        let mut ctx = NetworkContext {
            region: "IR".into(),
            asn: "58224".into(),
            client_features: vec!["inproxy-v2".into()],
            client_version: Some(150),
            speed_test_samples: samples,
            ..Default::default()
        };
        ctx.api_parameters
            .insert("client_platform".into(), "Android_14_arm64".into());

        // Client-facing merge excludes server-side-only `InproxyAllowClient`.
        let (merged, tag) = cfg.select_and_merge(&ctx, false).unwrap();
        assert_eq!(merged.ttl, "6h");
        assert_eq!(merged.probability, 1.0);
        assert_eq!(tag.len(), 32);
        assert_eq!(merged.parameters["ConnectionWorkerPoolSize"], Value::from(4));
        assert_eq!(
            merged.parameters["NetworkLatencyMultiplier"],
            Value::from(2.0)
        );
        assert!(!merged.parameters.contains_key("InproxyAllowClient"));

        // Server-side merge retains `InproxyAllowClient`.
        let (srv_merged, _) = cfg.select_and_merge(&ctx, true).unwrap();
        assert_eq!(
            srv_merged.parameters["InproxyAllowClient"],
            Value::from(true)
        );
    }

    #[test]
    fn payload_cbor_compression_expiry_refresh_and_apply_lifecycle() {
        let cfg = TacticsConfig::from_json_str(SAMPLE_CONFIG_JSON).unwrap();
        let (merged, _) = cfg
            .select_and_merge(&NetworkContext::default(), false)
            .unwrap();

        let payload = TacticsPayload::from_tactics(&merged, true).unwrap();
        assert_eq!(payload.tactics_compression, COMPRESSION_ZLIB);
        let cbor = payload.to_cbor_bytes();
        let dec_payload = TacticsPayload::from_cbor_bytes(&cbor).unwrap();
        assert_eq!(dec_payload, payload);
        StubTagChecksumAuthenticator.authenticate(&dec_payload).unwrap();

        let now = 1_700_000_000i64;
        assert_eq!(
            evaluate_refresh(None, now, false),
            RefreshDecision::FetchRequired(RefreshReason::NoRecord)
        );

        // Initial apply stores new tactics with expiry = now + 24h.
        let ApplyOutcome::Updated(rec) =
            apply_tactics_payload(None, &dec_payload, now, ValidationMode::Strict).unwrap()
        else {
            panic!("expected Updated");
        };
        assert_eq!(rec.expiry_unix_secs, now + 86_400);
        assert_eq!(evaluate_refresh(Some(&rec), now + 100, false), RefreshDecision::UseStored);
        assert_eq!(
            evaluate_refresh(Some(&rec), now + 86_400, false),
            RefreshDecision::FetchRequired(RefreshReason::Expired)
        );
        assert_eq!(
            evaluate_refresh(Some(&rec), now + 100, true),
            RefreshDecision::FetchRequired(RefreshReason::NetworkChanged)
        );

        // Same tag with empty tactics extends expiry without re-applying.
        let extend_payload = TacticsPayload {
            tag: rec.tag.clone(),
            tactics_bytes: None,
            tactics_compression: COMPRESSION_NONE,
        };
        let ApplyOutcome::Extended(ext) = apply_tactics_payload(
            Some(&rec),
            &extend_payload,
            now + 5_000,
            ValidationMode::Strict,
        )
        .unwrap() else {
            panic!("expected Extended");
        };
        assert_eq!(ext.expiry_unix_secs, now + 5_000 + 86_400);

        // Different tag with empty tactics (concurrent race) must fail.
        let race_payload = TacticsPayload {
            tag: "different-tag".into(),
            tactics_bytes: None,
            tactics_compression: COMPRESSION_NONE,
        };
        assert_eq!(
            apply_tactics_payload(Some(&rec), &race_payload, now, ValidationMode::Strict)
                .unwrap_err(),
            TacticsError::MissingTacticsForNewTag
        );
    }

    #[test]
    fn pure_dial_plan_resolution_scales_timeouts_and_orders_protocols() {
        let cfg = TacticsConfig::from_json_str(SAMPLE_CONFIG_JSON).unwrap();
        let mut ctx = NetworkContext {
            region: "IR".into(),
            asn: "58224".into(),
            client_features: vec!["inproxy-v2".into()],
            client_version: Some(150),
            speed_test_samples: vec![SpeedTestSample {
                timestamp_rfc3339: "2026-01-01T00:00:00Z".into(),
                endpoint_region: "DE".into(),
                endpoint_protocol: "OSSH".into(),
                rtt_milliseconds: 250,
                bytes_up: 10,
                bytes_down: 10,
            }],
            ..Default::default()
        };
        ctx.api_parameters
            .insert("client_platform".into(), "Android_15".into());

        let (merged, _) = cfg.select_and_merge(&ctx, false).unwrap();
        let (eff, _) =
            EffectiveParameters::from_layers(&[&merged.parameters], ValidationMode::Strict)
                .unwrap();

        let available = &["SSH", "OSSH", "TLS-OSSH", "QUIC-OSSH", "INPROXY-WEBRTC-OSSH"];
        let config_protos = &["OSSH", "QUIC-OSSH", "TLS-OSSH", "INPROXY-WEBRTC-OSSH"];

        let plan = resolve_dial_plan(&eff, available, config_protos, 0.25);
        // NetworkLatencyMultiplier = 2.0 scales TunnelConnectTimeout (20s -> 40s)
        // and TacticsWaitPeriod (5s -> 10s), but NOT EstablishTunnelTimeout (300s).
        assert_eq!(plan.tunnel_connect_timeout, Duration::from_secs(40));
        assert_eq!(plan.tactics_wait_period, Duration::from_secs(10));
        assert_eq!(plan.establish_tunnel_timeout, Duration::from_secs(300));
        assert_eq!(plan.retry_policy.worker_pool_size, 4);

        // QUIC-OSSH pruned by LimitTunnelProtocols; INPROXY-WEBRTC-OSSH promoted first.
        assert_eq!(
            plan.protocol_order,
            vec!["INPROXY-WEBRTC-OSSH", "OSSH", "TLS-OSSH"]
        );
        assert_eq!(
            plan.initial_protocol_limit,
            Some((vec!["INPROXY-WEBRTC-OSSH".into()], 3))
        );
    }

    #[test]
    fn wildcard_matching_edge_cases() {
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("Android_*", "Android_14"));
        assert!(!wildcard_match("Android_*", "iOS_17"));
        assert!(wildcard_match("a*b*c", "axxxbyyyc"));
        assert!(!wildcard_match("a*b*c", "axxxbyyy"));
    }

    #[test]
    fn dial_plan_respects_probability_gates_and_prioritize_fallback() {
        let mut layer = BTreeMap::new();
        layer.insert(
            "LimitTunnelProtocols".into(),
            serde_json::json!(["TLS-OSSH"]),
        );
        layer.insert("LimitTunnelProtocolsProbability".into(), Value::from(0.5));
        layer.insert(
            "PrioritizeTunnelProtocols".into(),
            serde_json::json!(["QUIC-OSSH"]),
        );
        layer.insert(
            "PrioritizeTunnelProtocolsProbability".into(),
            Value::from(0.8),
        );
        layer.insert("ObfuscatedSSHMinPadding".into(), Value::from(128));
        layer.insert("ObfuscatedSSHMaxPadding".into(), Value::from(512));

        let (eff, _) =
            EffectiveParameters::from_layers(&[&layer], ValidationMode::Strict).unwrap();
        let avail = &["OSSH", "TLS-OSSH", "QUIC-OSSH"];

        // roll = 0.6 >= 0.5 skips LimitTunnelProtocols, but < 0.8 applies PrioritizeTunnelProtocols.
        let plan = resolve_dial_plan(&eff, avail, &[], 0.6);
        assert_eq!(plan.protocol_order, vec!["QUIC-OSSH", "OSSH", "TLS-OSSH"]);
        assert_eq!(plan.initial_protocol_limit, None);
        assert_eq!(plan.ossh_padding_range, (128, 512));

        // roll = 0.1 < 0.5 applies LimitTunnelProtocols -> only TLS-OSSH remains.
        let limited = resolve_dial_plan(&eff, avail, &[], 0.1);
        assert_eq!(limited.protocol_order, vec!["TLS-OSSH"]);
    }

    #[test]
    fn config_rejects_invalid_ttl_and_rtt_ranges() {
        let bad_ttl = r#"{"DefaultTactics":{"TTL":"0s","Parameters":{}}}"#;
        assert!(matches!(
            TacticsConfig::from_json_str(bad_ttl),
            Err(TacticsError::InvalidTtl(_))
        ));

        let bad_range = r#"{
            "DefaultTactics":{"TTL":"1h","Parameters":{}},
            "FilteredTactics":[{
                "Filter":{"SpeedTestRTTMilliseconds":{"Aggregation":"Median","AtLeast":500,"AtMost":100}},
                "Tactics":{"Parameters":{}}
            }]
        }"#;
        assert!(matches!(
            TacticsConfig::from_json_str(bad_range),
            Err(TacticsError::InvalidRange(_))
        ));
    }

    #[test]
    fn tactics_go_json_marshal_golden_vector_and_md5_tag() {
        // Independently computed with Python:
        //   s = '{"TTL":"24h","Probability":1,"Parameters":{"BoolFlag":true,'
        //       '"Huge":1e+21,"LimitTunnelProtocols":["OSSH","TLS-OSSH"],'
        //       '"Marker":"a\\u003cb\\u003e\\u0026c","NetworkLatencyMultiplier":2,'
        //       '"SmallFloat":0.5,"Tiny":1e-7,"TunnelConnectTimeout":"20s"}}'
        //   hashlib.md5(s.encode()).hexdigest()
        //       == 0e057466a5ef1b179e83af8f8757c8f1
        // The expected JSON is the hand-written Go encoding/json format for
        // struct order TTL/Probability/Parameters, sorted map keys, HTML escapes
        // for <>&, and Go float formatting (1.0 -> 1, 1e21 -> 1e+21, 1e-7 -> 1e-7).
        let expected = r#"{"TTL":"24h","Probability":1,"Parameters":{"BoolFlag":true,"Huge":1e+21,"LimitTunnelProtocols":["OSSH","TLS-OSSH"],"Marker":"a\u003cb\u003e\u0026c","NetworkLatencyMultiplier":2,"SmallFloat":0.5,"Tiny":1e-7,"TunnelConnectTimeout":"20s"}}"#;
        let mut params = BTreeMap::new();
        params.insert("TunnelConnectTimeout".into(), Value::from("20s"));
        params.insert("Marker".into(), Value::from("a<b>&c"));
        params.insert("Tiny".into(), Value::from(1e-7));
        params.insert("Huge".into(), Value::from(1e21));
        params.insert("SmallFloat".into(), Value::from(0.5));
        params.insert(
            "LimitTunnelProtocols".into(),
            serde_json::json!(["OSSH", "TLS-OSSH"]),
        );
        params.insert("BoolFlag".into(), Value::from(true));
        params.insert("NetworkLatencyMultiplier".into(), Value::from(2.0));
        let tactics = Tactics {
            ttl: "24h".into(),
            probability: 1.0,
            parameters: params,
        };
        let json = marshal_tactics_go_json(&tactics);
        assert_eq!(String::from_utf8(json.clone()).unwrap(), expected);
        assert_eq!(
            compute_tactics_tag(&json),
            "0e057466a5ef1b179e83af8f8757c8f1"
        );

        // from_tactics embeds the same Go-compatible JSON and tag.
        let payload = TacticsPayload::from_tactics(&tactics, false).unwrap();
        assert_eq!(payload.tactics_bytes.as_deref(), Some(expected.as_bytes()));
        assert_eq!(payload.tag, "0e057466a5ef1b179e83af8f8757c8f1");
        assert_eq!(go_json_format_f64(2.0), "2");
        assert_eq!(go_json_format_f64(0.5), "0.5");
        assert_eq!(go_json_format_f64(1e-7), "1e-7");
        assert_eq!(go_json_format_f64(1e21), "1e+21");
    }

    #[test]
    fn duration_scaling_clamps_and_rejects_huge_multiplier() {
        let mut layer = BTreeMap::new();
        layer.insert("NetworkLatencyMultiplier".into(), Value::from(1e300));
        assert!(matches!(
            EffectiveParameters::from_layers(&[&layer], ValidationMode::Strict),
            Err(TacticsError::ParameterOutOfBounds { .. })
        ));

        // Even if a huge finite multiplier reaches EffectiveParameters directly,
        // scaled duration calculation clamps instead of panicking.
        let mut eff = EffectiveParameters::default();
        eff.values.insert(
            "NetworkLatencyMultiplier".into(),
            ParamValue::Float(1e300),
        );
        assert_eq!(eff.duration("TacticsTimeout"), Duration::MAX);
        eff.values.insert(
            "NetworkLatencyMultiplier".into(),
            ParamValue::Float(MAX_NETWORK_LATENCY_MULTIPLIER),
        );
        assert_eq!(
            eff.duration("TacticsTimeout"),
            Duration::from_secs(120 * MAX_NETWORK_LATENCY_MULTIPLIER as u64)
        );
    }

    #[test]
    fn tactics_decompression_and_cbor_length_limits_reject_bombs() {
        // 1 MiB of spaces compresses to a tiny zlib stream; decode_tactics must
        // stop at take(MAX_REQUEST_BODY_SIZE + 1) and return an error.
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b' '; 1024 * 1024]).unwrap();
        let bomb = enc.finish().unwrap();
        assert!(bomb.len() < 4096, "bomb compressed size {}", bomb.len());
        let payload = TacticsPayload {
            tag: "bomb".into(),
            tactics_bytes: Some(bomb),
            tactics_compression: COMPRESSION_ZLIB,
        };
        assert!(matches!(
            payload.decode_tactics(),
            Err(TacticsError::Decompression(_))
        ));

        // Uncompressed oversized tactics bytes are also rejected before JSON parsing.
        let payload = TacticsPayload {
            tag: "big".into(),
            tactics_bytes: Some(vec![b' '; MAX_REQUEST_BODY_SIZE + 1]),
            tactics_compression: COMPRESSION_NONE,
        };
        assert!(matches!(
            payload.decode_tactics(),
            Err(TacticsError::Decompression(_))
        ));

        // from_cbor_bytes enforces the overall payload length cap.
        let oversized = vec![0u8; MAX_REQUEST_BODY_SIZE + 1];
        assert!(matches!(
            TacticsPayload::from_cbor_bytes(&oversized),
            Err(TacticsError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn median_rtt_handles_i32_extremes_and_empty_tactics_are_rejected() {
        let make = |rtt: i32| SpeedTestSample {
            timestamp_rfc3339: "2026-01-01T00:00:00Z".into(),
            endpoint_region: "DE".into(),
            endpoint_protocol: "OSSH".into(),
            rtt_milliseconds: rtt,
            bytes_up: 1,
            bytes_down: 1,
        };
        let samples = vec![make(i32::MAX), make(i32::MAX)];
        assert_eq!(
            aggregate_rtt_ms(RttAggregation::Median, &samples),
            Some(i32::MAX)
        );
        let samples = vec![make(i32::MIN), make(i32::MIN)];
        assert_eq!(
            aggregate_rtt_ms(RttAggregation::Median, &samples),
            Some(i32::MIN)
        );

        // Empty/missing tactics bytes must not pass checksum authentication.
        let empty_payload = TacticsPayload {
            tag: "abc123".into(),
            tactics_bytes: None,
            tactics_compression: COMPRESSION_NONE,
        };
        assert!(matches!(
            StubTagChecksumAuthenticator.authenticate(&empty_payload),
            Err(TacticsError::Authentication(_))
        ));
        let null_payload = TacticsPayload {
            tag: "abc123".into(),
            tactics_bytes: Some(b"null".to_vec()),
            tactics_compression: COMPRESSION_NONE,
        };
        assert!(matches!(
            StubTagChecksumAuthenticator.authenticate(&null_payload),
            Err(TacticsError::Authentication(_))
        ));
    }
}

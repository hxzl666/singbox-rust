//! XHTTP transport (Xray `splithttp` wire format), client + server,
//! HTTP/1.1 + HTTP/2 + HTTP/3.
//!
//! Version decision mirrors Xray `decideHTTPVersion`:
//! - REALITY: HTTP/2 forced.
//! - No TLS: HTTP/1.1 (server also accepts h2c prior-knowledge).
//! - TLS `alpn == ["h3"]`: HTTP/3 over QUIC/UDP.
//! - TLS `alpn == ["http/1.1"]`: HTTP/1.1.
//! - Otherwise (`auto`): ALPN offers `h2, http/1.1` (Xray default
//!   when `alpn` unset) and the negotiated protocol is used.
//!
//! Mode `auto` mirrors Xray: `packet-up`, except REALITY defaults
//! to `stream-one` (`stream-up` when `downloadSettings` is set).
//!
//! Config: sing-box transport object `{type:"xhttp", host, path,
//! mode, headers, ...}` where the remaining Xray fields may be given
//! flat (camelCase as in Xray, or snake_case aliases) or inside
//! `extra` (Xray semantics: when `extra` is present only `host`,
//! `path`, `mode` are taken from the outer object). Unknown fields
//! and invalid values are explicit errors, never silently ignored.
//!
//! Honest limits:
//! - `downloadSettings` is client-only (rejected on inbounds) and
//!   works on both `dial()` and `wrap_client()` (`stream-up` and
//!   `packet-up`). It accepts the sing-box form
//!   `{server, server_port, tls, transport}` and the Xray
//!   StreamConfig subset (`address`, `port`, explicit
//!   `network`/`method` = `"xhttp"`/`"splithttp"`, `security`,
//!   `tlsSettings` (`serverName`, `allowInsecure`, `alpn`,
//!   `fingerprint`, `certificates` with `usage: "verify"` custom
//!   CA), `realitySettings` (`publicKey`, `shortId`, `serverName`,
//!   `fingerprint`), `xhttpSettings`/`splithttpSettings`). Nested
//!   `downloadSettings` and non-default `mode` on the download leg
//!   are rejected explicitly. Unwired Xray stream/TLS/REALITY fields
//!   (e.g. `sockopt`, `finalmask`, other transport settings, ECH,
//!   cert pinning, `spiderX`, `mldsa65Verify`) fail loudly when
//!   non-zero/non-empty (known zero/null defaults are no-ops;
//!   unknown fields always error).
//! - `h2Params` fields with no equivalent here (e.g.
//!   `PermitProhibitedCipherSuites`, `WriteByteTimeout`) are
//!   rejected explicitly when non-zero.
//! - XMUX pooling applies to H2/H3 connections and to the H1
//!   packet-up keep-alive pool; H1 stream legs are one connection
//!   per leg by nature.

use crate::core::{b_strict, parse_listen_ip, s, s_strict, u_strict_range, Addr, BoxStream};
use crate::http_types::{ClientExchange, HttpRequest, HttpResponseHead, ServerExchange};
use anyhow::{anyhow, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ---------------------------------------------------------------------------
// Range values: number | "a-b" | "a" | {from,to}
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub from: i64,
    pub to: i64,
}

impl Range {
    pub fn fixed(v: i64) -> Self {
        Self { from: v, to: v }
    }
    pub fn is_zero(&self) -> bool {
        self.from == 0 && self.to == 0
    }
    /// Uniform in [from, to] inclusive (Xray `RangeConfig.rand`).
    pub fn rand(&self) -> i64 {
        if self.to <= self.from {
            return self.from;
        }
        let span = (self.to - self.from + 1) as u64;
        self.from + (rand::random::<u64>() % span) as i64
    }
}

fn parse_range(v: &Value, field: &str) -> Result<Range> {
    match v {
        Value::Number(n) => {
            let x = n
                .as_i64()
                .ok_or_else(|| anyhow!("xhttp {field}: must be an integer or \"from-to\" range"))?;
            Ok(Range::fixed(x))
        }
        Value::String(x) => {
            let x = x.trim();
            if let Some((a, b)) = x.split_once('-') {
                // Negative bounds are not valid for any xhttp range;
                // "-5" would split into ("", "5") and fail parse.
                let from: i64 = a
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("xhttp {field}: bad range {x:?}"))?;
                let to: i64 = b
                    .trim()
                    .parse()
                    .map_err(|_| anyhow!("xhttp {field}: bad range {x:?}"))?;
                Ok(Range { from, to })
            } else {
                let n: i64 = x
                    .parse()
                    .map_err(|_| anyhow!("xhttp {field}: bad range {x:?}"))?;
                Ok(Range::fixed(n))
            }
        }
        Value::Object(o) => {
            for k in o.keys() {
                if k != "from" && k != "to" {
                    return Err(anyhow!("xhttp {field}: unknown range key {k:?}"));
                }
            }
            let from = match o.get("from") {
                None | Some(Value::Null) => 0,
                Some(x) => x.as_i64().ok_or_else(|| {
                    anyhow!("xhttp {field}: range from must be an integer, got {x}")
                })?,
            };
            let to = match o.get("to") {
                None | Some(Value::Null) => 0,
                Some(x) => x.as_i64().ok_or_else(|| {
                    anyhow!("xhttp {field}: range to must be an integer, got {x}")
                })?,
            };
            Ok(Range { from, to })
        }
        _ => Err(anyhow!(
            "xhttp {field}: must be a number, \"from-to\" string, or {{from,to}}"
        )),
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Clone, Debug, Default)]
pub struct Xmux {
    pub max_concurrency: Range,
    pub max_connections: Range,
    pub c_max_reuse_times: Range,
    pub h_max_request_times: Range,
    pub h_max_reusable_secs: Range,
    pub h_keep_alive_period: i64,
}

/// Normalized download leg target (`downloadSettings`).
#[derive(Clone, Debug)]
pub struct DownloadSettings {
    pub server: Addr,
    pub tls: Value,
    pub transport: Value,
}

#[derive(Clone, Debug, Default)]
pub struct H2Params {
    pub max_concurrent_streams: Option<u32>,
    pub max_decoder_header_table_size: Option<u32>,
    pub max_encoder_header_table_size: Option<u32>,
    pub max_read_frame_size: Option<u32>,
    pub max_receive_buffer_per_connection: Option<u32>,
    pub max_receive_buffer_per_stream: Option<u32>,
    pub send_ping_timeout_secs: Option<f64>,
    pub ping_timeout_secs: Option<f64>,
}

impl XhttpConfig {
    pub fn h2_conn_params(&self) -> crate::http_types::H2ConnParams {
        match &self.h2_params {
            Some(p) => crate::http_types::H2ConnParams {
                max_concurrent_streams: p.max_concurrent_streams,
                max_decoder_header_table_size: p.max_decoder_header_table_size,
                max_encoder_header_table_size: p.max_encoder_header_table_size,
                max_read_frame_size: p.max_read_frame_size,
                max_receive_buffer_per_connection: p.max_receive_buffer_per_connection,
                max_receive_buffer_per_stream: p.max_receive_buffer_per_stream,
            },
            None => Default::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct XhttpConfig {
    pub host: String,
    pub path: String,
    pub mode: Mode,
    pub headers: Vec<(String, String)>,
    pub x_padding_bytes: Range,
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_id_placement: String,
    pub session_id_key: String,
    pub session_id_table: String,
    pub session_id_length: Range,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: Range,
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: Range,
    pub sc_min_posts_interval_ms: Range,
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: Range,
    pub server_max_header_bytes: i64,
    pub xmux: Xmux,
    pub download_settings: Option<DownloadSettings>,
    pub h2_params: Option<H2Params>,
}

/// camelCase (Xray) -> snake_case alias accepted in sing-box form.
fn snake_alias(camel: &str) -> String {
    // Acronym-aware: noSSEHeader -> no_sse_header,
    // uplinkHTTPMethod -> uplink_http_method,
    // sessionIDPlacement -> session_id_placement.
    let chars: Vec<char> = camel.chars().collect();
    let mut out = String::new();
    for (i, c) in chars.iter().enumerate() {
        if c.is_ascii_uppercase() {
            let prev_lower =
                i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
            let acronym_end = i > 0
                && chars[i - 1].is_ascii_uppercase()
                && chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if prev_lower || acronym_end {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(*c);
        }
    }
    out
}

/// Field lookup accepting camelCase or snake_case; both present with
/// different values is an error rather than a silent pick.
fn get_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    camel: &str,
) -> Result<Option<&'a Value>> {
    let snake = snake_alias(camel);
    match (obj.get(camel), obj.get(&snake)) {
        (Some(a), Some(b)) if a != b => Err(anyhow!(
            "xhttp: both {camel} and {snake} set with different values"
        )),
        (Some(a), _) => Ok(Some(a)),
        (None, b) => Ok(b),
    }
}

const KNOWN_FIELDS: &[&str] = &[
    "type",
    "host",
    "path",
    "mode",
    "headers",
    "xPaddingBytes",
    "xPaddingObfsMode",
    "xPaddingKey",
    "xPaddingHeader",
    "xPaddingPlacement",
    "xPaddingMethod",
    "uplinkHTTPMethod",
    "sessionIDPlacement",
    "sessionIDKey",
    "sessionIDTable",
    "sessionIDLength",
    "seqPlacement",
    "seqKey",
    "uplinkDataPlacement",
    "uplinkDataKey",
    "uplinkChunkSize",
    "noGRPCHeader",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scMaxBufferedPosts",
    "scStreamUpServerSecs",
    "serverMaxHeaderBytes",
    "xmux",
    "downloadSettings",
    "h2Params",
    "extra",
    // internal, injected by dial paths
    "_tls_cfg",
    "_sni",
];

fn check_unknown(obj: &serde_json::Map<String, Value>, ctx: &str) -> Result<()> {
    for k in obj.keys() {
        let known = KNOWN_FIELDS.iter().any(|f| *f == k || snake_alias(f) == *k);
        if !known {
            return Err(anyhow!("xhttp {ctx}: unknown field {k:?}"));
        }
    }
    Ok(())
}

fn opt_string(obj: &serde_json::Map<String, Value>, field: &str) -> Result<Option<String>> {
    match get_field(obj, field)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(x)) => Ok(Some(x.clone())),
        Some(_) => Err(anyhow!("xhttp {field}: must be a string")),
    }
}
fn opt_bool(obj: &serde_json::Map<String, Value>, field: &str) -> Result<bool> {
    match get_field(obj, field)? {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(x)) => Ok(*x),
        Some(_) => Err(anyhow!("xhttp {field}: must be a boolean")),
    }
}
fn opt_range(obj: &serde_json::Map<String, Value>, field: &str) -> Result<Range> {
    match get_field(obj, field)? {
        None | Some(Value::Null) => Ok(Range::default()),
        Some(v) => parse_range(v, field),
    }
}
fn opt_i64(obj: &serde_json::Map<String, Value>, field: &str) -> Result<i64> {
    match get_field(obj, field)? {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v
            .as_i64()
            .ok_or_else(|| anyhow!("xhttp {field}: must be an integer")),
    }
}

fn parse_xmux(v: Option<&Value>) -> Result<Xmux> {
    let mut xmux = Xmux::default();
    let Some(v) = v else {
        // Xray default when xmux entirely unset.
        xmux.max_connections = Range::fixed(3);
        xmux.h_max_request_times = Range { from: 600, to: 900 };
        xmux.h_max_reusable_secs = Range {
            from: 1800,
            to: 3000,
        };
        return Ok(xmux);
    };
    if v.is_null() {
        return parse_xmux(None);
    }
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("xhttp xmux: must be an object"))?;
    const XMUX_FIELDS: &[&str] = &[
        "maxConcurrency",
        "maxConnections",
        "cMaxReuseTimes",
        "hMaxRequestTimes",
        "hMaxReusableSecs",
        "hKeepAlivePeriod",
    ];
    for k in obj.keys() {
        if !XMUX_FIELDS.iter().any(|f| *f == k || snake_alias(f) == *k) {
            return Err(anyhow!("xhttp xmux: unknown field {k:?}"));
        }
    }
    // Any xmux field explicitly set: remaining fields get no
    // automatic defaults (Xray behaviour).
    xmux.max_concurrency = opt_range(obj, "maxConcurrency")?;
    xmux.max_connections = opt_range(obj, "maxConnections")?;
    xmux.c_max_reuse_times = opt_range(obj, "cMaxReuseTimes")?;
    xmux.h_max_request_times = opt_range(obj, "hMaxRequestTimes")?;
    xmux.h_max_reusable_secs = opt_range(obj, "hMaxReusableSecs")?;
    xmux.h_keep_alive_period = opt_i64(obj, "hKeepAlivePeriod")?;
    for (name, r) in [
        ("maxConcurrency", xmux.max_concurrency),
        ("maxConnections", xmux.max_connections),
        ("cMaxReuseTimes", xmux.c_max_reuse_times),
        ("hMaxRequestTimes", xmux.h_max_request_times),
        ("hMaxReusableSecs", xmux.h_max_reusable_secs),
    ] {
        if r.from < 0 || r.to < 0 || r.to < r.from {
            return Err(anyhow!(
                "xhttp xmux.{name}: invalid range {}-{}",
                r.from,
                r.to
            ));
        }
    }
    if xmux.h_keep_alive_period < 0 || xmux.h_keep_alive_period > 86_400 {
        return Err(anyhow!(
            "xhttp xmux.hKeepAlivePeriod: out of range 0..=86400"
        ));
    }
    for (name, r, cap) in [
        ("maxConcurrency", xmux.max_concurrency, 1_000_000i64),
        ("maxConnections", xmux.max_connections, 1_000_000),
        ("cMaxReuseTimes", xmux.c_max_reuse_times, 1_000_000),
        ("hMaxRequestTimes", xmux.h_max_request_times, 1_000_000),
        ("hMaxReusableSecs", xmux.h_max_reusable_secs, 315_360_000),
    ] {
        if r.to > cap {
            return Err(anyhow!("xhttp xmux.{name}: too large (max {cap})"));
        }
    }
    if xmux.max_connections.to > 0 && xmux.max_concurrency.to > 0 {
        return Err(anyhow!(
            "xhttp xmux: maxConnections cannot be specified together with maxConcurrency"
        ));
    }
    Ok(xmux)
}

fn parse_h2_params(v: Option<&Value>) -> Result<Option<H2Params>> {
    let Some(v) = v.filter(|x| !x.is_null()) else {
        return Ok(None);
    };
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("xhttp h2Params: must be an object (Go http.HTTP2Config JSON)"))?;
    let mut p = H2Params::default();
    for (k, val) in obj {
        let num = |val: &Value| -> Result<f64> {
            val.as_f64()
                .ok_or_else(|| anyhow!("xhttp h2Params.{k}: must be a number"))
        };
        let u32v = |val: &Value| -> Result<Option<u32>> {
            let n = num(val)?;
            if n == 0.0 {
                return Ok(None);
            }
            if n < 0.0 || n > u32::MAX as f64 || n.fract() != 0.0 {
                return Err(anyhow!("xhttp h2Params.{k}: invalid value {n}"));
            }
            Ok(Some(n as u32))
        };
        match k.as_str() {
            "MaxConcurrentStreams" => p.max_concurrent_streams = u32v(val)?,
            "MaxDecoderHeaderTableSize" => {
                p.max_decoder_header_table_size = u32v(val)?;
                if p.max_decoder_header_table_size
                    .is_some_and(|n| n > 16 * 1024 * 1024)
                {
                    return Err(anyhow!(
                        "xhttp h2Params.MaxDecoderHeaderTableSize: too large (max 16MiB)"
                    ));
                }
            }
            "MaxEncoderHeaderTableSize" => {
                // h2 crate exposes no encoder table knob; reject
                // nonzero explicitly instead of swallowing it.
                if u32v(val)?.is_some() {
                    return Err(anyhow!(
                        "xhttp h2Params.MaxEncoderHeaderTableSize: unsupported in this kernel (explicit, not ignored)"
                    ));
                }
            }
            "MaxReadFrameSize" => {
                p.max_read_frame_size = u32v(val)?;
                if let Some(n) = p.max_read_frame_size {
                    if !(16384..16 * 1024 * 1024).contains(&n) {
                        return Err(anyhow!(
                            "xhttp h2Params.MaxReadFrameSize: must be 16KiB..<16MiB"
                        ));
                    }
                }
            }
            "MaxReceiveBufferPerConnection" => {
                p.max_receive_buffer_per_connection = u32v(val)?;
                if p.max_receive_buffer_per_connection
                    .is_some_and(|n| n > (1 << 31) - 1)
                {
                    return Err(anyhow!(
                        "xhttp h2Params.MaxReceiveBufferPerConnection: exceeds HTTP/2 window limit 2^31-1"
                    ));
                }
            }
            "MaxReceiveBufferPerStream" => {
                p.max_receive_buffer_per_stream = u32v(val)?;
                if p.max_receive_buffer_per_stream
                    .is_some_and(|n| n > (1 << 31) - 1)
                {
                    return Err(anyhow!(
                        "xhttp h2Params.MaxReceiveBufferPerStream: exceeds HTTP/2 window limit 2^31-1"
                    ));
                }
            }
            // Go durations in JSON are nanoseconds.
            "SendPingTimeout" => {
                let n = num(val)?;
                if !(0.0..=3.6e12).contains(&n) {
                    return Err(anyhow!(
                        "xhttp h2Params.SendPingTimeout: out of range (0..3600s in ns)"
                    ));
                }
                if n != 0.0 {
                    p.send_ping_timeout_secs = Some(n / 1e9);
                }
            }
            "PingTimeout" => {
                let n = num(val)?;
                if !(0.0..=3.6e12).contains(&n) {
                    return Err(anyhow!(
                        "xhttp h2Params.PingTimeout: out of range (0..3600s in ns)"
                    ));
                }
                if n != 0.0 {
                    p.ping_timeout_secs = Some(n / 1e9);
                }
            }
            "StrictMaxConcurrentRequests" | "PermitProhibitedCipherSuites" => {
                if val.as_bool().is_none() {
                    return Err(anyhow!("xhttp h2Params.{k}: must be a boolean"));
                }
                if val.as_bool() == Some(true) {
                    return Err(anyhow!(
                        "xhttp h2Params.{k}: unsupported in this kernel (explicit, not ignored)"
                    ));
                }
            }
            "WriteByteTimeout" => {
                if num(val)? != 0.0 {
                    return Err(anyhow!(
                        "xhttp h2Params.WriteByteTimeout: unsupported in this kernel (explicit, not ignored)"
                    ));
                }
            }
            other => {
                return Err(anyhow!("xhttp h2Params: unknown field {other:?}"));
            }
        }
    }
    Ok(Some(p))
}

/// Parse + validate an xhttp transport object (Xray `SplitHTTPConfig`
/// semantics). `cfg` is the sing-box `transport` value.
pub fn parse_config(cfg: &Value) -> Result<XhttpConfig> {
    parse_config_inner(cfg, false)
}

fn parse_config_inner(cfg: &Value, is_download: bool) -> Result<XhttpConfig> {
    let outer = cfg
        .as_object()
        .ok_or_else(|| anyhow!("xhttp transport: must be an object"))?;
    check_unknown(outer, "transport")?;
    if is_download {
        for k in ["_tls_cfg", "_sni"] {
            if outer.contains_key(k) {
                return Err(anyhow!(
                    "xhttp downloadSettings.transport: unknown field {k:?}"
                ));
            }
        }
    }
    if let Some(ty) = opt_string(outer, "type")? {
        let lower = ty.to_ascii_lowercase();
        if !lower.is_empty() && lower != "xhttp" && lower != "splithttp" {
            return Err(anyhow!("xhttp transport: unexpected type {ty:?}"));
        }
    }
    let _ = opt_string(outer, "_sni")?;
    if let Some(t) = outer.get("_tls_cfg").filter(|x| !x.is_null()) {
        crate::tls_util::validate_tls_fields(t)?;
    }
    // extra: when present, only host/path/mode come from outer.
    let inner_owned: serde_json::Map<String, Value>;
    let obj: &serde_json::Map<String, Value> = match outer.get("extra") {
        Some(extra) if !extra.is_null() => {
            let extra_obj = extra
                .as_object()
                .ok_or_else(|| anyhow!("xhttp extra: must be an object"))?;
            check_unknown(extra_obj, "extra")?;
            for k in extra_obj.keys() {
                if matches!(
                    k.as_str(),
                    "type" | "host" | "path" | "mode" | "extra" | "_tls_cfg" | "_sni"
                ) {
                    return Err(anyhow!(
                        "xhttp extra: {k} belongs in the outer object, not extra"
                    ));
                }
            }
            // Xray ignores outer fields other than host/path/mode
            // when extra is present; we reject them explicitly so
            // parameters are never silently swallowed.
            for k in outer.keys() {
                if !matches!(
                    k.as_str(),
                    "type" | "host" | "path" | "mode" | "extra" | "_tls_cfg" | "_sni"
                ) {
                    return Err(anyhow!(
                        "xhttp: outer field {k:?} would be ignored because extra is present; move it into extra"
                    ));
                }
            }
            inner_owned = extra_obj.clone();
            &inner_owned
        }
        _ => outer,
    };
    let host = opt_string(outer, "host")?.unwrap_or_default();
    let path = opt_string(outer, "path")?.unwrap_or_default();
    let mode_str = opt_string(outer, "mode")?.unwrap_or_default();
    let mode = match mode_str.as_str() {
        "" | "auto" => Mode::Auto,
        "packet-up" => Mode::PacketUp,
        "stream-up" => Mode::StreamUp,
        "stream-one" => Mode::StreamOne,
        other => return Err(anyhow!("xhttp: unsupported mode: {other}")),
    };
    if is_download && mode != Mode::Auto {
        return Err(anyhow!(
            "xhttp downloadSettings: transport mode {mode_str:?} is not applicable to the download GET leg (omit mode or set \"auto\")"
        ));
    }
    let mut headers = Vec::new();
    if let Some(h) = get_field(obj, "headers")? {
        if !h.is_null() {
            let hobj = h
                .as_object()
                .ok_or_else(|| anyhow!("xhttp headers: must be an object"))?;
            for (k, v) in hobj {
                if k.eq_ignore_ascii_case("host") {
                    return Err(anyhow!("xhttp headers: can't contain \"host\""));
                }
                match v {
                    Value::String(x) => headers.push((k.clone(), x.clone())),
                    Value::Array(a) => {
                        for x in a {
                            let x = x.as_str().ok_or_else(|| {
                                anyhow!("xhttp headers.{k}: values must be strings")
                            })?;
                            headers.push((k.clone(), x.to_string()));
                        }
                    }
                    _ => return Err(anyhow!("xhttp headers.{k}: must be a string")),
                }
            }
        }
    }
    let x_padding_bytes = opt_range(obj, "xPaddingBytes")?;
    if get_field(obj, "xPaddingBytes")?.is_some_and(|v| !v.is_null())
        && (x_padding_bytes.from <= 0 || x_padding_bytes.to <= 0)
    {
        return Err(anyhow!("xhttp xPaddingBytes cannot be disabled"));
    }
    if x_padding_bytes.to < x_padding_bytes.from {
        return Err(anyhow!("xhttp xPaddingBytes: invalid range"));
    }
    let x_padding_placement =
        opt_string(obj, "xPaddingPlacement")?.unwrap_or_else(|| "queryInHeader".into());
    match x_padding_placement.as_str() {
        "cookie" | "header" | "query" | "queryInHeader" => {}
        other => return Err(anyhow!("xhttp: unsupported padding placement: {other}")),
    }
    let x_padding_method = opt_string(obj, "xPaddingMethod")?.unwrap_or_else(|| "repeat-x".into());
    match x_padding_method.as_str() {
        "repeat-x" | "tokenish" => {}
        other => return Err(anyhow!("xhttp: unsupported padding method: {other}")),
    }
    let uplink_data_placement =
        opt_string(obj, "uplinkDataPlacement")?.unwrap_or_else(|| "auto".into());
    match uplink_data_placement.as_str() {
        "auto" | "body" => {}
        "cookie" | "header" => {
            if mode != Mode::PacketUp {
                return Err(anyhow!(
                    "xhttp uplinkDataPlacement can be {uplink_data_placement} only in packet-up mode"
                ));
            }
        }
        other => return Err(anyhow!("xhttp: unsupported uplink data placement: {other}")),
    }
    let uplink_http_method = opt_string(obj, "uplinkHTTPMethod")?
        .unwrap_or_else(|| "POST".into())
        .to_uppercase();
    if uplink_http_method.is_empty()
        || !uplink_http_method
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(anyhow!("xhttp uplinkHTTPMethod: invalid method"));
    }
    if uplink_http_method == "GET" && mode != Mode::PacketUp {
        return Err(anyhow!(
            "xhttp uplinkHTTPMethod can be GET only in packet-up mode"
        ));
    }
    let session_id_placement =
        opt_string(obj, "sessionIDPlacement")?.unwrap_or_else(|| "path".into());
    match session_id_placement.as_str() {
        "path" | "cookie" | "header" | "query" => {}
        other => return Err(anyhow!("xhttp: unsupported session placement: {other}")),
    }
    let seq_placement = opt_string(obj, "seqPlacement")?.unwrap_or_else(|| "path".into());
    match seq_placement.as_str() {
        "path" | "cookie" | "header" | "query" => {}
        other => return Err(anyhow!("xhttp: unsupported seq placement: {other}")),
    }
    let mut session_id_table = opt_string(obj, "sessionIDTable")?.unwrap_or_default();
    if let Some(pre) = predefined_table(&session_id_table) {
        session_id_table = pre.to_string();
    }
    let session_id_length = opt_range(obj, "sessionIDLength")?;
    if !session_id_table.is_empty() {
        if session_id_length.from <= 0 {
            return Err(anyhow!("xhttp sessionIDLength.from must be greater than 0"));
        }
        if session_id_length.to < session_id_length.from {
            return Err(anyhow!("xhttp sessionIDLength: invalid range"));
        }
        if session_id_table.bytes().any(|b| b >= 0x80) {
            return Err(anyhow!(
                "xhttp sessionIDTable must contain only ASCII characters"
            ));
        }
        if session_id_length.to > 1024 {
            return Err(anyhow!("xhttp sessionIDLength: too large (max 1024)"));
        }
        // room >= 2^31 possibilities (Xray: 2<<30); the largest
        // length dominates the sum, so checking it alone is enough
        // up to a factor of the range width.
        let room: f64 =
            (session_id_table.len() as f64).powi(session_id_length.to.min(i32::MAX as i64) as i32);
        if room < (2u64 << 30) as f64 {
            return Err(anyhow!(
                "xhttp sessionIDTable or sessionIDLength is too small"
            ));
        }
    }
    let server_max_header_bytes = opt_i64(obj, "serverMaxHeaderBytes")?;
    if !(0..=1024 * 1024).contains(&server_max_header_bytes) {
        return Err(anyhow!(
            "xhttp serverMaxHeaderBytes: out of range 0..=1048576"
        ));
    }
    let sc_max_each_post_bytes = opt_range(obj, "scMaxEachPostBytes")?;
    if sc_max_each_post_bytes.from < 0
        || sc_max_each_post_bytes.to < 0
        || (sc_max_each_post_bytes.to > 0 && sc_max_each_post_bytes.from <= 0)
        || sc_max_each_post_bytes.to < sc_max_each_post_bytes.from
    {
        return Err(anyhow!("xhttp scMaxEachPostBytes must be greater than 0"));
    }
    let sc_min_posts_interval_ms = opt_range(obj, "scMinPostsIntervalMs")?;
    if sc_min_posts_interval_ms.from < 0
        || sc_min_posts_interval_ms.to < sc_min_posts_interval_ms.from
    {
        return Err(anyhow!("xhttp scMinPostsIntervalMs: invalid range"));
    }
    let sc_stream_up_server_secs = opt_range(obj, "scStreamUpServerSecs")?;
    if sc_stream_up_server_secs.from < 0
        || sc_stream_up_server_secs.to < sc_stream_up_server_secs.from
    {
        return Err(anyhow!("xhttp scStreamUpServerSecs: invalid range"));
    }
    let sc_max_buffered_posts = opt_i64(obj, "scMaxBufferedPosts")?;
    if sc_max_buffered_posts < 0 {
        return Err(anyhow!("xhttp scMaxBufferedPosts: must be >= 0"));
    }
    let uplink_chunk_size = opt_range(obj, "uplinkChunkSize")?;
    if uplink_chunk_size.from < 0 || uplink_chunk_size.to < uplink_chunk_size.from {
        return Err(anyhow!("xhttp uplinkChunkSize: invalid range"));
    }
    let session_id_key =
        opt_string(obj, "sessionIDKey")?.unwrap_or_else(|| match session_id_placement.as_str() {
            "header" => "X-Session".into(),
            "cookie" | "query" => "x_session".into(),
            _ => String::new(),
        });
    let seq_key = opt_string(obj, "seqKey")?.unwrap_or_else(|| match seq_placement.as_str() {
        "header" => "X-Seq".into(),
        "cookie" | "query" => "x_seq".into(),
        _ => String::new(),
    });
    let uplink_data_key =
        opt_string(obj, "uplinkDataKey")?.unwrap_or_else(|| match uplink_data_placement.as_str() {
            "cookie" => "x_data".into(),
            "auto" | "header" => "X-Data".into(),
            _ => String::new(),
        });
    if x_padding_bytes.to > 1_000_000 {
        return Err(anyhow!("xhttp xPaddingBytes: too large (max 1000000)"));
    }
    if sc_max_each_post_bytes.to > 64 * 1024 * 1024 {
        return Err(anyhow!("xhttp scMaxEachPostBytes: too large (max 64MiB)"));
    }
    if sc_min_posts_interval_ms.to > 60_000 {
        return Err(anyhow!("xhttp scMinPostsIntervalMs: too large (max 60000)"));
    }
    if sc_stream_up_server_secs.to > 86_400 {
        return Err(anyhow!("xhttp scStreamUpServerSecs: too large (max 86400)"));
    }
    if uplink_chunk_size.to > 1_000_000 {
        return Err(anyhow!("xhttp uplinkChunkSize: too large (max 1000000)"));
    }
    if sc_max_buffered_posts > 100_000 {
        return Err(anyhow!("xhttp scMaxBufferedPosts: too large (max 100000)"));
    }
    let xmux = parse_xmux(get_field(obj, "xmux")?)?;
    let h2_params = parse_h2_params(get_field(obj, "h2Params")?)?;
    let download_settings = match get_field(obj, "downloadSettings")? {
        None | Some(Value::Null) => None,
        Some(_) if is_download => {
            return Err(anyhow!(
                "xhttp downloadSettings: nested downloadSettings unsupported"
            ));
        }
        Some(v) => Some(parse_download_settings(v)?),
    };
    if download_settings.is_some() && mode == Mode::StreamOne {
        return Err(anyhow!(
            "xhttp: can not use \"downloadSettings\" in \"stream-one\" mode"
        ));
    }
    Ok(XhttpConfig {
        host,
        path,
        mode,
        headers,
        x_padding_bytes,
        x_padding_obfs_mode: opt_bool(obj, "xPaddingObfsMode")?,
        x_padding_key: opt_string(obj, "xPaddingKey")?
            .filter(|x| !x.is_empty())
            .unwrap_or_else(|| "x_padding".into()),
        x_padding_header: opt_string(obj, "xPaddingHeader")?
            .filter(|x| !x.is_empty())
            .unwrap_or_else(|| "X-Padding".into()),
        x_padding_placement,
        x_padding_method,
        uplink_http_method,
        session_id_placement,
        session_id_key,
        session_id_table,
        session_id_length,
        seq_placement,
        seq_key,
        uplink_data_placement,
        uplink_data_key,
        uplink_chunk_size,
        no_grpc_header: opt_bool(obj, "noGRPCHeader")?,
        no_sse_header: opt_bool(obj, "noSSEHeader")?,
        sc_max_each_post_bytes,
        sc_min_posts_interval_ms,
        sc_max_buffered_posts,
        sc_stream_up_server_secs,
        server_max_header_bytes,
        xmux,
        download_settings,
        h2_params,
    })
}

fn predefined_table(name: &str) -> Option<&'static str> {
    Some(match name {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        _ => return None,
    })
}

impl XhttpConfig {
    pub fn normalized_path(&self) -> String {
        let path = self.path.split('?').next().unwrap_or("");
        let mut path = if path.is_empty() || !path.starts_with('/') {
            format!("/{path}")
        } else {
            path.to_string()
        };
        if (self.session_id_placement == "path" || self.seq_placement == "path")
            && !path.ends_with('/')
        {
            path.push('/');
        }
        path
    }
    pub fn normalized_query(&self) -> String {
        self.path
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default()
    }
    pub fn padding_range(&self) -> Range {
        if self.x_padding_bytes.to == 0 {
            Range {
                from: 100,
                to: 1000,
            }
        } else {
            self.x_padding_bytes
        }
    }
    pub fn sc_max_each_post(&self) -> Range {
        if self.sc_max_each_post_bytes.to == 0 {
            Range::fixed(1_000_000)
        } else {
            self.sc_max_each_post_bytes
        }
    }
    pub fn sc_min_posts_interval(&self) -> Range {
        if self.sc_min_posts_interval_ms.to == 0 {
            Range::fixed(30)
        } else {
            self.sc_min_posts_interval_ms
        }
    }
    pub fn sc_max_buffered(&self) -> usize {
        if self.sc_max_buffered_posts == 0 {
            30
        } else {
            self.sc_max_buffered_posts as usize
        }
    }
    pub fn sc_stream_up_secs(&self) -> Range {
        if self.sc_stream_up_server_secs.to == 0 {
            Range { from: 20, to: 80 }
        } else {
            self.sc_stream_up_server_secs
        }
    }
    pub fn uplink_chunk(&self) -> Range {
        if self.uplink_chunk_size.to == 0 {
            match self.uplink_data_placement.as_str() {
                "cookie" => Range {
                    from: 2048,
                    to: 3072,
                },
                "header" => Range {
                    from: 3000,
                    to: 4000,
                },
                _ => self.sc_max_each_post(),
            }
        } else if self.uplink_chunk_size.from < 64 {
            Range {
                from: 64,
                to: self.uplink_chunk_size.to.max(64),
            }
        } else {
            self.uplink_chunk_size
        }
    }
    pub fn server_max_header(&self) -> usize {
        if self.server_max_header_bytes <= 0 {
            8192
        } else {
            self.server_max_header_bytes as usize
        }
    }
    pub fn generate_session_id(&self) -> String {
        let len = self.session_id_length.rand();
        if !self.session_id_table.is_empty() && len > 0 {
            let table = self.session_id_table.as_bytes();
            (0..len)
                .map(|_| table[rand::random::<usize>() % table.len()] as char)
                .collect()
        } else {
            uuid::Uuid::new_v4().to_string()
        }
    }
    /// Resolve `auto` mode for a client dial.
    pub fn client_mode(&self, reality: bool) -> Mode {
        match self.mode {
            Mode::Auto => {
                if reality {
                    if self.download_settings.is_some() {
                        Mode::StreamUp
                    } else {
                        Mode::StreamOne
                    }
                } else {
                    Mode::PacketUp
                }
            }
            m => m,
        }
    }
}

/// downloadSettings: sing-box form or Xray StreamConfig subset.
fn parse_download_settings(v: &Value) -> Result<DownloadSettings> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("xhttp downloadSettings: must be an object"))?;
    if obj.contains_key("server") || obj.contains_key("server_port") {
        for k in obj.keys() {
            if !["server", "server_port", "tls", "transport"].contains(&k.as_str()) {
                return Err(anyhow!("xhttp downloadSettings: unknown field {k:?}"));
            }
        }
        let tls = obj.get("tls").cloned().unwrap_or(Value::Null);
        if !tls.is_null() {
            crate::tls_util::validate_tls_fields(&tls)?;
            if crate::reality::reality_enabled_strict(&tls)? {
                crate::reality::parse_client_cfg(&tls)?;
            }
        }
        let _ = decide_version(&tls)?;
        let _ = u_strict_range(v, "server_port", "xhttp downloadSettings", 1, 65535)?;
        let server = crate::core::server_addr(v)?;
        if server.port() == 0 {
            return Err(anyhow!(
                "xhttp downloadSettings server_port must be in 1..=65535, got 0"
            ));
        }
        let transport = obj
            .get("transport")
            .cloned()
            .ok_or_else(|| anyhow!("xhttp downloadSettings.transport: missing"))?;
        // Validate nested transport now, not at dial time (also rejects
        // internal fields, nested downloadSettings, and non-auto mode).
        let _ = parse_config_inner(&transport, true)?;
        return Ok(DownloadSettings {
            server,
            tls,
            transport,
        });
    }
    // Xray StreamConfig subset.
    for (k, val) in obj {
        match k.as_str() {
            "address" | "port" | "method" | "network" | "security" | "tlsSettings"
            | "realitySettings" | "xhttpSettings" | "splithttpSettings" => {}
            // Transport-agnostic unwired StreamConfig sub-objects:
            // null and empty {} are Go zero-value no-ops; any populated
            // object or wrong type fails loudly.
            "sockopt" | "finalmask" => match val {
                Value::Null => {}
                Value::Object(m) if m.is_empty() => {}
                Value::Object(_) => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.{k}: unsupported in this kernel"
                    ));
                }
                _ => {
                    return Err(anyhow!("xhttp downloadSettings.{k}: must be an object"));
                }
            },
            // Other-transport settings on StreamConfig: null is a Go
            // serialized nil pointer no-op; any non-null value (including {})
            // fails loudly because only xhttp/splithttp download is supported.
            "rawSettings"
            | "tcpSettings"
            | "kcpSettings"
            | "wsSettings"
            | "httpupgradeSettings"
            | "grpcSettings"
            | "hysteriaSettings"
            | "httpSettings"
            | "quicSettings"
            | "dsSettings"
            | "xtlsSettings" => {
                if !val.is_null() {
                    return Err(anyhow!(
                        "xhttp downloadSettings.{k}: unsupported in this kernel (only xhttpSettings/splithttpSettings is supported)"
                    ));
                }
            }
            _ => {
                return Err(anyhow!(
                    "xhttp downloadSettings: unsupported Xray stream field {k:?}"
                ));
            }
        }
    }
    let address = s_strict(v, "address", "xhttp downloadSettings")?
        .filter(|x| !x.is_empty())
        .ok_or_else(|| anyhow!("xhttp downloadSettings.address: missing"))?;
    if !crate::core::is_valid_bare_host(address) {
        return Err(anyhow!(
            "xhttp downloadSettings.address '{address}' is not a valid host"
        ));
    }
    let port = u_strict_range(v, "port", "xhttp downloadSettings", 1, 65535)?
        .ok_or_else(|| anyhow!("xhttp downloadSettings.port: missing"))? as u16;
    let method_opt = s_strict(v, "method", "xhttp downloadSettings")?;
    let network_opt = s_strict(v, "network", "xhttp downloadSettings")?;
    if method_opt.is_some() && network_opt.is_some() {
        return Err(anyhow!(
            "xhttp downloadSettings: both method and network set; pick one"
        ));
    }
    let method = match method_opt.or(network_opt) {
        Some(m) if !m.is_empty() => m,
        _ => {
            return Err(anyhow!(
                "xhttp downloadSettings: network/method is required in Xray form and must be \"xhttp\" or \"splithttp\" (omitting it defaults to tcp in Xray, which is unsupported)"
            ));
        }
    };
    let method_lower = method.to_ascii_lowercase();
    if method_lower != "xhttp" && method_lower != "splithttp" {
        return Err(anyhow!(
            "xhttp downloadSettings: network/method must be \"xhttp\" or \"splithttp\", got {method:?}"
        ));
    }
    let security = s_strict(v, "security", "xhttp downloadSettings")?.unwrap_or("none");
    let has_tls_settings = obj.get("tlsSettings").is_some_and(|x| !x.is_null());
    let has_reality_settings = obj.get("realitySettings").is_some_and(|x| !x.is_null());
    if security == "tls" && has_reality_settings {
        return Err(anyhow!(
            "xhttp downloadSettings: realitySettings present but security is tls"
        ));
    }
    if security == "reality" && has_tls_settings {
        return Err(anyhow!(
            "xhttp downloadSettings: tlsSettings present but security is reality"
        ));
    }
    if matches!(security, "none" | "") && (has_tls_settings || has_reality_settings) {
        return Err(anyhow!(
            "xhttp downloadSettings: tlsSettings/realitySettings present but security is none"
        ));
    }
    let tls = match security {
        "none" | "" => Value::Null,
        "tls" => {
            let t = obj.get("tlsSettings").cloned().unwrap_or(Value::Null);
            xray_tls_to_singbox(&t)?
        }
        "reality" => {
            let r = obj
                .get("realitySettings")
                .filter(|x| !x.is_null())
                .ok_or_else(|| anyhow!("xhttp downloadSettings.realitySettings: missing"))?;
            xray_reality_to_singbox(r)?
        }
        other => {
            return Err(anyhow!(
                "xhttp downloadSettings.security: unsupported {other:?}"
            ))
        }
    };
    let _ = decide_version(&tls)?;
    let has_xhttp = obj.get("xhttpSettings").is_some_and(|x| !x.is_null());
    let has_splithttp = obj.get("splithttpSettings").is_some_and(|x| !x.is_null());
    if has_xhttp && has_splithttp {
        return Err(anyhow!(
            "xhttp downloadSettings: both xhttpSettings and splithttpSettings set; pick one"
        ));
    }
    let xh = obj
        .get("xhttpSettings")
        .filter(|x| !x.is_null())
        .or_else(|| obj.get("splithttpSettings").filter(|x| !x.is_null()))
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let mut transport = xh;
    if let Some(o) = transport.as_object_mut() {
        if !o.contains_key("type") {
            o.insert("type".into(), Value::String("xhttp".into()));
        }
    }
    let _ = parse_config_inner(&transport, true)?;
    let server = match address.parse::<std::net::IpAddr>() {
        Ok(ip) => Addr::Socket(std::net::SocketAddr::new(ip, port)),
        Err(_) => Addr::Domain(address.to_string(), port),
    };
    Ok(DownloadSettings {
        server,
        tls,
        transport,
    })
}

fn map_xray_tls_certificates(v: &Value, out: &mut Value) -> Result<()> {
    if v.is_null() {
        return Ok(());
    }
    let arr = v.as_array().ok_or_else(|| {
        anyhow!("xhttp downloadSettings.tlsSettings.certificates: must be an array")
    })?;
    if arr.is_empty() {
        return Ok(());
    }
    let mut inline_pems: Vec<String> = Vec::new();
    let mut cert_files: Vec<String> = Vec::new();
    for (idx, item) in arr.iter().enumerate() {
        let ctx = format!("xhttp downloadSettings.tlsSettings.certificates[{idx}]");
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("{ctx}: must be an object"))?;
        let mut usage: Option<&str> = None;
        let mut inline_pem: Option<String> = None;
        let mut cert_file: Option<String> = None;
        for (k, val) in obj {
            match k.as_str() {
                "usage" => match val {
                    Value::Null => {}
                    Value::String(s) => usage = Some(s.as_str()),
                    other => return Err(anyhow!("{ctx}.usage: must be a string, got {other}")),
                },
                "certificate" => match val {
                    Value::Null => {}
                    Value::String(s) => {
                        if !s.is_empty() {
                            inline_pem = Some(s.clone());
                        }
                    }
                    Value::Array(lines) => {
                        let mut parts = Vec::with_capacity(lines.len());
                        for line in lines {
                            let s = line.as_str().ok_or_else(|| {
                                anyhow!("{ctx}.certificate: entries must be strings, got {line}")
                            })?;
                            parts.push(s);
                        }
                        let joined = parts.join("\n");
                        if !joined.is_empty() {
                            inline_pem = Some(joined);
                        }
                    }
                    other => {
                        return Err(anyhow!(
                            "{ctx}.certificate: must be a string or array of strings, got {other}"
                        ));
                    }
                },
                "certificateFile" => match val {
                    Value::Null => {}
                    Value::String(s) => {
                        if !s.is_empty() {
                            cert_file = Some(s.clone());
                        }
                    }
                    other => {
                        return Err(anyhow!(
                            "{ctx}.certificateFile: must be a string, got {other}"
                        ));
                    }
                },
                "key" => match val {
                    Value::Null => {}
                    Value::String(s) if s.is_empty() => {}
                    Value::Array(a) if a.is_empty() => {}
                    Value::String(_) | Value::Array(_) => {
                        return Err(anyhow!(
                            "{ctx}.key: client certificates/keys are unsupported in this kernel (only usage \"verify\" CA certificates are supported)"
                        ));
                    }
                    other => {
                        return Err(anyhow!(
                            "{ctx}.key: must be a string or array of strings, got {other}"
                        ));
                    }
                },
                "keyFile" => match val {
                    Value::Null => {}
                    Value::String(s) if s.is_empty() => {}
                    Value::String(_) => {
                        return Err(anyhow!(
                            "{ctx}.keyFile: client certificates/keys are unsupported in this kernel (only usage \"verify\" CA certificates are supported)"
                        ));
                    }
                    other => {
                        return Err(anyhow!("{ctx}.keyFile: must be a string, got {other}"));
                    }
                },
                "oneTimeLoading" | "buildChain" => match val {
                    Value::Null | Value::Bool(false) => {}
                    Value::Bool(true) => {
                        return Err(anyhow!("{ctx}.{k}: unsupported in this kernel"));
                    }
                    other => {
                        return Err(anyhow!("{ctx}.{k}: must be a boolean, got {other}"));
                    }
                },
                "ocspStapling" => match val {
                    Value::Null => {}
                    Value::Number(n) if n.as_u64() == Some(0) => {}
                    Value::Number(n) if n.as_u64().is_some() => {
                        return Err(anyhow!("{ctx}.ocspStapling: unsupported in this kernel"));
                    }
                    other => {
                        return Err(anyhow!(
                            "{ctx}.ocspStapling: must be a non-negative integer, got {other}"
                        ));
                    }
                },
                other => {
                    return Err(anyhow!("{ctx}: unsupported field {other:?}"));
                }
            }
        }
        // In Xray, omitted usage defaults to "encipherment" (server / mTLS
        // client cert), not CA verification; require explicit "verify".
        if !usage.is_some_and(|u| u.eq_ignore_ascii_case("verify")) {
            return Err(anyhow!(
                "{ctx}.usage: only \"verify\" (custom CA) is supported for client downloadSettings, got {:?}",
                usage.unwrap_or("encipherment")
            ));
        }
        match (inline_pem, cert_file) {
            (Some(_), Some(_)) => {
                return Err(anyhow!(
                    "{ctx}: both certificate and certificateFile set; pick one"
                ));
            }
            (Some(pem), None) => inline_pems.push(pem),
            (None, Some(path)) => cert_files.push(path),
            (None, None) => {
                return Err(anyhow!("{ctx}: missing certificate or certificateFile"));
            }
        }
    }
    if cert_files.len() > 1 || (!cert_files.is_empty() && !inline_pems.is_empty()) {
        return Err(anyhow!(
            "xhttp downloadSettings.tlsSettings.certificates: at most one certificateFile is supported and cannot be combined with inline certificate"
        ));
    }
    if let Some(path) = cert_files.into_iter().next() {
        out["certificate_path"] = Value::String(path);
    } else if !inline_pems.is_empty() {
        out["certificate"] = Value::String(inline_pems.join("\n"));
    }
    Ok(())
}

fn xray_tls_to_singbox(t: &Value) -> Result<Value> {
    let mut out = serde_json::json!({"enabled": true});
    if t.is_null() {
        return Ok(out);
    }
    let obj = t
        .as_object()
        .ok_or_else(|| anyhow!("xhttp downloadSettings.tlsSettings: must be an object"))?;
    for (k, v) in obj {
        match k.as_str() {
            "serverName" => out["server_name"] = v.clone(),
            "allowInsecure" => out["insecure"] = v.clone(),
            "alpn" => out["alpn"] = v.clone(),
            "fingerprint" => match v {
                Value::Null => {}
                Value::String(x) if x.is_empty() => {}
                Value::String(_) => {
                    out["utls"] = serde_json::json!({"enabled": true, "fingerprint": v});
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.fingerprint: must be a string, got {other}"
                    ));
                }
            },
            "certificates" => map_xray_tls_certificates(v, &mut out)?,
            // Known unwired Xray TLSConfig fields: typed zero values are
            // accepted as no-ops; any non-zero or wrong-typed value fails loudly.
            "rejectUnknownSni" | "disableSystemRoot" | "enableSessionResumption" => match v {
                Value::Null | Value::Bool(false) => {}
                Value::Bool(true) => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.{k}: unsupported in this kernel"
                    ));
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.{k}: must be a boolean, got {other}"
                    ));
                }
            },
            "minVersion"
            | "maxVersion"
            | "cipherSuites"
            | "pinnedPeerCertSha256"
            | "pinnedPeerCertificateChainSha256"
            | "pinnedPeerCertificatePublicKeySha256"
            | "pinnedPeerCertChainSha256"
            | "verifyPeerCertByName"
            | "echConfigList"
            | "echServerKeys"
            | "echForceQuery"
            | "masterKeyLog" => match v {
                Value::Null => {}
                Value::String(x) if x.is_empty() => {}
                Value::String(_) => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.{k}: unsupported in this kernel"
                    ));
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.{k}: must be a string, got {other}"
                    ));
                }
            },
            "verifyPeerCertInNames" | "curvePreferences" => match v {
                Value::Null => {}
                Value::Array(a) => {
                    for item in a {
                        if !item.is_string() {
                            return Err(anyhow!(
                                "xhttp downloadSettings.tlsSettings.{k}: entries must be strings, got {item}"
                            ));
                        }
                    }
                    if !a.is_empty() {
                        return Err(anyhow!(
                            "xhttp downloadSettings.tlsSettings.{k}: unsupported in this kernel"
                        ));
                    }
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.{k}: must be an array of strings, got {other}"
                    ));
                }
            },
            "echSockopt" => match v {
                Value::Null => {}
                Value::Object(m) if m.is_empty() => {}
                Value::Object(_) => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.echSockopt: unsupported in this kernel"
                    ));
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.tlsSettings.echSockopt: must be an object, got {other}"
                    ));
                }
            },
            other => {
                return Err(anyhow!(
                    "xhttp downloadSettings.tlsSettings: unsupported field {other:?}"
                ))
            }
        }
    }
    crate::tls_util::validate_tls_fields(&out)?;
    Ok(out)
}

fn xray_reality_to_singbox(r: &Value) -> Result<Value> {
    let obj = r
        .as_object()
        .ok_or_else(|| anyhow!("xhttp downloadSettings.realitySettings: must be an object"))?;
    let mut reality = serde_json::json!({"enabled": true});
    let mut out = serde_json::json!({"enabled": true});
    for (k, v) in obj {
        match k.as_str() {
            "publicKey" => {
                if !v.is_null() && !v.is_string() {
                    return Err(anyhow!(
                        "xhttp downloadSettings.realitySettings.publicKey: must be a string, got {v}"
                    ));
                }
                reality["public_key"] = v.clone();
            }
            "shortId" => {
                if !v.is_null() && !v.is_string() {
                    return Err(anyhow!(
                        "xhttp downloadSettings.realitySettings.shortId: must be a string, got {v}"
                    ));
                }
                reality["short_id"] = v.clone();
            }
            "serverName" => out["server_name"] = v.clone(),
            "fingerprint" => match v {
                Value::Null => {}
                Value::String(x) if x.is_empty() => {}
                Value::String(_) => {
                    out["utls"] = serde_json::json!({"enabled": true, "fingerprint": v});
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.realitySettings.fingerprint: must be a string, got {other}"
                    ));
                }
            },
            "show" => match v {
                Value::Null | Value::Bool(false) => {}
                Value::Bool(true) => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.realitySettings.show: unsupported in this kernel"
                    ));
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.realitySettings.show: must be a boolean, got {other}"
                    ));
                }
            },
            "spiderX" | "mldsa65Verify" => match v {
                Value::Null => {}
                Value::String(x) if x.is_empty() => {}
                Value::String(_) => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.realitySettings.{k}: unsupported in this kernel"
                    ));
                }
                other => {
                    return Err(anyhow!(
                        "xhttp downloadSettings.realitySettings.{k}: must be a string, got {other}"
                    ));
                }
            },
            other => {
                return Err(anyhow!(
                    "xhttp downloadSettings.realitySettings: unsupported field {other:?}"
                ))
            }
        }
    }
    out["reality"] = reality;
    crate::tls_util::validate_tls_fields(&out)?;
    crate::reality::parse_client_cfg(&out)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Padding (Xray xpadding.go semantics)
// ---------------------------------------------------------------------------

/// HPACK Huffman code lengths, RFC 7541 Appendix B (also QPACK).
const HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

pub fn huffman_encode_length(s: &str) -> usize {
    let bits: usize = s
        .bytes()
        .map(|b| HUFFMAN_LENGTHS[b as usize] as usize)
        .sum();
    bits.div_ceil(8)
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn generate_padding(method: &str, length: i64) -> String {
    if length <= 0 {
        return String::new();
    }
    let length = length as usize;
    if method != "tokenish" {
        return "X".repeat(length);
    }
    // Tokenish: random base62 whose Huffman-encoded length is the
    // target (Xray GenerateTokenishPaddingBase62).
    let n = ((length as f64) / 0.8).ceil() as usize;
    let mut s: String = (0..n.max(1))
        .map(|_| BASE62[rand::random::<usize>() % BASE62.len()] as char)
        .collect();
    let mut adjust = 'X';
    for _ in 0..150 {
        let cur = huffman_encode_length(&s) as i64;
        let diff = cur - length as i64;
        if diff.abs() <= 2 {
            return s;
        }
        if diff < 0 {
            s.push(adjust);
            adjust = if adjust == 'X' { 'Z' } else { 'X' };
        } else {
            if s.len() <= 1 {
                return s;
            }
            s.pop();
        }
    }
    s
}

fn padding_valid(cfg: &XhttpConfig, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let r = cfg.padding_range();
    if cfg.x_padding_method == "tokenish" {
        let n = huffman_encode_length(value) as i64;
        n >= (r.from - 2).max(0) && n <= r.to + 2
    } else {
        let n = value.len() as i64;
        n >= r.from && n <= r.to
    }
}

/// Query-string helpers (no percent-decoding beyond `+`/hex basics
/// needed for session/seq/padding values, which are token-safe).
fn query_get(query: &str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        } else if kv == key {
            return Some(String::new());
        }
    }
    None
}

fn query_set(query: &str, key: &str, value: &str) -> String {
    let mut parts: Vec<String> = query
        .split('&')
        .filter(|kv| !kv.is_empty() && kv.split('=').next() != Some(key))
        .map(|s| s.to_string())
        .collect();
    parts.push(format!("{key}={value}"));
    parts.join("&")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn cookie_get(headers: &[(String, String)], name: &str) -> Option<String> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for part in v.split(';') {
                if let Some((n, val)) = part.trim().split_once('=') {
                    if n.trim() == name {
                        return Some(val.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn header_set(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value));
}

/// Extract request padding per Xray `ExtractXPaddingFromRequest`.
/// Returns (value, obfs_accepted_marker).
fn extract_padding(cfg: &XhttpConfig, req: &HttpRequest) -> String {
    let query = req.path.split_once('?').map(|(_, q)| q).unwrap_or("");
    if !cfg.x_padding_obfs_mode {
        if let Some(referer) = header_get(&req.headers, "referer") {
            if let Some((_, q)) = referer.split_once('?') {
                return query_get(q, "x_padding").unwrap_or_default();
            }
            return String::new();
        }
        return query_get(query, "x_padding").unwrap_or_default();
    }
    if let Some(v) = cookie_get(&req.headers, &cfg.x_padding_key) {
        if !v.is_empty() {
            return v;
        }
    }
    if let Some(v) = header_get(&req.headers, &cfg.x_padding_header) {
        if cfg.x_padding_placement == "header" {
            return v.to_string();
        }
        if let Some((_, q)) = v.split_once('?') {
            return query_get(q, &cfg.x_padding_key).unwrap_or_default();
        }
        // Xray: header present but unparseable as URL falls through;
        // a bare value has no query, treat as no padding there.
    }
    query_get(query, &cfg.x_padding_key).unwrap_or_default()
}

/// Apply padding to request headers/path (client) — mutates req.
fn apply_padding_request(cfg: &XhttpConfig, req: &mut HttpRequest, scheme: &str) {
    let length = cfg.padding_range().rand();
    let value = generate_padding(&cfg.x_padding_method, length);
    if !cfg.x_padding_obfs_mode {
        // queryInHeader via Referer, key x_padding. RawURL is the
        // full request URL; query is replaced, not merged (Xray).
        let referer = format!(
            "{scheme}://{}{}?x_padding={}",
            req.authority,
            req.path.split('?').next().unwrap_or("/"),
            value
        );
        header_set(&mut req.headers, "referer", referer);
        return;
    }
    match cfg.x_padding_placement.as_str() {
        "header" => header_set(&mut req.headers, &cfg.x_padding_header.clone(), value),
        "queryInHeader" => {
            let referer = format!(
                "{scheme}://{}{}?{}={}",
                req.authority,
                req.path.split('?').next().unwrap_or("/"),
                cfg.x_padding_key,
                value
            );
            header_set(&mut req.headers, &cfg.x_padding_header.clone(), referer);
        }
        "cookie" => {
            let cookie = format!("{}={}; Path=/", cfg.x_padding_key, value);
            req.headers.push(("cookie".into(), cookie));
        }
        "query" => {
            let (path, query) = match req.path.split_once('?') {
                Some((p, q)) => (p.to_string(), q.to_string()),
                None => (req.path.clone(), String::new()),
            };
            req.path = format!("{path}?{}", query_set(&query, &cfg.x_padding_key, &value));
        }
        _ => {}
    }
}

/// Response padding headers (server).
fn padding_response_headers(cfg: &XhttpConfig) -> Vec<(String, String)> {
    let length = cfg.padding_range().rand();
    let value = generate_padding(&cfg.x_padding_method, length);
    if !cfg.x_padding_obfs_mode {
        return vec![("x-padding".into(), value)];
    }
    match cfg.x_padding_placement.as_str() {
        "header" => vec![(cfg.x_padding_header.to_lowercase(), value)],
        "queryInHeader" => vec![(
            cfg.x_padding_header.to_lowercase(),
            format!("?{}={}", cfg.x_padding_key, value),
        )],
        "cookie" => vec![(
            "set-cookie".into(),
            format!("{}={}; Path=/", cfg.x_padding_key, value),
        )],
        // Xray ApplyXPaddingToResponse has no query placement.
        _ => vec![],
    }
}

// ---------------------------------------------------------------------------
// Session/seq meta placement
// ---------------------------------------------------------------------------

fn apply_meta(cfg: &XhttpConfig, req: &mut HttpRequest, session: &str, seq: Option<u64>) {
    let mut path = req.path.clone();
    let mut query = String::new();
    if let Some((p, q)) = path.clone().split_once('?') {
        path = p.to_string();
        query = q.to_string();
    }
    let apply = |placement: &str,
                 key: &str,
                 value: &str,
                 path: &mut String,
                 query: &mut String,
                 headers: &mut Vec<(String, String)>| {
        match placement {
            "path" => {
                if !path.ends_with('/') {
                    path.push('/');
                }
                path.push_str(value);
            }
            "query" => *query = query_set(query, key, value),
            "header" => header_set(headers, &key.to_lowercase(), value.to_string()),
            "cookie" => headers.push(("cookie".into(), format!("{key}={value}"))),
            _ => {}
        }
    };
    if !session.is_empty() {
        apply(
            &cfg.session_id_placement.clone(),
            &cfg.session_id_key.clone(),
            session,
            &mut path,
            &mut query,
            &mut req.headers,
        );
    }
    if let Some(seq) = seq {
        apply(
            &cfg.seq_placement.clone(),
            &cfg.seq_key.clone(),
            &seq.to_string(),
            &mut path,
            &mut query,
            &mut req.headers,
        );
    }
    req.path = if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    };
}

/// Extract (session, seq) from a server request. Path placement:
/// segments after the configured normalized path.
fn extract_meta(cfg: &XhttpConfig, req: &HttpRequest) -> (String, String) {
    let (path_only, query) = match req.path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.path.as_str(), ""),
    };
    let base = cfg.normalized_path();
    let subpath: Vec<&str> = if cfg.session_id_placement == "path" || cfg.seq_placement == "path" {
        path_only
            .strip_prefix(base.trim_end_matches('/'))
            .unwrap_or("")
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };
    let mut idx = 0;
    let take_path = |idx: &mut usize| -> String {
        let v = subpath.get(*idx).map(|s| s.to_string()).unwrap_or_default();
        *idx += 1;
        v
    };
    let session = match cfg.session_id_placement.as_str() {
        "path" => take_path(&mut idx),
        "query" => query_get(query, &cfg.session_id_key).unwrap_or_default(),
        "header" => header_get(&req.headers, &cfg.session_id_key)
            .unwrap_or_default()
            .to_string(),
        "cookie" => cookie_get(&req.headers, &cfg.session_id_key).unwrap_or_default(),
        _ => String::new(),
    };
    let seq = match cfg.seq_placement.as_str() {
        "path" => take_path(&mut idx),
        "query" => query_get(query, &cfg.seq_key).unwrap_or_default(),
        "header" => header_get(&req.headers, &cfg.seq_key)
            .unwrap_or_default()
            .to_string(),
        "cookie" => cookie_get(&req.headers, &cfg.seq_key).unwrap_or_default(),
        _ => String::new(),
    };
    (session, seq)
}

/// Default browser-ish headers (Xray TryDefaultHeadersWith "fetch",
/// chrome variant) unless the user set User-Agent. A User-Agent of
/// exactly "chrome"/"firefox"/... selects that masquerade in Xray;
/// we map those names to the corresponding UA string only.
fn default_headers(cfg: &XhttpConfig) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = cfg
        .headers
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .collect();
    let ua = header_get(&out, "user-agent").map(|s| s.to_string());
    let masquerade = match ua.as_deref() {
        None => Some("chrome"),
        Some("chrome") => Some("chrome"),
        Some("firefox") => Some("firefox"),
        Some("safari") => Some("safari"),
        Some("edge") => Some("edge"),
        Some("curl") => Some("curl"),
        Some("golang") => Some("golang"),
        Some(_) => None,
    };
    if let Some(kind) = masquerade {
        let ua_str = match kind {
            "firefox" => "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
            "safari" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
            "edge" => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
            "curl" => "curl/8.7.1",
            "golang" => "Go-http-client/2.0",
            _ => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        };
        header_set(&mut out, "user-agent", ua_str.into());
        if kind == "chrome" || kind == "edge" {
            if header_get(&out, "accept").is_none() {
                out.push(("accept".into(), "*/*".into()));
            }
            if header_get(&out, "accept-language").is_none() {
                out.push(("accept-language".into(), "en-US,en;q=0.9".into()));
            }
        }
    }
    out
}

/// Build a client request (stream or packet) with meta + padding.
// Request builder taking method, authority, scheme, session, seq, body flag, and extra headers across 12 call sites.
#[allow(clippy::too_many_arguments)]
fn build_request(
    cfg: &XhttpConfig,
    method: &str,
    authority: &str,
    scheme: &str,
    session: &str,
    seq: Option<u64>,
    has_body: bool,
    extra_headers: &[(String, String)],
) -> HttpRequest {
    let path = cfg.normalized_path();
    let query = cfg.normalized_query();
    let mut req = HttpRequest {
        method: method.to_string(),
        path: if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        },
        authority: authority.to_string(),
        headers: default_headers(cfg),
    };
    for (k, v) in extra_headers {
        header_set(&mut req.headers, k, v.clone());
    }
    if has_body && seq.is_none() && !cfg.no_grpc_header {
        // stream-up / stream-one
        header_set(&mut req.headers, "content-type", "application/grpc".into());
    }
    apply_meta(cfg, &mut req, session, seq);
    apply_padding_request(cfg, &mut req, scheme);
    // Merge all Cookie headers into one (cookie placement emits
    // several; header_set-style collapsing would lose chunks).
    let cookies: Vec<String> = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .map(|(_, v)| v.clone())
        .collect();
    if cookies.len() > 1 {
        req.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
        req.headers.push(("cookie".into(), cookies.join("; ")));
    }
    req
}

// ---------------------------------------------------------------------------
// HTTP version decision (Xray decideHTTPVersion)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpVersion {
    H1,
    H2,
    H3,
    /// TLS with ALPN negotiation between h2 and http/1.1.
    Auto,
}

pub fn tls_alpn(tls_cfg: &Value) -> Vec<String> {
    crate::tls_util::alpn_list(tls_cfg)
        .into_iter()
        .map(|a| String::from_utf8_lossy(&a).into_owned())
        .collect()
}

/// Client-side version decision from the sing-box `tls` object.
pub fn decide_version(tls_cfg: &Value) -> Result<HttpVersion> {
    decide_version_for(tls_cfg, false)
}

fn decide_version_for(tls_cfg: &Value, is_inbound: bool) -> Result<HttpVersion> {
    crate::tls_util::validate_tls_fields_for_side(tls_cfg, is_inbound)?;
    let alpn: Vec<String> = crate::tls_util::alpn_list_strict(tls_cfg)?
        .into_iter()
        .map(|a| String::from_utf8_lossy(&a).into_owned())
        .collect();
    if crate::reality::reality_enabled_strict(tls_cfg)? {
        if alpn.iter().any(|a| a == "h3") {
            return Err(anyhow!(
                "xhttp: REALITY forces HTTP/2, alpn \"h3\" is invalid with reality"
            ));
        }
        for a in &alpn {
            if !matches!(a.as_str(), "h3" | "h2" | "http/1.1") {
                return Err(anyhow!("xhttp: unsupported tls.alpn value {a:?}"));
            }
        }
        if !alpn.is_empty() && !alpn.iter().any(|a| a == "h2") {
            return Err(anyhow!(
                "xhttp: REALITY forces HTTP/2, tls.alpn must include \"h2\" (got {alpn:?})"
            ));
        }
        return Ok(HttpVersion::H2);
    }
    if tls_cfg.is_null() || !crate::tls_util::tls_enabled_strict(tls_cfg)? {
        if !alpn.is_empty() {
            return Err(anyhow!(
                "xhttp: tls.alpn is set but tls.enabled is false (would be silently ignored)"
            ));
        }
        return Ok(HttpVersion::H1);
    }
    for a in &alpn {
        if !matches!(a.as_str(), "h3" | "h2" | "http/1.1") {
            return Err(anyhow!(
                "xhttp: unsupported tls.alpn value {a:?} (expected h3, h2 or http/1.1)"
            ));
        }
    }
    if alpn.iter().any(|a| a == "h3") && alpn.len() > 1 {
        return Err(anyhow!(
            "xhttp: tls.alpn containing \"h3\" must be exactly [\"h3\"] (got {alpn:?}); mixed h3+TCP ALPN cannot be honoured"
        ));
    }
    if alpn.len() == 1 {
        match alpn[0].as_str() {
            "h3" => return Ok(HttpVersion::H3),
            "http/1.1" => return Ok(HttpVersion::H1),
            _ => {}
        }
    }
    Ok(HttpVersion::Auto)
}

/// TLS config with Xray ALPN defaults applied for xhttp:
/// plain TLS + no alpn -> [h2, http/1.1]. REALITY keeps its own
/// default ([h2, http/1.1] in reality::parse_client_cfg).
pub fn client_tls_for_xhttp(tls_cfg: &Value) -> Value {
    if tls_cfg.is_null()
        || !crate::tls_util::tls_enabled(tls_cfg)
        || crate::reality::reality_enabled(tls_cfg)
        || !tls_alpn(tls_cfg).is_empty()
    {
        return tls_cfg.clone();
    }
    let mut out = tls_cfg.clone();
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "alpn".into(),
            Value::Array(vec![
                Value::String("h2".into()),
                Value::String("http/1.1".into()),
            ]),
        );
    }
    out
}

/// Server-side: true when the inbound is H3-only (alpn == ["h3"],
/// Xray `isH3`). REALITY inbounds are never H3.
pub fn server_is_h3(tls_cfg: &Value) -> bool {
    !crate::reality::reality_enabled(tls_cfg) && tls_alpn(tls_cfg) == ["h3".to_string()]
}

/// Server TLS config with xhttp ALPN defaults: no alpn -> offer
/// [h2, http/1.1]; `h3` is stripped on the TCP listener (it is
/// only meaningful on the UDP/QUIC listener).
pub fn server_tls_for_xhttp(tls_cfg: &Value) -> Value {
    if tls_cfg.is_null()
        || !crate::tls_util::tls_enabled(tls_cfg)
        || crate::reality::reality_enabled(tls_cfg)
    {
        return tls_cfg.clone();
    }
    let alpn = tls_alpn(tls_cfg);
    let mut out = tls_cfg.clone();
    if let Some(obj) = out.as_object_mut() {
        if alpn.is_empty() {
            obj.insert(
                "alpn".into(),
                Value::Array(vec![
                    Value::String("h2".into()),
                    Value::String("http/1.1".into()),
                ]),
            );
        } else if alpn.iter().any(|a| a == "h3") {
            let kept: Vec<Value> = alpn
                .iter()
                .filter(|a| *a != "h3")
                .map(|a| Value::String(a.clone()))
                .collect();
            obj.insert("alpn".into(), Value::Array(kept));
        }
    }
    out
}

pub fn is_xhttp_transport(cfg: &Value) -> bool {
    matches!(
        s(cfg, "type").map(|t| t.to_lowercase()).as_deref(),
        Some("xhttp") | Some("splithttp")
    )
}

/// Validate an xhttp transport + tls combination eagerly (startup).
pub fn validate(transport_cfg: &Value, tls_cfg: &Value) -> Result<XhttpConfig> {
    let cfg = parse_config(transport_cfg)?;
    let _ = decide_version(tls_cfg)?;
    Ok(cfg)
}

/// Validate an xhttp inbound transport + tls combination eagerly.
/// Rejects client-only fields (`downloadSettings`).
pub fn validate_inbound(transport_cfg: &Value, tls_cfg: &Value) -> Result<XhttpConfig> {
    crate::tls_util::validate_server_tls_fields(tls_cfg)?;
    let cfg = validate(transport_cfg, tls_cfg)?;
    if cfg.download_settings.is_some() {
        return Err(anyhow!(
            "xhttp inbound: downloadSettings is client-only and not supported on inbounds"
        ));
    }
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// Channel-backed body stream adapter (H1 exchanges + session glue)
// ---------------------------------------------------------------------------

/// One end of an in-memory pipe. Writes go to the peer's read side
/// through a bounded channel (backpressure); shutdown closes the
/// write side; dropping the peer makes reads EOF and writes error.
pub struct ChanStream {
    rx: futures::channel::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    tx: Option<futures::channel::mpsc::Sender<std::io::Result<Vec<u8>>>>,
    write_pending: Option<Vec<u8>>,
    /// Error slot for our write direction (read by peer) and the
    /// peer's write direction (read by us). Survives a full
    /// channel, unlike try_send of the error itself.
    fail_out: Arc<Mutex<Option<String>>>,
    fail_in: Arc<Mutex<Option<String>>>,
}

pub fn chan_pair() -> (ChanStream, ChanStream) {
    let (tx1, rx1) = futures::channel::mpsc::channel(8);
    let (tx2, rx2) = futures::channel::mpsc::channel(8);
    let fail1 = Arc::new(Mutex::new(None));
    let fail2 = Arc::new(Mutex::new(None));
    (
        ChanStream {
            rx: rx2,
            read_buf: Vec::new(),
            read_pos: 0,
            tx: Some(tx1),
            write_pending: None,
            fail_out: fail1.clone(),
            fail_in: fail2.clone(),
        },
        ChanStream {
            rx: rx1,
            read_buf: Vec::new(),
            read_pos: 0,
            tx: Some(tx2),
            write_pending: None,
            fail_out: fail2,
            fail_in: fail1,
        },
    )
}

impl tokio::io::AsyncRead for ChanStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos).min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        use futures::Stream;
        match std::pin::Pin::new(&mut self.rx).poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(data))) => {
                if data.is_empty() {
                    return std::task::Poll::Ready(Ok(()));
                }
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.read_buf = data;
                    self.read_pos = n;
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Some(Err(e))) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Ready(None) => {
                if let Some(msg) = self
                    .fail_in
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        msg,
                    )));
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl ChanStream {
    /// Signal a framing/truncation error to the read side instead
    /// of a clean EOF.
    pub fn fail(&mut self, msg: &str) {
        *self.fail_out.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.to_string());
        if let Some(tx) = self.tx.as_mut() {
            let _ = tx.try_send(Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                msg.to_string(),
            )));
        }
        self.tx = None;
    }
}

impl tokio::io::AsyncWrite for ChanStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use futures::Sink;
        if self.write_pending.is_none() {
            if buf.is_empty() {
                return std::task::Poll::Ready(Ok(0));
            }
            self.write_pending = Some(buf.to_vec());
        }
        let Some(tx) = self.tx.as_mut() else {
            self.write_pending = None;
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "chan stream write side closed",
            )));
        };
        match std::pin::Pin::new(tx).poll_ready(cx) {
            std::task::Poll::Ready(Ok(())) => {
                let data = self.write_pending.take().unwrap();
                let n = data.len();
                match std::pin::Pin::new(self.tx.as_mut().unwrap()).start_send(Ok(data)) {
                    Ok(()) => std::task::Poll::Ready(Ok(n)),
                    Err(_) => std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "chan stream peer dropped",
                    ))),
                }
            }
            std::task::Poll::Ready(Err(_)) => {
                self.write_pending = None;
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "chan stream peer dropped",
                )))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use futures::Sink;
        match self.tx.as_mut() {
            Some(tx) => match std::pin::Pin::new(tx).poll_flush(cx) {
                std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(())),
                std::task::Poll::Ready(Err(_)) => std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "chan stream peer dropped",
                ))),
                std::task::Poll::Pending => std::task::Poll::Pending,
            },
            None => std::task::Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.tx = None;
        self.write_pending = None;
        std::task::Poll::Ready(Ok(()))
    }
}

/// Stream wrapper that runs `on_drop` when dropped (xmux running
/// count, session cleanup).
pub struct GuardStream {
    pub inner: BoxStream,
    pub on_drop: Option<Box<dyn FnOnce() + Send>>,
}
impl Drop for GuardStream {
    fn drop(&mut self) {
        if let Some(f) = self.on_drop.take() {
            f();
        }
    }
}
impl tokio::io::AsyncRead for GuardStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for GuardStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 client exchange
// ---------------------------------------------------------------------------

fn h1_request_head(req: &HttpRequest, body: H1BodyKind) -> String {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        req.method, req.path, req.authority
    );
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        // Title-case-ish: keep as given (lowercase is valid HTTP/1.1).
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    match body {
        H1BodyKind::Chunked => out.push_str("Transfer-Encoding: chunked\r\n"),
        H1BodyKind::Length(n) => out.push_str(&format!("Content-Length: {n}\r\n")),
        H1BodyKind::None => {}
    }
    out.push_str("\r\n");
    out
}

#[derive(Clone, Copy, PartialEq)]
enum H1BodyKind {
    None,
    Chunked,
    Length(usize),
}

/// Parse an H1 response/request head into status-or-method + headers.
fn parse_h1_head(head: &str) -> Result<(String, Vec<(String, String)>)> {
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    Ok((first, headers))
}

async fn read_h1_head<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    max_bytes: usize,
) -> Result<String> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = tokio::time::timeout_at(deadline, r.read(&mut byte))
            .await
            .map_err(|_| anyhow!("http/1.1 head read deadline"))??;
        if n == 0 {
            return Err(anyhow!("eof reading http/1.1 head"));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > max_bytes {
            return Err(anyhow!("http/1.1 head too large (>{max_bytes} bytes)"));
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Pump an H1 body (chunked / content-length / till-EOF) into a
/// ChanStream write end. Returns true if framing ended cleanly and
/// the connection may be reused (not till-EOF, no Connection: close).
async fn pump_h1_body<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    out: &mut ChanStream,
    headers: &[(String, String)],
) -> bool {
    let te_chunked = header_get(headers, "transfer-encoding")
        .map(|v| v.to_lowercase().contains("chunked"))
        .unwrap_or(false);
    let conn_close = header_get(headers, "connection")
        .map(|v| v.to_lowercase().contains("close"))
        .unwrap_or(false);
    if te_chunked {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        'outer: loop {
            line.clear();
            loop {
                match tokio::time::timeout(std::time::Duration::from_secs(60), r.read(&mut byte))
                    .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                        out.fail("h1 response body truncated/framing error");
                        return false;
                    }
                    Ok(Ok(_)) => {
                        line.push(byte[0]);
                        if line.ends_with(b"\r\n") {
                            break;
                        }
                        if line.len() > 128 {
                            {
                                out.fail("h1 response body truncated/framing error");
                                return false;
                            }
                        }
                    }
                }
            }
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&line)
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or("0"),
                16,
            )
            .unwrap_or(usize::MAX);
            if size == usize::MAX {
                {
                    out.fail("h1 response body truncated/framing error");
                    return false;
                }
            }
            if size == 0 {
                // trailers until empty line
                let mut tail = Vec::new();
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(60),
                        r.read(&mut byte),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                            out.fail("h1 chunked trailer truncated");
                            return false;
                        }
                        Ok(_) => {
                            tail.push(byte[0]);
                            if tail.ends_with(b"\r\n\r\n") || tail == b"\r\n" {
                                break 'outer;
                            }
                            if tail.len() > 8192 {
                                {
                                    out.fail("h1 response body truncated/framing error");
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
            let mut remain = size;
            let mut buf = vec![0u8; 16384];
            while remain > 0 {
                let want = remain.min(buf.len());
                match tokio::time::timeout(
                    std::time::Duration::from_secs(3600),
                    r.read(&mut buf[..want]),
                )
                .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                        out.fail("h1 response body truncated/framing error");
                        return false;
                    }
                    Ok(Ok(n)) => {
                        if out.write_all(&buf[..n]).await.is_err() {
                            {
                                out.fail("h1 response body truncated/framing error");
                                return false;
                            }
                        }
                        remain -= n;
                    }
                }
            }
            let mut crlf = [0u8; 2];
            if tokio::time::timeout(std::time::Duration::from_secs(60), r.read_exact(&mut crlf))
                .await
                .map(|x| x.is_err())
                .unwrap_or(true)
            {
                {
                    out.fail("h1 response body truncated/framing error");
                    return false;
                }
            }
        }
        let _ = out.shutdown().await;
        return !conn_close;
    }
    if let Some(cl) =
        header_get(headers, "content-length").and_then(|v| v.trim().parse::<u64>().ok())
    {
        let mut remain = cl;
        let mut buf = vec![0u8; 16384];
        while remain > 0 {
            let want = (remain as usize).min(buf.len());
            match tokio::time::timeout(
                std::time::Duration::from_secs(3600),
                r.read(&mut buf[..want]),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                    out.fail("h1 response body truncated/framing error");
                    return false;
                }
                Ok(Ok(n)) => {
                    if out.write_all(&buf[..n]).await.is_err() {
                        {
                            out.fail("h1 response body truncated/framing error");
                            return false;
                        }
                    }
                    remain -= n as u64;
                }
            }
        }
        let _ = out.shutdown().await;
        return !conn_close;
    }
    // Till EOF: connection cannot be reused.
    let mut buf = vec![0u8; 16384];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(3600), r.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                if out.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = out.shutdown().await;
    false
}

/// H1 dialer: creates TCP(+TLS) connections on demand; packet-up
/// connections are pooled for keep-alive reuse.
struct H1Dialer {
    server: Addr,
    tls_cfg: Value,
    pool: Mutex<Vec<BoxStream>>,
}

impl H1Dialer {
    async fn dial_conn(&self) -> Result<BoxStream> {
        if let Some(c) = self.pool.lock().unwrap_or_else(|e| e.into_inner()).pop() {
            return Ok(c);
        }
        let addr = self.server.resolve().await?;
        let stream = Box::pin(crate::core::connect_tcp(addr).await?) as BoxStream;
        let tls = client_tls_for_xhttp(&self.tls_cfg);
        crate::tls_util::tls_client(stream, &tls, &self.server.host()).await
    }
    fn return_conn(&self, c: BoxStream) {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() < 8 {
            pool.push(c);
        }
    }
    fn is_closed(&self) -> bool {
        false // dialer itself never dies; conns are per-request
    }
    fn close(&self) {
        self.pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Streaming exchange (stream-one / stream-up / download GET):
    /// dedicated connection, chunked upload, response pumped.
    async fn exchange_stream(
        self: &Arc<Self>,
        req: HttpRequest,
        end_of_stream: bool,
    ) -> Result<ClientExchange> {
        let mut conn = self.dial_conn().await?;
        let head = h1_request_head(
            &req,
            if end_of_stream {
                H1BodyKind::None
            } else {
                H1BodyKind::Chunked
            },
        );
        if conn.write_all(head.as_bytes()).await.is_err() || conn.flush().await.is_err() {
            // Pooled conn may be stale: retry once fresh.
            conn = self.dial_conn_fresh().await?;
            conn.write_all(head.as_bytes()).await?;
            conn.flush().await?;
        }
        let (send_near, mut send_far) = chan_pair();
        let (mut resp_near, resp_far) = chan_pair();
        let (mut wire_r, wire_w) = tokio::io::split(conn);
        let mut wire_w_keep = None;
        if !end_of_stream {
            let mut wire_w = wire_w;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    match send_far.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let chunk_head = format!("{n:x}\r\n");
                            if wire_w.write_all(chunk_head.as_bytes()).await.is_err()
                                || wire_w.write_all(&buf[..n]).await.is_err()
                                || wire_w.write_all(b"\r\n").await.is_err()
                                || wire_w.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                let _ = wire_w.write_all(b"0\r\n\r\n").await;
                let _ = wire_w.flush().await;
            });
        } else {
            drop(send_far);
            // Keep write half alive in the response task below so
            // the server does not see a half-close mid-download.
            wire_w_keep = Some(wire_w);
        }
        let response = Box::pin(async move {
            let _wire_w_keep = wire_w_keep;
            let head = read_h1_head(&mut wire_r, 65536).await?;
            let (first, headers) = parse_h1_head(&head)?;
            let status: u16 = first
                .split_whitespace()
                .nth(1)
                .and_then(|x| x.parse().ok())
                .ok_or_else(|| anyhow!("bad http/1.1 response: {first}"))?;
            tokio::spawn(async move {
                pump_h1_body(&mut wire_r, &mut resp_near, &headers).await;
            });
            // headers moved into pump; re-parse for caller
            let (_, headers2) = parse_h1_head(&head)?;
            Ok((
                HttpResponseHead {
                    status,
                    headers: headers2,
                },
                Box::pin(resp_far) as BoxStream,
            ))
        });
        Ok(ClientExchange {
            send_body: Box::pin(send_near),
            response,
        })
    }

    async fn dial_conn_fresh(&self) -> Result<BoxStream> {
        let addr = self.server.resolve().await?;
        let stream = Box::pin(crate::core::connect_tcp(addr).await?) as BoxStream;
        let tls = client_tls_for_xhttp(&self.tls_cfg);
        crate::tls_util::tls_client(stream, &tls, &self.server.host()).await
    }

    /// Packet exchange: known-length body, sequential request/response
    /// on a pooled keep-alive connection. `body` is written by the
    /// caller through send_body; response resolves after upload ends.
    async fn exchange_packet(
        self: &Arc<Self>,
        req: HttpRequest,
        content_length: Option<usize>,
    ) -> Result<ClientExchange> {
        let (send_near, mut send_far) = chan_pair();
        let (mut resp_near, resp_far) = chan_pair();
        let dialer = self.clone();
        let (head_tx, head_rx) =
            tokio::sync::oneshot::channel::<Result<(HttpResponseHead, BoxStream)>>();
        tokio::spawn(async move {
            let mut head_tx = Some(head_tx);
            let result: Result<()> = async {
                let mut conn = dialer.dial_conn().await?;
                let head = h1_request_head(
                    &req,
                    match content_length {
                        Some(n) => H1BodyKind::Length(n),
                        None => H1BodyKind::Chunked,
                    },
                );
                if conn.write_all(head.as_bytes()).await.is_err() {
                    // Pooled conn may be stale: retry once fresh.
                    conn = dialer.dial_conn_fresh().await?;
                    conn.write_all(head.as_bytes()).await?;
                }
                let mut buf = vec![0u8; 16384];
                let mut written = 0usize;
                loop {
                    match send_far.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if content_length.is_none() {
                                conn.write_all(format!("{n:x}\r\n").as_bytes()).await?;
                            }
                            conn.write_all(&buf[..n]).await?;
                            if content_length.is_none() {
                                conn.write_all(b"\r\n").await?;
                            }
                            written += n;
                        }
                    }
                }
                if content_length.is_none() {
                    conn.write_all(b"0\r\n\r\n").await?;
                }
                conn.flush().await?;
                let _ = written;
                let head = read_h1_head(&mut conn, 65536).await?;
                let (first, headers) = parse_h1_head(&head)?;
                let status: u16 = first
                    .split_whitespace()
                    .nth(1)
                    .and_then(|x| x.parse().ok())
                    .ok_or_else(|| anyhow!("bad http/1.1 response: {first}"))?;
                if let Some(tx) = head_tx.take() {
                    let _ = tx.send(Ok((
                        HttpResponseHead {
                            status,
                            headers: headers.clone(),
                        },
                        Box::pin(resp_far) as BoxStream,
                    )));
                }
                let reusable = pump_h1_body(&mut conn, &mut resp_near, &headers).await;
                if reusable {
                    dialer.return_conn(conn);
                }
                Ok(())
            }
            .await;
            if let Err(e) = result {
                if let Some(tx) = head_tx.take() {
                    let _ = tx.send(Err(e));
                }
                let _ = resp_near.shutdown().await;
            }
        });
        Ok(ClientExchange {
            send_body: Box::pin(send_near),
            response: Box::pin(async move {
                head_rx
                    .await
                    .map_err(|_| anyhow!("xhttp h1 packet exchange task died"))?
            }),
        })
    }
}

// ---------------------------------------------------------------------------
// Client connection (H1 dialer / H2 / H3) + XMUX pooling
// ---------------------------------------------------------------------------

enum ClientConn {
    H1(Arc<H1Dialer>),
    H2(crate::h2conn::H2ClientConn),
    H3(crate::h3conn::H3ClientConn),
}

impl ClientConn {
    fn is_closed(&self) -> bool {
        match self {
            ClientConn::H1(d) => d.is_closed(),
            ClientConn::H2(c) => c.is_closed(),
            ClientConn::H3(c) => c.is_closed(),
        }
    }
    fn close(&self) {
        match self {
            ClientConn::H1(d) => d.close(),
            ClientConn::H2(c) => c.close(),
            ClientConn::H3(c) => c.close(),
        }
    }
    async fn request(
        &self,
        req: HttpRequest,
        end_of_stream: bool,
        packet_len: Option<usize>,
    ) -> Result<ClientExchange> {
        match self {
            ClientConn::H1(d) => {
                if packet_len.is_some() {
                    d.exchange_packet(req, packet_len).await
                } else {
                    d.exchange_stream(req, end_of_stream).await
                }
            }
            ClientConn::H2(c) => c.request(req, end_of_stream).await,
            ClientConn::H3(c) => c.request(req, end_of_stream).await,
        }
    }
}

struct XmuxClient {
    conn: ClientConn,
    running: std::sync::atomic::AtomicI32,
    left_usage: Mutex<i64>,
    left_requests: std::sync::atomic::AtomicI64,
    unreusable_at: Option<std::time::Instant>,
    not_used: std::sync::atomic::AtomicBool,
}

impl XmuxClient {
    fn add_running(&self) {
        self.running
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    fn done_running(&self) {
        let _ = self.running.try_update(
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
            |cur| Some((cur - 1).max(0)),
        );
        self.maybe_close();
    }
    fn maybe_close(&self) {
        if self.not_used.load(std::sync::atomic::Ordering::SeqCst)
            && self.running.load(std::sync::atomic::Ordering::SeqCst) <= 0
        {
            self.conn.close();
        }
    }
    /// Atomically consume one unit of the hMaxRequestTimes budget.
    /// Returns false (without decrementing) when the budget is
    /// already exhausted, so concurrent senders sharing one client
    /// can never overshoot the limit or drive it negative.
    fn try_consume_request(&self) -> bool {
        self.left_requests
            .try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |cur| if cur > 0 { Some(cur - 1) } else { None },
            )
            .is_ok()
    }
    /// Unified counted send entry: every client request on this
    /// connection (stream legs, packet-up posts, retries, EOF)
    /// goes through here so hMaxRequestTimes accounting cannot be
    /// skipped by a call site. `Ok(None)` means the budget was
    /// exhausted and nothing was sent; the caller should rotate
    /// to a fresh client. A send error still consumes the budget
    /// (requests attempted on the connection count, conservative).
    async fn request_counted(
        &self,
        req: HttpRequest,
        end_of_stream: bool,
        packet_len: Option<usize>,
    ) -> Result<Option<ClientExchange>> {
        if !self.try_consume_request() {
            return Ok(None);
        }
        Ok(Some(
            self.conn.request(req, end_of_stream, packet_len).await?,
        ))
    }
    fn exhausted(&self) -> bool {
        self.conn.is_closed()
            || *self.left_usage.lock().unwrap_or_else(|e| e.into_inner()) == 0
            || self.left_requests.load(std::sync::atomic::Ordering::SeqCst) <= 0
            || self
                .unreusable_at
                .map(|t| std::time::Instant::now() > t)
                .unwrap_or(false)
    }
}

/// Decrements xmux running count on drop, including task abort
/// and error paths between get_client and bridge_exchange.
struct RunningGuard(Arc<XmuxClient>);
impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.done_running();
    }
}
impl std::ops::Deref for RunningGuard {
    type Target = XmuxClient;
    fn deref(&self) -> &XmuxClient {
        &self.0
    }
}

struct XmuxManager {
    cfg: XhttpConfig,
    tls_cfg: Value,
    server: Addr,
    version: HttpVersion,
    concurrency: i64,
    connections: i64,
    clients: Mutex<(Vec<Arc<XmuxClient>>, usize)>,
}

impl XmuxManager {
    async fn new_client(&self) -> Result<Arc<XmuxClient>> {
        let conn = dial_client_conn(&self.cfg, &self.tls_cfg, &self.server, self.version).await?;
        let xmux = &self.cfg.xmux;
        let left_usage = {
            let x = xmux.c_max_reuse_times.rand();
            if x > 0 {
                x - 1
            } else {
                -1
            }
        };
        let left_requests = {
            let x = xmux.h_max_request_times.rand();
            if x > 0 {
                x
            } else {
                i64::MAX / 2
            }
        };
        let unreusable_at = {
            let x = xmux.h_max_reusable_secs.rand();
            if x > 0 {
                Some(std::time::Instant::now() + std::time::Duration::from_secs(x as u64))
            } else {
                None
            }
        };
        // H2 keep-alive ping (xmux.hKeepAlivePeriod, or
        // h2Params.SendPingTimeout as read-idle ping interval).
        if let ClientConn::H2(h2) = &conn {
            let period = if xmux.h_keep_alive_period > 0 {
                Some(std::time::Duration::from_secs(
                    xmux.h_keep_alive_period as u64,
                ))
            } else {
                self.cfg
                    .h2_params
                    .as_ref()
                    .and_then(|p| p.send_ping_timeout_secs)
                    .filter(|s| *s > 0.0)
                    .map(std::time::Duration::from_secs_f64)
            };
            if let Some(period) = period {
                let h2 = h2.clone();
                let ping_timeout = self
                    .cfg
                    .h2_params
                    .as_ref()
                    .and_then(|p| p.ping_timeout_secs)
                    .filter(|s| *s > 0.0)
                    .map(std::time::Duration::from_secs_f64)
                    .unwrap_or(period);
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(period).await;
                        if h2.is_closed() {
                            break;
                        }
                        match tokio::time::timeout(ping_timeout, h2.ping()).await {
                            Ok(Ok(())) => {}
                            _ => {
                                h2.close();
                                break;
                            }
                        }
                    }
                });
            }
        }
        Ok(Arc::new(XmuxClient {
            conn,
            running: std::sync::atomic::AtomicI32::new(0),
            left_usage: Mutex::new(left_usage),
            left_requests: std::sync::atomic::AtomicI64::new(left_requests),
            unreusable_at,
            not_used: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// Xray `getXmuxClient(create=true)` semantics. The manager
    /// lock is NOT held across dialling; a pending counter keeps
    /// maxConnections honoured while dials run concurrently.
    async fn get_client(&self) -> Result<RunningGuard> {
        enum Decision {
            Pick(Arc<XmuxClient>),
            Dial,
            Wait,
        }
        loop {
            let decision = {
                let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
                let (clients, pending) = &mut *guard;
                clients.retain(|c| {
                    if c.exhausted() {
                        c.not_used.store(true, std::sync::atomic::Ordering::SeqCst);
                        c.maybe_close();
                        false
                    } else {
                        true
                    }
                });
                if (clients.is_empty() && *pending == 0)
                    || (self.connections > 0
                        && ((clients.len() + *pending) as i64) < self.connections)
                {
                    *pending += 1;
                    Decision::Dial
                } else {
                    let eligible: Vec<Arc<XmuxClient>> = if self.concurrency > 0 {
                        clients
                            .iter()
                            .filter(|c| {
                                (c.running.load(std::sync::atomic::Ordering::SeqCst) as i64)
                                    < self.concurrency
                            })
                            .cloned()
                            .collect()
                    } else {
                        clients.clone()
                    };
                    if eligible.is_empty() {
                        if *pending > 0 {
                            Decision::Wait
                        } else {
                            *pending += 1;
                            Decision::Dial
                        }
                    } else {
                        Decision::Pick(eligible[rand::random::<usize>() % eligible.len()].clone())
                    }
                }
            };
            match decision {
                Decision::Wait => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
                Decision::Pick(pick) => {
                    {
                        let mut lu = pick.left_usage.lock().unwrap_or_else(|e| e.into_inner());
                        if *lu > 0 {
                            *lu -= 1;
                        }
                    }
                    pick.add_running();
                    return Ok(RunningGuard(pick));
                }
                Decision::Dial => {
                    // pending was incremented under the decision
                    // lock; RAII guard decrements even on cancel.
                    struct PendingGuard<'a>(&'a Mutex<(Vec<Arc<XmuxClient>>, usize)>);
                    impl Drop for PendingGuard<'_> {
                        fn drop(&mut self) {
                            let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
                            g.1 = g.1.saturating_sub(1);
                        }
                    }
                    let _pending_guard = PendingGuard(&self.clients);
                    let dialed = self.new_client().await;
                    let client = dialed?;
                    {
                        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
                        guard.0.push(client.clone());
                    }
                    client.add_running();
                    // First use does not decrement left_usage:
                    // creation stored cMaxReuseTimes.rand()-1.
                    return Ok(RunningGuard(client));
                }
            }
        }
    }
}

impl XmuxManager {
    /// Send one counted request, rotating to a fresh client when
    /// the picked client's hMaxRequestTimes budget was consumed
    /// by a concurrent sender between pick and send. Bounded so
    /// a pathological budget (e.g. hMaxRequestTimes=1 under heavy
    /// concurrency) errors instead of spinning forever; each
    /// retry picks a client whose budget was not yet exhausted
    /// at pick time, so progress is expected well before the cap.
    async fn request_with_fresh_client(
        &self,
        req: HttpRequest,
        end_of_stream: bool,
        packet_len: Option<usize>,
    ) -> Result<(RunningGuard, ClientExchange)> {
        for _ in 0..16 {
            let guard = self.get_client().await?;
            if let Some(ex) = guard
                .request_counted(req.clone(), end_of_stream, packet_len)
                .await?
            {
                return Ok((guard, ex));
            }
            // Budget exhausted before sending: drop guard (running
            // count decrements) and rotate.
        }
        Err(anyhow!(
            "xhttp: xmux request budget exhausted on every picked client"
        ))
    }
}

fn xmux_registry() -> &'static Mutex<HashMap<String, Arc<XmuxManager>>> {
    static REG: OnceLock<Mutex<HashMap<String, Arc<XmuxManager>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_manager(transport_cfg: &Value, tls_cfg: &Value, server: &Addr) -> Result<Arc<XmuxManager>> {
    let cfg = parse_config(transport_cfg)?;
    let version = decide_version(tls_cfg)?;
    let key = format!(
        "{}|{}|{}",
        server,
        serde_json::to_string(tls_cfg).unwrap_or_default(),
        serde_json::to_string(transport_cfg).unwrap_or_default()
    );
    let mut reg = xmux_registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(m) = reg.get(&key) {
        return Ok(m.clone());
    }
    let manager = Arc::new(XmuxManager {
        concurrency: cfg.xmux.max_concurrency.rand(),
        connections: cfg.xmux.max_connections.rand(),
        cfg,
        tls_cfg: tls_cfg.clone(),
        server: server.clone(),
        version,
        clients: Mutex::new((Vec::new(), 0)),
    });
    reg.insert(key, manager.clone());
    Ok(manager)
}

/// Create one underlying client connection for the decided version.
/// `Auto` negotiates via ALPN and yields H2 or H1 accordingly.
async fn dial_client_conn(
    cfg: &XhttpConfig,
    tls_cfg: &Value,
    server: &Addr,
    version: HttpVersion,
) -> Result<ClientConn> {
    match version {
        HttpVersion::H3 => {
            let conn = quic_dial(cfg, tls_cfg, server).await?;
            Ok(ClientConn::H3(
                crate::h3conn::H3ClientConn::connect(conn).await?,
            ))
        }
        HttpVersion::H1 => Ok(ClientConn::H1(Arc::new(H1Dialer {
            server: server.clone(),
            tls_cfg: tls_cfg.clone(),
            pool: Mutex::new(Vec::new()),
        }))),
        HttpVersion::H2 | HttpVersion::Auto => {
            let addr = server.resolve().await?;
            let stream = Box::pin(crate::core::connect_tcp(addr).await?) as BoxStream;
            let tls = client_tls_for_xhttp(tls_cfg);
            let (stream, alpn) =
                crate::tls_util::tls_client_alpn(stream, &tls, &server.host()).await?;
            let negotiated_h2 = match version {
                HttpVersion::H2 => true,
                _ => alpn.as_deref() == Some(b"h2".as_slice()),
            };
            if negotiated_h2 {
                Ok(ClientConn::H2(
                    crate::h2conn::H2ClientConn::connect_with_params(stream, cfg.h2_conn_params())
                        .await?,
                ))
            } else {
                // ALPN picked http/1.1 (or none): this connection is
                // H1. The already-dialed stream is seeded into the
                // pool so it is not wasted.
                let dialer = Arc::new(H1Dialer {
                    server: server.clone(),
                    tls_cfg: tls_cfg.clone(),
                    pool: Mutex::new(vec![stream]),
                });
                Ok(ClientConn::H1(dialer))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// QUIC (H3) client/server config from sing-box tls object
// ---------------------------------------------------------------------------

fn quic_transport_config(cfg: &XhttpConfig) -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(128u32.into());
    t.max_concurrent_uni_streams(256u32.into());
    t.receive_window((4u32 << 20).into());
    t.stream_receive_window((1u32 << 20).into());
    if cfg.xmux.h_keep_alive_period > 0 {
        t.keep_alive_interval(Some(std::time::Duration::from_secs(
            cfg.xmux.h_keep_alive_period as u64,
        )));
    }
    // Long QUIC idle timeout: proxied connections may idle, but
    // streamless connections must eventually be reaped.
    if let Ok(idle) = quinn::IdleTimeout::try_from(std::time::Duration::from_secs(3600)) {
        t.max_idle_timeout(Some(idle));
    }
    t
}

async fn quic_dial(cfg: &XhttpConfig, tls_cfg: &Value, server: &Addr) -> Result<quinn::Connection> {
    crate::tls_util::validate_tls_fields(tls_cfg)?;
    let provider = Arc::new(crate::tls_util::ring_provider());
    let insecure = b_strict(tls_cfg, "insecure", "xhttp tls")?;
    let builder = crate::ech::client_builder_with_ech_or_versions(
        provider.clone(),
        tls_cfg,
        "xhttp tls",
        Some(&[&rustls::version::TLS13]),
    )?;
    let mut config = if insecure {
        crate::tls_util::validate_client_ca(tls_cfg)?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::tls_util::NoVerify(provider)))
            .with_no_client_auth()
    } else {
        let roots = crate::tls_util::client_root_cert_store(tls_cfg)?;
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"h3".to_vec()];
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(config)
        .map_err(|e| anyhow!("quic client config: {e}"))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_cfg));
    client_config.transport_config(Arc::new(quic_transport_config(cfg)));
    let addr = server.resolve().await?;
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(client_config);
    let sni_owned;
    let sni = match s_strict(tls_cfg, "server_name", "xhttp tls")?.filter(|x| !x.is_empty()) {
        Some(sn) => sn,
        None => {
            sni_owned = server.host();
            &sni_owned
        }
    };
    let connecting = endpoint
        .connect(addr, sni)
        .map_err(|e| anyhow!("quic connect: {e}"))?;
    let conn = tokio::time::timeout(std::time::Duration::from_secs(30), connecting)
        .await
        .map_err(|_| anyhow!("quic connect timeout"))?
        .map_err(|e| anyhow!("quic connect: {e}"))?;
    // Keep the endpoint alive until the connection closes.
    {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            let _endpoint = endpoint;
            conn2.closed().await;
        });
    }
    Ok(conn)
}

fn quic_server_config(cfg: &XhttpConfig, tls_cfg: &Value) -> Result<quinn::ServerConfig> {
    crate::tls_util::validate_server_tls_fields(tls_cfg)?;
    let cert_pem = crate::tls_util::pem_from_cfg(tls_cfg, "certificate", "certificate_path")?;
    let key_pem = crate::tls_util::pem_from_cfg(tls_cfg, "key", "key_path")?;
    let (certs, key) = match (cert_pem, key_pem) {
        (Some(cp), Some(kp)) => {
            let certs: Vec<_> = crate::tls_util::parse_pem(&cp)
                .into_iter()
                .filter(|(l, _)| l == "CERTIFICATE")
                .map(|(_, der)| rustls::pki_types::CertificateDer::from(der))
                .collect();
            if certs.is_empty() {
                return Err(anyhow!("tls: no CERTIFICATE block in certificate PEM"));
            }
            let key = crate::tls_util::parse_pem(&kp)
                .into_iter()
                .find_map(|(l, der)| match l.as_str() {
                    "PRIVATE KEY" => Some(rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(der),
                    )),
                    "EC PRIVATE KEY" => Some(rustls::pki_types::PrivateKeyDer::Sec1(
                        rustls::pki_types::PrivateSec1KeyDer::from(der),
                    )),
                    "RSA PRIVATE KEY" => Some(rustls::pki_types::PrivateKeyDer::Pkcs1(
                        rustls::pki_types::PrivatePkcs1KeyDer::from(der),
                    )),
                    _ => None,
                })
                .ok_or_else(|| anyhow!("tls: no private key block in key PEM"))?;
            (certs, key)
        }
        _ => {
            return Err(anyhow!(
                "tls: certificate and key are required for xhttp h3 inbound (no silent self-signed fallback)"
            ));
        }
    };
    let provider = Arc::new(crate::tls_util::ring_provider());
    let mut config = if let Some(acme_cfg) = crate::acme::AcmeConfig::parse(tls_cfg)? {
        if acme_cfg.disable_http_challenge && acme_cfg.alternative_tls_port == 0 {
            tracing::warn!(
                "xhttp h3 inbound: tls.acme has HTTP-01 disabled and no alternative_tls_port; TLS-ALPN-01 cannot run over UDP QUIC"
            );
        }
        let mgr = crate::acme::manager_for(acme_cfg)?;
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| anyhow!("quic tls versions: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(mgr.resolver())
    } else {
        let cert_pem = crate::tls_util::pem_from_cfg(tls_cfg, "certificate", "certificate_path")?;
        let key_pem = crate::tls_util::pem_from_cfg(tls_cfg, "key", "key_path")?;
        let (certs, key) = match (cert_pem, key_pem) {
            (Some(cp), Some(kp)) => {
                let certs: Vec<_> = crate::tls_util::parse_pem(&cp)
                    .into_iter()
                    .filter(|(l, _)| l == "CERTIFICATE")
                    .map(|(_, der)| rustls::pki_types::CertificateDer::from(der))
                    .collect();
                if certs.is_empty() {
                    return Err(anyhow!("tls: no CERTIFICATE block in certificate PEM"));
                }
                let key = crate::tls_util::parse_pem(&kp)
                    .into_iter()
                    .find_map(|(l, der)| match l.as_str() {
                        "PRIVATE KEY" => Some(rustls::pki_types::PrivateKeyDer::Pkcs8(
                            rustls::pki_types::PrivatePkcs8KeyDer::from(der),
                        )),
                        "EC PRIVATE KEY" => Some(rustls::pki_types::PrivateKeyDer::Sec1(
                            rustls::pki_types::PrivateSec1KeyDer::from(der),
                        )),
                        "RSA PRIVATE KEY" => Some(rustls::pki_types::PrivateKeyDer::Pkcs1(
                            rustls::pki_types::PrivatePkcs1KeyDer::from(der),
                        )),
                        _ => None,
                    })
                    .ok_or_else(|| anyhow!("tls: no private key block in key PEM"))?;
                (certs, key)
            }
            _ => {
                return Err(anyhow!(
                    "tls: certificate and key are required for xhttp h3 inbound (no silent self-signed fallback)"
                ));
            }
        };
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| anyhow!("quic tls versions: {e}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| anyhow!("tls server cert: {e}"))?
    };
    config.alpn_protocols = vec![b"h3".to_vec()];
    // No 0-RTT: replayed early data would duplicate stream-up bytes.
    config.max_early_data_size = 0;
    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(config)
        .map_err(|e| anyhow!("quic server config: {e}"))?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    sc.transport_config(Arc::new(quic_transport_config(cfg)));
    Ok(sc)
}

// ---------------------------------------------------------------------------
// Client dial: modes over a pooled connection
// ---------------------------------------------------------------------------

fn authority_of(cfg: &XhttpConfig, tls_cfg: &Value, server: &Addr) -> Result<String> {
    if !cfg.host.is_empty() {
        return Ok(cfg.host.clone());
    }
    if let Some(sn) = s_strict(tls_cfg, "server_name", "xhttp tls")?.filter(|x| !x.is_empty()) {
        return Ok(sn.to_string());
    }
    Ok(server.host())
}

fn scheme_of(tls_cfg: &Value) -> Result<&'static str> {
    if crate::reality::reality_enabled_strict(tls_cfg)?
        || (!tls_cfg.is_null() && crate::tls_util::tls_enabled_strict(tls_cfg)?)
    {
        Ok("https")
    } else {
        Ok("http")
    }
}

/// Bridge far side <-> upload body + download body. Download head is
/// awaited lazily inside the pump (waiting before first upload
/// bytes deadlocks against peers that flush head after body).
fn bridge_exchange(
    upload: BoxStream,
    response: crate::http_types::ResponseFuture,
    guards: Vec<RunningGuard>,
) -> BoxStream {
    let (near, far) = tokio::io::duplex(65536);
    let pump = tokio::spawn(async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let mut upload = upload;
        let up = async move {
            let _ = tokio::io::copy(&mut far_r, &mut upload).await;
            let _ = upload.shutdown().await;
        };
        let down = async move {
            match response.await {
                Ok((head, mut body)) => {
                    if head.status != 200 {
                        tracing::debug!(status = head.status, "xhttp download rejected");
                        let _ = far_w.shutdown().await;
                        return;
                    }
                    let _ = tokio::io::copy(&mut body, &mut far_w).await;
                    let _ = far_w.shutdown().await;
                }
                Err(e) => {
                    tracing::debug!("xhttp download head failed: {e}");
                    let _ = far_w.shutdown().await;
                }
            }
        };
        tokio::join!(up, down);
    });
    let abort = crate::transport::AbortOnDrop(pump);
    // Guards were counted at get_client pick time (or manually for
    // wrap_client's one-off client); drop decrements.
    let _ = &guards;
    Box::pin(GuardStream {
        inner: Box::pin(near),
        on_drop: Some(Box::new(move || {
            drop(abort);
            drop(guards); // RunningGuard drop decrements
        })),
    })
}

/// Full xhttp client dial (TCP/TLS/REALITY/QUIC + transport),
/// XMUX-pooled. This is the primary outbound path.
pub async fn dial(transport_cfg: &Value, tls_cfg: &Value, server: &Addr) -> Result<BoxStream> {
    let cfg = validate(transport_cfg, tls_cfg)?;
    let reality = crate::reality::reality_enabled_strict(tls_cfg)?;
    let mode = cfg.client_mode(reality);
    let manager = get_manager(transport_cfg, tls_cfg, server)?;
    let authority = authority_of(&cfg, tls_cfg, server)?;
    let scheme = scheme_of(tls_cfg)?;
    let session = if mode == Mode::StreamOne {
        String::new()
    } else {
        cfg.generate_session_id()
    };

    // Download leg may go to a different server (downloadSettings).
    let (down_manager, down_cfg, down_tls, down_server) = if let Some(d) = &cfg.download_settings {
        let dcfg = parse_config(&d.transport)?;
        (
            get_manager(&d.transport, &d.tls, &d.server)?,
            dcfg,
            d.tls.clone(),
            d.server.clone(),
        )
    } else {
        (
            manager.clone(),
            cfg.clone(),
            tls_cfg.clone(),
            server.clone(),
        )
    };

    match mode {
        Mode::StreamOne => {
            let req = build_request(
                &cfg,
                &cfg.uplink_http_method,
                &authority,
                scheme,
                "",
                None,
                true,
                &[],
            );
            let (client, ex) = manager.request_with_fresh_client(req, false, None).await?;
            Ok(bridge_exchange(ex.send_body, ex.response, vec![client]))
        }
        Mode::StreamUp => {
            let down_authority = authority_of(&down_cfg, &down_tls, &down_server)?;
            let down_req = build_request(
                &down_cfg,
                "GET",
                &down_authority,
                scheme_of(&down_tls)?,
                &session,
                None,
                false,
                &[],
            );
            let (down_client, down_ex) = down_manager
                .request_with_fresh_client(down_req, true, None)
                .await?;
            // Upload leg: separate exchange; its response is drained
            // and discarded (stream-up server padding lands there).
            let up_req = build_request(
                &cfg,
                &cfg.uplink_http_method,
                &authority,
                scheme,
                &session,
                None,
                true,
                &[],
            );
            let (up_client, up_ex) = manager
                .request_with_fresh_client(up_req, false, None)
                .await?;
            tokio::spawn(async move {
                if let Ok((_head, mut body)) = up_ex.response.await {
                    let mut sink = tokio::io::sink();
                    let mut limited = tokio::io::AsyncReadExt::take(&mut body, 64 * 1024 * 1024);
                    // Bounded in bytes and time: slow-drip padding
                    // must not pin this task forever.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3600),
                        tokio::io::copy(&mut limited, &mut sink),
                    )
                    .await;
                }
            });
            // Both legs counted separately at get_client time,
            // even when they share one XmuxClient: keep both
            // guards so done_running balances add_running.
            let guards = vec![down_client, up_client];
            Ok(bridge_exchange(up_ex.send_body, down_ex.response, guards))
        }
        Mode::PacketUp => {
            let down_authority = authority_of(&down_cfg, &down_tls, &down_server)?;
            let down_req = build_request(
                &down_cfg,
                "GET",
                &down_authority,
                scheme_of(&down_tls)?,
                &session,
                None,
                false,
                &[],
            );
            let (down_client, down_ex) = down_manager
                .request_with_fresh_client(down_req, true, None)
                .await?;
            drop(down_ex.send_body);
            // Upload: packet loop over (possibly rotating) xmux clients.
            let (up_near, mut up_far) = chan_pair();
            let cfg2 = cfg.clone();
            let manager2 = manager.clone();
            let authority2 = authority.clone();
            let session2 = session.clone();
            let packet_task = tokio::spawn(async move {
                packet_up_loop(cfg2, manager2, authority2, scheme, session2, &mut up_far).await;
            });
            let packet_abort = packet_task.abort_handle();
            let up_near: BoxStream = Box::pin(GuardStream {
                inner: Box::pin(up_near),
                on_drop: Some(Box::new(move || packet_abort.abort())),
            });
            let mut guards = vec![down_client];
            // Upload clients rotate; running count is held by the
            // loop task via get_client picks. Count download only
            // here plus one slot on the upload manager's first pick
            // is approximated by the loop holding Arc references.
            let _ = &mut guards;
            Ok(bridge_exchange(up_near, down_ex.response, guards))
        }
        Mode::Auto => unreachable!("client_mode resolves auto"),
    }
}

async fn packet_up_loop(
    cfg: XhttpConfig,
    manager: Arc<XmuxManager>,
    authority: String,
    scheme: &'static str,
    session: String,
    up: &mut ChanStream,
) {
    let mut max_post = cfg.sc_max_each_post().rand().max(1) as usize;
    if matches!(cfg.uplink_data_placement.as_str(), "header" | "cookie") {
        // Data rides in headers/cookies: one post must fit the
        // header budget, so bound it by uplinkChunkSize (base64
        // expands 4/3; chunk size is the encoded budget).
        let chunk = cfg.uplink_chunk().rand().max(64) as usize;
        max_post = max_post.min((chunk * 3 / 4).max(64));
    }
    let interval = cfg.sc_min_posts_interval();
    let mut seq: u64 = 0;
    let mut last_write: Option<std::time::Instant> = None;
    let mut client: Option<RunningGuard> = None;
    let mut buf = vec![0u8; max_post.min(4 * 1024 * 1024)];
    // Batching: read up to max_post, but do not wait to fill it.
    let mut pending: Vec<u8> = Vec::new();
    'outer: loop {
        if pending.is_empty() {
            match up.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
            // Opportunistically coalesce already-available bytes.
            while pending.len() < max_post {
                let want = (max_post - pending.len()).min(buf.len());
                match tokio::time::timeout(
                    std::time::Duration::from_millis(1),
                    up.read(&mut buf[..want]),
                )
                .await
                {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        let chunk = buf[..n].to_vec();
                        pending.extend_from_slice(&chunk);
                    }
                    Err(_) => break,
                }
            }
        }
        let chunk: Vec<u8> = pending.drain(..pending.len().min(max_post)).collect();
        if interval.from > 0 {
            if let Some(last) = last_write {
                let want = std::time::Duration::from_millis(interval.rand().max(0) as u64);
                let elapsed = last.elapsed();
                if elapsed < want {
                    tokio::time::sleep(want - elapsed).await;
                }
            }
        }
        // Rotate xmux client when requests/reusable window exhausted.
        let rotate = match &client {
            None => true,
            Some(c) => {
                c.left_requests.load(std::sync::atomic::Ordering::SeqCst) <= 0
                    || c.unreusable_at
                        .map(|t| std::time::Instant::now() > t)
                        .unwrap_or(false)
                    || c.conn.is_closed()
            }
        };
        if rotate {
            match manager.get_client().await {
                Ok(c) => {
                    client = Some(c);
                }
                Err(e) => {
                    tracing::debug!("xhttp packet-up: no client: {e}");
                    break 'outer;
                }
            }
        }
        last_write = Some(std::time::Instant::now());
        let c = client.as_ref().unwrap().0.clone();
        // Budget accounting lives in post_packet_inner via
        // request_counted: first post, retry post and EOF post
        // each consume one hMaxRequestTimes unit on the client
        // actually used (XHTTP-01).
        if post_packet(&cfg, &c, &authority, scheme, &session, seq, &chunk).await
            != PostOutcome::Sent(true)
        {
            // One retry on a fresh client, same seq (server dedups
            // by seq; a duplicate already-queued packet is dropped
            // server-side). Also covers BudgetExhausted: the
            // exhausted client is dropped and get_client's retain
            // removes it, so the retry lands on another connection.
            client = None;
            match manager.get_client().await {
                Ok(guard) => {
                    if post_packet(&cfg, &guard.0, &authority, scheme, &session, seq, &chunk).await
                        != PostOutcome::Sent(true)
                    {
                        break 'outer;
                    }
                    client = Some(guard);
                }
                Err(_) => break 'outer,
            }
        }
        seq = seq.wrapping_add(1);
    }
    // No EOF packet in Xray packet-up: upload end is signalled by
    // the download leg closing / session idle. Our server also
    // accepts the legacy X-Xhttp-Eof marker; send an empty final
    // packet with it so half-close propagates promptly to our own
    // server while Xray servers just queue an empty packet.
    if let Some(c) = client {
        // EOF is a real request on the connection and consumes
        // budget like any post. With hMaxRequestTimes=1 the last
        // data post already spent it, so rotate to a fresh client
        // instead of overshooting the limit on this connection.
        // Giving up is safe: the EOF marker is our own legacy
        // half-close hint, Xray servers ignore the empty packet.
        if post_packet_eof(&cfg, &c.0, &authority, scheme, &session, seq).await
            == PostOutcome::BudgetExhausted
        {
            drop(c);
            if let Ok(fresh) = manager.get_client().await {
                let _ = post_packet_eof(&cfg, &fresh.0, &authority, scheme, &session, seq).await;
            }
        }
    }
}

/// Outcome of one packet-up post attempt. `BudgetExhausted`
/// means nothing was sent because the client's hMaxRequestTimes
/// budget was already spent; `Sent(false)` means the request was
/// attempted (and counted) but failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostOutcome {
    Sent(bool),
    BudgetExhausted,
}

async fn post_packet(
    cfg: &XhttpConfig,
    client: &XmuxClient,
    authority: &str,
    scheme: &str,
    session: &str,
    seq: u64,
    data: &[u8],
) -> PostOutcome {
    post_packet_inner(cfg, client, authority, scheme, session, seq, Some(data)).await
}

async fn post_packet_eof(
    cfg: &XhttpConfig,
    client: &XmuxClient,
    authority: &str,
    scheme: &str,
    session: &str,
    seq: u64,
) -> PostOutcome {
    post_packet_inner(cfg, client, authority, scheme, session, seq, None).await
}

async fn post_packet_inner(
    cfg: &XhttpConfig,
    client: &XmuxClient,
    authority: &str,
    scheme: &str,
    session: &str,
    seq: u64,
    payload: Option<&[u8]>,
) -> PostOutcome {
    use base64::Engine;
    let (data, eof) = match payload {
        Some(d) => (d, false),
        None => (&[][..], true),
    };
    let mut extra: Vec<(String, String)> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    match cfg.uplink_data_placement.as_str() {
        "header" | "cookie" => {
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
            let chunk_size = cfg.uplink_chunk().rand().max(64) as usize;
            let mut i = 0;
            let mut rest = encoded.as_str();
            while !rest.is_empty() {
                let take = chunk_size.min(rest.len());
                let (chunk, tail) = rest.split_at(take);
                if cfg.uplink_data_placement == "header" {
                    extra.push((
                        format!("{}-{i}", cfg.uplink_data_key).to_lowercase(),
                        chunk.to_string(),
                    ));
                } else {
                    extra.push((
                        "cookie".into(),
                        format!("{}_{i}={chunk}", cfg.uplink_data_key),
                    ));
                }
                rest = tail;
                i += 1;
            }
            if data.is_empty() && cfg.uplink_data_placement == "header" {
                // Empty packet: no data headers (server reads empty).
            }
        }
        _ => {
            body = data.to_vec();
            extra.push(("content-type".into(), "application/octet-stream".into()));
        }
    }
    if eof {
        extra.push(("x-xhttp-eof".into(), "1".into()));
    }
    let req = build_request(
        cfg,
        &cfg.uplink_http_method,
        authority,
        scheme,
        session,
        Some(seq),
        false,
        &extra,
    );
    let is_h1 = matches!(client.conn, ClientConn::H1(_));
    let packet_len = if is_h1
        && cfg.uplink_data_placement != "header"
        && cfg.uplink_data_placement != "cookie"
    {
        Some(body.len())
    } else if is_h1 {
        Some(0)
    } else {
        None
    };
    let end_of_stream = body.is_empty() && !is_h1;
    // Unified counted entry: consumes one hMaxRequestTimes unit
    // before sending; budget exhaustion sends nothing.
    let ex = match tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client.request_counted(req, end_of_stream, packet_len),
    )
    .await
    {
        Ok(Ok(Some(ex))) => ex,
        Ok(Ok(None)) => return PostOutcome::BudgetExhausted,
        Ok(Err(e)) => {
            tracing::debug!("xhttp packet-up request failed: {e}");
            return PostOutcome::Sent(false);
        }
        Err(_) => {
            tracing::debug!("xhttp packet-up request deadline");
            return PostOutcome::Sent(false);
        }
    };
    let mut send = ex.send_body;
    if !body.is_empty() && send.write_all(&body).await.is_err() {
        return PostOutcome::Sent(false);
    }
    let _ = send.shutdown().await;
    drop(send);
    match tokio::time::timeout(std::time::Duration::from_secs(30), ex.response).await {
        Ok(Ok((head, mut resp_body))) => {
            // Drain bounded response body so H1 conn can be reused /
            // H2 stream completes.
            let mut sink = tokio::io::sink();
            let mut limited = tokio::io::AsyncReadExt::take(&mut resp_body, 1024 * 1024);
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::io::copy(&mut limited, &mut sink),
            )
            .await;
            PostOutcome::Sent(head.status == 200)
        }
        _ => PostOutcome::Sent(false),
    }
}

/// Legacy wrap over an already-connected stream (transport::wrap_client
/// path). TLS was already done by the caller; `_tls_cfg`/`_sni` may
/// be injected in cfg for redialling extra H1 legs. H3 is impossible
/// here (stream is TCP) and errors explicitly.
pub async fn wrap_client(stream: BoxStream, cfg_value: &Value, server: &Addr) -> Result<BoxStream> {
    let cfg = parse_config(cfg_value)?;
    let tls_cfg = cfg_value.get("_tls_cfg").cloned().unwrap_or(Value::Null);
    let version = decide_version(&tls_cfg)?;
    if version == HttpVersion::H3 {
        return Err(anyhow!(
            "xhttp: alpn h3 requires QUIC dial, cannot wrap an existing TCP stream"
        ));
    }
    let reality = crate::reality::reality_enabled_strict(&tls_cfg)?;
    let mode = cfg.client_mode(reality);
    let authority = authority_of(&cfg, &tls_cfg, server)?;
    let scheme = scheme_of(&tls_cfg)?;
    let session = if mode == Mode::StreamOne {
        String::new()
    } else {
        cfg.generate_session_id()
    };
    // Build a one-off (non-pooled) connection from the given stream.
    let conn: ClientConn = match version {
        HttpVersion::H2 | HttpVersion::Auto => {
            // Caller negotiated TLS with xhttp ALPN defaults; if it
            // picked http/1.1 we cannot know here. Auto over a
            // pre-dialed stream assumes H2 (documented); pin
            // alpn=["http/1.1"] for H1.
            if version == HttpVersion::Auto
                && !tls_cfg.is_null()
                && crate::tls_util::tls_enabled_strict(&tls_cfg)?
                && crate::tls_util::alpn_list_strict(&tls_cfg)?.is_empty()
            {
                // No ALPN was offered by legacy caller: peer speaks
                // H1. Preserve legacy behaviour.
                ClientConn::H1(Arc::new(H1Dialer {
                    server: server.clone(),
                    tls_cfg: tls_cfg.clone(),
                    pool: Mutex::new(vec![stream]),
                }))
            } else {
                ClientConn::H2(
                    crate::h2conn::H2ClientConn::connect_with_params(stream, cfg.h2_conn_params())
                        .await?,
                )
            }
        }
        _ => ClientConn::H1(Arc::new(H1Dialer {
            server: server.clone(),
            tls_cfg: tls_cfg.clone(),
            pool: Mutex::new(vec![stream]),
        })),
    };
    let client = Arc::new(XmuxClient {
        conn,
        running: std::sync::atomic::AtomicI32::new(0),
        left_usage: Mutex::new(-1),
        left_requests: std::sync::atomic::AtomicI64::new(i64::MAX / 2),
        unreusable_at: None,
        not_used: std::sync::atomic::AtomicBool::new(false),
    });
    match mode {
        Mode::StreamOne => {
            client.add_running();
            let guard = RunningGuard(client);
            let req = build_request(
                &cfg,
                &cfg.uplink_http_method,
                &authority,
                scheme,
                "",
                None,
                true,
                &[],
            );
            let ex = guard
                .request_counted(req, false, None)
                .await?
                .ok_or_else(|| anyhow!("xhttp: wrap_client request budget exhausted"))?;
            Ok(bridge_exchange(ex.send_body, ex.response, vec![guard]))
        }
        Mode::StreamUp => {
            client.add_running();
            let up_guard = RunningGuard(client);
            let (down_guard_opt, down_ex) = if let Some(d) = &cfg.download_settings {
                let down_cfg = parse_config(&d.transport)?;
                let down_manager = get_manager(&d.transport, &d.tls, &d.server)?;
                let down_authority = authority_of(&down_cfg, &d.tls, &d.server)?;
                let down_req = build_request(
                    &down_cfg,
                    "GET",
                    &down_authority,
                    scheme_of(&d.tls)?,
                    &session,
                    None,
                    false,
                    &[],
                );
                let (down_client, down_ex) = down_manager
                    .request_with_fresh_client(down_req, true, None)
                    .await?;
                (Some(down_client), down_ex)
            } else {
                let down_req =
                    build_request(&cfg, "GET", &authority, scheme, &session, None, false, &[]);
                let down_ex = up_guard
                    .request_counted(down_req, true, None)
                    .await?
                    .ok_or_else(|| anyhow!("xhttp: wrap_client request budget exhausted"))?;
                (None, down_ex)
            };
            drop(down_ex.send_body);
            let up_req = build_request(
                &cfg,
                &cfg.uplink_http_method,
                &authority,
                scheme,
                &session,
                None,
                true,
                &[],
            );
            // Upload stays on the caller-supplied stream (when
            // downloadSettings is absent and H1 is used, H1Dialer
            // dials fresh for the second stream exchange).
            let up_ex = up_guard
                .request_counted(up_req, false, None)
                .await?
                .ok_or_else(|| anyhow!("xhttp: wrap_client request budget exhausted"))?;
            tokio::spawn(async move {
                if let Ok((_h, mut body)) = up_ex.response.await {
                    let mut sink = tokio::io::sink();
                    let mut limited = tokio::io::AsyncReadExt::take(&mut body, 64 * 1024 * 1024);
                    // Bounded in bytes and time: slow-drip padding
                    // must not pin this task forever.
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3600),
                        tokio::io::copy(&mut limited, &mut sink),
                    )
                    .await;
                }
            });
            let mut guards = Vec::with_capacity(2);
            if let Some(down_guard) = down_guard_opt {
                guards.push(down_guard);
            }
            guards.push(up_guard);
            Ok(bridge_exchange(up_ex.send_body, down_ex.response, guards))
        }
        Mode::PacketUp => {
            let (down_guard, down_ex) = if let Some(d) = &cfg.download_settings {
                let down_cfg = parse_config(&d.transport)?;
                let down_manager = get_manager(&d.transport, &d.tls, &d.server)?;
                let down_authority = authority_of(&down_cfg, &d.tls, &d.server)?;
                let down_req = build_request(
                    &down_cfg,
                    "GET",
                    &down_authority,
                    scheme_of(&d.tls)?,
                    &session,
                    None,
                    false,
                    &[],
                );
                down_manager
                    .request_with_fresh_client(down_req, true, None)
                    .await?
            } else {
                client.add_running();
                let down_guard = RunningGuard(client.clone());
                let down_req =
                    build_request(&cfg, "GET", &authority, scheme, &session, None, false, &[]);
                let down_ex = down_guard
                    .request_counted(down_req, true, None)
                    .await?
                    .ok_or_else(|| anyhow!("xhttp: wrap_client request budget exhausted"))?;
                (down_guard, down_ex)
            };
            drop(down_ex.send_body);
            let (up_near, mut up_far) = chan_pair();
            let manager = Arc::new(XmuxManager {
                cfg: cfg.clone(),
                tls_cfg: tls_cfg.clone(),
                server: server.clone(),
                version,
                concurrency: 0,
                connections: 0,
                clients: Mutex::new((vec![client], 0)),
            });
            let packet_task = tokio::spawn(async move {
                packet_up_loop(cfg, manager, authority, scheme, session, &mut up_far).await;
            });
            let packet_abort = packet_task.abort_handle();
            let up_near: BoxStream = Box::pin(GuardStream {
                inner: Box::pin(up_near),
                on_drop: Some(Box::new(move || packet_abort.abort())),
            });
            Ok(bridge_exchange(up_near, down_ex.response, vec![down_guard]))
        }
        Mode::Auto => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Server: session registry + request handler
// ---------------------------------------------------------------------------

const SESSION_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SESSIONS: usize = 512;
#[cfg(not(test))]
const STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);
const SESSION_IDLE: std::time::Duration = std::time::Duration::from_secs(900);
const SLICE_BYTES: usize = 16 * 1024;

enum SessionEvent {
    Upload(u64, Vec<u8>, ChunkReservation),
    /// stream-up leg bytes, delivered in arrival order (no seq).
    InlineUpload(Vec<u8>, ChunkReservation),
    Eof,
    EofAt(u64),
    UploadLegDropped,
    DownloadDone,
    Kill,
}

struct Session {
    up_tx: tokio::sync::mpsc::Sender<SessionEvent>,
    down_rx: Option<tokio::sync::mpsc::Receiver<(Vec<u8>, ChunkReservation)>>,
    near: Option<BoxStream>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    queued_notify: Arc<tokio::sync::Notify>,
    activity: Arc<std::sync::atomic::AtomicU64>,
    stream_up_taken: Arc<std::sync::atomic::AtomicBool>,
    get_taken: Arc<std::sync::atomic::AtomicBool>,
    token: Arc<()>,
}

fn session_registry() -> &'static Mutex<HashMap<String, Session>> {
    static REG: OnceLock<Mutex<HashMap<String, Session>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

struct SessionHandle {
    up_tx: tokio::sync::mpsc::Sender<SessionEvent>,
    down_rx: Option<tokio::sync::mpsc::Receiver<(Vec<u8>, ChunkReservation)>>,
    near: Option<BoxStream>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    queued_notify: Arc<tokio::sync::Notify>,
    activity: Arc<std::sync::atomic::AtomicU64>,
    stream_up_taken: Arc<std::sync::atomic::AtomicBool>,
    get_taken: Arc<std::sync::atomic::AtomicBool>,
}

/// Reserve per-session queued bytes (in addition to the global
/// relay buffer budget carried by BufferReservation).
fn session_reserve(
    queued: &Arc<std::sync::atomic::AtomicUsize>,
    n: usize,
) -> Option<SessionReservation> {
    use std::sync::atomic::Ordering::SeqCst;
    queued
        .try_update(SeqCst, SeqCst, |cur| {
            // One oversized packet (scMaxEachPostBytes above the
            // queue cap) is allowed when the queue is empty;
            // otherwise the byte cap applies.
            cur.checked_add(n)
                .filter(|&v| v <= SESSION_QUEUE_BYTES || cur == 0)
        })
        .ok()?;
    Some(SessionReservation {
        queued: queued.clone(),
        n,
    })
}

struct SessionReservation {
    queued: Arc<std::sync::atomic::AtomicUsize>,
    n: usize,
}
impl Drop for SessionReservation {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::SeqCst;
        let _ = self
            .queued
            .try_update(SeqCst, SeqCst, |cur| Some(cur.saturating_sub(self.n)));
    }
}

/// Combined reservation: global relay budget + per-session cap.
/// Stored inside BufferReservation slot by leaking the session part
/// into a wrapper type alias is not possible, so SessionEvent
/// carries the global reservation and the session reservation is
/// merged by charging session bytes through a side channel: we
/// instead wrap both in one struct via a thread-local-free trick —
/// see `reserve_chunk`.
struct ChunkReservation {
    _global: crate::relay::BufferReservation,
    _session: SessionReservation,
}

fn reserve_chunk(
    queued: &Arc<std::sync::atomic::AtomicUsize>,
    payload: usize,
) -> Option<ChunkReservation> {
    // Charge at least 4 KiB against the global budget: the relay
    // budget exempts sub-4KiB reservations, and stacking many
    // small xhttp chunks must not bypass it.
    let charge = payload.saturating_add(512).max(4096);
    let session = session_reserve(queued, payload.saturating_add(512))?;
    let global = crate::relay::try_reserve_buffer(charge)?;
    Some(ChunkReservation {
        _global: global,
        _session: session,
    })
}

async fn reserve_chunk_wait(
    queued: &Arc<std::sync::atomic::AtomicUsize>,
    notify: &Arc<tokio::sync::Notify>,
    payload: usize,
) -> Option<ChunkReservation> {
    let deadline = tokio::time::Instant::now() + STALL_TIMEOUT;
    loop {
        if let Some(r) = reserve_chunk(queued, payload) {
            return Some(r);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Re-check after enabling to avoid missed wakeup.
        if let Some(r) = reserve_chunk(queued, payload) {
            return Some(r);
        }
        // Also wake periodically: failure may be the global relay
        // budget, whose releases do not notify this session.
        let wake =
            (tokio::time::Instant::now() + std::time::Duration::from_millis(50)).min(deadline);
        let _ = tokio::time::timeout_at(wake, notified).await;
    }
}

fn get_or_create_session(
    key: &str,
    take_down: bool,
    max_buffered_posts: usize,
) -> Option<SessionHandle> {
    let mut reg = session_registry().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = reg.get_mut(key) {
        return Some(SessionHandle {
            up_tx: entry.up_tx.clone(),
            down_rx: if take_down {
                entry.down_rx.take()
            } else {
                None
            },
            near: entry.near.take(),
            queued_bytes: entry.queued_bytes.clone(),
            queued_notify: entry.queued_notify.clone(),
            activity: entry.activity.clone(),
            stream_up_taken: entry.stream_up_taken.clone(),
            get_taken: entry.get_taken.clone(),
        });
    }
    if reg.len() >= MAX_SESSIONS {
        return None;
    }
    let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<SessionEvent>(64);
    let (down_tx, down_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, ChunkReservation)>(64);
    let (near, far) = tokio::io::duplex(SLICE_BYTES);
    let token = Arc::new(());
    let queued_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let queued_notify = Arc::new(tokio::sync::Notify::new());
    let activity = Arc::new(std::sync::atomic::AtomicU64::new(
        crate::relay::monotonic_ms(),
    ));
    let stream_up_taken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let get_taken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    reg.insert(
        key.to_string(),
        Session {
            up_tx: up_tx.clone(),
            down_rx: Some(down_rx),
            near: Some(Box::pin(near)),
            queued_bytes: queued_bytes.clone(),
            queued_notify: queued_notify.clone(),
            activity: activity.clone(),
            stream_up_taken: stream_up_taken.clone(),
            get_taken: get_taken.clone(),
            token: token.clone(),
        },
    );
    let key_owned = key.to_string();
    tokio::spawn(async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        // Download producer: near -> down channel, budgeted.
        let down_task = {
            let queued_bytes = queued_bytes.clone();
            let queued_notify = queued_notify.clone();
            let activity = activity.clone();
            let up_tx = up_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; SLICE_BYTES];
                let mut fatal = false;
                loop {
                    match far_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            activity.store(
                                crate::relay::monotonic_ms(),
                                std::sync::atomic::Ordering::Relaxed,
                            );
                            let Some(reservation) =
                                reserve_chunk_wait(&queued_bytes, &queued_notify, n).await
                            else {
                                fatal = true;
                                break;
                            };
                            match tokio::time::timeout(
                                STALL_TIMEOUT,
                                down_tx.send((buf[..n].to_vec(), reservation)),
                            )
                            .await
                            {
                                Ok(Ok(())) => {
                                    activity.store(
                                        crate::relay::monotonic_ms(),
                                        std::sync::atomic::Ordering::Relaxed,
                                    );
                                    queued_notify.notify_waiters();
                                }
                                _ => {
                                    fatal = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = up_tx
                    .send(if fatal {
                        SessionEvent::Kill
                    } else {
                        SessionEvent::DownloadDone
                    })
                    .await;
            })
        };
        let down_abort = crate::transport::AbortOnDrop(down_task);
        // Upload consumer with packet-up reordering.
        let mut next_seq: u64 = 0;
        let mut pending: std::collections::BTreeMap<u64, (Vec<u8>, ChunkReservation)> =
            Default::default();
        let mut last_drain = tokio::time::Instant::now();
        let mut upload_done = false;
        let mut download_done = false;
        let mut upload_started = false;
        let mut pending_eof: Option<u64> = None;
        'session: loop {
            let tick = STALL_TIMEOUT.min(std::time::Duration::from_secs(30));
            let ev = match tokio::time::timeout(tick, up_rx.recv()).await {
                Ok(Some(ev)) => Some(ev),
                Ok(None) => break 'session,
                Err(_) => None,
            };
            if let Some(ev) = ev {
                match ev {
                    SessionEvent::Kill => break 'session,
                    SessionEvent::Eof => {
                        upload_done = true;
                        let _ = far_w.shutdown().await;
                        if download_done {
                            break 'session;
                        }
                    }
                    SessionEvent::EofAt(seq) => {
                        if next_seq > seq {
                            upload_done = true;
                            let _ = far_w.shutdown().await;
                            if download_done {
                                break 'session;
                            }
                        } else {
                            pending_eof = Some(seq);
                        }
                    }
                    SessionEvent::UploadLegDropped => {
                        if download_done {
                            break 'session;
                        }
                    }
                    SessionEvent::DownloadDone => {
                        download_done = true;
                        if upload_done
                            || (!upload_started
                                && !stream_up_taken.load(std::sync::atomic::Ordering::SeqCst))
                        {
                            // Download ended and no upload leg ever
                            // arrived: nothing can revive this
                            // session (unauthenticated GET shells
                            // must not pin registry slots).
                            break 'session;
                        }
                    }
                    SessionEvent::InlineUpload(data, reservation) => {
                        upload_started = true;
                        if !write_stall(&mut far_w, &data).await {
                            break 'session;
                        }
                        last_drain = tokio::time::Instant::now();
                        activity.store(
                            crate::relay::monotonic_ms(),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        drop(reservation);
                        queued_notify.notify_waiters();
                    }
                    SessionEvent::Upload(seq, data, reservation) => {
                        upload_started = true;
                        if seq < next_seq || pending.contains_key(&seq) {
                            // Duplicate (retry): drop, never replace
                            // the already-queued packet.
                            drop((data, reservation));
                            queued_notify.notify_waiters();
                        } else {
                            if pending.is_empty() && seq != next_seq {
                                last_drain = tokio::time::Instant::now();
                            }
                            pending.insert(seq, (data, reservation));
                            if pending.len() > max_buffered_posts {
                                // scMaxBufferedPosts exceeded: tear
                                // down (Xray uploadQueue behaviour).
                                break 'session;
                            }
                            while let Some((d, r)) = pending.remove(&next_seq) {
                                if !write_stall(&mut far_w, &d).await {
                                    break 'session;
                                }
                                next_seq = next_seq.wrapping_add(1);
                                last_drain = tokio::time::Instant::now();
                                activity.store(
                                    crate::relay::monotonic_ms(),
                                    std::sync::atomic::Ordering::Relaxed,
                                );
                                drop(r);
                                queued_notify.notify_waiters();
                            }
                            if let Some(eseq) = pending_eof {
                                if next_seq > eseq {
                                    pending_eof = None;
                                    upload_done = true;
                                    let _ = far_w.shutdown().await;
                                    if download_done {
                                        break 'session;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let now = tokio::time::Instant::now();
            if !pending.is_empty() && now.duration_since(last_drain) >= STALL_TIMEOUT {
                break 'session;
            }
            // Idle reaping only for sessions whose legs were never
            // claimed; an established proxied connection may idle
            // arbitrarily long (SSH/IMAP style).
            let claimed = get_taken.load(std::sync::atomic::Ordering::SeqCst)
                || stream_up_taken.load(std::sync::atomic::Ordering::SeqCst);
            let idle_ms = crate::relay::monotonic_ms()
                .saturating_sub(activity.load(std::sync::atomic::Ordering::Relaxed));
            let idle_cap = if claimed && !download_done && !upload_done {
                24 * 3600 * 1000u64
            } else {
                SESSION_IDLE.as_millis() as u64
            };
            if idle_ms >= idle_cap {
                break 'session;
            }
        }
        drop(pending);
        let _ = far_w.shutdown().await;
        drop(down_abort);
        let mut reg = session_registry().lock().unwrap_or_else(|e| e.into_inner());
        if reg
            .get(&key_owned)
            .map(|e| Arc::ptr_eq(&e.token, &token))
            .unwrap_or(false)
        {
            reg.remove(&key_owned);
        }
    });
    let entry = reg.get_mut(key)?;
    Some(SessionHandle {
        up_tx: entry.up_tx.clone(),
        down_rx: if take_down {
            entry.down_rx.take()
        } else {
            None
        },
        near: entry.near.take(),
        queued_bytes: entry.queued_bytes.clone(),
        queued_notify: entry.queued_notify.clone(),
        activity: entry.activity.clone(),
        stream_up_taken: entry.stream_up_taken.clone(),
        get_taken: entry.get_taken.clone(),
    })
}

async fn write_stall<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> bool {
    let deadline = tokio::time::Instant::now()
        + STALL_TIMEOUT
        + std::time::Duration::from_secs((data.len() as u64 / 1024).min(120));
    let mut off = 0;
    while off < data.len() {
        let end = (off + SLICE_BYTES).min(data.len());
        match tokio::time::timeout_at(deadline, w.write(&data[off..end])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => off += n,
        }
    }
    matches!(
        tokio::time::timeout_at(deadline, w.flush()).await,
        Ok(Ok(()))
    )
}

/// Callback invoked once per new logical session (stream-one
/// request or download GET that creates the session). The stream
/// is the proxied connection (upload = read, download = write).
pub type SessionCallback = Arc<dyn Fn(BoxStream) + Send + Sync>;

fn respond_status(ex: ServerExchange, cfg: &XhttpConfig, status: u16) {
    let mut headers = padding_response_headers(cfg);
    headers.push(("cache-control".into(), "no-store".into()));
    if let Ok(mut body) = (ex.respond)(status, headers) {
        tokio::spawn(async move {
            let _ = body.shutdown().await;
        });
    }
}

fn host_matches(authority: &str, configured: &str) -> bool {
    let strip_port = |h: &str| -> String {
        if let Some(rest) = h.strip_prefix('[') {
            if let Some((ip, _)) = rest.split_once(']') {
                return ip.to_string();
            }
        }
        match h.rsplit_once(':') {
            Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_string(),
            _ => h.to_string(),
        }
    };
    strip_port(authority).eq_ignore_ascii_case(&strip_port(configured))
}

/// Handle one HTTP request (any version) for an xhttp inbound.
/// `scope` namespaces sessions per inbound; `on_session` receives
/// each new logical connection exactly once.
pub fn handle_request(
    cfg: Arc<XhttpConfig>,
    scope: String,
    on_session: SessionCallback,
    ex: ServerExchange,
) {
    tokio::spawn(async move {
        handle_request_inner(cfg, scope, on_session, ex).await;
    });
}

async fn handle_request_inner(
    cfg: Arc<XhttpConfig>,
    scope: String,
    on_session: SessionCallback,
    ex: ServerExchange,
) {
    let req = &ex.request;
    // Host validation (Xray hub).
    if !cfg.host.is_empty() && !host_matches(&req.authority, &cfg.host) {
        respond_status(ex, &cfg, 404);
        return;
    }
    let base = cfg.normalized_path();
    let path_only = req.path.split('?').next().unwrap_or("/");
    let base_trimmed = base.trim_end_matches('/');
    if path_only != base_trimmed && !path_only.starts_with(&format!("{base_trimmed}/")) {
        respond_status(ex, &cfg, 404);
        return;
    }
    // CORS preflight.
    if req.method == "OPTIONS"
        && header_get(&req.headers, "access-control-request-method").is_some()
    {
        let mut headers = padding_response_headers(&cfg);
        headers.push(("access-control-allow-origin".into(), "*".into()));
        headers.push(("access-control-allow-methods".into(), "*".into()));
        headers.push(("access-control-allow-headers".into(), "*".into()));
        if let Ok(mut body) = (ex.respond)(200, headers) {
            let _ = body.shutdown().await;
        }
        return;
    }
    let padding = extract_padding(&cfg, req);
    if !padding_valid(&cfg, &padding) {
        respond_status(ex, &cfg, 400);
        return;
    }
    let obfs_accepted = cfg.x_padding_obfs_mode && !padding.is_empty();
    let (session_id, seq_str) = extract_meta(&cfg, req);
    if session_id.is_empty() && !matches!(cfg.mode, Mode::Auto | Mode::StreamOne | Mode::StreamUp) {
        respond_status(ex, &cfg, 400);
        return;
    }
    if session_id.len() > 128 {
        respond_status(ex, &cfg, 400);
        return;
    }
    let is_uplink = req.method != "GET" || !seq_str.is_empty();

    if is_uplink && !session_id.is_empty() {
        let key = format!("{scope}\0{session_id}");
        if seq_str.is_empty() {
            // stream-up upload leg
            if !matches!(cfg.mode, Mode::Auto | Mode::StreamUp) {
                respond_status(ex, &cfg, 400);
                return;
            }
            let Some(handle) = get_or_create_session(&key, false, cfg.sc_max_buffered()) else {
                respond_status(ex, &cfg, 503);
                return;
            };
            if handle
                .stream_up_taken
                .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                respond_status(ex, &cfg, 409);
                return;
            }
            if let Some(near) = handle.near {
                on_session(near);
            }
            let mut headers = padding_response_headers(&cfg);
            headers.push(("x-accel-buffering".into(), "no".into()));
            headers.push(("cache-control".into(), "no-store".into()));
            let ServerExchange {
                request,
                mut recv_body,
                respond,
            } = ex;
            let Ok(mut resp_body) = respond(200, headers) else {
                return;
            };
            // scStreamUpServerSecs periodic padding on the
            // stream-up response (discarded by client).
            let secs = cfg.sc_stream_up_secs();
            let pad_task = if (header_get(&request.headers, "referer").is_some() || obfs_accepted)
                && secs.to > 0
            {
                let cfg2 = cfg.clone();
                Some(tokio::spawn(async move {
                    loop {
                        let wait = secs.rand().max(1) as u64;
                        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                        let pad =
                            generate_padding(&cfg2.x_padding_method, cfg2.padding_range().rand());
                        if resp_body.write_all(pad.as_bytes()).await.is_err()
                            || resp_body.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }))
            } else {
                tokio::spawn(async move {
                    let _ = resp_body.shutdown().await;
                });
                None
            };
            let taken = handle.stream_up_taken.clone();
            let mut delivered_any = false;
            let mut clean_eof = false;
            let mut fatal = false;
            let mut buf = vec![0u8; SLICE_BYTES];
            loop {
                let Some(reservation) =
                    reserve_chunk_wait(&handle.queued_bytes, &handle.queued_notify, SLICE_BYTES)
                        .await
                else {
                    fatal = true;
                    break;
                };
                match tokio::time::timeout(STALL_TIMEOUT, recv_body.read(&mut buf)).await {
                    Ok(Ok(0)) => {
                        clean_eof = true;
                        break;
                    }
                    Ok(Ok(n)) => {
                        let data = buf[..n].to_vec();
                        let sent = tokio::time::timeout(
                            STALL_TIMEOUT,
                            handle
                                .up_tx
                                .send(SessionEvent::InlineUpload(data, reservation)),
                        )
                        .await;
                        if !matches!(sent, Ok(Ok(()))) {
                            fatal = true;
                            break;
                        }
                        delivered_any = true;
                        handle.activity.store(
                            crate::relay::monotonic_ms(),
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                    Ok(Err(_)) => break, // leg dropped
                    Err(_) => break,     // stall: leg dropped at slice boundary
                }
            }
            if let Some(t) = pad_task {
                t.abort();
            }
            if clean_eof {
                let _ =
                    tokio::time::timeout(STALL_TIMEOUT, handle.up_tx.send(SessionEvent::Eof)).await;
            } else if fatal {
                let _ = delivered_any;
                let _ = handle.up_tx.send(SessionEvent::Kill).await;
            } else {
                taken.store(false, std::sync::atomic::Ordering::SeqCst);
                let _ = handle.up_tx.send(SessionEvent::UploadLegDropped).await;
            }
            return;
        }
        // packet-up
        if !matches!(cfg.mode, Mode::Auto | Mode::PacketUp) {
            respond_status(ex, &cfg, 400);
            return;
        }
        let Ok(seq) = seq_str.parse::<u64>() else {
            respond_status(ex, &cfg, 400);
            return;
        };
        let Some(handle) = get_or_create_session(&key, false, cfg.sc_max_buffered()) else {
            respond_status(ex, &cfg, 503);
            return;
        };
        if let Some(near) = handle.near {
            on_session(near);
        }
        let max_post = cfg.sc_max_each_post().to.max(0) as usize;
        let ServerExchange {
            request,
            mut recv_body,
            respond,
        } = ex;
        // Reserve budget BEFORE buffering the packet body, so the
        // read phase is charged against session/global budgets.
        let Some(reservation) =
            reserve_chunk_wait(&handle.queued_bytes, &handle.queued_notify, max_post).await
        else {
            let mut headers = padding_response_headers(&cfg);
            headers.push(("cache-control".into(), "no-store".into()));
            if let Ok(mut b) = respond(503, headers) {
                let _ = b.shutdown().await;
            }
            return;
        };
        // Uplink data placement payloads.
        let mut payload: Vec<u8> = Vec::new();
        let placement = cfg.uplink_data_placement.as_str();
        if placement == "auto" || placement == "header" {
            use base64::Engine;
            let mut encoded = String::new();
            for i in 0.. {
                match header_get(&request.headers, &format!("{}-{i}", cfg.uplink_data_key)) {
                    Some(chunk) => encoded.push_str(chunk),
                    None => break,
                }
                if encoded.len() > (max_post * 4 / 3 + 1024) {
                    break;
                }
            }
            if !encoded.is_empty() {
                match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&encoded) {
                    Ok(data) => payload.extend_from_slice(&data),
                    Err(_) => {
                        let mut headers = padding_response_headers(&cfg);
                        headers.push(("cache-control".into(), "no-store".into()));
                        if let Ok(mut b) = respond(400, headers) {
                            let _ = b.shutdown().await;
                        }
                        return;
                    }
                }
            }
        }
        if placement == "auto" || placement == "cookie" {
            use base64::Engine;
            let mut encoded = String::new();
            for i in 0.. {
                match cookie_get(&request.headers, &format!("{}_{i}", cfg.uplink_data_key)) {
                    Some(chunk) => encoded.push_str(&chunk),
                    None => break,
                }
                if encoded.len() > (max_post * 4 / 3 + 1024) {
                    break;
                }
            }
            if !encoded.is_empty() {
                match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&encoded) {
                    Ok(data) => payload.extend_from_slice(&data),
                    Err(_) => {
                        let mut headers = padding_response_headers(&cfg);
                        headers.push(("cache-control".into(), "no-store".into()));
                        if let Ok(mut b) = respond(400, headers) {
                            let _ = b.shutdown().await;
                        }
                        return;
                    }
                }
            }
        }
        if placement == "auto" || placement == "body" {
            if let Some(cl) = header_get(&request.headers, "content-length")
                .and_then(|v| v.trim().parse::<usize>().ok())
            {
                if cl > max_post {
                    let mut headers = padding_response_headers(&cfg);
                    headers.push(("cache-control".into(), "no-store".into()));
                    if let Ok(mut b) = respond(413, headers) {
                        let _ = b.shutdown().await;
                    }
                    return;
                }
            }
            let mut body = Vec::new();
            let mut buf = vec![0u8; SLICE_BYTES];
            loop {
                match tokio::time::timeout(STALL_TIMEOUT, recv_body.read(&mut buf)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        if body.len() + n > max_post {
                            let mut headers = padding_response_headers(&cfg);
                            headers.push(("cache-control".into(), "no-store".into()));
                            if let Ok(mut b) = respond(413, headers) {
                                let _ = b.shutdown().await;
                            }
                            return;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    _ => {
                        let mut headers = padding_response_headers(&cfg);
                        headers.push(("cache-control".into(), "no-store".into()));
                        if let Ok(mut b) = respond(408, headers) {
                            let _ = b.shutdown().await;
                        }
                        return;
                    }
                }
            }
            payload.extend_from_slice(&body);
        }
        if payload.len() > max_post {
            let mut headers = padding_response_headers(&cfg);
            headers.push(("cache-control".into(), "no-store".into()));
            if let Ok(mut b) = respond(413, headers) {
                let _ = b.shutdown().await;
            }
            return;
        }
        let eof_packet = header_get(&request.headers, "x-xhttp-eof").is_some();
        let queued = tokio::time::timeout(
            STALL_TIMEOUT,
            handle
                .up_tx
                .send(SessionEvent::Upload(seq, payload, reservation)),
        )
        .await;
        let status = if matches!(queued, Ok(Ok(()))) {
            if eof_packet {
                let _ = tokio::time::timeout(
                    STALL_TIMEOUT,
                    handle.up_tx.send(SessionEvent::EofAt(seq)),
                )
                .await;
            }
            200
        } else {
            503
        };
        let mut headers = padding_response_headers(&cfg);
        headers.push(("cache-control".into(), "no-store".into()));
        if let Ok(mut b) = respond(status, headers) {
            let _ = b.shutdown().await;
        }
        return;
    }

    if req.method == "GET" || session_id.is_empty() {
        // stream-down (GET with session) or stream-one (no session)
        let mut headers = padding_response_headers(&cfg);
        headers.push(("x-accel-buffering".into(), "no".into()));
        headers.push(("cache-control".into(), "no-store".into()));
        if !cfg.no_sse_header {
            headers.push(("content-type".into(), "text/event-stream".into()));
        }
        headers.push(("access-control-allow-origin".into(), "*".into()));
        if session_id.is_empty() {
            if !matches!(cfg.mode, Mode::Auto | Mode::StreamOne) {
                respond_status(ex, &cfg, 400);
                return;
            }
            // stream-one: request body = upload, response = download.
            let ServerExchange {
                request: _,
                recv_body,
                respond,
            } = ex;
            let Ok(resp_body) = respond(200, headers) else {
                return;
            };
            let (near, far) = tokio::io::duplex(65536);
            on_session(Box::pin(near));
            let (mut far_r, mut far_w) = tokio::io::split(far);
            let mut recv_body = recv_body;
            let mut resp_body = resp_body;
            let up = async move {
                let mut buf = vec![0u8; SLICE_BYTES];
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(3600),
                        recv_body.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            if far_w.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                let _ = far_w.shutdown().await;
            };
            let down = async move {
                let mut buf = vec![0u8; SLICE_BYTES];
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(3600),
                        far_r.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => {
                            if resp_body.write_all(&buf[..n]).await.is_err()
                                || resp_body.flush().await.is_err()
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                let _ = resp_body.shutdown().await;
            };
            tokio::join!(up, down);
            return;
        }
        let key = format!("{scope}\0{session_id}");
        let Some(handle) = get_or_create_session(&key, true, cfg.sc_max_buffered()) else {
            respond_status(ex, &cfg, 503);
            return;
        };
        if handle
            .get_taken
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            respond_status(ex, &cfg, 403);
            return;
        }
        if let Some(near) = handle.near {
            on_session(near);
        }
        let Some(mut down_rx) = handle.down_rx else {
            respond_status(ex, &cfg, 503);
            return;
        };
        let ServerExchange {
            request: _,
            recv_body: _,
            respond,
        } = ex;
        let Ok(mut resp_body) = respond(200, headers) else {
            let _ = handle.up_tx.send(SessionEvent::Kill).await;
            return;
        };
        let mut stalled = false;
        while let Some((chunk, reservation)) = down_rx.recv().await {
            let written = tokio::time::timeout(STALL_TIMEOUT, async {
                resp_body.write_all(&chunk).await?;
                resp_body.flush().await
            })
            .await;
            drop(reservation);
            handle.queued_notify.notify_waiters();
            if !matches!(written, Ok(Ok(()))) {
                stalled = true;
                break;
            }
            handle.activity.store(
                crate::relay::monotonic_ms(),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        if !stalled {
            let _ = resp_body.shutdown().await;
        }
        let _ = handle.up_tx.send(SessionEvent::DownloadDone).await;
        return;
    }

    respond_status(ex, &cfg, 405);
}

// ---------------------------------------------------------------------------
// HTTP/1.1 server connection
// ---------------------------------------------------------------------------

struct BufferedReader {
    inner: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>,
    buf: Vec<u8>,
    pos: usize,
}

impl BufferedReader {
    fn new(inner: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            buf: prefix,
            pos: 0,
        }
    }
    async fn read_some(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.len());
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos >= self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(n);
        }
        self.inner.read(out).await
    }
    async fn read_exact_buf(&mut self, out: &mut [u8]) -> std::io::Result<()> {
        let mut off = 0;
        while off < out.len() {
            let n = self.read_some(&mut out[off..]).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            off += n;
        }
        Ok(())
    }
    async fn read_head(&mut self, max_bytes: usize) -> Result<Option<String>> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let mut head = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        loop {
            let n = tokio::time::timeout_at(deadline, self.read_some(&mut byte))
                .await
                .map_err(|_| anyhow!("http/1.1 head read deadline"))??;
            if n == 0 {
                if head.is_empty() {
                    return Ok(None);
                }
                return Err(anyhow!("eof reading http/1.1 head"));
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            if head.len() > max_bytes {
                return Err(anyhow!("http/1.1 head too large (>{max_bytes} bytes)"));
            }
        }
        Ok(Some(String::from_utf8_lossy(&head).into_owned()))
    }
    /// Pump framed request body into chan; Ok(true) = clean framing end.
    async fn pump_body(&mut self, headers: &[(String, String)], out: &mut ChanStream) -> bool {
        let te_chunked = header_get(headers, "transfer-encoding")
            .map(|v| v.to_lowercase().contains("chunked"))
            .unwrap_or(false);
        if te_chunked {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            'outer: loop {
                line.clear();
                loop {
                    match tokio::time::timeout(STALL_TIMEOUT, self.read_some(&mut byte)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                            out.fail("h1 request body truncated/framing error");
                            return false;
                        }
                        Ok(Ok(_)) => {
                            line.push(byte[0]);
                            if line.ends_with(b"\r\n") {
                                break;
                            }
                            if line.len() > 128 {
                                {
                                    out.fail("h1 request body truncated/framing error");
                                    return false;
                                }
                            }
                        }
                    }
                }
                let size = usize::from_str_radix(
                    String::from_utf8_lossy(&line)
                        .trim()
                        .split(';')
                        .next()
                        .unwrap_or("0"),
                    16,
                )
                .unwrap_or(usize::MAX);
                if size == usize::MAX {
                    {
                        out.fail("h1 request body truncated/framing error");
                        return false;
                    }
                }
                if size == 0 {
                    let mut tail = Vec::new();
                    loop {
                        match tokio::time::timeout(STALL_TIMEOUT, self.read_some(&mut byte)).await {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                                out.fail("h1 chunked trailer truncated");
                                return false;
                            }
                            Ok(_) => {
                                tail.push(byte[0]);
                                if tail.ends_with(b"\r\n\r\n") || tail == b"\r\n" {
                                    break 'outer;
                                }
                                if tail.len() > 8192 {
                                    {
                                        out.fail("h1 request body truncated/framing error");
                                        return false;
                                    }
                                }
                            }
                        }
                    }
                }
                let mut remain = size;
                let mut buf = vec![0u8; SLICE_BYTES];
                while remain > 0 {
                    let want = remain.min(buf.len());
                    match tokio::time::timeout(STALL_TIMEOUT, self.read_some(&mut buf[..want]))
                        .await
                    {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                            out.fail("h1 request body truncated/framing error");
                            return false;
                        }
                        Ok(Ok(n)) => {
                            if out.write_all(&buf[..n]).await.is_err() {
                                {
                                    out.fail("h1 request body truncated/framing error");
                                    return false;
                                }
                            }
                            remain -= n;
                        }
                    }
                }
                let mut crlf = [0u8; 2];
                if tokio::time::timeout(STALL_TIMEOUT, self.read_exact_buf(&mut crlf))
                    .await
                    .map(|r| r.is_err())
                    .unwrap_or(true)
                {
                    {
                        out.fail("h1 request body truncated/framing error");
                        return false;
                    }
                }
            }
            let _ = out.shutdown().await;
            return true;
        }
        if let Some(cl) =
            header_get(headers, "content-length").and_then(|v| v.trim().parse::<u64>().ok())
        {
            let mut remain = cl;
            let mut buf = vec![0u8; SLICE_BYTES];
            while remain > 0 {
                let want = (remain as usize).min(buf.len());
                match tokio::time::timeout(STALL_TIMEOUT, self.read_some(&mut buf[..want])).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                        out.fail("h1 request body truncated/framing error");
                        return false;
                    }
                    Ok(Ok(n)) => {
                        if out.write_all(&buf[..n]).await.is_err() {
                            {
                                out.fail("h1 request body truncated/framing error");
                                return false;
                            }
                        }
                        remain -= n as u64;
                    }
                }
            }
            let _ = out.shutdown().await;
            return true;
        }
        // No body framing: no body (GET / header-placement packet).
        let _ = out.shutdown().await;
        true
    }
}

/// Serve H1 requests on one connection until close/error.
/// `prefix` = bytes already read while sniffing.
async fn serve_h1_conn(
    stream: BoxStream,
    prefix: Vec<u8>,
    cfg: Arc<XhttpConfig>,
    scope: String,
    on_session: SessionCallback,
) -> Result<()> {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = BufferedReader::new(Box::pin(read_half), prefix);
    let mut writer: std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send>> = Box::pin(write_half);
    loop {
        let head = match reader.read_head(cfg.server_max_header()).await? {
            Some(h) => h,
            None => return Ok(()),
        };
        let (first, headers) = parse_h1_head(&head)?;
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let path = parts.next().unwrap_or("/").to_string();
        let version = parts.next().unwrap_or("HTTP/1.1").to_string();
        if method.is_empty() || !version.starts_with("HTTP/") {
            return Err(anyhow!("bad http/1.1 request line: {first}"));
        }
        let authority = header_get(&headers, "host").unwrap_or_default().to_string();
        let keep_alive = !header_get(&headers, "connection")
            .map(|v| v.to_lowercase().contains("close"))
            .unwrap_or(false)
            && version != "HTTP/1.0";
        let (body_near, mut body_far) = chan_pair();
        let (resp_tx, resp_rx) =
            tokio::sync::oneshot::channel::<(u16, Vec<(String, String)>, ChanStream)>();
        let resp_tx = Arc::new(Mutex::new(Some(resp_tx)));
        let ex = ServerExchange {
            request: HttpRequest {
                method,
                path,
                authority,
                headers: headers.clone(),
            },
            recv_body: Box::pin(body_near),
            respond: Box::new(move |status, resp_headers| {
                let (near, far) = chan_pair();
                let tx = resp_tx.lock().unwrap_or_else(|e| e.into_inner()).take();
                match tx {
                    Some(tx) => {
                        tx.send((status, resp_headers, far))
                            .map_err(|_| anyhow!("h1 response receiver gone"))?;
                        Ok(Box::pin(near) as BoxStream)
                    }
                    None => Err(anyhow!("respond called twice")),
                }
            }),
        };
        handle_request(cfg.clone(), scope.clone(), on_session.clone(), ex);
        // Body pump task owns reader; response task owns writer.
        let body_task = tokio::spawn(async move {
            let clean = reader.pump_body(&headers, &mut body_far).await;
            (reader, clean)
        });
        let resp_task = tokio::spawn(async move {
            let mut writer = writer;
            let result: Result<bool> = async {
                let (status, resp_headers, mut resp_body) = resp_rx
                    .await
                    .map_err(|_| anyhow!("handler dropped without respond"))?;
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    403 => "Forbidden",
                    404 => "Not Found",
                    405 => "Method Not Allowed",
                    408 => "Request Timeout",
                    409 => "Conflict",
                    413 => "Payload Too Large",
                    500 => "Internal Server Error",
                    503 => "Service Unavailable",
                    _ => "",
                };
                let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
                let has_cl = header_get(&resp_headers, "content-length").is_some();
                for (k, v) in &resp_headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                if !has_cl {
                    head.push_str("Transfer-Encoding: chunked\r\n");
                }
                if !keep_alive {
                    head.push_str("Connection: close\r\n");
                }
                head.push_str("\r\n");
                writer.write_all(head.as_bytes()).await?;
                writer.flush().await?;
                let mut buf = vec![0u8; SLICE_BYTES];
                loop {
                    match resp_body.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if has_cl {
                                writer.write_all(&buf[..n]).await?;
                            } else {
                                writer.write_all(format!("{n:x}\r\n").as_bytes()).await?;
                                writer.write_all(&buf[..n]).await?;
                                writer.write_all(b"\r\n").await?;
                            }
                            writer.flush().await?;
                        }
                    }
                }
                if !has_cl {
                    writer.write_all(b"0\r\n\r\n").await?;
                }
                writer.flush().await?;
                Ok(keep_alive)
            }
            .await;
            (writer, result)
        });
        let (body_res, resp_res) = tokio::join!(body_task, resp_task);
        let (r, body_clean) = body_res.map_err(|e| anyhow!("h1 body task: {e}"))?;
        let (w, resp_result) = resp_res.map_err(|e| anyhow!("h1 response task: {e}"))?;
        reader = r;
        writer = w;
        let resp_keep = resp_result?;
        if !body_clean || !resp_keep {
            return Ok(());
        }
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Serve one accepted TCP connection (post-TLS/REALITY plaintext):
/// dispatch H2 vs H1 by negotiated ALPN, else sniff the preface.
pub async fn serve_conn(
    mut stream: BoxStream,
    negotiated_alpn: Option<Vec<u8>>,
    cfg: Arc<XhttpConfig>,
    scope: String,
    on_session: SessionCallback,
) -> Result<()> {
    let handler: crate::http_types::ServerHandler = {
        let cfg = cfg.clone();
        let scope = scope.clone();
        let on_session = on_session.clone();
        Arc::new(move |ex| {
            handle_request(cfg.clone(), scope.clone(), on_session.clone(), ex);
        })
    };
    match negotiated_alpn.as_deref() {
        Some(b"h2") => {
            return crate::h2conn::serve_with_params(
                stream,
                handler,
                cfg.server_max_header(),
                cfg.h2_conn_params(),
            )
            .await;
        }
        Some(b"http/1.1") => {
            return serve_h1_conn(stream, Vec::new(), cfg, scope, on_session).await;
        }
        _ => {}
    }
    // Sniff: read until prefix diverges from H2 preface or matches.
    let mut prefix = Vec::new();
    let mut byte = [0u8; 1];
    let sniff_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let n = tokio::time::timeout_at(sniff_deadline, stream.read(&mut byte))
            .await
            .map_err(|_| anyhow!("xhttp conn sniff deadline"))??;
        if n == 0 {
            return Ok(());
        }
        prefix.push(byte[0]);
        if prefix.len() <= H2_PREFACE.len() && H2_PREFACE.starts_with(&prefix) {
            if prefix.len() == H2_PREFACE.len() {
                let replay = crate::transport::PrefixStream::wrap(prefix, stream);
                return crate::h2conn::serve_with_params(
                    replay,
                    handler,
                    cfg.server_max_header(),
                    cfg.h2_conn_params(),
                )
                .await;
            }
            continue;
        }
        break;
    }
    serve_h1_conn(stream, prefix, cfg, scope, on_session).await
}

/// Serve one connection and return its first logical session.
/// Used by detour/legacy single-stream paths where the caller can
/// only consume one stream; the listener path (`serve_inbound`)
/// is the multiplexing-correct entry point. Later sessions on the
/// same connection are closed with a warning (they cannot be
/// delivered through this API), but ending the first session does
/// not abort the connection task while it is still serving, and a
/// timeout aborts the task instead of leaking it.
pub async fn first_session(
    stream: BoxStream,
    negotiated_alpn: Option<Vec<u8>>,
    cfg: Arc<XhttpConfig>,
    scope: String,
) -> Result<BoxStream> {
    let (tx, rx) = tokio::sync::oneshot::channel::<BoxStream>();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let on_session: SessionCallback = Arc::new(move |near| {
        if let Some(tx) = tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(near);
        } else {
            tracing::warn!(
                "xhttp: dropping additional session on single-session (detour) connection; use the listener inbound for xmux multiplexing"
            );
            drop(near);
        }
    });
    let serve_task = tokio::spawn(async move {
        let _ = serve_conn(stream, negotiated_alpn, cfg, scope, on_session).await;
    });
    let abort = serve_task.abort_handle();
    match tokio::time::timeout(std::time::Duration::from_secs(60), rx).await {
        Ok(Ok(near)) => Ok(Box::pin(GuardStream {
            inner: near,
            // Detour semantics: only this session was delivered,
            // later sessions were dropped; aborting the conn task
            // on drop is the cleanup that prevents idle leaks.
            on_drop: Some(Box::new(move || abort.abort())),
        })),
        Ok(Err(_)) => {
            serve_task.abort();
            Err(anyhow!("xhttp: connection ended before session"))
        }
        Err(_) => {
            serve_task.abort();
            Err(anyhow!("xhttp: no session within 60s"))
        }
    }
}

/// Legacy wrap_server: serve one connection, return first session.
pub async fn wrap_server(stream: BoxStream, cfg_value: &Value) -> Result<BoxStream> {
    let cfg = parse_config(cfg_value)?;
    if cfg.download_settings.is_some() {
        return Err(anyhow!(
            "xhttp inbound: downloadSettings is client-only and not supported on inbounds"
        ));
    }
    let cfg = Arc::new(cfg);
    let scope = format!("wrap:{}", cfg.normalized_path());
    first_session(stream, None, cfg, scope).await
}

/// Inbound listener for xhttp transport (TCP H1/H2 or UDP H3).
/// `inbound` is the full sing-box inbound object.
pub async fn serve_inbound(
    inbound: &Value,
    scope: String,
    on_session: SessionCallback,
) -> Result<()> {
    if !inbound.is_object() {
        return Err(anyhow!("xhttp inbound must be an object, got {inbound}"));
    }
    let transport_cfg = inbound.get("transport").cloned().unwrap_or(Value::Null);
    let tls_cfg = inbound.get("tls").cloned().unwrap_or(Value::Null);
    let cfg = Arc::new(validate_inbound(&transport_cfg, &tls_cfg)?);
    let listen = parse_listen_ip(inbound, "xhttp inbound", "0.0.0.0")?;
    let port = u_strict_range(inbound, "listen_port", "xhttp inbound", 1, 65535)?
        .ok_or_else(|| anyhow!("xhttp inbound: missing listen_port"))? as u16;
    let addr = std::net::SocketAddr::new(listen, port);
    if server_is_h3(&tls_cfg) {
        let server_config = quic_server_config(&cfg, &tls_cfg)?;
        let endpoint = quinn::Endpoint::server(server_config, addr)?;
        tracing::info!(%addr, "xhttp listening UDP/QUIC (h3)");
        while let Some(incoming) = endpoint.accept().await {
            let Some(permit) = crate::relay::try_acquire_quic_connection() else {
                incoming.refuse();
                continue;
            };
            let cfg = cfg.clone();
            let scope = scope.clone();
            let on_session = on_session.clone();
            tokio::spawn(async move {
                let _permit = permit;
                match incoming.await {
                    Ok(conn) => {
                        let handler: crate::http_types::ServerHandler = {
                            let cfg = cfg.clone();
                            Arc::new(move |ex| {
                                handle_request(cfg.clone(), scope.clone(), on_session.clone(), ex);
                            })
                        };
                        let _ = crate::h3conn::serve(conn, handler, cfg.server_max_header()).await;
                    }
                    Err(e) => tracing::debug!("xhttp h3 accept failed: {e}"),
                }
            });
        }
        return Ok(());
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "xhttp listening TCP (h1/h2)");
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let Some(pending) = crate::relay::try_acquire_pending() else {
            drop(tcp);
            continue;
        };
        // Established-connection quota held for the whole
        // multiplexed connection lifetime (pending permit is
        // released after TLS accept).
        let Some(established) = crate::relay::try_acquire_established() else {
            drop(tcp);
            continue;
        };
        let cfg = cfg.clone();
        let scope = scope.clone();
        let on_session = on_session.clone();
        let tls_cfg = server_tls_for_xhttp(&tls_cfg);
        tokio::spawn(crate::relay::with_pending(pending, async move {
            let _established = established;
            let result: Result<()> = async {
                let (stream, alpn) =
                    crate::tls_util::tls_accept_alpn(Box::pin(tcp) as BoxStream, &tls_cfg).await?;
                match stream {
                    Some(stream) => {
                        // Established: disarm the pending-handshake
                        // deadline, otherwise it would drop the
                        // whole multiplexed connection after 180s.
                        crate::relay::release_pending();
                        serve_conn(stream, alpn, cfg, scope, on_session).await
                    }
                    None => Ok(()), // REALITY proxied to dest
                }
            }
            .await;
            if let Err(e) = result {
                tracing::debug!("xhttp inbound conn ended: {e}");
            }
        }));
    }
}

/// Probe whether UDP loopback actually delivers packets. Some
/// sandboxes block UDP syscalls (seccomp), which makes QUIC/H3
/// tests hang on handshake; tests use this to skip honestly.
#[cfg(test)]
pub(crate) fn udp_loopback_available() -> bool {
    use std::net::UdpSocket;
    let Ok(a) = UdpSocket::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(b) = UdpSocket::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(addr) = a.local_addr() else {
        return false;
    };
    if b.send_to(b"probe", addr).is_err() {
        return false;
    }
    let _ = a.set_read_timeout(Some(std::time::Duration::from_millis(300)));
    let mut buf = [0u8; 16];
    matches!(a.recv_from(&mut buf), Ok((5, _)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_defaults_and_extra() {
        let cfg = parse_config(&json!({"type":"xhttp","path":"/xh"})).unwrap();
        assert_eq!(cfg.mode, Mode::Auto);
        assert_eq!(
            cfg.padding_range(),
            Range {
                from: 100,
                to: 1000
            }
        );
        assert_eq!(cfg.sc_max_each_post(), Range::fixed(1_000_000));
        assert_eq!(cfg.sc_min_posts_interval(), Range::fixed(30));
        assert_eq!(cfg.sc_max_buffered(), 30);
        assert_eq!(cfg.sc_stream_up_secs(), Range { from: 20, to: 80 });
        assert_eq!(cfg.xmux.max_connections, Range::fixed(3));
        assert_eq!(cfg.xmux.h_max_request_times, Range { from: 600, to: 900 });
        // extra replaces flat fields except host/path/mode
        let cfg = parse_config(&json!({
            "type":"xhttp","path":"/xh","mode":"packet-up","host":"h.example",
            "extra":{"xPaddingBytes":"100-200","scMaxEachPostBytes":5000,
                     "xmux":{"maxConcurrency":8,"hKeepAlivePeriod":15}}
        }))
        .unwrap();
        assert_eq!(cfg.path, "/xh");
        assert_eq!(cfg.host, "h.example");
        assert_eq!(cfg.padding_range(), Range { from: 100, to: 200 });
        assert_eq!(cfg.sc_max_each_post(), Range::fixed(5000));
        assert_eq!(cfg.xmux.max_concurrency, Range::fixed(8));
        assert_eq!(cfg.xmux.max_connections, Range::default());
        // snake_case aliases + range object form
        let cfg = parse_config(&json!({
            "type":"xhttp","path":"/xh","mode":"stream-up",
            "x_padding_bytes":{"from":50,"to":60},
            "sc_max_buffered_posts":7,"no_sse_header":true
        }))
        .unwrap();
        assert_eq!(cfg.padding_range(), Range { from: 50, to: 60 });
        assert_eq!(cfg.sc_max_buffered(), 7);
        assert!(cfg.no_sse_header);
    }

    #[test]
    fn config_rejects_unknown_and_illegal() {
        for (name, v) in [
            ("unknown", json!({"type":"xhttp","bogusField":1})),
            ("unknown extra", json!({"type":"xhttp","extra":{"bogus":1}})),
            ("bad mode", json!({"type":"xhttp","mode":"turbo"})),
            (
                "host header",
                json!({"type":"xhttp","headers":{"Host":"x"}}),
            ),
            ("padding zero", json!({"type":"xhttp","xPaddingBytes":0})),
            (
                "bad placement",
                json!({"type":"xhttp","xPaddingPlacement":"body"}),
            ),
            (
                "bad method",
                json!({"type":"xhttp","xPaddingMethod":"random"}),
            ),
            (
                "get stream-up",
                json!({"type":"xhttp","mode":"stream-up","uplinkHTTPMethod":"GET"}),
            ),
            (
                "header data stream-one",
                json!({"type":"xhttp","mode":"stream-one","uplinkDataPlacement":"header"}),
            ),
            (
                "xmux conflict",
                json!({"type":"xhttp","xmux":{"maxConnections":2,"maxConcurrency":2}}),
            ),
            ("xmux unknown", json!({"type":"xhttp","xmux":{"bogus":1}})),
            (
                "neg header bytes",
                json!({"type":"xhttp","serverMaxHeaderBytes":-1}),
            ),
            (
                "sc post zero-from",
                json!({"type":"xhttp","scMaxEachPostBytes":"0-100"}),
            ),
            (
                "download stream-one",
                json!({"type":"xhttp","mode":"stream-one",
                "downloadSettings":{"server":"127.0.0.1","server_port":443,
                "transport":{"type":"xhttp","path":"/xh"}}}),
            ),
            (
                "h2params unknown",
                json!({"type":"xhttp","h2Params":{"Bogus":1}}),
            ),
            (
                "h2params unsupported",
                json!({"type":"xhttp","h2Params":{"WriteByteTimeout":1000}}),
            ),
            (
                "session table small",
                json!({"type":"xhttp","sessionIDTable":"hex","sessionIDLength":4}),
            ),
            (
                "extra host",
                json!({"type":"xhttp","path":"/xh","extra":{"host":"h"}}),
            ),
            (
                "outer ignored by extra",
                json!({"type":"xhttp","path":"/xh","xPaddingBytes":"1-2","extra":{}}),
            ),
            (
                "h2params encoder table",
                json!({"type":"xhttp","h2Params":{"MaxEncoderHeaderTableSize":4096}}),
            ),
            (
                "h2params bool type",
                json!({"type":"xhttp","h2Params":{"StrictMaxConcurrentRequests":"yes"}}),
            ),
        ] {
            assert!(parse_config(&v).is_err(), "{name} must be rejected");
        }
    }

    #[test]
    fn version_decision_matrix() {
        // no tls -> H1
        assert_eq!(decide_version(&Value::Null).unwrap(), HttpVersion::H1);
        assert_eq!(
            decide_version(&json!({"enabled":false})).unwrap(),
            HttpVersion::H1
        );
        // tls default -> auto (ALPN h2/http1.1)
        assert_eq!(
            decide_version(&json!({"enabled":true})).unwrap(),
            HttpVersion::Auto
        );
        assert_eq!(
            decide_version(&json!({"enabled":true,"alpn":["h2","http/1.1"]})).unwrap(),
            HttpVersion::Auto
        );
        assert_eq!(
            decide_version(&json!({"enabled":true,"alpn":["http/1.1"]})).unwrap(),
            HttpVersion::H1
        );
        assert_eq!(
            decide_version(&json!({"enabled":true,"alpn":["h3"]})).unwrap(),
            HttpVersion::H3
        );
        // reality forces H2; h3/http1.1-only alpn rejected
        let reality = json!({"enabled":true,"server_name":"example.com",
            "reality":{"enabled":true,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","short_id":"abcd"}});
        assert_eq!(decide_version(&reality).unwrap(), HttpVersion::H2);
        let mut bad = reality.clone();
        bad["alpn"] = json!(["h3"]);
        assert!(decide_version(&bad).is_err());
        let mut bad = reality.clone();
        bad["alpn"] = json!(["http/1.1"]);
        assert!(decide_version(&bad).is_err());
        assert!(decide_version(&json!({"enabled":true,"alpn":["bogus"]})).is_err());
        assert!(decide_version(&json!({"enabled":true,"alpn":["h3","h2"]})).is_err());
        // alpn without tls enabled: explicit error, not swallowed
        assert!(decide_version(&json!({"enabled":false,"alpn":["h3"]})).is_err());
        // auto mode resolution
        let cfg = parse_config(&json!({"type":"xhttp","path":"/xh"})).unwrap();
        assert_eq!(cfg.client_mode(false), Mode::PacketUp);
        assert_eq!(cfg.client_mode(true), Mode::StreamOne);
    }

    #[test]
    fn padding_roundtrip_and_validation() {
        let cfg =
            parse_config(&json!({"type":"xhttp","path":"/xh","xPaddingBytes":"100-1000"})).unwrap();
        let mut req = build_request(
            &cfg,
            "GET",
            "example.com",
            "https",
            "sess",
            None,
            false,
            &[],
        );
        let pad = extract_padding(&cfg, &req);
        assert!(padding_valid(&cfg, &pad), "pad len {}", pad.len());
        req.headers.retain(|(k, _)| k != "referer");
        assert!(!padding_valid(&cfg, &extract_padding(&cfg, &req)));
        // tokenish
        let cfg = parse_config(&json!({"type":"xhttp","path":"/xh",
            "xPaddingBytes":"100-1000","xPaddingObfsMode":true,
            "xPaddingPlacement":"header","xPaddingMethod":"tokenish"}))
        .unwrap();
        let req = build_request(
            &cfg,
            "GET",
            "example.com",
            "https",
            "sess",
            None,
            false,
            &[],
        );
        let pad = extract_padding(&cfg, &req);
        assert!(padding_valid(&cfg, &pad), "tokenish pad {pad:?}");
    }

    async fn echo_roundtrip(transport: Value, tls_client: Value, tls_server: Value, port: u16) {
        let inbound = json!({
            "type":"vless","tag":"in","listen":"127.0.0.1","listen_port":port,
            "transport":transport,"tls":tls_server
        });
        let on_session: SessionCallback = Arc::new(|mut stream: BoxStream| {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        });
        let server = tokio::spawn(async move {
            let _ = serve_inbound(&inbound, format!("test:{port}"), on_session).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let server_addr = Addr::Domain("127.0.0.1".into(), port);
        let mut client = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            dial(&transport, &tls_client, &server_addr),
        )
        .await
        .expect("dial timeout")
        .expect("dial failed");
        let payload = vec![b'x'; 100_000];
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            client.read_exact(&mut got),
        )
        .await
        .expect("echo timeout")
        .expect("echo read failed");
        assert_eq!(got, payload);
        drop(client);
        server.abort();
    }

    fn test_tls() -> (Value, Value) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        (
            json!({"enabled":true,"server_name":"localhost","insecure":true}),
            json!({"enabled":true,"server_name":"localhost",
                   "certificate":cert_pem,"key":key_pem}),
        )
    }

    #[tokio::test]
    async fn h1_packet_up_echo() {
        let (mut tc, mut ts) = test_tls();
        tc["alpn"] = json!(["http/1.1"]);
        ts["alpn"] = json!(["http/1.1"]);
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"packet-up",
                   "extra":{"scMinPostsIntervalMs":1}}),
            tc,
            ts,
            18101,
        )
        .await;
    }

    #[tokio::test]
    async fn h2_stream_one_echo() {
        let (tc, ts) = test_tls();
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"stream-one"}),
            tc,
            ts,
            18102,
        )
        .await;
    }

    #[tokio::test]
    async fn h2_packet_up_echo() {
        let (tc, ts) = test_tls();
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"packet-up",
                   "extra":{"scMinPostsIntervalMs":1,"xmux":{"maxConcurrency":4}}}),
            tc,
            ts,
            18103,
        )
        .await;
    }

    #[tokio::test]
    async fn h2_stream_up_echo() {
        let (tc, ts) = test_tls();
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"stream-up"}),
            tc,
            ts,
            18104,
        )
        .await;
    }

    #[tokio::test]
    async fn h3_stream_one_echo() {
        if !udp_loopback_available() {
            eprintln!("SKIP h3_stream_one_echo: UDP loopback unavailable");
            return;
        }
        let (mut tc, mut ts) = test_tls();
        tc["alpn"] = json!(["h3"]);
        ts["alpn"] = json!(["h3"]);
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"stream-one"}),
            tc,
            ts,
            18105,
        )
        .await;
    }

    #[tokio::test]
    async fn h2_packet_up_header_placement_echo() {
        let (tc, ts) = test_tls();
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"packet-up",
                   "extra":{"scMinPostsIntervalMs":1,
                            "uplinkDataPlacement":"header"}}),
            tc,
            ts,
            18107,
        )
        .await;
    }

    fn budget_client(left_requests: i64) -> XmuxClient {
        XmuxClient {
            conn: ClientConn::H1(Arc::new(H1Dialer {
                server: Addr::Domain("127.0.0.1".into(), 1),
                tls_cfg: Value::Null,
                pool: Mutex::new(Vec::new()),
            })),
            running: std::sync::atomic::AtomicI32::new(0),
            left_usage: Mutex::new(-1),
            left_requests: std::sync::atomic::AtomicI64::new(left_requests),
            unreusable_at: None,
            not_used: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// XHTTP-01 boundary: hMaxRequestTimes=1 means exactly one
    /// counted request per connection, even under concurrency;
    /// the budget never goes negative.
    #[tokio::test]
    async fn h_max_request_times_one_boundary() {
        let client = Arc::new(budget_client(1));
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let c = client.clone();
            tasks.push(tokio::spawn(async move { c.try_consume_request() }));
        }
        let mut granted = 0;
        for t in tasks {
            if t.await.unwrap() {
                granted += 1;
            }
        }
        assert_eq!(granted, 1, "exactly one of 32 concurrent senders may send");
        assert_eq!(
            client
                .left_requests
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "budget must stop at zero, never negative"
        );
        assert!(!client.try_consume_request());
        // request_counted with spent budget sends nothing (the
        // dialer points at a dead port; a send attempt would Err,
        // not return Ok(None)).
        let req = build_request(
            &parse_config(&json!({"type":"xhttp","path":"/xh"})).unwrap(),
            "POST",
            "127.0.0.1",
            "http",
            "sess",
            Some(0),
            false,
            &[],
        );
        assert!(client
            .request_counted(req, true, Some(0))
            .await
            .unwrap()
            .is_none());
        // packet-up post and EOF post on a spent client report
        // BudgetExhausted without sending (retry/EOF accounting).
        let cfg = parse_config(&json!({"type":"xhttp","path":"/xh","mode":"packet-up"})).unwrap();
        assert_eq!(
            post_packet(&cfg, &client, "127.0.0.1", "http", "sess", 0, b"x").await,
            PostOutcome::BudgetExhausted
        );
        assert_eq!(
            post_packet_eof(&cfg, &client, "127.0.0.1", "http", "sess", 1).await,
            PostOutcome::BudgetExhausted
        );
    }

    /// XHTTP-01 integration: packet-up with hMaxRequestTimes=1
    /// must rotate connections per post (download GET, each data
    /// post and the EOF post each spend a whole connection
    /// budget) and still echo correctly.
    #[tokio::test]
    async fn h2_packet_up_h_max_request_times_one_echo() {
        let (tc, ts) = test_tls();
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"packet-up",
                   "extra":{"scMinPostsIntervalMs":1,
                            "scMaxEachPostBytes":4096,
                            "xmux":{"hMaxRequestTimes":1}}}),
            tc,
            ts,
            18111,
        )
        .await;
    }

    #[tokio::test]
    async fn plain_h1_stream_up_echo() {
        echo_roundtrip(
            json!({"type":"xhttp","path":"/xh","mode":"stream-up"}),
            Value::Null,
            Value::Null,
            18106,
        )
        .await;
    }

    #[tokio::test]
    async fn config_strict_rejects_wrong_types_non_objects_and_wraps() {
        // Non-object transport / extra / downloadSettings / xmux / h2Params / headers
        for bad in [
            json!("xhttp"),
            json!(false),
            json!([]),
            json!({"type": false}),
            json!({"type": 123}),
            json!({"type": "xhttp", "host": false}),
            json!({"type": "xhttp", "path": 123}),
            json!({"type": "xhttp", "mode": false}),
            json!({"type": "xhttp", "headers": []}),
            json!({"type": "xhttp", "headers": {"X-A": 123}}),
            json!({"type": "xhttp", "headers": {"X-A": ["ok", false]}}),
            json!({"type": "xhttp", "extra": []}),
            json!({"type": "xhttp", "extra": false}),
            json!({"type": "xhttp", "xmux": []}),
            json!({"type": "xhttp", "xmux": {"hKeepAlivePeriod": "10"}}),
            json!({"type": "xhttp", "h2Params": []}),
            json!({"type": "xhttp", "xPaddingBytes": false}),
            json!({"type": "xhttp", "xPaddingBytes": {"from": "10", "to": 20}}),
            json!({"type": "xhttp", "xPaddingBytes": {"from": 10, "to": false}}),
            json!({"type": "xhttp", "noGRPCHeader": 0}),
            json!({"type": "xhttp", "noSSEHeader": "false"}),
            json!({"type": "xhttp", "scMaxBufferedPosts": "30"}),
            json!({"type": "xhttp", "serverMaxHeaderBytes": ""}),
            json!({"type": "xhttp", "_tls_cfg": true}),
            json!({"type": "xhttp", "_tls_cfg": {"insecure": "true"}}),
            // downloadSettings sing-box form: port wrap & wrong types
            json!({"type": "xhttp", "downloadSettings": false}),
            json!({"type": "xhttp", "downloadSettings": {"server": "1.2.3.4", "server_port": 65537, "transport": {"type": "xhttp"}}}),
            json!({"type": "xhttp", "downloadSettings": {"server": "1.2.3.4", "server_port": 0, "transport": {"type": "xhttp"}}}),
            json!({"type": "xhttp", "downloadSettings": {"server": "1.2.3.4", "server_port": "", "transport": {"type": "xhttp"}}}),
            json!({"type": "xhttp", "downloadSettings": {"server": "1.2.3.4", "server_port": 443, "tls": true, "transport": {"type": "xhttp"}}}),
            json!({"type": "xhttp", "downloadSettings": {"server": "1.2.3.4", "server_port": 443, "tls": {"enabled": "true"}, "transport": {"type": "xhttp"}}}),
            // downloadSettings Xray form: wrong types, port wrap, tlsSettings/realitySettings wrong types
            json!({"type": "xhttp", "downloadSettings": {"address": 123, "port": 443, "network": "xhttp"}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 65537, "network": "xhttp"}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 0, "network": "xhttp"}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": "443", "network": "xhttp"}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "method": false}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "network": 123}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "network": "xhttp", "security": false}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "network": "xhttp", "security": "tls", "tlsSettings": {"fingerprint": 123}}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "network": "xhttp", "security": "tls", "tlsSettings": {"allowInsecure": "true"}}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "network": "xhttp", "security": "reality", "realitySettings": {"publicKey": 123}}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "network": "xhttp", "security": "reality", "realitySettings": {"spiderX": true}}}),
            json!({"type": "xhttp", "downloadSettings": {"address": "1.2.3.4", "port": 443, "network": "xhttp", "xhttpSettings": []}}),
        ] {
            assert!(
                parse_config(&bad).is_err(),
                "parse_config must reject {bad}"
            );
        }

        // TLS wrong types on decide_version / validate / authority_of / scheme_of
        for (bad_tls, expect) in [
            (json!(true), "tls"),
            (json!([]), "tls"),
            (json!({"enabled": "true"}), "enabled"),
            (json!({"enabled": true, "insecure": 0}), "insecure"),
            (
                json!({"enabled": true, "server_name": false}),
                "server_name",
            ),
            (json!({"enabled": true, "alpn": 123}), "alpn"),
            (json!({"enabled": true, "alpn": ["h2", 0]}), "alpn"),
            (json!({"enabled": true, "ech": true}), "ech"),
            (json!({"enabled": true, "reality": true}), "reality"),
        ] {
            let err = decide_version(&bad_tls).unwrap_err();
            assert!(
                err.to_string().contains(expect),
                "decide_version expected '{expect}' for {bad_tls}, got: {err}"
            );
        }

        // serve_inbound listen / listen_port wrap & wrong types
        let on_session: SessionCallback = Arc::new(|_| {});
        for (bad_in, expect) in [
            (json!("bad"), "xhttp inbound"),
            (
                json!({"transport": {"type": "xhttp"}, "listen": false, "listen_port": 443}),
                "listen",
            ),
            (
                json!({"transport": {"type": "xhttp"}, "listen": "127.0.0.1", "listen_port": 65537}),
                "listen_port",
            ),
            (
                json!({"transport": {"type": "xhttp"}, "listen": "127.0.0.1", "listen_port": 0}),
                "listen_port",
            ),
            (
                json!({"transport": {"type": "xhttp"}, "listen": "127.0.0.1", "listen_port": ""}),
                "listen_port",
            ),
            (
                json!({"transport": {"type": "xhttp"}, "listen": "127.0.0.1", "listen_port": false}),
                "listen_port",
            ),
        ] {
            let err = serve_inbound(&bad_in, "test".into(), on_session.clone())
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains(expect),
                "serve_inbound expected '{expect}' for {bad_in}, got: {err}"
            );
        }
    }

    #[test]
    fn download_settings_parse_xray_alignment_and_subfield_audit() {
        let pub_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        // Gap 3: Xray form requires explicit network/method = xhttp/splithttp.
        for (name, bad) in [
            (
                "omitted network+method",
                json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443}}),
            ),
            (
                "empty network",
                json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"network":""}}),
            ),
            (
                "null method",
                json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"method":null}}),
            ),
            (
                "tcp network",
                json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"network":"tcp"}}),
            ),
            (
                "ws method",
                json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"method":"ws"}}),
            ),
            (
                "both method and network",
                json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"method":"xhttp","network":"xhttp"}}),
            ),
        ] {
            let err = parse_config(&bad).unwrap_err();
            assert!(
                err.to_string().contains("network") || err.to_string().contains("method"),
                "{name}: expected network/method error, got: {err}"
            );
        }
        // Accepted Xray network/method values + sing-box form unchanged.
        for ok in [
            json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"network":"xhttp"}}),
            json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"method":"xhttp"}}),
            json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"network":"splithttp"}}),
            json!({"type":"xhttp","downloadSettings":{"address":"1.2.3.4","port":443,"method":"SPLITHTTP"}}),
            json!({"type":"xhttp","downloadSettings":{"server":"1.2.3.4","server_port":443,"transport":{"type":"xhttp","path":"/dl"}}}),
        ] {
            assert!(parse_config(&ok).is_ok(), "must accept {ok}");
        }

        // Gap 2: nested downloadSettings & invalid download TLS/ALPN rejected at parse_config time.
        for (name, bad, expect) in [
            (
                "nested sing-box",
                json!({"type":"xhttp","downloadSettings":{
                    "server":"1.2.3.4","server_port":443,
                    "transport":{"type":"xhttp","downloadSettings":{
                        "server":"5.6.7.8","server_port":443,"transport":{"type":"xhttp"}
                    }}
                }}),
                "nested downloadSettings",
            ),
            (
                "nested sing-box in extra",
                json!({"type":"xhttp","downloadSettings":{
                    "server":"1.2.3.4","server_port":443,
                    "transport":{"type":"xhttp","extra":{"downloadSettings":{
                        "server":"5.6.7.8","server_port":443,"transport":{"type":"xhttp"}
                    }}}
                }}),
                "nested downloadSettings",
            ),
            (
                "nested xray",
                json!({"type":"xhttp","downloadSettings":{
                    "address":"1.2.3.4","port":443,"network":"xhttp",
                    "xhttpSettings":{"downloadSettings":{
                        "address":"5.6.7.8","port":443,"network":"xhttp"
                    }}
                }}),
                "nested downloadSettings",
            ),
            (
                "sing-box mixed h3+h2 alpn",
                json!({"type":"xhttp","downloadSettings":{
                    "server":"1.2.3.4","server_port":443,
                    "tls":{"enabled":true,"alpn":["h3","h2"]},
                    "transport":{"type":"xhttp"}
                }}),
                "h3",
            ),
            (
                "sing-box alpn with tls disabled",
                json!({"type":"xhttp","downloadSettings":{
                    "server":"1.2.3.4","server_port":443,
                    "tls":{"enabled":false,"alpn":["h2"]},
                    "transport":{"type":"xhttp"}
                }}),
                "alpn",
            ),
            (
                "sing-box reality with h3 alpn",
                json!({"type":"xhttp","downloadSettings":{
                    "server":"1.2.3.4","server_port":443,
                    "tls":{"enabled":true,"alpn":["h3"],"reality":{"enabled":true,"public_key":pub_key}},
                    "transport":{"type":"xhttp"}
                }}),
                "h3",
            ),
            (
                "xray tls mixed h3+h2 alpn",
                json!({"type":"xhttp","downloadSettings":{
                    "address":"1.2.3.4","port":443,"network":"xhttp",
                    "security":"tls","tlsSettings":{"alpn":["h3","h2"]}
                }}),
                "h3",
            ),
            (
                "xray tls bogus alpn",
                json!({"type":"xhttp","downloadSettings":{
                    "address":"1.2.3.4","port":443,"network":"xhttp",
                    "security":"tls","tlsSettings":{"alpn":["bogus"]}
                }}),
                "alpn",
            ),
            (
                "xray internal _tls_cfg",
                json!({"type":"xhttp","downloadSettings":{
                    "address":"1.2.3.4","port":443,"network":"xhttp",
                    "xhttpSettings":{"_tls_cfg":{}}
                }}),
                "_tls_cfg",
            ),
            (
                "xray wrong type in xhttpSettings",
                json!({"type":"xhttp","downloadSettings":{
                    "address":"1.2.3.4","port":443,"network":"xhttp",
                    "xhttpSettings":{"type":"ws"}
                }}),
                "unexpected type",
            ),
        ] {
            let err = parse_config(&bad).unwrap_err();
            assert!(
                err.to_string().contains(expect),
                "{name}: expected {expect:?} in {err}"
            );
        }

        // Gap 5: download transport mode must be omitted/""/"auto".
        for ok_mode in [json!(null), json!(""), json!("auto")] {
            let cfg_sb = json!({"type":"xhttp","downloadSettings":{
                "server":"1.2.3.4","server_port":443,
                "transport":{"type":"xhttp","mode":ok_mode}
            }});
            assert!(parse_config(&cfg_sb).is_ok(), "sb mode {ok_mode} ok");
            let cfg_xr = json!({"type":"xhttp","downloadSettings":{
                "address":"1.2.3.4","port":443,"network":"xhttp",
                "xhttpSettings":{"mode":ok_mode}
            }});
            assert!(parse_config(&cfg_xr).is_ok(), "xray mode {ok_mode} ok");
        }
        for bad_mode in ["stream-one", "packet-up", "stream-up"] {
            let cfg_sb = json!({"type":"xhttp","downloadSettings":{
                "server":"1.2.3.4","server_port":443,
                "transport":{"type":"xhttp","mode":bad_mode}
            }});
            assert!(
                parse_config(&cfg_sb)
                    .unwrap_err()
                    .to_string()
                    .contains("mode"),
                "sb mode {bad_mode} must fail"
            );
            let cfg_xr = json!({"type":"xhttp","downloadSettings":{
                "address":"1.2.3.4","port":443,"network":"xhttp",
                "xhttpSettings":{"mode":bad_mode}
            }});
            assert!(
                parse_config(&cfg_xr)
                    .unwrap_err()
                    .to_string()
                    .contains("mode"),
                "xray mode {bad_mode} must fail"
            );
        }

        // Gap 5: StreamConfig subfield audit (sockopt, finalmask, other transports, unknown).
        // Zero/null no-ops:
        assert!(parse_config(&json!({"type":"xhttp","downloadSettings":{
            "address":"1.2.3.4","port":443,"network":"xhttp",
            "sockopt":{},"finalmask":null,
            "rawSettings":null,"tcpSettings":null,"kcpSettings":null,
            "wsSettings":null,"httpupgradeSettings":null,"grpcSettings":null,
            "hysteriaSettings":null,"httpSettings":null,"quicSettings":null,
            "dsSettings":null,"xtlsSettings":null,
            "tlsSettings":null,"realitySettings":null,"splithttpSettings":null
        }}))
        .is_ok());
        // Non-empty sockopt/finalmask, wrong-typed sockopt/finalmask, non-null other transport settings, unknown:
        for (field, val) in [
            ("sockopt", json!({"mark": 255})),
            ("sockopt", json!(false)),
            ("finalmask", json!({"udp": []})),
            ("finalmask", json!(123)),
            ("rawSettings", json!({})),
            ("tcpSettings", json!({})),
            ("kcpSettings", json!({})),
            ("wsSettings", json!({})),
            ("httpupgradeSettings", json!({})),
            ("grpcSettings", json!({})),
            ("hysteriaSettings", json!({})),
            ("httpSettings", json!({})),
            ("quicSettings", json!({})),
            ("dsSettings", json!({})),
            ("xtlsSettings", json!({})),
            ("unknownStreamField", json!(null)),
        ] {
            let mut ds = json!({"address":"1.2.3.4","port":443,"network":"xhttp"});
            ds[field] = val;
            let err = parse_config(&json!({"type":"xhttp","downloadSettings":ds})).unwrap_err();
            assert!(
                err.to_string().contains(field),
                "expected {field} error, got: {err}"
            );
        }

        // Gap 5: tlsSettings audit (wired + certificates + unwired zero vs non-zero).
        let ok_tls = parse_config(&json!({"type":"xhttp","downloadSettings":{
            "address":"1.2.3.4","port":443,"network":"xhttp","security":"tls",
            "tlsSettings":{
                "serverName":"dl.example",
                "allowInsecure":false,
                "alpn":["h2","http/1.1"],
                "fingerprint":"chrome",
                "certificates":[{"usage":"verify","certificate":["-----BEGIN CERTIFICATE-----","AAAA","-----END CERTIFICATE-----"]}],
                "rejectUnknownSni":false,
                "disableSystemRoot":false,
                "enableSessionResumption":false,
                "minVersion":"",
                "maxVersion":"",
                "cipherSuites":"",
                "pinnedPeerCertSha256":"",
                "pinnedPeerCertificateChainSha256":"",
                "pinnedPeerCertificatePublicKeySha256":"",
                "pinnedPeerCertChainSha256":"",
                "verifyPeerCertByName":"",
                "verifyPeerCertInNames":[],
                "curvePreferences":[],
                "echConfigList":"",
                "echServerKeys":"",
                "echForceQuery":"",
                "echSockopt":{},
                "masterKeyLog":""
            }
        }}))
        .unwrap();
        let ds = ok_tls.download_settings.unwrap();
        assert_eq!(ds.tls["server_name"], "dl.example");
        assert_eq!(ds.tls["utls"]["fingerprint"], "chrome");
        assert!(ds.tls["certificate"]
            .as_str()
            .unwrap()
            .contains("BEGIN CERTIFICATE"));

        // certificateFile mapping
        let ok_file = parse_config(&json!({"type":"xhttp","downloadSettings":{
            "address":"1.2.3.4","port":443,"network":"xhttp","security":"tls",
            "tlsSettings":{"certificates":[{"usage":"verify","certificateFile":"/tmp/ca.pem"}]}
        }}))
        .unwrap();
        assert_eq!(
            ok_file.download_settings.unwrap().tls["certificate_path"],
            "/tmp/ca.pem"
        );

        // Unwired tlsSettings non-zero or wrong-type MUST loud-fail.
        for (field, val) in [
            ("rejectUnknownSni", json!(true)),
            ("rejectUnknownSni", json!("false")),
            ("disableSystemRoot", json!(true)),
            ("enableSessionResumption", json!(true)),
            ("minVersion", json!("1.3")),
            ("minVersion", json!(13)),
            ("maxVersion", json!("1.3")),
            ("cipherSuites", json!("TLS_AES_128_GCM_SHA256")),
            ("pinnedPeerCertSha256", json!("deadbeef")),
            ("pinnedPeerCertificateChainSha256", json!("deadbeef")),
            ("pinnedPeerCertificatePublicKeySha256", json!("deadbeef")),
            ("pinnedPeerCertChainSha256", json!("deadbeef")),
            ("verifyPeerCertByName", json!("example.com")),
            ("verifyPeerCertInNames", json!(["example.com"])),
            ("verifyPeerCertInNames", json!("example.com")),
            ("curvePreferences", json!(["X25519"])),
            ("echConfigList", json!("AAAA")),
            ("echServerKeys", json!("AAAA")),
            ("echForceQuery", json!("full")),
            ("echSockopt", json!({"mark": 1})),
            ("echSockopt", json!(false)),
            ("masterKeyLog", json!("/tmp/keylog")),
            ("bogusTlsField", json!(null)),
            // certificates invalid usages / keys / combos:
            ("certificates", json!("bad")),
            ("certificates", json!([{"certificate": ["PEM"]}])),
            (
                "certificates",
                json!([{"usage": "encipherment", "certificate": ["PEM"]}]),
            ),
            (
                "certificates",
                json!([{"usage": "issue", "certificate": ["PEM"]}]),
            ),
            (
                "certificates",
                json!([{"usage": "verify", "certificate": ["PEM"], "key": ["KEY"]}]),
            ),
            (
                "certificates",
                json!([{"usage": "verify", "certificate": ["PEM"], "keyFile": "/tmp/k"}]),
            ),
            (
                "certificates",
                json!([{"usage": "verify", "certificate": ["PEM"], "certificateFile": "/tmp/c"}]),
            ),
            ("certificates", json!([{"usage": "verify"}])),
            (
                "certificates",
                json!([{"usage": "verify", "certificateFile": "/a"}, {"usage": "verify", "certificateFile": "/b"}]),
            ),
            (
                "certificates",
                json!([{"usage": "verify", "certificateFile": "/a"}, {"usage": "verify", "certificate": ["PEM"]}]),
            ),
            (
                "certificates",
                json!([{"usage": "verify", "certificate": ["PEM"], "oneTimeLoading": true}]),
            ),
            (
                "certificates",
                json!([{"usage": "verify", "certificate": ["PEM"], "ocspStapling": 3600}]),
            ),
        ] {
            let mut ts = json!({"serverName": "dl.example"});
            ts[field] = val;
            let cfg = json!({"type":"xhttp","downloadSettings":{
                "address":"1.2.3.4","port":443,"network":"xhttp",
                "security":"tls","tlsSettings":ts
            }});
            let err = parse_config(&cfg).unwrap_err();
            assert!(
                err.to_string().contains(field),
                "tlsSettings.{field} must fail loudly, got: {err}"
            );
        }

        // Gap 5: realitySettings audit.
        assert!(parse_config(&json!({"type":"xhttp","downloadSettings":{
            "address":"1.2.3.4","port":443,"network":"xhttp","security":"reality",
            "realitySettings":{
                "publicKey":pub_key,"shortId":"abcd","serverName":"example.com",
                "fingerprint":"chrome","show":false,"spiderX":"","mldsa65Verify":""
            }
        }}))
        .is_ok());
        for (field, val) in [
            ("show", json!(true)),
            ("show", json!("false")),
            ("spiderX", json!("/spider")),
            ("spiderX", json!(123)),
            ("mldsa65Verify", json!("AAAA")),
            ("mldsa65Verify", json!(false)),
            ("privateKey", json!("secret")),
            ("dest", json!("example.com:443")),
        ] {
            let mut rs = json!({"publicKey": pub_key, "serverName": "example.com"});
            rs[field] = val;
            let cfg = json!({"type":"xhttp","downloadSettings":{
                "address":"1.2.3.4","port":443,"network":"xhttp",
                "security":"reality","realitySettings":rs
            }});
            let err = parse_config(&cfg).unwrap_err();
            assert!(
                err.to_string().contains(field),
                "realitySettings.{field} must fail loudly, got: {err}"
            );
        }

        // Gap 5: nested xmux and h2Params actually apply to the download manager independently.
        let cfg = parse_config(&json!({
            "type": "xhttp",
            "path": "/up",
            "mode": "stream-up",
            "xmux": {"maxConcurrency": 2, "hMaxRequestTimes": 10},
            "h2Params": {"MaxReadFrameSize": 16384},
            "downloadSettings": {
                "address": "127.0.0.1",
                "port": 18999,
                "network": "xhttp",
                "xhttpSettings": {
                    "path": "/dl",
                    "xmux": {"maxConcurrency": 7, "hMaxRequestTimes": 42},
                    "h2Params": {
                        "MaxReadFrameSize": 32768,
                        "SendPingTimeout": 5_000_000_000i64
                    }
                }
            }
        }))
        .unwrap();
        let d = cfg.download_settings.as_ref().unwrap();
        let down_mgr = get_manager(&d.transport, &d.tls, &d.server).unwrap();
        assert_eq!(down_mgr.concurrency, 7);
        assert_eq!(down_mgr.cfg.xmux.h_max_request_times, Range::fixed(42));
        assert_eq!(
            down_mgr.cfg.h2_conn_params().max_read_frame_size,
            Some(32768)
        );
        assert_eq!(
            down_mgr
                .cfg
                .h2_params
                .as_ref()
                .unwrap()
                .send_ping_timeout_secs,
            Some(5.0)
        );
    }

    #[tokio::test]
    async fn download_settings_inbound_rejected_and_outbound_accepted() {
        let dl_sb = json!({
            "server": "127.0.0.1",
            "server_port": 18443,
            "transport": {"type": "xhttp", "path": "/dl"}
        });
        let dl_xr = json!({
            "address": "127.0.0.1",
            "port": 18443,
            "network": "xhttp",
            "xhttpSettings": {"path": "/dl"}
        });
        for (name, dl) in [("sing-box", dl_sb), ("xray", dl_xr)] {
            let tr = json!({"type": "xhttp", "path": "/up", "mode": "stream-up", "downloadSettings": dl});
            // Outbound validate accepts:
            assert!(
                validate(&tr, &Value::Null).is_ok(),
                "{name} outbound validate ok"
            );
            // Inbound validate rejects:
            let err = validate_inbound(&tr, &Value::Null).unwrap_err();
            assert!(
                err.to_string().contains("downloadSettings"),
                "{name} validate_inbound err: {err}"
            );
            // serve_inbound rejects:
            let inbound = json!({
                "type": "vless",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": 18444,
                "users": [{"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                "transport": tr.clone()
            });
            let on_session: SessionCallback = Arc::new(|_| {});
            let err = serve_inbound(&inbound, "test-dl-in".into(), on_session)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("downloadSettings"),
                "{name} xhttp::serve_inbound err: {err}"
            );
            // wrap_server rejects:
            let (a, _b) = tokio::io::duplex(64);
            let err = wrap_server(Box::pin(a), &tr)
                .await
                .err()
                .expect("wrap_server must reject downloadSettings");
            assert!(
                err.to_string().contains("downloadSettings"),
                "{name} xhttp::wrap_server err: {err}"
            );
            // Protocol inbound builders (VLESS & VMess) reject:
            let router = Arc::new(
                crate::route::Router::new(
                    &json!({"outbounds": [{"type": "direct", "tag": "direct"}]}),
                    crate::core::Registry::default(),
                )
                .unwrap(),
            );
            let err = crate::proto_vless_trojan::serve_inbound(inbound.clone(), router.clone())
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("downloadSettings"),
                "{name} vless serve_inbound err: {err}"
            );
            let mut vmess_in = inbound;
            vmess_in["type"] = json!("vmess");
            let err = crate::proto_vmess::serve_inbound(vmess_in, router)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("downloadSettings"),
                "{name} vmess serve_inbound err: {err}"
            );
        }
    }

    #[tokio::test]
    async fn wrap_client_download_settings_stream_up_and_packet_up_loopback() {
        // Two independent xhttp servers sharing one session scope:
        // - upload server on up_port accepts ONLY /up with Host: up.local
        // - download server on down_port accepts ONLY /down with Host: down.local (over TLS!)
        // If wrap_client ignored downloadSettings and sent GET to up_port,
        // the upload server would 404 or the download server would see 0 connections.
        let (tc_down, ts_down) = test_tls();
        let cert_pem = ts_down["certificate"].as_str().unwrap().to_string();
        let scope = "test-wrap-client-split-dl";
        let up_port = 18121u16;
        let down_port = 18122u16;

        let up_inbound = json!({
            "type": "vless", "tag": "in-up",
            "listen": "127.0.0.1", "listen_port": up_port,
            "transport": {"type": "xhttp", "path": "/up", "host": "up.local"}
        });
        let down_inbound = json!({
            "type": "vless", "tag": "in-down",
            "listen": "127.0.0.1", "listen_port": down_port,
            "transport": {"type": "xhttp", "path": "/down", "host": "down.local"},
            "tls": ts_down
        });
        let on_session: SessionCallback = Arc::new(|mut stream: BoxStream| {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        });
        let up_srv = tokio::spawn({
            let on_session = on_session.clone();
            async move {
                let _ = serve_inbound(&up_inbound, scope.into(), on_session).await;
            }
        });
        let down_srv = tokio::spawn(async move {
            let _ = serve_inbound(&down_inbound, scope.into(), on_session).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let up_addr = Addr::Domain("127.0.0.1".into(), up_port);

        // 1) stream-up via wrap_client with sing-box form downloadSettings (H2 over TLS).
        let stream_up_cfg = json!({
            "type": "xhttp",
            "path": "/up",
            "host": "up.local",
            "mode": "stream-up",
            "downloadSettings": {
                "server": "127.0.0.1",
                "server_port": down_port,
                "tls": tc_down,
                "transport": {"type": "xhttp", "path": "/down", "host": "down.local"}
            }
        });
        let tcp = crate::core::connect_tcp(up_addr.resolve().await.unwrap())
            .await
            .unwrap();
        let mut wrapped = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            wrap_client(Box::pin(tcp), &stream_up_cfg, &up_addr),
        )
        .await
        .expect("wrap_client stream-up timeout")
        .expect("wrap_client stream-up failed");
        let payload = vec![b'S'; 32_768];
        wrapped.write_all(&payload).await.unwrap();
        wrapped.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            wrapped.read_exact(&mut got),
        )
        .await
        .expect("stream-up echo timeout")
        .expect("stream-up echo read failed");
        assert_eq!(got, payload);
        drop(wrapped);

        // Verify download manager was used and running count returned to 0 after drop.
        let parsed_su = parse_config(&stream_up_cfg).unwrap();
        let d_su = parsed_su.download_settings.unwrap();
        let dm_su = get_manager(&d_su.transport, &d_su.tls, &d_su.server).unwrap();
        {
            let guard = dm_su.clients.lock().unwrap();
            assert!(
                !guard.0.is_empty(),
                "download manager must have dialed download server"
            );
            for c in &guard.0 {
                assert_eq!(
                    c.running.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "download client running count must balance to 0 after stream drop"
                );
            }
        }

        // 2) packet-up via wrap_client with Xray form downloadSettings + custom CA
        //    (certificates usage:"verify", NO allowInsecure!).
        let packet_up_cfg = json!({
            "type": "xhttp",
            "path": "/up",
            "host": "up.local",
            "mode": "packet-up",
            "extra": {
                "scMinPostsIntervalMs": 1,
                "scMaxEachPostBytes": 8192,
                "downloadSettings": {
                    "address": "127.0.0.1",
                    "port": down_port,
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "certificates": [{
                            "usage": "verify",
                            "certificate": [cert_pem]
                        }]
                    },
                    "xhttpSettings": {
                        "path": "/down",
                        "host": "down.local"
                    }
                }
            }
        });
        let tcp2 = crate::core::connect_tcp(up_addr.resolve().await.unwrap())
            .await
            .unwrap();
        let mut wrapped2 = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            wrap_client(Box::pin(tcp2), &packet_up_cfg, &up_addr),
        )
        .await
        .expect("wrap_client packet-up timeout")
        .expect("wrap_client packet-up failed");
        let payload2 = vec![b'P'; 24_576];
        wrapped2.write_all(&payload2).await.unwrap();
        wrapped2.flush().await.unwrap();
        let mut got2 = vec![0u8; payload2.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            wrapped2.read_exact(&mut got2),
        )
        .await
        .expect("packet-up echo timeout")
        .expect("packet-up echo read failed");
        assert_eq!(got2, payload2);
        drop(wrapped2);

        let parsed_pu = parse_config(&packet_up_cfg).unwrap();
        let d_pu = parsed_pu.download_settings.unwrap();
        let dm_pu = get_manager(&d_pu.transport, &d_pu.tls, &d_pu.server).unwrap();
        {
            let guard = dm_pu.clients.lock().unwrap();
            assert!(
                !guard.0.is_empty(),
                "packet-up download manager must have dialed download server"
            );
            for c in &guard.0 {
                assert_eq!(
                    c.running.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "packet-up download client running count must balance to 0 after stream drop"
                );
            }
        }

        // Also verify wrap_client rejects nested downloadSettings & invalid download ALPN at parse time.
        let (a, _b) = tokio::io::duplex(64);
        let bad_nested = json!({
            "type": "xhttp",
            "mode": "stream-up",
            "downloadSettings": {
                "server": "127.0.0.1", "server_port": down_port,
                "transport": {
                    "type": "xhttp",
                    "downloadSettings": {
                        "server": "127.0.0.1", "server_port": down_port,
                        "transport": {"type": "xhttp"}
                    }
                }
            }
        });
        let err = wrap_client(Box::pin(a), &bad_nested, &up_addr)
            .await
            .err()
            .expect("wrap_client must reject nested downloadSettings");
        assert!(
            err.to_string().contains("nested downloadSettings"),
            "unexpected err: {err}"
        );

        up_srv.abort();
        down_srv.abort();
    }
}

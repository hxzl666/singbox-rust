//! HTTP/3 client and server connection layer over QUIC (RFC 9114 / RFC 9204).
//!
//! Provides [`H3ClientConn`] and [`serve`] on top of an already-established
//! `quinn::Connection` (with ALPN `h3` negotiated by the caller), exposing the
//! shared transport-agnostic [`crate::http_types`] exchange interface.
//!
//! # Wire semantics and defaults
//! - Unidirectional streams: both sides open a control stream (`0x00`) carrying
//!   a `SETTINGS` frame (`0x04`) with `QPACK_MAX_TABLE_CAPACITY = 0` and
//!   `QPACK_BLOCKED_STREAMS = 0`, plus QPACK encoder (`0x02`) and decoder
//!   (`0x03`) streams. All three critical streams remain open for the lifetime
//!   of the connection. Peer `SETTINGS` is enforced (RFC 9114 §6.2.1): it must
//!   be the first control-stream frame, client `connect` waits for it (bounded)
//!   before any request can be sent, and the server dispatches no request
//!   before it arrives; a peer that never sends it is closed with
//!   `H3_MISSING_SETTINGS` (`0x10a`).
//! - Request/response framing: `HEADERS` (`0x01`, QPACK static table / literals)
//!   followed by zero or more `DATA` (`0x00`) frames; stream FIN signals end of
//!   body. Unknown frame types (including reserved/GREASE types) are skipped up
//!   to [`MAX_FRAME_SKIP_BYTES`] (16 MiB) using a fixed scratch buffer without
//!   allocating the declared frame length. Subsequent `HEADERS` frames after the
//!   initial head (trailers) are ignored and drained within the same cap.
//! - Body buffering: request and response bodies are [`BoxStream`] adapters over
//!   bounded channels (8 slots x up to 16 KiB chunks). Outbound writes are
//!   chunked into `DATA` frames of at most 16 KiB.
//! - Drop without shutdown: dropping a write-side body stream (`send_body` or
//!   the writer returned by `respond`) without calling `AsyncWriteExt::shutdown`
//!   resets the underlying QUIC send stream with `H3_REQUEST_CANCELLED` (`0x10c`)
//!   so the peer unblocks with an error instead of hanging or observing silent
//!   truncation.
//! - Server handler drop without responding: if a [`ServerHandler`] drops
//!   [`ServerExchange`] (or its `respond` callback) without invoking it, the
//!   server sends a `500` `HEADERS` frame and finishes the stream so the client
//!   receives an HTTP 500 response and the QUIC connection remains usable.
//! - Header size cap: `max_header_bytes` in [`serve`] bounds the decoded header
//!   list size (sum of `name.len() + value.len()` across all fields, including
//!   pseudo-headers); passing `0` applies [`DEFAULT_MAX_HEADER_BYTES`] (64 KiB).
//!   Requests exceeding the cap are rejected by resetting/stopping the request
//!   stream with `H3_MESSAGE_ERROR` (`0x10e`). Client response headers are
//!   capped at [`MAX_RESPONSE_HEADER_BYTES`] (256 KiB).
//! - `GOAWAY` (`0x07`): when received on the server's control stream, the client
//!   marks itself closed (`is_closed() == true`) and rejects new [`H3ClientConn::request`]
//!   calls while allowing in-flight exchanges to finish.
//! - Server return value: [`serve`] returns `Ok(())` on a clean peer or local
//!   close (`H3_NO_ERROR` / error code `0` / `LocallyClosed`), and `Err(_)` on
//!   HTTP/3 protocol errors or abnormal QUIC transport termination.
//!
//! # Honest limits
//! - QPACK dynamic table is disabled (`QPACK_MAX_TABLE_CAPACITY = 0`,
//!   `QPACK_BLOCKED_STREAMS = 0`); peers that send blocked header sections are
//!   rejected with a QPACK decompression error.
//! - HTTP/3 server push is not supported; unsolicited push streams are stopped.
//! - Informational `1xx` response chaining is not exposed: the first `HEADERS`
//!   frame on a response stream is treated as the response head and any later
//!   `HEADERS` frames are ignored as trailers.
//! - Trailers are drained and discarded rather than surfaced through
//!   [`crate::http_types`].

use crate::core::BoxStream;
use crate::http_types::{
    ClientExchange, HttpRequest, HttpResponseHead, ServerExchange, ServerHandler,
};
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch, Notify};

// ---------- HTTP/3 wire constants (RFC 9114 / RFC 9204 / RFC 9000) ----------

const UNI_CONTROL: u64 = 0x00;
const UNI_PUSH: u64 = 0x01;
const UNI_QPACK_ENCODER: u64 = 0x02;
const UNI_QPACK_DECODER: u64 = 0x03;

const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_CANCEL_PUSH: u64 = 0x03;
const FRAME_SETTINGS: u64 = 0x04;
const FRAME_PUSH_PROMISE: u64 = 0x05;
const FRAME_GOAWAY: u64 = 0x07;
const FRAME_MAX_PUSH_ID: u64 = 0x0d;

const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

const H3_NO_ERROR: u32 = 0x0100;
const H3_INTERNAL_ERROR: u32 = 0x0102;
const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
const H3_FRAME_UNEXPECTED: u32 = 0x0105;
const H3_FRAME_ERROR: u32 = 0x0106;
const H3_SETTINGS_ERROR: u32 = 0x0109;
const H3_MISSING_SETTINGS: u32 = 0x010a;
const H3_REQUEST_CANCELLED: u32 = 0x010c;
const H3_MESSAGE_ERROR: u32 = 0x010e;
const QPACK_DECOMPRESSION_FAILED: u32 = 0x0200;

const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Default server decoded header list cap when `max_header_bytes == 0` (64 KiB).
const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;
/// Client decoded response header list cap (256 KiB).
const MAX_RESPONSE_HEADER_BYTES: usize = 256 * 1024;
/// Maximum payload accepted for a `SETTINGS` frame (64 KiB).
const MAX_SETTINGS_BYTES: u64 = 64 * 1024;
/// Bounded wait for the peer's control-stream `SETTINGS` (RFC 9114
/// §6.2.1: each side MUST send SETTINGS as the first frame on its
/// control stream). Requests are neither sent (client) nor
/// dispatched (server) before it arrives; on expiry the connection
/// is closed with `H3_MISSING_SETTINGS`.
const PEER_SETTINGS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Maximum length of a single skipped unknown or trailer frame (16 MiB).
const MAX_FRAME_SKIP_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum `DATA` frame chunk size for outbound writes and inbound channel chunks (16 KiB).
const BODY_CHUNK_SIZE: usize = 16 * 1024;
/// Bounded body channel capacity (8 x 16 KiB = 128 KiB per stream direction).
const BODY_CHAN_CAP: usize = 8;
/// Scratch buffer size when draining ignored/unknown frames or uni streams.
const SCRATCH_BUF_SIZE: usize = 8 * 1024;

// ---------- RFC 9000 variable-length integers & frame helpers ----------

fn encode_varint(out: &mut Vec<u8>, v: u64) -> Result<()> {
    if v > MAX_VARINT {
        bail!("varint overflow: {v}");
    }
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        let bytes = ((0x4000u16) | (v as u16)).to_be_bytes();
        out.extend_from_slice(&bytes);
    } else if v < (1 << 30) {
        let bytes = ((0x8000_0000u32) | (v as u32)).to_be_bytes();
        out.extend_from_slice(&bytes);
    } else {
        let bytes = (0xc000_0000_0000_0000u64 | v).to_be_bytes();
        out.extend_from_slice(&bytes);
    }
    Ok(())
}

fn decode_varint_slice(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf.first().ok_or_else(|| anyhow!("empty varint"))?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        bail!("truncated varint: need {len} bytes, have {}", buf.len());
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | (b as u64);
    }
    Ok((v, len))
}

/// Read a QUIC varint from a `RecvStream`.
/// Returns `Ok(None)` only on clean FIN before the first byte; EOF mid-varint
/// returns an error.
async fn read_varint_opt(recv: &mut quinn::RecvStream) -> Result<Option<u64>> {
    let mut first = [0u8; 1];
    loop {
        match recv.read(&mut first).await {
            Ok(None) => return Ok(None),
            Ok(Some(0)) => continue,
            Ok(Some(_)) => break,
            Err(e) => return Err(anyhow!("stream read: {e}")),
        }
    }
    let len = 1usize << (first[0] >> 6);
    let mut v = (first[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        recv.read_exact(&mut rest[..len - 1])
            .await
            .map_err(|e| anyhow!("truncated varint: {e}"))?;
        for &b in &rest[..len - 1] {
            v = (v << 8) | (b as u64);
        }
    }
    Ok(Some(v))
}

async fn read_varint(recv: &mut quinn::RecvStream) -> Result<u64> {
    read_varint_opt(recv)
        .await?
        .ok_or_else(|| anyhow!("unexpected EOF reading varint"))
}

fn encode_frame_header(ty: u64, len: u64) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(16);
    encode_varint(&mut out, ty)?;
    encode_varint(&mut out, len)?;
    Ok(out)
}

fn encode_frame(ty: u64, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(16 + payload.len());
    encode_varint(&mut out, ty)?;
    encode_varint(&mut out, payload.len() as u64)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Drain `len` bytes from `recv` using a bounded scratch buffer, rejecting
/// lengths exceeding `cap` before doing any allocation or read.
async fn skip_bytes(recv: &mut quinn::RecvStream, len: u64, cap: u64) -> Result<()> {
    if len > cap {
        bail!("h3 frame length {len} exceeds cap {cap}");
    }
    let mut remaining = len;
    let mut scratch = [0u8; SCRATCH_BUF_SIZE];
    while remaining > 0 {
        let to_read = (remaining as usize).min(scratch.len());
        match recv.read(&mut scratch[..to_read]).await {
            Ok(Some(0)) => continue,
            Ok(Some(n)) => remaining -= n as u64,
            Ok(None) => bail!("unexpected EOF skipping h3 frame payload"),
            Err(e) => bail!("stream read skipping h3 frame: {e}"),
        }
    }
    Ok(())
}

fn encode_control_settings_prefix() -> Result<Vec<u8>> {
    let mut settings_payload = Vec::with_capacity(8);
    encode_varint(&mut settings_payload, SETTINGS_QPACK_MAX_TABLE_CAPACITY)?;
    encode_varint(&mut settings_payload, 0)?;
    encode_varint(&mut settings_payload, SETTINGS_QPACK_BLOCKED_STREAMS)?;
    encode_varint(&mut settings_payload, 0)?;

    let mut out = Vec::with_capacity(16);
    encode_varint(&mut out, UNI_CONTROL)?;
    encode_varint(&mut out, FRAME_SETTINGS)?;
    encode_varint(&mut out, settings_payload.len() as u64)?;
    out.extend_from_slice(&settings_payload);
    Ok(out)
}

fn parse_settings_payload(payload: &[u8]) -> Result<()> {
    // RFC 9114 section 7.2.4: duplicate setting identifiers and
    // the reserved HTTP/2 setting identifiers (0x2..=0x5) are
    // H3_SETTINGS_ERROR. Unknown identifiers are ignored.
    // SETTINGS_ENABLE_CONNECT_PROTOCOL (0x8, RFC 9220) only
    // allows values 0 and 1.
    let mut seen: Vec<u64> = Vec::new();
    let mut off = 0usize;
    while off < payload.len() {
        let (id, n1) = decode_varint_slice(&payload[off..])
            .map_err(|e| anyhow!("malformed SETTINGS id: {e}"))?;
        off += n1;
        let (val, n2) = decode_varint_slice(&payload[off..])
            .map_err(|e| anyhow!("malformed SETTINGS value: {e}"))?;
        off += n2;
        if (0x2..=0x5).contains(&id) {
            bail!("reserved HTTP/2 SETTINGS identifier {id:#x}");
        }
        if seen.contains(&id) {
            bail!("duplicate SETTINGS identifier {id:#x}");
        }
        seen.push(id);
        if id == 0x8 && val > 1 {
            bail!("SETTINGS_ENABLE_CONNECT_PROTOCOL value {val} not 0/1");
        }
    }
    Ok(())
}

fn parse_goaway_payload(payload: &[u8]) -> Result<u64> {
    let (id, used) =
        decode_varint_slice(payload).map_err(|e| anyhow!("malformed GOAWAY payload: {e}"))?;
    if used != payload.len() {
        bail!("trailing bytes in GOAWAY payload");
    }
    Ok(id)
}

// ---------- QPACK & HTTP header conversion ----------

/// Conservative cap on raw encoded QPACK block bytes before allocation,
/// relative to the decoded `sum(name + value)` cap.
fn max_encoded_header_bytes(max_decoded: usize) -> u64 {
    (max_decoded as u64)
        .saturating_mul(2)
        .saturating_add(4096)
        .min(MAX_FRAME_SKIP_BYTES)
}

/// Decoder field-section cap passed to `simoom-qpack`. Because RFC 9114 counts
/// `name + value + 32` per field, scaling by 33 avoids false rejections on many
/// short headers while still bounding static-table/Huffman expansion before the
/// exact `sum(name + value) <= max_decoded` check runs.
fn qpack_decoder_section_cap(max_decoded: usize) -> u64 {
    (max_decoded as u64)
        .saturating_mul(33)
        .saturating_add(4096)
        .min(MAX_FRAME_SKIP_BYTES)
}

fn qpack_encode_fields(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut enc = simoom_qpack::Encoder::new();
    let mut out = Vec::new();
    enc.encode(0, fields, &mut out);
    out
}

fn qpack_decode_fields(
    block: &[u8],
    max_decoded_bytes: usize,
) -> std::result::Result<Vec<(String, String)>, (u32, anyhow::Error)> {
    let mut dec = simoom_qpack::Decoder::new(0, 0, qpack_decoder_section_cap(max_decoded_bytes));
    let fields = match dec.decode(0, block) {
        Ok(simoom_qpack::Decoded::Fields(fields)) => fields,
        Ok(simoom_qpack::Decoded::Blocked) => {
            return Err((
                QPACK_DECOMPRESSION_FAILED,
                anyhow!("qpack header section blocked despite zero dynamic table"),
            ));
        }
        Err(simoom_qpack::Error::FieldSectionTooLarge) => {
            return Err((
                H3_MESSAGE_ERROR,
                anyhow!("header field section exceeds size limit"),
            ));
        }
        Err(e) => {
            return Err((
                QPACK_DECOMPRESSION_FAILED,
                anyhow!("qpack decode error: {e}"),
            ));
        }
    };

    let mut total: usize = 0;
    let mut out = Vec::with_capacity(fields.len());
    for f in fields {
        total = total
            .checked_add(f.name.len())
            .and_then(|t| t.checked_add(f.value.len()))
            .ok_or_else(|| (H3_MESSAGE_ERROR, anyhow!("header size overflow")))?;
        if total > max_decoded_bytes {
            return Err((
                H3_MESSAGE_ERROR,
                anyhow!("decoded headers exceed cap ({total} > {max_decoded_bytes})"),
            ));
        }
        let name = String::from_utf8(f.name)
            .map_err(|_| (H3_MESSAGE_ERROR, anyhow!("non-UTF-8 header name")))?;
        let value = String::from_utf8_lossy(&f.value).into_owned();
        out.push((name, value));
    }
    Ok(out)
}

fn is_hop_by_hop(lower: &str) -> bool {
    matches!(
        lower,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "host"
    )
}

fn encode_request_headers(req: &HttpRequest) -> Result<Vec<u8>> {
    if req.method.is_empty() {
        bail!("h3 request missing :method");
    }
    let path = if req.path.is_empty() {
        "/"
    } else {
        req.path.as_str()
    };

    let mut owned: Vec<(String, String)> = Vec::with_capacity(req.headers.len() + 4);
    owned.push((":method".into(), req.method.clone()));
    owned.push((":scheme".into(), "https".into()));
    if !req.authority.is_empty() {
        owned.push((":authority".into(), req.authority.clone()));
    }
    owned.push((":path".into(), path.to_string()));

    for (k, v) in &req.headers {
        if k.is_empty() || k.starts_with(':') {
            bail!("invalid request header name: {k:?}");
        }
        let lower = k.to_ascii_lowercase();
        // RFC 9114 forbids connection-specific headers on H3.
        if is_hop_by_hop(&lower) || (lower == "te" && !v.eq_ignore_ascii_case("trailers")) {
            continue;
        }
        owned.push((lower, v.clone()));
    }

    let refs: Vec<(&[u8], &[u8])> = owned
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    let block = qpack_encode_fields(&refs);
    encode_frame(FRAME_HEADERS, &block)
}

fn decode_request_headers(
    block: &[u8],
    max_decoded_bytes: usize,
) -> std::result::Result<HttpRequest, (u32, anyhow::Error)> {
    let fields = qpack_decode_fields(block, max_decoded_bytes)?;
    let mut method: Option<String> = None;
    let mut path: Option<String> = None;
    let mut scheme: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut headers = Vec::new();
    let mut seen_regular = false;

    for (k, v) in fields {
        if k.starts_with(':') {
            if seen_regular {
                return Err((
                    H3_MESSAGE_ERROR,
                    anyhow!("pseudo-header {k} after regular header"),
                ));
            }
            match k.as_str() {
                ":method" => {
                    if method.replace(v).is_some() {
                        return Err((H3_MESSAGE_ERROR, anyhow!("duplicate :method")));
                    }
                }
                ":path" => {
                    if path.replace(v).is_some() {
                        return Err((H3_MESSAGE_ERROR, anyhow!("duplicate :path")));
                    }
                }
                ":scheme" => {
                    if scheme.replace(v).is_some() {
                        return Err((H3_MESSAGE_ERROR, anyhow!("duplicate :scheme")));
                    }
                }
                ":authority" => {
                    if authority.replace(v).is_some() {
                        return Err((H3_MESSAGE_ERROR, anyhow!("duplicate :authority")));
                    }
                }
                _ => {
                    return Err((
                        H3_MESSAGE_ERROR,
                        anyhow!("unknown request pseudo-header: {k}"),
                    ));
                }
            }
        } else {
            seen_regular = true;
            if k.is_empty() {
                return Err((H3_MESSAGE_ERROR, anyhow!("empty header name")));
            }
            headers.push((k, v));
        }
    }

    let method = method.ok_or_else(|| (H3_MESSAGE_ERROR, anyhow!("missing :method")))?;
    if method.is_empty() {
        return Err((H3_MESSAGE_ERROR, anyhow!("empty :method")));
    }
    let path = match path {
        Some(p) if !p.is_empty() => p,
        _ if method.eq_ignore_ascii_case("CONNECT") => String::new(),
        _ => return Err((H3_MESSAGE_ERROR, anyhow!("missing or empty :path"))),
    };
    if scheme.is_none() && !method.eq_ignore_ascii_case("CONNECT") {
        return Err((H3_MESSAGE_ERROR, anyhow!("missing :scheme")));
    }
    let authority = authority
        .or_else(|| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone())
        })
        .unwrap_or_default();

    Ok(HttpRequest {
        method,
        path,
        authority,
        headers,
    })
}

fn encode_response_headers(status: u16, headers: &[(String, String)]) -> Result<Vec<u8>> {
    if !(100..=599).contains(&status) {
        bail!("invalid HTTP status code: {status}");
    }
    let mut owned: Vec<(String, String)> = Vec::with_capacity(headers.len() + 1);
    owned.push((":status".into(), status.to_string()));
    for (k, v) in headers {
        if k.is_empty() || k.starts_with(':') {
            bail!("invalid response header name: {k:?}");
        }
        let lower = k.to_ascii_lowercase();
        if is_hop_by_hop(&lower) || (lower == "te" && !v.eq_ignore_ascii_case("trailers")) {
            continue;
        }
        owned.push((lower, v.clone()));
    }
    let refs: Vec<(&[u8], &[u8])> = owned
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    let block = qpack_encode_fields(&refs);
    encode_frame(FRAME_HEADERS, &block)
}

fn decode_response_headers(block: &[u8], max_decoded_bytes: usize) -> Result<HttpResponseHead> {
    let fields = qpack_decode_fields(block, max_decoded_bytes).map_err(|(_, e)| e)?;
    let mut status: Option<u16> = None;
    let mut headers = Vec::new();
    let mut seen_regular = false;

    for (k, v) in fields {
        if k.starts_with(':') {
            if seen_regular {
                bail!("pseudo-header {k} after regular header");
            }
            if k == ":status" {
                let code: u16 = v
                    .parse()
                    .map_err(|_| anyhow!("invalid :status value: {v:?}"))?;
                if !(100..=599).contains(&code) {
                    bail!("out-of-range :status: {code}");
                }
                if status.replace(code).is_some() {
                    bail!("duplicate :status");
                }
            } else {
                bail!("unexpected response pseudo-header: {k}");
            }
        } else {
            seen_regular = true;
            if k.is_empty() {
                bail!("empty response header name");
            }
            headers.push((k, v));
        }
    }

    let status = status.ok_or_else(|| anyhow!("missing :status in response"))?;
    Ok(HttpResponseHead { status, headers })
}

// ---------- Unidirectional critical streams ----------

struct UniSendStreams {
    _control: quinn::SendStream,
    _qpack_enc: quinn::SendStream,
    _qpack_dec: quinn::SendStream,
}

async fn open_local_uni_streams(conn: &quinn::Connection) -> Result<UniSendStreams> {
    let mut control = conn
        .open_uni()
        .await
        .map_err(|e| anyhow!("open control uni stream: {e}"))?;
    let control_prefix = encode_control_settings_prefix()?;
    control
        .write_all(&control_prefix)
        .await
        .map_err(|e| anyhow!("write SETTINGS on control stream: {e}"))?;

    let mut qpack_enc = conn
        .open_uni()
        .await
        .map_err(|e| anyhow!("open QPACK encoder uni stream: {e}"))?;
    let mut enc_hdr = Vec::with_capacity(1);
    encode_varint(&mut enc_hdr, UNI_QPACK_ENCODER)?;
    qpack_enc
        .write_all(&enc_hdr)
        .await
        .map_err(|e| anyhow!("write QPACK encoder stream type: {e}"))?;

    let mut qpack_dec = conn
        .open_uni()
        .await
        .map_err(|e| anyhow!("open QPACK decoder uni stream: {e}"))?;
    let mut dec_hdr = Vec::with_capacity(1);
    encode_varint(&mut dec_hdr, UNI_QPACK_DECODER)?;
    qpack_dec
        .write_all(&dec_hdr)
        .await
        .map_err(|e| anyhow!("write QPACK decoder stream type: {e}"))?;

    Ok(UniSendStreams {
        _control: control,
        _qpack_enc: qpack_enc,
        _qpack_dec: qpack_dec,
    })
}

#[derive(Clone, Copy)]
enum UniRole {
    Client,
    Server,
}

#[derive(Clone)]
enum PeerSettingsState {
    Pending,
    Received,
    Failed(u32, String),
}

/// Gate on the peer's control-stream `SETTINGS` frame.
///
/// RFC 9114 §6.2.1: the first frame on each control stream MUST be
/// SETTINGS, and §7.2.4: an endpoint that receives a control stream
/// whose first frame is not SETTINGS MUST treat it as
/// `H3_MISSING_SETTINGS`. A peer that never opens a control stream
/// (or delays SETTINGS) must not get requests processed either:
/// client `connect` waits on this gate before returning, and the
/// server waits on it before dispatching each request stream, both
/// with a bounded timeout after which the connection is closed
/// with `H3_MISSING_SETTINGS`.
struct PeerSettingsGate {
    state: std::sync::Mutex<PeerSettingsState>,
    notify: Notify,
}

impl PeerSettingsGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(PeerSettingsState::Pending),
            notify: Notify::new(),
        })
    }

    fn mark_received(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*state, PeerSettingsState::Pending) {
            *state = PeerSettingsState::Received;
            drop(state);
            self.notify.notify_waiters();
        }
    }

    fn mark_failed(&self, code: u32, msg: String) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*state, PeerSettingsState::Pending) {
            *state = PeerSettingsState::Failed(code, msg);
            drop(state);
            self.notify.notify_waiters();
        }
    }

    fn is_received(&self) -> bool {
        matches!(
            *self.state.lock().unwrap_or_else(|e| e.into_inner()),
            PeerSettingsState::Received
        )
    }

    /// Wait until SETTINGS arrives or a protocol error settles the
    /// gate. Callers apply their own timeout.
    async fn wait(&self) -> std::result::Result<(), (u32, String)> {
        loop {
            // Register for wakeup before checking state so a mark
            // racing the check cannot be missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match &*self.state.lock().unwrap_or_else(|e| e.into_inner()) {
                PeerSettingsState::Received => return Ok(()),
                PeerSettingsState::Failed(code, msg) => return Err((*code, msg.clone())),
                PeerSettingsState::Pending => {}
            }
            notified.await;
        }
    }
}

enum UniEvent {
    Goaway,
    ProtocolError(u32, String),
}

/// Shared per-connection state for the peer's critical
/// unidirectional streams (control + QPACK encoder/decoder).
#[derive(Clone)]
struct PeerUniState {
    seen_control: Arc<AtomicBool>,
    seen_qpack_enc: Arc<AtomicBool>,
    seen_qpack_dec: Arc<AtomicBool>,
    settings_gate: Arc<PeerSettingsGate>,
}

impl PeerUniState {
    fn new() -> Self {
        Self {
            seen_control: Arc::new(AtomicBool::new(false)),
            seen_qpack_enc: Arc::new(AtomicBool::new(false)),
            seen_qpack_dec: Arc::new(AtomicBool::new(false)),
            settings_gate: PeerSettingsGate::new(),
        }
    }
}

async fn drain_discard(recv: &mut quinn::RecvStream) -> Result<()> {
    // QPACK streams with capacity 0 should carry almost nothing;
    // cap total drained bytes so a flooding peer cannot pin us.
    let mut buf = [0u8; SCRATCH_BUF_SIZE];
    let mut total: u64 = 0;
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                total = total.saturating_add(n as u64);
                if total > 16 * 1024 * 1024 {
                    let _ = recv.stop(H3_FRAME_ERROR.into());
                    return Err(anyhow!("uni stream drain budget exceeded"));
                }
            }
            Ok(None) => return Ok(()),
            Err(e) => return Err(anyhow!("uni stream read: {e}")),
        }
    }
}

async fn handle_peer_uni_stream(
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    role: UniRole,
    peer: PeerUniState,
    on_event: impl Fn(UniEvent),
) {
    let stream_type = match read_varint_opt(&mut recv).await {
        Ok(Some(t)) => t,
        Ok(None) | Err(_) => return,
    };

    match stream_type {
        UNI_CONTROL => {
            if peer.seen_control.swap(true, Ordering::AcqRel) {
                on_event(UniEvent::ProtocolError(
                    H3_STREAM_CREATION_ERROR,
                    "duplicate control stream".into(),
                ));
                return;
            }
            let mut got_settings = false;
            let mut unknown_frames: u32 = 0;
            let mut unknown_bytes: u64 = 0;
            loop {
                let frame_ty = match read_varint_opt(&mut recv).await {
                    Ok(Some(ty)) => ty,
                    Ok(None) => {
                        if conn.close_reason().is_none() {
                            // Closed before any SETTINGS frame: the
                            // mandatory first frame never arrived.
                            let (code, msg) = if got_settings {
                                (H3_CLOSED_CRITICAL_STREAM, "peer closed control stream")
                            } else {
                                (
                                    H3_MISSING_SETTINGS,
                                    "peer closed control stream before SETTINGS",
                                )
                            };
                            on_event(UniEvent::ProtocolError(code, msg.into()));
                        }
                        return;
                    }
                    Err(_) => return,
                };
                let frame_len = match read_varint(&mut recv).await {
                    Ok(l) => l,
                    Err(e) => {
                        if conn.close_reason().is_none() {
                            on_event(UniEvent::ProtocolError(
                                H3_FRAME_ERROR,
                                format!("control frame length error: {e}"),
                            ));
                        }
                        return;
                    }
                };

                if !got_settings {
                    if frame_ty != FRAME_SETTINGS {
                        on_event(UniEvent::ProtocolError(
                            H3_MISSING_SETTINGS,
                            format!("expected SETTINGS first on control stream, got {frame_ty:#x}"),
                        ));
                        return;
                    }
                    if frame_len > MAX_SETTINGS_BYTES {
                        on_event(UniEvent::ProtocolError(
                            H3_SETTINGS_ERROR,
                            format!("SETTINGS frame too large: {frame_len}"),
                        ));
                        return;
                    }
                    let mut payload = vec![0u8; frame_len as usize];
                    if let Err(e) = recv.read_exact(&mut payload).await {
                        if conn.close_reason().is_none() {
                            on_event(UniEvent::ProtocolError(
                                H3_FRAME_ERROR,
                                format!("truncated SETTINGS frame: {e}"),
                            ));
                        }
                        return;
                    }
                    if let Err(e) = parse_settings_payload(&payload) {
                        on_event(UniEvent::ProtocolError(H3_SETTINGS_ERROR, e.to_string()));
                        return;
                    }
                    got_settings = true;
                    peer.settings_gate.mark_received();
                    continue;
                }

                match frame_ty {
                    FRAME_SETTINGS => {
                        on_event(UniEvent::ProtocolError(
                            H3_FRAME_UNEXPECTED,
                            "duplicate SETTINGS frame on control stream".into(),
                        ));
                        return;
                    }
                    FRAME_DATA | FRAME_HEADERS | FRAME_PUSH_PROMISE => {
                        on_event(UniEvent::ProtocolError(
                            H3_FRAME_UNEXPECTED,
                            format!("unexpected frame {frame_ty:#x} on control stream"),
                        ));
                        return;
                    }
                    FRAME_GOAWAY => {
                        if frame_len == 0 || frame_len > 8 {
                            on_event(UniEvent::ProtocolError(
                                H3_FRAME_ERROR,
                                format!("invalid GOAWAY length: {frame_len}"),
                            ));
                            return;
                        }
                        let mut payload = vec![0u8; frame_len as usize];
                        if let Err(e) = recv.read_exact(&mut payload).await {
                            if conn.close_reason().is_none() {
                                on_event(UniEvent::ProtocolError(
                                    H3_FRAME_ERROR,
                                    format!("truncated GOAWAY frame: {e}"),
                                ));
                            }
                            return;
                        }
                        if let Err(e) = parse_goaway_payload(&payload) {
                            on_event(UniEvent::ProtocolError(H3_FRAME_ERROR, e.to_string()));
                            return;
                        }
                        on_event(UniEvent::Goaway);
                    }
                    // Includes FRAME_CANCEL_PUSH, FRAME_MAX_PUSH_ID, and unknown/GREASE frames.
                    _ => {
                        unknown_frames += 1;
                        unknown_bytes = unknown_bytes.saturating_add(frame_len);
                        if unknown_frames > 1024 || unknown_bytes > 16 * 1024 * 1024 {
                            on_event(UniEvent::ProtocolError(
                                H3_FRAME_ERROR,
                                "too many unknown control frames".into(),
                            ));
                            return;
                        }
                        if let Err(e) = skip_bytes(&mut recv, frame_len, MAX_FRAME_SKIP_BYTES).await
                        {
                            if conn.close_reason().is_none() {
                                on_event(UniEvent::ProtocolError(H3_FRAME_ERROR, e.to_string()));
                            }
                            return;
                        }
                    }
                }
            }
        }
        UNI_QPACK_ENCODER => {
            if peer.seen_qpack_enc.swap(true, Ordering::AcqRel) {
                on_event(UniEvent::ProtocolError(
                    H3_STREAM_CREATION_ERROR,
                    "duplicate QPACK encoder stream".into(),
                ));
                return;
            }
            if drain_discard(&mut recv).await.is_ok() && conn.close_reason().is_none() {
                on_event(UniEvent::ProtocolError(
                    H3_CLOSED_CRITICAL_STREAM,
                    "peer closed QPACK encoder stream".into(),
                ));
            }
        }
        UNI_QPACK_DECODER => {
            if peer.seen_qpack_dec.swap(true, Ordering::AcqRel) {
                on_event(UniEvent::ProtocolError(
                    H3_STREAM_CREATION_ERROR,
                    "duplicate QPACK decoder stream".into(),
                ));
                return;
            }
            if drain_discard(&mut recv).await.is_ok() && conn.close_reason().is_none() {
                on_event(UniEvent::ProtocolError(
                    H3_CLOSED_CRITICAL_STREAM,
                    "peer closed QPACK decoder stream".into(),
                ));
            }
        }
        UNI_PUSH => match role {
            UniRole::Server => {
                on_event(UniEvent::ProtocolError(
                    H3_STREAM_CREATION_ERROR,
                    "client opened push stream".into(),
                ));
            }
            UniRole::Client => {
                let _ = recv.stop(H3_REQUEST_CANCELLED.into());
            }
        },
        _ => {
            // RFC 9114 §6.2.3: abort unknown/GREASE unidirectional streams.
            let _ = recv.stop(H3_STREAM_CREATION_ERROR.into());
        }
    }
}

// ---------- Bounded BoxStream adapters for HTTP/3 bodies ----------

/// Already-finished write-side body stream used for `end_of_stream = true`
/// requests (no request body).
struct FinishedWriteStream;

impl AsyncRead for FinishedWriteStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FinishedWriteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "request stream already finished (end_of_stream)",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

enum WriteCmd {
    Data(Bytes),
    Flush(oneshot::Sender<io::Result<()>>),
    Shutdown(oneshot::Sender<io::Result<()>>),
}

type ReserveFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<WriteCmd>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct H3BodyWriter {
    tx: Option<mpsc::Sender<WriteCmd>>,
    reserve_fut: Option<ReserveFuture>,
    wait_ack: Option<oneshot::Receiver<io::Result<()>>>,
    err_rx: watch::Receiver<Option<String>>,
    aborted: Arc<AtomicBool>,
    abort_notify: Arc<Notify>,
    shutting_down: bool,
    finished: bool,
}

impl H3BodyWriter {
    fn new(
        tx: mpsc::Sender<WriteCmd>,
        err_rx: watch::Receiver<Option<String>>,
        aborted: Arc<AtomicBool>,
        abort_notify: Arc<Notify>,
    ) -> Self {
        Self {
            tx: Some(tx),
            reserve_fut: None,
            wait_ack: None,
            err_rx,
            aborted,
            abort_notify,
            shutting_down: false,
            finished: false,
        }
    }

    fn pump_error(&self) -> io::Error {
        if let Some(msg) = self.err_rx.borrow().as_ref() {
            io::Error::new(io::ErrorKind::BrokenPipe, msg.clone())
        } else {
            io::Error::new(io::ErrorKind::BrokenPipe, "h3 body writer closed")
        }
    }

    /// Poll the queued Flush/Shutdown ack. Consuming a Shutdown
    /// ack (via either poll_flush or poll_shutdown) marks the
    /// writer finished exactly once; neither entry point may
    /// assume it is the one that observes the ack.
    fn poll_pending_ack(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(rx) = self.wait_ack.as_mut() else {
            // Ack already consumed by the interleaved call.
            if self.shutting_down {
                self.finished = true;
                self.tx = None;
            }
            return Poll::Ready(Ok(()));
        };
        match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(res)) => {
                self.wait_ack = None;
                if self.shutting_down {
                    self.finished = true;
                    self.tx = None;
                }
                Poll::Ready(res)
            }
            Poll::Ready(Err(_)) => {
                self.wait_ack = None;
                if self.shutting_down {
                    self.finished = true;
                    self.tx = None;
                }
                Poll::Ready(Err(self.pump_error()))
            }
        }
    }

    fn poll_permit(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<mpsc::OwnedPermit<WriteCmd>>> {
        if self.err_rx.borrow().is_some() {
            return Poll::Ready(Err(self.pump_error()));
        }
        loop {
            if let Some(fut) = self.reserve_fut.as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(permit)) => {
                        self.reserve_fut = None;
                        return Poll::Ready(Ok(permit));
                    }
                    Poll::Ready(Err(_)) => {
                        self.reserve_fut = None;
                        return Poll::Ready(Err(self.pump_error()));
                    }
                }
            }
            let Some(tx) = self.tx.as_ref() else {
                return Poll::Ready(Err(self.pump_error()));
            };
            match tx.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(self.pump_error()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.reserve_fut = Some(Box::pin(tx.clone().reserve_owned()));
                }
            }
        }
    }
}

impl Drop for H3BodyWriter {
    fn drop(&mut self) {
        if !self.finished && !self.shutting_down {
            self.aborted.store(true, Ordering::Release);
            self.abort_notify.notify_one();
        }
    }
}

impl AsyncRead for H3BodyWriter {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3BodyWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.finished || self.shutting_down {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h3 body writer already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Clear any abandoned flush ack from an earlier cancelled flush().
        self.wait_ack = None;

        match self.poll_permit(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(permit)) => {
                let n = buf.len().min(BODY_CHUNK_SIZE);
                permit.send(WriteCmd::Data(Bytes::copy_from_slice(&buf[..n])));
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.finished {
            return Poll::Ready(Ok(()));
        }
        // Flush interleaved with an in-progress shutdown waits on
        // the shutdown ack instead of queueing a Flush behind it;
        // consuming that ack here must not break poll_shutdown.
        if self.shutting_down {
            return self.poll_pending_ack(cx);
        }
        if self.wait_ack.is_none() {
            match self.poll_permit(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(permit)) => {
                    let (ack_tx, ack_rx) = oneshot::channel();
                    permit.send(WriteCmd::Flush(ack_tx));
                    self.wait_ack = Some(ack_rx);
                }
            }
        }
        self.poll_pending_ack(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.finished {
            return Poll::Ready(Ok(()));
        }
        if !self.shutting_down {
            self.wait_ack = None;
            match self.poll_permit(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.finished = true;
                    self.tx = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(permit)) => {
                    let (ack_tx, ack_rx) = oneshot::channel();
                    permit.send(WriteCmd::Shutdown(ack_tx));
                    self.shutting_down = true;
                    self.wait_ack = Some(ack_rx);
                }
            }
        }
        // wait_ack may already have been consumed by an
        // interleaved poll_flush; poll_pending_ack handles that
        // without panicking.
        self.poll_pending_ack(cx)
    }
}

async fn write_data_frame_abortable(
    send: &mut quinn::SendStream,
    chunk: &[u8],
    aborted: &AtomicBool,
    abort_notify: &Notify,
) -> std::result::Result<(), Option<io::Error>> {
    if aborted.load(Ordering::Acquire) {
        return Err(None);
    }
    let hdr = encode_frame_header(FRAME_DATA, chunk.len() as u64)
        .map_err(|e| Some(io::Error::new(io::ErrorKind::InvalidInput, e)))?;

    let write_fut = async {
        send.write_all(&hdr).await?;
        send.write_all(chunk).await?;
        Ok::<(), quinn::WriteError>(())
    };

    tokio::select! {
        biased;
        _ = abort_notify.notified() => {
            Err(None)
        }
        res = write_fut => {
            res.map_err(|e| Some(io::Error::new(io::ErrorKind::BrokenPipe, format!("h3 write DATA: {e}"))))
        }
    }
}

async fn run_write_pump(
    mut send: quinn::SendStream,
    mut rx: mpsc::Receiver<WriteCmd>,
    aborted: Arc<AtomicBool>,
    abort_notify: Arc<Notify>,
    err_tx: watch::Sender<Option<String>>,
) {
    while let Some(cmd) = rx.recv().await {
        if aborted.load(Ordering::Acquire) {
            let _ = send.reset(H3_REQUEST_CANCELLED.into());
            return;
        }
        match cmd {
            WriteCmd::Data(bytes) => {
                for slice in bytes.chunks(BODY_CHUNK_SIZE) {
                    if slice.is_empty() {
                        continue;
                    }
                    match write_data_frame_abortable(&mut send, slice, &aborted, &abort_notify)
                        .await
                    {
                        Ok(()) => {}
                        Err(None) => {
                            let _ = send.reset(H3_REQUEST_CANCELLED.into());
                            return;
                        }
                        Err(Some(io_err)) => {
                            let _ = err_tx.send(Some(io_err.to_string()));
                            return;
                        }
                    }
                }
            }
            WriteCmd::Flush(ack) => {
                let _ = ack.send(Ok(()));
            }
            WriteCmd::Shutdown(ack) => {
                let res = send.finish().map_err(|e| {
                    io::Error::new(io::ErrorKind::BrokenPipe, format!("h3 finish: {e}"))
                });
                if let Err(ref e) = res {
                    let _ = err_tx.send(Some(e.to_string()));
                }
                let _ = ack.send(res);
                return;
            }
        }
    }
    // Channel closed without Shutdown: reset so peer does not hang or see truncated EOF.
    let _ = send.reset(H3_REQUEST_CANCELLED.into());
}

fn spawn_write_body(send: quinn::SendStream) -> BoxStream {
    let (tx, rx) = mpsc::channel(BODY_CHAN_CAP);
    let (err_tx, err_rx) = watch::channel(None);
    let aborted = Arc::new(AtomicBool::new(false));
    let abort_notify = Arc::new(Notify::new());
    let writer = H3BodyWriter::new(tx, err_rx, aborted.clone(), abort_notify.clone());
    tokio::spawn(run_write_pump(send, rx, aborted, abort_notify, err_tx));
    Box::pin(writer)
}

struct H3BodyReader {
    rx: mpsc::Receiver<io::Result<Bytes>>,
    buf: Bytes,
    eof: bool,
}

impl AsyncRead for H3BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(dst.remaining());
                dst.put_slice(&self.buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if !chunk.is_empty() {
                        self.buf = chunk;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    self.eof = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
    }
}

impl AsyncWrite for H3BodyReader {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "h3 body reader is read-only",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn read_err_to_io(e: quinn::ReadError) -> io::Error {
    match e {
        quinn::ReadError::Reset(code) => io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("h3 stream reset by peer (code {code})"),
        ),
        quinn::ReadError::ConnectionLost(c) => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("h3 connection lost: {c}"),
        ),
        other => io::Error::other(format!("h3 stream read: {other}")),
    }
}

async fn run_read_pump(mut recv: quinn::RecvStream, tx: mpsc::Sender<io::Result<Bytes>>) {
    let mut chunk_buf = vec![0u8; BODY_CHUNK_SIZE];
    // Budget for non-DATA frames (trailers/unknown): bounded count
    // and bytes so GREASE flooding cannot pin the pump.
    let mut skipped_frames: u32 = 0;
    let mut skipped_bytes: u64 = 0;
    loop {
        let frame_ty = tokio::select! {
            biased;
            _ = tx.closed() => {
                let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                return;
            }
            res = read_varint_opt(&mut recv) => res,
        };

        let frame_ty = match frame_ty {
            Ok(Some(ty)) => ty,
            Ok(None) => return, // clean FIN -> EOF
            Err(e) => {
                let _ = tx
                    .send(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)))
                    .await;
                return;
            }
        };

        let frame_len = tokio::select! {
            biased;
            _ = tx.closed() => {
                let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                return;
            }
            res = read_varint(&mut recv) => res,
        };
        let frame_len = match frame_len {
            Ok(l) => l,
            Err(e) => {
                let _ = tx
                    .send(Err(io::Error::new(io::ErrorKind::InvalidData, e)))
                    .await;
                return;
            }
        };

        if frame_ty != FRAME_DATA {
            skipped_frames += 1;
            skipped_bytes = skipped_bytes.saturating_add(frame_len);
            if skipped_frames > 1024 || skipped_bytes > 64 * 1024 * 1024 {
                let _ = recv.stop(H3_FRAME_ERROR.into());
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "h3 too many non-DATA frames on request stream",
                    )))
                    .await;
                return;
            }
        }
        match frame_ty {
            FRAME_DATA => {
                let mut remaining = frame_len;
                while remaining > 0 {
                    let to_read = (remaining as usize).min(BODY_CHUNK_SIZE);
                    let read_res = tokio::select! {
                        biased;
                        _ = tx.closed() => {
                            let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                            return;
                        }
                        res = recv.read(&mut chunk_buf[..to_read]) => res,
                    };
                    match read_res {
                        Ok(Some(0)) => continue,
                        Ok(Some(n)) => {
                            remaining -= n as u64;
                            let data = Bytes::copy_from_slice(&chunk_buf[..n]);
                            if tx.send(Ok(data)).await.is_err() {
                                let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                                return;
                            }
                        }
                        Ok(None) => {
                            let _ = tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "h3 truncated DATA frame",
                                )))
                                .await;
                            return;
                        }
                        Err(e) => {
                            let _ = tx.send(Err(read_err_to_io(e))).await;
                            return;
                        }
                    }
                }
            }
            FRAME_HEADERS => {
                // Subsequent HEADERS frames are trailers; ignore within length cap.
                let skip_res = tokio::select! {
                    biased;
                    _ = tx.closed() => {
                        let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                        return;
                    }
                    res = skip_bytes(&mut recv, frame_len, MAX_FRAME_SKIP_BYTES) => res,
                };
                if let Err(e) = skip_res {
                    let _ = recv.stop(H3_FRAME_ERROR.into());
                    let _ = tx
                        .send(Err(io::Error::new(io::ErrorKind::InvalidData, e)))
                        .await;
                    return;
                }
            }
            FRAME_SETTINGS | FRAME_GOAWAY | FRAME_CANCEL_PUSH | FRAME_MAX_PUSH_ID => {
                let _ = recv.stop(H3_FRAME_UNEXPECTED.into());
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("h3 unexpected control frame {frame_ty:#x} on request stream"),
                    )))
                    .await;
                return;
            }
            _ => {
                let skip_res = tokio::select! {
                    biased;
                    _ = tx.closed() => {
                        let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                        return;
                    }
                    res = skip_bytes(&mut recv, frame_len, MAX_FRAME_SKIP_BYTES) => res,
                };
                if let Err(e) = skip_res {
                    let _ = recv.stop(H3_FRAME_ERROR.into());
                    let _ = tx
                        .send(Err(io::Error::new(io::ErrorKind::InvalidData, e)))
                        .await;
                    return;
                }
            }
        }
    }
}

fn spawn_read_body(recv: quinn::RecvStream) -> BoxStream {
    let (tx, rx) = mpsc::channel(BODY_CHAN_CAP);
    tokio::spawn(run_read_pump(recv, tx));
    Box::pin(H3BodyReader {
        rx,
        buf: Bytes::new(),
        eof: false,
    })
}

/// Read frames on a request or response stream until the first `HEADERS` frame
/// is found, returning its raw QPACK block. Rejects `DATA` before `HEADERS` and
/// control-only frames; skips unknown frames up to `MAX_FRAME_SKIP_BYTES`.
async fn read_first_headers_block(
    recv: &mut quinn::RecvStream,
    max_decoded_bytes: usize,
) -> std::result::Result<Vec<u8>, (u32, anyhow::Error)> {
    // Overall deadline covering in-progress reads, not just loop top.
    match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        read_first_headers_block_inner(recv, max_decoded_bytes),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => Err((H3_MESSAGE_ERROR, anyhow!("h3 HEADERS deadline exceeded"))),
    }
}

async fn read_first_headers_block_inner(
    recv: &mut quinn::RecvStream,
    max_decoded_bytes: usize,
) -> std::result::Result<Vec<u8>, (u32, anyhow::Error)> {
    // Deadline + unknown-frame budget: a peer drip-feeding GREASE
    // frames before HEADERS must not pin the stream task forever.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut unknown_frames: u32 = 0;
    let mut unknown_bytes: u64 = 0;
    let encoded_cap = max_encoded_header_bytes(max_decoded_bytes);
    loop {
        if tokio::time::Instant::now() > deadline {
            return Err((H3_MESSAGE_ERROR, anyhow!("h3 HEADERS deadline exceeded")));
        }
        let frame_ty = match read_varint_opt(recv).await {
            Ok(Some(ty)) => ty,
            Ok(None) => {
                return Err((
                    H3_MESSAGE_ERROR,
                    anyhow!("h3 stream closed before HEADERS frame"),
                ));
            }
            Err(e) => return Err((H3_FRAME_ERROR, e)),
        };
        let frame_len = read_varint(recv).await.map_err(|e| (H3_FRAME_ERROR, e))?;

        match frame_ty {
            FRAME_HEADERS => {
                if frame_len > encoded_cap {
                    return Err((
                        H3_MESSAGE_ERROR,
                        anyhow!("h3 HEADERS block length {frame_len} exceeds cap {encoded_cap}"),
                    ));
                }
                let mut block = vec![0u8; frame_len as usize];
                recv.read_exact(&mut block)
                    .await
                    .map_err(|e| (H3_FRAME_ERROR, anyhow!("truncated HEADERS frame: {e}")))?;
                return Ok(block);
            }
            FRAME_DATA => {
                return Err((
                    H3_FRAME_UNEXPECTED,
                    anyhow!("h3 DATA frame received before HEADERS"),
                ));
            }
            FRAME_SETTINGS | FRAME_GOAWAY | FRAME_CANCEL_PUSH | FRAME_MAX_PUSH_ID => {
                return Err((
                    H3_FRAME_UNEXPECTED,
                    anyhow!("h3 unexpected control frame {frame_ty:#x} on request stream"),
                ));
            }
            _ => {
                unknown_frames += 1;
                unknown_bytes = unknown_bytes.saturating_add(frame_len);
                if unknown_frames > 64 || unknown_bytes > MAX_FRAME_SKIP_BYTES {
                    return Err((
                        H3_FRAME_ERROR,
                        anyhow!("h3 too many unknown frames before HEADERS"),
                    ));
                }
                skip_bytes(recv, frame_len, MAX_FRAME_SKIP_BYTES)
                    .await
                    .map_err(|e| (H3_FRAME_ERROR, e))?;
            }
        }
    }
}

// ---------- Client ----------

struct ClientInner {
    conn: quinn::Connection,
    closed: AtomicBool,
    peer_uni: PeerUniState,
}

#[derive(Clone)]
pub struct H3ClientConn {
    inner: Arc<ClientInner>,
}

impl H3ClientConn {
    /// Wrap an established QUIC connection (ALPN `h3` already negotiated by
    /// caller), open H3 control stream + QPACK encoder/decoder streams,
    /// send `SETTINGS`, spawn a background task draining server
    /// unidirectional streams, and wait (bounded) for the server's own
    /// control-stream `SETTINGS` before returning: no request may be
    /// sent to a peer that has not sent SETTINGS (RFC 9114 §6.2.1).
    /// A peer that never sends it fails `connect` and the connection
    /// is closed with `H3_MISSING_SETTINGS`.
    pub async fn connect(conn: quinn::Connection) -> Result<Self> {
        Self::connect_with_settings_timeout(conn, PEER_SETTINGS_TIMEOUT).await
    }

    async fn connect_with_settings_timeout(
        conn: quinn::Connection,
        settings_timeout: std::time::Duration,
    ) -> Result<Self> {
        let uni_send = open_local_uni_streams(&conn).await?;
        let inner = Arc::new(ClientInner {
            conn: conn.clone(),
            closed: AtomicBool::new(false),
            peer_uni: PeerUniState::new(),
        });

        let driver_inner = Arc::downgrade(&inner);
        tokio::spawn(async move {
            // Keep our control + QPACK uni send streams alive until the QUIC
            // connection closes so strict peers never see H3_CLOSED_CRITICAL_STREAM.
            let _keep_alive = uni_send;
            loop {
                let Some(driver_inner) = driver_inner.upgrade() else {
                    break;
                };
                // Wake periodically so dropping all public handles
                // (Weak) terminates the driver even with keepalive.
                let accepted = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    driver_inner.conn.accept_uni(),
                )
                .await;
                let accepted = match accepted {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                match accepted {
                    Ok(recv) => {
                        let inner = driver_inner.clone();
                        tokio::spawn(async move {
                            handle_peer_uni_stream(
                                recv,
                                inner.conn.clone(),
                                UniRole::Client,
                                inner.peer_uni.clone(),
                                |ev| match ev {
                                    UniEvent::Goaway => {
                                        // Mark closed for new requests; keep QUIC conn alive for in-flight streams.
                                        inner.closed.store(true, Ordering::Release);
                                    }
                                    UniEvent::ProtocolError(code, msg) => {
                                        inner.peer_uni.settings_gate.mark_failed(code, msg.clone());
                                        inner.closed.store(true, Ordering::Release);
                                        inner.conn.close(code.into(), msg.as_bytes());
                                    }
                                },
                            )
                            .await;
                        });
                    }
                    Err(_) => {
                        driver_inner.peer_uni.settings_gate.mark_failed(
                            H3_MISSING_SETTINGS,
                            "connection closed before peer SETTINGS".into(),
                        );
                        driver_inner.closed.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        });

        // Enforce peer SETTINGS before any request can be sent.
        match tokio::time::timeout(settings_timeout, inner.peer_uni.settings_gate.wait()).await {
            Ok(Ok(())) => Ok(Self { inner }),
            Ok(Err((code, msg))) => {
                inner.closed.store(true, Ordering::Release);
                inner.conn.close(code.into(), msg.as_bytes());
                bail!("h3 peer SETTINGS rejected ({code:#x}): {msg}");
            }
            Err(_) => {
                inner.closed.store(true, Ordering::Release);
                inner
                    .conn
                    .close(H3_MISSING_SETTINGS.into(), b"peer did not send SETTINGS");
                bail!(
                    "h3 peer did not send SETTINGS within {settings_timeout:?} (H3_MISSING_SETTINGS)"
                );
            }
        }
    }

    /// Open a new HTTP/3 request stream, send the request `HEADERS` frame, and
    /// return a [`ClientExchange`]. When `end_of_stream` is `true`, the request
    /// send stream is finished immediately after `HEADERS` and `send_body` is an
    /// already-finished stream.
    pub async fn request(&self, req: HttpRequest, end_of_stream: bool) -> Result<ClientExchange> {
        if self.is_closed() {
            bail!("h3 client connection is closed");
        }
        // Defence in depth: connect() already waited for peer
        // SETTINGS, but never send a request without it.
        if !self.inner.peer_uni.settings_gate.is_received() {
            bail!("h3 peer SETTINGS not received (H3_MISSING_SETTINGS)");
        }
        let header_frame = encode_request_headers(&req)?;
        let (mut send, mut recv) = self
            .inner
            .conn
            .open_bi()
            .await
            .map_err(|e| anyhow!("h3 open_bi: {e}"))?;

        if let Err(e) = send.write_all(&header_frame).await {
            let _ = send.reset(H3_REQUEST_CANCELLED.into());
            return Err(anyhow!("h3 write request HEADERS: {e}"));
        }

        let send_body: BoxStream = if end_of_stream {
            send.finish()
                .map_err(|e| anyhow!("h3 finish request stream: {e}"))?;
            Box::pin(FinishedWriteStream)
        } else {
            spawn_write_body(send)
        };

        let response = Box::pin(async move {
            let block = match read_first_headers_block(&mut recv, MAX_RESPONSE_HEADER_BYTES).await {
                Ok(b) => b,
                Err((code, e)) => {
                    let _ = recv.stop(code.into());
                    return Err(e);
                }
            };
            let head = match decode_response_headers(&block, MAX_RESPONSE_HEADER_BYTES) {
                Ok(h) => h,
                Err(e) => {
                    let _ = recv.stop(H3_MESSAGE_ERROR.into());
                    return Err(e);
                }
            };
            let body = spawn_read_body(recv);
            Ok((head, body))
        });

        Ok(ClientExchange {
            send_body,
            response,
        })
    }

    /// Returns `true` if `close()` was called, a `GOAWAY` frame was received,
    /// or the underlying QUIC connection has closed.
    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire) || self.inner.conn.close_reason().is_some()
    }

    /// Close the underlying QUIC connection with `H3_NO_ERROR`.
    pub fn close(&self) {
        self.inner.closed.store(true, Ordering::Release);
        self.inner.conn.close(H3_NO_ERROR.into(), b"closed");
    }
}

// ---------- Server ----------

struct ResponseStart {
    status: u16,
    headers: Vec<(String, String)>,
    body_rx: mpsc::Receiver<WriteCmd>,
    aborted: Arc<AtomicBool>,
    abort_notify: Arc<Notify>,
    err_tx: watch::Sender<Option<String>>,
}

async fn handle_server_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    handler: ServerHandler,
    max_headers: usize,
) {
    let block = match read_first_headers_block(&mut recv, max_headers).await {
        Ok(b) => b,
        Err((code, _)) => {
            let _ = recv.stop(code.into());
            let _ = send.reset(code.into());
            return;
        }
    };

    let request = match decode_request_headers(&block, max_headers) {
        Ok(req) => req,
        Err((code, _)) => {
            let _ = recv.stop(code.into());
            let _ = send.reset(code.into());
            return;
        }
    };

    let recv_body = spawn_read_body(recv);
    let (start_tx, start_rx) = oneshot::channel::<ResponseStart>();

    let respond = Box::new(
        move |status: u16, headers: Vec<(String, String)>| -> Result<BoxStream> {
            if !(100..=599).contains(&status) {
                bail!("invalid HTTP status code: {status}");
            }
            for (k, _) in &headers {
                if k.is_empty() || k.starts_with(':') {
                    bail!("invalid response header name: {k:?}");
                }
            }
            let (body_tx, body_rx) = mpsc::channel(BODY_CHAN_CAP);
            let (err_tx, err_rx) = watch::channel(None);
            let aborted = Arc::new(AtomicBool::new(false));
            let abort_notify = Arc::new(Notify::new());
            let writer = H3BodyWriter::new(body_tx, err_rx, aborted.clone(), abort_notify.clone());

            start_tx
                .send(ResponseStart {
                    status,
                    headers,
                    body_rx,
                    aborted,
                    abort_notify,
                    err_tx,
                })
                .map_err(|_| anyhow!("h3 response stream closed before respond"))?;

            Ok(Box::pin(writer))
        },
    );

    handler(ServerExchange {
        request,
        recv_body,
        respond,
    });

    match start_rx.await {
        Ok(start) => {
            let header_frame = match encode_response_headers(start.status, &start.headers) {
                Ok(f) => f,
                Err(e) => {
                    let _ = start.err_tx.send(Some(e.to_string()));
                    let _ = send.reset(H3_INTERNAL_ERROR.into());
                    return;
                }
            };
            if let Err(e) = send.write_all(&header_frame).await {
                let _ = start
                    .err_tx
                    .send(Some(format!("h3 write response HEADERS: {e}")));
                return;
            }
            run_write_pump(
                send,
                start.body_rx,
                start.aborted,
                start.abort_notify,
                start.err_tx,
            )
            .await;
        }
        Err(_) => {
            // Handler dropped ServerExchange / respond without replying: send 500 + FIN
            // so the client observes an HTTP 500 and the QUIC connection stays healthy.
            if let Ok(frame) = encode_response_headers(500, &[]) {
                if send.write_all(&frame).await.is_ok() {
                    let _ = send.finish();
                    return;
                }
            }
            let _ = send.reset(H3_INTERNAL_ERROR.into());
        }
    }
}

fn classify_server_conn_end(err: quinn::ConnectionError) -> Result<()> {
    match err {
        quinn::ConnectionError::LocallyClosed => Ok(()),
        quinn::ConnectionError::ApplicationClosed(ac)
            if ac.error_code == 0u32.into() || ac.error_code == H3_NO_ERROR.into() =>
        {
            Ok(())
        }
        quinn::ConnectionError::ConnectionClosed(cc)
            if cc.error_code == quinn::TransportErrorCode::NO_ERROR =>
        {
            Ok(())
        }
        other => Err(anyhow!("h3 server connection ended: {other}")),
    }
}

/// Serve one QUIC connection as an HTTP/3 server until it ends: opens the
/// server's control and QPACK unidirectional streams, accepts and drains peer
/// unidirectional streams, and dispatches each bidirectional request stream to
/// `handler`.
///
/// `max_header_bytes` bounds the decoded header list size per request (sum of
/// `name.len() + value.len()` across all fields); `0` uses the default cap of
/// 64 KiB. Requests exceeding the limit are rejected by resetting/stopping the
/// request stream with `H3_MESSAGE_ERROR` (`0x10e`).
///
/// Returns `Ok(())` on a clean peer or local close (`H3_NO_ERROR`, code `0`, or
/// `LocallyClosed`), and `Err(_)` on HTTP/3 protocol errors or abnormal QUIC
/// connection termination.
pub async fn serve(
    conn: quinn::Connection,
    handler: ServerHandler,
    max_header_bytes: usize,
) -> Result<()> {
    serve_with_settings_timeout(conn, handler, max_header_bytes, PEER_SETTINGS_TIMEOUT).await
}

async fn serve_with_settings_timeout(
    conn: quinn::Connection,
    handler: ServerHandler,
    max_header_bytes: usize,
    settings_timeout: std::time::Duration,
) -> Result<()> {
    let max_headers = if max_header_bytes == 0 {
        DEFAULT_MAX_HEADER_BYTES
    } else {
        max_header_bytes
    };

    // Keep our control + QPACK uni send streams alive for the full lifetime of serve().
    let _uni_send = match open_local_uni_streams(&conn).await {
        Ok(u) => u,
        Err(e) => {
            if let Some(reason) = conn.close_reason() {
                return classify_server_conn_end(reason);
            }
            return Err(e);
        }
    };

    let peer_uni = PeerUniState::new();
    let settings_gate = peer_uni.settings_gate.clone();
    let settings_deadline = tokio::time::Instant::now() + settings_timeout;
    let (proto_err_tx, mut proto_err_rx) = watch::channel::<Option<(u32, String)>>(None);

    loop {
        tokio::select! {
            biased;
            // Peer never sent control-stream SETTINGS: close with
            // H3_MISSING_SETTINGS even if it also never sent a
            // request (bounded wait, RFC 9114 §6.2.1).
            _ = tokio::time::sleep_until(settings_deadline), if !settings_gate.is_received() => {
                conn.close(
                    H3_MISSING_SETTINGS.into(),
                    b"peer did not send SETTINGS",
                );
                bail!(
                    "h3 protocol error ({H3_MISSING_SETTINGS:#x}): peer did not send SETTINGS within {settings_timeout:?}"
                );
            }
            changed = proto_err_rx.changed() => {
                if changed.is_ok() {
                    if let Some((code, msg)) = proto_err_rx.borrow().clone() {
                        conn.close(code.into(), msg.as_bytes());
                        bail!("h3 protocol error ({code:#x}): {msg}");
                    }
                }
            }
            uni_res = conn.accept_uni() => {
                match uni_res {
                    Ok(recv) => {
                        let conn_c = conn.clone();
                        let peer = peer_uni.clone();
                        let gate = settings_gate.clone();
                        let err_tx = proto_err_tx.clone();
                        tokio::spawn(async move {
                            handle_peer_uni_stream(
                                recv,
                                conn_c,
                                UniRole::Server,
                                peer,
                                |ev| {
                                    if let UniEvent::ProtocolError(code, msg) = ev {
                                        gate.mark_failed(code, msg.clone());
                                        let _ = err_tx.send(Some((code, msg)));
                                    }
                                },
                            )
                            .await;
                        });
                    }
                    Err(e) => {
                        if let Some((code, msg)) = proto_err_rx.borrow().clone() {
                            bail!("h3 protocol error ({code:#x}): {msg}");
                        }
                        return classify_server_conn_end(e);
                    }
                }
            }
            bi_res = conn.accept_bi() => {
                match bi_res {
                    Ok((send, recv)) => {
                        // Never dispatch a request before the peer's
                        // SETTINGS arrives (RFC 9114 §6.2.1). The
                        // wait runs in the stream task so this loop
                        // keeps accepting the control stream; on
                        // timeout the serve loop's deadline branch
                        // closes the connection with
                        // H3_MISSING_SETTINGS.
                        let h = handler.clone();
                        let gate = settings_gate.clone();
                        tokio::spawn(async move {
                            let wait = tokio::time::timeout_at(
                                settings_deadline,
                                gate.wait(),
                            )
                            .await;
                            match wait {
                                Ok(Ok(())) => {
                                    handle_server_stream(send, recv, h, max_headers).await;
                                }
                                Ok(Err((code, _))) => {
                                    let mut send = send;
                                    let mut recv = recv;
                                    let _ = recv.stop(code.into());
                                    let _ = send.reset(code.into());
                                }
                                Err(_) => {
                                    let mut send = send;
                                    let mut recv = recv;
                                    let _ = recv.stop(H3_MISSING_SETTINGS.into());
                                    let _ = send.reset(H3_MISSING_SETTINGS.into());
                                }
                            }
                        });
                    }
                    Err(e) => {
                        if let Some((code, msg)) = proto_err_rx.borrow().clone() {
                            bail!("h3 protocol error ({code:#x}): {msg}");
                        }
                        return classify_server_conn_end(e);
                    }
                }
            }
        }
    }
}

// ---------- Tests ----------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn build_quic_configs() -> (quinn::ServerConfig, quinn::ClientConfig) {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("generate self-signed cert");
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());

        let provider = Arc::new(crate::tls_util::ring_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("server tls13")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cert");
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv =
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).expect("quic server config");
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));

        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(128u32.into());
        transport.max_concurrent_uni_streams(64u32.into());
        let transport = Arc::new(transport);
        srv_cfg.transport_config(transport.clone());

        let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client tls13")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::quic_proto::InsecureVerifier))
            .with_no_client_auth();
        cli_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_cli =
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls).expect("quic client config");
        let mut cli_cfg = quinn::ClientConfig::new(Arc::new(quic_cli));
        cli_cfg.transport_config(transport);

        (srv_cfg, cli_cfg)
    }

    /// `None` when UDP loopback is unavailable (sandbox seccomp):
    /// callers skip with a message instead of hanging on handshake.
    async fn make_quic_pair() -> Option<(
        quinn::Endpoint,
        quinn::Endpoint,
        quinn::Connection,
        quinn::Connection,
    )> {
        if !crate::xhttp::udp_loopback_available() {
            eprintln!("SKIP h3 test: UDP loopback unavailable in this environment");
            return None;
        }
        let (srv_cfg, cli_cfg) = build_quic_configs();
        let srv_ep = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .expect("bind server udp");
        let addr = srv_ep.local_addr().unwrap();

        let mut cli_ep = quinn::Endpoint::client("127.0.0.1:0".parse::<SocketAddr>().unwrap())
            .expect("bind client udp");
        cli_ep.set_default_client_config(cli_cfg);

        let srv_accept = async {
            let incoming = srv_ep.accept().await.expect("incoming");
            incoming.await.expect("server handshake")
        };
        let cli_connect = async {
            cli_ep
                .connect(addr, "localhost")
                .expect("start connect")
                .await
                .expect("client handshake")
        };
        let (srv_conn, cli_conn) = tokio::join!(srv_accept, cli_connect);
        Some((srv_ep, cli_ep, srv_conn, cli_conn))
    }

    fn echo_handler() -> ServerHandler {
        Arc::new(|mut ex: ServerExchange| {
            tokio::spawn(async move {
                let mut resp_headers = vec![
                    ("x-method".into(), ex.request.method.clone()),
                    ("x-path".into(), ex.request.path.clone()),
                    ("x-authority".into(), ex.request.authority.clone()),
                ];
                if let Some(pad) = ex.request.header("x-padding") {
                    resp_headers.push(("x-padding-echo".into(), pad.to_string()));
                }
                let Ok(mut w) = (ex.respond)(201, resp_headers) else {
                    return;
                };
                let mut buf = [0u8; 4096];
                loop {
                    match ex.recv_body.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if w.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let _ = w.shutdown().await;
            });
        })
    }

    #[tokio::test]
    async fn test_post_echo_and_padding_header() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let srv_task = tokio::spawn(serve(srv_conn, echo_handler(), 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let padding = "p".repeat(1000);
            let req = HttpRequest {
                method: "POST".into(),
                path: "/xh/echo?k=v".into(),
                authority: "example.test".into(),
                headers: vec![
                    ("X-Padding".into(), padding.clone()),
                    ("Content-Type".into(), "application/octet-stream".into()),
                ],
            };
            let mut ex = client.request(req, false).await.unwrap();

            // Send multi-chunk payload exceeding 16 KiB to exercise chunking.
            let mut payload = Vec::new();
            for i in 0u8..48 {
                let chunk = vec![i.wrapping_mul(17); 1000];
                payload.extend_from_slice(&chunk);
                ex.send_body.write_all(&chunk).await.unwrap();
            }
            ex.send_body.flush().await.unwrap();
            ex.send_body.shutdown().await.unwrap();

            let (head, mut body) = ex.response.await.unwrap();
            assert_eq!(head.status, 201);
            assert_eq!(head.header("x-method"), Some("POST"));
            assert_eq!(head.header("x-path"), Some("/xh/echo?k=v"));
            assert_eq!(head.header("x-authority"), Some("example.test"));
            assert_eq!(head.header("x-padding-echo"), Some(padding.as_str()));

            let mut got = Vec::new();
            body.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, payload);

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_get_end_of_stream_download() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let expected: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
            let expected_c = expected.clone();

            let handler: ServerHandler = Arc::new(move |mut ex: ServerExchange| {
                let data = expected_c.clone();
                tokio::spawn(async move {
                    // Verify client sent FIN on request body immediately.
                    let mut req_body = Vec::new();
                    ex.recv_body.read_to_end(&mut req_body).await.unwrap();
                    assert!(req_body.is_empty());

                    let mut w =
                        (ex.respond)(200, vec![("x-len".into(), data.len().to_string())]).unwrap();
                    w.write_all(&data).await.unwrap();
                    w.shutdown().await.unwrap();
                });
            });

            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let req = HttpRequest {
                method: "GET".into(),
                path: "/download".into(),
                authority: "dl.test".into(),
                headers: vec![],
            };
            let mut ex = client.request(req, true).await.unwrap();
            // send_body is already finished.
            assert!(ex.send_body.write_all(b"nope").await.is_err());

            let (head, mut body) = ex.response.await.unwrap();
            assert_eq!(head.status, 200);
            assert_eq!(head.header("x-len"), Some("40000"));
            let mut got = Vec::new();
            body.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected);

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_eight_concurrent_exchanges() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let srv_task = tokio::spawn(serve(srv_conn, echo_handler(), 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let mut tasks = Vec::new();
            for id in 0..8usize {
                let c = client.clone();
                tasks.push(tokio::spawn(async move {
                    let payload: Vec<u8> = (0..(1024 * (id + 3)))
                        .map(|j| ((j + id * 31) % 256) as u8)
                        .collect();
                    let req = HttpRequest {
                        method: "POST".into(),
                        path: format!("/stream/{id}"),
                        authority: "multi.test".into(),
                        headers: vec![("x-padding".into(), format!("id-{id}"))],
                    };
                    let mut ex = c.request(req, false).await.unwrap();
                    let send_payload = payload.clone();
                    let writer = tokio::spawn(async move {
                        ex.send_body.write_all(&send_payload).await.unwrap();
                        ex.send_body.shutdown().await.unwrap();
                    });
                    let (head, mut body) = ex.response.await.unwrap();
                    assert_eq!(head.status, 201);
                    assert_eq!(
                        head.header("x-path"),
                        Some(format!("/stream/{id}").as_str())
                    );
                    assert_eq!(
                        head.header("x-padding-echo"),
                        Some(format!("id-{id}").as_str())
                    );
                    let mut got = Vec::new();
                    body.read_to_end(&mut got).await.unwrap();
                    writer.await.unwrap();
                    assert_eq!(got, payload);
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_half_close_client_finishes_then_reads_response() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };

            // Server waits until full request body EOF before writing a multi-chunk response.
            let handler: ServerHandler = Arc::new(|mut ex: ServerExchange| {
                tokio::spawn(async move {
                    let mut req_data = Vec::new();
                    ex.recv_body.read_to_end(&mut req_data).await.unwrap();
                    assert_eq!(req_data, b"half-close-payload");

                    let mut w = (ex.respond)(200, vec![]).unwrap();
                    for part in [b"chunk-one-".as_slice(), b"chunk-two-", b"chunk-three"] {
                        w.write_all(part).await.unwrap();
                        w.flush().await.unwrap();
                    }
                    w.shutdown().await.unwrap();
                });
            });

            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let req = HttpRequest {
                method: "POST".into(),
                path: "/half".into(),
                authority: "half.test".into(),
                headers: vec![],
            };
            let mut ex = client.request(req, false).await.unwrap();
            ex.send_body.write_all(b"half-close-payload").await.unwrap();
            ex.send_body.shutdown().await.unwrap();
            drop(ex.send_body);

            let (head, mut body) = ex.response.await.unwrap();
            assert_eq!(head.status, 200);
            let mut got = Vec::new();
            body.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"chunk-one-chunk-two-chunk-three");

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_handler_drop_without_respond_returns_500_and_keeps_conn_usable() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };

            let handler: ServerHandler = Arc::new(|ex: ServerExchange| {
                if ex.request.path == "/drop" {
                    // Drop exchange without calling respond.
                    drop(ex);
                } else {
                    tokio::spawn(async move {
                        let mut w = (ex.respond)(200, vec![]).unwrap();
                        w.write_all(b"still-alive").await.unwrap();
                        w.shutdown().await.unwrap();
                    });
                }
            });

            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            // First request: handler drops without responding -> client gets 500.
            let ex1 = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/drop".into(),
                        authority: "drop.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .unwrap();
            let (head1, mut body1) = ex1.response.await.unwrap();
            assert_eq!(head1.status, 500);
            let mut b1 = Vec::new();
            body1.read_to_end(&mut b1).await.unwrap();
            assert!(b1.is_empty());

            // Second request on the same connection succeeds normally.
            let ex2 = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/ok".into(),
                        authority: "drop.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .unwrap();
            let (head2, mut body2) = ex2.response.await.unwrap();
            assert_eq!(head2.status, 200);
            let mut b2 = Vec::new();
            body2.read_to_end(&mut b2).await.unwrap();
            assert_eq!(b2, b"still-alive");

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_server_close_marks_client_closed_and_errors_requests() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let srv_conn_close = srv_conn.clone();
            let srv_task = tokio::spawn(serve(srv_conn, echo_handler(), 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            assert!(!client.is_closed());
            srv_conn_close.close(H3_NO_ERROR.into(), b"shutdown");

            // Wait bounded time for CONNECTION_CLOSE to reach client.
            tokio::time::timeout(Duration::from_secs(3), async {
                while !client.is_closed() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("client should observe close");

            assert!(client.is_closed());
            let err = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/after-close".into(),
                        authority: "closed.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await;
            assert!(err.is_err());

            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_max_header_bytes_rejection() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            // Tight 256-byte decoded header limit.
            let srv_task = tokio::spawn(serve(srv_conn, echo_handler(), 256));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            // Oversized request is rejected (stream reset).
            let big = HttpRequest {
                method: "GET".into(),
                path: "/big".into(),
                authority: "cap.test".into(),
                headers: vec![("x-big".into(), "a".repeat(300))],
            };
            let ex_big = client.request(big, true).await.unwrap();
            assert!(ex_big.response.await.is_err());

            // Small request on same connection still succeeds.
            let small = HttpRequest {
                method: "GET".into(),
                path: "/ok".into(),
                authority: "cap.test".into(),
                headers: vec![],
            };
            let ex_ok = client.request(small, true).await.unwrap();
            let (head, mut body) = ex_ok.response.await.unwrap();
            assert_eq!(head.status, 201);
            let mut got = Vec::new();
            body.read_to_end(&mut got).await.unwrap();

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_drop_send_body_without_shutdown_resets_peer() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let (received_tx, received_rx) = oneshot::channel::<()>();
            let received_tx = Arc::new(tokio::sync::Mutex::new(Some(received_tx)));
            let (err_tx, err_rx) = oneshot::channel::<bool>();
            let err_tx = Arc::new(tokio::sync::Mutex::new(Some(err_tx)));

            let handler: ServerHandler = Arc::new(move |mut ex: ServerExchange| {
                let received_tx = received_tx.clone();
                let err_tx = err_tx.clone();
                tokio::spawn(async move {
                    // Same handshake as cancel test: ensure HEADERS decoded
                    // and partial DATA read before client drops the body,
                    // else reset can discard HEADERS and handler never runs.
                    let mut head = [0u8; 7];
                    ex.recv_body.read_exact(&mut head).await.unwrap();
                    assert_eq!(&head, b"partial");
                    if let Some(tx) = received_tx.lock().await.take() {
                        let _ = tx.send(());
                    }
                    let mut buf = Vec::new();
                    let res = ex.recv_body.read_to_end(&mut buf).await;
                    if let Some(tx) = err_tx.lock().await.take() {
                        let _ = tx.send(res.is_err());
                    }
                    let _ = ex.respond;
                });
            });

            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let mut ex = client
                .request(
                    HttpRequest {
                        method: "POST".into(),
                        path: "/abort".into(),
                        authority: "abort.test".into(),
                        headers: vec![],
                    },
                    false,
                )
                .await
                .unwrap();
            ex.send_body.write_all(b"partial").await.unwrap();
            ex.send_body.flush().await.unwrap();
            received_rx.await.unwrap();
            // Drop without shutdown() -> must reset stream so server does not hang.
            drop(ex.send_body);

            let saw_err = err_rx.await.unwrap();
            assert!(saw_err, "server should observe reset error on dropped body");

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_goaway_blocks_new_requests_allows_inflight() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };

            // Raw mini-server on srv_conn that sends SETTINGS, accepts one request,
            // sends GOAWAY before replying, then finishes the in-flight response.
            let srv_task = tokio::spawn(async move {
                let mut ctrl = srv_conn.open_uni().await.unwrap();
                ctrl.write_all(&encode_control_settings_prefix().unwrap())
                    .await
                    .unwrap();
                let mut enc = srv_conn.open_uni().await.unwrap();
                enc.write_all(&[UNI_QPACK_ENCODER as u8]).await.unwrap();
                let mut dec = srv_conn.open_uni().await.unwrap();
                dec.write_all(&[UNI_QPACK_DECODER as u8]).await.unwrap();

                let (mut send, mut recv) = srv_conn.accept_bi().await.unwrap();
                let _block = read_first_headers_block(&mut recv, DEFAULT_MAX_HEADER_BYTES)
                    .await
                    .unwrap();

                // Send GOAWAY(4) on control stream while request is in-flight.
                let mut ga_payload = Vec::new();
                encode_varint(&mut ga_payload, 4).unwrap();
                let ga_frame = encode_frame(FRAME_GOAWAY, &ga_payload).unwrap();
                ctrl.write_all(&ga_frame).await.unwrap();

                tokio::time::sleep(Duration::from_millis(50)).await;

                // Complete the in-flight response.
                let resp_hdr = encode_response_headers(200, &[]).unwrap();
                send.write_all(&resp_hdr).await.unwrap();
                let resp_data = encode_frame(FRAME_DATA, b"inflight-ok").unwrap();
                send.write_all(&resp_data).await.unwrap();
                send.finish().unwrap();

                // Keep critical streams alive until client closes.
                let _ = srv_conn.closed().await;
            });

            let client = H3ClientConn::connect(cli_conn).await.unwrap();
            let ex = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/inflight".into(),
                        authority: "ga.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .unwrap();

            // Wait for GOAWAY to mark client closed.
            tokio::time::timeout(Duration::from_secs(3), async {
                while !client.is_closed() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("client should observe GOAWAY");

            // New request must be rejected.
            assert!(client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/rejected".into(),
                        authority: "ga.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .is_err());

            // In-flight request finishes cleanly.
            let (head, mut body) = ex.response.await.unwrap();
            assert_eq!(head.status, 200);
            let mut got = Vec::new();
            body.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"inflight-ok");

            client.close();
            srv_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn test_unknown_frames_trailers_and_data_before_headers() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };

            // Raw mini-server testing:
            // Stream 1: GREASE unknown frame before HEADERS, DATA, unknown frame, trailers HEADERS.
            // Stream 2: DATA before HEADERS (client must error).
            let srv_task = tokio::spawn(async move {
                let mut ctrl = srv_conn.open_uni().await.unwrap();
                ctrl.write_all(&encode_control_settings_prefix().unwrap())
                    .await
                    .unwrap();

                // Stream 1: valid with unknown frames + trailers
                let (mut s1, mut r1) = srv_conn.accept_bi().await.unwrap();
                let _ = read_first_headers_block(&mut r1, DEFAULT_MAX_HEADER_BYTES)
                    .await
                    .unwrap();
                let grease = encode_frame(0x21, b"grease-before").unwrap();
                let hdrs = encode_response_headers(200, &[]).unwrap();
                let data = encode_frame(FRAME_DATA, b"body-ok").unwrap();
                let grease2 = encode_frame(0x40, b"grease-mid").unwrap();
                let trailers = encode_frame(
                    FRAME_HEADERS,
                    &qpack_encode_fields(&[(b"x-trailer", b"ignored")]),
                )
                .unwrap();
                s1.write_all(&grease).await.unwrap();
                s1.write_all(&hdrs).await.unwrap();
                s1.write_all(&data).await.unwrap();
                s1.write_all(&grease2).await.unwrap();
                s1.write_all(&trailers).await.unwrap();
                s1.finish().unwrap();

                // Stream 2: DATA before HEADERS
                let (mut s2, mut r2) = srv_conn.accept_bi().await.unwrap();
                let _ = read_first_headers_block(&mut r2, DEFAULT_MAX_HEADER_BYTES)
                    .await
                    .unwrap();
                let bad_data = encode_frame(FRAME_DATA, b"early-data").unwrap();
                s2.write_all(&bad_data).await.unwrap();
                s2.finish().unwrap();

                // Stream 3: oversized unknown frame (> 16 MiB declared length, no payload needed)
                let (mut s3, mut r3) = srv_conn.accept_bi().await.unwrap();
                let _ = read_first_headers_block(&mut r3, DEFAULT_MAX_HEADER_BYTES)
                    .await
                    .unwrap();
                let huge_hdr = encode_frame_header(0x21, MAX_FRAME_SKIP_BYTES + 1).unwrap();
                s3.write_all(&huge_hdr).await.unwrap();
                s3.finish().unwrap();

                let _ = srv_conn.closed().await;
            });

            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            // Stream 1 succeeds and ignores GREASE + trailers.
            let ex1 = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/s1".into(),
                        authority: "frame.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .unwrap();
            let (h1, mut b1) = ex1.response.await.unwrap();
            assert_eq!(h1.status, 200);
            let mut got = Vec::new();
            b1.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"body-ok");

            // Stream 2 errors on DATA before HEADERS.
            let ex2 = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/s2".into(),
                        authority: "frame.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .unwrap();
            assert!(ex2.response.await.is_err());

            // Stream 3 errors on oversized unknown frame without allocating.
            let ex3 = client
                .request(
                    HttpRequest {
                        method: "GET".into(),
                        path: "/s3".into(),
                        authority: "frame.test".into(),
                        headers: vec![],
                    },
                    true,
                )
                .await
                .unwrap();
            assert!(ex3.response.await.is_err());

            client.close();
            srv_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    // ---------- Peer SETTINGS enforcement (H3-SETTINGS-01) ----------

    /// Gate mechanics without UDP (the wire tests below skip where
    /// UDP loopback is unavailable): pending blocks, received and
    /// failed both settle waiters, first settlement wins.
    #[tokio::test]
    async fn test_peer_settings_gate_states() {
        let gate = PeerSettingsGate::new();
        assert!(!gate.is_received());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), gate.wait())
                .await
                .is_err(),
            "pending gate must block"
        );
        let waiter = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.wait().await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate.mark_received();
        assert!(gate.is_received());
        assert!(waiter.await.unwrap().is_ok());
        // A later failure cannot unsettle a received gate.
        gate.mark_failed(H3_MISSING_SETTINGS, "late".into());
        assert!(gate.wait().await.is_ok());

        let gate = PeerSettingsGate::new();
        gate.mark_failed(H3_MISSING_SETTINGS, "no settings".into());
        assert_eq!(
            gate.wait().await,
            Err((H3_MISSING_SETTINGS, "no settings".to_string()))
        );
        gate.mark_received();
        assert!(!gate.is_received());
    }

    fn raw_get_headers() -> Vec<u8> {
        encode_request_headers(&HttpRequest {
            method: "GET".into(),
            path: "/settings-gate".into(),
            authority: "gate.test".into(),
            headers: vec![],
        })
        .unwrap()
    }

    /// Raw client sends a request without ever opening a control
    /// stream: the handler must not run and serve() must fail with
    /// H3_MISSING_SETTINGS once the bounded wait expires.
    #[tokio::test]
    async fn test_server_rejects_request_without_peer_settings() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let calls_h = calls.clone();
            let handler: ServerHandler = Arc::new(move |ex| {
                calls_h.fetch_add(1, Ordering::SeqCst);
                drop(ex);
            });
            let srv_task = tokio::spawn(serve_with_settings_timeout(
                srv_conn,
                handler,
                0,
                Duration::from_millis(400),
            ));
            // No control stream / SETTINGS from the raw client.
            let (mut send, _recv) = cli_conn.open_bi().await.unwrap();
            send.write_all(&raw_get_headers()).await.unwrap();
            send.finish().unwrap();

            let err = srv_task.await.unwrap().unwrap_err().to_string();
            assert!(
                err.contains("0x10a"),
                "expected H3_MISSING_SETTINGS, got: {err}"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "handler must not run before peer SETTINGS"
            );
            // Client observes the connection close with that code.
            match cli_conn.closed().await {
                quinn::ConnectionError::ApplicationClosed(ac) => {
                    assert_eq!(ac.error_code, H3_MISSING_SETTINGS.into());
                }
                other => panic!("expected ApplicationClosed, got {other:?}"),
            }
        })
        .await
        .unwrap();
    }

    /// Raw client that does send SETTINGS first gets its request
    /// dispatched normally.
    #[tokio::test]
    async fn test_server_dispatches_after_peer_settings() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let srv_task = tokio::spawn(serve_with_settings_timeout(
                srv_conn,
                echo_handler(),
                0,
                Duration::from_millis(400),
            ));
            let mut ctrl = cli_conn.open_uni().await.unwrap();
            ctrl.write_all(&encode_control_settings_prefix().unwrap())
                .await
                .unwrap();
            let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
            send.write_all(&raw_get_headers()).await.unwrap();
            send.finish().unwrap();
            let block = read_first_headers_block(&mut recv, DEFAULT_MAX_HEADER_BYTES)
                .await
                .unwrap();
            let head = decode_response_headers(&block, DEFAULT_MAX_HEADER_BYTES).unwrap();
            assert_eq!(head.status, 201);
            cli_conn.close(H3_NO_ERROR.into(), b"done");
            srv_task.await.unwrap().unwrap();
            drop(ctrl);
        })
        .await
        .unwrap();
    }

    /// Client connect() must not succeed (so no request can be sent)
    /// when the server never sends SETTINGS, nor when its control
    /// stream's first frame is not SETTINGS; both close with
    /// H3_MISSING_SETTINGS.
    #[tokio::test]
    async fn test_client_connect_requires_peer_settings() {
        tokio::time::timeout(Duration::from_secs(15), async {
            // Case 1: server sends nothing at all.
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let srv_wait = tokio::spawn(async move { srv_conn.closed().await });
            let err =
                H3ClientConn::connect_with_settings_timeout(cli_conn, Duration::from_millis(400))
                    .await
                    .err()
                    .expect("connect without peer SETTINGS must fail")
                    .to_string();
            assert!(err.contains("SETTINGS"), "unexpected error: {err}");
            match srv_wait.await.unwrap() {
                quinn::ConnectionError::ApplicationClosed(ac) => {
                    assert_eq!(ac.error_code, H3_MISSING_SETTINGS.into());
                }
                other => panic!("expected ApplicationClosed, got {other:?}"),
            }

            // Case 2: first control-stream frame is GOAWAY, not SETTINGS.
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let srv_task = tokio::spawn(async move {
                let mut ctrl = srv_conn.open_uni().await.unwrap();
                let mut buf = vec![UNI_CONTROL as u8];
                buf.extend(encode_frame(FRAME_GOAWAY, &[4]).unwrap());
                ctrl.write_all(&buf).await.unwrap();
                let reason = srv_conn.closed().await;
                drop(ctrl);
                reason
            });
            let err = H3ClientConn::connect_with_settings_timeout(cli_conn, Duration::from_secs(5))
                .await
                .err()
                .expect("connect with non-SETTINGS first frame must fail")
                .to_string();
            assert!(err.contains("0x10a"), "unexpected error: {err}");
            match srv_task.await.unwrap() {
                quinn::ConnectionError::ApplicationClosed(ac) => {
                    assert_eq!(ac.error_code, H3_MISSING_SETTINGS.into());
                }
                other => panic!("expected ApplicationClosed, got {other:?}"),
            }
        })
        .await
        .unwrap();
    }

    // ---------- Lifecycle / cancellation tests ----------

    fn settings_payload(pairs: &[(u64, u64)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, val) in pairs {
            encode_varint(&mut out, *id).unwrap();
            encode_varint(&mut out, *val).unwrap();
        }
        out
    }

    #[test]
    fn test_settings_payload_validation() {
        assert!(parse_settings_payload(&settings_payload(&[(0x1, 0), (0x7, 0)])).is_ok());
        assert!(parse_settings_payload(&settings_payload(&[(0x21, 4096)])).is_ok());
        // Duplicate identifier -> H3_SETTINGS_ERROR (RFC 9114 7.2.4).
        assert!(parse_settings_payload(&settings_payload(&[(0x1, 0), (0x1, 5)])).is_err());
        // Reserved HTTP/2 identifiers 0x2..=0x5.
        for id in 0x2..=0x5 {
            assert!(
                parse_settings_payload(&settings_payload(&[(id, 0)])).is_err(),
                "reserved id {id:#x} must be rejected"
            );
        }
        // SETTINGS_ENABLE_CONNECT_PROTOCOL only allows 0/1.
        assert!(parse_settings_payload(&settings_payload(&[(0x8, 1)])).is_ok());
        assert!(parse_settings_payload(&settings_payload(&[(0x8, 2)])).is_err());
    }

    fn manual_writer(cap: usize) -> (H3BodyWriter, mpsc::Receiver<WriteCmd>, Arc<AtomicBool>) {
        let (tx, rx) = mpsc::channel(cap);
        let (_err_tx, err_rx) = watch::channel(None);
        let aborted = Arc::new(AtomicBool::new(false));
        let writer = H3BodyWriter::new(tx, err_rx, aborted.clone(), Arc::new(Notify::new()));
        (writer, rx, aborted)
    }

    /// poll_flush interleaved with a queued shutdown must not
    /// consume the shutdown ack in a way that panics or wedges
    /// the following poll_shutdown (flush/shutdown cancellation
    /// interleave).
    #[test]
    fn test_writer_flush_interleaved_with_shutdown_no_panic() {
        let (mut writer, mut rx, aborted) = manual_writer(4);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Queue shutdown; ack not yet delivered.
        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Pending
        ));
        let ack = match rx.try_recv().unwrap() {
            WriteCmd::Shutdown(ack) => ack,
            _ => panic!("expected Shutdown cmd"),
        };
        // Flush while shutdown in progress: waits, queues nothing.
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Pending
        ));
        assert!(
            rx.try_recv().is_err(),
            "flush must not queue behind shutdown"
        );
        // Ack arrives; flush observes it first.
        ack.send(Ok(())).unwrap();
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        // Shutdown afterwards completes instead of panicking on a
        // consumed wait_ack.
        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        drop(writer);
        assert!(
            !aborted.load(Ordering::Acquire),
            "finished writer drop must not abort"
        );
    }

    /// Cancelling a queued flush (dropping its future = stop
    /// polling) then shutting down still completes; the abandoned
    /// flush ack is ignored.
    #[test]
    fn test_writer_flush_cancel_then_shutdown() {
        let (mut writer, mut rx, _aborted) = manual_writer(4);
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Pending
        ));
        // Abandon the flush; shutdown supersedes it.
        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Pending
        ));
        let flush_ack = match rx.try_recv().unwrap() {
            WriteCmd::Flush(ack) => ack,
            _ => panic!("expected Flush cmd"),
        };
        let shutdown_ack = match rx.try_recv().unwrap() {
            WriteCmd::Shutdown(ack) => ack,
            _ => panic!("expected Shutdown cmd"),
        };
        let _ = flush_ack.send(Ok(()));
        shutdown_ack.send(Ok(())).unwrap();
        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }

    /// Channel-full cancellation: a writer blocked on a full
    /// channel (write or shutdown permit pending) that is dropped
    /// must abort the pump and close the channel so no task or
    /// permit waiter leaks.
    #[test]
    fn test_writer_drop_while_channel_full_aborts() {
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Blocked write.
        let (mut writer, mut rx, aborted) = manual_writer(1);
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"12345678"),
            Poll::Ready(Ok(8))
        ));
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"more"),
            Poll::Pending
        ));
        drop(writer);
        assert!(aborted.load(Ordering::Acquire));
        assert!(matches!(rx.try_recv(), Ok(WriteCmd::Data(_))));
        assert!(rx.try_recv().is_err(), "channel closed after writer drop");

        // Blocked shutdown permit.
        let (mut writer, mut rx, aborted) = manual_writer(1);
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"12345678"),
            Poll::Ready(Ok(8))
        ));
        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Pending
        ));
        drop(writer);
        assert!(
            aborted.load(Ordering::Acquire),
            "cancelled shutdown + drop must abort, not finish gracefully"
        );
        assert!(matches!(rx.try_recv(), Ok(WriteCmd::Data(_))));
        assert!(rx.try_recv().is_err());
    }

    fn get_req(path: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            path: path.into(),
            authority: "life.test".into(),
            headers: vec![],
        }
    }

    async fn assert_ok_request(client: &H3ClientConn) {
        let ex = client.request(get_req("/ok"), true).await.unwrap();
        let (head, mut body) = ex.response.await.unwrap();
        assert_eq!(head.status, 200);
        let mut got = Vec::new();
        body.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"ok");
    }

    fn ok_or<F>(f: F) -> ServerHandler
    where
        F: Fn(ServerExchange) + Send + Sync + 'static,
    {
        Arc::new(move |ex: ServerExchange| {
            if ex.request.path == "/ok" {
                tokio::spawn(async move {
                    let mut w = (ex.respond)(200, vec![]).unwrap();
                    w.write_all(b"ok").await.unwrap();
                    w.shutdown().await.unwrap();
                });
            } else {
                f(ex);
            }
        })
    }

    /// Reader Drop: client drops the response body reader while
    /// the server is flooding it (reader channel full). The read
    /// pump must exit, STOP_SENDING must reach the server writer
    /// (write errors, not hang), and the connection stays usable.
    #[tokio::test]
    async fn test_reader_drop_full_channel_stops_server_writer() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let (report_tx, report_rx) = oneshot::channel::<bool>();
            let report_tx = Arc::new(tokio::sync::Mutex::new(Some(report_tx)));
            let handler = ok_or(move |ex: ServerExchange| {
                let report_tx = report_tx.clone();
                tokio::spawn(async move {
                    let mut w = (ex.respond)(200, vec![]).unwrap();
                    let chunk = vec![b'f'; 64 * 1024];
                    let mut write_failed = false;
                    for _ in 0..512 {
                        if w.write_all(&chunk).await.is_err() {
                            write_failed = true;
                            break;
                        }
                    }
                    if let Some(tx) = report_tx.lock().await.take() {
                        let _ = tx.send(write_failed);
                    }
                });
            });
            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let ex = client.request(get_req("/flood"), true).await.unwrap();
            let (head, body) = ex.response.await.unwrap();
            assert_eq!(head.status, 200);
            // Let the reader channel + flow window fill, then drop
            // the reader without consuming.
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(body);

            let write_failed = report_rx.await.unwrap();
            assert!(write_failed, "server writer must error after reader drop");
            assert_ok_request(&client).await;

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    /// Stream Reset wakes a blocked sender: server drops the
    /// request body reader (STOP_SENDING) while the client is
    /// writing far more than channel + flow window; write_all
    /// must error within the timeout instead of hanging.
    #[tokio::test]
    async fn test_stream_reset_wakes_blocked_sender() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let handler = ok_or(|ex: ServerExchange| {
                // Drop recv_body (STOP_SENDING) and respond 200.
                drop(ex.recv_body);
                tokio::spawn(async move {
                    if let Ok(mut w) = (ex.respond)(200, vec![]) {
                        let _ = w.write_all(b"ok").await;
                        let _ = w.shutdown().await;
                    }
                });
            });
            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let mut ex = client
                .request(
                    HttpRequest {
                        method: "POST".into(),
                        path: "/reset".into(),
                        authority: "life.test".into(),
                        headers: vec![],
                    },
                    false,
                )
                .await
                .unwrap();
            let payload = vec![b'r'; 8 * 1024 * 1024];
            let write_res = ex.send_body.write_all(&payload).await;
            assert!(
                write_res.is_err(),
                "blocked sender must be woken with an error on stream reset"
            );
            drop(ex);
            assert_ok_request(&client).await;

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    /// Request cancellation: dropping the whole client exchange
    /// (send body + response future) mid-request leaves no
    /// residual stream/task: the server handler observes a body
    /// error and the connection serves a new request.
    #[tokio::test]
    async fn test_request_cancel_drop_exchange_conn_reusable() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let (received_tx, received_rx) = oneshot::channel::<()>();
            let received_tx = Arc::new(tokio::sync::Mutex::new(Some(received_tx)));
            let (report_tx, report_rx) = oneshot::channel::<bool>();
            let report_tx = Arc::new(tokio::sync::Mutex::new(Some(report_tx)));
            let handler = ok_or(move |mut ex: ServerExchange| {
                let received_tx = received_tx.clone();
                let report_tx = report_tx.clone();
                tokio::spawn(async move {
                    // Synchronize until the server has decoded HEADERS and
                    // read the flushed partial DATA frame before the client
                    // drops the exchange. Otherwise flush() only guarantees
                    // local SendBuffer queueing, so an immediate reset can
                    // discard/clear HEADERS before read_first_headers_block
                    // completes and prevent this handler from ever running.
                    let mut head = [0u8; 7];
                    ex.recv_body.read_exact(&mut head).await.unwrap();
                    assert_eq!(&head, b"partial");
                    if let Some(tx) = received_tx.lock().await.take() {
                        let _ = tx.send(());
                    }
                    let mut rest = Vec::new();
                    let res = ex.recv_body.read_to_end(&mut rest).await;
                    if let Some(tx) = report_tx.lock().await.take() {
                        let _ = tx.send(res.is_err());
                    }
                    let _ = ex.respond;
                });
            });
            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let mut ex = client
                .request(
                    HttpRequest {
                        method: "POST".into(),
                        path: "/hang".into(),
                        authority: "life.test".into(),
                        headers: vec![],
                    },
                    false,
                )
                .await
                .unwrap();
            ex.send_body.write_all(b"partial").await.unwrap();
            ex.send_body.flush().await.unwrap();
            // Ensure the server handler is mid-request before cancelling.
            received_rx.await.unwrap();
            // Cancel the request entirely.
            drop(ex);

            let saw_err = report_rx.await.unwrap();
            assert!(saw_err, "server must observe reset after request cancel");
            assert_ok_request(&client).await;

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    /// Writer Drop with a full channel: client writer blocked on
    /// backpressure (server not reading) is dropped via task
    /// abort; the write pump must exit and reset the stream so
    /// the server reader errors instead of seeing clean EOF, and
    /// the connection stays usable.
    #[tokio::test]
    async fn test_writer_drop_full_channel_resets_and_conn_reusable() {
        tokio::time::timeout(Duration::from_secs(15), async {
            let Some((_se, _ce, srv_conn, cli_conn)) = make_quic_pair().await else {
                return;
            };
            let gate = Arc::new(Notify::new());
            let (report_tx, report_rx) = oneshot::channel::<bool>();
            let report_tx = Arc::new(tokio::sync::Mutex::new(Some(report_tx)));
            let handler = {
                let gate = gate.clone();
                ok_or(move |mut ex: ServerExchange| {
                    let gate = gate.clone();
                    let report_tx = report_tx.clone();
                    tokio::spawn(async move {
                        // Do not read until the test drops the
                        // client writer: backpressure fills the
                        // client writer channel + flow window.
                        gate.notified().await;
                        let mut buf = Vec::new();
                        let res = ex.recv_body.read_to_end(&mut buf).await;
                        if let Some(tx) = report_tx.lock().await.take() {
                            let _ = tx.send(res.is_err());
                        }
                        let _ = ex.respond;
                    });
                })
            };
            let srv_task = tokio::spawn(serve(srv_conn, handler, 0));
            let client = H3ClientConn::connect(cli_conn).await.unwrap();

            let ex = client
                .request(
                    HttpRequest {
                        method: "POST".into(),
                        path: "/sink".into(),
                        authority: "life.test".into(),
                        headers: vec![],
                    },
                    false,
                )
                .await
                .unwrap();
            let ClientExchange {
                mut send_body,
                response,
            } = ex;
            let write_task = tokio::spawn(async move {
                let payload = vec![b'w'; 8 * 1024 * 1024];
                let _ = send_body.write_all(&payload).await;
            });
            // Let the writer channel fill and block.
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!write_task.is_finished(), "writer should be backpressured");
            // Drop the writer mid-write (task abort drops it).
            write_task.abort();
            let _ = write_task.await;
            drop(response);
            gate.notify_one();

            let saw_err = report_rx.await.unwrap();
            assert!(
                saw_err,
                "server reader must see reset, not clean EOF, after writer drop"
            );
            assert_ok_request(&client).await;

            client.close();
            srv_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn test_varint_roundtrip_and_errors() {
        let cases = [
            0u64,
            1,
            63,
            64,
            16_383,
            16_384,
            (1 << 30) - 1,
            1 << 30,
            MAX_VARINT,
        ];
        for v in cases {
            let mut buf = Vec::new();
            encode_varint(&mut buf, v).unwrap();
            let (dec, used) = decode_varint_slice(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(used, buf.len());
        }
        assert!(encode_varint(&mut Vec::new(), MAX_VARINT + 1).is_err());
        assert!(decode_varint_slice(&[]).is_err());
        assert!(decode_varint_slice(&[0x40]).is_err()); // 2-byte prefix with 1 byte
        assert!(decode_varint_slice(&[0x80, 0x01, 0x02]).is_err()); // 4-byte prefix with 3 bytes
        assert!(decode_varint_slice(&[0xc0, 0, 0, 0, 0, 0, 0]).is_err()); // 8-byte prefix with 7 bytes
    }
}

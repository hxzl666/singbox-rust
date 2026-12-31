//! NaiveProxy inbound (HTTP/1.1 + HTTP/2 + HTTP/3) and outbound (HTTP/2 + HTTP/3)
//! with 8-frame padding protocol and UDP-over-TCP (UoT v1/v2).
//!
//! Protocol behavior aligns with upstream sing-box `protocol/naive`:
//! - Padding header: 30–61 bytes, first 16 chars from `!#$()+<>?@[]^`{}`, rest `~`.
//! - Padding framing: independent 8-frame framing for read and write directions;
//!   each frame is `u16BE data_len + u8 pad_len (0..=255) + data + pad_len zero bytes`;
//!   after 8 frames, raw byte passthrough.
//! - Inbound TCP: optional TLS (ALPN `h2` prepended / default `["h2", "http/1.1"]`),
//!   prefix sniff for HTTP/2 preface vs HTTP/1.1, `-connect-authority` > target/:authority > Host,
//!   GET/HEAD -> 404, non-CONNECT or missing Padding -> 400 (H1: silent close + linger 0 on TCP),
//!   bad `Proxy-Authorization: Basic` -> 407 (H1: silent close + linger 0 on TCP),
//!   success -> 200 + Padding header + immediate flush.
//! - Inbound UDP (H3): quinn QUIC server (ALPN `h3`, 0-RTT, bbr/cubic/reno congestion control),
//!   HTTP/3 control + QPACK uni streams, HEADERS/DATA frames with identical CONNECT semantics.
//! - Outbound: TLS required (strictly validates allowed/disallowed TLS options),
//!   H2 over TCP+TLS or H3 over QUIC, `proxy-authorization: Basic`, `padding`, `extra_headers`,
//!   `insecure_concurrency` connection pool, `connection_rotation_interval`,
//!   `stream_receive_window` / `connection_receive_window` / `quic_session_receive_window`,
//!   `udp_over_tcp` (v1/v2), `detour` (TCP/H2 only; QUIC+detour explicitly rejected).
//!
//! Note on receive window defaults: upstream sing-box uses Cronet defaults
//! (128MB/6MB/15MB). For memory safety on small relay hosts, omitted windows keep
//! conservative h2/quinn defaults; user-supplied values are wired through directly.

use crate::core::{
    connect_tcp, kind_of, read_socks_addr, s_strict, server_addr, Addr, BoxStream, Outbound,
    OutboundRef, Registry, UdpSession,
};
use crate::route::Router;
use crate::tls_util::{parse_pem, ring_provider, tls_accept, tls_client, TlsAccept};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use rand::Rng;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const PADDING_COUNT: usize = 8;
const PADDING_ALPHABET: &[u8; 16] = b"!#$()+<>?@[]^`{}";
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const UOT_V2_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
const UOT_V1_MAGIC: &str = "sp.udp-over-tcp.arpa";

const MAX_H1_HEAD: usize = 64 * 1024;
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(15);
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_ROTATION_INTERVAL: Duration = Duration::from_secs(30 * 60);

const H2_MIN_WINDOW: u32 = 65_535;
/// Per-stream h2 send-buffer cap (H2-01): explicitly wired into both the
/// client and server `h2::Builder::max_send_buffer_size` below instead of
/// silently inheriting the h2 crate default (400 KiB). Bounds DATA queued
/// per stream while waiting for flow-control capacity.
const MAX_SEND_BUFFER: usize = 256 * 1024;
const H2_MAX_WINDOW: u32 = (1u32 << 31) - 1;
const H3_MAX_NON_DATA_FRAME: u64 = 1 << 20;
const H3_MAX_HEADER_FRAME: usize = 64 * 1024;
const H3_MAX_PRE_HEADERS_FRAMES: usize = 8;
const H3_MAX_PRE_HEADERS_BYTES: u64 = 16 * 1024;
const H3_MAX_PRE_AUTH_STREAMS: usize = 32;
const H3_SERVER_MAX_CONCURRENT_BIDI: u32 = 256;
const H3_SERVER_MAX_CONCURRENT_UNI: u32 = 64;
const H3_MAX_UNI_DRAIN_TASKS: usize = 16;
const UOT_MAX_DEST_SESSIONS: usize = 64;

// HTTP/3 (RFC 9114 §8.1) and QPACK (RFC 9204 §6) application error codes.
// Used for CONNECTION_CLOSE / RESET_STREAM / STOP_SENDING so peers see the
// real failure class instead of a silent drop or a generic code.
const H3_NO_ERROR: u32 = 0x100;
const H3_INTERNAL_ERROR: u32 = 0x102;
const H3_STREAM_CREATION_ERROR: u32 = 0x103;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x104;
const H3_FRAME_UNEXPECTED: u32 = 0x105;
const H3_FRAME_ERROR: u32 = 0x106;
const H3_SETTINGS_ERROR: u32 = 0x109;
const H3_MISSING_SETTINGS: u32 = 0x10a;
const H3_REQUEST_CANCELLED: u32 = 0x10c;
const H3_MESSAGE_ERROR: u32 = 0x10e;
const QPACK_DECOMPRESSION_FAILED: u32 = 0x200;
const QPACK_ENCODER_STREAM_ERROR: u32 = 0x201;
const QPACK_DECODER_STREAM_ERROR: u32 = 0x202;
/// How long a peer may take to open its control stream and send SETTINGS
/// before the connection is treated as a broken HTTP/3 peer (RFC 9114
/// §6.2.1: the control stream is opened at the start of the connection and
/// SETTINGS is its first frame).
const H3_PEER_SETTINGS_TIMEOUT: Duration = Duration::from_secs(15);
const H3_MAX_SETTINGS_FRAME: u64 = 16 * 1024;
const H3_MAX_CONTROL_FRAME: u64 = 64 * 1024;

// ============================================================================
// Padding Header & 8-Frame PaddingStream
// ============================================================================

/// Generate a sing-box/NaiveProxy compatible `padding` header value:
/// length 30..=61, first 16 chars uniformly chosen from `!#$()+<>?@[]^`{}`,
/// remaining characters all `~`.
pub fn generate_padding_header() -> String {
    let mut rng = rand::thread_rng();
    let padding_len = rng.gen_range(30..62);
    let mut padding = vec![b'~'; padding_len];
    let mut bits: u64 = rng.gen();
    for slot in padding.iter_mut().take(16) {
        *slot = PADDING_ALPHABET[(bits & 15) as usize];
        bits >>= 4;
    }
    String::from_utf8(padding).expect("padding header is valid ASCII")
}

/// AsyncRead + AsyncWrite stream wrapper implementing NaiveProxy's 8-frame padding
/// framing independently on read and write paths.
pub struct PaddingStream<S> {
    inner: S,
    // Read state
    read_padding: usize,
    read_header: [u8; 3],
    read_header_len: usize,
    read_remaining: usize,
    padding_remaining: usize,
    // Write state
    write_padding: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> PaddingStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_padding: 0,
            read_header: [0u8; 3],
            read_header_len: 0,
            read_remaining: 0,
            padding_remaining: 0,
            write_padding: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero while draining naive padding frame",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PaddingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            // 1. Deliver remaining payload bytes from the current frame.
            if this.read_remaining > 0 {
                let cap = buf.remaining().min(this.read_remaining);
                let slice = buf.initialize_unfilled_to(cap);
                let mut sub = ReadBuf::new(slice);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "eof inside naive padding payload",
                            )));
                        }
                        buf.advance(n);
                        this.read_remaining -= n;
                        return Poll::Ready(Ok(()));
                    }
                }
            }

            // 2. Discard trailing zero padding of the previous frame.
            if this.padding_remaining > 0 {
                let mut discard = [0u8; 256];
                let want = this.padding_remaining.min(discard.len());
                let mut sub = ReadBuf::new(&mut discard[..want]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "eof inside naive trailing padding",
                            )));
                        }
                        this.padding_remaining -= n;
                        continue;
                    }
                }
            }

            // 3. After 8 frames, pass straight through.
            if this.read_padding >= PADDING_COUNT {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            // 4. Accumulate the 3-byte frame header (u16BE data_len + u8 pad_len).
            while this.read_header_len < 3 {
                let mut sub = ReadBuf::new(&mut this.read_header[this.read_header_len..3]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            if this.read_header_len == 0 {
                                // Clean EOF at frame boundary.
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "eof inside naive padding header",
                            )));
                        }
                        this.read_header_len += n;
                    }
                }
            }

            this.read_header_len = 0;
            this.read_padding += 1;
            this.read_remaining =
                u16::from_be_bytes([this.read_header[0], this.read_header[1]]) as usize;
            this.padding_remaining = this.read_header[2] as usize;
            // Loop handles zero-length data frames cleanly (read_remaining == 0).
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PaddingStream<S> {
    /// Accept-into-buffer semantics: a framed payload is reported written
    /// once it is queued (drain is attempted immediately, so the common
    /// case still reaches the wire synchronously). This avoids the
    /// Pending-then-retry hazard where a retry with a different buffer
    /// could be answered with the previous payload's length, and the
    /// flush-after-Pending hazard where the same payload gets framed
    /// twice. Callers that need wire delivery use flush/shutdown, which
    /// drain the queue first.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_padding >= PADDING_COUNT {
            return Pin::new(&mut this.inner).poll_write(cx, data);
        }
        let chunk_len = data.len().min(u16::MAX as usize);
        let pad_len: u8 = rand::thread_rng().gen();
        this.write_buf.clear();
        this.write_buf.reserve(3 + chunk_len + pad_len as usize);
        this.write_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        this.write_buf.push(pad_len);
        this.write_buf.extend_from_slice(&data[..chunk_len]);
        this.write_buf
            .resize(this.write_buf.len() + pad_len as usize, 0);
        this.write_pos = 0;
        this.write_padding += 1;
        // Best-effort immediate drain; a short write leaves the remainder
        // queued for the next poll_write/flush/shutdown.
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => Poll::Ready(Ok(chunk_len)),
            Poll::Ready(Err(e)) => {
                this.write_buf.clear();
                this.write_pos = 0;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// PrefixedStream (replays peeked bytes before delegating to inner stream)
// ============================================================================

struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pos < this.prefix.len() {
            let avail = &this.prefix[this.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ============================================================================
// InboundTcpStream (preserves TcpStream for linger=0 RST on plain H1 reject)
// ============================================================================

enum InboundTcpStream {
    Plain(TcpStream),
    Tls(BoxStream),
}

impl InboundTcpStream {
    #[allow(deprecated)]
    fn reject_abrupt(self) {
        if let InboundTcpStream::Plain(tcp) = self {
            // SO_LINGER with timeout 0 emits an immediate TCP RST without blocking drop,
            // matching upstream sing-box `tcpConn.SetLinger(0)` on H1 rejection.
            let _ = tcp.set_linger(Some(Duration::ZERO));
            drop(tcp);
        }
    }
}

impl AsyncRead for InboundTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            InboundTcpStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            InboundTcpStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for InboundTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            InboundTcpStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            InboundTcpStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            InboundTcpStream::Plain(s) => Pin::new(s).poll_flush(cx),
            InboundTcpStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            InboundTcpStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            InboundTcpStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

// ============================================================================
// H2Stream (adapts h2::RecvStream + h2::SendStream to AsyncRead + AsyncWrite)
// ============================================================================

const H2_MAX_CONSECUTIVE_EMPTY_DATA: usize = 64;

struct H2Stream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    read_buf: Bytes,
    shutdown_sent: bool,
    consecutive_empty: usize,
}

impl H2Stream {
    fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            read_buf: Bytes::new(),
            shutdown_sent: false,
            consecutive_empty: 0,
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf.split_to(n));
            let _ = this.recv.flow_control().release_capacity(n);
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(format!("h2 recv: {e}"))));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        this.consecutive_empty += 1;
                        if this.consecutive_empty > H2_MAX_CONSECUTIVE_EMPTY_DATA {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "too many consecutive empty h2 DATA frames",
                            )));
                        }
                        continue;
                    }
                    this.consecutive_empty = 0;
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < chunk.len() {
                        this.read_buf = chunk.slice(n..);
                    }
                    let _ = this.recv.flow_control().release_capacity(n);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = data.len().min(65_536);
        if this.send.capacity() == 0 {
            this.send.reserve_capacity(want);
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(format!("h2 capacity: {e}"))));
                }
                Poll::Ready(Some(Ok(0))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2 zero capacity",
                    )));
                }
                Poll::Ready(Some(Ok(_))) => {}
            }
        }
        let n = this.send.capacity().min(want);
        this.send
            .send_data(Bytes::copy_from_slice(&data[..n]), false)
            .map_err(|e| io::Error::other(format!("h2 send_data: {e}")))?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

// ============================================================================
// Self-contained QUIC Varint / QPACK / HTTP/3 Helpers & H3DataStream
// ============================================================================

fn put_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn varint_len(first: u8) -> usize {
    1usize << (first >> 6)
}

fn decode_varint_exact(buf: &[u8]) -> u64 {
    let mut n = (buf[0] & 0x3f) as u64;
    for &b in &buf[1..] {
        n = (n << 8) | b as u64;
    }
    n
}

async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let first = r.read_u8().await?;
    let len = varint_len(first);
    let mut n = (first & 0x3f) as u64;
    for _ in 1..len {
        n = (n << 8) | r.read_u8().await? as u64;
    }
    Ok(n)
}

fn qpack_encode(headers: &[(String, String)]) -> Vec<u8> {
    let mut enc = simoom_qpack::Encoder::new();
    let fields: Vec<(&[u8], &[u8])> = headers
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    let mut out = Vec::new();
    enc.encode(0, &fields, &mut out);
    out
}

fn qpack_decode(buf: &[u8]) -> Result<Vec<(String, String)>> {
    // Dynamic table capacity / blocked streams are advertised as 0, so any
    // dynamic-table reference is either blocked or a decompression failure;
    // simoom-qpack handles Huffman decoding, the static table, and illegal
    // indexes. What it does not enforce is HTTP/3 field-section validity
    // (RFC 9114 §4.1.1/§4.2), checked below instead of lossy-converting.
    let mut dec = simoom_qpack::Decoder::new(0, 0, H3_MAX_HEADER_FRAME as u64);
    let fields = match dec.decode(0, buf) {
        Ok(simoom_qpack::Decoded::Fields(fields)) => fields,
        Ok(simoom_qpack::Decoded::Blocked) => {
            bail!("h3 qpack blocked (dynamic table reference with capacity 0)")
        }
        Err(e) => bail!("h3 qpack decode: {e}"),
    };
    let mut out: Vec<(String, String)> = Vec::with_capacity(fields.len());
    let mut seen_regular = false;
    for f in fields {
        let name = String::from_utf8(f.name)
            .map_err(|_| anyhow!("h3 qpack field name is not valid UTF-8"))?;
        let value = String::from_utf8(f.value)
            .map_err(|_| anyhow!("h3 qpack field value is not valid UTF-8"))?;
        if name.is_empty() {
            bail!("h3 qpack empty field name");
        }
        // Field names must be lowercase token characters (pseudo-headers
        // carry one leading ':'); uppercase or separators are malformed.
        let bare = name.strip_prefix(':').unwrap_or(&name);
        if bare.is_empty()
            || !bare.bytes().all(|c| {
                c.is_ascii_lowercase()
                    || c.is_ascii_digit()
                    || matches!(
                        c,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
        {
            bail!("h3 qpack invalid field name: {name:?}");
        }
        if value.bytes().any(|c| (c < 0x20 && c != b'\t') || c == 0x7f) {
            bail!("h3 qpack control character in field value for {name:?}");
        }
        if name.starts_with(':') {
            if seen_regular {
                bail!("h3 qpack pseudo-header after regular field: {name}");
            }
            if out.iter().any(|(n, _)| n == &name) {
                bail!("h3 qpack duplicate pseudo-header: {name}");
            }
        } else {
            seen_regular = true;
            // Connection-specific fields are forbidden in HTTP/3 (§4.2);
            // `te` is only allowed with the value `trailers`.
            match name.as_str() {
                "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding"
                | "upgrade" => bail!("h3 qpack connection-specific field: {name}"),
                "te" if value.trim() != "trailers" => {
                    bail!("h3 qpack te field with non-trailers value")
                }
                _ => {}
            }
        }
        out.push((name, value));
    }
    Ok(out)
}

/// Frame types that must never appear on a request stream: HTTP/2-reserved
/// types (PRIORITY/PING/WINDOW_UPDATE/CONTINUATION) and control-stream-only
/// types (CANCEL_PUSH/SETTINGS/GOAWAY/MAX_PUSH_ID). RFC 9114 §7.2/§11.2.1:
/// receiving one is a connection error of type H3_FRAME_UNEXPECTED, not a
/// frame to silently skip. Unknown/GREASE types (0x1f*N+0x21) stay skippable.
fn h3_frame_unexpected_on_request(ty: u64) -> bool {
    matches!(ty, 0x02 | 0x03 | 0x04 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0d)
}

/// Map an internal H3 header-read failure to the stream error code that
/// should be sent in RESET_STREAM/STOP_SENDING for that stream.
fn h3_stream_error_code(err: &anyhow::Error) -> u32 {
    let msg = err.to_string();
    if msg.contains("qpack decode") || msg.contains("qpack blocked") {
        QPACK_DECOMPRESSION_FAILED
    } else if msg.contains("frame unexpected") || msg.contains("DATA frame before HEADERS") {
        H3_FRAME_UNEXPECTED
    } else {
        H3_MESSAGE_ERROR
    }
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn h3_frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, ty);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

async fn read_exact_incremental<R: AsyncRead + Unpin>(r: &mut R, len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len.min(4096));
    let mut chunk = [0u8; 4096];
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let n = r.read(&mut chunk[..want]).await?;
        if n == 0 {
            bail!("unexpected eof reading h3 frame payload");
        }
        out.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(out)
}

async fn skip_exact_incremental<R: AsyncRead + Unpin>(r: &mut R, mut remaining: u64) -> Result<()> {
    let mut discard = [0u8; 4096];
    while remaining > 0 {
        let want = remaining.min(discard.len() as u64) as usize;
        let n = r.read(&mut discard[..want]).await?;
        if n == 0 {
            bail!("unexpected eof skipping h3 pre-headers frame");
        }
        remaining -= n as u64;
    }
    Ok(())
}

async fn h3_read_headers<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<(String, String)>> {
    let mut skipped_frames: usize = 0;
    let mut skipped_bytes: u64 = 0;
    loop {
        let ty = read_varint(r).await?;
        let len = read_varint(r).await?;
        match ty {
            0x00 => {
                bail!("unexpected h3 DATA frame before HEADERS");
            }
            0x01 => {
                if len > H3_MAX_HEADER_FRAME as u64 {
                    bail!("h3 HEADERS frame too large: {len}");
                }
                let payload = read_exact_incremental(r, len as usize).await?;
                return qpack_decode(&payload);
            }
            ty if h3_frame_unexpected_on_request(ty) => {
                bail!("h3 frame unexpected on request stream: type {ty:#x}");
            }
            _ => {
                // Skip GREASE / unknown frames before HEADERS within strict bounds.
                skipped_frames += 1;
                if skipped_frames > H3_MAX_PRE_HEADERS_FRAMES {
                    bail!("too many h3 frames before HEADERS");
                }
                skipped_bytes = skipped_bytes.saturating_add(len);
                if skipped_bytes > H3_MAX_PRE_HEADERS_BYTES {
                    bail!("h3 pre-HEADERS skipped bytes exceeded: {skipped_bytes}");
                }
                skip_exact_incremental(r, len).await?;
            }
        }
    }
}

fn h3_settings_payload() -> Vec<u8> {
    let mut settings = Vec::new();
    put_varint(&mut settings, 0x01); // QPACK_MAX_TABLE_CAPACITY
    put_varint(&mut settings, 0);
    put_varint(&mut settings, 0x07); // QPACK_BLOCKED_STREAMS
    put_varint(&mut settings, 0);
    put_varint(&mut settings, 0x06); // MAX_FIELD_SECTION_SIZE
    put_varint(&mut settings, H3_MAX_HEADER_FRAME as u64);
    settings
}

/// Open our three critical unidirectional streams (control + SETTINGS,
/// QPACK encoder, QPACK decoder). Any failure is fatal to the connection:
/// a partially established HTTP/3 connection must not be treated as a
/// normal one (the peer is entitled to close it with
/// H3_CLOSED_CRITICAL_STREAM / H3_MISSING_SETTINGS).
async fn open_h3_critical_streams(conn: &quinn::Connection) -> Result<Vec<quinn::SendStream>> {
    let mut streams = Vec::with_capacity(3);
    for ty in [0x00u64, 0x02, 0x03] {
        let mut uni = tokio::time::timeout(Duration::from_secs(5), conn.open_uni())
            .await
            .map_err(|_| anyhow!("h3 open critical uni stream type {ty:#x} timeout"))?
            .map_err(|e| anyhow!("h3 open critical uni stream type {ty:#x}: {e}"))?;
        let mut buf = Vec::new();
        put_varint(&mut buf, ty);
        if ty == 0x00 {
            // HTTP/3 control stream: SETTINGS must be the first frame.
            buf.extend_from_slice(&h3_frame(0x04, &h3_settings_payload()));
        }
        tokio::time::timeout(Duration::from_secs(5), uni.write_all(&buf))
            .await
            .map_err(|_| anyhow!("h3 write critical uni stream type {ty:#x} timeout"))?
            .map_err(|e| anyhow!("h3 write critical uni stream type {ty:#x}: {e}"))?;
        streams.push(uni);
    }
    Ok(streams)
}

/// Observable state of the peer's critical streams, shared between the
/// uni-stream validator task and connection owners (pool reuse, watchdogs).
#[derive(Default)]
struct H3PeerState {
    settings_seen: AtomicBool,
    settings_notify: tokio::sync::Notify,
    goaway_seen: AtomicBool,
}

impl H3PeerState {
    async fn wait_settings(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.settings_seen.load(Ordering::Acquire) {
                return Ok(());
            }
            let notified = self.settings_notify.notified();
            tokio::pin!(notified);
            // Register before re-checking so a concurrent SETTINGS cannot
            // slip between the check and the wait.
            notified.as_mut().enable();
            if self.settings_seen.load(Ordering::Acquire) {
                return Ok(());
            }
            match tokio::time::timeout_at(deadline, notified).await {
                Ok(()) => {}
                Err(_) => bail!("h3 peer did not send control stream SETTINGS within {timeout:?}"),
            }
        }
    }
}

/// Validate a peer SETTINGS payload (RFC 9114 §7.2.4): identifier/value
/// varint pairs, no duplicates, no HTTP/2-reserved identifiers
/// (0x02..=0x05), boolean settings must be 0/1. Unknown/GREASE ids ignored.
fn validate_h3_settings(payload: &[u8]) -> Result<()> {
    let mut pos = 0usize;
    let mut seen: Vec<u64> = Vec::new();
    let read = |pos: &mut usize| -> Result<u64> {
        if *pos >= payload.len() {
            bail!("h3 SETTINGS truncated");
        }
        let len = varint_len(payload[*pos]);
        if *pos + len > payload.len() {
            bail!("h3 SETTINGS truncated varint");
        }
        let v = decode_varint_exact(&payload[*pos..*pos + len]);
        *pos += len;
        Ok(v)
    };
    while pos < payload.len() {
        let id = read(&mut pos)?;
        let value = read(&mut pos)?;
        if seen.contains(&id) {
            bail!("h3 SETTINGS duplicate identifier {id:#x}");
        }
        seen.push(id);
        match id {
            0x02..=0x05 => bail!("h3 SETTINGS reserved HTTP/2 identifier {id:#x}"),
            // ENABLE_CONNECT_PROTOCOL / H3_DATAGRAM are boolean settings.
            0x08 | 0x33 if value > 1 => {
                bail!("h3 SETTINGS boolean identifier {id:#x} has value {value}")
            }
            _ => {}
        }
    }
    Ok(())
}

/// Read one frame header (type+length varints) from a uni stream.
/// `Ok(None)` means clean EOF exactly at a frame boundary.
async fn h3_read_frame_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<(u64, u64)>> {
    let first = match r.read_u8().await {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut buf = vec![first];
    for _ in 1..varint_len(first) {
        buf.push(r.read_u8().await?);
    }
    let ty = decode_varint_exact(&buf);
    let len = read_varint(r).await?;
    Ok(Some((ty, len)))
}

fn h3_close_conn(conn: &quinn::Connection, code: u32, reason: &str) {
    tracing::debug!("naive h3 closing connection code={code:#x}: {reason}");
    conn.close(code.into(), reason.as_bytes());
}

/// Validate the peer control stream: first frame must be SETTINGS, a second
/// SETTINGS or a request-stream frame type is H3_FRAME_UNEXPECTED, reserved
/// HTTP/2 frame types likewise; GOAWAY is recorded so pooled connections
/// stop taking new streams. EOF before connection close is
/// H3_CLOSED_CRITICAL_STREAM. Returns after closing the connection on error.
async fn h3_validate_control_stream(
    conn: quinn::Connection,
    mut recv: quinn::RecvStream,
    state: Arc<H3PeerState>,
) {
    let mut first = true;
    loop {
        let (ty, len) = match h3_read_frame_header(&mut recv).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                if conn.close_reason().is_none() {
                    h3_close_conn(
                        &conn,
                        H3_CLOSED_CRITICAL_STREAM,
                        "peer closed HTTP/3 control stream",
                    );
                }
                return;
            }
            Err(_) => return, // stream reset / connection lost: nothing to add
        };
        if first && ty != 0x04 {
            h3_close_conn(
                &conn,
                H3_MISSING_SETTINGS,
                "first control stream frame is not SETTINGS",
            );
            return;
        }
        let cap = if ty == 0x04 {
            H3_MAX_SETTINGS_FRAME
        } else {
            H3_MAX_CONTROL_FRAME
        };
        if len > cap {
            h3_close_conn(&conn, H3_FRAME_ERROR, "oversized control stream frame");
            return;
        }
        let payload = match read_exact_incremental(&mut recv, len as usize).await {
            Ok(p) => p,
            Err(_) => return,
        };
        match ty {
            0x04 => {
                if !first {
                    h3_close_conn(
                        &conn,
                        H3_FRAME_UNEXPECTED,
                        "second SETTINGS frame on control stream",
                    );
                    return;
                }
                if let Err(e) = validate_h3_settings(&payload) {
                    h3_close_conn(&conn, H3_SETTINGS_ERROR, &e.to_string());
                    return;
                }
                state.settings_seen.store(true, Ordering::Release);
                state.settings_notify.notify_waiters();
            }
            0x07 => {
                // GOAWAY: payload is a single stream/push ID varint.
                if payload.is_empty() || varint_len(payload[0]) != payload.len() {
                    h3_close_conn(&conn, H3_FRAME_ERROR, "malformed GOAWAY frame");
                    return;
                }
                state.goaway_seen.store(true, Ordering::Release);
                tracing::debug!("naive h3 peer GOAWAY id={}", decode_varint_exact(&payload));
            }
            // DATA/HEADERS belong on request streams; CANCEL_PUSH (0x03) and
            // MAX_PUSH_ID (0x0d) are accepted and ignored (we never push).
            0x00 | 0x01 | 0x02 | 0x06 | 0x08 | 0x09 => {
                h3_close_conn(
                    &conn,
                    H3_FRAME_UNEXPECTED,
                    "unexpected frame type on control stream",
                );
                return;
            }
            _ => {} // GREASE / unknown: ignored per RFC 9114 §9
        }
        first = false;
    }
}

/// Validate a peer QPACK encoder/decoder stream. We advertise capacity 0
/// and 0 blocked streams, so inserts / capacity raises / insert-count
/// increments are protocol errors; a bare Set-Capacity(0) is tolerated.
/// EOF before connection close is H3_CLOSED_CRITICAL_STREAM.
async fn h3_validate_qpack_stream(
    conn: quinn::Connection,
    mut recv: quinn::RecvStream,
    encoder: bool,
) {
    let code = if encoder {
        QPACK_ENCODER_STREAM_ERROR
    } else {
        QPACK_DECODER_STREAM_ERROR
    };
    let mut buf = [0u8; 1024];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let n = match recv.read(&mut buf).await {
            Ok(Some(n)) => n,
            Ok(None) => {
                if conn.close_reason().is_none() {
                    h3_close_conn(
                        &conn,
                        H3_CLOSED_CRITICAL_STREAM,
                        "peer closed QPACK critical stream",
                    );
                }
                return;
            }
            Err(_) => return,
        };
        pending.extend_from_slice(&buf[..n]);
        // Consume whole instructions; keep a trailing partial varint.
        let mut pos = 0usize;
        let mut bad: Option<&str> = None;
        while pos < pending.len() {
            let b = pending[pos];
            // Instruction forms (RFC 9204 §4.3/§4.4) by top bits. Every
            // form except encoder Set-Capacity(0) / decoder ack-cancel of
            // already-sent sections implies dynamic-table use we forbade.
            if encoder && b & 0xe0 == 0x20 {
                // Set Dynamic Table Capacity: 001 + 5-bit prefix integer.
                match decode_prefixed_int(&pending[pos..], 5) {
                    Some((value, used)) => {
                        if value > 0 {
                            bad = Some("qpack encoder capacity above advertised 0");
                            break;
                        }
                        pos += used;
                    }
                    None => break, // partial instruction, wait for more
                }
            } else if !encoder && b & 0x80 != 0 {
                // Section Acknowledgment: 1 + 7-bit prefix integer. Sections
                // we send have Required Insert Count 0; acking one is
                // tolerated (some stacks ack unconditionally).
                match decode_prefixed_int(&pending[pos..], 7) {
                    Some((_, used)) => pos += used,
                    None => break,
                }
            } else if !encoder && b & 0xc0 == 0x40 {
                // Stream Cancellation: 01 + 6-bit prefix integer.
                match decode_prefixed_int(&pending[pos..], 6) {
                    Some((_, used)) => pos += used,
                    None => break,
                }
            } else {
                bad = Some("qpack instruction implies dynamic table use with capacity 0");
                break;
            }
        }
        if let Some(why) = bad {
            h3_close_conn(&conn, code, why);
            return;
        }
        pending.drain(..pos);
        if pending.len() > 4096 {
            h3_close_conn(&conn, code, "qpack instruction stream overflow");
            return;
        }
    }
}

/// Decode an HPACK/QPACK prefix integer; `None` if more bytes are needed.
fn decode_prefixed_int(buf: &[u8], prefix_bits: u32) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let mask = (1u64 << prefix_bits) - 1;
    let mut value = buf[0] as u64 & mask;
    if value < mask {
        return Some((value, 1));
    }
    let mut shift = 0u32;
    let mut i = 1usize;
    loop {
        let b = *buf.get(i)?;
        i += 1;
        value = value.checked_add(((b & 0x7f) as u64).checked_shl(shift)?)?;
        if value > (1 << 62) {
            return Some((value, i));
        }
        shift += 7;
        if b & 0x80 == 0 {
            return Some((value, i));
        }
        if shift > 63 {
            return Some((value, i));
        }
    }
}

/// Accept and validate peer unidirectional streams. Exactly one control,
/// one QPACK encoder, and one QPACK decoder stream are allowed; duplicates
/// are H3_STREAM_CREATION_ERROR. Unknown stream types are drained and
/// ignored (RFC 9114 §6.2), push streams (0x01) likewise since we never
/// grant push credit beyond draining. Excess streams are stopped.
fn spawn_h3_uni_drainer(
    conn: quinn::Connection,
) -> (crate::transport::AbortOnDrop, Arc<H3PeerState>) {
    let state = Arc::new(H3PeerState::default());
    let task_state = state.clone();
    let handle = tokio::spawn(async move {
        let state = task_state;
        let mut tasks = tokio::task::JoinSet::new();
        let mut seen_control = false;
        let mut seen_qpack_enc = false;
        let mut seen_qpack_dec = false;
        loop {
            while tasks.try_join_next().is_some() {}
            let mut uni = tokio::select! {
                res = conn.accept_uni() => match res {
                    Ok(u) => u,
                    Err(_) => break,
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            if tasks.len() >= H3_MAX_UNI_DRAIN_TASKS {
                let _ = uni.stop(H3_EXCESSIVE_LOAD_CODE.into());
                continue;
            }
            // Stream type is a varint at the head of every uni stream.
            let ty = match tokio::time::timeout(HEAD_READ_TIMEOUT, read_varint(&mut uni)).await {
                Ok(Ok(ty)) => ty,
                _ => {
                    let _ = uni.stop(H3_FRAME_ERROR.into());
                    continue;
                }
            };
            match ty {
                0x00 if !seen_control => {
                    seen_control = true;
                    tasks.spawn(h3_validate_control_stream(conn.clone(), uni, state.clone()));
                }
                0x02 if !seen_qpack_enc => {
                    seen_qpack_enc = true;
                    tasks.spawn(h3_validate_qpack_stream(conn.clone(), uni, true));
                }
                0x03 if !seen_qpack_dec => {
                    seen_qpack_dec = true;
                    tasks.spawn(h3_validate_qpack_stream(conn.clone(), uni, false));
                }
                0x00 | 0x02 | 0x03 => {
                    h3_close_conn(
                        &conn,
                        H3_STREAM_CREATION_ERROR,
                        "duplicate HTTP/3 critical uni stream",
                    );
                    break;
                }
                _ => {
                    // Push (0x01) / GREASE / unknown: drain and ignore, but
                    // bound idle drainers with a read timeout.
                    tasks.spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(Ok(Some(_))) =
                            tokio::time::timeout(Duration::from_secs(900), uni.read(&mut buf)).await
                        {
                        }
                    });
                }
            }
        }
        tasks.abort_all();
    });
    (crate::transport::AbortOnDrop(handle), state)
}

const H3_EXCESSIVE_LOAD_CODE: u32 = 0x107;

enum H3ReadState {
    ReadType { buf: [u8; 8], len: usize },
    ReadLen { ty: u64, buf: [u8; 8], len: usize },
    ReadData { remaining: u64 },
    ReadTrailers { buf: Vec<u8>, remaining: u64 },
    Skip { remaining: u64 },
}

/// Wraps a QUIC bidirectional stream as HTTP/3 DATA frames (type 0x00) after
/// HEADERS exchange.
struct H3DataStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    read_state: H3ReadState,
    write_buf: Vec<u8>,
    write_pos: usize,
    consecutive_empty_frames: usize,
    trailers_seen: bool,
    send_finished: bool,
    recv_eof: bool,
    conn: Option<quinn::Connection>,
    _keepalive: Option<Arc<H3ClientConn>>,
}

impl H3DataStream {
    fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        keepalive: Option<Arc<H3ClientConn>>,
        conn: Option<quinn::Connection>,
    ) -> Self {
        Self {
            send,
            recv,
            read_state: H3ReadState::ReadType {
                buf: [0u8; 8],
                len: 0,
            },
            write_buf: Vec::new(),
            write_pos: 0,
            consecutive_empty_frames: 0,
            trailers_seen: false,
            send_finished: false,
            recv_eof: false,
            conn,
            _keepalive: keepalive,
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match tokio::io::AsyncWrite::poll_write(
                Pin::new(&mut self.send),
                cx,
                &self.write_buf[self.write_pos..],
            ) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on h3 data stream",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H3DataStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match &mut this.read_state {
                H3ReadState::ReadType {
                    buf: vbuf,
                    len: vlen,
                } => {
                    let target = if *vlen == 0 { 1 } else { varint_len(vbuf[0]) };
                    let mut sub = ReadBuf::new(&mut vbuf[*vlen..target]);
                    match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.recv), cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                if *vlen == 0 {
                                    this.recv_eof = true;
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof inside h3 frame type",
                                )));
                            }
                            *vlen += n;
                            let need = varint_len(vbuf[0]);
                            if *vlen == need {
                                let ty = decode_varint_exact(&vbuf[..need]);
                                this.read_state = H3ReadState::ReadLen {
                                    ty,
                                    buf: [0u8; 8],
                                    len: 0,
                                };
                            }
                        }
                    }
                }
                H3ReadState::ReadLen {
                    ty,
                    buf: vbuf,
                    len: vlen,
                } => {
                    let target = if *vlen == 0 { 1 } else { varint_len(vbuf[0]) };
                    let mut sub = ReadBuf::new(&mut vbuf[*vlen..target]);
                    match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.recv), cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof inside h3 frame length",
                                )));
                            }
                            *vlen += n;
                            let need = varint_len(vbuf[0]);
                            if *vlen == need {
                                let frame_ty = *ty;
                                let payload_len = decode_varint_exact(&vbuf[..need]);
                                if payload_len == 0 {
                                    this.consecutive_empty_frames += 1;
                                    if this.consecutive_empty_frames > 64 {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "too many consecutive empty h3 frames",
                                        )));
                                    }
                                } else {
                                    this.consecutive_empty_frames = 0;
                                }
                                if h3_frame_unexpected_on_request(frame_ty) {
                                    if let Some(conn) = &this.conn {
                                        h3_close_conn(
                                            conn,
                                            H3_FRAME_UNEXPECTED,
                                            "unexpected frame type on request stream",
                                        );
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!(
                                            "h3 frame unexpected on request stream: type {frame_ty:#x}"
                                        ),
                                    )));
                                }
                                if frame_ty == 0x00 {
                                    if this.trailers_seen {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "h3 DATA frame after trailers HEADERS",
                                        )));
                                    }
                                    if payload_len == 0 {
                                        this.read_state = H3ReadState::ReadType {
                                            buf: [0u8; 8],
                                            len: 0,
                                        };
                                    } else {
                                        this.read_state = H3ReadState::ReadData {
                                            remaining: payload_len,
                                        };
                                    }
                                } else if frame_ty == 0x01 {
                                    // Trailers: bounded, QPACK-validated, and
                                    // final — a second HEADERS or later DATA
                                    // is malformed. Payload is buffered via
                                    // the Skip state after validation marker
                                    // is recorded here; contents are not
                                    // surfaced to the tunnel.
                                    if this.trailers_seen {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "h3 second trailers HEADERS frame",
                                        )));
                                    }
                                    if payload_len > H3_MAX_HEADER_FRAME as u64 {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!("h3 trailers HEADERS too large: {payload_len}"),
                                        )));
                                    }
                                    this.trailers_seen = true;
                                    this.read_state = if payload_len == 0 {
                                        H3ReadState::ReadType {
                                            buf: [0u8; 8],
                                            len: 0,
                                        }
                                    } else {
                                        H3ReadState::ReadTrailers {
                                            buf: Vec::new(),
                                            remaining: payload_len,
                                        }
                                    };
                                } else {
                                    if payload_len > H3_MAX_NON_DATA_FRAME {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!("h3 non-data frame too large: {payload_len}"),
                                        )));
                                    }
                                    if payload_len == 0 {
                                        this.read_state = H3ReadState::ReadType {
                                            buf: [0u8; 8],
                                            len: 0,
                                        };
                                    } else {
                                        this.read_state = H3ReadState::Skip {
                                            remaining: payload_len,
                                        };
                                    }
                                }
                            }
                        }
                    }
                }
                H3ReadState::ReadData { remaining } => {
                    let cap = (buf.remaining() as u64).min(*remaining) as usize;
                    let slice = buf.initialize_unfilled_to(cap);
                    let mut sub = ReadBuf::new(slice);
                    match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.recv), cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof inside h3 DATA frame",
                                )));
                            }
                            buf.advance(n);
                            *remaining -= n as u64;
                            if *remaining == 0 {
                                this.read_state = H3ReadState::ReadType {
                                    buf: [0u8; 8],
                                    len: 0,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                H3ReadState::ReadTrailers {
                    buf: tbuf,
                    remaining,
                } => {
                    let want = (*remaining).min(4096) as usize;
                    let start = tbuf.len();
                    tbuf.resize(start + want, 0);
                    let mut sub = ReadBuf::new(&mut tbuf[start..]);
                    match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.recv), cx, &mut sub) {
                        Poll::Pending => {
                            tbuf.truncate(start);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof inside h3 trailers HEADERS",
                                )));
                            }
                            tbuf.truncate(start + n);
                            *remaining -= n as u64;
                            if *remaining == 0 {
                                let payload = std::mem::take(tbuf);
                                if let Err(e) = qpack_decode(&payload) {
                                    let code = h3_stream_error_code(&e);
                                    if code == QPACK_DECOMPRESSION_FAILED {
                                        if let Some(conn) = &this.conn {
                                            h3_close_conn(conn, code, &e.to_string());
                                        }
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        e.to_string(),
                                    )));
                                }
                                this.read_state = H3ReadState::ReadType {
                                    buf: [0u8; 8],
                                    len: 0,
                                };
                            }
                        }
                    }
                }
                H3ReadState::Skip { remaining } => {
                    let mut discard = [0u8; 256];
                    let want = (*remaining).min(discard.len() as u64) as usize;
                    let mut sub = ReadBuf::new(&mut discard[..want]);
                    match tokio::io::AsyncRead::poll_read(Pin::new(&mut this.recv), cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "eof skipping h3 frame",
                                )));
                            }
                            *remaining -= n as u64;
                            if *remaining == 0 {
                                this.read_state = H3ReadState::ReadType {
                                    buf: [0u8; 8],
                                    len: 0,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for H3DataStream {
    /// Same accept-into-buffer semantics as PaddingStream::poll_write:
    /// queue one DATA frame, attempt immediate drain, report the payload
    /// accepted. flush/shutdown drain the queue before completing.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = data.len().min(65_536);
        this.write_buf.clear();
        this.write_buf.reserve(10 + chunk_len);
        put_varint(&mut this.write_buf, 0x00); // DATA frame
        put_varint(&mut this.write_buf, chunk_len as u64);
        this.write_buf.extend_from_slice(&data[..chunk_len]);
        this.write_pos = 0;
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => Poll::Ready(Ok(chunk_len)),
            Poll::Ready(Err(e)) => {
                this.write_buf.clear();
                this.write_pos = 0;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut this.send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        match tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut this.send), cx) {
            Poll::Ready(Ok(())) => {
                this.send_finished = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl Drop for H3DataStream {
    /// Propagate cancellation without truncating delivered data: if a
    /// framed payload is still queued locally, reset the send side with
    /// H3_REQUEST_CANCELLED; if everything was already handed to QUIC,
    /// finish cleanly so in-flight DATA is not discarded by a reset.
    /// The peer's send side is stopped with H3_REQUEST_CANCELLED unless
    /// it already reached EOF, instead of leaving it writing into a dead
    /// stream until the connection idle timeout.
    fn drop(&mut self) {
        if !self.send_finished {
            if self.write_pos < self.write_buf.len() {
                let _ = self.send.reset(H3_REQUEST_CANCELLED.into());
            } else {
                let _ = self.send.finish();
            }
        }
        if !self.recv_eof {
            let _ = self.recv.stop(H3_REQUEST_CANCELLED.into());
        }
    }
}

// ============================================================================
// Parsing Helpers (Auth, Authority, MemoryBytes, Duration, PEM, QUIC Crypto)
// ============================================================================

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn parse_basic_auth(header: &str) -> Option<(String, String)> {
    let trimmed = header.trim();
    if !trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
    {
        return None;
    }
    let decoded = B64.decode(trimmed[6..].trim().as_bytes()).ok()?;
    let cred = String::from_utf8(decoded).ok()?;
    let (user, pass) = cred.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn authority_host(authority: &str) -> &str {
    let a = authority.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip;
        }
    }
    if let Some((host, port_str)) = a.rsplit_once(':') {
        if port_str.parse::<u16>().is_ok() {
            return host;
        }
    }
    a
}

fn validate_domain_host(host: &str) -> Result<()> {
    if host.is_empty() {
        bail!("empty host in CONNECT authority");
    }
    if host.len() > 253 {
        bail!(
            "domain host too long ({} > 253) in CONNECT authority",
            host.len()
        );
    }
    if host
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b':' | b'[' | b']' | b'/' | b'@' | b'\\'))
    {
        bail!("invalid host in CONNECT authority: {host}");
    }
    Ok(())
}

/// Parse CONNECT authority into `Addr`.
/// Standard CONNECT authority includes `:port` (1..=65535); portless authority defaults to 443.
/// Rejects malformed authorities (`":"`, `"a:b:80"`, unbracketed `"::1"`, empty host,
/// port 0 or out of range, or domain > 253 bytes).
fn parse_authority_dest(authority: &str) -> Result<Addr> {
    let a = authority.trim();
    if a.is_empty() {
        bail!("empty CONNECT authority");
    }
    if let Some(rest) = a.strip_prefix('[') {
        let Some((ip_str, after)) = rest.split_once(']') else {
            bail!("unclosed IPv6 bracket in authority: {a}");
        };
        let ip: std::net::Ipv6Addr = ip_str
            .parse()
            .map_err(|_| anyhow!("invalid IPv6 authority: {a}"))?;
        let port = if after.is_empty() {
            443
        } else if let Some(p) = after.strip_prefix(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| anyhow!("invalid port in authority: {a}"))?;
            if port == 0 {
                bail!("invalid port 0 in authority: {a}");
            }
            port
        } else {
            bail!("invalid IPv6 authority: {a}");
        };
        return Ok(Addr::Socket(SocketAddr::new(IpAddr::V6(ip), port)));
    }
    if a.contains('[') || a.contains(']') {
        bail!("malformed bracket in authority: {a}");
    }
    let (host, port) = if let Some((h, port_str)) = a.split_once(':') {
        if h.is_empty() || port_str.contains(':') {
            bail!("malformed authority: {a}");
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| anyhow!("invalid port in authority: {a}"))?;
        if port == 0 {
            bail!("invalid port 0 in authority: {a}");
        }
        (h, port)
    } else {
        (a, 443)
    };
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(Addr::Socket(SocketAddr::new(IpAddr::V4(ip), port)));
    }
    validate_domain_host(host)?;
    Ok(Addr::Domain(host.to_string(), port))
}

/// Parse memory byte sizes matching sing-box `byteformats.MemoryBytes` (integer bytes
/// or string with `B`/`KB`/`MB`/`GB`/`KiB`/`MiB`/`GiB` suffix; power-of-2 units like
/// upstream `MemoryBytes`). Value 0 means unset (`Ok(None)`).
fn parse_memory_bytes(v: &Value, field: &str) -> Result<Option<u64>> {
    let Some(raw) = v.get(field) else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    if let Some(n) = raw.as_u64() {
        return Ok((n > 0).then_some(n));
    }
    if let Some(s_val) = raw.as_str() {
        let trimmed = s_val.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let split_idx = trimmed
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(trimmed.len());
        if split_idx == 0 {
            bail!("invalid {field}: '{s_val}'");
        }
        let num: u64 = trimmed[..split_idx]
            .parse()
            .map_err(|_| anyhow!("invalid {field}: '{s_val}'"))?;
        let unit = trimmed[split_idx..].trim().to_ascii_lowercase();
        let mult: u64 = match unit.as_str() {
            "" | "b" => 1,
            "k" | "kb" | "ki" | "kib" => 1024,
            "m" | "mb" | "mi" | "mib" => 1024 * 1024,
            "g" | "gb" | "gi" | "gib" => 1024 * 1024 * 1024,
            _ => bail!("invalid {field} unit '{unit}' in '{s_val}'"),
        };
        let bytes = num
            .checked_mul(mult)
            .ok_or_else(|| anyhow!("{field} overflow: '{s_val}'"))?;
        return Ok((bytes > 0).then_some(bytes));
    }
    bail!("invalid {field}: expected integer or byte-size string")
}

/// Parse Go/sing-box duration strings such as `"30m"`, `"10m"`, `"1h30m"`, `"90s"`, `"500ms"`.
fn parse_duration_str(input: &str) -> Result<Duration> {
    let s = input.trim();
    if s.is_empty() {
        bail!("empty duration");
    }
    if s.starts_with('-') {
        bail!("negative duration not allowed: '{input}'");
    }
    let mut rest = s;
    let mut total_nanos: u128 = 0;
    let mut parsed_any = false;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if num_end == 0 {
            bail!("invalid duration: '{input}'");
        }
        let val: u128 = rest[..num_end]
            .parse()
            .map_err(|_| anyhow!("invalid duration number in '{input}'"))?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        if unit_end == 0 {
            bail!("missing duration unit in '{input}'");
        }
        let unit = &rest[..unit_end];
        rest = &rest[unit_end..];
        let mult_ns: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => bail!("unknown duration unit '{unit}' in '{input}'"),
        };
        total_nanos = total_nanos
            .checked_add(
                val.checked_mul(mult_ns)
                    .ok_or_else(|| anyhow!("duration overflow: '{input}'"))?,
            )
            .ok_or_else(|| anyhow!("duration overflow: '{input}'"))?;
        parsed_any = true;
    }
    if !parsed_any {
        bail!("invalid duration: '{input}'");
    }
    let secs = u64::try_from(total_nanos / 1_000_000_000)
        .map_err(|_| anyhow!("duration too large: '{input}'"))?;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}

fn pem_from_tls_cfg(cfg: &Value, inline_key: &str, path_key: &str) -> Result<Option<String>> {
    match cfg.get(path_key) {
        None | Some(Value::Null) => {}
        Some(Value::String(p)) if p.is_empty() => {}
        Some(Value::String(p)) => {
            return Ok(Some(
                std::fs::read_to_string(p).map_err(|e| anyhow!("read {path_key} '{p}': {e}"))?,
            ));
        }
        Some(other) => bail!("tls.{path_key} must be a string, got {other}"),
    }
    if let Some(v) = cfg.get(inline_key) {
        match v {
            Value::Null => {}
            Value::String(x) if !x.is_empty() => return Ok(Some(x.clone())),
            Value::String(_) => {}
            Value::Array(a) => {
                let mut parts = Vec::new();
                for item in a {
                    let line = item
                        .as_str()
                        .ok_or_else(|| anyhow!("tls.{inline_key} array must contain strings"))?;
                    parts.push(line);
                }
                if !parts.is_empty() {
                    return Ok(Some(parts.join("\n")));
                }
            }
            _ => bail!("tls.{inline_key} must be string or array of strings"),
        }
    }
    Ok(None)
}

fn decode_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<_> = parse_pem(pem)
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if certs.is_empty() {
        bail!("no CERTIFICATE block found in PEM");
    }
    Ok(certs)
}

fn decode_pem_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    parse_pem(pem)
        .into_iter()
        .find_map(|(label, der)| match label.as_str() {
            "PRIVATE KEY" => Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "EC PRIVATE KEY" => Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            "RSA PRIVATE KEY" => Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            _ => None,
        })
        .ok_or_else(|| anyhow!("no private key block found in PEM"))
}

fn quic_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Prefer X25519 first so Go quic-go peers do not stall on HRR.
    let mut provider = ring_provider();
    provider
        .kx_groups
        .retain(|g| matches!(g.name(), rustls::NamedGroup::X25519));
    Arc::new(provider)
}

/// Detect environments (such as restricted seccomp sandboxes) where unconnected
/// UDP `sendto`/`sendmsg` fails with `EPERM`. On normal hosts this returns `false`
/// and stock `quinn::Endpoint::{server,client}` is used with zero overhead.
fn unconnected_udp_send_blocked() -> bool {
    static BLOCKED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *BLOCKED.get_or_init(|| {
        let Ok(s) = std::net::UdpSocket::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(addr) = s.local_addr() else {
            return false;
        };
        matches!(
            s.send_to(b"", addr),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied
        )
    })
}

fn bind_reuse_udp(addr: SocketAddr, peer: Option<SocketAddr>) -> io::Result<std::net::UdpSocket> {
    #[cfg(unix)]
    let std_sock = {
        use std::os::unix::io::FromRawFd;
        let domain = match addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let rc = match addr {
            SocketAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
                unsafe {
                    libc::bind(
                        fd,
                        &sa as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = v6.port().to_be();
                sa.sin6_addr.s6_addr = v6.ip().octets();
                unsafe {
                    libc::bind(
                        fd,
                        &sa as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        unsafe { std::net::UdpSocket::from_raw_fd(fd) }
    };
    #[cfg(not(unix))]
    let std_sock = std::net::UdpSocket::bind(addr)?;
    std_sock.set_nonblocking(true)?;
    if let Some(p) = peer {
        let target = match (addr, p) {
            (SocketAddr::V6(_), SocketAddr::V4(v4)) => {
                SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()))
            }
            _ => p,
        };
        std_sock.connect(target)?;
    }
    Ok(std_sock)
}

#[derive(Debug)]
struct FallbackUdpSocket {
    io: Arc<tokio::net::UdpSocket>,
    udp_state: quinn::udp::UdpSocketState,
    local_addr: SocketAddr,
    handle: tokio::runtime::Handle,
    peers: std::sync::Mutex<HashMap<SocketAddr, Arc<tokio::net::UdpSocket>>>,
    blocked_peer: std::sync::Mutex<Option<Arc<tokio::net::UdpSocket>>>,
    rx_waker: std::sync::Mutex<Option<std::task::Waker>>,
}

#[derive(Debug)]
struct FallbackUdpPoller {
    sock: Arc<FallbackUdpSocket>,
}

impl quinn::UdpPoller for FallbackUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        if let Some(peer) = self.sock.blocked_peer.lock().unwrap().clone() {
            return match peer.poll_send_ready(cx) {
                Poll::Ready(res) => {
                    *self.sock.blocked_peer.lock().unwrap() = None;
                    Poll::Ready(res)
                }
                Poll::Pending => Poll::Pending,
            };
        }
        self.sock.io.poll_send_ready(cx)
    }
}

impl FallbackUdpSocket {
    fn send_on_peer(
        &self,
        sock: &Arc<tokio::net::UdpSocket>,
        transmit: &quinn::udp::Transmit,
    ) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or(transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            #[cfg(unix)]
            let send_res = {
                use std::os::unix::io::AsRawFd;
                let rc = unsafe {
                    libc::send(
                        sock.as_raw_fd(),
                        chunk.as_ptr() as *const libc::c_void,
                        chunk.len(),
                        0,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            };
            #[cfg(not(unix))]
            let send_res = sock.try_send(chunk);
            match send_res {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    *self.blocked_peer.lock().unwrap() = Some(sock.clone());
                    return Err(e);
                }
                Err(_) => return Ok(()),
            }
        }
        Ok(())
    }

    fn get_or_create_peer(&self, dest: SocketAddr) -> io::Result<Arc<tokio::net::UdpSocket>> {
        if let Some(s) = self.peers.lock().unwrap().get(&dest).cloned() {
            return Ok(s);
        }
        let std_sock = bind_reuse_udp(self.local_addr, Some(dest))?;
        let _guard = self.handle.enter();
        let sock = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
        let mut map = self.peers.lock().unwrap();
        if map.len() >= 256 && !map.contains_key(&dest) {
            if let Some(old) = map.keys().next().copied() {
                map.remove(&old);
            }
        }
        let entry = map.entry(dest).or_insert_with(|| sock.clone()).clone();
        drop(map);
        if let Some(w) = self.rx_waker.lock().unwrap().take() {
            w.wake();
        }
        Ok(entry)
    }

    fn poll_inner_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                self.udp_state.recv((&*self.io).into(), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl quinn::AsyncUdpSocket for FallbackUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(FallbackUdpPoller { sock: self })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let peer_sock = self.get_or_create_peer(transmit.destination)?;
        self.send_on_peer(&peer_sock, transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        *self.rx_waker.lock().unwrap() = Some(cx.waker().clone());
        if let Poll::Ready(res) = self.poll_inner_recv(cx, bufs, meta) {
            return Poll::Ready(res);
        }
        let peers: Vec<(SocketAddr, Arc<tokio::net::UdpSocket>)> = {
            let map = self.peers.lock().unwrap();
            if map.is_empty() {
                return Poll::Pending;
            }
            map.iter().map(|(&a, s)| (a, s.clone())).collect()
        };
        let mut filled = 0usize;
        for (peer_addr, sock) in peers {
            if filled >= bufs.len() {
                break;
            }
            let mut rb = ReadBuf::new(&mut bufs[filled]);
            match sock.poll_recv(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    meta[filled] = quinn::udp::RecvMeta {
                        addr: peer_addr,
                        len: n,
                        stride: n,
                        ecn: None,
                        dst_ip: None,
                    };
                    filled += 1;
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if filled > 0 {
            Poll::Ready(Ok(filled))
        } else {
            Poll::Pending
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.udp_state.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.udp_state.gro_segments()
    }
}

fn make_quic_endpoint(
    bind: SocketAddr,
    server_cfg: Option<quinn::ServerConfig>,
) -> Result<quinn::Endpoint> {
    if !unconnected_udp_send_blocked() {
        return match server_cfg {
            Some(cfg) => Ok(quinn::Endpoint::server(cfg, bind)?),
            None => Ok(quinn::Endpoint::client(bind)?),
        };
    }
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let std_sock = bind_reuse_udp(bind, None)?;
    let local_addr = std_sock.local_addr()?;
    let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into())?;
    let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
    let socket: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(FallbackUdpSocket {
        io,
        udp_state,
        local_addr,
        handle: tokio::runtime::Handle::current(),
        peers: std::sync::Mutex::new(HashMap::new()),
        blocked_peer: std::sync::Mutex::new(None),
        rx_waker: std::sync::Mutex::new(None),
    });
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        server_cfg,
        socket,
        runtime,
    )?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CongestionControl {
    Bbr,
    Cubic,
    Reno,
}

impl CongestionControl {
    fn apply_to_transport(self, t: &mut quinn::TransportConfig) {
        match self {
            CongestionControl::Bbr => {
                t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
            }
            CongestionControl::Cubic => {
                t.congestion_controller_factory(
                    Arc::new(quinn::congestion::CubicConfig::default()),
                );
            }
            CongestionControl::Reno => {
                t.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
        }
    }
}

fn tls_alpn_strings(tls: &Value) -> Result<Vec<String>> {
    if !tls.is_object() && !tls.is_null() {
        bail!("naive tls must be an object, got {tls}");
    }
    match tls.get("alpn") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for item in a {
                let s_val = item
                    .as_str()
                    .ok_or_else(|| anyhow!("naive tls alpn items must be strings, got {item}"))?;
                if !s_val.is_empty() {
                    out.push(s_val.to_string());
                }
            }
            Ok(out)
        }
        Some(Value::String(x)) => {
            if x.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![x.clone()])
            }
        }
        Some(other) => bail!("naive tls alpn must be string or array of strings, got {other}"),
    }
}

// ============================================================================
// UoT (UDP-over-TCP) v1 / v2 Codec, Outbound Session, Inbound Handler
// ============================================================================

/// Encode UoT per-packet address (`uot.AddrParser`):
/// atyp 0x00 = IPv4, 0x01 = IPv6, 0x02 = Domain (u8 len + bytes), followed by u16BE port.
fn encode_uot_addr(addr: &Addr) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match addr {
        Addr::Socket(SocketAddr::V4(v4)) => {
            out.push(0x00);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        Addr::Socket(SocketAddr::V6(v6)) => {
            out.push(0x01);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        Addr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.len() > 255 {
                bail!("UoT domain too long: {} bytes (max 255)", hb.len());
            }
            out.push(0x02);
            out.push(hb.len() as u8);
            out.extend_from_slice(hb);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(out)
}

async fn read_uot_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<Addr> {
    let atyp = r.read_u8().await?;
    match atyp {
        0x00 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        0x01 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        0x02 => {
            let len = r.read_u8().await? as usize;
            let mut host = vec![0u8; len];
            r.read_exact(&mut host).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Domain(String::from_utf8(host)?, port))
        }
        _ => bail!("invalid UoT address type: {atyp}"),
    }
}

struct UotUdpSession {
    reader: Mutex<tokio::io::ReadHalf<BoxStream>>,
    writer: Mutex<tokio::io::WriteHalf<BoxStream>>,
    is_connect: bool,
    fixed_dest: Addr,
}

impl UotUdpSession {
    fn new(stream: BoxStream, is_connect: bool, fixed_dest: Addr) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(r),
            writer: Mutex::new(w),
            is_connect,
            fixed_dest,
        }
    }
}

#[async_trait]
impl UdpSession for UotUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if data.len() > u16::MAX as usize {
            bail!("UoT packet too large: {}", data.len());
        }
        let mut frame = Vec::with_capacity(32 + data.len());
        if !self.is_connect {
            frame.extend_from_slice(&encode_uot_addr(dest)?);
        }
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut r = self.reader.lock().await;
        let addr = if self.is_connect {
            self.fixed_dest.clone()
        } else {
            read_uot_addr(&mut *r).await?
        };
        let len = r.read_u16().await? as usize;
        let mut data = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut data).await?;
        }
        Ok((addr, data))
    }
}

struct UotDestSession {
    upstream: Arc<dyn UdpSession>,
    activity: crate::relay::UdpActivity,
    _reply_task: crate::transport::AbortOnDrop,
    _udp_permit: tokio::sync::OwnedSemaphorePermit,
}

async fn handle_uot_inbound(
    mut stream: BoxStream,
    inbound_tag: &str,
    is_v2: bool,
    router: Arc<Router>,
) -> Result<()> {
    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;

    let (is_connect, fixed_dest) = if is_v2 {
        let flag = tokio::time::timeout(HEAD_READ_TIMEOUT, stream.read_u8())
            .await
            .map_err(|_| anyhow!("UoT v2 request timeout"))??;
        let dest = tokio::time::timeout(HEAD_READ_TIMEOUT, read_socks_addr(&mut stream))
            .await
            .map_err(|_| anyhow!("UoT v2 request addr timeout"))??;
        if flag > 1 {
            bail!("invalid UoT v2 isConnect flag: {flag}");
        }
        (flag != 0, Some(dest))
    } else {
        (false, None)
    };

    if is_connect {
        let _udp_permit = crate::relay::try_acquire_udp_session()
            .ok_or_else(|| anyhow!("global UDP session quota exceeded"))?;
        let dest = fixed_dest.expect("v2 connect always has destination");
        let (outbound, final_dest, dial_ctx) =
            router.route_with_ctx(inbound_tag, &dest, "udp").await?;
        let upstream: Arc<dyn UdpSession> = Arc::from(
            crate::core::dial_udp_routed(&outbound, &dest, &final_dest, &dial_ctx).await?,
        );
        crate::relay::release_pending();

        let activity = crate::relay::UdpActivity::new();
        let (mut r, mut w) = tokio::io::split(stream);
        let up_recv = upstream.clone();
        let act_down = activity.clone();
        let down = crate::transport::AbortOnDrop(tokio::spawn(async move {
            while let Ok((_from, data)) = up_recv.recv().await {
                act_down.touch();
                if data.len() > u16::MAX as usize {
                    continue;
                }
                let mut frame = Vec::with_capacity(2 + data.len());
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(&data);
                if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                    break;
                }
            }
            let _ = w.shutdown().await;
        }));

        let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
        let _reader = crate::transport::AbortOnDrop(tokio::spawn(async move {
            while let Ok(l) = r.read_u16().await {
                let len = l as usize;
                let mut buf = vec![0u8; len];
                if len > 0 && r.read_exact(&mut buf).await.is_err() {
                    break;
                }
                if pkt_tx.send(buf).await.is_err() {
                    break;
                }
            }
        }));

        let mut reap = tokio::time::interval(Duration::from_secs(30));
        reap.tick().await;
        loop {
            let pkt = tokio::select! {
                _ = reap.tick() => {
                    if activity.expired() {
                        break;
                    }
                    continue;
                }
                pkt = pkt_rx.recv() => match pkt {
                    Some(b) => b,
                    None => break,
                },
            };
            activity.touch();
            if upstream.send(&dest, &pkt).await.is_err() {
                break;
            }
        }
        drop(down);
        Ok(())
    } else {
        // Non-connect UoT (v1 or v2 isConnect=false): route and dial per-destination
        // UDP sessions with per-association cap, global UDP permits, idle reaping,
        // and AbortOnDrop reply tasks so routing rules apply to every destination.
        crate::relay::release_pending();

        let (mut r, w) = tokio::io::split(stream);
        let writer = Arc::new(Mutex::new(Some(w)));
        let poisoned = Arc::new(tokio::sync::Notify::new());
        let poison_flag = Arc::new(AtomicBool::new(false));
        let assoc_activity = crate::relay::UdpActivity::new();
        let mut sessions: HashMap<Addr, UotDestSession> = HashMap::new();
        let max_dests = UOT_MAX_DEST_SESSIONS.min(crate::relay::UDP_MAX_SESSIONS);

        let (pkt_tx, mut pkt_rx) = tokio::sync::mpsc::channel::<(Addr, Vec<u8>)>(64);
        let _reader = crate::transport::AbortOnDrop(tokio::spawn(async move {
            loop {
                let dest = match read_uot_addr(&mut r).await {
                    Ok(d) => d,
                    Err(_) => break,
                };
                let len = match r.read_u16().await {
                    Ok(l) => l as usize,
                    Err(_) => break,
                };
                let mut buf = vec![0u8; len];
                if len > 0 && r.read_exact(&mut buf).await.is_err() {
                    break;
                }
                if pkt_tx.send((dest, buf)).await.is_err() {
                    break;
                }
            }
        }));

        let mut reap = tokio::time::interval(Duration::from_secs(30));
        reap.tick().await;
        loop {
            let (dest, pkt) = tokio::select! {
                _ = poisoned.notified() => break,
                _ = reap.tick() => {
                    if poison_flag.load(Ordering::Acquire) || assoc_activity.expired() {
                        break;
                    }
                    sessions.retain(|_, entry| !entry.activity.expired());
                    continue;
                }
                pkt = pkt_rx.recv() => match pkt {
                    Some(p) => p,
                    None => break,
                },
            };
            assoc_activity.touch();
            sessions.retain(|_, entry| !entry.activity.expired());

            let upstream = if let Some(entry) = sessions.get(&dest) {
                entry.activity.touch();
                entry.upstream.clone()
            } else if sessions.len() >= max_dests {
                tracing::debug!(
                    dest = %dest,
                    "naive uot inbound: per-association dest cap reached, skipping packet"
                );
                continue;
            } else {
                let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                    tracing::debug!(
                        dest = %dest,
                        "naive uot inbound: global UDP session quota exceeded, skipping packet"
                    );
                    continue;
                };
                let (outbound, final_dest, dial_ctx) =
                    match router.route_with_ctx(inbound_tag, &dest, "udp").await {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::debug!(
                                dest = %dest,
                                error = %e,
                                "naive uot inbound: route failed, skipping packet"
                            );
                            continue;
                        }
                    };
                let sess_box = match tokio::time::timeout(
                    DIAL_TIMEOUT,
                    crate::core::dial_udp_routed(&outbound, &dest, &final_dest, &dial_ctx),
                )
                .await
                {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::debug!(
                                dest = %dest,
                                outbound = %outbound.tag(),
                                error = %e,
                                "naive uot inbound: dial_udp failed, skipping packet"
                            );
                            continue;
                        }
                        Err(_) => {
                            tracing::debug!(
                                dest = %dest,
                                outbound = %outbound.tag(),
                                "naive uot inbound: dial_udp timeout, skipping packet"
                            );
                            continue;
                        }
                    };
                let upstream: Arc<dyn UdpSession> = Arc::from(sess_box);
                let activity = crate::relay::UdpActivity::new();
                let act_down = activity.clone();
                let assoc_act_down = assoc_activity.clone();
                let up_recv = upstream.clone();
                let writer_c = writer.clone();
                let poison_c = poisoned.clone();
                let poison_flag_c = poison_flag.clone();
                let reply_task = crate::transport::AbortOnDrop(tokio::spawn(async move {
                    while let Ok((from, data)) = up_recv.recv().await {
                        act_down.touch();
                        assoc_act_down.touch();
                        if data.len() > u16::MAX as usize {
                            continue;
                        }
                        let mut frame = Vec::with_capacity(32 + data.len());
                        let Ok(encoded_addr) = encode_uot_addr(&from) else {
                            continue;
                        };
                        frame.extend_from_slice(&encoded_addr);
                        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                        frame.extend_from_slice(&data);
                        let mut w_guard = writer_c.lock().await;
                        let Some(w) = w_guard.as_mut() else {
                            break;
                        };
                        let written = tokio::time::timeout(Duration::from_secs(30), async {
                            w.write_all(&frame).await?;
                            w.flush().await
                        })
                        .await;
                        if !matches!(written, Ok(Ok(()))) {
                            *w_guard = None;
                            poison_flag_c.store(true, Ordering::Release);
                            poison_c.notify_waiters();
                            break;
                        }
                    }
                }));
                sessions.insert(
                    dest.clone(),
                    UotDestSession {
                        upstream: upstream.clone(),
                        activity,
                        _reply_task: reply_task,
                        _udp_permit: udp_permit,
                    },
                );
                upstream
            };

            if let Err(e) = upstream.send(&dest, &pkt).await {
                tracing::debug!(
                    dest = %dest,
                    error = %e,
                    "naive uot inbound: send failed, dropping dest session"
                );
                sessions.remove(&dest);
            }
        }
        drop(sessions);
        if let Some(mut w) = writer.lock().await.take() {
            let _ = w.shutdown().await;
        }
        Ok(())
    }
}

async fn route_naive_stream(
    router: Arc<Router>,
    inbound_tag: &str,
    authority: &str,
    stream: BoxStream,
) -> Result<()> {
    let host = authority_host(authority);
    if host.eq_ignore_ascii_case(UOT_V2_MAGIC) {
        return handle_uot_inbound(stream, inbound_tag, true, router).await;
    }
    if host.eq_ignore_ascii_case(UOT_V1_MAGIC) {
        return handle_uot_inbound(stream, inbound_tag, false, router).await;
    }
    let dest = parse_authority_dest(authority)?;
    crate::proto_ss::route_and_copy(&router, inbound_tag, &dest, stream).await
}

// ============================================================================
// Inbound Configuration, Validation, TCP (H1/H2) & UDP (H3) Servers
// ============================================================================

#[derive(Clone)]
struct NaiveInboundConfig {
    tag: String,
    listen: SocketAddr,
    users: Vec<(String, String)>,
    enable_tcp: bool,
    enable_udp: bool,
    quic_cc: CongestionControl,
    tls_raw: Value,
    tls_enabled: bool,
}

impl NaiveInboundConfig {
    fn verify_user(&self, user: &str, pass: &str) -> bool {
        self.users.iter().fold(false, |acc, (u, p)| {
            acc | (ct_eq(u.as_bytes(), user.as_bytes()) & ct_eq(p.as_bytes(), pass.as_bytes()))
        })
    }
}

fn parse_inbound_network(v: &Value) -> Result<(bool, bool)> {
    let Some(net) = v.get("network") else {
        return Ok((true, true));
    };
    match net {
        Value::Null => Ok((true, true)),
        Value::String(s_val) => {
            if s_val.is_empty() {
                return Ok((true, true));
            }
            match s_val.as_str() {
                "tcp" => Ok((true, false)),
                "udp" => Ok((false, true)),
                other => bail!("unknown network: {other}"),
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return Ok((true, true));
            }
            let mut tcp = false;
            let mut udp = false;
            for item in arr {
                let s_val = item
                    .as_str()
                    .ok_or_else(|| anyhow!("unknown network: {item}"))?;
                match s_val {
                    "tcp" => tcp = true,
                    "udp" => udp = true,
                    other => bail!("unknown network: {other}"),
                }
            }
            Ok((tcp, udp))
        }
        other => bail!("unknown network: {other}"),
    }
}

fn parse_inbound_config(v: &Value) -> Result<NaiveInboundConfig> {
    if !v.is_object() {
        bail!("naive inbound config must be an object, got {v}");
    }
    let tag = s_strict(v, "tag", "naive inbound")?
        .unwrap_or("")
        .to_string();
    let listen_ip = crate::core::parse_listen_ip(v, "naive inbound", "0.0.0.0")?;
    let port_u64 = match v.get("listen_port") {
        None | Some(Value::Null) => bail!("naive inbound: missing listen_port"),
        Some(val) => val
            .as_u64()
            .ok_or_else(|| anyhow!("naive inbound: invalid listen_port: {val}"))?,
    };
    let port =
        u16::try_from(port_u64).map_err(|_| anyhow!("naive inbound: invalid listen_port"))?;
    let listen = SocketAddr::new(listen_ip, port);

    let users_val = match v.get("users") {
        Some(Value::Array(a)) => a,
        None | Some(Value::Null) => bail!("missing users"),
        Some(_) => bail!("naive inbound: users must be an array"),
    };
    if users_val.is_empty() {
        bail!("missing users");
    }
    let mut users = Vec::with_capacity(users_val.len());
    for item in users_val {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("naive inbound: user entry must be an object"))?;
        let username = match obj.get("username") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(x)) => x.clone(),
            Some(_) => bail!("naive inbound: user.username must be a string"),
        };
        let password = match obj.get("password") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(x)) => x.clone(),
            Some(_) => bail!("naive inbound: user.password must be a string"),
        };
        if username.is_empty() || password.is_empty() {
            bail!("naive inbound: user must have non-empty username and password");
        }
        users.push((username, password));
    }

    let (enable_tcp, enable_udp) = parse_inbound_network(v)?;

    let quic_cc = parse_quic_cc(v, CongestionControl::Bbr)?;

    let (tls_raw, is_tls_enabled) = match v.get("tls") {
        None | Some(Value::Null) => (Value::Null, false),
        Some(Value::Object(obj)) => {
            let enabled = match obj.get("enabled") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(other) => {
                    bail!("naive inbound: tls.enabled must be a boolean, got {other}")
                }
            };
            (Value::Object(obj.clone()), enabled)
        }
        Some(other) => bail!("naive inbound: tls must be an object, got {other}"),
    };
    if tls_raw.is_object() {
        crate::ech::validate_and_parse_ech(&tls_raw, "naive inbound tls", true)?;
        crate::tls_util::validate_utls(&tls_raw)?;
        if crate::tls_util::utls_enabled(&tls_raw) {
            bail!("naive inbound: tls.utls is client-only and not supported on inbounds");
        }
        crate::reality::validate_inbound(v)?;
        if let Some(sn) = tls_raw.get("server_name") {
            if !sn.is_null() && !sn.is_string() {
                bail!("naive inbound: tls.server_name must be a string, got {sn}");
            }
            if let Some(name) = sn.as_str() {
                crate::core::check_server_name(name, "naive inbound tls.server_name")?;
            }
        }
        let _ = tls_alpn_strings(&tls_raw)?;
        let _ = crate::acme::AcmeConfig::parse_with_ctx(&tls_raw, "naive inbound tls")?;
    }
    if is_tls_enabled {
        // Validate inline/path PEM readability eagerly when supplied.
        let cert_pem = pem_from_tls_cfg(&tls_raw, "certificate", "certificate_path")?;
        let key_pem = pem_from_tls_cfg(&tls_raw, "key", "key_path")?;
        match (cert_pem, key_pem) {
            (Some(cp), Some(kp)) => {
                let _ = decode_pem_certs(&cp)?;
                let _ = decode_pem_key(&kp)?;
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("naive inbound: tls certificate and key must both be provided");
            }
            (None, None) => {}
        }
    }

    if enable_udp && !is_tls_enabled {
        bail!("TLS is required for QUIC server");
    }

    Ok(NaiveInboundConfig {
        tag,
        listen,
        users,
        enable_tcp,
        enable_udp,
        quic_cc,
        tls_raw,
        tls_enabled: is_tls_enabled,
    })
}

pub fn validate_inbound(v: &Value) -> Result<()> {
    let _ = parse_inbound_config(v)?;
    crate::validate::validate_inbound_schema_for_kind("naive", v, "naive inbound")?;
    Ok(())
}

/// Prepare shared certificate PEMs (falling back to one rcgen self-signed cert
/// shared between TCP and H3 listeners when no cert/key is provided).
fn resolve_inbound_tls_pems(tls_raw: &Value) -> Result<(String, String)> {
    let cert_pem = pem_from_tls_cfg(tls_raw, "certificate", "certificate_path")?;
    let key_pem = pem_from_tls_cfg(tls_raw, "key", "key_path")?;
    match (cert_pem, key_pem) {
        (Some(c), Some(k)) => Ok((c, k)),
        _ => {
            let sni = s_strict(tls_raw, "server_name", "naive inbound tls")?
                .filter(|x| !x.is_empty())
                .unwrap_or("localhost")
                .to_string();
            let certified = rcgen::generate_simple_self_signed(vec![sni])
                .map_err(|e| anyhow!("rcgen self-signed: {e}"))?;
            Ok((certified.cert.pem(), certified.key_pair.serialize_pem()))
        }
    }
}

fn build_tcp_tls_cfg(tls_raw: &Value, cert_pem: &str, key_pem: &str) -> Result<Value> {
    let mut cfg = if tls_raw.is_object() {
        tls_raw.clone()
    } else if tls_raw.is_null() {
        serde_json::json!({"enabled": true})
    } else {
        bail!("naive inbound tls must be an object, got {tls_raw}");
    };
    let mut alpn = tls_alpn_strings(tls_raw)?;
    if alpn.is_empty() {
        alpn = vec!["h2".to_string(), "http/1.1".to_string()];
    } else if !alpn.iter().any(|x| x == "h2") {
        alpn.insert(0, "h2".to_string());
    }
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert("enabled".into(), Value::Bool(true));
        obj.insert(
            "alpn".into(),
            Value::Array(alpn.into_iter().map(Value::String).collect()),
        );
        obj.insert("certificate".into(), Value::String(cert_pem.to_string()));
        obj.insert("key".into(), Value::String(key_pem.to_string()));
        obj.remove("certificate_path");
        obj.remove("key_path");
    }
    Ok(cfg)
}

fn build_tcp_tls_cfg_acme(tls_raw: &Value) -> Result<Value> {
    let mut cfg = if tls_raw.is_object() {
        tls_raw.clone()
    } else {
        bail!("naive inbound tls must be an object, got {tls_raw}");
    };
    let mut alpn = tls_alpn_strings(tls_raw)?;
    if alpn.is_empty() {
        alpn = vec!["h2".to_string(), "http/1.1".to_string()];
    } else if !alpn.iter().any(|x| x == "h2") {
        alpn.insert(0, "h2".to_string());
    }
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert("enabled".into(), Value::Bool(true));
        obj.insert(
            "alpn".into(),
            Value::Array(alpn.into_iter().map(Value::String).collect()),
        );
    }
    Ok(cfg)
}

fn finish_h3_server_config(
    cfg: &NaiveInboundConfig,
    mut tls: rustls::ServerConfig,
) -> Result<quinn::ServerConfig> {
    let mut alpn: Vec<Vec<u8>> = tls_alpn_strings(&cfg.tls_raw)?
        .into_iter()
        .map(|x| x.into_bytes())
        .collect();
    if !alpn.iter().any(|x| x.as_slice() == b"h3") {
        alpn.push(b"h3".to_vec());
    }
    tls.alpn_protocols = alpn;
    tls.max_early_data_size = u32::MAX;

    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| anyhow!("naive h3 quic server config: {e}"))?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));

    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(H3_SERVER_MAX_CONCURRENT_BIDI.into());
    transport.max_concurrent_uni_streams(H3_SERVER_MAX_CONCURRENT_UNI.into());
    transport.receive_window((2u32 << 20).into());
    transport.stream_receive_window((512u32 << 10).into());
    // No server keep-alive: unauthenticated idle QUIC conns must hit idle timeout.
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(60)) {
        transport.max_idle_timeout(Some(idle));
    }
    cfg.quic_cc.apply_to_transport(&mut transport);
    sc.transport_config(Arc::new(transport));
    Ok(sc)
}

fn build_h3_server_config(
    cfg: &NaiveInboundConfig,
    cert_pem: &str,
    key_pem: &str,
) -> Result<quinn::ServerConfig> {
    let certs = decode_pem_certs(cert_pem)?;
    let key = decode_pem_key(key_pem)?;
    let provider = quic_crypto_provider();
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow!("naive h3 server cert: {e}"))?;
    finish_h3_server_config(cfg, tls)
}

fn build_h3_server_config_acme(
    cfg: &NaiveInboundConfig,
    acme_cfg: crate::acme::AcmeConfig,
) -> Result<quinn::ServerConfig> {
    if !cfg.enable_tcp && acme_cfg.disable_http_challenge && acme_cfg.alternative_tls_port == 0 {
        tracing::warn!(
            "naive h3 inbound: tls.acme has HTTP-01 disabled and no alternative_tls_port; TLS-ALPN-01 cannot run over UDP QUIC"
        );
    }
    let mgr = crate::acme::manager_for(acme_cfg)?;
    let provider = quic_crypto_provider();
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(mgr.resolver());
    finish_h3_server_config(cfg, tls)
}

pub async fn serve_inbound(v: Value, router: Arc<Router>) -> Result<()> {
    let cfg = Arc::new(parse_inbound_config(&v)?);
    crate::validate::validate_inbound_schema_for_kind("naive", &v, "naive inbound")?;
    let (tcp_tls_cfg, h3_server_cfg) = if cfg.tls_enabled {
        if let Some(acme_cfg) = crate::acme::AcmeConfig::parse(&cfg.tls_raw)? {
            let tcp_tls = Arc::new(build_tcp_tls_cfg_acme(&cfg.tls_raw)?);
            let h3_cfg = if cfg.enable_udp {
                Some(build_h3_server_config_acme(&cfg, acme_cfg)?)
            } else {
                None
            };
            (Some(tcp_tls), h3_cfg)
        } else {
            let (cert_pem, key_pem) = resolve_inbound_tls_pems(&cfg.tls_raw)?;
            let tcp_tls = Arc::new(build_tcp_tls_cfg(&cfg.tls_raw, &cert_pem, &key_pem)?);
            let h3_cfg = if cfg.enable_udp {
                Some(build_h3_server_config(&cfg, &cert_pem, &key_pem)?)
            } else {
                None
            };
            (Some(tcp_tls), h3_cfg)
        }
    } else {
        (None, None)
    };

    let tcp_listener = if cfg.enable_tcp {
        Some(TcpListener::bind(cfg.listen).await?)
    } else {
        None
    };
    let udp_endpoint = if let Some(sc) = h3_server_cfg {
        Some(make_quic_endpoint(cfg.listen, Some(sc))?)
    } else {
        None
    };

    run_bound_inbound(cfg, tcp_tls_cfg, tcp_listener, udp_endpoint, router).await
}

async fn run_bound_inbound(
    cfg: Arc<NaiveInboundConfig>,
    tcp_tls_cfg: Option<Arc<Value>>,
    tcp_listener: Option<TcpListener>,
    udp_endpoint: Option<quinn::Endpoint>,
    router: Arc<Router>,
) -> Result<()> {
    match (tcp_listener, udp_endpoint) {
        (Some(ln), Some(ep)) => {
            tokio::select! {
                res = serve_tcp_loop(ln, cfg.clone(), tcp_tls_cfg, router.clone()) => res,
                res = serve_h3_loop(ep, cfg, router) => res,
            }
        }
        (Some(ln), None) => serve_tcp_loop(ln, cfg, tcp_tls_cfg, router).await,
        (None, Some(ep)) => serve_h3_loop(ep, cfg, router).await,
        (None, None) => bail!("naive inbound: neither tcp nor udp enabled"),
    }
}

async fn serve_tcp_loop(
    listener: TcpListener,
    cfg: Arc<NaiveInboundConfig>,
    tcp_tls_cfg: Option<Arc<Value>>,
    router: Arc<Router>,
) -> Result<()> {
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let Some(pending) = crate::relay::try_acquire_pending() else {
            drop(tcp);
            continue;
        };
        let cfg = cfg.clone();
        let tcp_tls_cfg = tcp_tls_cfg.clone();
        let router = router.clone();
        tokio::spawn(crate::relay::with_pending(pending, async move {
            if let Err(e) = handle_tcp_conn(tcp, cfg, tcp_tls_cfg, router).await {
                tracing::debug!("naive tcp conn closed: {e}");
            }
        }));
    }
}

async fn handle_tcp_conn(
    tcp: TcpStream,
    cfg: Arc<NaiveInboundConfig>,
    tcp_tls_cfg: Option<Arc<Value>>,
    router: Arc<Router>,
) -> Result<()> {
    let mut stream = if let Some(tls_cfg) = tcp_tls_cfg {
        match tls_accept(Box::pin(tcp), &tls_cfg).await? {
            TlsAccept::Stream(s) => InboundTcpStream::Tls(s),
            TlsAccept::Proxied => return Ok(()),
        }
    } else {
        InboundTcpStream::Plain(tcp)
    };

    // Incrementally sniff prefix up to 24 bytes so short HTTP/1.1 requests
    // (e.g. `GET / HTTP/1.1\r\n\r\n`) never block waiting for 24 bytes.
    let mut prefix = Vec::with_capacity(H2_PREFACE.len());
    let is_h2 = tokio::time::timeout(HEAD_READ_TIMEOUT, async {
        let mut tmp = [0u8; 24];
        while prefix.len() < H2_PREFACE.len() {
            let need = H2_PREFACE.len() - prefix.len();
            let n = stream.read(&mut tmp[..need]).await?;
            if n == 0 {
                return Ok::<bool, io::Error>(false);
            }
            prefix.extend_from_slice(&tmp[..n]);
            if !H2_PREFACE.starts_with(&prefix) {
                return Ok(false);
            }
        }
        Ok(prefix.as_slice() == H2_PREFACE)
    })
    .await
    .map_err(|_| anyhow!("naive preface sniff timeout"))??;

    if prefix.is_empty() {
        return Ok(());
    }

    if is_h2 {
        // Hold an established permit for the H2 connection lifetime before
        // releasing pending so unauthenticated H2 connections cannot bypass
        // connection quotas; each proxied stream still acquires its own permit.
        let _established =
            crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
        crate::relay::release_pending();
        let prefixed = PrefixedStream::new(prefix, stream);
        handle_h2_conn(prefixed, cfg, router).await
    } else {
        handle_h1_conn(prefix, stream, cfg, router).await
    }
}

async fn handle_h1_conn(
    mut buf: Vec<u8>,
    mut stream: InboundTcpStream,
    cfg: Arc<NaiveInboundConfig>,
    router: Arc<Router>,
) -> Result<()> {
    // Read HTTP/1.1 request head (up to 64 KiB, bounded by timeout).
    let head_end = tokio::time::timeout(HEAD_READ_TIMEOUT, async {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, anyhow::Error>(pos + 4);
            }
            if buf.len() >= MAX_H1_HEAD {
                bail!("http/1.1 header exceeds 64KiB");
            }
            let room = (MAX_H1_HEAD - buf.len()).min(chunk.len());
            let n = stream.read(&mut chunk[..room]).await?;
            if n == 0 {
                bail!("eof before end of http/1.1 headers");
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| anyhow!("http/1.1 header read timeout"))??;

    let head_bytes = &buf[..head_end - 4];
    let leftover = buf[head_end..].to_vec();
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| anyhow!("non-utf8 h1 head"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow!("empty h1 request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .or_insert_with(|| v.trim().to_string());
        }
    }

    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        let _ = stream.flush().await;
        return Ok(());
    }

    // Non-CONNECT or missing Padding header -> close silently (RST with linger 0 on plain TCP).
    let has_padding = headers.get("padding").is_some_and(|v| !v.trim().is_empty());
    if !method.eq_ignore_ascii_case("CONNECT") || !has_padding {
        stream.reject_abrupt();
        return Ok(());
    }

    // Proxy-Authorization Basic check -> silent close on failure.
    let auth_ok = headers
        .get("proxy-authorization")
        .and_then(|v| parse_basic_auth(v))
        .is_some_and(|(u, p)| cfg.verify_user(&u, &p));
    if !auth_ok {
        stream.reject_abrupt();
        return Ok(());
    }

    // Authority priority: -connect-authority > request target > Host header.
    let authority = headers
        .get("-connect-authority")
        .filter(|x| !x.is_empty())
        .map(|s| s.as_str())
        .or_else(|| (!target.is_empty()).then_some(target))
        .or_else(|| {
            headers
                .get("host")
                .filter(|x| !x.is_empty())
                .map(|s| s.as_str())
        })
        .unwrap_or("");
    if authority.is_empty() {
        stream.reject_abrupt();
        return Ok(());
    }
    let authority = authority.to_string();

    let resp = format!(
        "HTTP/1.1 200 Connection Established\r\nPadding: {}\r\n\r\n",
        generate_padding_header()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    let app_stream: BoxStream = Box::pin(PaddingStream::new(PrefixedStream::new(leftover, stream)));
    route_naive_stream(router, &cfg.tag, &authority, app_stream).await
}

async fn handle_h2_conn<S>(io: S, cfg: Arc<NaiveInboundConfig>, router: Arc<Router>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(1 << 20)
        .initial_connection_window_size(2 << 20)
        .max_concurrent_streams(1024)
        .max_send_buffer_size(MAX_SEND_BUFFER)
        .max_header_list_size(64 * 1024);

    let mut conn = tokio::time::timeout(HEAD_READ_TIMEOUT, builder.handshake(io))
        .await
        .map_err(|_| anyhow!("h2 server handshake timeout"))??;

    loop {
        let res = match tokio::time::timeout(Duration::from_secs(120), conn.accept()).await {
            Ok(Some(res)) => res,
            _ => break, // idle H2 connection reaped (quota permit released)
        };
        let (req, mut respond) = match res {
            Ok(pair) => pair,
            Err(e) => {
                tracing::debug!("naive h2 accept error: {e}");
                break;
            }
        };
        let cfg = cfg.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let method = req.method().clone();
            if method == Method::GET || method == Method::HEAD {
                if let Ok(resp) = Response::builder().status(StatusCode::NOT_FOUND).body(()) {
                    let _ = respond.send_response(resp, true);
                }
                return;
            }
            let has_padding = req
                .headers()
                .get("padding")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| !v.trim().is_empty());
            if method != Method::CONNECT || !has_padding {
                if let Ok(resp) = Response::builder().status(StatusCode::BAD_REQUEST).body(()) {
                    let _ = respond.send_response(resp, true);
                }
                return;
            }
            let auth_ok = req
                .headers()
                .get("proxy-authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(parse_basic_auth)
                .is_some_and(|(u, p)| cfg.verify_user(&u, &p));
            if !auth_ok {
                if let Ok(resp) = Response::builder()
                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                    .body(())
                {
                    let _ = respond.send_response(resp, true);
                }
                return;
            }

            let authority = req
                .headers()
                .get("-connect-authority")
                .and_then(|v| v.to_str().ok())
                .filter(|x| !x.is_empty())
                .map(|s| s.to_string())
                .or_else(|| {
                    req.uri()
                        .authority()
                        .map(|a| a.as_str().to_string())
                        .filter(|x| !x.is_empty())
                })
                .or_else(|| {
                    req.headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .filter(|x| !x.is_empty())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();

            if authority.is_empty() {
                if let Ok(resp) = Response::builder().status(StatusCode::BAD_REQUEST).body(()) {
                    let _ = respond.send_response(resp, true);
                }
                return;
            }

            let resp = match Response::builder()
                .status(StatusCode::OK)
                .header("padding", generate_padding_header())
                .body(())
            {
                Ok(r) => r,
                Err(_) => return,
            };
            let send = match respond.send_response(resp, false) {
                Ok(s) => s,
                Err(_) => return,
            };
            let recv = req.into_body();
            let app_stream: BoxStream = Box::pin(PaddingStream::new(H2Stream::new(recv, send)));
            if let Err(e) = route_naive_stream(router, &cfg.tag, &authority, app_stream).await {
                tracing::debug!("naive h2 stream error: {e}");
            }
        });
    }
    Ok(())
}

async fn serve_h3_loop(
    endpoint: quinn::Endpoint,
    cfg: Arc<NaiveInboundConfig>,
    router: Arc<Router>,
) -> Result<()> {
    while let Some(incoming) = endpoint.accept().await {
        let Some(quic_permit) = crate::relay::try_acquire_quic_connection() else {
            incoming.refuse();
            continue;
        };
        let cfg = cfg.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let connecting = match incoming.accept() {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("naive h3 incoming accept from {remote} failed: {e}");
                    return;
                }
            };
            tracing::debug!("naive h3 incoming from {remote}");
            let conn = match connecting.into_0rtt() {
                Ok((conn, _zero_rtt)) => conn,
                Err(connecting) => {
                    match tokio::time::timeout(HEAD_READ_TIMEOUT, connecting).await {
                        Ok(Ok(c)) => c,
                        other => {
                            tracing::debug!("naive h3 handshake from {remote} failed: {other:?}");
                            return;
                        }
                    }
                }
            };
            handle_h3_conn(conn, cfg, router).await;
            drop(quic_permit);
        });
    }
    Ok(())
}

async fn handle_h3_conn(
    conn: quinn::Connection,
    cfg: Arc<NaiveInboundConfig>,
    router: Arc<Router>,
) {
    handle_h3_conn_with_settings_timeout(conn, cfg, router, H3_PEER_SETTINGS_TIMEOUT).await
}

async fn handle_h3_conn_with_settings_timeout(
    conn: quinn::Connection,
    cfg: Arc<NaiveInboundConfig>,
    router: Arc<Router>,
    settings_timeout: Duration,
) {
    // Keep server HTTP/3 control + QPACK uni streams open for the connection
    // lifetime. Partial establishment is fatal, not a degraded connection.
    let _critical = match open_h3_critical_streams(&conn).await {
        Ok(streams) => streams,
        Err(e) => {
            h3_close_conn(&conn, H3_INTERNAL_ERROR, &e.to_string());
            return;
        }
    };
    let (_uni_drainer, peer_state) = spawn_h3_uni_drainer(conn.clone());
    // The peer must open its control stream and send SETTINGS promptly
    // (RFC 9114 §6.2.1). Request tasks below wait on the same gate
    // before reading or dispatching anything, so a request stream that
    // races ahead of SETTINGS is held, never served; this watchdog is
    // the backstop that closes a connection whose peer never sends
    // SETTINGS even if it also never opens a request stream.
    {
        let conn = conn.clone();
        let peer_state = peer_state.clone();
        tokio::spawn(async move {
            if peer_state.wait_settings(settings_timeout).await.is_err()
                && conn.close_reason().is_none()
            {
                h3_close_conn(
                    &conn,
                    H3_MISSING_SETTINGS,
                    "peer control stream SETTINGS not received",
                );
            }
        });
    }
    let pre_auth_sem = Arc::new(tokio::sync::Semaphore::new(H3_MAX_PRE_AUTH_STREAMS));

    loop {
        let pre_auth_permit = tokio::select! {
            _ = conn.closed() => break,
            res = pre_auth_sem.clone().acquire_owned() => match res {
                Ok(p) => p,
                Err(_) => break,
            },
        };
        let (mut send, mut recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let cfg = cfg.clone();
        let router = router.clone();
        let conn_for_stream = conn.clone();
        let peer_state = peer_state.clone();
        tokio::spawn(async move {
            let pre_auth_permit = pre_auth_permit;
            // Peer SETTINGS gate (RFC 9114 §6.2.1, same gate as
            // h3conn's PeerSettingsGate): do not read HEADERS, check
            // auth, or dispatch to the router until the peer's control
            // stream SETTINGS has been received and validated. A peer
            // that withholds SETTINGS gets its request held, then the
            // connection closed with H3_MISSING_SETTINGS on timeout —
            // it must not race ahead into route_naive_stream. The
            // connection watchdog above normally fires first (its
            // deadline starts at connection start); this wait is the
            // per-request enforcement and also wakes on conn close.
            enum Gate {
                Ready,
                TimedOut,
                ConnClosed,
            }
            let gate = tokio::select! {
                res = peer_state.wait_settings(settings_timeout) => {
                    if res.is_ok() { Gate::Ready } else { Gate::TimedOut }
                }
                _ = conn_for_stream.closed() => Gate::ConnClosed,
            };
            match gate {
                Gate::Ready => {}
                Gate::ConnClosed => return,
                Gate::TimedOut => {
                    if conn_for_stream.close_reason().is_none() {
                        h3_close_conn(
                            &conn_for_stream,
                            H3_MISSING_SETTINGS,
                            "peer control stream SETTINGS not received before request dispatch",
                        );
                    }
                    let _ = send.reset(H3_MISSING_SETTINGS.into());
                    let _ = recv.stop(H3_MISSING_SETTINGS.into());
                    return;
                }
            }
            let headers =
                match tokio::time::timeout(HEAD_READ_TIMEOUT, h3_read_headers(&mut recv)).await {
                    Ok(Ok(h)) => h,
                    Ok(Err(e)) => {
                        tracing::debug!("naive h3 read headers failed: {e}");
                        let code = h3_stream_error_code(&e);
                        let _ = send.reset(code.into());
                        let _ = recv.stop(code.into());
                        // Frame-placement and QPACK decompression failures
                        // are connection errors (RFC 9114 §7.2, RFC 9204
                        // §6), not per-stream rejections.
                        if matches!(code, H3_FRAME_UNEXPECTED | QPACK_DECOMPRESSION_FAILED) {
                            h3_close_conn(&conn_for_stream, code, &e.to_string());
                        }
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("naive h3 read headers timeout");
                        let _ = send.reset(H3_REQUEST_CANCELLED.into());
                        let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                        return;
                    }
                };
            tracing::debug!("naive h3 headers: {headers:?}");
            let method = header_get(&headers, ":method").unwrap_or("");
            // Naive CONNECT is authority-form (:method + :authority).
            // :scheme/:path/:protocol belong to origin/extended CONNECT
            // forms this inbound does not implement; reject as malformed
            // instead of silently ignoring them.
            if method.eq_ignore_ascii_case("CONNECT")
                && headers
                    .iter()
                    .any(|(n, _)| matches!(n.as_str(), ":scheme" | ":path" | ":protocol"))
            {
                let _ = send.reset(H3_MESSAGE_ERROR.into());
                let _ = recv.stop(H3_MESSAGE_ERROR.into());
                return;
            }
            if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
                let frame = h3_frame(0x01, &qpack_encode(&[(":status".into(), "404".into())]));
                let _ = tokio::time::timeout(HEAD_READ_TIMEOUT, send.write_all(&frame)).await;
                let _ = send.finish();
                let _ = recv.stop(H3_NO_ERROR.into());
                return;
            }
            let has_padding = header_get(&headers, "padding").is_some_and(|v| !v.trim().is_empty());
            if !method.eq_ignore_ascii_case("CONNECT") || !has_padding {
                let frame = h3_frame(0x01, &qpack_encode(&[(":status".into(), "400".into())]));
                let _ = tokio::time::timeout(HEAD_READ_TIMEOUT, send.write_all(&frame)).await;
                let _ = send.finish();
                let _ = recv.stop(H3_NO_ERROR.into());
                return;
            }
            let auth_ok = header_get(&headers, "proxy-authorization")
                .and_then(parse_basic_auth)
                .is_some_and(|(u, p)| cfg.verify_user(&u, &p));
            if !auth_ok {
                let frame = h3_frame(0x01, &qpack_encode(&[(":status".into(), "407".into())]));
                let _ = tokio::time::timeout(HEAD_READ_TIMEOUT, send.write_all(&frame)).await;
                let _ = send.finish();
                let _ = recv.stop(H3_NO_ERROR.into());
                return;
            }
            let authority = header_get(&headers, "-connect-authority")
                .filter(|x| !x.is_empty())
                .or_else(|| header_get(&headers, ":authority").filter(|x| !x.is_empty()))
                .or_else(|| header_get(&headers, "host").filter(|x| !x.is_empty()))
                .unwrap_or("");
            if authority.is_empty() {
                let frame = h3_frame(0x01, &qpack_encode(&[(":status".into(), "400".into())]));
                let _ = tokio::time::timeout(HEAD_READ_TIMEOUT, send.write_all(&frame)).await;
                let _ = send.finish();
                let _ = recv.stop(H3_NO_ERROR.into());
                return;
            }
            let authority = authority.to_string();
            drop(pre_auth_permit);

            let resp_headers = vec![
                (":status".into(), "200".into()),
                ("padding".into(), generate_padding_header()),
            ];
            let frame = h3_frame(0x01, &qpack_encode(&resp_headers));
            if !matches!(
                tokio::time::timeout(HEAD_READ_TIMEOUT, send.write_all(&frame)).await,
                Ok(Ok(()))
            ) {
                let _ = send.reset(H3_REQUEST_CANCELLED.into());
                let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                return;
            }

            let app_stream: BoxStream = Box::pin(PaddingStream::new(H3DataStream::new(
                send,
                recv,
                None,
                Some(conn_for_stream),
            )));
            if let Err(e) = route_naive_stream(router, &cfg.tag, &authority, app_stream).await {
                tracing::debug!("naive h3 stream error: {e}");
            }
        });
    }
    drop(_uni_drainer);
    drop(_critical);
}

// ============================================================================
// Outbound Configuration, Validation, H2 & H3 Connection Pools
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UotConfig {
    enabled: bool,
    version: u8, // 1 or 2
}

struct H2ClientConn {
    send_request: h2::client::SendRequest<Bytes>,
    created_at: Instant,
    alive: Arc<AtomicBool>,
}

struct H3ClientConn {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    _h3_streams: Vec<quinn::SendStream>,
    _uni_drainer: crate::transport::AbortOnDrop,
    peer_state: Arc<H3PeerState>,
    created_at: Instant,
}

impl Drop for H3ClientConn {
    fn drop(&mut self) {
        self.conn.close(H3_NO_ERROR.into(), b"");
    }
}

enum NaivePool {
    H2(Vec<Mutex<Option<Arc<H2ClientConn>>>>),
    H3(Vec<Mutex<Option<Arc<H3ClientConn>>>>),
}

pub struct NaiveOutbound {
    tag: String,
    server: Addr,
    sni: String,
    username: String,
    password: String,
    extra_headers: Vec<(String, String)>,
    tls_h2_cfg: Value,
    trusted_ca_pem: Option<String>,
    stream_receive_window: Option<u64>,
    connection_receive_window: Option<u64>,
    rotation_interval: Duration,
    uot: UotConfig,
    quic_cc: CongestionControl,
    detour: Option<OutboundRef>,
    pool: NaivePool,
    rr: AtomicUsize,
}

fn check_unsupported_tls_bool(tls: &Value, field: &str, err_label: &str) -> Result<()> {
    match tls.get(field) {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(()),
        Some(Value::Bool(true)) => bail!("{err_label} is not supported on naive outbound"),
        Some(other) => bail!("naive outbound: tls.{field} must be a boolean, got {other}"),
    }
}

fn check_unsupported_tls_present(tls: &Value, field: &str, err_label: &str) -> Result<()> {
    if let Some(val) = tls.get(field) {
        if !val.is_null() {
            bail!("{err_label} is not supported on naive outbound");
        }
    }
    Ok(())
}

fn validate_outbound_tls(v: &Value) -> Result<(String, Option<String>, Option<Value>)> {
    let tls = v.get("tls").ok_or_else(|| anyhow!("tls is required"))?;
    if tls.is_null() {
        bail!("tls is required");
    }
    let Some(obj) = tls.as_object() else {
        bail!("naive outbound: tls must be an object, got {tls}");
    };
    match obj.get("enabled") {
        Some(Value::Bool(true)) => {}
        None | Some(Value::Null) | Some(Value::Bool(false)) => bail!("tls is required"),
        Some(other) => bail!("naive outbound: tls.enabled must be a boolean, got {other}"),
    }

    // Boolean unsupported flags: explicit `false` is a no-op (matches upstream
    // `insecure: false`), `true` is unsupported, non-bool is a config error.
    check_unsupported_tls_bool(tls, "disable_sni", "disable_sni")?;
    check_unsupported_tls_bool(tls, "insecure", "insecure")?;
    check_unsupported_tls_bool(tls, "kernel_tx", "kernel TLS")?;
    check_unsupported_tls_bool(tls, "kernel_rx", "kernel TLS")?;
    check_unsupported_tls_bool(tls, "record_fragment", "record_fragment")?;
    match tls.get("fragment") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => {}
        Some(_) => bail!("fragment is not supported on naive outbound"),
    }

    // Any present non-null value (including empty containers `[]`, `{}`, `""`) is rejected.
    check_unsupported_tls_present(tls, "alpn", "alpn")?;
    check_unsupported_tls_present(tls, "min_version", "min_version")?;
    check_unsupported_tls_present(tls, "max_version", "max_version")?;
    check_unsupported_tls_present(tls, "cipher_suites", "cipher_suites")?;
    check_unsupported_tls_present(tls, "curve_preferences", "curve_preferences")?;
    check_unsupported_tls_present(
        tls,
        "certificate_public_key_sha256",
        "certificate_public_key_sha256",
    )?;
    check_unsupported_tls_present(tls, "client_certificate", "client_certificate")?;
    check_unsupported_tls_present(tls, "client_certificate_path", "client_certificate")?;
    check_unsupported_tls_present(tls, "client_key", "client_key")?;
    check_unsupported_tls_present(tls, "client_key_path", "client_key")?;
    check_unsupported_tls_present(tls, "fragment_fallback_delay", "fragment_fallback_delay")?;
    check_unsupported_tls_present(tls, "spoof", "spoof")?;
    check_unsupported_tls_present(tls, "spoof_method", "spoof")?;
    check_unsupported_tls_present(tls, "spoof_ttl", "spoof")?;

    // Object sub-configs: non-object is a type error; any present object (even `{}`) is unsupported.
    if let Some(u) = tls.get("utls") {
        if !u.is_null() {
            if !u.is_object() {
                bail!("naive outbound: tls.utls must be an object, got {u}");
            }
            bail!("uTLS is not supported on naive outbound");
        }
    }
    if let Some(r) = tls.get("reality") {
        if !r.is_null() {
            if !r.is_object() {
                bail!("naive outbound: tls.reality must be an object, got {r}");
            }
            bail!("reality is not supported on naive outbound");
        }
    }
    let ech_raw = if crate::ech::validate_and_parse_ech(tls, "naive outbound tls", false)?.is_some()
    {
        tls.get("ech").cloned()
    } else {
        None
    };

    let server_name = match tls.get("server_name") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(x)) => x.clone(),
        Some(other) => bail!("naive outbound: tls.server_name must be a string, got {other}"),
    };
    crate::core::check_server_name(&server_name, "naive outbound tls.server_name")?;
    let trusted_ca_pem = pem_from_tls_cfg(tls, "certificate", "certificate_path")?;
    if let Some(pem) = &trusted_ca_pem {
        let _ = crate::tls_util::root_cert_store_with_pem(Some(pem))
            .map_err(|e| anyhow!("naive outbound tls: {e}"))?;
    }
    Ok((server_name, trusted_ca_pem, ech_raw))
}

fn parse_extra_headers(v: &Value) -> Result<Vec<(String, String)>> {
    let Some(eh) = v.get("extra_headers") else {
        return Ok(Vec::new());
    };
    if eh.is_null() {
        return Ok(Vec::new());
    }
    let obj = eh
        .as_object()
        .ok_or_else(|| anyhow!("extra_headers must be an object"))?;
    let mut out = Vec::with_capacity(obj.len());
    for (k, val) in obj {
        let lower_k = k.to_ascii_lowercase();
        // Validate eagerly as valid HTTP/2 header name.
        HeaderName::from_bytes(lower_k.as_bytes())
            .map_err(|_| anyhow!("invalid extra_headers name: '{k}'"))?;
        match val {
            Value::String(s_val) => {
                HeaderValue::from_str(s_val)
                    .map_err(|_| anyhow!("invalid extra_headers value for '{k}'"))?;
                out.push((lower_k, s_val.clone()));
            }
            Value::Array(arr) => {
                for item in arr {
                    let s_val = item.as_str().ok_or_else(|| {
                        anyhow!("extra_headers['{k}'] array elements must be strings")
                    })?;
                    HeaderValue::from_str(s_val)
                        .map_err(|_| anyhow!("invalid extra_headers value for '{k}'"))?;
                    out.push((lower_k.clone(), s_val.to_string()));
                }
            }
            _ => bail!("extra_headers['{k}'] must be string or string array"),
        }
    }
    Ok(out)
}

fn parse_uot_config(v: &Value) -> Result<UotConfig> {
    let Some(uot) = v.get("udp_over_tcp") else {
        return Ok(UotConfig {
            enabled: false,
            version: 2,
        });
    };
    match uot {
        Value::Null => Ok(UotConfig {
            enabled: false,
            version: 2,
        }),
        Value::Bool(enabled) => Ok(UotConfig {
            enabled: *enabled,
            version: 2,
        }),
        Value::Object(obj) => {
            for k in obj.keys() {
                if k != "enabled" && k != "version" {
                    bail!("naive outbound udp_over_tcp: unknown field '{k}'");
                }
            }
            let enabled = match obj.get("enabled") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(other) => {
                    bail!("invalid udp_over_tcp.enabled: expected boolean, got {other}")
                }
            };
            let version = match obj.get("version") {
                None | Some(Value::Null) => 2,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| anyhow!("invalid udp_over_tcp.version: {v}"))?;
                    match n {
                        // Upstream sing-box UDPOverTCPOptions.Version is uint8, where
                        // Go zero-value 0 means unset and defaults to protocol v2.
                        0 | 2 => 2,
                        1 => 1,
                        other => bail!("unknown udp_over_tcp version: {other}"),
                    }
                }
            };
            Ok(UotConfig { enabled, version })
        }
        other => bail!("invalid udp_over_tcp: {other}"),
    }
}

fn parse_quic_cc(v: &Value, default: CongestionControl) -> Result<CongestionControl> {
    match v.get("quic_congestion_control") {
        None | Some(Value::Null) => Ok(default),
        Some(Value::String(cc)) => match cc.as_str() {
            "" => Ok(default),
            "cubic" => Ok(CongestionControl::Cubic),
            "bbr" => Ok(CongestionControl::Bbr),
            "reno" => Ok(CongestionControl::Reno),
            "bbr2" => bail!(
                "quic_congestion_control bbr2 unsupported in this kernel (quinn has no BBRv2); use bbr/cubic/reno"
            ),
            other => bail!("unknown quic congestion control: {other}"),
        },
        Some(other) => bail!("unknown quic congestion control: {other}"),
    }
}

/// Value-domain semantics of the naive outbound fields whose JSON
/// type alone does not determine validity (pool-size cap, byte-size
/// window format/overflow, rotation-interval duration format,
/// congestion-control enum). Shared by `build_outbound` and
/// `validate::validate_config` so the two paths cannot drift
/// (VALIDATE-NAIVE-SEMANTICS-01).
struct NaiveOutboundSemantics {
    pool_size: usize,
    quic: bool,
    quic_cc: CongestionControl,
    stream_receive_window: Option<u64>,
    connection_receive_window: Option<u64>,
    rotation_interval: Duration,
}

fn parse_outbound_semantics(v: &Value) -> Result<NaiveOutboundSemantics> {
    // Non-negative integer pool size (0 -> 1), capped at the kernel
    // pool limit.
    let concurrency = match v.get("insecure_concurrency") {
        None | Some(Value::Null) => 0i64,
        Some(val) => {
            let n = val
                .as_i64()
                .ok_or_else(|| anyhow!("invalid insecure_concurrency: expected integer"))?;
            if n < 0 {
                bail!("invalid insecure_concurrency: must be >= 0");
            }
            if n > 4096 {
                bail!("invalid insecure_concurrency: {n} exceeds kernel pool limit 4096");
            }
            n
        }
    };
    let pool_size = (concurrency as usize).max(1);

    let quic = match v.get("quic") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("naive outbound: quic must be boolean"),
    };

    let quic_cc = parse_quic_cc(v, CongestionControl::Cubic)?;

    // quic_congestion_control / quic_session_receive_window are parsed and
    // validated even when quic=false (upstream accepts them); they take
    // effect only on the QUIC path, matching sing-box field semantics.
    let stream_receive_window = parse_memory_bytes(v, "stream_receive_window")?;
    let mut connection_receive_window = parse_memory_bytes(v, "connection_receive_window")?;
    let legacy_quic_window = parse_memory_bytes(v, "quic_session_receive_window")?;
    if quic && connection_receive_window.is_none() {
        connection_receive_window = legacy_quic_window;
    }
    let max_window: u64 = if quic {
        quinn::VarInt::MAX.into_inner()
    } else {
        H2_MAX_WINDOW as u64
    };
    if let Some(w) = stream_receive_window {
        if w > max_window {
            bail!("stream_receive_window overflow: {w} exceeds max {max_window}");
        }
    }
    if let Some(w) = connection_receive_window {
        if w > max_window {
            bail!("connection_receive_window overflow: {w} exceeds max {max_window}");
        }
    }
    if let Some(w) = legacy_quic_window {
        if w > quinn::VarInt::MAX.into_inner() {
            bail!(
                "quic_session_receive_window overflow: {w} exceeds max {}",
                quinn::VarInt::MAX.into_inner()
            );
        }
    }

    let rotation_interval = match v.get("connection_rotation_interval") {
        None | Some(Value::Null) => DEFAULT_ROTATION_INTERVAL,
        Some(Value::String(s_val)) if s_val.trim().is_empty() => DEFAULT_ROTATION_INTERVAL,
        Some(Value::String(s_val)) => {
            let d = parse_duration_str(s_val)?;
            if d.is_zero() {
                DEFAULT_ROTATION_INTERVAL
            } else {
                d
            }
        }
        Some(other) => bail!("invalid connection_rotation_interval: {other}"),
    };

    Ok(NaiveOutboundSemantics {
        pool_size,
        quic,
        quic_cc,
        stream_receive_window,
        connection_receive_window,
        rotation_interval,
    })
}

struct ParsedNaiveOutbound {
    tag: String,
    server: Addr,
    sni: String,
    trusted_ca_pem: Option<String>,
    ech_raw: Option<Value>,
    username: String,
    password: String,
    extra_headers: Vec<(String, String)>,
    semantics: NaiveOutboundSemantics,
    uot: UotConfig,
    detour_tag: Option<String>,
}

fn parse_outbound_cfg(v: &Value) -> Result<ParsedNaiveOutbound> {
    let tag = s_strict(v, "tag", "naive outbound")?
        .unwrap_or("")
        .to_string();

    let server_port_u64 = match v.get("server_port") {
        None | Some(Value::Null) => bail!("naive outbound: missing server_port"),
        Some(val) => val
            .as_u64()
            .ok_or_else(|| anyhow!("naive outbound: invalid server_port: {val}"))?,
    };
    let server_port = u16::try_from(server_port_u64)
        .map_err(|_| anyhow!("naive outbound: invalid server_port: {server_port_u64}"))?;
    if server_port == 0 {
        bail!("naive outbound: server_port must be > 0");
    }
    let server = server_addr(v)?;
    if server.host().is_empty() {
        bail!("naive outbound: server must not be empty");
    }
    let (tls_sni, trusted_ca_pem, ech_raw) = validate_outbound_tls(v)?;
    let sni = if !tls_sni.is_empty() {
        tls_sni
    } else {
        server.host()
    };

    let username = match v.get("username") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(x)) => x.clone(),
        Some(_) => bail!("naive outbound: username must be a string"),
    };
    let password = match v.get("password") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(x)) => x.clone(),
        Some(_) => bail!("naive outbound: password must be a string"),
    };

    let extra_headers = parse_extra_headers(v)?;
    let semantics = parse_outbound_semantics(v)?;
    let uot = parse_uot_config(v)?;

    if let Some(mux) = v.get("multiplex") {
        match mux {
            Value::Null => {}
            Value::Object(obj) => match obj.get("enabled") {
                None | Some(Value::Null) | Some(Value::Bool(false)) => {}
                Some(Value::Bool(true)) => {
                    bail!("multiplex is not supported on naive outbound");
                }
                Some(other) => {
                    bail!("naive outbound: multiplex.enabled must be a boolean, got {other}");
                }
            },
            other => bail!("naive outbound: multiplex must be an object, got {other}"),
        }
    }

    let detour_tag = match v.get("detour") {
        None | Some(Value::Null) => None,
        Some(Value::String(d_tag)) if d_tag.is_empty() => None,
        Some(Value::String(d_tag)) => {
            if semantics.quic {
                bail!(
                    "naive outbound with quic=true does not support detour (QUIC over detour UDP is not implemented)"
                );
            }
            Some(d_tag.clone())
        }
        Some(other) => bail!("naive outbound: detour must be a string, got {other}"),
    };

    Ok(ParsedNaiveOutbound {
        tag,
        server,
        sni,
        trusted_ca_pem,
        ech_raw,
        username,
        password,
        extra_headers,
        semantics,
        uot,
        detour_tag,
    })
}

/// `validate_config` entry point (outbound): shares `parse_outbound_cfg`
/// directly with `build_outbound` so required `server`/`server_port`,
/// `tls` rules, `quic+detour`, receive windows, `extra_headers`,
/// `udp_over_tcp`, and `multiplex` cannot drift.
pub(crate) fn validate_outbound_semantics(v: &Value) -> Result<()> {
    parse_outbound_cfg(v).map(|_| ())
}

/// `validate_config` entry point (inbound): shares `parse_inbound_config`
/// directly with `validate_inbound` and `serve_inbound` so required
/// `listen_port`/`users`, QUIC-requires-TLS, TLS cert/key PEM pair,
/// `network`, and `quic_congestion_control` cannot drift.
pub(crate) fn validate_inbound_semantics(v: &Value) -> Result<()> {
    parse_inbound_config(v).map(|_| ())
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if kind_of(v) != "naive" {
        return Ok(None);
    }
    let ParsedNaiveOutbound {
        tag,
        server,
        sni,
        trusted_ca_pem,
        ech_raw,
        username,
        password,
        extra_headers,
        semantics:
            NaiveOutboundSemantics {
                pool_size,
                quic,
                quic_cc,
                stream_receive_window,
                connection_receive_window,
                rotation_interval,
            },
        uot,
        detour_tag,
    } = parse_outbound_cfg(v)?;
    crate::validate::validate_outbound_schema_for_kind("naive", v, "naive outbound")?;

    let detour = match detour_tag.as_deref() {
        Some(d_tag) => Some(reg.get(d_tag)?),
        None => None,
    };

    // Build H2 TLS config JSON for `tls_util::tls_client` (forces ALPN `h2`);
    // also carries validated `ech` for both H2 and H3 client builders.
    let mut tls_h2_obj = serde_json::Map::new();
    tls_h2_obj.insert("enabled".into(), Value::Bool(true));
    tls_h2_obj.insert("server_name".into(), Value::String(sni.clone()));
    tls_h2_obj.insert(
        "alpn".into(),
        Value::Array(vec![Value::String("h2".into())]),
    );
    if let Some(ca) = &trusted_ca_pem {
        tls_h2_obj.insert("certificate".into(), Value::String(ca.clone()));
    }
    if let Some(ech) = ech_raw {
        tls_h2_obj.insert("ech".into(), ech);
    }
    let tls_h2_cfg = Value::Object(tls_h2_obj);

    let pool = if quic {
        NaivePool::H3((0..pool_size).map(|_| Mutex::new(None)).collect())
    } else {
        NaivePool::H2((0..pool_size).map(|_| Mutex::new(None)).collect())
    };

    Ok(Some(Arc::new(NaiveOutbound {
        tag,
        server,
        sni,
        username,
        password,
        extra_headers,
        tls_h2_cfg,
        trusted_ca_pem,
        stream_receive_window,
        connection_receive_window,
        rotation_interval,
        uot,
        quic_cc,
        detour,
        pool,
        rr: AtomicUsize::new(0),
    })))
}

impl NaiveOutbound {
    fn auth_header_value(&self) -> Option<String> {
        if self.username.is_empty() && self.password.is_empty() {
            None
        } else {
            let cred = B64.encode(format!("{}:{}", self.username, self.password));
            Some(format!("Basic {cred}"))
        }
    }

    async fn connect_h2_conn(&self) -> Result<Arc<H2ClientConn>> {
        let raw: BoxStream = if let Some(detour) = &self.detour {
            tokio::time::timeout(DIAL_TIMEOUT, detour.dial_tcp(&self.server))
                .await
                .map_err(|_| anyhow!("naive h2 detour dial timeout"))??
        } else {
            let addr = self.server.resolve().await?;
            Box::pin(connect_tcp(addr).await?)
        };

        let tls_stream =
            tokio::time::timeout(DIAL_TIMEOUT, tls_client(raw, &self.tls_h2_cfg, &self.sni))
                .await
                .map_err(|_| anyhow!("naive h2 tls handshake timeout"))??;

        let mut builder = h2::client::Builder::new();
        builder.enable_push(false);
        builder.max_send_buffer_size(MAX_SEND_BUFFER);
        // Clamp user-specified H2 windows to valid RFC 7540 range [65535, 2^31-1].
        // When omitted, keep h2's conservative defaults instead of Cronet's 128MB/6MB/15MB.
        let mut applied_stream_win: Option<u32> = None;
        if let Some(w) = self.stream_receive_window {
            let clamped = (w.min(H2_MAX_WINDOW as u64) as u32).max(H2_MIN_WINDOW);
            builder.initial_window_size(clamped);
            applied_stream_win = Some(clamped);
        }
        if let Some(w) = self.connection_receive_window {
            let mut clamped = (w.min(H2_MAX_WINDOW as u64) as u32).max(H2_MIN_WINDOW);
            if let Some(sw) = applied_stream_win {
                clamped = clamped.max(sw);
            }
            builder.initial_connection_window_size(clamped);
        } else if let Some(sw) = applied_stream_win {
            builder.initial_connection_window_size(sw);
        }

        let (send_request, h2_conn) =
            tokio::time::timeout(DIAL_TIMEOUT, builder.handshake(tls_stream))
                .await
                .map_err(|_| anyhow!("naive h2 handshake timeout"))??;

        let alive = Arc::new(AtomicBool::new(true));
        let alive_task = alive.clone();
        tokio::spawn(async move {
            if let Err(e) = h2_conn.await {
                tracing::debug!("naive h2 client connection ended: {e}");
            }
            alive_task.store(false, Ordering::Release);
        });

        Ok(Arc::new(H2ClientConn {
            send_request,
            created_at: Instant::now(),
            alive,
        }))
    }

    async fn get_h2_conn(
        &self,
        slots: &[Mutex<Option<Arc<H2ClientConn>>>],
        slot_idx: usize,
    ) -> Result<(Arc<H2ClientConn>, bool)> {
        let mut guard = slots[slot_idx].lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.alive.load(Ordering::Acquire)
                && existing.created_at.elapsed() < self.rotation_interval
            {
                return Ok((existing.clone(), true));
            }
        }
        let fresh = self.connect_h2_conn().await?;
        *guard = Some(fresh.clone());
        Ok((fresh, false))
    }

    async fn evict_h2_conn(
        slots: &[Mutex<Option<Arc<H2ClientConn>>>],
        slot_idx: usize,
        conn: &Arc<H2ClientConn>,
    ) {
        conn.alive.store(false, Ordering::Release);
        let mut guard = slots[slot_idx].lock().await;
        if guard.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            *guard = None;
        }
    }

    fn is_h2_conn_dead(conn: &H2ClientConn, err: &h2::Error) -> bool {
        !conn.alive.load(Ordering::Acquire) || !err.is_reset()
    }

    async fn dial_h2_stream(&self, dest: &Addr) -> Result<BoxStream> {
        let NaivePool::H2(slots) = &self.pool else {
            unreachable!();
        };
        let slot_idx = self.rr.fetch_add(1, Ordering::Relaxed) % slots.len();

        let authority = dest.to_string();
        let mut uri_parts = http::uri::Parts::default();
        uri_parts.authority = Some(
            http::uri::Authority::from_str(&authority)
                .map_err(|e| anyhow!("invalid CONNECT authority '{authority}': {e}"))?,
        );
        let uri = http::Uri::from_parts(uri_parts)?;

        let mut retried = false;
        loop {
            let (conn, reused) = self.get_h2_conn(slots, slot_idx).await?;
            let sr = conn.send_request.clone();
            let mut ready_sr = match tokio::time::timeout(DIAL_TIMEOUT, sr.ready()).await {
                Ok(Ok(ready)) => ready,
                Ok(Err(e)) => {
                    Self::evict_h2_conn(slots, slot_idx, &conn).await;
                    if reused && !retried {
                        retried = true;
                        continue;
                    }
                    bail!("naive h2 send_request not ready: {e}");
                }
                Err(_) => {
                    Self::evict_h2_conn(slots, slot_idx, &conn).await;
                    bail!("naive h2 send_request ready timeout");
                }
            };

            let mut req_builder = Request::builder()
                .method(Method::CONNECT)
                .uri(uri.clone())
                .header("padding", generate_padding_header());
            if let Some(auth) = self.auth_header_value() {
                req_builder = req_builder.header("proxy-authorization", auth);
            }
            for (k, v) in &self.extra_headers {
                req_builder = req_builder.header(k.as_str(), v.as_str());
            }
            let req = req_builder.body(())?;

            let (resp_fut, send_stream) = match ready_sr.send_request(req, false) {
                Ok(pair) => pair,
                Err(e) => {
                    if Self::is_h2_conn_dead(&conn, &e) {
                        Self::evict_h2_conn(slots, slot_idx, &conn).await;
                        if reused && !retried {
                            retried = true;
                            continue;
                        }
                    }
                    bail!("naive h2 send CONNECT: {e}");
                }
            };

            let resp = match tokio::time::timeout(DIAL_TIMEOUT, resp_fut).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => {
                    if Self::is_h2_conn_dead(&conn, &e) {
                        Self::evict_h2_conn(slots, slot_idx, &conn).await;
                        if reused && !retried {
                            retried = true;
                            continue;
                        }
                    }
                    bail!("naive h2 CONNECT response error: {e}");
                }
                Err(_) => {
                    if !conn.alive.load(Ordering::Acquire) {
                        Self::evict_h2_conn(slots, slot_idx, &conn).await;
                    }
                    bail!("naive h2 CONNECT response timeout");
                }
            };

            if !resp.status().is_success() {
                // Per-stream HTTP rejection (e.g. 407/403/502): keep healthy pooled conn.
                bail!(
                    "naive h2 CONNECT rejected with status {}",
                    resp.status().as_u16()
                );
            }

            let recv_stream = resp.into_body();
            return Ok(Box::pin(PaddingStream::new(H2Stream::new(
                recv_stream,
                send_stream,
            ))));
        }
    }

    fn build_h3_client_config(&self) -> Result<quinn::ClientConfig> {
        let roots = crate::tls_util::root_cert_store_with_pem(self.trusted_ca_pem.as_deref())
            .map_err(|e| anyhow!("naive h3 {e}"))?;
        let provider = quic_crypto_provider();
        let mut tls = crate::ech::client_builder_with_ech_or_versions(
            provider,
            &self.tls_h2_cfg,
            "naive h3 tls",
            Some(&[&rustls::version::TLS13]),
        )?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.enable_early_data = true;

        let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| anyhow!("naive h3 quic client config: {e}"))?;
        let mut cc = quinn::ClientConfig::new(Arc::new(quic_cfg));

        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(512u32.into());
        transport.max_concurrent_uni_streams(256u32.into());
        if let Some(w) = self.stream_receive_window {
            let vi = quinn::VarInt::from_u64(w.min(quinn::VarInt::MAX.into_inner()))
                .unwrap_or(quinn::VarInt::MAX);
            transport.stream_receive_window(vi);
        } else {
            transport.stream_receive_window((256u32 << 10).into());
        }
        if let Some(w) = self.connection_receive_window {
            let vi = quinn::VarInt::from_u64(w.min(quinn::VarInt::MAX.into_inner()))
                .unwrap_or(quinn::VarInt::MAX);
            transport.receive_window(vi);
        } else {
            transport.receive_window((1u32 << 20).into());
        }
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(60)) {
            transport.max_idle_timeout(Some(idle));
        }
        self.quic_cc.apply_to_transport(&mut transport);
        cc.transport_config(Arc::new(transport));
        Ok(cc)
    }

    async fn connect_h3_conn(&self) -> Result<Arc<H3ClientConn>> {
        let remote = self.server.resolve().await?;
        let bind_addr: SocketAddr = if remote.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let mut endpoint = make_quic_endpoint(bind_addr, None)?;
        endpoint.set_default_client_config(self.build_h3_client_config()?);

        let conn = tokio::time::timeout(DIAL_TIMEOUT, endpoint.connect(remote, &self.sni)?)
            .await
            .map_err(|_| anyhow!("naive h3 handshake timeout"))?
            .map_err(|e| anyhow!("naive h3 handshake: {e}"))?;

        let h3_streams =
            match tokio::time::timeout(DIAL_TIMEOUT, open_h3_critical_streams(&conn)).await {
                Ok(Ok(streams)) => streams,
                Ok(Err(e)) => {
                    conn.close(H3_INTERNAL_ERROR.into(), b"critical streams failed");
                    return Err(e);
                }
                Err(_) => {
                    conn.close(H3_INTERNAL_ERROR.into(), b"critical streams timeout");
                    bail!("naive h3 critical streams timeout");
                }
            };
        let (uni_drainer, peer_state) = spawn_h3_uni_drainer(conn.clone());
        // Do not pool or use a connection whose peer has not completed the
        // HTTP/3 control-stream handshake (SETTINGS first frame).
        if let Err(e) = peer_state.wait_settings(DIAL_TIMEOUT).await {
            conn.close(H3_MISSING_SETTINGS.into(), b"peer SETTINGS not received");
            return Err(e);
        }

        Ok(Arc::new(H3ClientConn {
            conn,
            _endpoint: endpoint,
            _h3_streams: h3_streams,
            _uni_drainer: uni_drainer,
            peer_state,
            created_at: Instant::now(),
        }))
    }

    async fn get_h3_conn(
        &self,
        slots: &[Mutex<Option<Arc<H3ClientConn>>>],
        slot_idx: usize,
    ) -> Result<(Arc<H3ClientConn>, bool)> {
        let mut guard = slots[slot_idx].lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.conn.close_reason().is_none()
                && !existing.peer_state.goaway_seen.load(Ordering::Acquire)
                && existing.created_at.elapsed() < self.rotation_interval
            {
                return Ok((existing.clone(), true));
            }
        }
        let fresh = self.connect_h3_conn().await?;
        *guard = Some(fresh.clone());
        Ok((fresh, false))
    }

    async fn evict_h3_conn(
        slots: &[Mutex<Option<Arc<H3ClientConn>>>],
        slot_idx: usize,
        conn: &Arc<H3ClientConn>,
    ) {
        let mut guard = slots[slot_idx].lock().await;
        if guard.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            *guard = None;
        }
    }

    async fn dial_h3_stream(&self, dest: &Addr) -> Result<BoxStream> {
        let NaivePool::H3(slots) = &self.pool else {
            unreachable!();
        };
        let slot_idx = self.rr.fetch_add(1, Ordering::Relaxed) % slots.len();

        let mut retried = false;
        'dial: loop {
            let (h3_conn, reused) = self.get_h3_conn(slots, slot_idx).await?;
            let (mut send, mut recv) =
                match tokio::time::timeout(DIAL_TIMEOUT, h3_conn.conn.open_bi()).await {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(e)) => {
                        Self::evict_h3_conn(slots, slot_idx, &h3_conn).await;
                        if reused && !retried {
                            retried = true;
                            continue;
                        }
                        bail!("naive h3 open_bi: {e}");
                    }
                    Err(_) => {
                        Self::evict_h3_conn(slots, slot_idx, &h3_conn).await;
                        bail!("naive h3 open_bi timeout");
                    }
                };

            let mut headers = vec![
                (":method".into(), "CONNECT".into()),
                (":authority".into(), dest.to_string()),
                ("padding".into(), generate_padding_header()),
            ];
            if let Some(auth) = self.auth_header_value() {
                headers.push(("proxy-authorization".into(), auth));
            }
            for (k, v) in &self.extra_headers {
                headers.push((k.clone(), v.clone()));
            }

            let frame = h3_frame(0x01, &qpack_encode(&headers));
            match tokio::time::timeout(DIAL_TIMEOUT, send.write_all(&frame)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    let conn_dead = matches!(e, quinn::WriteError::ConnectionLost(_))
                        || h3_conn.conn.close_reason().is_some();
                    if conn_dead {
                        Self::evict_h3_conn(slots, slot_idx, &h3_conn).await;
                        if reused && !retried {
                            retried = true;
                            continue;
                        }
                    }
                    bail!("naive h3 write CONNECT: {e}");
                }
                Err(_) => {
                    if h3_conn.conn.close_reason().is_some() {
                        Self::evict_h3_conn(slots, slot_idx, &h3_conn).await;
                    }
                    bail!("naive h3 write CONNECT timeout");
                }
            }

            // Read the final response HEADERS, skipping a bounded number
            // of 1xx informational responses (e.g. 103 Early Hints).
            let mut informational = 0usize;
            let resp_headers = loop {
                let hdrs =
                    match tokio::time::timeout(DIAL_TIMEOUT, h3_read_headers(&mut recv)).await {
                        Ok(Ok(hdrs)) => hdrs,
                        Ok(Err(e)) => {
                            let code = h3_stream_error_code(&e);
                            let _ = send.reset(code.into());
                            let _ = recv.stop(code.into());
                            if matches!(code, H3_FRAME_UNEXPECTED | QPACK_DECOMPRESSION_FAILED) {
                                h3_close_conn(&h3_conn.conn, code, &e.to_string());
                            }
                            if h3_conn.conn.close_reason().is_some()
                                || matches!(code, H3_FRAME_UNEXPECTED | QPACK_DECOMPRESSION_FAILED)
                            {
                                Self::evict_h3_conn(slots, slot_idx, &h3_conn).await;
                                if reused && !retried {
                                    retried = true;
                                    continue 'dial;
                                }
                            }
                            bail!("naive h3 CONNECT response error: {e}");
                        }
                        Err(_) => {
                            let _ = send.reset(H3_REQUEST_CANCELLED.into());
                            let _ = recv.stop(H3_REQUEST_CANCELLED.into());
                            if h3_conn.conn.close_reason().is_some() {
                                Self::evict_h3_conn(slots, slot_idx, &h3_conn).await;
                            }
                            bail!("naive h3 CONNECT response timeout");
                        }
                    };
                let status_code = header_get(&hdrs, ":status")
                    .unwrap_or("")
                    .parse::<u16>()
                    .unwrap_or(0);
                if (100..200).contains(&status_code) && status_code != 101 {
                    informational += 1;
                    if informational > 8 {
                        let _ = send.reset(H3_MESSAGE_ERROR.into());
                        let _ = recv.stop(H3_MESSAGE_ERROR.into());
                        bail!("naive h3 too many informational responses");
                    }
                    continue;
                }
                break hdrs;
            };

            let status = header_get(&resp_headers, ":status").unwrap_or("");
            let status_code = status.parse::<u16>().unwrap_or(0);
            if !(200..300).contains(&status_code) {
                // Per-stream HTTP rejection (e.g. 407/403/502): keep healthy
                // pooled conn, close this stream cleanly with real codes.
                let _ = send.finish();
                let _ = recv.stop(H3_NO_ERROR.into());
                bail!("naive h3 CONNECT rejected with status {status}");
            }

            let stream_conn = h3_conn.conn.clone();
            return Ok(Box::pin(PaddingStream::new(H3DataStream::new(
                send,
                recv,
                Some(h3_conn),
                Some(stream_conn),
            ))));
        }
    }
}

#[async_trait]
impl Outbound for NaiveOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &str {
        "naive"
    }

    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        match &self.pool {
            NaivePool::H2(_) => self.dial_h2_stream(dest).await,
            NaivePool::H3(_) => self.dial_h3_stream(dest).await,
        }
    }

    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        if !self.uot.enabled {
            bail!("UDP is not supported unless UDP over TCP is enabled");
        }
        if self.uot.version == 1 {
            let magic = Addr::Domain(UOT_V1_MAGIC.to_string(), 0);
            let stream = self.dial_tcp(&magic).await?;
            Ok(Box::new(UotUdpSession::new(stream, false, dest.clone())))
        } else {
            if let Addr::Domain(host, _) = dest {
                if host.len() > 255 {
                    bail!("UoT domain too long: {} bytes (max 255)", host.len());
                }
            }
            let magic = Addr::Domain(UOT_V2_MAGIC.to_string(), 0);
            let mut stream = self.dial_tcp(&magic).await?;
            let mut req = Vec::with_capacity(32);
            req.push(1u8); // isConnect = true
            req.extend_from_slice(&dest.encode_socks());
            stream.write_all(&req).await?;
            stream.flush().await?;
            Ok(Box::new(UotUdpSession::new(stream, true, dest.clone())))
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound_basic;
    use serde_json::json;

    fn direct_router() -> Arc<Router> {
        let mut reg = Registry::default();
        let d = outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), d);
        Arc::new(Router::new(&json!({}), reg).unwrap())
    }

    struct MockUdpEchoSession {
        tx: tokio::sync::mpsc::Sender<(Addr, Vec<u8>)>,
        rx: Mutex<tokio::sync::mpsc::Receiver<(Addr, Vec<u8>)>>,
    }

    #[async_trait]
    impl UdpSession for MockUdpEchoSession {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            self.tx
                .send((dest.clone(), data.to_vec()))
                .await
                .map_err(|_| anyhow!("mock udp echo closed"))
        }

        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow!("mock udp echo closed"))
        }
    }

    struct MockUdpEchoOutbound;

    #[async_trait]
    impl Outbound for MockUdpEchoOutbound {
        fn tag(&self) -> &str {
            "udp-echo"
        }

        fn kind(&self) -> &str {
            "direct"
        }

        async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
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

        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            let (tx, rx) = tokio::sync::mpsc::channel(64);
            Ok(Box::new(MockUdpEchoSession {
                tx,
                rx: Mutex::new(rx),
            }))
        }

        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_udp(dest).await
        }
    }

    fn udp_echo_router() -> Arc<Router> {
        let mut reg = Registry::default();
        let ob: OutboundRef = Arc::new(MockUdpEchoOutbound);
        reg.order.push("udp-echo".into());
        reg.outbounds.insert("udp-echo".into(), ob);
        Arc::new(Router::new(&json!({}), reg).unwrap())
    }

    fn gen_test_cert() -> (String, String) {
        let certified = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        (certified.cert.pem(), certified.key_pair.serialize_pem())
    }

    async fn spawn_tcp_echo() -> SocketAddr {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32768];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    async fn start_inbound_for_test(
        v: Value,
        router: Arc<Router>,
    ) -> (
        Option<SocketAddr>,
        Option<SocketAddr>,
        tokio::task::JoinHandle<()>,
    ) {
        let cfg = Arc::new(parse_inbound_config(&v).unwrap());
        let (tcp_tls_cfg, h3_server_cfg) = if cfg.tls_enabled {
            let (cert_pem, key_pem) = resolve_inbound_tls_pems(&cfg.tls_raw).unwrap();
            let tcp_tls = Arc::new(build_tcp_tls_cfg(&cfg.tls_raw, &cert_pem, &key_pem).unwrap());
            let h3_cfg = if cfg.enable_udp {
                Some(build_h3_server_config(&cfg, &cert_pem, &key_pem).unwrap())
            } else {
                None
            };
            (Some(tcp_tls), h3_cfg)
        } else {
            (None, None)
        };
        let tcp_ln = if cfg.enable_tcp {
            Some(TcpListener::bind(cfg.listen).await.unwrap())
        } else {
            None
        };
        let tcp_addr = tcp_ln.as_ref().map(|l| l.local_addr().unwrap());
        let udp_ep = h3_server_cfg.map(|sc| make_quic_endpoint(cfg.listen, Some(sc)).unwrap());
        let udp_addr = udp_ep.as_ref().map(|e| e.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let _ = run_bound_inbound(cfg, tcp_tls_cfg, tcp_ln, udp_ep, router).await;
        });
        (tcp_addr, udp_addr, handle)
    }

    #[test]
    fn test_padding_header_format() {
        let mut saw_diff_len = false;
        let first_len = generate_padding_header().len();
        for _ in 0..200 {
            let h = generate_padding_header();
            assert!((30..=61).contains(&h.len()), "bad len {}", h.len());
            if h.len() != first_len {
                saw_diff_len = true;
            }
            let b = h.as_bytes();
            for &ch in &b[..16] {
                assert!(
                    PADDING_ALPHABET.contains(&ch),
                    "unexpected char {} in prefix",
                    ch as char
                );
            }
            for &ch in &b[16..] {
                assert_eq!(ch, b'~');
            }
        }
        assert!(saw_diff_len, "expected variable padding header lengths");
    }

    #[tokio::test]
    async fn test_padding_stream_roundtrip_small_large_and_passthrough() {
        let (a, b) = tokio::io::duplex(4096);
        let mut client = PaddingStream::new(a);
        let mut server = PaddingStream::new(b);

        // 1. Small write + large write (>65535 -> splits into 2 frames) + 10 more writes (>8 total)
        let small = b"hello naive padding".to_vec();
        let large: Vec<u8> = (0..140_000).map(|i| (i % 251) as u8).collect();
        let after9 = b"raw passthrough payload after 8 frames".to_vec();

        let w_small = small.clone();
        let w_large = large.clone();
        let w_after9 = after9.clone();

        let writer = tokio::spawn(async move {
            client.write_all(&w_small).await.unwrap(); // frame 1
            client.write_all(&w_large).await.unwrap(); // frames 2, 3, 4 (65535 + 65535 + 8930)
            for i in 0..4u8 {
                client.write_all(&[i; 100]).await.unwrap(); // frames 5, 6, 7, 8
            }
            client.write_all(&w_after9).await.unwrap(); // frame 9+ -> raw passthrough
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut expected = Vec::new();
        expected.extend_from_slice(&small);
        expected.extend_from_slice(&large);
        for i in 0..4u8 {
            expected.extend_from_slice(&[i; 100]);
        }
        expected.extend_from_slice(&after9);

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn test_padding_stream_fragmented_sticky_zero_len_and_raw_9th() {
        // Construct exact wire bytes with:
        // - frame 1: zero-length data with 5 bytes padding
        // - frames 2..=8: small sticky frames with varied padding
        // - after frame 8: raw bytes (NO 3-byte frame header!)
        let mut wire = Vec::new();
        // Frame 1: data_len = 0, pad_len = 5
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.push(5);
        wire.extend_from_slice(&[0u8; 5]);

        let mut expected = Vec::new();
        for idx in 2..=8u8 {
            let payload = format!("frame-{idx}|");
            let pad_len = idx * 3;
            wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            wire.push(pad_len);
            wire.extend_from_slice(payload.as_bytes());
            wire.extend(std::iter::repeat_n(0u8, pad_len as usize));
            expected.extend_from_slice(payload.as_bytes());
        }
        let raw_tail = b"RAW_9TH_BYTES_UNFRAMED_12345";
        wire.extend_from_slice(raw_tail);
        expected.extend_from_slice(raw_tail);

        // Feed wire 1-2 bytes at a time (half-packet stress) into PaddingStream reader.
        let (mut raw_w, raw_r) = tokio::io::duplex(64);
        let mut reader = PaddingStream::new(raw_r);
        let feeder = tokio::spawn(async move {
            let mut pos = 0;
            let mut step = 1usize;
            while pos < wire.len() {
                let end = (pos + step).min(wire.len());
                raw_w.write_all(&wire[pos..end]).await.unwrap();
                pos = end;
                step = (step % 3) + 1;
            }
            raw_w.shutdown().await.unwrap();
        });

        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        feeder.await.unwrap();
        assert_eq!(out, expected);

        // Also verify writer emits exact raw bytes on the 9th write (byte-level check).
        let (raw_w2, mut raw_r2) = tokio::io::duplex(4096);
        let mut writer = PaddingStream::new(raw_w2);
        let raw_check = b"EXACT_RAW_TAIL_9TH";
        let wtask = tokio::spawn(async move {
            for _ in 0..8 {
                writer.write_all(b"x").await.unwrap();
            }
            writer.write_all(raw_check).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        // Manually parse 8 frames off raw_r2 and confirm remaining bytes are exact raw_check.
        for _ in 0..8 {
            let mut hdr = [0u8; 3];
            raw_r2.read_exact(&mut hdr).await.unwrap();
            let dlen = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let plen = hdr[2] as usize;
            assert_eq!(dlen, 1);
            let mut body = vec![0u8; dlen + plen];
            raw_r2.read_exact(&mut body).await.unwrap();
            assert_eq!(body[0], b'x');
            assert!(body[1..].iter().all(|&b| b == 0));
        }
        let mut tail = Vec::new();
        raw_r2.read_to_end(&mut tail).await.unwrap();
        wtask.await.unwrap();
        assert_eq!(tail, raw_check);
    }

    #[test]
    fn test_validation_matrix() {
        let reg = Registry::default();

        // Inbound: missing / empty users
        assert!(validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443, "network": "tcp"
        }))
        .unwrap_err()
        .to_string()
        .contains("missing users"));

        assert!(validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443, "users": [], "network": "tcp"
        }))
        .unwrap_err()
        .to_string()
        .contains("missing users"));

        // Inbound: UDP without TLS
        assert!(validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443,
            "users": [{"username": "u", "password": "p"}],
            "network": "udp"
        }))
        .unwrap_err()
        .to_string()
        .contains("TLS is required for QUIC server"));

        // Inbound: default network (tcp+udp) without TLS -> rejected
        assert!(validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443,
            "users": [{"username": "u", "password": "p"}]
        }))
        .unwrap_err()
        .to_string()
        .contains("TLS is required for QUIC server"));

        // Inbound: tcp-only without TLS -> allowed (reverse proxy mode)
        validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443,
            "users": [{"username": "u", "password": "p"}],
            "network": "tcp"
        }))
        .unwrap();

        // Inbound: unknown network
        assert!(validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443,
            "users": [{"username": "u", "password": "p"}],
            "network": "icmp"
        }))
        .unwrap_err()
        .to_string()
        .contains("unknown network: icmp"));

        // Inbound: bbr2 explicit unsupported & unknown congestion control
        assert!(validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443,
            "users": [{"username": "u", "password": "p"}],
            "network": "tcp",
            "quic_congestion_control": "bbr2"
        }))
        .unwrap_err()
        .to_string()
        .contains("bbr2 unsupported"));

        assert!(validate_inbound(&json!({
            "type": "naive", "tag": "n", "listen_port": 443,
            "users": [{"username": "u", "password": "p"}],
            "network": "tcp",
            "quic_congestion_control": "bogus"
        }))
        .unwrap_err()
        .to_string()
        .contains("unknown quic congestion control: bogus"));

        // Outbound: missing / disabled TLS
        assert!(build_outbound(
            &json!({"type": "naive", "tag": "n", "server": "127.0.0.1", "server_port": 443}),
            &reg
        )
        .is_err());
        assert!(build_outbound(
            &json!({"type": "naive", "tag": "n", "server": "127.0.0.1", "server_port": 443, "tls": {"enabled": false}}),
            &reg
        )
        .is_err());

        // Outbound: disallowed TLS fields
        let disallowed_tls_cases = vec![
            (json!({"enabled": true, "disable_sni": true}), "disable_sni"),
            (json!({"enabled": true, "insecure": true}), "insecure"),
            (json!({"enabled": true, "alpn": ["h2"]}), "alpn"),
            (
                json!({"enabled": true, "min_version": "1.2"}),
                "min_version",
            ),
            (
                json!({"enabled": true, "max_version": "1.3"}),
                "max_version",
            ),
            (
                json!({"enabled": true, "cipher_suites": ["TLS_AES_128_GCM_SHA256"]}),
                "cipher_suites",
            ),
            (
                json!({"enabled": true, "curve_preferences": ["X25519"]}),
                "curve_preferences",
            ),
            (
                json!({"enabled": true, "client_certificate": "pem"}),
                "client_certificate",
            ),
            (json!({"enabled": true, "client_key": "pem"}), "client_key"),
            (json!({"enabled": true, "fragment": "10-20"}), "fragment"),
            (json!({"enabled": true, "spoof": "rst"}), "spoof"),
            (json!({"enabled": true, "kernel_tx": true}), "kernel TLS"),
            (
                json!({"enabled": true, "utls": {"enabled": true, "fingerprint": "chrome"}}),
                "uTLS",
            ),
            (
                json!({"enabled": true, "reality": {"enabled": true}}),
                "reality",
            ),
            (
                json!({"enabled": true, "ech": {"enabled": true}}),
                "DNS HTTPS-RR",
            ),
        ];
        for (tls_cfg, expect_sub) in disallowed_tls_cases {
            let err = build_outbound(
                &json!({
                    "type": "naive", "tag": "n",
                    "server": "example.com", "server_port": 443,
                    "tls": tls_cfg
                }),
                &reg,
            )
            .err()
            .expect("should reject disallowed tls field");
            assert!(
                err.to_string().contains(expect_sub),
                "expected '{expect_sub}' in '{err}'"
            );
        }

        // Outbound: bbr2 explicit error & unknown congestion control
        let err_bbr2 = build_outbound(
            &json!({
                "type": "naive", "tag": "n",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": true},
                "quic": true,
                "quic_congestion_control": "bbr2"
            }),
            &reg,
        )
        .err()
        .unwrap();
        assert!(err_bbr2.to_string().contains("bbr2 unsupported"));

        let err_bogus_cc = build_outbound(
            &json!({
                "type": "naive", "tag": "n",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": true},
                "quic_congestion_control": "bogus"
            }),
            &reg,
        )
        .err()
        .unwrap();
        assert!(err_bogus_cc
            .to_string()
            .contains("unknown quic congestion control: bogus"));

        // Outbound: extra_headers string + array + invalid
        build_outbound(
            &json!({
                "type": "naive", "tag": "n",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": true},
                "extra_headers": {
                    "X-Custom": "v1",
                    "X-Multi": ["first", "second"]
                }
            }),
            &reg,
        )
        .unwrap();

        assert!(build_outbound(
            &json!({
                "type": "naive", "tag": "n",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": true},
                "extra_headers": {"X-Bad": 123}
            }),
            &reg
        )
        .is_err());

        // Outbound: udp_over_tcp bool / object / invalid
        for valid_uot in [
            json!(true),
            json!(false),
            json!({"enabled": true, "version": 1}),
            json!({"enabled": true, "version": 2}),
            json!({"enabled": true, "version": 0}),
        ] {
            build_outbound(
                &json!({
                    "type": "naive", "tag": "n",
                    "server": "example.com", "server_port": 443,
                    "tls": {"enabled": true},
                    "udp_over_tcp": valid_uot
                }),
                &reg,
            )
            .unwrap();
        }
        assert!(build_outbound(
            &json!({
                "type": "naive", "tag": "n",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": true},
                "udp_over_tcp": {"enabled": true, "version": 3}
            }),
            &reg
        )
        .is_err());

        // Outbound: windows, duration, negative concurrency
        assert_eq!(
            parse_memory_bytes(&json!({"w": "6MB"}), "w").unwrap(),
            Some(6 * 1024 * 1024)
        );
        assert_eq!(
            parse_memory_bytes(&json!({"w": "512KiB"}), "w").unwrap(),
            Some(512 * 1024)
        );
        assert_eq!(
            parse_memory_bytes(&json!({"w": 131072}), "w").unwrap(),
            Some(131072)
        );
        assert!(parse_memory_bytes(&json!({"w": "12XB"}), "w").is_err());

        assert_eq!(
            parse_duration_str("1h30m").unwrap(),
            Duration::from_secs(5400)
        );
        assert_eq!(parse_duration_str("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(
            parse_duration_str("250ms").unwrap(),
            Duration::from_millis(250)
        );
        assert!(parse_duration_str("bad").is_err());
        assert!(parse_duration_str("-5m").is_err());

        assert!(build_outbound(
            &json!({
                "type": "naive", "tag": "n",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": true},
                "insecure_concurrency": -1
            }),
            &reg
        )
        .is_err());

        // Outbound: quic + detour rejected
        let mut reg_with_direct = Registry::default();
        let d = outbound_basic::build(
            &json!({"type": "direct", "tag": "direct"}),
            &reg_with_direct,
        )
        .unwrap()
        .unwrap();
        reg_with_direct.order.push("direct".into());
        reg_with_direct.outbounds.insert("direct".into(), d);
        assert!(build_outbound(
            &json!({
                "type": "naive", "tag": "n",
                "server": "example.com", "server_port": 443,
                "tls": {"enabled": true},
                "quic": true,
                "detour": "direct"
            }),
            &reg_with_direct
        )
        .is_err());
    }

    #[test]
    fn test_engine_check_inbound_validation() {
        // Unknown inbound type rejected in check
        let res = crate::engine::check(&json!({
            "inbounds": [{"type": "nonexistent_proto", "tag": "x", "listen_port": 1234}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }));
        assert!(res.is_err());

        // Invalid naive inbound rejected in check
        let res = crate::engine::check(&json!({
            "inbounds": [{"type": "naive", "tag": "n", "listen_port": 443}],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }));
        assert!(res.is_err());

        // Valid naive inbound + outbound + detour accepted in check
        let res = crate::engine::check(&json!({
            "inbounds": [{
                "type": "naive", "tag": "naive-in", "listen": "127.0.0.1", "listen_port": 443,
                "network": "tcp",
                "users": [{"username": "u", "password": "p"}]
            }],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "naive", "tag": "naive-out",
                    "server": "127.0.0.1", "server_port": 443,
                    "username": "u", "password": "p",
                    "detour": "direct",
                    "tls": {"enabled": true, "server_name": "localhost"}
                }
            ]
        }));
        assert!(res.is_ok(), "check failed: {:?}", res.err());
    }

    #[tokio::test]
    async fn test_naive_h2_loopback_echo_over_1mb_and_errors() {
        let echo_addr = spawn_tcp_echo().await;
        let (cert_pem, key_pem) = gen_test_cert();

        let (tcp_addr, _, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-in",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "tcp",
                "users": [{"username": "alice", "password": "secret"}],
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            direct_router(),
        )
        .await;
        let srv_addr = tcp_addr.unwrap();

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-out",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "alice",
                "password": "secret",
                "insecure_concurrency": 2,
                "stream_receive_window": "512KB",
                "connection_receive_window": "1MB",
                "connection_rotation_interval": "10m",
                "extra_headers": {"X-Test": ["alpha", "beta"]},
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        // >1 MiB echo roundtrip across 2 concurrent streams
        let payload: Vec<u8> = (0..1_100_000usize).map(|i| (i % 251) as u8).collect();
        let dest = Addr::Socket(echo_addr);
        let mut s1 = ob.dial_tcp(&dest).await.unwrap();
        let mut s2 = ob.dial_tcp(&dest).await.unwrap();

        let p1 = payload.clone();
        let t1 = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(&mut s1);
            let wf = async {
                w.write_all(&p1).await.unwrap();
                w.shutdown().await.unwrap();
            };
            let mut got = Vec::with_capacity(p1.len());
            let rf = async {
                r.read_to_end(&mut got).await.unwrap();
            };
            tokio::join!(wf, rf);
            assert_eq!(got, p1);
        });
        let p2 = b"concurrent second stream over h2".to_vec();
        let t2 = tokio::spawn(async move {
            s2.write_all(&p2).await.unwrap();
            s2.shutdown().await.unwrap();
            let mut got = Vec::new();
            s2.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, p2);
        });
        t1.await.unwrap();
        t2.await.unwrap();

        // Wrong password -> 407
        let bad_ob = build_outbound(
            &json!({
                "type": "naive",
                "tag": "bad-auth",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "alice",
                "password": "wrong",
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        let err = bad_ob.dial_tcp(&dest).await.err().unwrap().to_string();
        assert!(err.contains("407"), "expected 407, got: {err}");

        // Manual H2 client: GET -> 404, CONNECT without padding -> 400, -connect-authority priority
        let raw = connect_tcp(srv_addr).await.unwrap();
        let tls_cfg = json!({
            "enabled": true,
            "server_name": "localhost",
            "alpn": ["h2"],
            "certificate": cert_pem
        });
        let tls_s = tls_client(Box::pin(raw), &tls_cfg, "localhost")
            .await
            .unwrap();
        let (mut sr, h2_c) = h2::client::handshake(tls_s).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = h2_c.await;
        });

        // GET -> 404
        sr = sr.ready().await.unwrap();
        let req_get = Request::builder()
            .method(Method::GET)
            .uri("https://localhost/")
            .body(())
            .unwrap();
        let (rf, _) = sr.send_request(req_get, true).unwrap();
        let resp = rf.await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // CONNECT without padding -> 400
        sr = sr.ready().await.unwrap();
        let mut parts = http::uri::Parts::default();
        parts.authority = Some(http::uri::Authority::from_str(&echo_addr.to_string()).unwrap());
        let req_nopad = Request::builder()
            .method(Method::CONNECT)
            .uri(http::Uri::from_parts(parts).unwrap())
            .header(
                "proxy-authorization",
                format!("Basic {}", B64.encode("alice:secret")),
            )
            .body(())
            .unwrap();
        let (rf, _) = sr.send_request(req_nopad, true).unwrap();
        let resp = rf.await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // -connect-authority overrides :authority
        sr = sr.ready().await.unwrap();
        let mut parts2 = http::uri::Parts::default();
        parts2.authority = Some(http::uri::Authority::from_str("invalid.example:1").unwrap());
        let req_override = Request::builder()
            .method(Method::CONNECT)
            .uri(http::Uri::from_parts(parts2).unwrap())
            .header("-connect-authority", echo_addr.to_string())
            .header("padding", generate_padding_header())
            .header(
                "proxy-authorization",
                format!("Basic {}", B64.encode("alice:secret")),
            )
            .body(())
            .unwrap();
        let (rf, send) = sr.send_request(req_override, false).unwrap();
        let resp = rf.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut ps = PaddingStream::new(H2Stream::new(resp.into_body(), send));
        ps.write_all(b"override-ok").await.unwrap();
        ps.shutdown().await.unwrap();
        let mut got = Vec::new();
        ps.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"override-ok");

        driver.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn test_naive_h1_manual_client_echo_and_rejections() {
        let echo_addr = spawn_tcp_echo().await;
        let (tcp_addr, _, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-h1",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "tcp",
                "users": [{"username": "bob", "password": "pw"}]
            }),
            direct_router(),
        )
        .await;
        let srv_addr = tcp_addr.unwrap();

        // 1. Valid H1 CONNECT + Padding -> 200 + PaddingStream echo
        let mut tcp = connect_tcp(srv_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nPadding: {}\r\nProxy-Authorization: Basic {}\r\n\r\n",
            generate_padding_header(),
            B64.encode("bob:pw")
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = tcp.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            resp_buf.extend_from_slice(&tmp[..n]);
            if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let pos = resp_buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = String::from_utf8_lossy(&resp_buf[..pos]);
        assert!(head.starts_with("HTTP/1.1 200 "), "bad h1 resp: {head}");
        assert!(head.to_ascii_lowercase().contains("padding:"));

        let mut ps = PaddingStream::new(PrefixedStream::new(resp_buf[pos..].to_vec(), tcp));
        ps.write_all(b"h1-echo-payload").await.unwrap();
        ps.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        ps.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"h1-echo-payload");

        // 2. GET -> 404
        let mut tcp_get = connect_tcp(srv_addr).await.unwrap();
        tcp_get
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut get_resp = Vec::new();
        let _ = tcp_get.read_to_end(&mut get_resp).await;
        assert!(String::from_utf8_lossy(&get_resp).starts_with("HTTP/1.1 404"));

        // 3. Wrong password -> closed without HTTP response
        let mut tcp_bad = connect_tcp(srv_addr).await.unwrap();
        let bad_req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nPadding: {}\r\nProxy-Authorization: Basic {}\r\n\r\n",
            generate_padding_header(),
            B64.encode("bob:nope")
        );
        tcp_bad.write_all(bad_req.as_bytes()).await.unwrap();
        let mut bad_resp = Vec::new();
        let _ = tcp_bad.read_to_end(&mut bad_resp).await;
        assert!(
            bad_resp.is_empty(),
            "expected silent close, got {:?}",
            bad_resp
        );

        // 4. Missing Padding header -> closed without HTTP response
        let mut tcp_nopad = connect_tcp(srv_addr).await.unwrap();
        let nopad_req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nProxy-Authorization: Basic {}\r\n\r\n",
            B64.encode("bob:pw")
        );
        tcp_nopad.write_all(nopad_req.as_bytes()).await.unwrap();
        let mut nopad_resp = Vec::new();
        let _ = tcp_nopad.read_to_end(&mut nopad_resp).await;
        assert!(nopad_resp.is_empty());

        srv.abort();
    }

    #[tokio::test]
    async fn test_naive_h3_loopback_echo_and_errors() {
        let echo_addr = spawn_tcp_echo().await;
        let (cert_pem, key_pem) = gen_test_cert();

        let (_, udp_addr, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-h3",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "udp",
                "quic_congestion_control": "bbr",
                "users": [{"username": "h3u", "password": "h3p"}],
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            direct_router(),
        )
        .await;
        let srv_addr = udp_addr.unwrap();

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-h3-out",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "h3u",
                "password": "h3p",
                "quic": true,
                "quic_congestion_control": "cubic",
                "quic_session_receive_window": "2MB",
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let payload: Vec<u8> = (0..300_000usize).map(|i| (i % 199) as u8).collect();
        let mut s = ob.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        let p = payload.clone();
        let (mut r, mut w) = tokio::io::split(&mut s);
        let wf = async {
            w.write_all(&p).await.unwrap();
            w.shutdown().await.unwrap();
        };
        let mut got = Vec::with_capacity(p.len());
        let rf = async {
            r.read_to_end(&mut got).await.unwrap();
        };
        tokio::join!(wf, rf);
        assert_eq!(got, payload);

        // Wrong password on H3 -> 407
        let bad_ob = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-h3-bad",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "h3u",
                "password": "wrong",
                "quic": true,
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();
        let err = bad_ob
            .dial_tcp(&Addr::Socket(echo_addr))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("407"), "expected 407, got {err}");

        // Disabled UoT -> dial_udp errors explicitly
        let udp_err = ob
            .dial_udp(&Addr::Socket(echo_addr))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(udp_err.contains("UDP is not supported unless UDP over TCP is enabled"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_naive_uot_v2_and_v1_udp_echo() {
        let udp_echo: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let (cert_pem, key_pem) = gen_test_cert();

        let (tcp_addr, _, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-uot",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "tcp",
                "users": [{"username": "u", "password": "p"}],
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            udp_echo_router(),
        )
        .await;
        let srv_addr = tcp_addr.unwrap();
        let reg = Registry::default();

        // UoT v2
        let ob_v2 = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-uot-v2",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "u",
                "password": "p",
                "udp_over_tcp": {"enabled": true, "version": 2},
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let dest = Addr::Socket(udp_echo);
        let sess_v2 = ob_v2.dial_udp(&dest).await.unwrap();
        for msg in [
            b"uot-v2-pkt-1".as_slice(),
            b"uot-v2-pkt-2-longer".as_slice(),
        ] {
            sess_v2.send(&dest, msg).await.unwrap();
            let (_from, reply) = tokio::time::timeout(Duration::from_secs(5), sess_v2.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(reply, msg);
        }

        // UoT v1
        let ob_v1 = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-uot-v1",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "u",
                "password": "p",
                "udp_over_tcp": {"enabled": true, "version": 1},
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let sess_v1 = ob_v1.dial_udp(&dest).await.unwrap();
        for msg in [b"uot-v1-pkt-1".as_slice(), b"uot-v1-pkt-2".as_slice()] {
            sess_v1.send(&dest, msg).await.unwrap();
            let (from, reply) = tokio::time::timeout(Duration::from_secs(5), sess_v1.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, dest);
            assert_eq!(reply, msg);
        }

        srv.abort();
    }

    #[tokio::test]
    async fn test_naive_h3_uot_and_error_statuses() {
        let udp_echo: SocketAddr = "127.0.0.1:5354".parse().unwrap();
        let (cert_pem, key_pem) = gen_test_cert();

        let (_, udp_addr, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-h3-uot",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "udp",
                "quic_congestion_control": "reno",
                "users": [{"username": "u", "password": "p"}],
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            udp_echo_router(),
        )
        .await;
        let srv_addr = udp_addr.unwrap();
        let reg = Registry::default();

        // H3 UoT v2 echo
        let ob = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-h3-uot-out",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "u",
                "password": "p",
                "quic": true,
                "quic_congestion_control": "bbr",
                "udp_over_tcp": true,
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let dest = Addr::Socket(udp_echo);
        let sess = ob.dial_udp(&dest).await.unwrap();
        sess.send(&dest, b"h3-uot-v2-hello").await.unwrap();
        let (_from, reply) = tokio::time::timeout(Duration::from_secs(5), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"h3-uot-v2-hello");

        // Manual H3 client checks: GET -> 404, CONNECT without padding -> 400
        let mut roots = rustls::RootCertStore::empty();
        for cert in decode_pem_certs(&cert_pem).unwrap() {
            roots.add(cert).unwrap();
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(quic_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let qcfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcfg)));
        let conn = ep.connect(srv_addr, "localhost").unwrap().await.unwrap();
        let _crit = open_h3_critical_streams(&conn).await.unwrap();

        // GET -> 404
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let get_hdrs = vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), "localhost".into()),
            (":path".into(), "/".into()),
        ];
        send.write_all(&h3_frame(0x01, &qpack_encode(&get_hdrs)))
            .await
            .unwrap();
        let _ = send.finish();
        let resp = h3_read_headers(&mut recv).await.unwrap();
        assert_eq!(header_get(&resp, ":status"), Some("404"));

        // CONNECT without padding -> 400
        let (mut send2, mut recv2) = conn.open_bi().await.unwrap();
        let nopad_hdrs = vec![
            (":method".into(), "CONNECT".into()),
            (":authority".into(), udp_echo.to_string()),
            (
                "proxy-authorization".into(),
                format!("Basic {}", B64.encode("u:p")),
            ),
        ];
        send2
            .write_all(&h3_frame(0x01, &qpack_encode(&nopad_hdrs)))
            .await
            .unwrap();
        let resp2 = h3_read_headers(&mut recv2).await.unwrap();
        assert_eq!(header_get(&resp2, ":status"), Some("400"));

        srv.abort();
    }

    #[tokio::test]
    async fn test_naive_h2_detour_and_dual_stack_inbound() {
        let echo_addr = spawn_tcp_echo().await;
        let (cert_pem, key_pem) = gen_test_cert();

        // Pick an ephemeral port by binding TCP once, then start dual-stack inbound
        // (empty network -> both TCP/H2 and UDP/H3).
        let (tcp_addr, udp_addr, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-dual",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "users": [{"username": "du", "password": "dp"}],
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            direct_router(),
        )
        .await;
        let tcp_srv = tcp_addr.unwrap();
        let udp_srv = udp_addr.unwrap();

        // H2 outbound via detour ("direct")
        let mut reg = Registry::default();
        let direct = outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct);

        let ob_h2 = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-detour",
                "server": "127.0.0.1",
                "server_port": tcp_srv.port(),
                "username": "du",
                "password": "dp",
                "detour": "direct",
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let mut s_h2 = ob_h2.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s_h2.write_all(b"dual-h2-detour").await.unwrap();
        s_h2.shutdown().await.unwrap();
        let mut got_h2 = Vec::new();
        s_h2.read_to_end(&mut got_h2).await.unwrap();
        assert_eq!(got_h2, b"dual-h2-detour");

        // H3 outbound hitting UDP side of same dual-stack inbound
        let ob_h3 = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-h3",
                "server": "127.0.0.1",
                "server_port": udp_srv.port(),
                "username": "du",
                "password": "dp",
                "quic": true,
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let mut s_h3 = ob_h3.dial_tcp(&Addr::Socket(echo_addr)).await.unwrap();
        s_h3.write_all(b"dual-h3-echo").await.unwrap();
        s_h3.shutdown().await.unwrap();
        let mut got_h3 = Vec::new();
        s_h3.read_to_end(&mut got_h3).await.unwrap();
        assert_eq!(got_h3, b"dual-h3-echo");

        srv.abort();
    }

    #[tokio::test]
    async fn test_h3_read_headers_bounds_and_incremental() {
        // 1. DATA (0x00) before HEADERS is rejected immediately.
        let data_first = h3_frame(0x00, b"nope");
        let mut cur = std::io::Cursor::new(data_first);
        let err = h3_read_headers(&mut cur).await.unwrap_err().to_string();
        assert!(err.contains("DATA"), "expected DATA rejection, got: {err}");

        // 2. Claimed HEADERS length > H3_MAX_HEADER_FRAME is rejected without reading body.
        let mut oversized = Vec::new();
        put_varint(&mut oversized, 0x01);
        put_varint(&mut oversized, (H3_MAX_HEADER_FRAME + 1) as u64);
        let mut cur = std::io::Cursor::new(oversized);
        let err = h3_read_headers(&mut cur).await.unwrap_err().to_string();
        assert!(err.contains("too large"), "expected too large, got: {err}");

        // 3. Truncated HEADERS claiming full 64KiB fails early on EOF via incremental read.
        let mut trunc = Vec::new();
        put_varint(&mut trunc, 0x01);
        put_varint(&mut trunc, H3_MAX_HEADER_FRAME as u64);
        trunc.extend_from_slice(b"short");
        let mut cur = std::io::Cursor::new(trunc);
        let err = h3_read_headers(&mut cur).await.unwrap_err().to_string();
        assert!(err.contains("eof"), "expected eof error, got: {err}");

        // 4. Too many pre-HEADERS frames rejected.
        let mut many = Vec::new();
        for _ in 0..=H3_MAX_PRE_HEADERS_FRAMES {
            many.extend_from_slice(&h3_frame(0x21, b"x"));
        }
        let mut cur = std::io::Cursor::new(many);
        let err = h3_read_headers(&mut cur).await.unwrap_err().to_string();
        assert!(err.contains("too many"), "expected too many, got: {err}");

        // 5. Excessive pre-HEADERS skipped bytes rejected before reading body.
        let mut big_skip = Vec::new();
        put_varint(&mut big_skip, 0x21);
        put_varint(&mut big_skip, H3_MAX_PRE_HEADERS_BYTES + 1);
        let mut cur = std::io::Cursor::new(big_skip);
        let err = h3_read_headers(&mut cur).await.unwrap_err().to_string();
        assert!(
            err.contains("skipped bytes exceeded"),
            "expected skipped bytes exceeded, got: {err}"
        );

        // 6. Valid GREASE frame within bounds followed by valid HEADERS succeeds.
        let mut ok_wire = h3_frame(0x21, b"grease");
        let hdrs = vec![(":status".into(), "200".into())];
        ok_wire.extend_from_slice(&h3_frame(0x01, &qpack_encode(&hdrs)));
        let mut cur = std::io::Cursor::new(ok_wire);
        let got = h3_read_headers(&mut cur).await.unwrap();
        assert_eq!(header_get(&got, ":status"), Some("200"));
    }

    #[tokio::test]
    async fn test_h3_client_conn_drop_closes_and_stream_keeps_alive() {
        let (cert_pem, key_pem) = gen_test_cert();
        let cfg = Arc::new(
            parse_inbound_config(&json!({
                "type": "naive",
                "tag": "naive-h3-drop",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "udp",
                "users": [{"username": "u", "password": "p"}],
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }))
            .unwrap(),
        );
        let sc = build_h3_server_config(&cfg, &cert_pem, &key_pem).unwrap();
        let ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), Some(sc)).unwrap();
        let srv_addr = ep.local_addr().unwrap();

        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            if let Some(incoming) = ep.accept().await {
                let conn = incoming.await.unwrap();
                let _crit = open_h3_critical_streams(&conn).await.unwrap();
                let (_drainer, _peer) = spawn_h3_uni_drainer(conn.clone());
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let _req = h3_read_headers(&mut recv).await.unwrap();
                let resp = h3_frame(
                    0x01,
                    &qpack_encode(&[
                        (":status".into(), "200".into()),
                        ("padding".into(), generate_padding_header()),
                    ]),
                );
                send.write_all(&resp).await.unwrap();
                let mut stream = PaddingStream::new(H3DataStream::new(send, recv, None, None));
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await {
                    if n > 0 {
                        let _ = stream.write_all(&buf[..n]).await;
                        let _ = stream.flush().await;
                    }
                }
                drop(stream);
                let _ = conn.closed().await;
                let _ = closed_tx.send(());
            }
        });

        let reg = Registry::default();
        let ob = build_outbound(
            &json!({
                "type": "naive",
                "tag": "naive-h3-out",
                "server": "127.0.0.1",
                "server_port": srv_addr.port(),
                "username": "u",
                "password": "p",
                "quic": true,
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            }),
            &reg,
        )
        .unwrap()
        .unwrap();

        let mut s = ob
            .dial_tcp(&Addr::Domain("example.com".into(), 443))
            .await
            .unwrap();
        // Dropping the outbound releases the pool reference, but `s` keeps the
        // H3ClientConn alive via `_keepalive: Option<Arc<H3ClientConn>>`.
        drop(ob);

        s.write_all(b"still-alive").await.unwrap();
        s.flush().await.unwrap();
        let mut echoed = [0u8; 11];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"still-alive");

        // Dropping the last stream drops H3ClientConn, closing the QUIC conn
        // and aborting the uni drainer promptly (well before 60s idle timeout).
        drop(s);
        tokio::time::timeout(Duration::from_secs(5), closed_rx)
            .await
            .expect("H3ClientConn drop should close QUIC connection promptly")
            .unwrap();
        srv.abort();
    }

    fn build_naive_outbound_concrete(cfg: &Value) -> NaiveOutbound {
        let reg = Registry::default();
        // Reuse build_outbound validation/config by constructing directly via same helper.
        let _ = build_outbound(cfg, &reg).unwrap().unwrap();
        let server = server_addr(cfg).unwrap();
        let (tls_sni, trusted_ca_pem, ech_raw) = validate_outbound_tls(cfg).unwrap();
        let sni = if !tls_sni.is_empty() {
            tls_sni
        } else {
            server.host()
        };
        let quic = crate::core::b_strict(cfg, "quic", "naive outbound").unwrap();
        let mut tls_h2_obj = serde_json::Map::new();
        tls_h2_obj.insert("enabled".into(), Value::Bool(true));
        tls_h2_obj.insert("server_name".into(), Value::String(sni.clone()));
        tls_h2_obj.insert(
            "alpn".into(),
            Value::Array(vec![Value::String("h2".into())]),
        );
        if let Some(ca) = &trusted_ca_pem {
            tls_h2_obj.insert("certificate".into(), Value::String(ca.clone()));
        }
        if let Some(ech) = ech_raw {
            tls_h2_obj.insert("ech".into(), ech);
        }
        NaiveOutbound {
            tag: s_strict(cfg, "tag", "naive outbound")
                .unwrap()
                .unwrap_or("")
                .to_string(),
            server,
            sni,
            username: s_strict(cfg, "username", "naive outbound")
                .unwrap()
                .unwrap_or("")
                .to_string(),
            password: s_strict(cfg, "password", "naive outbound")
                .unwrap()
                .unwrap_or("")
                .to_string(),
            extra_headers: Vec::new(),
            tls_h2_cfg: Value::Object(tls_h2_obj),
            trusted_ca_pem,
            stream_receive_window: None,
            connection_receive_window: None,
            rotation_interval: DEFAULT_ROTATION_INTERVAL,
            uot: UotConfig {
                enabled: false,
                version: 2,
            },
            quic_cc: CongestionControl::Cubic,
            detour: None,
            pool: if quic {
                NaivePool::H3(vec![Mutex::new(None)])
            } else {
                NaivePool::H2(vec![Mutex::new(None)])
            },
            rr: AtomicUsize::new(0),
        }
    }

    #[tokio::test]
    async fn test_naive_h2_pool_preserves_healthy_conn_on_rejection_and_retries_once_on_dead_conn()
    {
        let (cert_pem, key_pem) = gen_test_cert();
        let tls_srv_cfg = json!({
            "enabled": true,
            "alpn": ["h2"],
            "certificate": cert_pem,
            "key": key_pem
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let conn_count_srv = conn_count.clone();

        // Custom H2 server:
        // - "reject-407.test:443" -> 407 on that stream only (conn stays healthy)
        // - "kill-conn.test:443" on conn #1 -> drops the H2 connection abruptly without replying
        // - "ok.test:443" (or any other dest on conn #2) -> 200 + padding + echo
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let conn_id = conn_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let tls_cfg = tls_srv_cfg.clone();
                tokio::spawn(async move {
                    let TlsAccept::Stream(tls_s) =
                        tls_accept(Box::pin(tcp), &tls_cfg).await.unwrap()
                    else {
                        return;
                    };
                    let mut h2_srv = h2::server::handshake(tls_s).await.unwrap();
                    while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                        let auth = req
                            .uri()
                            .authority()
                            .map(|a| a.as_str().to_string())
                            .unwrap_or_default();
                        if auth == "reject-407.test:443" {
                            let resp = Response::builder()
                                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(resp, true);
                        } else if auth == "kill-conn.test:443" && conn_id == 1 {
                            // Drop entire H2 server connection abruptly to simulate dead pooled conn.
                            drop(respond);
                            drop(h2_srv);
                            return;
                        } else {
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("padding", generate_padding_header())
                                .body(())
                                .unwrap();
                            let send = respond.send_response(resp, false).unwrap();
                            let recv = req.into_body();
                            tokio::spawn(async move {
                                let mut s = PaddingStream::new(H2Stream::new(recv, send));
                                let mut buf = [0u8; 64];
                                while let Ok(n) = s.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    if s.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = s.shutdown().await;
                            });
                        }
                    }
                });
            }
        });

        let ob = build_naive_outbound_concrete(&json!({
            "type": "naive",
            "tag": "pool-h2",
            "server": "127.0.0.1",
            "server_port": srv_addr.port(),
            "username": "u",
            "password": "p",
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "certificate": cert_pem
            }
        }));

        // 1. Initial dial warms slot 0.
        let mut s1 = ob
            .dial_tcp(&Addr::Domain("ok.test".into(), 443))
            .await
            .unwrap();
        s1.write_all(b"first").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut buf = Vec::new();
        s1.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"first");
        let conn1 = match &ob.pool {
            NaivePool::H2(slots) => slots[0].lock().await.as_ref().unwrap().clone(),
            _ => unreachable!(),
        };
        assert_eq!(conn_count.load(Ordering::SeqCst), 1);

        // 2. Per-stream 407 rejection must NOT evict the healthy pooled conn.
        let err = ob
            .dial_tcp(&Addr::Domain("reject-407.test".into(), 443))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("407"), "expected 407, got {err}");
        let conn_after_407 = match &ob.pool {
            NaivePool::H2(slots) => slots[0].lock().await.as_ref().unwrap().clone(),
            _ => unreachable!(),
        };
        assert!(
            Arc::ptr_eq(&conn1, &conn_after_407),
            "per-stream 407 must not evict healthy pooled H2 conn"
        );
        assert_eq!(conn_count.load(Ordering::SeqCst), 1);

        // 3. Dead pooled conn (dropped on conn #1) must evict and retry ONCE on conn #2.
        let mut s2 = ob
            .dial_tcp(&Addr::Domain("kill-conn.test".into(), 443))
            .await
            .expect("dead pooled H2 conn should retry once and succeed");
        s2.write_all(b"retried").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut buf2 = Vec::new();
        s2.read_to_end(&mut buf2).await.unwrap();
        assert_eq!(buf2, b"retried");
        let conn2 = match &ob.pool {
            NaivePool::H2(slots) => slots[0].lock().await.as_ref().unwrap().clone(),
            _ => unreachable!(),
        };
        assert!(
            !Arc::ptr_eq(&conn1, &conn2),
            "dead H2 conn must have been replaced in pool"
        );
        assert_eq!(conn_count.load(Ordering::SeqCst), 2);

        srv.abort();
    }

    #[tokio::test]
    async fn test_uot_non_connect_per_dest_routing_and_error_skip() {
        let mut reg = Registry::default();
        let echo_ob: OutboundRef = Arc::new(MockUdpEchoOutbound);
        reg.order.push("udp-echo".into());
        reg.outbounds.insert("udp-echo".into(), echo_ob);
        let block_ob = outbound_basic::build(&json!({"type": "block", "tag": "block"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("block".into());
        reg.outbounds.insert("block".into(), block_ob);

        let router = Arc::new(
            Router::new(
                &json!({
                    "route": {
                        "rules": [
                            {"domain": ["blocked.test"], "outbound": "block"}
                        ],
                        "final": "udp-echo"
                    }
                }),
                reg,
            )
            .unwrap(),
        );

        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = tokio::spawn(async move {
            handle_uot_inbound(Box::pin(server_io), "naive-in", false, router).await
        });

        let dest_a = Addr::Socket("127.0.0.1:5301".parse().unwrap());
        let dest_blocked = Addr::Domain("blocked.test".into(), 53);
        let dest_c = Addr::Socket("127.0.0.1:5302".parse().unwrap());

        let sess = UotUdpSession::new(Box::pin(client_io), false, dest_a.clone());

        // 1. Packet to dest A routed to udp-echo -> echoed back.
        sess.send(&dest_a, b"pkt-a1").await.unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, dest_a);
        assert_eq!(data, b"pkt-a1");

        // 2. Packet to blocked.test hits `block` outbound (dial_udp fails) -> skipped,
        //    association must remain alive!
        sess.send(&dest_blocked, b"pkt-blocked").await.unwrap();

        // 3. Packet to dest C routed independently to udp-echo -> echoed back.
        sess.send(&dest_c, b"pkt-c1").await.unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, dest_c);
        assert_eq!(data, b"pkt-c1");

        // 4. Subsequent packet to dest A reuses its session cleanly.
        sess.send(&dest_a, b"pkt-a2").await.unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(3), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, dest_a);
        assert_eq!(data, b"pkt-a2");

        drop(sess);
        tokio::time::timeout(Duration::from_secs(3), srv)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn test_serve_inbound_bind_error_and_sibling_abort() {
        let (cert_pem, key_pem) = gen_test_cert();

        // 1. Bind error on occupied TCP port surfaces immediately from serve_inbound.
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let busy_port = occupied.local_addr().unwrap().port();
        let err = serve_inbound(
            json!({
                "type": "naive",
                "tag": "naive-busy",
                "listen": "127.0.0.1",
                "listen_port": busy_port,
                "network": "tcp",
                "users": [{"username": "u", "password": "p"}]
            }),
            direct_router(),
        )
        .await;
        assert!(err.is_err(), "expected bind error on occupied TCP port");
        drop(occupied);

        // 2. In dual-stack run_bound_inbound, when UDP loop exits, TCP sibling is aborted.
        let cfg = Arc::new(
            parse_inbound_config(&json!({
                "type": "naive",
                "tag": "naive-sibling",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "users": [{"username": "u", "password": "p"}],
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }))
            .unwrap(),
        );
        let tcp_tls = Some(Arc::new(
            build_tcp_tls_cfg(&cfg.tls_raw, &cert_pem, &key_pem).unwrap(),
        ));
        let sc = build_h3_server_config(&cfg, &cert_pem, &key_pem).unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), Some(sc)).unwrap();
        let ep_closer = ep.clone();

        let task = tokio::spawn(run_bound_inbound(
            cfg,
            tcp_tls,
            Some(ln),
            Some(ep),
            direct_router(),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        ep_closer.close(0u32.into(), b"shutdown");

        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("run_bound_inbound must exit and abort TCP sibling when UDP loop exits")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn test_naive_h3_pool_preserves_healthy_conn_on_rejection_and_retries_once_on_dead_conn()
    {
        let (cert_pem, key_pem) = gen_test_cert();
        let in_cfg = parse_inbound_config(&json!({
            "type": "naive",
            "tag": "pool-h3-in",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "network": "udp",
            "users": [{"username": "u", "password": "p"}],
            "tls": {
                "enabled": true,
                "certificate": cert_pem,
                "key": key_pem
            }
        }))
        .unwrap();
        let sc = build_h3_server_config(&in_cfg, &cert_pem, &key_pem).unwrap();
        let ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), Some(sc)).unwrap();
        let srv_addr = ep.local_addr().unwrap();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let conn_count_srv = conn_count.clone();

        let srv = tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let conn_count_srv = conn_count_srv.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let conn_id = conn_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let _crit = open_h3_critical_streams(&conn).await.unwrap();
                    let _drainer = spawn_h3_uni_drainer(conn.clone());
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let conn_c = conn.clone();
                        tokio::spawn(async move {
                            let Ok(hdrs) = h3_read_headers(&mut recv).await else {
                                return;
                            };
                            let auth = header_get(&hdrs, ":authority").unwrap_or("");
                            if auth == "reject-407.test:443" {
                                let frame = h3_frame(
                                    0x01,
                                    &qpack_encode(&[(":status".into(), "407".into())]),
                                );
                                let _ = send.write_all(&frame).await;
                                let _ = send.finish();
                            } else if auth == "kill-conn.test:443" && conn_id == 1 {
                                conn_c.close(0u32.into(), b"server restart");
                            } else {
                                let frame = h3_frame(
                                    0x01,
                                    &qpack_encode(&[
                                        (":status".into(), "200".into()),
                                        ("padding".into(), generate_padding_header()),
                                    ]),
                                );
                                if send.write_all(&frame).await.is_err() {
                                    return;
                                }
                                let mut s =
                                    PaddingStream::new(H3DataStream::new(send, recv, None, None));
                                let mut buf = [0u8; 64];
                                while let Ok(n) = s.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    if s.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = s.shutdown().await;
                            }
                        });
                    }
                });
            }
        });

        let ob = build_naive_outbound_concrete(&json!({
            "type": "naive",
            "tag": "pool-h3",
            "server": "127.0.0.1",
            "server_port": srv_addr.port(),
            "username": "u",
            "password": "p",
            "quic": true,
            "tls": {
                "enabled": true,
                "server_name": "localhost",
                "certificate": cert_pem
            }
        }));

        // 1. Initial dial warms slot 0.
        let mut s1 = ob
            .dial_tcp(&Addr::Domain("ok.test".into(), 443))
            .await
            .unwrap();
        s1.write_all(b"h3-one").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut buf = Vec::new();
        s1.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"h3-one");
        let conn1 = match &ob.pool {
            NaivePool::H3(slots) => slots[0].lock().await.as_ref().unwrap().clone(),
            _ => unreachable!(),
        };
        assert_eq!(conn_count.load(Ordering::SeqCst), 1);

        // 2. Per-stream 407 rejection must NOT evict the healthy pooled H3 conn.
        let err = ob
            .dial_tcp(&Addr::Domain("reject-407.test".into(), 443))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("407"), "expected 407, got {err}");
        let conn_after_407 = match &ob.pool {
            NaivePool::H3(slots) => slots[0].lock().await.as_ref().unwrap().clone(),
            _ => unreachable!(),
        };
        assert!(
            Arc::ptr_eq(&conn1, &conn_after_407),
            "per-stream 407 must not evict healthy pooled H3 conn"
        );
        assert_eq!(conn_count.load(Ordering::SeqCst), 1);

        // 3. Dead pooled H3 conn must evict and retry ONCE on conn #2.
        let mut s2 = ob
            .dial_tcp(&Addr::Domain("kill-conn.test".into(), 443))
            .await
            .expect("dead pooled H3 conn should retry once and succeed");
        s2.write_all(b"h3-retried").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut buf2 = Vec::new();
        s2.read_to_end(&mut buf2).await.unwrap();
        assert_eq!(buf2, b"h3-retried");
        let conn2 = match &ob.pool {
            NaivePool::H3(slots) => slots[0].lock().await.as_ref().unwrap().clone(),
            _ => unreachable!(),
        };
        assert!(
            !Arc::ptr_eq(&conn1, &conn2),
            "dead H3 conn must have been replaced in pool"
        );
        assert_eq!(conn_count.load(Ordering::SeqCst), 2);

        srv.abort();
    }

    #[test]
    fn test_parse_uot_config_strict() {
        // Non-bool enabled must error, not silently default to false.
        for bad in [
            json!({"enabled": "true"}),
            json!({"enabled": 1}),
            json!({"enabled": []}),
            json!({"enabled": {}}),
        ] {
            assert!(
                parse_uot_config(&json!({"udp_over_tcp": bad})).is_err(),
                "expected error for udp_over_tcp={bad}"
            );
        }
        // String / float / negative / bool / unknown version must error.
        for bad_ver in [
            json!("2"),
            json!(2.0),
            json!(1.5),
            json!(-1),
            json!(true),
            json!(3),
        ] {
            assert!(
                parse_uot_config(&json!({"udp_over_tcp": {"enabled": true, "version": bad_ver}}))
                    .is_err(),
                "expected error for version={bad_ver}"
            );
        }
        // Version 0 (Go zero-value unset) defaults to v2.
        assert_eq!(
            parse_uot_config(&json!({"udp_over_tcp": {"enabled": true, "version": 0}})).unwrap(),
            UotConfig {
                enabled: true,
                version: 2
            }
        );
        assert_eq!(
            parse_uot_config(&json!({"udp_over_tcp": {"enabled": true, "version": 1}})).unwrap(),
            UotConfig {
                enabled: true,
                version: 1
            }
        );
        assert_eq!(
            parse_uot_config(&json!({"udp_over_tcp": true})).unwrap(),
            UotConfig {
                enabled: true,
                version: 2
            }
        );
    }

    #[test]
    fn test_parse_extra_headers_keeps_all_array_entries() {
        let headers = parse_extra_headers(&json!({
            "extra_headers": {
                "X-Multi": ["first", "second", "third"],
                "X-Single": "only"
            }
        }))
        .unwrap();
        assert_eq!(headers.len(), 4);
        assert!(headers.contains(&("x-multi".to_string(), "first".to_string())));
        assert!(headers.contains(&("x-multi".to_string(), "second".to_string())));
        assert!(headers.contains(&("x-multi".to_string(), "third".to_string())));
        assert!(headers.contains(&("x-single".to_string(), "only".to_string())));

        // Invalid second array value (CRLF / non-string) must error.
        assert!(parse_extra_headers(&json!({
            "extra_headers": {"X-Multi": ["ok", "bad\r\nheader"]}
        }))
        .is_err());
        assert!(parse_extra_headers(&json!({
            "extra_headers": {"X-Multi": ["ok", 42]}
        }))
        .is_err());
        // Invalid header name even with empty array must error.
        assert!(parse_extra_headers(&json!({
            "extra_headers": {"Bad Name": []}
        }))
        .is_err());
    }

    #[test]
    fn test_inbound_config_strict_no_silent_swallow() {
        let base = || {
            json!({
                "type": "naive",
                "tag": "n",
                "listen": "127.0.0.1",
                "listen_port": 443,
                "network": "tcp",
                "users": [{"username": "u", "password": "p"}]
            })
        };

        // Empty or missing username/password must be rejected.
        for bad_user in [
            json!({}),
            json!({"username": "", "password": ""}),
            json!({"username": "u"}),
            json!({"username": "u", "password": ""}),
            json!({"password": "p"}),
            json!({"username": "", "password": "p"}),
        ] {
            let mut cfg = base();
            cfg["users"] = json!([bad_user]);
            assert!(
                validate_inbound(&cfg).is_err(),
                "expected error for user={}",
                cfg["users"]
            );
        }

        // Non-string listen must error (not silently 0.0.0.0).
        for bad_listen in [json!(123), json!(true), json!([]), json!({})] {
            let mut cfg = base();
            cfg["listen"] = bad_listen.clone();
            assert!(
                validate_inbound(&cfg).is_err(),
                "expected error for listen={bad_listen}"
            );
        }

        // Non-object tls must error (not silently plaintext).
        for bad_tls in [
            json!(true),
            json!(false),
            json!("yes"),
            json!(123),
            json!([]),
        ] {
            let mut cfg = base();
            cfg["tls"] = bad_tls.clone();
            assert!(
                validate_inbound(&cfg).is_err(),
                "expected error for tls={bad_tls}"
            );
        }

        // Non-bool tls.enabled must error.
        for bad_enabled in [json!("true"), json!(1), json!([]), json!({})] {
            let mut cfg = base();
            cfg["tls"] = json!({"enabled": bad_enabled});
            assert!(
                validate_inbound(&cfg).is_err(),
                "expected error for tls.enabled={bad_enabled}"
            );
        }

        // Non-object tls.ech or non-bool tls.ech.enabled must error.
        let mut bad_ech = base();
        bad_ech["tls"] = json!({"enabled": true, "ech": true});
        assert!(validate_inbound(&bad_ech).is_err());

        let mut bad_ech_en = base();
        bad_ech_en["tls"] = json!({"enabled": true, "ech": {"enabled": "true"}});
        assert!(validate_inbound(&bad_ech_en).is_err());
    }

    #[test]
    fn test_outbound_tls_strict_no_silent_swallow() {
        let reg = Registry::default();
        let make = |tls: Value| {
            json!({
                "type": "naive",
                "tag": "n",
                "server": "example.com",
                "server_port": 443,
                "tls": tls
            })
        };

        // Explicit false on boolean unsupported flags is allowed (matches upstream insecure:false).
        build_outbound(
            &make(json!({
                "enabled": true,
                "insecure": false,
                "disable_sni": false,
                "kernel_tx": false,
                "kernel_rx": false,
                "fragment": false,
                "record_fragment": false
            })),
            &reg,
        )
        .unwrap();

        // Disabled ECH objects (enabled absent or false) are accepted and ignored.
        build_outbound(&make(json!({"enabled": true, "ech": {}})), &reg).unwrap();
        build_outbound(
            &make(json!({"enabled": true, "ech": {"enabled": false, "config": "ignored"}})),
            &reg,
        )
        .unwrap();
        // Valid client ECH config is accepted on naive outbound (H2 and H3).
        let ech_kp = crate::generate::generate_ech_keypair("ech-public.example.com").unwrap();
        build_outbound(
            &make(json!({"enabled": true, "ech": {"enabled": true, "config": ech_kp.configs_pem}})),
            &reg,
        )
        .unwrap();
        let mut h3_ech =
            make(json!({"enabled": true, "ech": {"enabled": true, "config": ech_kp.configs_pem}}));
        h3_ech["quic"] = json!(true);
        build_outbound(&h3_ech, &reg).unwrap();

        // Empty containers & present non-null unsupported fields must error.
        let must_reject = vec![
            json!({"enabled": true, "alpn": []}),
            json!({"enabled": true, "alpn": ""}),
            json!({"enabled": true, "fragment": {}}),
            json!({"enabled": true, "fragment": ""}),
            json!({"enabled": true, "client_certificate": {}}),
            json!({"enabled": true, "client_certificate": []}),
            json!({"enabled": true, "client_key": {}}),
            json!({"enabled": true, "reality": {}}),
            json!({"enabled": true, "utls": {}}),
            json!({"enabled": true, "ech": {"enabled": true}}),
            json!({"enabled": true, "ech": {"enabled": true, "config": "not-a-pem"}}),
            json!({"enabled": true, "cipher_suites": []}),
            json!({"enabled": true, "curve_preferences": []}),
            json!({"enabled": true, "min_version": ""}),
            json!({"enabled": true, "max_version": ""}),
            json!({"enabled": true, "spoof": ""}),
            json!({"enabled": true, "spoof_ttl": 0}),
            // Non-bool flags must error, not ignore.
            json!({"enabled": true, "disable_sni": ""}),
            json!({"enabled": true, "disable_sni": 1}),
            json!({"enabled": true, "insecure": "false"}),
            json!({"enabled": true, "insecure": 0}),
            json!({"enabled": true, "kernel_tx": "true"}),
            json!({"enabled": true, "kernel_rx": 1}),
            json!({"enabled": true, "record_fragment": "false"}),
            json!({"enabled": "true"}),
            // Non-object utls / reality / ech must error.
            json!({"enabled": true, "utls": "chrome"}),
            json!({"enabled": true, "utls": true}),
            json!({"enabled": true, "reality": true}),
            json!({"enabled": true, "reality": []}),
            json!({"enabled": true, "ech": "yes"}),
            json!({"enabled": true, "ech": false}),
            // Non-string server_name / certificate_path must error.
            json!({"enabled": true, "server_name": 123}),
            json!({"enabled": true, "certificate_path": 123}),
        ];
        for tls_val in must_reject {
            assert!(
                build_outbound(&make(tls_val.clone()), &reg).is_err(),
                "expected error for tls={tls_val}"
            );
        }
        // Non-object tls itself must error.
        assert!(build_outbound(&make(json!(true)), &reg).is_err());
    }

    #[test]
    fn test_build_outbound_strict_fields_and_overflow() {
        let reg = Registry::default();
        let base = || {
            json!({
                "type": "naive",
                "tag": "n",
                "server": "example.com",
                "server_port": 443,
                "tls": {"enabled": true}
            })
        };

        // quic non-bool
        for bad in [json!("true"), json!(1), json!([])] {
            let mut cfg = base();
            cfg["quic"] = bad.clone();
            assert!(build_outbound(&cfg, &reg).is_err(), "quic={bad}");
        }

        // insecure_concurrency: negative / float / string -> err; >1024 -> ok (no arbitrary cap)
        for bad in [json!(-1), json!(1.5), json!(2.0), json!("4"), json!(true)] {
            let mut cfg = base();
            cfg["insecure_concurrency"] = bad.clone();
            assert!(
                build_outbound(&cfg, &reg).is_err(),
                "insecure_concurrency={bad}"
            );
        }
        let mut high_conc = base();
        high_conc["insecure_concurrency"] = json!(2048);
        assert!(build_outbound(&high_conc, &reg).is_ok());

        // Receive windows: types, negative, overflow, and 0 (unset)
        for field in [
            "stream_receive_window",
            "connection_receive_window",
            "quic_session_receive_window",
        ] {
            for bad in [
                json!(-1),
                json!(1.5),
                json!(true),
                json!("-5MB"),
                json!("99999999999999999999GB"),
            ] {
                let mut cfg = base();
                cfg[field] = bad.clone();
                assert!(build_outbound(&cfg, &reg).is_err(), "{field}={bad}");
            }
            let mut zero_cfg = base();
            zero_cfg[field] = json!(0);
            assert!(build_outbound(&zero_cfg, &reg).is_ok(), "{field}=0");
        }
        // H2 window > 2GiB-1 overflows RFC 7540 limit -> error
        let mut h2_ovf = base();
        h2_ovf["stream_receive_window"] = json!("4GB");
        assert!(build_outbound(&h2_ovf, &reg).is_err());

        // Huge duration must return Err without panicking.
        assert!(parse_duration_str("999999999999999999999999999999999h").is_err());
        let mut huge_rot = base();
        huge_rot["connection_rotation_interval"] = json!("999999999999999999999999999999h");
        assert!(build_outbound(&huge_rot, &reg).is_err());

        // Non-string username / password / detour -> error
        for field in ["username", "password", "detour"] {
            for bad in [json!(123), json!(true), json!([]), json!({})] {
                let mut cfg = base();
                cfg[field] = bad.clone();
                assert!(build_outbound(&cfg, &reg).is_err(), "{field}={bad}");
            }
        }

        // multiplex enabled / non-bool / non-object -> error; disabled -> ok
        for bad_mux in [
            json!({"enabled": true}),
            json!({"enabled": "true"}),
            json!(true),
            json!("smux"),
        ] {
            let mut cfg = base();
            cfg["multiplex"] = bad_mux.clone();
            assert!(build_outbound(&cfg, &reg).is_err(), "multiplex={bad_mux}");
        }
        let mut disabled_mux = base();
        disabled_mux["multiplex"] = json!({"enabled": false});
        assert!(build_outbound(&disabled_mux, &reg).is_ok());

        // server_port 0 or > 65535 -> error
        for bad_port in [
            json!(0),
            json!(65537),
            json!(70000),
            json!("443"),
            json!(""),
        ] {
            let mut cfg = base();
            cfg["server_port"] = bad_port.clone();
            assert!(
                build_outbound(&cfg, &reg).is_err(),
                "server_port={bad_port}"
            );
        }

        // Default-like wrong types on resolve_inbound_tls_pems / tls_alpn_strings / inbound listen_port wrap
        assert!(resolve_inbound_tls_pems(&json!({"server_name": false}))
            .unwrap_err()
            .to_string()
            .contains("server_name"));
        assert!(tls_alpn_strings(&json!({"alpn": false}))
            .unwrap_err()
            .to_string()
            .contains("alpn"));
        assert!(tls_alpn_strings(&json!({"alpn": [0]}))
            .unwrap_err()
            .to_string()
            .contains("alpn"));
        assert!(validate_inbound(&json!({
            "type": "naive",
            "listen": "127.0.0.1",
            "listen_port": 65537,
            "users": [{"username": "u", "password": "p"}]
        }))
        .unwrap_err()
        .to_string()
        .contains("listen_port"));
        assert!(validate_inbound(&json!({
            "type": "naive",
            "listen": "127.0.0.1",
            "listen_port": 443,
            "users": [{"username": "u", "password": "p"}],
            "tls": {"enabled": false, "server_name": false}
        }))
        .unwrap_err()
        .to_string()
        .contains("server_name"));
    }

    #[test]
    fn test_parse_authority_dest_and_encode_uot_addr() {
        // Valid authorities
        assert_eq!(
            parse_authority_dest("example.com:443").unwrap(),
            Addr::Domain("example.com".into(), 443)
        );
        assert_eq!(
            parse_authority_dest("example.com").unwrap(),
            Addr::Domain("example.com".into(), 443)
        );
        assert_eq!(
            parse_authority_dest("127.0.0.1:8080").unwrap(),
            Addr::Socket("127.0.0.1:8080".parse().unwrap())
        );
        assert_eq!(
            parse_authority_dest("[::1]:443").unwrap(),
            Addr::Socket("[::1]:443".parse().unwrap())
        );
        assert_eq!(
            parse_authority_dest("[::1]").unwrap(),
            Addr::Socket("[::1]:443".parse().unwrap())
        );
        let max_host = "a".repeat(253);
        assert!(parse_authority_dest(&format!("{max_host}:443")).is_ok());

        // Malformed authorities must error
        let over_host = format!("{}:443", "a".repeat(254));
        for bad in [
            "",
            "   ",
            ":",
            ":443",
            "example.com:",
            "a:b:80",
            "::1",
            "2001:db8::1",
            "[::1",
            "[127.0.0.1]:443",
            "127.0.0.1:0",
            "[::1]:0",
            "example.com:0",
            "example.com:65536",
            "example.com:99999",
            "bad host:443",
            "bad/host:443",
            over_host.as_str(),
        ] {
            assert!(
                parse_authority_dest(bad).is_err(),
                "expected error for authority '{bad}'"
            );
        }

        // encode_uot_addr: 255-byte domain succeeds, 256-byte domain errors (no silent truncation)
        let ok_dom = Addr::Domain("d".repeat(255), 53);
        let enc = encode_uot_addr(&ok_dom).unwrap();
        assert_eq!(enc[0], 0x02);
        assert_eq!(enc[1], 255);
        assert_eq!(enc.len(), 1 + 1 + 255 + 2);

        let too_long = Addr::Domain("d".repeat(256), 53);
        assert!(encode_uot_addr(&too_long).is_err());
    }

    #[tokio::test]
    async fn test_zero_cap_read_buf_and_h2_empty_data_guard() {
        use std::future::poll_fn;

        // 1. PaddingStream poll_read with zero-capacity ReadBuf -> Ok(()), not UnexpectedEof
        let (mut raw_w, raw_r) = tokio::io::duplex(256);
        let mut ps = PaddingStream::new(raw_r);
        // Write a framed payload of 5 bytes with 2 padding bytes, then close writer.
        let mut frame = Vec::new();
        frame.extend_from_slice(&5u16.to_be_bytes());
        frame.push(2);
        frame.extend_from_slice(b"hello");
        frame.extend_from_slice(&[0, 0]);
        raw_w.write_all(&frame).await.unwrap();
        raw_w.shutdown().await.unwrap();

        // Zero-cap read at frame boundary
        let mut empty = [];
        poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut empty);
            Pin::new(&mut ps).poll_read(cx, &mut rb)
        })
        .await
        .unwrap();

        // Read 2 bytes so stream is mid-payload (`read_remaining == 3`)
        let mut part = [0u8; 2];
        ps.read_exact(&mut part).await.unwrap();
        assert_eq!(&part, b"he");

        // Zero-cap read mid-payload must still return Ok(()), not UnexpectedEof
        poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut empty);
            Pin::new(&mut ps).poll_read(cx, &mut rb)
        })
        .await
        .unwrap();

        let mut rest = Vec::new();
        ps.read_to_end(&mut rest).await.unwrap();
        assert_eq!(&rest, b"llo");

        // 2. H3DataStream poll_read with zero-capacity ReadBuf -> Ok(()), not UnexpectedEof
        let (cert_pem, key_pem) = gen_test_cert();
        let cfg = parse_inbound_config(&json!({
            "type": "naive",
            "tag": "h3-zcap",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "network": "udp",
            "users": [{"username": "u", "password": "p"}],
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
        }))
        .unwrap();
        let sc = build_h3_server_config(&cfg, &cert_pem, &key_pem).unwrap();
        let srv_ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), Some(sc)).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let inc = srv_ep.accept().await.unwrap();
            let conn = inc.await.unwrap();
            let (mut s, _r) = conn.accept_bi().await.unwrap();
            let mut data_frame = Vec::new();
            put_varint(&mut data_frame, 0x00);
            put_varint(&mut data_frame, 5);
            data_frame.extend_from_slice(b"world");
            s.write_all(&data_frame).await.unwrap();
            let _ = s.finish();
            // Keep conn alive until client finishes reading
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let mut roots = rustls::RootCertStore::empty();
        for cert in decode_pem_certs(&cert_pem).unwrap() {
            roots.add(cert).unwrap();
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(quic_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let qcfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut cli_ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        cli_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcfg)));
        let cli_conn = cli_ep
            .connect(srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut send, recv) = cli_conn.open_bi().await.unwrap();
        // QUIC open_bi() is lazy until a frame is sent; finish client send half so server accept_bi() fires.
        let _ = send.finish();
        let mut h3s = H3DataStream::new(send, recv, None, None);

        // Zero-cap read before reading DATA
        poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut empty);
            Pin::new(&mut h3s).poll_read(cx, &mut rb)
        })
        .await
        .unwrap();

        let mut h3_part = [0u8; 2];
        h3s.read_exact(&mut h3_part).await.unwrap();
        assert_eq!(&h3_part, b"wo");

        // Zero-cap read mid-DATA frame must return Ok(()), not UnexpectedEof
        poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut empty);
            Pin::new(&mut h3s).poll_read(cx, &mut rb)
        })
        .await
        .unwrap();

        let mut h3_rest = Vec::new();
        h3s.read_to_end(&mut h3_rest).await.unwrap();
        assert_eq!(&h3_rest, b"rld");
        srv_task.abort();

        // 3. H2Stream zero-cap ReadBuf + empty DATA frames terminate cleanly (no busy-loop)
        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        let h2_srv = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s_io).await.unwrap();
            if let Some(Ok((_req, mut respond))) = conn.accept().await {
                let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                let _ = send.send_data(Bytes::new(), false);
                let _ = send.send_data(Bytes::from_static(b"ok"), false);
                let _ = send.send_data(Bytes::new(), true);
            }
            while conn.accept().await.is_some() {}
        });
        let (mut sr, h2_c) = h2::client::handshake(c_io).await.unwrap();
        let h2_drv = tokio::spawn(async move {
            let _ = h2_c.await;
        });
        sr = sr.ready().await.unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("http://localhost/")
            .body(())
            .unwrap();
        let (rf, send) = sr.send_request(req, false).unwrap();
        let resp = rf.await.unwrap();
        let mut h2s = H2Stream::new(resp.into_body(), send);
        poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut empty);
            Pin::new(&mut h2s).poll_read(cx, &mut rb)
        })
        .await
        .unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), h2s.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"ok");
        h2_drv.abort();
        h2_srv.abort();
    }

    #[test]
    fn test_parse_basic_auth_multibyte_no_panic() {
        assert!(parse_basic_auth("abcde\u{e9}x").is_none());
        assert!(parse_basic_auth("basic dTpw").is_some());
    }

    #[test]
    fn test_qpack_huffman_static_and_illegal_indexes() {
        // Huffman-coded literal name "www.example.com" (RFC 7541 App. C
        // Huffman bytes), plain value "v": prefix RIC=0/base=0, literal
        // field line with literal name (001 N=0 H=1, 3-bit name length).
        let mut payload = vec![0x00, 0x00, 0x2f, 0x05];
        payload.extend_from_slice(&[
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ]);
        payload.extend_from_slice(&[0x01, b'v']);
        let got = qpack_decode(&payload).unwrap();
        assert_eq!(got, vec![("www.example.com".to_string(), "v".to_string())]);

        // Static-table indexed field line: 0xd1 = :method GET (index 17).
        let got = qpack_decode(&[0x00, 0x00, 0xd1]).unwrap();
        assert_eq!(got, vec![(":method".to_string(), "GET".to_string())]);

        // Illegal static index far beyond the 99-entry table.
        assert!(qpack_decode(&[0x00, 0x00, 0xff, 0xff, 0x7f]).is_err());
        // Dynamic-table index with advertised capacity 0.
        assert!(qpack_decode(&[0x00, 0x00, 0x80]).is_err());
        // Required Insert Count > 0 with capacity 0: blocked => error,
        // never silently treated as an empty/absent header section.
        assert!(qpack_decode(&[0x02, 0x00, 0xd1]).is_err());
        // Huffman string containing the EOS symbol (0xff...) is invalid.
        assert!(qpack_decode(&[0x00, 0x00, 0x29, 0xff, 0x01, b'v']).is_err());
        // Truncated literal value.
        assert!(qpack_decode(&[0x00, 0x00, 0x21, b'x', 0x05, b'v']).is_err());
    }

    #[test]
    fn test_qpack_field_section_validity() {
        // Uppercase field name (literal, plain): malformed in HTTP/3.
        let mut p = vec![0x00, 0x00, 0x26];
        p.extend_from_slice(b"X-Test");
        p.extend_from_slice(&[0x01, b'v']);
        assert!(qpack_decode(&p)
            .unwrap_err()
            .to_string()
            .contains("field name"));
        // Non-UTF-8 value must not be lossy-converted.
        assert!(qpack_decode(&[0x00, 0x00, 0x21, b'x', 0x01, 0xff]).is_err());
        // Duplicate pseudo-header.
        let dup = qpack_encode(&[
            (":status".into(), "200".into()),
            (":status".into(), "404".into()),
        ]);
        assert!(qpack_decode(&dup)
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
        // Pseudo-header after a regular field.
        let late = qpack_encode(&[
            ("padding".into(), "x".into()),
            (":status".into(), "200".into()),
        ]);
        assert!(qpack_decode(&late).is_err());
        // Connection-specific fields and bad `te`.
        for (n, v) in [
            ("connection", "close"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("te", "gzip"),
        ] {
            let enc = qpack_encode(&[(n.into(), v.into())]);
            assert!(qpack_decode(&enc).is_err(), "{n} must be rejected");
        }
        let ok = qpack_encode(&[("te".into(), "trailers".into())]);
        assert!(qpack_decode(&ok).is_ok());
    }

    #[test]
    fn test_h3_settings_validation() {
        assert!(validate_h3_settings(&h3_settings_payload()).is_ok());
        // GREASE/unknown identifiers are ignored.
        let mut grease = Vec::new();
        put_varint(&mut grease, 0x21);
        put_varint(&mut grease, 12345);
        assert!(validate_h3_settings(&grease).is_ok());
        // Duplicate identifier.
        let mut dup = Vec::new();
        put_varint(&mut dup, 0x01);
        put_varint(&mut dup, 0);
        put_varint(&mut dup, 0x01);
        put_varint(&mut dup, 0);
        assert!(validate_h3_settings(&dup).is_err());
        // HTTP/2-reserved identifier.
        let mut reserved = Vec::new();
        put_varint(&mut reserved, 0x03);
        put_varint(&mut reserved, 100);
        assert!(validate_h3_settings(&reserved).is_err());
        // Boolean setting out of range.
        let mut boolean = Vec::new();
        put_varint(&mut boolean, 0x08);
        put_varint(&mut boolean, 2);
        assert!(validate_h3_settings(&boolean).is_err());
        // Truncated pair.
        assert!(validate_h3_settings(&[0x01]).is_err());
    }

    #[tokio::test]
    async fn test_h3_read_headers_rejects_control_and_reserved_frames() {
        for ty in [0x02u64, 0x03, 0x04, 0x06, 0x07, 0x08, 0x09, 0x0d] {
            let mut wire = h3_frame(ty, b"x");
            wire.extend_from_slice(&h3_frame(
                0x01,
                &qpack_encode(&[(":status".into(), "200".into())]),
            ));
            let mut cur = std::io::Cursor::new(wire);
            let err = h3_read_headers(&mut cur).await.unwrap_err();
            assert!(
                err.to_string().contains("frame unexpected"),
                "type {ty:#x}: {err}"
            );
            assert_eq!(h3_stream_error_code(&err), H3_FRAME_UNEXPECTED);
        }
    }

    #[test]
    fn test_decode_prefixed_int() {
        assert_eq!(decode_prefixed_int(&[0x20], 5), Some((0, 1)));
        assert_eq!(decode_prefixed_int(&[0x3f, 0x00], 5), Some((31, 2)));
        assert_eq!(decode_prefixed_int(&[0x3f], 5), None);
        assert_eq!(decode_prefixed_int(&[], 5), None);
    }

    #[tokio::test]
    async fn test_padding_stream_short_write_flush_no_duplicate() {
        struct BudgetWriter {
            buf: Vec<u8>,
            budget: usize,
        }
        impl AsyncWrite for BudgetWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.budget == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let n = self.budget.min(data.len());
                self.buf.extend_from_slice(&data[..n]);
                self.budget -= n;
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let waker = futures_noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut ps = PaddingStream::new(BudgetWriter {
            buf: Vec::new(),
            budget: 2,
        });
        // Short write: payload is accepted into the frame queue even though
        // only 2 wire bytes went out; it must not be reported again later.
        assert!(matches!(
            Pin::new(&mut ps).poll_write(&mut cx, b"hello"),
            Poll::Ready(Ok(5))
        ));
        // A second write while the queue cannot drain is Pending and does
        // not consume/report the new payload.
        assert!(matches!(
            Pin::new(&mut ps).poll_write(&mut cx, b"world"),
            Poll::Pending
        ));
        // Flush drains exactly the first frame, once.
        ps.inner.budget = 1024;
        assert!(matches!(
            Pin::new(&mut ps).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let wire = ps.inner.buf.clone();
        assert_eq!(u16::from_be_bytes([wire[0], wire[1]]), 5);
        assert_eq!(&wire[3..8], b"hello");
        assert_eq!(wire.len(), 3 + 5 + wire[2] as usize, "exactly one frame");
        // Retry of the second payload now frames it exactly once.
        assert!(matches!(
            Pin::new(&mut ps).poll_write(&mut cx, b"world"),
            Poll::Ready(Ok(5))
        ));
        let wire = &ps.inner.buf;
        let second = 3 + 5 + wire[2] as usize;
        assert_eq!(&wire[second + 3..second + 8], b"world");
    }

    fn futures_noop_waker() -> std::task::Waker {
        std::task::Waker::noop().clone()
    }

    #[tokio::test]
    async fn test_h3_critical_streams_partial_failure_is_error() {
        // Peer grants only ONE uni stream: control opens, QPACK encoder
        // cannot. open_h3_critical_streams must return Err (partial
        // establishment is fatal), never a 1-of-3 stream set that callers
        // then treat as a healthy HTTP/3 connection.
        let (cert_pem, key_pem) = gen_test_cert();
        let cfg = parse_inbound_config(&json!({
            "type": "naive",
            "tag": "naive-h3-partial",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "network": "udp",
            "users": [{"username": "u", "password": "p"}],
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
        }))
        .unwrap();
        let mut sc = build_h3_server_config(&cfg, &cert_pem, &key_pem).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(1u32.into());
        sc.transport_config(Arc::new(transport));
        let ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), Some(sc)).unwrap();
        let srv_addr = ep.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Some(incoming) = ep.accept().await {
                if let Ok(conn) = incoming.await {
                    let _ = conn.closed().await;
                }
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        for cert in decode_pem_certs(&cert_pem).unwrap() {
            roots.add(cert).unwrap();
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(quic_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let qcfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcfg)));
        let conn = ep.connect(srv_addr, "localhost").unwrap().await.unwrap();

        let err = open_h3_critical_streams(&conn)
            .await
            .expect_err("partial critical-stream establishment must error");
        assert!(
            err.to_string().contains("critical uni stream"),
            "unexpected error: {err}"
        );
        conn.close(H3_INTERNAL_ERROR.into(), b"test done");
        srv.abort();
    }

    #[tokio::test]
    async fn test_h3_peer_control_stream_violations_close_conn() {
        // Raw QUIC client against our H3 inbound: (a) duplicate control
        // stream, (b) first control frame not SETTINGS. Both must close
        // the connection with the RFC 9114 error code, not be drained.
        let (cert_pem, key_pem) = gen_test_cert();
        let (_, udp_addr, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-h3-ctl",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "udp",
                "users": [{"username": "u", "password": "p"}],
                "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
            }),
            udp_echo_router(),
        )
        .await;
        let srv_addr = udp_addr.unwrap();

        async fn raw_conn(cert_pem: &str, srv_addr: SocketAddr) -> quinn::Connection {
            let mut roots = rustls::RootCertStore::empty();
            for cert in decode_pem_certs(cert_pem).unwrap() {
                roots.add(cert).unwrap();
            }
            let mut tls = rustls::ClientConfig::builder_with_provider(quic_crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let qcfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
            let mut ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcfg)));
            // Leak the endpoint so the connection outlives this helper.
            let conn = ep.connect(srv_addr, "localhost").unwrap().await.unwrap();
            std::mem::forget(ep);
            conn
        }

        // (a) duplicate control stream
        let conn = raw_conn(&cert_pem, srv_addr).await;
        let _crit = open_h3_critical_streams(&conn).await.unwrap();
        let mut dup = conn.open_uni().await.unwrap();
        dup.write_all(&[0x00]).await.unwrap();
        let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("duplicate control stream must close the connection");
        match reason {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(
                    close.error_code.into_inner(),
                    H3_STREAM_CREATION_ERROR as u64
                );
            }
            other => panic!("expected ApplicationClosed, got {other:?}"),
        }

        // (b) first control frame is GOAWAY, not SETTINGS
        let conn = raw_conn(&cert_pem, srv_addr).await;
        let mut ctl = conn.open_uni().await.unwrap();
        let mut buf = vec![0x00];
        buf.extend_from_slice(&h3_frame(0x07, &[0x00]));
        ctl.write_all(&buf).await.unwrap();
        let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("missing SETTINGS must close the connection");
        match reason {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code.into_inner(), H3_MISSING_SETTINGS as u64);
            }
            other => panic!("expected ApplicationClosed, got {other:?}"),
        }
        srv.abort();
    }

    #[tokio::test]
    async fn test_h3_request_held_until_peer_settings_then_dispatched() {
        // H3-SETTINGS-NAIVE-01: a request stream that races ahead of
        // the peer control-stream SETTINGS must be held (no auth, no
        // response, no dispatch), then dispatched once SETTINGS
        // arrives; a peer that never sends SETTINGS gets the
        // connection closed with H3_MISSING_SETTINGS.
        let echo_addr = spawn_tcp_echo().await;
        let (cert_pem, key_pem) = gen_test_cert();
        let (_, udp_addr, srv) = start_inbound_for_test(
            json!({
                "type": "naive",
                "tag": "naive-h3-gate",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "udp",
                "users": [{"username": "u", "password": "p"}],
                "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
            }),
            direct_router(),
        )
        .await;
        let srv_addr = udp_addr.unwrap();

        async fn raw_conn(cert_pem: &str, srv_addr: SocketAddr) -> quinn::Connection {
            let mut roots = rustls::RootCertStore::empty();
            for cert in decode_pem_certs(cert_pem).unwrap() {
                roots.add(cert).unwrap();
            }
            let mut tls = rustls::ClientConfig::builder_with_provider(quic_crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let qcfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
            let mut ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), None).unwrap();
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qcfg)));
            // Leak the endpoint so the connection outlives this helper.
            let conn = ep.connect(srv_addr, "localhost").unwrap().await.unwrap();
            std::mem::forget(ep);
            conn
        }

        async fn send_connect(
            conn: &quinn::Connection,
            authority: SocketAddr,
        ) -> (quinn::SendStream, quinn::RecvStream) {
            let (mut send, recv) = conn.open_bi().await.unwrap();
            let headers = vec![
                (":method".to_string(), "CONNECT".to_string()),
                (":authority".to_string(), authority.to_string()),
                ("padding".to_string(), generate_padding_header()),
                (
                    "proxy-authorization".to_string(),
                    format!("Basic {}", B64.encode("u:p")),
                ),
            ];
            send.write_all(&h3_frame(0x01, &qpack_encode(&headers)))
                .await
                .unwrap();
            (send, recv)
        }

        // (a) Request before SETTINGS: held, no response bytes; after
        // SETTINGS the same request is dispatched and answered 200.
        let conn = raw_conn(&cert_pem, srv_addr).await;
        let (_send, mut recv) = send_connect(&conn, echo_addr).await;
        let mut buf = [0u8; 4096];
        let held = tokio::time::timeout(Duration::from_millis(700), recv.read(&mut buf)).await;
        assert!(
            held.is_err(),
            "request must not be dispatched before peer SETTINGS, got {held:?}"
        );
        let mut ctl = conn.open_uni().await.unwrap();
        let mut ctrl = vec![0x00];
        ctrl.extend_from_slice(&h3_frame(0x04, &h3_settings_payload()));
        ctl.write_all(&ctrl).await.unwrap();
        let mut resp = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let status = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "no response after SETTINGS"
            );
            if resp.len() >= 2 {
                let payload_start = 1 + varint_len(resp[1]);
                if resp.len() >= payload_start {
                    let payload_len = decode_varint_exact(&resp[1..payload_start]) as usize;
                    if resp.len() >= payload_start + payload_len {
                        assert_eq!(resp[0], 0x01, "first frame must be HEADERS");
                        let headers =
                            qpack_decode(&resp[payload_start..payload_start + payload_len])
                                .unwrap();
                        break header_get(&headers, ":status").unwrap_or("").to_string();
                    }
                }
            }
            let n = tokio::time::timeout(Duration::from_secs(5), recv.read(&mut buf))
                .await
                .expect("response read timeout")
                .unwrap()
                .expect("response stream closed early");
            resp.extend_from_slice(&buf[..n]);
        };
        assert_eq!(status, "200");
        conn.close(H3_NO_ERROR.into(), b"test done");
        drop(ctl);

        // (b) SETTINGS never arrives: short gate timeout closes the
        // connection with H3_MISSING_SETTINGS, request unserved.
        let cfg = Arc::new(
            parse_inbound_config(&json!({
                "type": "naive",
                "tag": "naive-h3-gate-timeout",
                "listen": "127.0.0.1",
                "listen_port": 0,
                "network": "udp",
                "users": [{"username": "u", "password": "p"}],
                "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem}
            }))
            .unwrap(),
        );
        let sc = build_h3_server_config(&cfg, &cert_pem, &key_pem).unwrap();
        let ep = make_quic_endpoint("127.0.0.1:0".parse().unwrap(), Some(sc)).unwrap();
        let gate_addr = ep.local_addr().unwrap();
        let gate_srv = tokio::spawn(async move {
            if let Some(incoming) = ep.accept().await {
                if let Ok(conn) = incoming.await {
                    handle_h3_conn_with_settings_timeout(
                        conn,
                        cfg,
                        direct_router(),
                        Duration::from_millis(300),
                    )
                    .await;
                }
            }
        });
        let conn = raw_conn(&cert_pem, gate_addr).await;
        let (_send, mut recv) = send_connect(&conn, echo_addr).await;
        let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("missing SETTINGS must close the connection");
        match reason {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(close.error_code.into_inner(), H3_MISSING_SETTINGS as u64);
            }
            other => panic!("expected ApplicationClosed, got {other:?}"),
        }
        // No response was dispatched before the close.
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf)).await {
            Ok(Ok(Some(n))) => panic!("request dispatched without SETTINGS: {n} bytes"),
            Ok(Ok(None)) | Ok(Err(_)) => {}
            Err(_) => panic!("response stream left hanging after conn close"),
        }
        gate_srv.abort();
        srv.abort();
    }
}

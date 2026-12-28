//! v2ray transports (ws / httpupgrade / xhttp / grpc-gun), client + server,
//! implemented from public protocol specs (RFC6455, HTTP/1.1 chunked,
//! Xray xhttp modes, HTTP/2 RFC9113 + gRPC framing).
//!
//! Honest limits:
//! - ws: early data is received (Sec-WebSocket-Protocol) but not sent
//!   (handshake completes before first payload is known).
//! - xhttp: stream-one / stream-up / packet-up in Xray wire format
//!   (session id as path segment, seq segment for packet-up). Extra
//!   connections re-dial TCP+TLS when the caller injected `_tls_cfg`
//!   (vless/trojan do); other callers re-dial plain TCP. HTTP/1.1 only
//!   (no H2/H3 xhttp).
//! - grpc: minimal hand-written HTTP/2 (literal HPACK only, no Huffman
//!   decode, coarse flow control). Interop with real gRPC servers unverified.

use crate::core::{s, u, Addr, BoxStream};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

fn cfg_headers(cfg: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(h) = cfg.get("headers").and_then(|x| x.as_object()) {
        for (k, v) in h {
            match v {
                Value::String(x) => out.push((k.clone(), x.clone())),
                Value::Array(a) => {
                    for x in a.iter().filter_map(|x| x.as_str()) {
                        out.push((k.clone(), x.to_string()));
                    }
                }
                _ => {}
            }
        }
    }
    out
}
fn host_of(cfg: &Value, server: Option<&Addr>) -> String {
    if let Some(h) = s(cfg, "host").filter(|x| !x.is_empty()) {
        return h.to_string();
    }
    for (k, v) in cfg_headers(cfg) {
        if k.eq_ignore_ascii_case("host") {
            return v;
        }
    }
    server
        .map(|a| a.to_string())
        .unwrap_or_else(|| "localhost".into())
}
fn path_of(cfg: &Value) -> String {
    let p = s(cfg, "path").filter(|x| !x.is_empty()).unwrap_or("/");
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

/// Stream that first yields `prefix` bytes, then delegates to inner.
pub struct PrefixStream {
    prefix: io::Cursor<Vec<u8>>,
    inner: BoxStream,
}
impl PrefixStream {
    pub fn new(prefix: Vec<u8>, inner: BoxStream) -> BoxStream {
        if prefix.is_empty() {
            inner
        } else {
            Box::pin(Self {
                prefix: io::Cursor::new(prefix),
                inner,
            })
        }
    }
}
impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            let data = self.prefix.get_ref().clone();
            let pos = self.prefix.position() as usize;
            let n = std::cmp::min(buf.remaining(), data.len() - pos);
            buf.put_slice(&data[pos..pos + n]);
            self.prefix.set_position((pos + n) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Read an HTTP head (up to \r\n\r\n) byte-wise so no body byte is swallowed.
pub async fn read_http_head<R: AsyncRead + Unpin>(stream: &mut R) -> Result<String> {
    // Total deadline, not per-byte: a 1-byte-per-29s drip must not
    // pin the handler (and its pending slot) indefinitely.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = tokio::time::timeout_at(deadline, stream.read(&mut byte))
            .await
            .map_err(|_| anyhow!("http head read deadline"))??;
        if n == 0 {
            return Err(anyhow!("eof reading http head"));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 65536 {
            return Err(anyhow!("http head too large"));
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}
pub fn head_field<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

/// Abort a spawned pump when its guard drops. Dropping a bare
/// JoinHandle detaches the task: a pump blocked reading a silent
/// wire would pin the socket/task forever after the relay that
/// owned the near end has closed (idle/half-close reap).
pub(crate) struct AbortOnDrop(pub tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Near end of a bridged pipe: dropping it (relay finished, timed
/// out, or errored) aborts the pump task, so the wire socket and
/// any sub-pumps it owns are released instead of waiting forever
/// on a silent peer. Half-close is unaffected: shutdown(Write)
/// does not drop the stream.
struct BridgedStream {
    inner: tokio::io::DuplexStream,
    _pump: AbortOnDrop,
}
impl AsyncRead for BridgedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for BridgedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Spawn a bridge task over a duplex pipe; caller gets the near end.
pub fn bridged<F, Fut>(f: F) -> BoxStream
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (near, far) = tokio::io::duplex(65536);
    let pump = tokio::spawn(f(far));
    Box::pin(BridgedStream {
        inner: near,
        _pump: AbortOnDrop(pump),
    })
}

// ---------------- WebSocket (RFC6455) ----------------

async fn ws_write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    opcode: u8,
    payload: &[u8],
    mask: bool,
) -> io::Result<()> {
    let mut head = vec![0x80 | opcode];
    let m = if mask { 0x80 } else { 0 };
    match payload.len() {
        n if n < 126 => head.push(m | n as u8),
        n if n <= 0xffff => {
            head.push(m | 126);
            head.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            head.push(m | 127);
            head.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    if mask {
        let mut key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut key);
        head.extend_from_slice(&key);
        w.write_all(&head).await?;
        let masked: Vec<u8> = payload
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % 4])
            .collect();
        w.write_all(&masked).await
    } else {
        w.write_all(&head).await?;
        w.write_all(payload).await
    }
}

async fn ws_read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<(bool, u8, Vec<u8>, crate::relay::BufferReservation)>> {
    let mut h = [0u8; 2];
    match r.read_exact(&mut h).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let fin = h[0] & 0x80 != 0;
    let opcode = h[0] & 0x0f;
    let masked = h[1] & 0x80 != 0;
    let mut len = (h[1] & 0x7f) as u64;
    if len == 126 {
        len = r.read_u16().await? as u64;
    } else if len == 127 {
        len = r.read_u64().await?;
    }
    // 1MiB: a single frame is fully buffered before delivery, so a
    // 64MiB allowance x 512 established connections is an OOM, not a
    // limit. Legit peers frame at <=64KiB; fragmentation reassembles
    // up to the same bound below.
    if len > 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws frame too large",
        ));
    }
    // Aggregate budget: 1MiB/frame x 512 conns is 512MiB without it.
    let reservation = crate::relay::try_reserve_buffer(len as usize).ok_or_else(|| {
        io::Error::new(io::ErrorKind::OutOfMemory, "global buffer budget exceeded")
    })?;
    let mut key = [0u8; 4];
    if masked {
        r.read_exact(&mut key).await?;
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    if masked {
        for i in 0..payload.len() {
            payload[i] ^= key[i % 4];
        }
    }
    Ok(Some((fin, opcode, payload, reservation)))
}

/// Coalesced global-buffer charge for a reassembly buffer
/// (ws fragments / grpc partial message). Reserving per frame let
/// 1-byte continuation frames stack ~1M zero-charge reservations
/// (small frames are exempt in `try_reserve_buffer`) whose Vec
/// alone was tens of MiB per connection, uncharged. Here the
/// charge grows in 4KiB steps to cover the reassembled length:
/// at most 256 reservations for a 1MiB buffer, and every byte
/// held is charged. `ensure` = false: budget exhausted, caller
/// must close rather than keep reassembling.
struct CoalescedReservation {
    parts: Vec<crate::relay::BufferReservation>,
    charged: usize,
}

impl CoalescedReservation {
    fn new() -> Self {
        Self {
            parts: Vec::new(),
            charged: 0,
        }
    }
    fn ensure(&mut self, needed: usize) -> bool {
        if needed <= self.charged {
            return true;
        }
        let target = needed.div_ceil(4096) * 4096;
        let Some(part) = crate::relay::try_reserve_buffer(target - self.charged) else {
            return false;
        };
        self.parts.push(part);
        self.charged = target;
        true
    }
    fn clear(&mut self) {
        self.parts.clear();
        self.charged = 0;
    }
}

fn ws_bridge(stream: BoxStream, is_client: bool, early: Vec<u8>) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, wire_w) = tokio::io::split(stream);
        let wire_w = Arc::new(tokio::sync::Mutex::new(wire_w));
        if !early.is_empty() {
            let _ = far_w.write_all(&early).await;
        }
        let ww = wire_w.clone();
        let up = AbortOnDrop(tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let mut w = ww.lock().await;
                        let _ = ws_write_frame(&mut *w, 0x8, &[], is_client).await;
                        let _ = w.shutdown().await;
                        break;
                    }
                    Ok(n) => {
                        let mut w = ww.lock().await;
                        if ws_write_frame(&mut *w, 0x2, &buf[..n], is_client)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }));
        let mut frag: Vec<u8> = Vec::new();
        let mut frag_res = CoalescedReservation::new();
        loop {
            match ws_read_frame(&mut wire_r).await {
                Ok(Some((fin, opcode, payload, reservation))) => match opcode {
                    0x8 => break,
                    // Control frames are <=125B by RFC6455; a giant
                    // ping must not be echoed back as a giant pong
                    // (allocation + wire-mutex hold).
                    0x9 if payload.len() > 125 => break,
                    0x9 => {
                        let mut w = wire_w.lock().await;
                        let _ = ws_write_frame(&mut *w, 0xA, &payload, is_client).await;
                    }
                    0xA => {}
                    0x0 | 0x1 | 0x2 => {
                        if frag.len() + payload.len() > 1024 * 1024 {
                            break; // fragmented message too large
                        }
                        // Reassembly copy stays charged to the global
                        // budget until delivered, coalesced in 4KiB
                        // steps (per-frame reservations let 1-byte
                        // continuations stack uncharged). The frame's
                        // own reservation drops after the copy; the
                        // coalesced charge covers the frag buffer.
                        let needed = frag.len() + payload.len();
                        drop(reservation);
                        if !frag_res.ensure(needed) {
                            break;
                        }
                        frag.extend_from_slice(&payload);
                        if fin {
                            if far_w.write_all(&frag).await.is_err() {
                                break;
                            }
                            frag.clear();
                            frag.shrink_to_fit();
                            frag_res.clear();
                        }
                    }
                    _ => break,
                },
                _ => break,
            }
        }
        let _ = far_w.shutdown().await;
        drop(up);
    })
}

async fn ws_client(mut stream: BoxStream, cfg: &Value, server: &Addr) -> Result<BoxStream> {
    let mut key = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    let key_b64 = STANDARD.encode(key);
    let mut path = path_of(cfg);
    if let Some(ed) = u(cfg, "max_early_data") {
        if ed > 0 && !path.contains("ed=") {
            path.push_str(if path.contains('?') { "&ed=" } else { "?ed=" });
            path.push_str(&ed.to_string());
        }
    }
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key_b64}\r\nSec-WebSocket-Version: 13\r\n",
        host_of(cfg, Some(server))
    );
    for (k, v) in cfg_headers(cfg) {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let head = read_http_head(&mut stream).await?;
    if !head.starts_with("HTTP/1.1 101") && !head.starts_with("HTTP/1.0 101") {
        return Err(anyhow!(
            "ws upgrade rejected: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    let mut hasher = Sha1::new();
    hasher.update(key_b64.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let expect = STANDARD.encode(hasher.finalize());
    if let Some(got) = head_field(&head, "sec-websocket-accept") {
        if got != expect {
            return Err(anyhow!("ws accept key mismatch"));
        }
    }
    Ok(ws_bridge(stream, true, Vec::new()))
}

async fn ws_server(mut stream: BoxStream, cfg: &Value) -> Result<BoxStream> {
    let head = read_http_head(&mut stream).await?;
    let key = head_field(&head, "sec-websocket-key")
        .ok_or_else(|| anyhow!("ws: missing Sec-WebSocket-Key"))?
        .to_string();
    let mut early = Vec::new();
    if u(cfg, "max_early_data").unwrap_or(0) > 0 {
        if let Some(p) = head_field(&head, "sec-websocket-protocol") {
            let p = p.split(',').next().unwrap_or("").trim();
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            if let Ok(d) = URL_SAFE_NO_PAD.decode(p) {
                early = d;
            }
        }
    }
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = STANDARD.encode(hasher.finalize());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(ws_bridge(stream, false, early))
}

// ---------------- httpupgrade ----------------

async fn httpupgrade_client(
    mut stream: BoxStream,
    cfg: &Value,
    server: &Addr,
) -> Result<BoxStream> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n",
        path_of(cfg),
        host_of(cfg, Some(server))
    );
    for (k, v) in cfg_headers(cfg) {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    let head = read_http_head(&mut stream).await?;
    if !head.contains(" 101") {
        return Err(anyhow!(
            "httpupgrade rejected: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    Ok(stream)
}

async fn httpupgrade_server(mut stream: BoxStream, _cfg: &Value) -> Result<BoxStream> {
    let _head = read_http_head(&mut stream).await?;
    stream
        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: httpupgrade\r\n\r\n")
        .await?;
    Ok(stream)
}

// ---------------- chunked helpers (xhttp) ----------------

async fn write_chunk<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    w.write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    w.write_all(data).await?;
    w.write_all(b"\r\n").await
}

async fn pump_chunked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, out: &mut W) {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    'outer: loop {
        line.clear();
        loop {
            match r.read(&mut byte).await {
                Ok(0) | Err(_) => break 'outer,
                Ok(_) => {
                    line.push(byte[0]);
                    if line.ends_with(b"\r\n") {
                        break;
                    }
                    if line.len() > 128 {
                        break 'outer;
                    }
                }
            }
        }
        let size_str = String::from_utf8_lossy(&line);
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        if size == 0 {
            let mut tail = Vec::new();
            loop {
                match r.read(&mut byte).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        tail.push(byte[0]);
                        if tail.ends_with(b"\r\n\r\n") || tail == b"\r\n" {
                            break;
                        }
                        if tail.len() > 4096 {
                            break;
                        }
                    }
                }
            }
            break;
        }
        let mut remain = size;
        let mut buf = vec![0u8; 16384];
        while remain > 0 {
            let want = std::cmp::min(remain, buf.len());
            match r.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => break 'outer,
                Ok(n) => {
                    if out.write_all(&buf[..n]).await.is_err() {
                        break 'outer;
                    }
                    remain -= n;
                }
            }
        }
        let mut crlf = [0u8; 2];
        if r.read_exact(&mut crlf).await.is_err() {
            break;
        }
    }
    let _ = out.shutdown().await;
}

async fn pump_to_chunked<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(r: &mut R, w: &mut W) {
    let mut buf = vec![0u8; 16384];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if write_chunk(w, &buf[..n]).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
        }
    }
    let _ = w.write_all(b"0\r\n\r\n").await;
    let _ = w.flush().await;
}

// ---------------- xhttp client/server (Xray wire format) ----------------
//
// Wire format (Xray splithttp/xhttp, default placements):
// - stream-one: single POST {path}, chunked upload, response body download.
// - stream-up:  GET {path}/{session} download + POST {path}/{session}
//   chunked upload, separate connections.
// - packet-up:  GET {path}/{session} download + POST {path}/{session}/{seq}
//   per upload packet (Content-Length body). Most CDN-compatible mode.
// Extra connections (stream-up upload leg, packet-up POSTs) are re-dialed;
// when the caller injected `_tls_cfg`/`_sni` into the transport config
// (vless/trojan dial_wire does), the re-dial repeats TCP+TLS, otherwise it
// is plain TCP (only correct for non-TLS servers).
// Response heads are read lazily inside the download pump: waiting for the
// head before sending the first upload bytes deadlocks against servers/CDNs
// that flush the head only after seeing request body.

fn xhttp_join_path(base: &str, session: &str, seq: Option<u64>) -> String {
    let (path, query) = match base.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (base, None),
    };
    let mut out = format!("{}/{}", path.trim_end_matches('/'), session);
    if let Some(seq) = seq {
        out.push_str(&format!("/{seq}"));
    }
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

fn xhttp_padding_referer(host: &str, path: &str) -> String {
    // Xray default xPadding placement is queryInHeader (Referer), 100-1000.
    let n = 100 + (rand::random::<u32>() % 900) as usize;
    format!("https://{host}{path}?x_padding={}", "X".repeat(n))
}

fn xhttp_req_head(
    method: &str,
    path: &str,
    host: &str,
    cfg: &Value,
    extra: &[(&str, String)],
) -> String {
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\r\n\
         Accept: */*\r\nReferer: {}\r\n",
        xhttp_padding_referer(host, path)
    );
    for (k, v) in cfg_headers(cfg) {
        if !k.eq_ignore_ascii_case("host") {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req
}

async fn xhttp_redial(cfg: &Value, server: &Addr) -> Result<BoxStream> {
    let addr = server.resolve().await?;
    let stream = Box::pin(crate::core::connect_tcp(addr).await?) as BoxStream;
    match cfg.get("_tls_cfg") {
        Some(tls) if !tls.is_null() => {
            let sni = s(cfg, "_sni").unwrap_or("");
            let tls = pin_http1_alpn_for_utls(tls);
            crate::tls_util::tls_client(stream, &tls, sni).await
        }
        _ => Ok(stream),
    }
}

/// Pump an HTTP response body (chunked or raw) to `out`. Head already read.
async fn pump_http_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    out: &mut W,
    head: &str,
) {
    let lower = head.to_lowercase();
    if lower.contains("transfer-encoding:") && lower.contains("chunked") {
        pump_chunked(r, out).await;
    } else if let Some(cl) = lower
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        let mut remain = cl;
        let mut buf = vec![0u8; 16384];
        while remain > 0 {
            let want = std::cmp::min(remain as usize, buf.len());
            match r.read(&mut buf[..want]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    remain -= n as u64;
                }
            }
        }
        let _ = out.flush().await;
        let _ = out.shutdown().await;
    } else {
        let _ = tokio::io::copy(r, out).await;
        let _ = out.flush().await;
        let _ = out.shutdown().await;
    }
}

/// Download pump: read response head lazily, then pump body to far side.
async fn xhttp_download_pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut wire: R,
    far_w: &mut W,
) {
    let head = match read_http_head(&mut wire).await {
        Ok(h) => h,
        Err(_) => return,
    };
    if !head.contains(" 200") {
        return;
    }
    pump_http_body(&mut wire, far_w, &head).await;
}

async fn xhttp_client_stream_one(
    mut stream: BoxStream,
    cfg: &Value,
    server: &Addr,
) -> Result<BoxStream> {
    let host = host_of(cfg, Some(server));
    let req = xhttp_req_head(
        "POST",
        &path_of(cfg),
        &host,
        cfg,
        &[
            ("Content-Type", "application/octet-stream".into()),
            ("Transfer-Encoding", "chunked".into()),
        ],
    );
    stream.write_all(req.as_bytes()).await?;
    Ok(bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (wire_r, mut wire_w) = tokio::io::split(stream);
        // Join, not abort-on-first-EOF: download ending must not
        // truncate a still-flowing upload (half-close), and vice
        // versa. The relay half-close/idle clocks bound a direction
        // whose peer never finishes; dropping the near end aborts
        // the whole bridged pump.
        tokio::join!(
            pump_to_chunked(&mut far_r, &mut wire_w),
            xhttp_download_pump(wire_r, &mut far_w)
        );
    }))
}

async fn xhttp_client_stream_up(
    mut down: BoxStream,
    cfg: &Value,
    server: &Addr,
) -> Result<BoxStream> {
    let session = uuid::Uuid::new_v4().to_string();
    let path = xhttp_join_path(&path_of(cfg), &session, None);
    let host = host_of(cfg, Some(server));
    let get_req = xhttp_req_head("GET", &path, &host, cfg, &[]);
    down.write_all(get_req.as_bytes()).await?;
    let mut up = xhttp_redial(cfg, server).await?;
    let post_req = xhttp_req_head(
        "POST",
        &path,
        &host,
        cfg,
        &[
            ("Content-Type", "application/octet-stream".into()),
            ("Transfer-Encoding", "chunked".into()),
        ],
    );
    up.write_all(post_req.as_bytes()).await?;
    Ok(bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut up_r, mut up_w) = tokio::io::split(up);
        // Drain the POST response leg too: holding it unread hides
        // upload-leg death and lets a chatty server fill its send
        // buffer. Bounded discard; its end does not kill the other
        // directions (join waits for all).
        let drain_up_resp = async move {
            let mut sink = tokio::io::sink();
            let mut limited = tokio::io::AsyncReadExt::take(&mut up_r, 1024 * 1024);
            let _ = tokio::io::copy(&mut limited, &mut sink).await;
        };
        tokio::join!(
            pump_to_chunked(&mut far_r, &mut up_w),
            xhttp_download_pump(down, &mut far_w),
            drain_up_resp
        );
    }))
}

/// Drain one POST response; Ok(true) if connection may be reused.
async fn xhttp_drain_response(stream: &mut BoxStream) -> Result<bool> {
    // Whole-response deadline + body cap below: a server drip-
    // feeding an endless POST response must not pin the upload
    // pump (download progress would keep resetting the relay idle
    // clock, so the relay cannot reap this).
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        xhttp_drain_response_inner(stream),
    )
    .await
    .map_err(|_| anyhow!("xhttp POST response drain timeout"))?
}

async fn xhttp_drain_response_inner(stream: &mut BoxStream) -> Result<bool> {
    let head = read_http_head(stream).await?;
    if !head.contains(" 200") {
        return Err(anyhow!(
            "xhttp POST rejected: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    let lower = head.to_lowercase();
    let mut sink = tokio::io::sink();
    if lower
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|cl| cl > 1024 * 1024)
        .unwrap_or(false)
    {
        return Err(anyhow!("xhttp POST response body too large"));
    }
    if lower.contains("transfer-encoding:") && lower.contains("chunked") {
        pump_chunked(stream, &mut sink).await;
        Ok(!lower.contains("connection: close"))
    } else if let Some(cl) = lower
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        let mut remain = cl;
        let mut buf = vec![0u8; 8192];
        while remain > 0 {
            let want = std::cmp::min(remain as usize, buf.len());
            match stream.read(&mut buf[..want]).await {
                Ok(0) => return Ok(false),
                Ok(n) => remain -= n as u64,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(!lower.contains("connection: close"))
    } else {
        Ok(false)
    }
}

async fn xhttp_client_packet_up(
    mut down: BoxStream,
    cfg: &Value,
    server: &Addr,
) -> Result<BoxStream> {
    let session = uuid::Uuid::new_v4().to_string();
    let base = path_of(cfg);
    let host = host_of(cfg, Some(server));
    let get_path = xhttp_join_path(&base, &session, None);
    let get_req = xhttp_req_head("GET", &get_path, &host, cfg, &[]);
    down.write_all(get_req.as_bytes()).await?;
    let cfg = cfg.clone();
    let server = server.clone();
    Ok(bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        // Join both directions: upload EOF (client half-close) must
        // not abort a still-flowing download, and vice versa.
        let download = async move {
            xhttp_download_pump(down, &mut far_w).await;
        };
        let upload = async move {
        // upload: sequential POSTs, keep-alive reuse, one redial+retry
        let mut conn: Option<BoxStream> = None;
        let mut seq: u64 = 0;
        let mut buf = vec![0u8; 131072];
        'outer: loop {
            let n = match far_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let data = buf[..n].to_vec();
            let mut attempt = 0;
            loop {
                attempt += 1;
                if conn.is_none() {
                    match xhttp_redial(&cfg, &server).await {
                        Ok(c) => conn = Some(c),
                        Err(_) if attempt < 2 => continue,
                        Err(_) => break 'outer,
                    }
                }
                let path = xhttp_join_path(&base, &session, Some(seq));
                let head = xhttp_req_head(
                    "POST",
                    &path,
                    &host,
                    &cfg,
                    &[
                        ("Content-Type", "application/octet-stream".into()),
                        ("Content-Length", data.len().to_string()),
                    ],
                );
                let c = conn.as_mut().unwrap();
                let res = async {
                    c.write_all(head.as_bytes()).await?;
                    c.write_all(&data).await?;
                    c.flush().await?;
                    xhttp_drain_response(c).await
                }
                .await;
                match res {
                    Ok(reuse) => {
                        if !reuse {
                            conn = None;
                        }
                        break;
                    }
                    Err(_) => {
                        conn = None;
                        if attempt >= 2 {
                            break 'outer;
                        }
                    }
                }
            }
            seq = seq.wrapping_add(1);
        }
        // Half-close signal: empty final packet with EOF header, so
        // the server half-closes upstream immediately instead of the
        // peer waiting out the relay half-close clock. Best effort.
        {
            let path = xhttp_join_path(&base, &session, Some(seq));
            let head = xhttp_req_head(
                "POST",
                &path,
                &host,
                &cfg,
                &[
                    ("Content-Type", "application/octet-stream".into()),
                    ("Content-Length", "0".into()),
                    ("X-Xhttp-Eof", "1".into()),
                ],
            );
            for _ in 0..2 {
                if conn.is_none() {
                    match xhttp_redial(&cfg, &server).await {
                        Ok(c) => conn = Some(c),
                        Err(_) => break,
                    }
                }
                let c = conn.as_mut().unwrap();
                let res = async {
                    c.write_all(head.as_bytes()).await?;
                    c.flush().await?;
                    xhttp_drain_response(c).await
                }
                .await;
                match res {
                    Ok(_) => break,
                    Err(_) => conn = None,
                }
            }
        }
        };
        tokio::join!(upload, download);
    }))
}

// ---- xhttp server (stream-one / stream-up / packet-up, standard format) ----
//
// Queue memory bounds (HK2 leak consensus): previously the upload mpsc
// (64 entries), the packet-up reorder map and the download mpsc (64
// entries) had no byte limits at all -- one packet-up session could pin
// ~31MiB (30 queued 1MiB POSTs) and N sessions were unbounded, which on
// a 512MB box needs no "leak" to OOM. Now every queued byte carries an
// RAII reservation against a global budget and a per-session budget:
// - packet-up content-length: reserved before the body is read, so
//   in-flight handler buffers count too; over-budget POSTs get 503
//   and are not queued (client may retry the same seq).
// - packet-up chunked: reserved incrementally, slice by slice, as
//   each chunk's actual size becomes known -- never the 4MiB maximum
//   up front, so a small chunked packet is not refused for budget it
//   would never use, and concurrent chunked posters share fairly.
// - stream-up: each slice is reserved (with backpressure wait, see
//   below) before it is read off the wire.
// - download: the read buffer is covered by the per-session overhead
//   reservation; each queued chunk is reserved before queueing.
// Reservations also count buffer overhead, not just payload: a fixed
// per-session reservation covers the duplex pipe buffers, the
// download read buffer and channel slots for the session's lifetime,
// and each chunk reservation adds XHTTP_CHUNK_OVERHEAD for the Vec
// allocation / channel / reorder-map node. Body Vecs grow with
// reserve_exact so capacity slack stays inside that overhead.
// Backpressure, not killing: stream-up and download reserve with
// `reserve_wait` (notified on release, no polling) and only give up
// after XHTTP_STALL_TIMEOUT with zero budget freed -- a stalled
// consumer tears the session down instead of pinning the budget, but
// a merely slow consumer just slows the producer. Packet-up is the
// exception: it can be refused with 503 and retried, so it never
// waits. A reorder gap that makes no drain progress for
// XHTTP_STALL_TIMEOUT also tears the session down instead of waiting
// for the 900s relay idle clock; the stall check runs *after*
// processing each event, so an event that fills the gap (and drains)
// is never killed by the deadline it just satisfied.
// Body reads have a per-read stall deadline (XHTTP_STALL_TIMEOUT,
// 30s in production): progress resets it, a poster that stops
// mid-body is dropped instead of pinning its reservation/handler.
// Session idle/activity uses a monotonic clock, never wall time.
// Test builds scale the budgets/stall down so unit tests can exercise
// the limits without moving megabytes.

#[cfg(not(test))]
const XHTTP_GLOBAL_QUEUE_BYTES: usize = 32 * 1024 * 1024;
#[cfg(test)]
const XHTTP_GLOBAL_QUEUE_BYTES: usize = 256 * 1024;
#[cfg(not(test))]
const XHTTP_SESSION_QUEUE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(test)]
const XHTTP_SESSION_QUEUE_BYTES: usize = 64 * 1024;
const XHTTP_MAX_SESSIONS: usize = 512;
#[cfg(not(test))]
const XHTTP_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const XHTTP_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);
const XHTTP_SESSION_IDLE: std::time::Duration = std::time::Duration::from_secs(900);
const XHTTP_MAX_POST_BYTES: usize = 4 * 1024 * 1024;
/// Fixed per-session buffer accounting: duplex pipe (2 x 16KiB),
/// download read buffer (16KiB), mpsc slots + reorder-map slack.
#[cfg(not(test))]
const XHTTP_SESSION_OVERHEAD_BYTES: usize = 64 * 1024;
#[cfg(test)]
const XHTTP_SESSION_OVERHEAD_BYTES: usize = 8 * 1024;
/// Per-chunk accounting on top of payload: Vec allocation header and
/// capacity slack, mpsc slot, reorder-map node.
const XHTTP_CHUNK_OVERHEAD_BYTES: usize = 512;
const XHTTP_SLICE_BYTES: usize = 16 * 1024;
/// Anti-drip floor for body transfer: total deadline is the stall
/// timeout plus len/rate (capped), so progress below ~1KiB/s
/// cannot pin a reservation/handler forever by resetting a
/// per-read clock with single bytes.
#[cfg(not(test))]
const XHTTP_MIN_RATE: u64 = 1024;
#[cfg(test)]
const XHTTP_MIN_RATE: u64 = 16384;
fn xhttp_transfer_deadline(len: usize) -> tokio::time::Instant {
    let extra = std::time::Duration::from_secs((len as u64 / XHTTP_MIN_RATE).min(120));
    tokio::time::Instant::now() + XHTTP_STALL_TIMEOUT + extra
}

static XHTTP_QUEUED_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn xhttp_global_notify() -> &'static tokio::sync::Notify {
    static NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();
    NOTIFY.get_or_init(tokio::sync::Notify::new)
}

use crate::relay::monotonic_ms;

/// CAS-add `n` to `counter` iff the result stays within `cap`.
/// Unlike fetch_add-then-rollback this never transiently over-counts
/// (which caused false refusals under concurrency) and cannot
/// overflow past the cap.
fn cas_reserve(counter: &std::sync::atomic::AtomicUsize, n: usize, cap: usize) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    counter
        .try_update(SeqCst, SeqCst, |cur| {
            cur.checked_add(n).filter(|&v| v <= cap)
        })
        .is_ok()
}

fn cas_release(counter: &std::sync::atomic::AtomicUsize, n: usize) {
    use std::sync::atomic::Ordering::SeqCst;
    let _ = counter.try_update(SeqCst, SeqCst, |cur| Some(cur.saturating_sub(n)));
}

#[derive(Clone)]
struct XhttpBudget {
    session_bytes: Arc<std::sync::atomic::AtomicUsize>,
    session_notify: Arc<tokio::sync::Notify>,
}

impl XhttpBudget {
    fn new() -> Self {
        Self {
            session_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            session_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }
    fn try_reserve(&self, n: usize) -> Option<XhttpReservation> {
        if n > XHTTP_SESSION_QUEUE_BYTES || n > XHTTP_GLOBAL_QUEUE_BYTES {
            return None;
        }
        if !cas_reserve(&self.session_bytes, n, XHTTP_SESSION_QUEUE_BYTES) {
            return None;
        }
        if !cas_reserve(&XHTTP_QUEUED_BYTES, n, XHTTP_GLOBAL_QUEUE_BYTES) {
            cas_release(&self.session_bytes, n);
            self.session_notify.notify_one();
            return None;
        }
        Some(XhttpReservation {
            n,
            session_bytes: self.session_bytes.clone(),
            session_notify: self.session_notify.clone(),
        })
    }
    /// Reserve payload + per-chunk buffer overhead.
    fn try_reserve_chunk(&self, payload: usize) -> Option<XhttpReservation> {
        self.try_reserve(payload.saturating_add(XHTTP_CHUNK_OVERHEAD_BYTES))
    }
    /// Backpressure wait (stream-up / download): wait to be notified
    /// of a release instead of dropping bytes (dropping would corrupt
    /// the stream) or killing the session outright. Give up only
    /// after the stall timeout with no budget freed, so a dead/slow
    /// consumer cannot pin the budget forever.
    async fn reserve_wait(&self, n: usize) -> Option<XhttpReservation> {
        // Absolute cap: renewal on progress must not let a waiter
        // starve forever while others repeatedly grab freed budget
        // (dip-rise churn). 10 stall windows is generous for a
        // merely slow consumer; past it the session is torn down.
        let hard_deadline = tokio::time::Instant::now() + XHTTP_STALL_TIMEOUT * 10;
        let mut deadline = tokio::time::Instant::now() + XHTTP_STALL_TIMEOUT;
        // Renewal is earned only by the *blocking* dimension freeing:
        // if this session's own budget is full, churn in other
        // sessions (global used dipping and rising again) must not
        // renew the deadline forever while this session makes no
        // progress. Global freeing only counts when the session
        // itself has room and the global cap is what blocks.
        let mut last_session = self.session_used();
        let mut last_global = Self::global_used();
        loop {
            // Register for notifications *before* trying, so a
            // release racing the failed attempt is not missed.
            let global_notified = xhttp_global_notify().notified();
            tokio::pin!(global_notified);
            let _ = global_notified.as_mut().enable();
            let session_notified = self.session_notify.notified();
            tokio::pin!(session_notified);
            let _ = session_notified.as_mut().enable();
            if let Some(r) = self.try_reserve(n) {
                // Baton: one release wakes one waiter (notify_one),
                // but a large release may fit several. A successful
                // waiter wakes the next one, so the rest do not
                // sleep until the stall deadline with budget free
                // and get their sessions torn down.
                self.session_notify.notify_one();
                xhttp_global_notify().notify_one();
                return Some(r);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            tokio::select! {
                _ = global_notified => {}
                _ = session_notified => {}
                _ = tokio::time::sleep_until(deadline) => {
                    // Final try at the deadline before giving up
                    // (baton on success, as above).
                    let got = self.try_reserve(n);
                    if got.is_some() {
                        self.session_notify.notify_one();
                        xhttp_global_notify().notify_one();
                    }
                    return got;
                }
            }
            let session = self.session_used();
            let global = Self::global_used();
            let session_has_room = session.saturating_add(n) <= XHTTP_SESSION_QUEUE_BYTES;
            if session < last_session || (session_has_room && global < last_global) {
                deadline = (tokio::time::Instant::now() + XHTTP_STALL_TIMEOUT).min(hard_deadline);
                // Baton: this waiter still could not reserve (its
                // chunk is bigger than what freed); wake one other
                // waiter that may fit instead of a thundering herd
                // on every release. last_* updates below stop the
                // same progress re-notifying in a cycle.
                self.session_notify.notify_one();
                xhttp_global_notify().notify_one();
            }
            last_session = session;
            last_global = global;
        }
    }
    fn session_used(&self) -> usize {
        self.session_bytes.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn global_used() -> usize {
        XHTTP_QUEUED_BYTES.load(std::sync::atomic::Ordering::SeqCst)
    }
    async fn reserve_wait_chunk(&self, payload: usize) -> Option<XhttpReservation> {
        self.reserve_wait(payload.saturating_add(XHTTP_CHUNK_OVERHEAD_BYTES))
            .await
    }
}

/// RAII byte reservation: released on drop, wherever the queued chunk
/// dies (consumed, session teardown, duplicate-seq discard, ...).
/// Release notifies `reserve_wait` waiters.
struct XhttpReservation {
    n: usize,
    session_bytes: Arc<std::sync::atomic::AtomicUsize>,
    session_notify: Arc<tokio::sync::Notify>,
}

impl XhttpReservation {
    fn release_excess(&mut self, excess: usize) {
        if excess > 0 {
            self.n -= excess;
            cas_release(&self.session_bytes, excess);
            cas_release(&XHTTP_QUEUED_BYTES, excess);
            self.session_notify.notify_one();
            xhttp_global_notify().notify_one();
        }
    }
    /// Shrink so the reservation covers `payload` + chunk overhead.
    fn shrink_to_payload(&mut self, payload: usize) {
        let target = payload.saturating_add(XHTTP_CHUNK_OVERHEAD_BYTES);
        if target < self.n {
            self.release_excess(self.n - target);
        }
    }
    /// Absorb another reservation from the same budget (chunked
    /// packet-up slices merging into one body reservation). The
    /// absorbed reservation is zeroed so its drop releases nothing.
    fn merge(&mut self, mut other: XhttpReservation) {
        debug_assert!(Arc::ptr_eq(&self.session_bytes, &other.session_bytes));
        self.n += other.n;
        other.n = 0;
    }
}

impl Drop for XhttpReservation {
    fn drop(&mut self) {
        if self.n > 0 {
            cas_release(&self.session_bytes, self.n);
            cas_release(&XHTTP_QUEUED_BYTES, self.n);
            self.session_notify.notify_one();
            xhttp_global_notify().notify_one();
        }
    }
}

enum XhttpServerEvent {
    // seq (u64::MAX = unsequenced), data, byte reservation for `data`
    Upload(u64, Vec<u8>, XhttpReservation),
    /// Upload leg finished (half-close): download may continue.
    Eof,
    /// Packet-up EOF marker sequenced at `seq` (empty final packet):
    /// takes effect only once every packet up to `seq` is delivered,
    /// so a reorder gap cannot half-close the upstream early.
    EofAt(u64),
    /// Stream-up leg dropped without clean EOF: a reconnected leg may
    /// resume upload; only fatal if download already finished.
    UploadLegDropped,
    /// Download leg finished (half-close): upload may continue.
    DownloadDone,
    /// Fatal: tear the whole session down now.
    Kill,
}

struct XhttpSession {
    up_tx: tokio::sync::mpsc::Sender<XhttpServerEvent>,
    down_rx: Option<tokio::sync::mpsc::Receiver<(Vec<u8>, XhttpReservation)>>,
    near: Option<BoxStream>,
    budget: XhttpBudget,
    activity: Arc<std::sync::atomic::AtomicU64>,
    /// Exactly one stream-up upload leg per session: extra legs
    /// would interleave unsequenced uploads, each spawn escaping
    /// the pending quota, and any leg's EOF would kill the session.
    stream_up_taken: Arc<std::sync::atomic::AtomicBool>,
    token: Arc<()>,
}

fn xhttp_session_registry() -> &'static Mutex<HashMap<String, XhttpSession>> {
    static REG: OnceLock<Mutex<HashMap<String, XhttpSession>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dummy_stream() -> BoxStream {
    let (near, far) = tokio::io::duplex(64);
    drop(far);
    Box::pin(near)
}

/// Write with a per-write stall deadline: every successful write
/// resets the clock, a consumer that stops draining entirely is
/// torn down. Flush is bounded too.
async fn xhttp_write_stall<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> bool {
    let deadline = xhttp_transfer_deadline(data.len());
    let mut off = 0;
    while off < data.len() {
        let end = (off + XHTTP_SLICE_BYTES).min(data.len());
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

/// Read exactly `buf.len()` bytes with a per-read stall deadline
/// (progress resets it). `false` = timeout / EOF / error mid-body.
async fn xhttp_read_exact_stall<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> bool {
    // One total deadline for the whole buffer (anti-drip), not a
    // per-read clock a single byte can reset.
    let deadline = xhttp_transfer_deadline(buf.len());
    let mut off = 0;
    while off < buf.len() {
        match tokio::time::timeout_at(deadline, r.read(&mut buf[off..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => off += n,
        }
    }
    true
}

enum ChunkedRead {
    /// One data slice (<= XHTTP_SLICE_BYTES), reservation covers it.
    Slice(Vec<u8>, XhttpReservation),
    /// Clean end of chunked body.
    End,
    /// Over budget: caller may refuse (packet-up 503) -- nothing was
    /// read for this slice, but the connection cannot be reused.
    OverBudget,
    /// Leg dropped cleanly at a chunk boundary (EOF / read error
    /// such as RST before any byte of the next chunk-size line):
    /// everything sent so far
    /// was whole chunks, so a reconnected stream-up leg can
    /// resume where this one stopped.
    Dropped,
    /// Stall timeout / EOF mid-chunk / malformed framing. The
    /// byte stream's position is unknowable: if any slice was
    /// already delivered, a reconnected leg restarting from
    /// scratch would splice duplicates onto delivered bytes.
    Broken,
}

/// Incremental chunked-transfer reader that reserves budget slice by
/// slice as actual chunk sizes become known. `wait` selects
/// backpressure-wait (stream-up) vs refuse-immediately (packet-up).
struct ChunkedBodyReader {
    remaining_in_chunk: usize,
    done: bool,
}

impl ChunkedBodyReader {
    fn new() -> Self {
        Self {
            remaining_in_chunk: 0,
            done: false,
        }
    }

    /// `Ok(line)` = a full CRLF line; `Err(true)` = clean EOF,
    /// read error (e.g. RST), or idle stall before any byte of
    /// the line (leg dropped / went idle exactly at a chunk
    /// boundary -- zero bytes consumed, stream position is
    /// known, a reconnected leg can resume); `Err(false)` =
    /// stall / error / EOF mid-line / overlong.
    async fn read_line<R: AsyncRead + Unpin>(&self, r: &mut R) -> Result<Vec<u8>, bool> {
        let deadline = tokio::time::Instant::now() + XHTTP_STALL_TIMEOUT;
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match tokio::time::timeout_at(deadline, r.read(&mut byte)).await {
                Ok(Ok(1)) => {
                    line.push(byte[0]);
                    if line.ends_with(b"\r\n") {
                        return Ok(line);
                    }
                    if line.len() > 128 {
                        return Err(false);
                    }
                }
                Ok(Ok(0)) => return Err(line.is_empty()),
                // Read error (RST / middlebox reset) at a chunk
                // boundary consumes zero bytes, same as FIN.
                Ok(Err(_)) => return Err(line.is_empty()),
                // Idle stall with nothing of this line read yet.
                Err(_) => return Err(line.is_empty()),
                _ => return Err(false),
            }
        }
    }

    async fn next_slice<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
        budget: &XhttpBudget,
        wait: bool,
    ) -> ChunkedRead {
        if self.done {
            return ChunkedRead::End;
        }
        if self.remaining_in_chunk == 0 {
            let line = match self.read_line(r).await {
                Ok(line) => line,
                // EOF exactly at a chunk boundary: clean drop.
                Err(true) => return ChunkedRead::Dropped,
                Err(false) => return ChunkedRead::Broken,
            };
            let size_str = String::from_utf8_lossy(&line);
            let Some(size) =
                usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16).ok()
            else {
                return ChunkedRead::Broken;
            };
            if size == 0 {
                // Trailer part: lines until an empty line, capped in
                // count and bytes -- each line gets a fresh read
                // deadline, so an endless trailer drip would
                // otherwise pin the handler and its reservation.
                let mut trailer_bytes = 0usize;
                loop {
                    match self.read_line(r).await {
                        Ok(l) if l == b"\r\n" => break,
                        Ok(l) => {
                            trailer_bytes += l.len();
                            if trailer_bytes > 8192 {
                                return ChunkedRead::Broken;
                            }
                        }
                        // Terminal chunk seen and the trailer ends
                        // cleanly at a line boundary (EOF / RST /
                        // stall with zero bytes of the next trailer
                        // line read): all data is delivered, the
                        // upload is complete -- End, not Broken.
                        Err(true) => break,
                        // Trailer cut off mid-line: framing broken.
                        Err(false) => return ChunkedRead::Broken,
                    }
                }
                self.done = true;
                return ChunkedRead::End;
            }
            self.remaining_in_chunk = size;
        }
        let want = self.remaining_in_chunk.min(XHTTP_SLICE_BYTES);
        // Reserve the actual slice size before reading it off the
        // wire: in-flight bytes count, unused budget is not held.
        let reservation = if wait {
            budget.reserve_wait_chunk(want).await
        } else {
            budget.try_reserve_chunk(want)
        };
        let Some(reservation) = reservation else {
            return ChunkedRead::OverBudget;
        };
        let mut buf = vec![0u8; want];
        if !xhttp_read_exact_stall(r, &mut buf).await {
            return ChunkedRead::Broken;
        }
        self.remaining_in_chunk -= want;
        if self.remaining_in_chunk == 0 {
            let mut crlf = [0u8; 2];
            if !xhttp_read_exact_stall(r, &mut crlf).await || &crlf != b"\r\n" {
                return ChunkedRead::Broken;
            }
        }
        ChunkedRead::Slice(buf, reservation)
    }
}

type XhttpSessionHandle = (
    tokio::sync::mpsc::Sender<XhttpServerEvent>,
    Option<tokio::sync::mpsc::Receiver<(Vec<u8>, XhttpReservation)>>,
    Option<BoxStream>,
    XhttpBudget,
    Arc<std::sync::atomic::AtomicU64>,
    Arc<std::sync::atomic::AtomicBool>,
);

/// `None` = session table full or global budget cannot cover the
/// per-session buffer overhead (refuse new session; existing
/// sessions are never evicted).
fn xhttp_server_session(sess: &str, take_down: bool) -> Option<XhttpSessionHandle> {
    let mut reg = xhttp_session_registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = reg.get_mut(sess) {
        let down = if take_down {
            entry.down_rx.take()
        } else {
            None
        };
        return Some((
            entry.up_tx.clone(),
            down,
            entry.near.take(),
            entry.budget.clone(),
            entry.activity.clone(),
            entry.stream_up_taken.clone(),
        ));
    }
    if reg.len() >= XHTTP_MAX_SESSIONS {
        return None;
    }
    let budget = XhttpBudget::new();
    // Count the session's fixed buffers (duplex pipe, download read
    // buffer, channel slots) for its whole lifetime.
    let overhead = budget.try_reserve(XHTTP_SESSION_OVERHEAD_BYTES)?;
    let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<XhttpServerEvent>(64);
    let (down_tx, down_rx) = tokio::sync::mpsc::channel::<(Vec<u8>, XhttpReservation)>(64);
    let (near, far) = tokio::io::duplex(XHTTP_SLICE_BYTES);
    let token = Arc::new(());
    let activity = Arc::new(std::sync::atomic::AtomicU64::new(monotonic_ms()));
    let stream_up_taken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    reg.insert(
        sess.to_string(),
        XhttpSession {
            up_tx: up_tx.clone(),
            down_rx: Some(down_rx),
            near: Some(Box::pin(near)),
            budget: budget.clone(),
            activity: activity.clone(),
            stream_up_taken: stream_up_taken.clone(),
            token: token.clone(),
        },
    );
    let sess_owned = sess.to_string();
    // Last download/upload activity (monotonic ms), for the session
    // idle clock. The consumer task cannot see download progress
    // directly, and a download-only session must not be killed at
    // 900s while bytes are still flowing to the GET leg.
    tokio::spawn(async move {
        let _overhead = overhead; // released when the session ends
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let down_task = AbortOnDrop({
            let budget = budget.clone();
            let activity = activity.clone();
            let up_tx = up_tx.clone();
            tokio::spawn(async move {
                // Read buffer covered by the session overhead
                // reservation; each queued chunk reserves its own.
                let mut buf = vec![0u8; XHTTP_SLICE_BYTES];
                let mut fatal = false;
                loop {
                    match far_r.read(&mut buf).await {
                        Ok(0) | Err(_) => break, // upstream EOF: half-close, upload may continue
                        Ok(n) => {
                            activity.store(monotonic_ms(), std::sync::atomic::Ordering::Relaxed);
                            let Some(mut reservation) = budget.reserve_wait_chunk(n).await else {
                                fatal = true; // budget pinned by a stalled consumer
                                break;
                            };
                            reservation.shrink_to_payload(n);
                            let chunk = (buf[..n].to_vec(), reservation);
                            match tokio::time::timeout(XHTTP_STALL_TIMEOUT, down_tx.send(chunk))
                                .await
                            {
                                Ok(Ok(())) => {
                                    activity.store(
                                        monotonic_ms(),
                                        std::sync::atomic::Ordering::Relaxed,
                                    );
                                }
                                _ => {
                                    fatal = true; // GET leg gone or stalled
                                    break;
                                }
                            }
                        }
                    }
                }
                // Fatal: free the whole session (and its budget)
                // instead of leaving it to the 900s idle clock.
                // Clean EOF is only a download half-close: upload
                // may legitimately continue.
                let _ = up_tx
                    .send(if fatal {
                        XhttpServerEvent::Kill
                    } else {
                        XhttpServerEvent::DownloadDone
                    })
                    .await;
            })
        });
        // upload with packet-up reordering
        let mut next_seq: u64 = 0;
        let mut pending: std::collections::BTreeMap<u64, (Vec<u8>, XhttpReservation)> =
            Default::default();
        let mut last_drain = tokio::time::Instant::now();
        let mut upload_done = false;
        let mut download_done = false;
        let mut pending_eof: Option<u64> = None;
        'session: loop {
            // Tick so stall/idle deadlines are enforced even when no
            // upload event ever arrives again.
            let tick = XHTTP_STALL_TIMEOUT.min(std::time::Duration::from_secs(30));
            let ev = match tokio::time::timeout(tick, up_rx.recv()).await {
                Ok(Some(ev)) => Some(ev),
                Ok(None) => break 'session,
                Err(_) => None,
            };
            // Process the event *before* the stall/idle checks: an
            // event that fills the reorder gap drains pending and
            // refreshes both clocks, and must not be killed by the
            // deadline it just satisfied. A duplicate/non-draining
            // event does not refresh last_drain, so the check below
            // still reaps a genuinely stalled gap.
            if let Some(ev) = ev {
                match ev {
                    XhttpServerEvent::Kill => break 'session,
                    XhttpServerEvent::Eof => {
                        upload_done = true;
                        let _ = far_w.shutdown().await;
                        if download_done {
                            break 'session;
                        }
                    }
                    XhttpServerEvent::EofAt(seq) => {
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
                    XhttpServerEvent::UploadLegDropped => {
                        if download_done {
                            break 'session;
                        }
                    }
                    XhttpServerEvent::DownloadDone => {
                        download_done = true;
                        if upload_done {
                            break 'session;
                        }
                    }
                    XhttpServerEvent::Upload(seq, data, reservation) => {
                        // Activity is credited on delivery below, not
                        // on receipt: duplicate/gap-parked packets
                        // must not keep a zombie session alive.
                        if seq == u64::MAX {
                            if !xhttp_write_stall(&mut far_w, &data).await {
                                break 'session;
                            }
                            last_drain = tokio::time::Instant::now();
                            activity.store(monotonic_ms(), std::sync::atomic::Ordering::Relaxed);
                            drop(reservation);
                        } else if seq < next_seq {
                            // Duplicate / already-delivered seq: discard
                            // now instead of parking it in pending forever.
                            drop((data, reservation));
                        } else {
                            // Gap clock starts when the gap appears:
                            // a first out-of-order packet arriving
                            // long after session creation must not
                            // be reaped instantly on a stale
                            // last_drain from session birth.
                            if pending.is_empty() && seq != next_seq {
                                last_drain = tokio::time::Instant::now();
                            }
                            // Replacing a duplicate pending seq drops the
                            // old chunk and releases its reservation.
                            pending.insert(seq, (data, reservation));
                            while let Some((d, r)) = pending.remove(&next_seq) {
                                if !xhttp_write_stall(&mut far_w, &d).await {
                                    break 'session;
                                }
                                next_seq = next_seq.wrapping_add(1);
                                last_drain = tokio::time::Instant::now();
                                activity
                                    .store(monotonic_ms(), std::sync::atomic::Ordering::Relaxed);
                                drop(r);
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
            if !pending.is_empty() && now.duration_since(last_drain) >= XHTTP_STALL_TIMEOUT {
                tracing::debug!(sess = %sess_owned, pending = pending.len(), "xhttp session reaped: reorder gap stall");
                break 'session;
            }
            let idle_ms =
                monotonic_ms().saturating_sub(activity.load(std::sync::atomic::Ordering::Relaxed));
            if idle_ms >= XHTTP_SESSION_IDLE.as_millis() as u64 {
                tracing::debug!(sess = %sess_owned, "xhttp session reaped: idle");
                break 'session;
            }
        }
        // Dropping pending/up_rx releases every queued reservation.
        drop(pending);
        let _ = far_w.shutdown().await;
        drop(down_task);
        let mut reg = xhttp_session_registry()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if reg
            .get(&sess_owned)
            .map(|e| Arc::ptr_eq(&e.token, &token))
            .unwrap_or(false)
        {
            reg.remove(&sess_owned);
        }
    });
    let Some(entry) = reg.get_mut(sess) else {
        return None;
    };
    let down = if take_down {
        entry.down_rx.take()
    } else {
        None
    };
    Some((
        entry.up_tx.clone(),
        down,
        entry.near.take(),
        entry.budget.clone(),
        entry.activity.clone(),
        entry.stream_up_taken.clone(),
    ))
}

/// Write a terminal HTTP response then drain whatever body the
/// client already sent (bounded) before closing: closing a socket
/// with unread receive data sends RST, which can destroy the
/// 503/413/408 response before the client reads it and breaks
/// packet-up retry-by-seq.
fn xhttp_drain_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(64)))
}

/// Spawn a bounded drain of unread request body, gated by the same
/// drain semaphore as `xhttp_respond_and_drain`: high-frequency
/// packet-up POSTs must not spawn drain tasks/sockets without limit.
/// No permit = close immediately (response already sent; possible
/// RST is the lesser evil vs unbounded tasks).
fn spawn_bounded_drain<R, K>(mut r: R, keep: K, dur: std::time::Duration, buf_size: usize)
where
    R: AsyncRead + Unpin + Send + 'static,
    K: Send + 'static,
{
    let Ok(permit) = xhttp_drain_semaphore().clone().try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        let _keep = keep;
        let mut buf = vec![0u8; buf_size];
        let mut drained = 0usize;
        let deadline = tokio::time::Instant::now() + dur;
        loop {
            match tokio::time::timeout_at(deadline, r.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    drained += n;
                    if drained > 4 * 1024 * 1024 {
                        break;
                    }
                }
            }
        }
    });
}

async fn xhttp_respond_and_drain(mut stream: BoxStream, status: &str) {
    // Bounded write: a client that never reads must not pin the
    // handler (and its pending slot) on a 60-byte response.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        stream
            .write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        stream.flush().await?;
        stream.shutdown().await
    })
    .await;
    // Drain tasks are capped: each holds a socket + 16KiB buffer for
    // up to 2s, and a 503 flood must not spawn them without limit.
    let Ok(_permit) = xhttp_drain_semaphore().clone().try_acquire_owned() else {
        return;
    };
    tokio::spawn(async move {
        let _permit = _permit;
        let mut buf = vec![0u8; 16384];
        let mut drained = 0usize;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    drained += n;
                    if drained > 4 * 1024 * 1024 {
                        break;
                    }
                }
            }
        }
    });
}

async fn xhttp_server(mut stream: BoxStream, cfg: &Value) -> Result<BoxStream> {
    // Head read is stall-bounded too: a slow-loris head must not pin
    // the handler (and its pending slot) indefinitely.
    let head = tokio::time::timeout(XHTTP_STALL_TIMEOUT, read_http_head(&mut stream))
        .await
        .map_err(|_| anyhow!("xhttp: head read stall timeout"))??;
    let first = head.lines().next().unwrap_or("").to_string();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let req_path = parts.next().unwrap_or("/").to_string();
    let is_post = method == "POST";
    let (path_only, query) = match req_path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (req_path.clone(), String::new()),
    };
    let mut session: Option<String> = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("x_session="))
        .map(|s| s.to_string());
    let mut seq: Option<u64> = None;
    if session.is_none() {
        let segs: Vec<&str> = path_only.split('/').filter(|s| !s.is_empty()).collect();
        for (i, seg) in segs.iter().enumerate() {
            if uuid::Uuid::parse_str(seg).is_ok() {
                session = Some(seg.to_string());
                seq = segs.get(i + 1).and_then(|s| s.parse::<u64>().ok());
                break;
            }
        }
    }
    let _ = cfg;
    let Some(sess) = session else {
        if !is_post {
            return Err(anyhow!("xhttp: expected POST for stream-one"));
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await?;
        return Ok(bridged(move |far| async move {
            let (mut far_r, mut far_w) = tokio::io::split(far);
            let (mut wire_r, mut wire_w) = tokio::io::split(stream);
            tokio::join!(
                pump_to_chunked(&mut far_r, &mut wire_w),
                pump_chunked(&mut wire_r, &mut far_w)
            );
        }));
    };

    // Session ids are UUIDs in the path form; the query form must
    // not let a 64KiB head pin a 64KiB registry key x 512 sessions.
    if sess.len() > 128 {
        xhttp_respond_and_drain(stream, "400 Bad Request").await;
        return Ok(dummy_stream());
    }
    let Some((up_tx, down_rx, near, budget, activity, stream_up_taken)) =
        xhttp_server_session(&sess, !is_post)
    else {
        xhttp_respond_and_drain(stream, "503 Service Unavailable").await;
        return Ok(dummy_stream());
    };
    if is_post {
        match seq {
            Some(seq) => {
                // packet-up: read whole body, queue it, ack.
                let lower = head.to_lowercase();
                // Our client's half-close signal: empty final packet
                // with this header (header-gated so a foreign client's
                // empty keepalive packet is not read as EOF).
                let eof_packet = lower.contains("x-xhttp-eof:");
                if lower.contains("transfer-encoding:") && lower.contains("chunked") {
                    // Chunked: reserve incrementally per actual slice
                    // (never the maximum up front), stall-bounded
                    // reads, and ack on the same connection so an
                    // over-budget packet can be retried by seq.
                    let (mut wire_r, mut wire_w) = tokio::io::split(stream);
                    let mut reader = ChunkedBodyReader::new();
                    let mut body: Vec<u8> = Vec::new();
                    let mut reservation: Option<XhttpReservation> = None;
                    let mut status = "200 OK";
                    loop {
                        match reader.next_slice(&mut wire_r, &budget, false).await {
                            ChunkedRead::Slice(data, slice_res) => {
                                if body.len() + data.len() > XHTTP_MAX_POST_BYTES {
                                    // Oversized packet: kill the session
                                    // rather than queue a truncated upload.
                                    let _ = up_tx.send(XhttpServerEvent::Kill).await;
                                    return Ok(near.unwrap_or_else(dummy_stream));
                                }
                                match &mut reservation {
                                    None => reservation = Some(slice_res),
                                    Some(r) => r.merge(slice_res),
                                }
                                body.reserve_exact(data.len());
                                body.extend_from_slice(&data);
                            }
                            ChunkedRead::End => break,
                            ChunkedRead::OverBudget => {
                                status = "503 Service Unavailable";
                                break;
                            }
                            // Packet-up queues nothing until End, so
                            // a dropped/broken packet is simply
                            // not acked and can be retried by seq.
                            ChunkedRead::Broken | ChunkedRead::Dropped => {
                                status = "408 Request Timeout";
                                break;
                            }
                        }
                    }
                    if status == "200 OK" {
                        // Empty body with a full budget: 503 for
                        // retry, never panic on the reservation.
                        let Some(mut res) = reservation.or_else(|| budget.try_reserve_chunk(0))
                        else {
                            let _ = wire_w
                                .write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await;
                            let _ = wire_w.flush().await;
                            return Ok(near.unwrap_or_else(dummy_stream));
                        };
                        // Per-slice overheads were counted while
                        // reading; the queued body needs only one.
                        res.shrink_to_payload(body.len());
                        let queued = tokio::time::timeout(
                            XHTTP_STALL_TIMEOUT,
                            up_tx.send(XhttpServerEvent::Upload(seq, body, res)),
                        )
                        .await;
                        if !matches!(queued, Ok(Ok(()))) {
                            status = "503 Service Unavailable";
                        } else if eof_packet {
                            let _ = up_tx.send(XhttpServerEvent::EofAt(seq)).await;
                        }
                    }
                    let _ = wire_w
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(),
                        )
                        .await;
                    let _ = wire_w.flush().await;
                    let _ = wire_w.shutdown().await;
                    // Drain unread body (over-budget/broken chunked
                    // POST) so close does not RST the 503 away.
                    spawn_bounded_drain(wire_r, wire_w, std::time::Duration::from_secs(2), 16384);
                } else {
                    let cl = lower
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if cl > XHTTP_MAX_POST_BYTES {
                        xhttp_respond_and_drain(stream, "413 Payload Too Large").await;
                        return Ok(near.unwrap_or_else(dummy_stream));
                    }
                    // Reserve before reading so concurrent handlers'
                    // in-flight bodies count against the budget too.
                    let Some(reservation) = budget.try_reserve_chunk(cl) else {
                        xhttp_respond_and_drain(stream, "503 Service Unavailable").await;
                        return Ok(near.unwrap_or_else(dummy_stream));
                    };
                    let mut body = vec![0u8; cl];
                    if cl > 0 && !xhttp_read_exact_stall(&mut stream, &mut body).await {
                        // Poster stalled mid-body: drop the packet
                        // (not queued, seq can be retried), release
                        // the reservation, close the connection.
                        xhttp_respond_and_drain(stream, "408 Request Timeout").await;
                        return Ok(near.unwrap_or_else(dummy_stream));
                    }
                    let queued = tokio::time::timeout(
                        XHTTP_STALL_TIMEOUT,
                        up_tx.send(XhttpServerEvent::Upload(seq, body, reservation)),
                    )
                    .await;
                    let status = if matches!(queued, Ok(Ok(()))) {
                        if eof_packet {
                            let _ = up_tx.send(XhttpServerEvent::EofAt(seq)).await;
                        }
                        "200 OK"
                    } else {
                        "503 Service Unavailable"
                    };
                    let _ = stream
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                        )
                        .await;
                    let _ = stream.flush().await;
                    let _ = stream.shutdown().await;
                    let (stream_r, stream_w) = tokio::io::split(stream);
                    spawn_bounded_drain(
                        stream_r,
                        stream_w,
                        std::time::Duration::from_millis(500),
                        4096,
                    );
                }
            }
            None => {
                if stream_up_taken.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    xhttp_respond_and_drain(stream, "503 Service Unavailable").await;
                    return Ok(near.unwrap_or_else(dummy_stream));
                }
                // stream-up upload leg: chunked body -> session.
                // Backpressure: reserve_wait per slice; the session
                // is only torn down if no budget frees for the whole
                // stall timeout, not on the first full-budget slice.
                let taken = stream_up_taken.clone();
                tokio::spawn(async move {
                    let mut wire = stream;
                    let mut reader = ChunkedBodyReader::new();
                    let mut clean_eof = false;
                    // Kill the session instead of resetting
                    // `taken` for a reconnected leg, which has no
                    // offset and would splice a from-scratch
                    // re-upload onto already-delivered bytes:
                    // server-side stall (budget pinned / session
                    // channel wedged), or broken chunked framing
                    // after any slice was delivered (stream
                    // position unknowable). Only a clean drop at
                    // a chunk boundary -- or breakage before
                    // anything was delivered -- may resume.
                    let mut fatal = false;
                    let mut delivered_any = false;
                    loop {
                        match reader.next_slice(&mut wire, &budget, true).await {
                            ChunkedRead::Slice(data, reservation) => {
                                let sent = tokio::time::timeout(
                                    XHTTP_STALL_TIMEOUT,
                                    up_tx.send(XhttpServerEvent::Upload(
                                        u64::MAX,
                                        data,
                                        reservation,
                                    )),
                                )
                                .await;
                                if !matches!(sent, Ok(Ok(()))) {
                                    fatal = true;
                                    break;
                                }
                                delivered_any = true;
                            }
                            ChunkedRead::End => {
                                clean_eof = true;
                                break;
                            }
                            // reserve_wait already waited the full
                            // stall timeout: consumer is dead/stalled.
                            ChunkedRead::OverBudget => {
                                fatal = true;
                                break;
                            }
                            ChunkedRead::Broken => {
                                fatal = delivered_any;
                                break;
                            }
                            ChunkedRead::Dropped => break,
                        }
                    }
                    if clean_eof {
                        let _ = up_tx.send(XhttpServerEvent::Eof).await;
                    } else if fatal {
                        let _ = up_tx.send(XhttpServerEvent::Kill).await;
                    } else {
                        // Leg dropped at a chunk boundary (or
                        // broke before delivering anything): allow
                        // a reconnected stream-up leg to resume
                        // instead of 503ing it forever, and do not
                        // fake an upload EOF.
                        taken.store(false, std::sync::atomic::Ordering::SeqCst);
                        let _ = up_tx.send(XhttpServerEvent::UploadLegDropped).await;
                    }
                });
            }
        }
    } else {
        // download leg (GET)
        if let Some(mut down_rx) = down_rx {
            tokio::spawn(async move {
                let mut wire = stream;
                if tokio::time::timeout(
                    XHTTP_STALL_TIMEOUT,
                    wire.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n"),
                )
                .await
                .map(|r| r.is_err())
                .unwrap_or(true)
                {
                    // Head write failed: download leg dead and down_rx
                    // consumed (no reconnect), kill now instead of
                    // pinning session+overhead until 900s idle reap.
                    let _ = up_tx.send(XhttpServerEvent::Kill).await;
                    return;
                }
                let mut stalled = false;
                while let Some((chunk, reservation)) = down_rx.recv().await {
                    let written = tokio::time::timeout(XHTTP_STALL_TIMEOUT, async {
                        write_chunk(&mut wire, &chunk).await?;
                        wire.flush().await
                    })
                    .await;
                    drop(reservation);
                    if !matches!(written, Ok(Ok(()))) {
                        stalled = true;
                        break;
                    }
                    // Download progress refreshes the session idle
                    // clock even while the producer is blocked on
                    // budget/channel (slow GET consumer).
                    activity.store(monotonic_ms(), std::sync::atomic::Ordering::Relaxed);
                }
                if !stalled {
                    let _ = tokio::time::timeout(XHTTP_STALL_TIMEOUT, wire.write_all(b"0\r\n\r\n"))
                        .await;
                }
                // Download half-close in both cases: clean upstream
                // EOF, or a GET leg that stalled past the write
                // deadline (transient slow reader). Upload may
                // continue; if upstream keeps producing, the
                // producer's own budget/channel stall tears the
                // session down. Only the head-write failure above
                // kills outright (download never started).
                let _ = up_tx.send(XhttpServerEvent::DownloadDone).await;
            });
        } else {
            xhttp_respond_and_drain(stream, "503 Service Unavailable").await;
        }
    }
    Ok(near.unwrap_or_else(dummy_stream))
}

// ---------------- grpc (gun) over minimal HTTP/2 ----------------

pub fn h2_frame(typ: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(9 + payload.len());
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    v.push(typ);
    v.push(flags);
    v.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    v.extend_from_slice(payload);
    v
}
pub fn hpack_literal(name: &str, value: &str) -> Vec<u8> {
    let mut v = vec![0x00u8];
    v.push(name.len() as u8);
    v.extend_from_slice(name.as_bytes());
    let mut n = value.len();
    if n < 127 {
        v.push(n as u8);
    } else {
        v.push(127);
        n -= 127;
        while n >= 128 {
            v.push((n % 128) as u8 | 0x80);
            n /= 128;
        }
        v.push(n as u8);
    }
    v.extend_from_slice(value.as_bytes());
    v
}
pub async fn h2_read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<(u8, u8, u32, Vec<u8>, crate::relay::BufferReservation)>> {
    let mut h = [0u8; 9];
    match r.read_exact(&mut h).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | h[2] as usize;
    if len > 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "h2 frame too large",
        ));
    }
    let reservation = crate::relay::try_reserve_buffer(len).ok_or_else(|| {
        io::Error::new(io::ErrorKind::OutOfMemory, "global buffer budget exceeded")
    })?;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    let sid = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
    Ok(Some((h[3], h[4], sid, payload, reservation)))
}
fn grpc_wrap(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(5 + data.len());
    v.push(0);
    v.extend_from_slice(&(data.len() as u32).to_be_bytes());
    v.extend_from_slice(data);
    v
}
fn grpc_unwrap(buf: &mut Vec<u8>, data: &[u8]) -> Vec<Vec<u8>> {
    buf.extend_from_slice(data);
    let mut out = Vec::new();
    loop {
        if buf.len() < 5 {
            break;
        }
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if buf.len() < 5 + len {
            break;
        }
        out.push(buf[5..5 + len].to_vec());
        buf.drain(..5 + len);
    }
    out
}

fn grpc_bridge(stream: BoxStream, is_client: bool, service: String, host: String) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, wire_w) = tokio::io::split(stream);
        let wire_w = Arc::new(tokio::sync::Mutex::new(wire_w));
        let stream_id: u32 = 1;
        {
            let mut w = wire_w.lock().await;
            if is_client {
                let _ = w.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
                let _ = w.write_all(&h2_frame(4, 0, 0, &[])).await;
                let mut hp = Vec::new();
                hp.extend(hpack_literal(":method", "POST"));
                hp.extend(hpack_literal(":scheme", "https"));
                hp.extend(hpack_literal(":path", &format!("/{service}/Tun")));
                hp.extend(hpack_literal(":authority", &host));
                hp.extend(hpack_literal("content-type", "application/grpc"));
                hp.extend(hpack_literal("te", "trailers"));
                let _ = w.write_all(&h2_frame(1, 0x4, stream_id, &hp)).await;
            } else {
                let _ = w.write_all(&h2_frame(4, 0, 0, &[])).await;
            }
        }
        let ww = wire_w.clone();
        let up = AbortOnDrop(tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let mut w = ww.lock().await;
                        let _ = w.write_all(&h2_frame(0, 0x1, stream_id, &[])).await;
                        break;
                    }
                    Ok(n) => {
                        let payload = grpc_wrap(&buf[..n]);
                        let mut w = ww.lock().await;
                        if w.write_all(&h2_frame(0, 0, stream_id, &payload))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }));
        if !is_client {
            let mut preface = [0u8; 24];
            if wire_r.read_exact(&mut preface).await.is_err() {
                drop(up);
                return;
            }
        }
        let mut sent_headers = is_client;
        let mut grpc_buf: Vec<u8> = Vec::new();
        let mut grpc_res = CoalescedReservation::new();
        loop {
            match h2_read_frame(&mut wire_r).await {
                Ok(Some((typ, flags, sid, payload, reservation))) => match typ {
                    0 => {
                        if grpc_buf.len() + payload.len() > 1024 * 1024 {
                            break; // incomplete grpc message too large
                        }
                        // Coalesced charge for the partial-message
                        // buffer (see CoalescedReservation); the
                        // frame reservation drops after unwrap.
                        let needed = grpc_buf.len() + payload.len();
                        drop(reservation);
                        if !grpc_res.ensure(needed) {
                            break;
                        }
                        for msg in grpc_unwrap(&mut grpc_buf, &payload) {
                            if far_w.write_all(&msg).await.is_err() {
                                drop(up);
                                return;
                            }
                        }
                        if grpc_buf.is_empty() {
                            grpc_res.clear();
                            grpc_buf.shrink_to_fit();
                        }
                        let mut w = wire_w.lock().await;
                        let inc = (payload.len() as u32).max(1).to_be_bytes();
                        let _ = w.write_all(&h2_frame(8, 0, 0, &inc)).await;
                        if sid != 0 {
                            let _ = w.write_all(&h2_frame(8, 0, sid, &inc)).await;
                        }
                        if flags & 0x1 != 0 {
                            break;
                        }
                    }
                    1 => {
                        if !sent_headers {
                            sent_headers = true;
                            let mut hp = Vec::new();
                            hp.extend(hpack_literal(":status", "200"));
                            hp.extend(hpack_literal("content-type", "application/grpc"));
                            let mut w = wire_w.lock().await;
                            let _ = w.write_all(&h2_frame(1, 0x4, stream_id, &hp)).await;
                        }
                        if flags & 0x1 != 0 {
                            break;
                        }
                    }
                    4 => {
                        if flags & 0x1 == 0 {
                            let mut w = wire_w.lock().await;
                            let _ = w.write_all(&h2_frame(4, 0x1, 0, &[])).await;
                        }
                    }
                    6 => {
                        // PING payload is exactly 8B; anything else
                        // is not echoed (allocation/lock hold).
                        if flags & 0x1 == 0 && payload.len() == 8 {
                            let mut w = wire_w.lock().await;
                            let _ = w.write_all(&h2_frame(6, 0x1, 0, &payload)).await;
                        }
                    }
                    7 => break,
                    _ => {}
                },
                _ => break,
            }
        }
        let _ = far_w.shutdown().await;
        drop(up);
    })
}

// ---------------- entry points ----------------

fn transport_type(cfg: &Value) -> Option<String> {
    if cfg.is_null() {
        return None;
    }
    s(cfg, "type")
        .filter(|x| !x.is_empty())
        .map(|x| x.to_lowercase())
}

pub(crate) fn is_http1_only_transport(cfg: &Value) -> bool {
    matches!(
        transport_type(cfg).as_deref(),
        Some("ws" | "websocket" | "httpupgrade" | "xhttp" | "splithttp")
    )
}

fn pin_http1_alpn_for_utls(tls_cfg: &Value) -> Value {
    if !crate::tls_util::tls_enabled(tls_cfg)
        || !crate::tls_util::utls_enabled(tls_cfg)
        || crate::reality::reality_enabled(tls_cfg)
        || !crate::tls_util::alpn_list(tls_cfg).is_empty()
    {
        return tls_cfg.clone();
    }
    let mut out = tls_cfg.clone();
    if let Some(obj) = out.as_object_mut() {
        obj.insert(
            "alpn".into(),
            Value::Array(vec![Value::String("http/1.1".into())]),
        );
    }
    out
}

/// Pin `alpn = ["http/1.1"]` when uTLS is enabled with no explicit user ALPN
/// on HTTP/1.1-only transports (`ws`, `httpupgrade`, `xhttp`/`splithttp`),
/// preventing uTLS's default `["h2", "http/1.1"]` from negotiating HTTP/2 on a
/// stream that speaks HTTP/1.1 text.
pub(crate) fn client_tls_for_transport(tls_cfg: &Value, tr_cfg: &Value) -> Value {
    if is_http1_only_transport(tr_cfg) {
        pin_http1_alpn_for_utls(tls_cfg)
    } else {
        tls_cfg.clone()
    }
}

pub async fn wrap_client(stream: BoxStream, cfg: &Value, server: &Addr) -> Result<BoxStream> {
    match transport_type(cfg).as_deref() {
        None => Ok(stream),
        Some("ws") | Some("websocket") => ws_client(stream, cfg, server).await,
        Some("http") => crate::transport_http::client(stream, cfg, server).await,
        Some("httpupgrade") => httpupgrade_client(stream, cfg, server).await,
        Some("xhttp") | Some("splithttp") => match s(cfg, "mode").unwrap_or("auto") {
            "stream-up" => xhttp_client_stream_up(stream, cfg, server).await,
            "packet-up" => xhttp_client_packet_up(stream, cfg, server).await,
            "stream-one" => xhttp_client_stream_one(stream, cfg, server).await,
            // auto (Xray policy, HTTP/1.1): packet-up over TLS (CDN-safe),
            // stream-one for plain/REALITY
            _ => {
                let tls = cfg.get("_tls_cfg");
                let reality = tls
                    .and_then(|t| t.get("reality"))
                    .and_then(|r| r.get("enabled"))
                    .and_then(|e| e.as_bool())
                    .unwrap_or(false);
                let tls_on = tls
                    .and_then(|t| t.get("enabled"))
                    .and_then(|e| e.as_bool())
                    .unwrap_or(false);
                if tls_on && !reality {
                    xhttp_client_packet_up(stream, cfg, server).await
                } else {
                    xhttp_client_stream_one(stream, cfg, server).await
                }
            }
        },
        Some("grpc") => {
            let service = s(cfg, "service_name")
                .filter(|x| !x.is_empty())
                .unwrap_or("GunService")
                .to_string();
            Ok(grpc_bridge(
                stream,
                true,
                service,
                host_of(cfg, Some(server)),
            ))
        }
        Some(other) => Err(anyhow!("unsupported transport type: {other}")),
    }
}

pub async fn wrap_server(stream: BoxStream, cfg: &Value) -> Result<BoxStream> {
    match transport_type(cfg).as_deref() {
        None => Ok(stream),
        Some("ws") | Some("websocket") => ws_server(stream, cfg).await,
        Some("http") => crate::transport_http::server(stream, cfg).await,
        Some("httpupgrade") => httpupgrade_server(stream, cfg).await,
        Some("xhttp") | Some("splithttp") => xhttp_server(stream, cfg).await,
        Some("grpc") => {
            let service = s(cfg, "service_name")
                .filter(|x| !x.is_empty())
                .unwrap_or("GunService")
                .to_string();
            Ok(grpc_bridge(stream, false, service, host_of(cfg, None)))
        }
        Some(other) => Err(anyhow!("unsupported transport type: {other}")),
    }
}

#[cfg(test)]
mod xhttp_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn join_path_formats() {
        assert_eq!(xhttp_join_path("/abc", "sess", None), "/abc/sess");
        assert_eq!(xhttp_join_path("/abc/", "sess", Some(3)), "/abc/sess/3");
        assert_eq!(
            xhttp_join_path("/abc?x=1", "sess", Some(0)),
            "/abc/sess/0?x=1"
        );
    }

    async fn echo_roundtrip(mode: &str) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_cfg = json!({"type":"xhttp","mode":"auto","path":"/xh"});
        tokio::spawn(async move {
            loop {
                let (sock, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                let cfg = server_cfg.clone();
                tokio::spawn(async move {
                    if let Ok(mut s) = wrap_server(Box::pin(sock), &cfg).await {
                        let mut buf = vec![0u8; 16384];
                        loop {
                            match s.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if s.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                    let _ = s.flush().await;
                                }
                            }
                        }
                    }
                });
            }
        });
        let client_cfg = json!({"type":"xhttp","mode":mode,"path":"/xh","host":"localhost"});
        let down = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut client = wrap_client(Box::pin(down), &client_cfg, &Addr::Socket(addr))
            .await
            .unwrap();
        client.write_all(b"hello xhttp").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 11];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"hello xhttp");
        // second write (packet-up seq=1 / stream continues)
        client.write_all(b"second").await.unwrap();
        client.flush().await.unwrap();
        let mut buf2 = [0u8; 6];
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.read_exact(&mut buf2),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf2, b"second");
    }

    #[tokio::test]
    async fn xhttp_packet_up_echo() {
        echo_roundtrip("packet-up").await;
    }

    #[tokio::test]
    async fn xhttp_stream_up_echo() {
        echo_roundtrip("stream-up").await;
    }

    #[tokio::test]
    async fn xhttp_stream_one_echo() {
        echo_roundtrip("stream-one").await;
    }

    #[test]
    fn xhttp_budget_per_session_cap_and_raii_release() {
        // Test-scaled caps: session 64KiB, global 256KiB.
        let budget = XhttpBudget::new();
        let mut held = budget.try_reserve(XHTTP_SESSION_QUEUE_BYTES).unwrap();
        assert!(
            budget.try_reserve(1).is_none(),
            "per-session cap not enforced"
        );
        held.shrink_to_payload(1024);
        let extra = budget.try_reserve(1024).unwrap();
        drop(extra);
        drop(held);
        // RAII: full budget available again after drops.
        let again = budget.try_reserve(XHTTP_SESSION_QUEUE_BYTES).unwrap();
        drop(again);
    }

    async fn xhttp_post_packet(sess: &str, seq: u64, body: &[u8]) -> (String, BoxStream) {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let req = format!(
            "POST /xh/{sess}/{seq} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        client.flush().await.unwrap();
        let near = xhttp_server(Box::pin(server), &json!({"type":"xhttp","path":"/xh"}))
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        (String::from_utf8_lossy(&resp[..n]).into_owned(), near)
    }

    #[tokio::test]
    async fn xhttp_packet_up_over_budget_post_rejected_503() {
        let sess = uuid::Uuid::new_v4().to_string();
        // seq=1 first (gap at 0): body parks in pending, holding its
        // reservation. Fill the whole per-session budget (payload +
        // chunk overhead + session overhead reservation).
        let body = vec![
            b'x';
            XHTTP_SESSION_QUEUE_BYTES
                - XHTTP_SESSION_OVERHEAD_BYTES
                - XHTTP_CHUNK_OVERHEAD_BYTES
        ];
        let (resp, _near) = xhttp_post_packet(&sess, 1, &body).await;
        assert!(resp.contains("200"), "first post should queue: {resp}");
        // Next POST cannot reserve -> 503, not queued.
        let (resp2, _near2) = xhttp_post_packet(&sess, 2, b"y").await;
        assert!(resp2.contains("503"), "over-budget post must 503: {resp2}");
        // Stall reaper (500ms in tests) tears the gapped session down
        // and releases the reservation: registry entry disappears.
        for _ in 0..40 {
            if !xhttp_session_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&sess)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("gapped xhttp session not reaped by stall timeout");
    }

    #[tokio::test]
    async fn xhttp_seq_gap_stall_reaps_session_and_eofs_near() {
        let sess = uuid::Uuid::new_v4().to_string();
        let (resp, mut near) = xhttp_post_packet(&sess, 5, b"abc").await;
        assert!(resp.contains("200"), "{resp}");
        // No seq 0..4 ever arrives: near must EOF within the stall
        // bound instead of hanging until relay idle (900s).
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), near.read(&mut buf))
            .await
            .expect("near not EOFed by stall reaper")
            .unwrap();
        assert_eq!(n, 0);
    }
    #[test]
    fn xhttp_cas_reserve_never_exceeds_cap_under_concurrency() {
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..32 {
            let counter = counter.clone();
            handles.push(std::thread::spawn(move || cas_reserve(&counter, 100, 1000)));
        }
        let ok = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(ok, 10, "CAS reserve admitted past the cap");
        assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 1000);
    }

    #[tokio::test]
    async fn bridged_pump_aborted_when_near_dropped() {
        // Pump blocked forever on a silent wire: dropping the near
        // end (relay close/reap) must abort it, not detach it.
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
        let near = bridged(move |_far| async move {
            struct Guard(Option<tokio::sync::oneshot::Sender<()>>);
            impl Drop for Guard {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }
            let _guard = Guard(Some(done_tx));
            std::future::pending::<()>().await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(near);
        tokio::time::timeout(std::time::Duration::from_secs(2), &mut done_rx)
            .await
            .expect("bridged pump not aborted on near drop")
            .unwrap();
    }

    #[tokio::test]
    async fn xhttp_reserve_wait_renews_on_budget_progress() {
        // Stall timeout is 500ms in tests. Free budget in small
        // steps every 200ms: each release renews the wait, so a
        // reservation that only fits after >500ms still succeeds.
        let budget = XhttpBudget::new();
        let mut held: Vec<XhttpReservation> =
            (0..8).map(|_| budget.try_reserve(8192).unwrap()).collect();
        // Session full (64KiB). Waiter needs 32KiB.
        let waiter_budget = budget.clone();
        let waiter = tokio::spawn(async move { waiter_budget.reserve_wait(32768).await });
        for _ in 0..4 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            drop(held.pop()); // frees 8KiB, renews deadline
        }
        let got = tokio::time::timeout(std::time::Duration::from_secs(3), waiter)
            .await
            .expect("reserve_wait did not finish")
            .unwrap();
        assert!(got.is_some(), "reserve_wait not renewed by progress");
        drop(held);
    }

    #[tokio::test]
    async fn xhttp_reserve_wait_global_churn_does_not_renew_session_full() {
        // Session budget full; another session's global churn must
        // not renew this waiter's stall deadline forever.
        let budget = XhttpBudget::new();
        let _held = budget.try_reserve(XHTTP_SESSION_QUEUE_BYTES).unwrap();
        let waiter = {
            let budget = budget.clone();
            tokio::spawn(async move { budget.reserve_wait_chunk(1024).await })
        };
        let churn = tokio::spawn(async move {
            let other = XhttpBudget::new();
            for _ in 0..20 {
                if let Some(r) = other.try_reserve(8192) {
                    drop(r);
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        });
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("waiter renewed forever by global churn")
            .unwrap();
        assert!(got.is_none());
        churn.abort();
    }

    #[tokio::test]
    async fn xhttp_chunked_trailer_capped() {
        let budget = XhttpBudget::new();
        let mut reader = ChunkedBodyReader::new();
        let mut wire: &[u8] = b"0\r\n";
        // First slice call reads 0-chunk then trailers; feed via duplex.
        let (mut client, mut server) = tokio::io::duplex(65536);
        client.write_all(wire).await.unwrap();
        for _ in 0..200 {
            client
                .write_all(b"X-Trailer: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n")
                .await
                .unwrap();
        }
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.next_slice(&mut server, &budget, false),
        )
        .await
        .expect("trailer drip pinned reader");
        assert!(matches!(res, ChunkedRead::Broken));
        let _ = &mut wire;
    }

    /// Reader that yields `data` then fails every read with a
    /// connection-reset error (RST / middlebox reset shape).
    struct ResetAfter {
        data: Vec<u8>,
        pos: usize,
    }
    impl AsyncRead for ResetAfter {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.pos >= self.data.len() {
                return std::task::Poll::Ready(Err(std::io::Error::from(
                    std::io::ErrorKind::ConnectionReset,
                )));
            }
            let n = (self.data.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn xhttp_chunked_boundary_reset_is_dropped_trailer_reset_is_end() {
        let budget = XhttpBudget::new();
        // RST before any byte of the chunk-size line: clean
        // boundary drop, same as FIN -- reconnect may resume.
        let mut reader = ChunkedBodyReader::new();
        let mut wire = ResetAfter {
            data: Vec::new(),
            pos: 0,
        };
        assert!(matches!(
            reader.next_slice(&mut wire, &budget, false).await,
            ChunkedRead::Dropped
        ));
        // RST after a delivered slice, exactly at the next chunk
        // boundary: still Dropped (must not kill the session).
        let mut reader = ChunkedBodyReader::new();
        let mut wire = ResetAfter {
            data: b"1\r\na\r\n".to_vec(),
            pos: 0,
        };
        assert!(matches!(
            reader.next_slice(&mut wire, &budget, false).await,
            ChunkedRead::Slice(..)
        ));
        assert!(matches!(
            reader.next_slice(&mut wire, &budget, false).await,
            ChunkedRead::Dropped
        ));
        // RST mid size-line: position unknowable, Broken.
        let mut reader = ChunkedBodyReader::new();
        let mut wire = ResetAfter {
            data: b"a".to_vec(),
            pos: 0,
        };
        assert!(matches!(
            reader.next_slice(&mut wire, &budget, false).await,
            ChunkedRead::Broken
        ));
        // Terminal chunk seen, trailer cut at a line boundary
        // (RST or EOF): all data delivered, End.
        for data in [&b"0\r\n"[..], b"0\r\nX-T: y\r\n"] {
            let mut reader = ChunkedBodyReader::new();
            let mut wire = ResetAfter {
                data: data.to_vec(),
                pos: 0,
            };
            assert!(matches!(
                reader.next_slice(&mut wire, &budget, false).await,
                ChunkedRead::End
            ));
            let mut reader = ChunkedBodyReader::new();
            let mut eof: &[u8] = data;
            assert!(matches!(
                reader.next_slice(&mut eof, &budget, false).await,
                ChunkedRead::End
            ));
        }
        // Trailer cut mid-line: Broken.
        let mut reader = ChunkedBodyReader::new();
        let mut wire = ResetAfter {
            data: b"0\r\nX".to_vec(),
            pos: 0,
        };
        assert!(matches!(
            reader.next_slice(&mut wire, &budget, false).await,
            ChunkedRead::Broken
        ));
    }

    #[tokio::test]
    async fn xhttp_session_download_done_does_not_kill_upload() {
        let sess = uuid::Uuid::new_v4().to_string();
        let (up_tx, _down, near, budget, _, _) = xhttp_server_session(&sess, true).unwrap();
        let mut near = near.unwrap();
        up_tx.send(XhttpServerEvent::DownloadDone).await.unwrap();
        let res = budget.try_reserve_chunk(1).unwrap();
        up_tx
            .send(XhttpServerEvent::Upload(0, b"a".to_vec(), res))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        tokio::time::timeout(std::time::Duration::from_secs(2), near.read_exact(&mut buf))
            .await
            .expect("upload killed by download-done")
            .unwrap();
        assert_eq!(&buf, b"a");
        // Both directions done -> session removed.
        up_tx.send(XhttpServerEvent::Eof).await.unwrap();
        for _ in 0..40 {
            if !xhttp_session_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&sess)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("session not removed after both directions done");
    }

    #[tokio::test]
    async fn xhttp_gap_clock_starts_at_gap_not_session_birth() {
        // Create session via GET leg, wait past the 500ms stall
        // timeout, then POST seq=5 (gap): session must survive a
        // fresh stall window from the gap, not die instantly.
        let sess = uuid::Uuid::new_v4().to_string();
        let (mut client, server) = tokio::io::duplex(65536);
        client
            .write_all(format!("GET /xh/{sess} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let _near = xhttp_server(Box::pin(server), &json!({"type":"xhttp","path":"/xh"}))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        let (resp, _near2) = xhttp_post_packet(&sess, 5, b"abc").await;
        assert!(resp.contains("200"), "{resp}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            xhttp_session_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&sess),
            "session reaped on stale gap clock"
        );
    }

    #[tokio::test]
    async fn xhttp_reserve_wait_notified_on_release_and_times_out() {
        let budget = XhttpBudget::new();
        let held = budget.try_reserve(XHTTP_SESSION_QUEUE_BYTES).unwrap();
        let waiter = {
            let budget = budget.clone();
            tokio::spawn(async move { budget.reserve_wait_chunk(1024).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        drop(held); // must notify the waiter, not wait out the stall
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap();
        assert!(got.is_some(), "reserve_wait not woken by release");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(400),
            "reserve_wait woke too slowly: {:?}",
            started.elapsed()
        );
        drop(got);
        // Never freed: gives up after the stall timeout (500ms test).
        let _held = budget.try_reserve(XHTTP_SESSION_QUEUE_BYTES).unwrap();
        let started = std::time::Instant::now();
        assert!(budget.reserve_wait_chunk(1024).await.is_none());
        assert!(started.elapsed() >= std::time::Duration::from_millis(450));
    }

    async fn xhttp_post_chunked(sess: &str, seq: u64, body: &[u8]) -> (String, BoxStream) {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let req = format!(
            "POST /xh/{sess}/{seq} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        client.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        client.flush().await.unwrap();
        let near = xhttp_server(Box::pin(server), &json!({"type":"xhttp","path":"/xh"}))
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        (String::from_utf8_lossy(&resp[..n]).into_owned(), near)
    }

    #[tokio::test]
    async fn xhttp_chunked_packet_up_reserves_incrementally() {
        let sess = uuid::Uuid::new_v4().to_string();
        // Park a seq=1 body leaving only ~4KiB of session budget:
        // far less than the 4MiB max a chunked poster could send.
        let fill = XHTTP_SESSION_QUEUE_BYTES
            - XHTTP_SESSION_OVERHEAD_BYTES
            - XHTTP_CHUNK_OVERHEAD_BYTES
            - 4096;
        let (resp, _near) = xhttp_post_packet(&sess, 1, &vec![b'x'; fill]).await;
        assert!(resp.contains("200"), "{resp}");
        // A small chunked packet must fit in the remaining budget:
        // incremental reservation, not max-size up front.
        let (resp2, _near2) = xhttp_post_chunked(&sess, 2, b"small").await;
        assert!(
            resp2.contains("200"),
            "small chunked packet refused by up-front max reservation: {resp2}"
        );
        // Clean up the gapped session.
        if let Some((up_tx, _, _, _, _, _)) = xhttp_server_session(&sess, false) {
            let _ = up_tx.send(XhttpServerEvent::Kill).await;
        }
    }

    #[tokio::test]
    async fn xhttp_packet_up_body_stall_times_out() {
        let sess = uuid::Uuid::new_v4().to_string();
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        // Declare 100 bytes, send 10, then stall forever.
        client
            .write_all(
                format!(
                    "POST /xh/{sess}/0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n0123456789"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();
        let started = std::time::Instant::now();
        let _near = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            xhttp_server(Box::pin(server), &json!({"type":"xhttp","path":"/xh"})),
        )
        .await
        .expect("stalled body pinned the handler")
        .unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "body stall deadline too slow: {:?}",
            started.elapsed()
        );
        let mut resp = vec![0u8; 128];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let resp = String::from_utf8_lossy(&resp[..n]).into_owned();
        assert!(resp.contains("408"), "expected 408 on body stall: {resp}");
        if let Some((up_tx, _, _, _, _, _)) = xhttp_server_session(&sess, false) {
            let _ = up_tx.send(XhttpServerEvent::Eof).await;
        }
    }

    #[tokio::test]
    async fn xhttp_gap_fill_after_stall_deadline_drains_not_killed() {
        // Stall check must run after processing the event: seq=1
        // parks at t+400ms, seq=0 arrives at t+600ms (past the
        // 500ms stall deadline measured from creation/last drain)
        // and fills the gap -- the session must drain, not die.
        let sess = uuid::Uuid::new_v4().to_string();
        let (up_tx, _down, near, budget, _, _) = xhttp_server_session(&sess, true).unwrap();
        let mut near = near.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let res = budget.try_reserve_chunk(1).unwrap();
        up_tx
            .send(XhttpServerEvent::Upload(1, b"b".to_vec(), res))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let res = budget.try_reserve_chunk(1).unwrap();
        up_tx
            .send(XhttpServerEvent::Upload(0, b"a".to_vec(), res))
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(2), near.read_exact(&mut buf))
            .await
            .expect("gap-filling event was killed by stall check order")
            .unwrap();
        assert_eq!(&buf, b"ab");
        let _ = up_tx.send(XhttpServerEvent::Eof).await;
    }
    #[tokio::test]
    async fn xhttp_stream_up_waits_for_budget_instead_of_killing_session() {
        let sess = uuid::Uuid::new_v4().to_string();
        // Park seq=1 leaving ~4KiB: too little for an 8KiB stream-up
        // slice, enough for the 1-byte seq=0 that drains the gap.
        let fill = XHTTP_SESSION_QUEUE_BYTES
            - XHTTP_SESSION_OVERHEAD_BYTES
            - XHTTP_CHUNK_OVERHEAD_BYTES
            - 4096;
        let (resp, mut near) = xhttp_post_packet(&sess, 1, &vec![b'x'; fill]).await;
        assert!(resp.contains("200"), "{resp}");
        // Stream-up upload leg with an 8KiB chunk: must wait for
        // budget (backpressure), not terminate the session.
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let upload = vec![b'u'; 8192];
        client
            .write_all(
                format!(
                    "POST /xh/{sess} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    upload.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.write_all(&upload).await.unwrap();
        client.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        client.flush().await.unwrap();
        let leg = tokio::spawn(async move {
            xhttp_server(Box::pin(server), &json!({"type":"xhttp","path":"/xh"})).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        // Fill the gap: drains seq0+seq1, freeing the budget the
        // stream-up slice is waiting on (within its stall window).
        let (resp0, _near0) = xhttp_post_packet(&sess, 0, b"a").await;
        assert!(resp0.contains("200"), "{resp0}");
        // near receives "a" + fill + upload, in order.
        let total = 1 + fill + upload.len();
        let mut got = vec![0u8; total];
        tokio::time::timeout(std::time::Duration::from_secs(3), near.read_exact(&mut got))
            .await
            .expect("stream-up slice never delivered after budget freed")
            .unwrap();
        assert_eq!(got[0], b'a');
        assert!(got[1 + fill..].iter().all(|&b| b == b'u'));
        leg.abort();
        drop(client);
    }

    #[tokio::test]
    async fn xhttp_packet_up_eof_packet_half_closes_near() {
        let sess = uuid::Uuid::new_v4().to_string();
        let (resp, mut near) = xhttp_post_packet(&sess, 0, b"hello").await;
        assert!(resp.contains("200"), "{resp}");
        let mut buf = [0u8; 5];
        near.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        // Empty final packet with EOF header at seq=1.
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let req = format!(
            "POST /xh/{sess}/1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nX-Xhttp-Eof: 1\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        let _near2 = xhttp_server(Box::pin(server), &json!({"type":"xhttp","path":"/xh"}))
            .await
            .unwrap();
        // Near must EOF promptly, not wait for relay half-close/idle.
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), near.read(&mut buf))
            .await
            .expect("packet-up EOF did not half-close near")
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn xhttp_reserve_wait_baton_wakes_all_waiters() {
        // One large release wakes one waiter (notify_one); each
        // successful waiter must baton-wake the next, or the rest
        // sleep until the 500ms stall deadline with budget free.
        let budget = XhttpBudget::new();
        let held = budget.try_reserve(XHTTP_SESSION_QUEUE_BYTES).unwrap();
        let mut waiters = Vec::new();
        for _ in 0..4 {
            let b = budget.clone();
            waiters.push(tokio::spawn(async move { b.reserve_wait(8192).await }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(held);
        for w in waiters {
            let got = tokio::time::timeout(std::time::Duration::from_millis(400), w)
                .await
                .expect("waiter slept past release (no baton)")
                .unwrap();
            assert!(got.is_some());
        }
    }

    #[test]
    fn coalesced_reservation_bounds_small_frame_stacking() {
        // 100k one-byte continuations: charge grows in 4KiB steps,
        // reservation count stays tiny instead of one per frame.
        let mut res = CoalescedReservation::new();
        for needed in 1..=100_000usize {
            assert!(res.ensure(needed));
        }
        assert!(res.charged >= 100_000);
        assert!(
            res.parts.len() <= 25,
            "reservations stacked per frame: {}",
            res.parts.len()
        );
        res.clear();
        assert_eq!(res.charged, 0);
        assert!(res.parts.is_empty());
    }

    #[tokio::test]
    async fn xhttp_stream_up_over_budget_kills_session_no_reconnect_splice() {
        let sess = uuid::Uuid::new_v4().to_string();
        let (_up, _down, near, budget, _, _) = xhttp_server_session(&sess, true).unwrap();
        let mut near = near.unwrap();
        // Pin the whole session budget (overhead already reserved).
        let _held = budget
            .try_reserve(XHTTP_SESSION_QUEUE_BYTES - XHTTP_SESSION_OVERHEAD_BYTES)
            .unwrap();
        // Stream-up leg whose first slice can never reserve:
        // reserve_wait stalls out -> OverBudget -> session killed,
        // not reset for a from-scratch reconnect splice.
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let upload = vec![b'u'; 8192];
        client
            .write_all(
                format!(
                    "POST /xh/{sess} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                    upload.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.write_all(&upload).await.unwrap();
        client.write_all(b"\r\n0\r\n\r\n").await.unwrap();
        client.flush().await.unwrap();
        let _ = xhttp_server(Box::pin(server), &json!({"type":"xhttp","path":"/xh"}))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), near.read(&mut buf))
            .await
            .expect("over-budget stream-up did not kill session")
            .unwrap();
        assert_eq!(n, 0, "near must EOF on session kill");
        drop(client);
    }

    #[tokio::test]
    async fn xhttp_get_leg_stall_half_closes_not_kills_upload() {
        let sess = uuid::Uuid::new_v4().to_string();
        let cfg = json!({"type":"xhttp","path":"/xh"});
        // Tiny GET wire buffer: head fits, an 8KiB download chunk
        // stalls the leg past the 500ms write deadline.
        let (mut get_client, get_server) = tokio::io::duplex(1024);
        get_client
            .write_all(format!("GET /xh/{sess} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        get_client.flush().await.unwrap();
        let mut near = xhttp_server(Box::pin(get_server), &cfg).await.unwrap();
        let mut head = [0u8; 128];
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            get_client.read(&mut head),
        )
        .await
        .unwrap()
        .unwrap();
        near.write_all(&vec![b'd'; 8192]).await.unwrap();
        near.flush().await.unwrap();
        // GET leg stalls and half-closes; upload must still work.
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let (resp, _near2) = xhttp_post_packet(&sess, 0, b"a").await;
        assert!(resp.contains("200"), "{resp}");
        let mut buf = [0u8; 1];
        tokio::time::timeout(std::time::Duration::from_secs(2), near.read_exact(&mut buf))
            .await
            .expect("upload killed by GET leg stall")
            .unwrap();
        assert_eq!(&buf, b"a");
        drop(get_client);
    }

    #[tokio::test]
    async fn xhttp_stream_up_leg_reconnect_resumes() {
        let sess = uuid::Uuid::new_v4().to_string();
        let cfg = json!({"type":"xhttp","path":"/xh"});
        // GET download leg creates the session; near is ours to read.
        let (mut get_client, get_server) = tokio::io::duplex(256 * 1024);
        get_client
            .write_all(format!("GET /xh/{sess} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        get_client.flush().await.unwrap();
        let mut near = xhttp_server(Box::pin(get_server), &cfg).await.unwrap();
        // Stream-up leg 1: one chunk, then drop mid-body (broken).
        {
            let (mut client, server) = tokio::io::duplex(256 * 1024);
            client
                .write_all(
                    format!(
                        "POST /xh/{sess} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            client.flush().await.unwrap();
            let _ = xhttp_server(Box::pin(server), &cfg).await.unwrap();
            drop(client);
        }
        let mut buf = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(2), near.read_exact(&mut buf))
            .await
            .expect("first leg data not delivered")
            .unwrap();
        assert_eq!(&buf, b"ab");
        // Give the broken leg task time to reset stream_up_taken.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // Leg 2 must be accepted (not 503 forever) and deliver.
        let (mut client2, server2) = tokio::io::duplex(256 * 1024);
        client2
            .write_all(
                format!(
                    "POST /xh/{sess} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\ncd\r\n0\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client2.flush().await.unwrap();
        let _ = xhttp_server(Box::pin(server2), &cfg).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), near.read_exact(&mut buf))
            .await
            .expect("reconnected stream-up leg did not deliver")
            .unwrap();
        assert_eq!(&buf, b"cd");
        drop(client2);
        drop(get_client);
    }

    #[tokio::test]
    async fn xhttp_stream_up_broken_framing_after_delivery_kills_session() {
        let sess = uuid::Uuid::new_v4().to_string();
        let cfg = json!({"type":"xhttp","path":"/xh"});
        let (mut get_client, get_server) = tokio::io::duplex(256 * 1024);
        get_client
            .write_all(format!("GET /xh/{sess} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        get_client.flush().await.unwrap();
        let mut near = xhttp_server(Box::pin(get_server), &cfg).await.unwrap();
        // Leg: one good chunk (delivered), then malformed
        // chunk-size. Stream position is unknowable, so the
        // session must die instead of resetting `taken` for a
        // from-scratch reconnect that would splice duplicates.
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        client
            .write_all(
                format!(
                    "POST /xh/{sess} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\nzz\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();
        let _ = xhttp_server(Box::pin(server), &cfg).await.unwrap();
        let mut buf = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(2), near.read_exact(&mut buf))
            .await
            .expect("first chunk not delivered")
            .unwrap();
        assert_eq!(&buf, b"ab");
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), near.read(&mut buf))
            .await
            .expect("broken framing after delivery did not kill session")
            .unwrap();
        assert_eq!(n, 0, "near must EOF on session kill");
        drop(client);
        drop(get_client);
    }

    #[tokio::test]
    async fn xhttp_stream_up_broken_before_delivery_allows_reconnect() {
        let sess = uuid::Uuid::new_v4().to_string();
        let cfg = json!({"type":"xhttp","path":"/xh"});
        let (mut get_client, get_server) = tokio::io::duplex(256 * 1024);
        get_client
            .write_all(format!("GET /xh/{sess} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .unwrap();
        get_client.flush().await.unwrap();
        let mut near = xhttp_server(Box::pin(get_server), &cfg).await.unwrap();
        // Leg 1 breaks before delivering anything: a from-scratch
        // reconnect cannot duplicate, so it must be accepted.
        {
            let (mut client, server) = tokio::io::duplex(256 * 1024);
            client
                .write_all(
                    format!(
                        "POST /xh/{sess} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            client.flush().await.unwrap();
            let _ = xhttp_server(Box::pin(server), &cfg).await.unwrap();
            drop(client);
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let (mut client2, server2) = tokio::io::duplex(256 * 1024);
        client2
            .write_all(
                format!(
                    "POST /xh/{sess} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\ncd\r\n0\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client2.flush().await.unwrap();
        let _ = xhttp_server(Box::pin(server2), &cfg).await.unwrap();
        let mut buf = [0u8; 2];
        tokio::time::timeout(std::time::Duration::from_secs(2), near.read_exact(&mut buf))
            .await
            .expect("reconnect after pre-delivery breakage did not deliver")
            .unwrap();
        assert_eq!(&buf, b"cd");
        drop(client2);
        drop(get_client);
    }

    #[test]
    fn utls_http1_transports_pin_alpn_without_breaking_plain_or_explicit() {
        let base_tls = json!({
            "enabled": true,
            "server_name": "example.com",
            "utls": {"enabled": true, "fingerprint": "chrome"}
        });

        // HTTP/1.1-only transports pin alpn=["http/1.1"] when utls enabled & no explicit alpn.
        for ty in ["ws", "websocket", "httpupgrade", "xhttp", "splithttp"] {
            let adjusted = client_tls_for_transport(&base_tls, &json!({"type": ty}));
            assert_eq!(
                crate::tls_util::alpn_list(&adjusted),
                vec![b"http/1.1".to_vec()],
                "expected http/1.1 ALPN pin for transport {ty}"
            );
        }

        // Explicit user ALPN is preserved.
        let explicit = json!({
            "enabled": true,
            "server_name": "example.com",
            "alpn": ["h2"],
            "utls": {"enabled": true, "fingerprint": "chrome"}
        });
        let adjusted = client_tls_for_transport(&explicit, &json!({"type": "ws"}));
        assert_eq!(crate::tls_util::alpn_list(&adjusted), vec![b"h2".to_vec()]);

        // Plain TLS (absent/null/tcp) and grpc (HTTP/2) are NOT pinned to http/1.1.
        for tr in [Value::Null, json!({}), json!({"type": "tcp"}), json!({"type": "grpc"})] {
            let adjusted = client_tls_for_transport(&base_tls, &tr);
            assert!(
                crate::tls_util::alpn_list(&adjusted).is_empty(),
                "unexpected ALPN pin for transport {tr}"
            );
        }

        // Without utls.enabled, TLS config is unchanged.
        let no_utls = json!({"enabled": true, "server_name": "example.com"});
        let adjusted = client_tls_for_transport(&no_utls, &json!({"type": "ws"}));
        assert!(crate::tls_util::alpn_list(&adjusted).is_empty());
    }

    #[tokio::test]
    async fn ws_with_utls_negotiates_http11_not_h2() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        // Server offers h2 ahead of http/1.1, like a real CDN/reverse proxy.
        let server_tls = json!({
            "enabled": true,
            "alpn": ["h2", "http/1.1"],
            "certificate": cert_pem,
            "key": key_pem
        });
        let acceptor = crate::tls_util::tls_acceptor(&server_tls).unwrap().unwrap();
        let (client_end, server_end) = tokio::io::duplex(65536);

        let srv_task = tokio::spawn(async move {
            let tls_stream = acceptor.accept(server_end).await.unwrap();
            assert_eq!(
                tls_stream.get_ref().1.alpn_protocol(),
                Some(b"http/1.1".as_slice()),
                "server must negotiate http/1.1, not h2, for ws+utls"
            );
            let mut ws = wrap_server(Box::pin(tls_stream), &json!({"type": "ws"}))
                .await
                .unwrap();
            let mut buf = [0u8; 5];
            ws.read_exact(&mut buf).await.unwrap();
            ws.write_all(&buf).await.unwrap();
            ws.flush().await.unwrap();
        });

        let tr_cfg = json!({"type": "ws", "path": "/ws", "host": "localhost"});
        let client_tls = client_tls_for_transport(
            &json!({
                "enabled": true,
                "server_name": "localhost",
                "certificate": cert_pem,
                "utls": {"enabled": true, "fingerprint": "chrome"}
            }),
            &tr_cfg,
        );
        let tls_stream = crate::tls_util::tls_client(Box::pin(client_end), &client_tls, "localhost")
            .await
            .unwrap();
        let mut ws = wrap_client(
            tls_stream,
            &tr_cfg,
            &Addr::Domain("localhost".into(), 443),
        )
        .await
        .unwrap();
        ws.write_all(b"hello").await.unwrap();
        ws.flush().await.unwrap();
        let mut got = [0u8; 5];
        ws.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        srv_task.await.unwrap();
    }
}

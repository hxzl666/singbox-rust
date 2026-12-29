//! v2ray transports (ws / httpupgrade / xhttp / grpc-gun), client + server,
//! implemented from public protocol specs (RFC6455, HTTP/1.1 chunked,
//! Xray xhttp modes, HTTP/2 RFC9113 + gRPC framing)
//!
//! Honest limits:
//! - ws: early data is received (Sec-WebSocket-Protocol) but not sent
//!   (handshake completes before first payload is known).
//! - xhttp: delegated to `crate::xhttp` (H1/H2/H3, Xray wire
//!   format and extra parameters).
//! - grpc: minimal hand-written HTTP/2 (literal HPACK only, no Huffman
//!   decode, coarse flow control). Interop with real gRPC servers unverified.

use crate::core::{s, u, Addr, BoxStream};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use serde_json::Value;
use sha1::{Digest, Sha1};

use std::io;
use std::pin::Pin;
use std::sync::Arc;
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
        None | Some("tcp") | Some("raw") => Ok(stream),
        Some("ws") | Some("websocket") => ws_client(stream, cfg, server).await,
        Some("http") => crate::transport_http::client(stream, cfg, server).await,
        Some("httpupgrade") => httpupgrade_client(stream, cfg, server).await,
        Some("xhttp") | Some("splithttp") => crate::xhttp::wrap_client(stream, cfg, server).await,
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
        None | Some("tcp") | Some("raw") => Ok(stream),
        Some("ws") | Some("websocket") => ws_server(stream, cfg).await,
        Some("http") => crate::transport_http::server(stream, cfg).await,
        Some("httpupgrade") => httpupgrade_server(stream, cfg).await,
        Some("xhttp") | Some("splithttp") => crate::xhttp::wrap_server(stream, cfg).await,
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

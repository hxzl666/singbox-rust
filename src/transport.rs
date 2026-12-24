//! v2ray transports (ws / httpupgrade / xhttp / grpc-gun), client + server,
//! implemented from public protocol specs (RFC6455, HTTP/1.1 chunked,
//! Xray xhttp modes, HTTP/2 RFC9113 + gRPC framing). No Concord code used.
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
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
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

/// Spawn a bridge task over a duplex pipe; caller gets the near end.
pub fn bridged<F, Fut>(f: F) -> BoxStream
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (near, far) = tokio::io::duplex(65536);
    tokio::spawn(f(far));
    Box::pin(near)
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

async fn ws_read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<(bool, u8, Vec<u8>)>> {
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
    if len > 64 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws frame too large",
        ));
    }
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
    Ok(Some((fin, opcode, payload)))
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
        let up = tokio::spawn(async move {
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
        });
        let mut frag: Vec<u8> = Vec::new();
        loop {
            match ws_read_frame(&mut wire_r).await {
                Ok(Some((fin, opcode, payload))) => match opcode {
                    0x8 => break,
                    0x9 => {
                        let mut w = wire_w.lock().await;
                        let _ = ws_write_frame(&mut *w, 0xA, &payload, is_client).await;
                    }
                    0xA => {}
                    0x0 | 0x1 | 0x2 => {
                        frag.extend_from_slice(&payload);
                        if fin {
                            if far_w.write_all(&frag).await.is_err() {
                                break;
                            }
                            frag.clear();
                        }
                    }
                    _ => break,
                },
                _ => break,
            }
        }
        let _ = far_w.shutdown().await;
        up.abort();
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
    let stream = Box::pin(tokio::net::TcpStream::connect(addr).await?) as BoxStream;
    match cfg.get("_tls_cfg") {
        Some(tls) if !tls.is_null() => {
            let sni = s(cfg, "_sni").unwrap_or("");
            crate::tls_util::tls_client(stream, tls, sni).await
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
    } else {
        let _ = tokio::io::copy(r, out).await;
        let _ = out.flush().await;
    }
}

/// Download pump: read response head lazily, then pump body to far side.
async fn xhttp_download_pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut wire: R, far_w: &mut W) {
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
        let (mut wire_r, mut wire_w) = tokio::io::split(stream);
        let up = tokio::spawn(async move {
            pump_to_chunked(&mut far_r, &mut wire_w).await;
        });
        xhttp_download_pump(wire_r, &mut far_w).await;
        up.abort();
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
        let (mut _up_r, mut up_w) = tokio::io::split(up);
        let up_task = tokio::spawn(async move {
            pump_to_chunked(&mut far_r, &mut up_w).await;
        });
        xhttp_download_pump(down, &mut far_w).await;
        up_task.abort();
    }))
}

/// Drain one POST response; Ok(true) if connection may be reused.
async fn xhttp_drain_response(stream: &mut BoxStream) -> Result<bool> {
    let head = read_http_head(stream).await?;
    if !head.contains(" 200") {
        return Err(anyhow!(
            "xhttp POST rejected: {}",
            head.lines().next().unwrap_or("")
        ));
    }
    let lower = head.to_lowercase();
    let mut sink = tokio::io::sink();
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
        let down_task = tokio::spawn(async move {
            xhttp_download_pump(down, &mut far_w).await;
        });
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
            seq += 1;
        }
        down_task.abort();
    }))
}

// ---- xhttp server (stream-one / stream-up / packet-up, standard format) ----

enum XhttpServerEvent {
    Upload(u64, Vec<u8>), // seq (u64::MAX = unsequenced), data
    Eof,
}

struct XhttpSession {
    up_tx: tokio::sync::mpsc::Sender<XhttpServerEvent>,
    down_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    near: Option<BoxStream>,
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

fn xhttp_server_session(sess: &str, take_down: bool) -> (tokio::sync::mpsc::Sender<XhttpServerEvent>, Option<tokio::sync::mpsc::Receiver<Vec<u8>>>, Option<BoxStream>) {
    let mut reg = xhttp_session_registry().lock().unwrap();
    if let Some(entry) = reg.get_mut(sess) {
        let down = if take_down { entry.down_rx.take() } else { None };
        return (entry.up_tx.clone(), down, entry.near.take());
    }
    let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<XhttpServerEvent>(64);
    let (down_tx, down_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let (near, far) = tokio::io::duplex(65536);
    reg.insert(
        sess.to_string(),
        XhttpSession {
            up_tx: up_tx.clone(),
            down_rx: Some(down_rx),
            near: Some(Box::pin(near)),
        },
    );
    let sess_owned = sess.to_string();
    tokio::spawn(async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let down_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if down_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        // upload with packet-up reordering
        let mut next_seq: u64 = 0;
        let mut pending: std::collections::BTreeMap<u64, Vec<u8>> = Default::default();
        while let Some(ev) = up_rx.recv().await {
            match ev {
                XhttpServerEvent::Eof => break,
                XhttpServerEvent::Upload(seq, data) => {
                    if seq == u64::MAX {
                        if far_w.write_all(&data).await.is_err() {
                            break;
                        }
                        let _ = far_w.flush().await;
                    } else {
                        pending.insert(seq, data);
                        while let Some(d) = pending.remove(&next_seq) {
                            if far_w.write_all(&d).await.is_err() {
                                break;
                            }
                            next_seq += 1;
                        }
                        let _ = far_w.flush().await;
                    }
                }
            }
        }
        let _ = far_w.shutdown().await;
        down_task.abort();
        xhttp_session_registry().lock().unwrap().remove(&sess_owned);
    });
    let entry = reg.get_mut(sess).unwrap();
    let down = if take_down { entry.down_rx.take() } else { None };
    (entry.up_tx.clone(), down, entry.near.take())
}

async fn xhttp_server(mut stream: BoxStream, cfg: &Value) -> Result<BoxStream> {
    let head = read_http_head(&mut stream).await?;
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
            let up = tokio::spawn(async move {
                pump_to_chunked(&mut far_r, &mut wire_w).await;
            });
            pump_chunked(&mut wire_r, &mut far_w).await;
            up.abort();
        }));
    };

    let (up_tx, down_rx, near) = xhttp_server_session(&sess, !is_post);
    if is_post {
        match seq {
            Some(seq) => {
                // packet-up: read whole body, queue it, ack
                let mut body: Vec<u8> = Vec::new();
                let lower = head.to_lowercase();
                if lower.contains("transfer-encoding:") && lower.contains("chunked") {
                    let (mut dw, mut dr) = tokio::io::duplex(65536);
                    let mut wire = stream;
                    let pump = tokio::spawn(async move {
                        pump_chunked(&mut wire, &mut dw).await;
                    });
                    let _ = dr.read_to_end(&mut body).await;
                    let _ = pump.await;
                    // connection consumed; ack on a fresh response is not
                    // possible (wire moved) -- packet-up acks are sent below
                    // for content-length bodies; chunked posters must not
                    // reuse the connection.
                    let _ = up_tx.send(XhttpServerEvent::Upload(seq, body)).await;
                } else {
                    let cl = lower
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0)
                        .min(4 * 1024 * 1024);
                    body.resize(cl, 0);
                    if cl > 0 {
                        stream.read_exact(&mut body).await?;
                    }
                    let _ = up_tx.send(XhttpServerEvent::Upload(seq, body)).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = stream.flush().await;
                    // keep stream alive briefly for ack delivery; caller
                    // gets near/dummy, wire drops after this fn returns
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        drop(stream);
                    });
                }
            }
            None => {
                // stream-up upload leg: chunked body -> session
                tokio::spawn(async move {
                    let (mut dw, mut dr) = tokio::io::duplex(65536);
                    let mut wire = stream;
                    let pump = tokio::spawn(async move {
                        pump_chunked(&mut wire, &mut dw).await;
                    });
                    let mut buf = vec![0u8; 16384];
                    loop {
                        match dr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if up_tx
                                    .send(XhttpServerEvent::Upload(u64::MAX, buf[..n].to_vec()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = pump.await;
                    let _ = up_tx.send(XhttpServerEvent::Eof).await;
                });
            }
        }
    } else {
        // download leg (GET)
        if let Some(mut down_rx) = down_rx {
            tokio::spawn(async move {
                let mut wire = stream;
                if wire
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await
                    .is_err()
                {
                    let _ = up_tx.send(XhttpServerEvent::Eof).await;
                    return;
                }
                while let Some(chunk) = down_rx.recv().await {
                    if write_chunk(&mut wire, &chunk).await.is_err() {
                        break;
                    }
                    let _ = wire.flush().await;
                }
                let _ = wire.write_all(b"0\r\n\r\n").await;
                let _ = up_tx.send(XhttpServerEvent::Eof).await;
            });
        } else {
            drop(stream);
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
) -> io::Result<Option<(u8, u8, u32, Vec<u8>)>> {
    let mut h = [0u8; 9];
    match r.read_exact(&mut h).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | h[2] as usize;
    if len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "h2 frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    let sid = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
    Ok(Some((h[3], h[4], sid, payload)))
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
        let up = tokio::spawn(async move {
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
        });
        if !is_client {
            let mut preface = [0u8; 24];
            if wire_r.read_exact(&mut preface).await.is_err() {
                up.abort();
                return;
            }
        }
        let mut sent_headers = is_client;
        let mut grpc_buf: Vec<u8> = Vec::new();
        loop {
            match h2_read_frame(&mut wire_r).await {
                Ok(Some((typ, flags, sid, payload))) => match typ {
                    0 => {
                        for msg in grpc_unwrap(&mut grpc_buf, &payload) {
                            if far_w.write_all(&msg).await.is_err() {
                                up.abort();
                                return;
                            }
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
                        if flags & 0x1 == 0 {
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
        up.abort();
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

pub async fn wrap_client(stream: BoxStream, cfg: &Value, server: &Addr) -> Result<BoxStream> {
    match transport_type(cfg).as_deref() {
        None => Ok(stream),
        Some("ws") | Some("websocket") => ws_client(stream, cfg, server).await,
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
        assert_eq!(xhttp_join_path("/abc?x=1", "sess", Some(0)), "/abc/sess/0?x=1");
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
        let mut client = wrap_client(
            Box::pin(down),
            &client_cfg,
            &Addr::Socket(addr),
        )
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
}

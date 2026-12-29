//! V2Ray HTTP transport (`transport: {type: "http"}`), client + server.
//!
//! sing-box v1.14 semantics: fields `host` (string or list, client picks
//! one, server verifies when non-empty), `path` (default `/`, server
//! verifies with the V2Ray suffix rule: request path may append a suffix
//! to the configured path), `method` (server verifies when non-empty,
//! client default `PUT`), `headers` (client sends, server echoes in the
//! response), `idle_timeout` / `ping_timeout` (HTTP/2 keep-alive health
//! check; zero idle disables it, ping default 15s).
//!
//! Wire (capture-verified against sing-box 1.14.11): with TLS the
//! transport is HTTP/2 (ALPN `h2`), request body = upload, response
//! body = download. Without TLS it is an HTTP/1.1 request head
//! (`PUT path`, `Host`, custom headers, no Transfer-Encoding /
//! Content-Length) followed by the raw proxied stream in both
//! directions; the server replies `200 OK` (with a nominal
//! `Transfer-Encoding: chunked` header) and then raw bytes. The server
//! additionally sniffs the HTTP/2 client preface (h2c) and
//! chunked-coding HTTP/1.1 requests for peer compatibility.

use crate::core::{b_strict, s_strict, Addr, BoxStream};
use crate::transport::{bridged, AbortOnDrop};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use rand::Rng;
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug, Clone)]
pub struct HttpTransportConfig {
    pub hosts: Vec<String>,
    pub path: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub idle_timeout: Duration,
    pub ping_timeout: Duration,
}

pub fn parse_config(cfg: &Value) -> Result<HttpTransportConfig> {
    if !cfg.is_object() && !cfg.is_null() {
        return Err(anyhow!("http transport must be an object, got {cfg}"));
    }
    let _ = s_strict(cfg, "type", "http transport")?;
    let _ = s_strict(cfg, "_sni", "http transport")?;
    if let Some(t) = cfg.get("_tls_cfg").filter(|v| !v.is_null()) {
        let _ = b_strict(t, "enabled", "http transport _tls_cfg")?;
    }
    let mut hosts = Vec::new();
    match cfg.get("host") {
        None | Some(Value::Null) => {}
        Some(Value::String(h)) => {
            if !h.is_empty() {
                hosts.push(h.clone());
            }
        }
        Some(Value::Array(items)) => {
            for it in items {
                let h = it
                    .as_str()
                    .ok_or_else(|| anyhow!("http transport host must be string list"))?;
                if !h.is_empty() {
                    hosts.push(h.to_string());
                }
            }
        }
        Some(other) => {
            return Err(anyhow!(
                "http transport host must be string or list, got {other}"
            ))
        }
    }
    let path = s_strict(cfg, "path", "http transport")?
        .filter(|p| !p.is_empty())
        .unwrap_or("/")
        .to_string();
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    let method = s_strict(cfg, "method", "http transport")?
        .unwrap_or("")
        .to_string();
    let mut headers = Vec::new();
    match cfg.get("headers") {
        None | Some(Value::Null) => {}
        Some(Value::Object(obj)) => {
            for (k, v) in obj {
                match v {
                    Value::String(x) => headers.push((k.clone(), x.clone())),
                    Value::Array(items) => {
                        for it in items {
                            let x = it.as_str().ok_or_else(|| {
                                anyhow!("http transport header '{k}' must be string list")
                            })?;
                            headers.push((k.clone(), x.to_string()));
                        }
                    }
                    _ => {
                        return Err(anyhow!(
                            "http transport header '{k}' must be string or list"
                        ))
                    }
                }
            }
        }
        Some(other) => {
            return Err(anyhow!(
                "http transport headers must be an object, got {other}"
            ));
        }
    }
    let idle_timeout = match s_strict(cfg, "idle_timeout", "http transport")? {
        Some(d) if !d.is_empty() => parse_duration(d)?,
        _ => Duration::ZERO,
    };
    let ping_timeout = match s_strict(cfg, "ping_timeout", "http transport")? {
        Some(d) if !d.is_empty() => parse_duration(d)?,
        _ => Duration::from_secs(15),
    };
    // Unknown transport fields are not silently swallowed.
    if let Some(obj) = cfg.as_object() {
        for k in obj.keys() {
            if !matches!(
                k.as_str(),
                "type"
                    | "host"
                    | "path"
                    | "method"
                    | "headers"
                    | "idle_timeout"
                    | "ping_timeout"
                    | "_tls_cfg"
                    | "_sni"
            ) {
                return Err(anyhow!("http transport: unknown field '{k}'"));
            }
        }
    }
    Ok(HttpTransportConfig {
        hosts,
        path,
        method,
        headers,
        idle_timeout,
        ping_timeout,
    })
}

fn parse_duration(input: &str) -> Result<Duration> {
    let s = input.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total = Duration::ZERO;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if i == start {
            return Err(anyhow!("invalid duration '{input}'"));
        }
        let val: f64 = s[start..i].parse()?;
        let ustart = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let mult_secs = match &s[ustart..i] {
            "ns" => 1e-9,
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            other => return Err(anyhow!("unknown duration unit '{other}' in '{input}'")),
        };
        let part = crate::core::duration_from_secs_f64(val * mult_secs)?;
        total = total
            .checked_add(part)
            .ok_or_else(|| anyhow!("duration overflow in '{input}'"))?;
    }
    Ok(total)
}

fn tls_enabled_strict(cfg: &Value) -> Result<bool> {
    match cfg.get("_tls_cfg") {
        None | Some(Value::Null) => Ok(false),
        Some(t) => b_strict(t, "enabled", "http transport _tls_cfg"),
    }
}

pub async fn client(stream: BoxStream, cfg: &Value, server: &Addr) -> Result<BoxStream> {
    let tc = parse_config(cfg)?;
    let host = if tc.hosts.is_empty() {
        server.host()
    } else {
        tc.hosts[rand::thread_rng().gen_range(0..tc.hosts.len())].clone()
    };
    if tls_enabled_strict(cfg)? {
        Ok(h2_client(stream, tc, host))
    } else {
        http1_client(stream, tc, host).await
    }
}

pub async fn server(stream: BoxStream, cfg: &Value) -> Result<BoxStream> {
    let tc = parse_config(cfg)?;
    // Sniff HTTP/2 client preface vs HTTP/1.1 request line.
    let mut stream = stream;
    let mut preface = [0u8; 24];
    let mut read = 0usize;
    while read < 24 {
        let n = stream.read(&mut preface[read..]).await?;
        if n == 0 {
            break;
        }
        read += n;
        if !b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".starts_with(&preface[..read]) {
            break;
        }
    }
    let is_h2 = read == 24 && &preface == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let prefix = preface[..read].to_vec();
    let stream: BoxStream = crate::transport::PrefixStream::wrap(prefix, stream);
    if is_h2 {
        Ok(h2_server(stream, tc))
    } else {
        http1_server(stream, tc).await
    }
}

// ---------------------------------------------------------------------------
// HTTP/2 (over TLS)
// ---------------------------------------------------------------------------

fn h2_client(stream: BoxStream, tc: HttpTransportConfig, host: String) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let builder = h2::client::Builder::new();
        let (send_req, mut conn) = match builder.handshake(stream).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("http transport h2 client handshake: {e}");
                return;
            }
        };
        // idle_timeout/ping_timeout: H2 PING health check. After each
        // idle interval with the connection still up, send PING and
        // require PONG within ping_timeout, else tear the connection
        // down (upstream http2 transport semantics).
        let ping_pong = conn.ping_pong();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        if !tc.idle_timeout.is_zero() {
            if let Some(mut pp) = ping_pong {
                let idle = tc.idle_timeout;
                let ping_timeout = tc.ping_timeout;
                let conn_abort = conn_task.abort_handle();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(idle).await;
                        match tokio::time::timeout(ping_timeout, pp.ping(h2::Ping::opaque())).await
                        {
                            Ok(Ok(_pong)) => continue,
                            _ => {
                                conn_abort.abort();
                                break;
                            }
                        }
                    }
                });
            }
        }
        let _conn = AbortOnDrop(conn_task);
        let mut send_req = match send_req.ready().await {
            Ok(r) => r,
            Err(_) => return,
        };
        let method = if tc.method.is_empty() {
            "PUT"
        } else {
            &tc.method
        };
        let mut req = http::Request::builder()
            .method(method)
            .uri(format!("https://{host}{}", tc.path));
        for (k, v) in &tc.headers {
            req = req.header(k, v);
        }
        let req = match req.body(()) {
            Ok(r) => r,
            Err(_) => return,
        };
        let (resp_fut, mut send_stream) = match send_req.send_request(req, false) {
            Ok(v) => v,
            Err(_) => return,
        };
        let up = AbortOnDrop(tokio::spawn(async move {
            let mut buf = [0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = send_stream.send_data(Bytes::new(), true);
                        break;
                    }
                    Ok(n) => {
                        if send_stream
                            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }));
        let resp = match resp_fut.await {
            Ok(r) => r,
            Err(_) => return,
        };
        if !resp.status().is_success() {
            tracing::debug!("http transport h2 client: status {}", resp.status());
            return;
        }
        let mut body = resp.into_body();
        while let Some(chunk) = body.data().await {
            match chunk {
                Ok(data) => {
                    let len = data.len();
                    if far_w.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = body.flow_control().release_capacity(len);
                }
                Err(_) => break,
            }
        }
        drop(up);
    })
}

fn h2_server(stream: BoxStream, tc: HttpTransportConfig) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let builder = h2::server::Builder::new();
        let mut conn = match builder.handshake(stream).await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!("http transport h2 server handshake: {e}");
                return;
            }
        };
        let Some(accepted) = conn.accept().await else {
            return;
        };
        let (req, mut respond) = match accepted {
            Ok(v) => v,
            Err(_) => return,
        };
        if let Err(e) = verify_request(
            &tc,
            req.method().as_str(),
            req.uri().path(),
            req.uri().authority().map(|a| a.host()),
        ) {
            tracing::debug!("http transport h2 server reject: {e}");
            let resp = http::Response::builder().status(404).body(()).unwrap();
            let _ = respond.send_response(resp, true);
            return;
        }
        let mut resp = http::Response::builder().status(200);
        for (k, v) in &tc.headers {
            resp = resp.header(k, v);
        }
        let resp = match resp.body(()) {
            Ok(r) => r,
            Err(_) => return,
        };
        let mut send_stream = match respond.send_response(resp, false) {
            Ok(s) => s,
            Err(_) => return,
        };
        let server_idle = tc.idle_timeout;
        let _conn = AbortOnDrop(tokio::spawn(async move {
            // Drive the connection; further streams are refused by drop.
            // idle_timeout: GOAWAY after the interval. Approximation,
            // labelled: upstream tracks stream activity; this only
            // bounds time to first/next stream acceptance, so a long
            // single stream is cut at idle_timeout regardless of data
            // flow. Default idle_timeout is zero (disabled).
            if !server_idle.is_zero() {
                let mut conn2 = conn;
                tokio::select! {
                    _ = tokio::time::sleep(server_idle) => {
                        conn2.graceful_shutdown();
                        while conn2.accept().await.is_some() {}
                        return;
                    }
                    _ = async {
                        while let Some(accepted) = conn2.accept().await {
                            if let Ok((_, mut respond)) = accepted {
                                let resp = http::Response::builder().status(404).body(()).unwrap();
                                let _ = respond.send_response(resp, true);
                            }
                        }
                    } => return,
                }
            }
            while let Some(accepted) = conn.accept().await {
                if let Ok((_, mut respond)) = accepted {
                    let resp = http::Response::builder().status(404).body(()).unwrap();
                    let _ = respond.send_response(resp, true);
                }
            }
        }));
        let up = AbortOnDrop(tokio::spawn(async move {
            let mut buf = [0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = send_stream.send_data(Bytes::new(), true);
                        break;
                    }
                    Ok(n) => {
                        if send_stream
                            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }));
        let mut body = req.into_body();
        while let Some(chunk) = body.data().await {
            match chunk {
                Ok(data) => {
                    let len = data.len();
                    if far_w.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = body.flow_control().release_capacity(len);
                }
                Err(_) => break,
            }
        }
        drop(up);
    })
}

fn verify_request(
    tc: &HttpTransportConfig,
    method: &str,
    path: &str,
    authority_host: Option<&str>,
) -> Result<()> {
    if !tc.method.is_empty() && !method.eq_ignore_ascii_case(&tc.method) {
        return Err(anyhow!("method {method} != configured {}", tc.method));
    }
    // V2Ray suffix rule: configured path is a prefix of the request path.
    let req_path = path.split('?').next().unwrap_or(path);
    if !req_path.starts_with(&tc.path) {
        return Err(anyhow!("path {req_path} does not start with {}", tc.path));
    }
    if !tc.hosts.is_empty() {
        match authority_host {
            Some(h) if tc.hosts.iter().any(|x| x.eq_ignore_ascii_case(h)) => {}
            other => return Err(anyhow!("host {other:?} not in configured host list")),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP/1.1 raw (no TLS); chunked-coding accepted for peer compat
// ---------------------------------------------------------------------------

async fn http1_client(
    mut stream: BoxStream,
    tc: HttpTransportConfig,
    host: String,
) -> Result<BoxStream> {
    let method = if tc.method.is_empty() {
        "PUT"
    } else {
        &tc.method
    };
    let mut head = format!("{method} {} HTTP/1.1\r\nHost: {host}\r\n", tc.path);
    for (k, v) in &tc.headers {
        if !k.eq_ignore_ascii_case("host") {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    // Read response head before handing the stream over.
    let (status, rest) = read_http1_head(&mut stream).await?;
    if status != 200 {
        return Err(anyhow!("http transport: server responded {status}"));
    }
    // Raw stream after the response head (upstream sends a nominal
    // Transfer-Encoding: chunked header but raw body bytes).
    Ok(crate::transport::PrefixStream::wrap(rest, stream))
}

async fn http1_server(mut stream: BoxStream, tc: HttpTransportConfig) -> Result<BoxStream> {
    let (head, rest) = read_http1_head_raw(&mut stream).await?;
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut host_hdr: Option<String> = None;
    let mut chunked_req = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim().split(':').next().unwrap_or("").to_string());
            }
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked_req = true;
            }
        }
    }
    if let Err(e) = verify_request(&tc, method, path, host_hdr.as_deref()) {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err(anyhow!("http transport server reject: {e}"));
    }
    let mut resp =
        "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n".to_string();
    for (k, v) in &tc.headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    if chunked_req {
        Ok(chunked_bridge(stream, rest))
    } else {
        // Upstream plain mode: raw proxied stream after the heads.
        Ok(crate::transport::PrefixStream::wrap(rest, stream))
    }
}

async fn read_http1_head(stream: &mut BoxStream) -> Result<(u16, Vec<u8>)> {
    let (head, rest) = read_http1_head_raw(stream).await?;
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("http transport: bad response head"))?;
    Ok((status, rest))
}

async fn read_http1_head_raw(stream: &mut BoxStream) -> Result<(String, Vec<u8>)> {
    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos]).to_string();
            return Ok((head, raw[pos + 4..].to_vec()));
        }
        if raw.len() > 65536 {
            return Err(anyhow!("http transport: head too large"));
        }
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp)).await??;
        if n == 0 {
            return Err(anyhow!("http transport: EOF reading head"));
        }
        raw.extend_from_slice(&tmp[..n]);
    }
}

/// Bidirectional chunked-coding bridge: far side is the raw proxied
/// stream, wire side is HTTP/1.1 chunked in both directions.
fn chunked_bridge(stream: BoxStream, initial: Vec<u8>) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, wire_w) = tokio::io::split(stream);
        let wire_w = std::sync::Arc::new(tokio::sync::Mutex::new(wire_w));
        let ww = wire_w.clone();
        let up = AbortOnDrop(tokio::spawn(async move {
            let mut buf = [0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let mut w = ww.lock().await;
                        let _ = w.write_all(b"0\r\n\r\n").await;
                        let _ = w.flush().await;
                        break;
                    }
                    Ok(n) => {
                        let mut w = ww.lock().await;
                        let head = format!("{n:x}\r\n");
                        if w.write_all(head.as_bytes()).await.is_err()
                            || w.write_all(&buf[..n]).await.is_err()
                            || w.write_all(b"\r\n").await.is_err()
                            || w.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }));
        // Chunked decoder for the download direction.
        let mut pending = initial;
        'outer: loop {
            // Read one chunk-size line.
            let line_end = loop {
                if let Some(pos) = pending.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                let mut tmp = [0u8; 4096];
                match wire_r.read(&mut tmp).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&tmp[..n]),
                }
                if pending.len() > 65536 {
                    break 'outer;
                }
            };
            let size_str = String::from_utf8_lossy(&pending[..line_end]).to_string();
            let size =
                match usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16) {
                    Ok(s) => s,
                    Err(_) => break,
                };
            pending.drain(..line_end + 2);
            if size == 0 {
                break;
            }
            let mut remaining = size;
            while remaining > 0 {
                if pending.is_empty() {
                    let mut tmp = vec![0u8; remaining.min(16384)];
                    match wire_r.read(&mut tmp).await {
                        Ok(0) | Err(_) => break 'outer,
                        Ok(n) => pending.extend_from_slice(&tmp[..n]),
                    }
                }
                let take = remaining.min(pending.len());
                if far_w.write_all(&pending[..take]).await.is_err() {
                    break 'outer;
                }
                pending.drain(..take);
                remaining -= take;
            }
            // Trailing CRLF after chunk data.
            while pending.len() < 2 {
                let mut tmp = [0u8; 64];
                match wire_r.read(&mut tmp).await {
                    Ok(0) | Err(_) => break 'outer,
                    Ok(n) => pending.extend_from_slice(&tmp[..n]),
                }
            }
            pending.drain(..2);
        }
        drop(up);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::TcpListener;

    #[test]
    fn config_parse_and_verify() {
        let tc = parse_config(&json!({
            "type": "http", "host": ["a.example", "b.example"], "path": "p",
            "method": "POST", "headers": {"X-A": "1"},
            "idle_timeout": "15s", "ping_timeout": "5s"
        }))
        .unwrap();
        assert_eq!(tc.path, "/p");
        assert_eq!(tc.idle_timeout, Duration::from_secs(15));
        assert!(verify_request(&tc, "POST", "/p/suffix", Some("a.example")).is_ok());
        assert!(verify_request(&tc, "PUT", "/p", Some("a.example")).is_err());
        assert!(verify_request(&tc, "POST", "/other", Some("a.example")).is_err());
        assert!(verify_request(&tc, "POST", "/p", Some("evil.example")).is_err());
        assert!(parse_config(&json!({"type": "http", "bogus": 1})).is_err());
    }

    #[test]
    fn parse_config_strict_rejects_wrong_types() {
        for bad in [json!("http"), json!(false), json!(0), json!([])] {
            assert!(
                parse_config(&bad).is_err(),
                "should reject non-object {bad}"
            );
        }
        for (bad, expect) in [
            (json!({"type": false}), "type"),
            (json!({"type": "http", "path": false}), "path"),
            (json!({"type": "http", "path": 123}), "path"),
            (json!({"type": "http", "method": false}), "method"),
            (json!({"type": "http", "method": 0}), "method"),
            (json!({"type": "http", "idle_timeout": 15}), "idle_timeout"),
            (
                json!({"type": "http", "idle_timeout": false}),
                "idle_timeout",
            ),
            (json!({"type": "http", "ping_timeout": 5}), "ping_timeout"),
            (
                json!({"type": "http", "ping_timeout": false}),
                "ping_timeout",
            ),
            (json!({"type": "http", "host": false}), "host"),
            (json!({"type": "http", "host": 0}), "host"),
            (json!({"type": "http", "host": {}}), "host"),
            (json!({"type": "http", "host": [123]}), "host"),
            (json!({"type": "http", "headers": []}), "headers"),
            (json!({"type": "http", "headers": false}), "headers"),
            (json!({"type": "http", "headers": {"X-A": 0}}), "X-A"),
            (json!({"type": "http", "headers": {"X-A": false}}), "X-A"),
            (json!({"type": "http", "headers": {"X-A": [1]}}), "X-A"),
            (json!({"type": "http", "_tls_cfg": "true"}), "_tls_cfg"),
            (
                json!({"type": "http", "_tls_cfg": {"enabled": "true"}}),
                "enabled",
            ),
        ] {
            let err = parse_config(&bad).unwrap_err();
            assert!(
                err.to_string().contains(expect),
                "expected '{expect}' in error for {bad}, got: {err}"
            );
        }
        // Null fields keep defaults
        let tc = parse_config(&json!({
            "type": "http",
            "host": null,
            "path": null,
            "method": null,
            "headers": null,
            "idle_timeout": null,
            "ping_timeout": null,
        }))
        .unwrap();
        assert_eq!(tc.path, "/");
        assert!(tc.hosts.is_empty());
        assert!(tc.headers.is_empty());
        assert_eq!(tc.idle_timeout, Duration::ZERO);
        assert_eq!(tc.ping_timeout, Duration::from_secs(15));
    }

    #[tokio::test]
    async fn http1_loopback_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = json!({"type": "http", "host": ["example.com"], "path": "/up", "method": "PUT"});
        let server_cfg = cfg.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut s = server(Box::pin(stream), &server_cfg).await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            s.write_all(b"world!").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = client(Box::pin(tcp), &cfg, &Addr::Socket(addr))
            .await
            .unwrap();
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"world!");
    }

    #[tokio::test]
    async fn h2_loopback_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = json!({"type": "http", "host": ["example.com"], "path": "/up",
                          "_tls_cfg": {"enabled": true}});
        let server_cfg = cfg.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut s = server(Box::pin(stream), &server_cfg).await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            s.write_all(b"world!").await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = client(Box::pin(tcp), &cfg, &Addr::Socket(addr))
            .await
            .unwrap();
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"world!");
    }
}

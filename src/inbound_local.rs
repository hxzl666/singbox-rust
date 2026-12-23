//! Local proxy inbounds: `socks` (SOCKS5 RFC 1928/1929), `http` (CONNECT +
//! plain HTTP proxy), and `mixed` (first-byte peek dispatch).

use crate::core::*;
use crate::route::Router;
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Clone)]
struct InboundCtx {
    tag: String,
    kind: String,
    listen_ip: IpAddr,
    users: Vec<(String, String)>,
    router: Arc<Router>,
}

pub async fn serve(v: Value, router: Arc<Router>) -> Result<()> {
    let kind = kind_of(&v);
    if !matches!(kind.as_str(), "socks" | "http" | "mixed") {
        return Err(anyhow!("inbound_local: unsupported type '{kind}'"));
    }
    let listen = s(&v, "listen").unwrap_or("127.0.0.1");
    let listen_port = u(&v, "listen_port")
        .ok_or_else(|| anyhow!("inbound '{}': missing listen_port", tag_of(&v)))?
        as u16;
    let tag = tag_of(&v);

    let mut users = Vec::new();
    for uval in arr(&v, "users") {
        if let Some(uname) = s(uval, "username") {
            let pass = s(uval, "password").unwrap_or("").to_string();
            users.push((uname.to_string(), pass));
        }
    }

    let listener = TcpListener::bind((listen, listen_port)).await?;
    let listen_ip = listener.local_addr()?.ip();
    tracing::info!(
        tag = %tag,
        kind = %kind,
        addr = %listener.local_addr()?,
        "local inbound listening"
    );

    let ctx = Arc::new(InboundCtx {
        tag,
        kind,
        listen_ip,
        users,
        router,
    });

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_conn(stream, ctx).await {
                        tracing::warn!(%peer, error = %e, "inbound connection error");
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "inbound accept error");
            }
        }
    }
}

async fn handle_conn(stream: TcpStream, ctx: Arc<InboundCtx>) -> Result<()> {
    match ctx.kind.as_str() {
        "socks" => handle_socks(stream, ctx).await,
        "http" => handle_http(stream, ctx).await,
        "mixed" => {
            let mut peek = [0u8; 1];
            let n = stream.peek(&mut peek).await?;
            if n == 0 {
                return Ok(());
            }
            if peek[0] == 0x05 {
                handle_socks(stream, ctx).await
            } else {
                handle_http(stream, ctx).await
            }
        }
        other => Err(anyhow!("unsupported local inbound type: {other}")),
    }
}

// ============================================================================
// SOCKS5 Inbound (RFC 1928 / RFC 1929)
// ============================================================================

async fn handle_socks(mut stream: TcpStream, ctx: Arc<InboundCtx>) -> Result<()> {
    let ver = stream.read_u8().await?;
    if ver != 0x05 {
        return Err(anyhow!("socks5: unexpected greeting version {ver}"));
    }
    let nmethods = stream.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !ctx.users.is_empty() {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            return Err(anyhow!("socks5: client does not support username/password auth"));
        }
        stream.write_all(&[0x05, 0x02]).await?;

        // RFC 1929 subnegotiation
        let auth_ver = stream.read_u8().await?;
        if auth_ver != 0x01 {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err(anyhow!("socks5: invalid RFC1929 auth version {auth_ver}"));
        }
        let ulen = stream.read_u8().await? as usize;
        let mut ubuf = vec![0u8; ulen];
        stream.read_exact(&mut ubuf).await?;
        let plen = stream.read_u8().await? as usize;
        let mut pbuf = vec![0u8; plen];
        stream.read_exact(&mut pbuf).await?;

        let uname = String::from_utf8_lossy(&ubuf);
        let pass = String::from_utf8_lossy(&pbuf);
        let valid = ctx.users.iter().any(|(u, p)| u == uname.as_ref() && p == pass.as_ref());
        if !valid {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            return Err(anyhow!("socks5: authentication failed for user '{uname}'"));
        }
        stream.write_all(&[0x01, 0x00]).await?;
    } else {
        if !methods.contains(&0x00) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            return Err(anyhow!("socks5: client does not support no-auth"));
        }
        stream.write_all(&[0x05, 0x00]).await?;
    }

    // Read request header: VER CMD RSV + addr
    let mut req_hdr = [0u8; 3];
    stream.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 {
        return Err(anyhow!("socks5: invalid request version {}", req_hdr[0]));
    }
    let cmd = req_hdr[1];
    let dest = read_socks_addr(&mut stream).await?;

    match cmd {
        0x01 => {
            // CONNECT
            let ob = match ctx.router.route(&ctx.tag, &dest).await {
                Ok(o) => o,
                Err(e) => {
                    let _ = send_socks_reply(&mut stream, 0x01, None).await;
                    return Err(e);
                }
            };
            let mut upstream = match ob.dial_tcp(&dest).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = send_socks_reply(&mut stream, 0x01, None).await;
                    return Err(e);
                }
            };
            let bnd = stream.local_addr().ok().map(Addr::Socket);
            send_socks_reply(&mut stream, 0x00, bnd.as_ref()).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
            Ok(())
        }
        0x03 => {
            // UDP ASSOCIATE
            handle_socks_udp(stream, ctx).await
        }
        other => {
            let _ = send_socks_reply(&mut stream, 0x07, None).await;
            Err(anyhow!("socks5: unsupported command 0x{other:02x}"))
        }
    }
}

async fn send_socks_reply(stream: &mut TcpStream, rep: u8, bnd: Option<&Addr>) -> Result<()> {
    let mut reply = Vec::with_capacity(24);
    reply.extend_from_slice(&[0x05, rep, 0x00]);
    match bnd {
        Some(addr) => reply.extend_from_slice(&addr.encode_socks()),
        None => reply.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0]),
    }
    stream.write_all(&reply).await?;
    stream.flush().await?;
    Ok(())
}

async fn handle_socks_udp(mut ctrl: TcpStream, ctx: Arc<InboundCtx>) -> Result<()> {
    let udp = Arc::new(UdpSocket::bind(SocketAddr::new(ctx.listen_ip, 0)).await?);
    let local_udp = udp.local_addr()?;
    send_socks_reply(&mut ctrl, 0x00, Some(&Addr::Socket(local_udp))).await?;

    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let mut sessions: HashMap<Addr, Arc<dyn UdpSession>> = HashMap::new();
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut ctrl_buf = [0u8; 64];
    let mut pkt_buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            res = ctrl.read(&mut ctrl_buf) => {
                // Control TCP connection closed or errored -> end association.
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = udp.recv_from(&mut pkt_buf) => {
                let (n, src_cli) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "socks5 udp recv_from error");
                        continue;
                    }
                };
                *client_addr.lock().unwrap() = Some(src_cli);

                if n < 4 || pkt_buf[0] != 0 || pkt_buf[1] != 0 || pkt_buf[2] != 0 {
                    // Invalid RSV or fragmented datagram (FRAG != 0): drop.
                    continue;
                }
                let (dest, consumed) = match parse_socks_addr_slice(&pkt_buf[3..n]) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let payload = &pkt_buf[3 + consumed..n];

                let sess = if let Some(existing) = sessions.get(&dest) {
                    existing.clone()
                } else {
                    let ob = match ctx.router.route(&ctx.tag, &dest).await {
                        Ok(o) => o,
                        Err(e) => {
                            tracing::warn!(dest = %dest, error = %e, "socks5 udp route failed");
                            continue;
                        }
                    };
                    let sess_box = match ob.dial_udp(&dest).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::warn!(dest = %dest, error = %e, "socks5 udp dial_udp failed");
                            continue;
                        }
                    };
                    let sess: Arc<dyn UdpSession> = Arc::from(sess_box);
                    sessions.insert(dest.clone(), sess.clone());

                    let sess_r = sess.clone();
                    let udp_w = udp.clone();
                    let cli_ref = client_addr.clone();
                    let handle = tokio::spawn(async move {
                        while let Ok((from_addr, data)) = sess_r.recv().await {
                            let target_cli = *cli_ref.lock().unwrap();
                            if let Some(cli) = target_cli {
                                let addr_bytes = from_addr.encode_socks();
                                let mut out = Vec::with_capacity(3 + addr_bytes.len() + data.len());
                                out.extend_from_slice(&[0x00, 0x00, 0x00]);
                                out.extend_from_slice(&addr_bytes);
                                out.extend_from_slice(&data);
                                if udp_w.send_to(&out, cli).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    tasks.push(handle);
                    sess
                };

                if let Err(e) = sess.send(&dest, payload).await {
                    tracing::warn!(dest = %dest, error = %e, "socks5 udp send failed");
                    sessions.remove(&dest);
                }
            }
        }
    }

    for t in tasks {
        t.abort();
    }
    Ok(())
}

// ============================================================================
// HTTP Inbound (CONNECT + Plain HTTP Proxy)
// ============================================================================

async fn handle_http(mut stream: TcpStream, ctx: Arc<InboundCtx>) -> Result<()> {
    // Read headers in chunks while preserving any leftover body bytes after "\r\n\r\n".
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    const MAX_HDR: usize = 65536;
    let hdr_end = loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HDR {
            let _ = stream
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(anyhow!("http inbound: request header too large"));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| anyhow!("http inbound: non-utf8 request header"))?;
    let leftover = &buf[hdr_end + 4..];

    let mut lines = header_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow!("http inbound: empty request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("http inbound: missing method"))?;
    let target = parts
        .next()
        .ok_or_else(|| anyhow!("http inbound: missing target"))?;
    let version = parts
        .next()
        .ok_or_else(|| anyhow!("http inbound: missing http version"))?;

    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();

    if !ctx.users.is_empty() && !check_http_auth(&headers, &ctx.users) {
        stream
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        stream.flush().await?;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let dest = match parse_host_port(target, None) {
            Ok(a) => a,
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(e);
            }
        };
        let ob = match ctx.router.route(&ctx.tag, &dest).await {
            Ok(o) => o,
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(e);
            }
        };
        let mut upstream = match ob.dial_tcp(&dest).await {
            Ok(s) => s,
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(e);
            }
        };

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
        Ok(())
    } else {
        // Plain HTTP proxy request (absolute-form: http://host[:port]/path?query)
        let lower_target = target.to_ascii_lowercase();
        if lower_target.starts_with("https://") {
            let body = "HTTPS absolute-form proxy requests are not supported; use CONNECT";
            let resp = format!(
                "HTTP/1.1 501 Not Implemented\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await?;
            return Ok(());
        }
        let rest = if lower_target.starts_with("http://") {
            &target[7..]
        } else {
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Err(anyhow!("http inbound: expected absolute-form http:// URL, got '{target}'"));
        };

        let split_pos = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..split_pos];
        let raw_path = &rest[split_pos..];
        let origin_target = if raw_path.is_empty() {
            "/".to_string()
        } else if raw_path.starts_with('?') {
            format!("/{raw_path}")
        } else {
            raw_path.to_string()
        };

        let dest = match parse_host_port(authority, Some(80)) {
            Ok(a) => a,
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(e);
            }
        };

        let ob = match ctx.router.route(&ctx.tag, &dest).await {
            Ok(o) => o,
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(e);
            }
        };
        let mut upstream = match ob.dial_tcp(&dest).await {
            Ok(s) => s,
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Err(e);
            }
        };

        let mut out = format!("{method} {origin_target} {version}\r\n");
        let mut has_host = false;
        for h in &headers {
            let name = h.split(':').next().unwrap_or("").trim();
            if name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("proxy-connection")
            {
                continue;
            }
            if name.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            out.push_str(h);
            out.push_str("\r\n");
        }
        if !has_host {
            out.push_str(&format!("Host: {authority}\r\n"));
        }
        out.push_str("\r\n");

        upstream.write_all(out.as_bytes()).await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
        Ok(())
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn check_http_auth(headers: &[&str], users: &[(String, String)]) -> bool {
    for h in headers {
        let Some((name, val)) = h.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let val = val.trim();
        let Some(b64) = val
            .strip_prefix("Basic ")
            .or_else(|| val.strip_prefix("basic "))
        else {
            continue;
        };
        let Ok(decoded) = STANDARD.decode(b64.trim()) else {
            continue;
        };
        let Ok(creds) = String::from_utf8(decoded) else {
            continue;
        };
        let Some((u, p)) = creds.split_once(':') else {
            continue;
        };
        if users.iter().any(|(eu, ep)| eu == u && ep == p) {
            return true;
        }
    }
    false
}

fn parse_host_port(authority: &str, default_port: Option<u16>) -> Result<Addr> {
    if authority.is_empty() {
        return Err(anyhow!("empty host:port"));
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| anyhow!("invalid ipv6 authority: {authority}"))?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()?
        } else if tail.is_empty() {
            default_port.ok_or_else(|| anyhow!("missing port in authority: {authority}"))?
        } else {
            return Err(anyhow!("invalid ipv6 authority tail: {authority}"));
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>()?;
        (h, port)
    } else {
        let port = default_port.ok_or_else(|| anyhow!("missing port in authority: {authority}"))?;
        (authority, port)
    };
    if host.is_empty() {
        return Err(anyhow!("empty host in authority: {authority}"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(Addr::Socket(SocketAddr::new(ip, port)))
    } else {
        Ok(Addr::Domain(host.to_string(), port))
    }
}

fn parse_socks_addr_slice(buf: &[u8]) -> Result<(Addr, usize)> {
    if buf.is_empty() {
        return Err(anyhow!("empty socks address"));
    }
    match buf[0] {
        1 => {
            if buf.len() < 7 {
                return Err(anyhow!("truncated ipv4 socks address"));
            }
            let ip: [u8; 4] = buf[1..5].try_into().unwrap();
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Addr::Socket(SocketAddr::from((ip, port))), 7))
        }
        3 => {
            if buf.len() < 2 {
                return Err(anyhow!("truncated domain socks address"));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(anyhow!("truncated domain socks address body"));
            }
            let host = String::from_utf8(buf[2..2 + len].to_vec())?;
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Ok((Addr::Domain(host, port), 2 + len + 2))
        }
        4 => {
            if buf.len() < 19 {
                return Err(anyhow!("truncated ipv6 socks address"));
            }
            let ip: [u8; 16] = buf[1..17].try_into().unwrap();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Addr::Socket(SocketAddr::from((ip, port))), 19))
        }
        atyp => Err(anyhow!("unknown socks atyp {atyp}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound_basic;
    use serde_json::json;
    use std::time::Duration;

    async fn spawn_echo_server() -> SocketAddr {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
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

    async fn reserve_port() -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ln.local_addr().unwrap().port()
    }

    async fn connect_retry(port: u16) -> TcpStream {
        for _ in 0..20 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        TcpStream::connect(("127.0.0.1", port)).await.unwrap()
    }

    fn direct_router() -> Arc<Router> {
        let mut reg = Registry::default();
        let d = outbound_basic::build(&json!({"type": "direct", "tag": "direct"}), &reg)
            .unwrap()
            .unwrap();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), d);
        Arc::new(Router::new(&json!({}), reg).unwrap())
    }

    #[tokio::test]
    async fn test_socks5_inbound_connect_echo() {
        let echo_addr = spawn_echo_server().await;
        let port = reserve_port().await;
        let router = direct_router();
        tokio::spawn(async move {
            let _ = serve(
                json!({
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": port
                }),
                router,
            )
            .await;
        });

        let mut s = connect_retry(port).await;
        // Greeting: VER=5, NMETHODS=1, NOAUTH=0
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g_resp = [0u8; 2];
        s.read_exact(&mut g_resp).await.unwrap();
        assert_eq!(g_resp, [0x05, 0x00]);

        // CONNECT echo_addr
        let mut req = vec![0x05, 0x01, 0x00];
        req.extend_from_slice(&Addr::Socket(echo_addr).encode_socks());
        s.write_all(&req).await.unwrap();

        let mut hdr = [0u8; 3];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x05);
        assert_eq!(hdr[1], 0x00);
        let _bnd = read_socks_addr(&mut s).await.unwrap();

        s.write_all(b"ping-socks5").await.unwrap();
        let mut out = [0u8; 11];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping-socks5");
    }

    #[tokio::test]
    async fn test_http_inbound_connect_echo() {
        let echo_addr = spawn_echo_server().await;
        let port = reserve_port().await;
        let router = direct_router();
        tokio::spawn(async move {
            let _ = serve(
                json!({
                    "type": "http",
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "listen_port": port
                }),
                router,
            )
            .await;
        });

        let mut s = connect_retry(port).await;
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();

        // Read until \r\n\r\n
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        loop {
            s.read_exact(&mut b).await.unwrap();
            resp.push(b[0]);
            if resp.len() >= 4 && &resp[resp.len() - 4..] == b"\r\n\r\n" {
                break;
            }
        }
        let resp_str = String::from_utf8(resp).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200"), "got: {resp_str}");

        s.write_all(b"ping-http-connect").await.unwrap();
        let mut out = [0u8; 17];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping-http-connect");
    }
}

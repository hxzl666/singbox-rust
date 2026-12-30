//! Local proxy inbounds: `socks` (SOCKS5 RFC 1928/1929), `http` (CONNECT +
//! plain HTTP proxy), and `mixed` (first-byte peek dispatch).
//!
//! Implemented:
//! - SOCKS5 CONNECT / HTTP CONNECT: calls `Router::route_decision()` with
//!   `RouteContext` (`network="tcp"`, peer `source`); when `router.needs_sniff()`
//!   is true, sends the success reply first and peeks the first client packet
//!   (~300ms timeout, non-consuming `TcpStream::peek`) before routing.
//! - Plain HTTP proxy: passes the buffered HTTP request headers as `sniff_payload`
//!   to `Router::route_decision()` and dials the decision `dest`.
//! - SOCKS5 UDP ASSOCIATE: routes each new destination via `route_decision()` with
//!   `network="udp"`, `source`, and first datagram payload; `HijackDns` or
//!   `outbound.kind() == "dns"` calls `DnsClient::exchange()` and encapsulates the
//!   DNS reply back to the client (source addr = original dest) without inserting
//!   into the UDP session table.
//! - TCP DNS hijack (`HijackDns` or `outbound.kind() == "dns"` on SOCKS5/HTTP
//!   CONNECT): loops over RFC 1035 2-byte length-prefixed TCP DNS queries regardless
//!   of destination port.
//!
//! Limitations:
//! - When `router.needs_sniff()` is true on SOCKS5/HTTP CONNECT, the proxy must
//!   reply success before peeking client bytes, so a subsequent route reject or
//!   upstream dial failure closes the tunnel rather than returning a pre-tunnel
//!   SOCKS/HTTP error code (inherent to post-handshake sniffing).

use crate::core::*;
use crate::route::{RouteContext, RouteDecision, Router};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const SNIFF_PEEK_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Clone)]
struct InboundCtx {
    tag: String,
    kind: String,
    listen_ip: IpAddr,
    users: Vec<(String, String)>,
    router: Arc<Router>,
}

#[derive(Debug)]
struct LocalInboundConfig {
    tag: String,
    kind: String,
    listen: IpAddr,
    listen_port: u16,
    users: Vec<(String, String)>,
}

fn parse_config_inner(v: &Value, check_schema: bool) -> Result<LocalInboundConfig> {
    if !v.is_object() {
        return Err(anyhow!("local inbound must be an object, got {v}"));
    }
    let kind = s_strict(v, "type", "local inbound")?
        .unwrap_or("")
        .to_string();
    if !matches!(kind.as_str(), "socks" | "http" | "mixed") {
        return Err(anyhow!("inbound_local: unsupported type '{kind}'"));
    }
    let tag = s_strict(v, "tag", &format!("{kind} inbound"))?
        .unwrap_or("")
        .to_string();
    let ctx = if tag.is_empty() {
        format!("{kind} inbound")
    } else {
        format!("{kind} inbound '{tag}'")
    };
    if check_schema {
        crate::validate::validate_inbound_schema_for_kind(&kind, v, &ctx)?;
    }
    let listen = parse_listen_ip(v, &ctx, "127.0.0.1")?;
    // 0..=65535 allows ephemeral port 0 for listen_port while rejecting wraps (>65535).
    let listen_port =
        u16_strict(v, "listen_port", &ctx)?.ok_or_else(|| anyhow!("{ctx}: missing listen_port"))?;

    let mut users = Vec::new();
    for (idx, uval) in arr_strict(v, "users", &ctx)?.into_iter().enumerate() {
        let uctx = format!("{ctx} users[{idx}]");
        if !uval.is_object() {
            return Err(anyhow!("{uctx} must be an object, got {uval}"));
        }
        // Validate field types first so wrong-typed password reports `password`.
        let uname = s_strict(uval, "username", &uctx)?;
        let pass = s_strict(uval, "password", &uctx)?;
        // Every user entry must provide a non-empty `username` so an incomplete
        // object (e.g. `users: [{}]`) can never be silently dropped and downgrade
        // the inbound to no-auth. `password` is explicitly optional and defaults
        // to `""` (empty password is valid in RFC 1929 SOCKS5 and HTTP Basic auth).
        let uname = match uname {
            Some(u) if !u.is_empty() => u,
            _ => return Err(anyhow!("{uctx}: missing or empty 'username'")),
        };
        let pass = pass.unwrap_or("");
        if matches!(kind.as_str(), "socks" | "mixed") {
            if uname.len() > 255 {
                return Err(anyhow!("{uctx}: 'username' exceeds SOCKS5 255-byte limit"));
            }
            if pass.len() > 255 {
                return Err(anyhow!("{uctx}: 'password' exceeds SOCKS5 255-byte limit"));
            }
        }
        if matches!(kind.as_str(), "http" | "mixed") && uname.contains(':') {
            return Err(anyhow!(
                "{uctx}: 'username' must not contain ':' in HTTP Basic auth"
            ));
        }
        users.push((uname.to_string(), pass.to_string()));
    }

    Ok(LocalInboundConfig {
        tag,
        kind,
        listen,
        listen_port,
        users,
    })
}

fn parse_config(v: &Value) -> Result<LocalInboundConfig> {
    parse_config_inner(v, true)
}

pub(crate) fn validate_inbound_semantics(v: &Value) -> Result<()> {
    parse_config_inner(v, false).map(|_| ())
}

pub fn validate_inbound(v: &Value) -> Result<()> {
    parse_config_inner(v, true).map(|_| ())
}

pub async fn serve(v: Value, router: Arc<Router>) -> Result<()> {
    let cfg = parse_config(&v)?;
    let listener = TcpListener::bind((cfg.listen, cfg.listen_port)).await?;
    let listen_ip = listener.local_addr()?.ip();
    tracing::info!(
        tag = %cfg.tag,
        kind = %cfg.kind,
        addr = %listener.local_addr()?,
        "local inbound listening"
    );

    let ctx = Arc::new(InboundCtx {
        tag: cfg.tag,
        kind: cfg.kind,
        listen_ip,
        users: cfg.users,
        router,
    });

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Some(pending) = crate::relay::try_acquire_pending() else {
                    drop(stream); // pending quota full: refuse-new
                    continue;
                };
                let ctx = ctx.clone();
                tokio::spawn(crate::relay::with_pending(pending, async move {
                    if let Err(e) = handle_conn(stream, ctx).await {
                        tracing::warn!(%peer, error = %e, "inbound connection error");
                    }
                }));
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
            return Err(anyhow!(
                "socks5: client does not support username/password auth"
            ));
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
        let valid = ctx
            .users
            .iter()
            .any(|(u, p)| u == uname.as_ref() && p == pass.as_ref());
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
            let peer = stream.peer_addr().ok();
            let bnd = stream.local_addr().ok().map(Addr::Socket);
            if ctx.router.needs_sniff() {
                send_socks_reply(&mut stream, 0x00, bnd.as_ref()).await?;
                let sniff_payload = peek_first_packet(&stream).await;
                let rctx = RouteContext {
                    network: "tcp".into(),
                    source: peer,
                    sniff_payload,
                    dns_query_type: None,
                    process_name: None,
                    process_path: None,
                };
                match ctx.router.route_decision(&ctx.tag, &dest, &rctx).await? {
                    RouteDecision::HijackDns { .. } => {
                        return handle_tcp_dns_hijack(&mut stream, &[], &ctx.router, &ctx.tag)
                            .await;
                    }
                    RouteDecision::Outbound {
                        outbound,
                        dest: final_dest,
                        dial_ctx,
                    } => {
                        if outbound.kind() == "dns" {
                            return handle_tcp_dns_hijack(&mut stream, &[], &ctx.router, &ctx.tag)
                                .await;
                        }
                        let permit = crate::relay::try_acquire_established()
                            .ok_or_else(crate::relay::quota_error)?;
                        let mut upstream = outbound.dial_tcp_ctx(&final_dest, &dial_ctx).await?;
                        let _ = crate::relay::relay_bidirectional_with_permit(
                            &mut stream,
                            &mut upstream,
                            permit,
                        )
                        .await?;
                        Ok(())
                    }
                }
            } else {
                let rctx = RouteContext {
                    network: "tcp".into(),
                    source: peer,
                    sniff_payload: None,
                    dns_query_type: None,
                    process_name: None,
                    process_path: None,
                };
                let decision = match ctx.router.route_decision(&ctx.tag, &dest, &rctx).await {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = send_socks_reply(&mut stream, 0x01, None).await;
                        return Err(e);
                    }
                };
                match decision {
                    RouteDecision::HijackDns { .. } => {
                        send_socks_reply(&mut stream, 0x00, bnd.as_ref()).await?;
                        handle_tcp_dns_hijack(&mut stream, &[], &ctx.router, &ctx.tag).await
                    }
                    RouteDecision::Outbound {
                        outbound,
                        dest: final_dest,
                        dial_ctx,
                    } => {
                        if outbound.kind() == "dns" {
                            send_socks_reply(&mut stream, 0x00, bnd.as_ref()).await?;
                            return handle_tcp_dns_hijack(&mut stream, &[], &ctx.router, &ctx.tag)
                                .await;
                        }
                        let permit = crate::relay::try_acquire_established()
                            .ok_or_else(crate::relay::quota_error)?;
                        let mut upstream = match outbound.dial_tcp_ctx(&final_dest, &dial_ctx).await {
                            Ok(s) => s,
                            Err(e) => {
                                let _ = send_socks_reply(&mut stream, 0x01, None).await;
                                return Err(e);
                            }
                        };
                        send_socks_reply(&mut stream, 0x00, bnd.as_ref()).await?;
                        let _ = crate::relay::relay_bidirectional_with_permit(
                            &mut stream,
                            &mut upstream,
                            permit,
                        )
                        .await?;
                        Ok(())
                    }
                }
            }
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

async fn peek_first_packet(stream: &TcpStream) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(SNIFF_PEEK_TIMEOUT, stream.peek(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            Some(buf)
        }
        _ => None,
    }
}

async fn handle_tcp_dns_hijack(
    stream: &mut TcpStream,
    prefix: &[u8],
    router: &Router,
    inbound_tag: &str,
) -> Result<()> {
    let dns = router.dns_client();
    let mut pending = prefix.to_vec();
    let mut tmp = [0u8; 2048];
    loop {
        while pending.len() < 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            pending.extend_from_slice(&tmp[..n]);
        }
        let msg_len = u16::from_be_bytes([pending[0], pending[1]]) as usize;
        if msg_len == 0 {
            return Ok(());
        }
        while pending.len() < 2 + msg_len {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            pending.extend_from_slice(&tmp[..n]);
        }
        let query = pending[2..2 + msg_len].to_vec();
        pending.drain(..2 + msg_len);

        let resp = dns.exchange_ctx(&query, Some(inbound_tag)).await?;
        let rlen =
            u16::try_from(resp.len()).map_err(|_| anyhow!("dns tcp hijack response too large"))?;
        stream.write_all(&rlen.to_be_bytes()).await?;
        stream.write_all(&resp).await?;
        stream.flush().await?;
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

async fn udp_send_client(udp: &UdpSocket, data: &[u8], cli: SocketAddr) -> std::io::Result<()> {
    match udp.send_to(data, cli).await {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // In restricted sandboxes where unconnected sendto() returns EPERM,
            // connecting the dedicated per-association UDP socket to the client works.
            udp.connect(cli).await?;
            udp.send(data).await?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

async fn handle_socks_udp(mut ctrl: TcpStream, ctx: Arc<InboundCtx>) -> Result<()> {
    let udp = Arc::new(UdpSocket::bind(SocketAddr::new(ctx.listen_ip, 0)).await?);
    let local_udp = udp.local_addr()?;
    send_socks_reply(&mut ctrl, 0x00, Some(&Addr::Socket(local_udp))).await?;
    // Association established: pending handshake deadline no longer
    // applies (association lifetime is bounded by the control
    // connection + per-session idle reap + global UDP quota).
    let _established =
        crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
    crate::relay::release_pending();

    let client_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    // Capped + idle-reaped session table (dest -> session, target,
    // last activity, reply task).
    type SocksUdpSessionEntry = (
        Arc<dyn UdpSession>,
        Addr,
        crate::relay::UdpActivity,
        tokio::task::JoinHandle<()>,
        tokio::sync::OwnedSemaphorePermit,
    );
    let mut sessions: HashMap<Addr, SocksUdpSessionEntry> = HashMap::new();
    let mut reap = tokio::time::interval(Duration::from_secs(30));
    reap.tick().await;
    let mut ctrl_buf = [0u8; 64];
    let mut pkt_buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            _ = reap.tick() => {
                sessions.retain(|_, (_, _, last, task, _permit)| {
                    if last.expired() {
                        task.abort();
                        false
                    } else {
                        true
                    }
                });
            }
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
                *client_addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(src_cli);

                if n < 4 || pkt_buf[0] != 0 || pkt_buf[1] != 0 || pkt_buf[2] != 0 {
                    // Invalid RSV or fragmented datagram (FRAG != 0): drop.
                    continue;
                }
                let (dest, consumed) = match parse_socks_addr_slice(&pkt_buf[3..n]) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let payload = &pkt_buf[3 + consumed..n];

                // Prune idle before the cap check so a table full
                // of dead sessions does not refuse live ones.
                sessions.retain(|_, (_, _, last, task, _permit)| {
                    if last.expired() {
                        task.abort();
                        false
                    } else {
                        true
                    }
                });
                let (sess, send_dest) = if let Some((existing, target_dest, last, _, _)) =
                    sessions.get_mut(&dest)
                {
                    last.touch();
                    (existing.clone(), target_dest.clone())
                } else if sessions.len() >= crate::relay::UDP_MAX_SESSIONS {
                    continue; // refuse new session past cap
                } else {
                    // Global cap across all associations/tables.
                    let Some(udp_permit) = crate::relay::try_acquire_udp_session() else {
                        continue;
                    };
                    let rctx = RouteContext {
                        network: "udp".into(),
                        source: Some(src_cli),
                        sniff_payload: Some(payload.to_vec()),
                        dns_query_type: None,
                        process_name: None,
                        process_path: None,
                    };
                    let decision = match ctx.router.route_decision(&ctx.tag, &dest, &rctx).await {
                        Ok(d) => d,
                        Err(e) => {
                            tracing::warn!(dest = %dest, error = %e, "socks5 udp route failed");
                            continue;
                        }
                    };
                    let (ob, final_dest, dial_ctx) = match decision {
                        RouteDecision::HijackDns { .. } => {
                            let dns = ctx.router.dns_client();
                            let query = payload.to_vec();
                            let udp_w = udp.clone();
                            let reply_src = dest.clone();
                            let inb_tag = ctx.tag.clone();
                            tokio::spawn(async move {
                                match dns.exchange_ctx(&query, Some(&inb_tag)).await {
                                    Ok(resp) => {
                                        let addr_bytes = reply_src.encode_socks();
                                        let mut out =
                                            Vec::with_capacity(3 + addr_bytes.len() + resp.len());
                                        out.extend_from_slice(&[0x00, 0x00, 0x00]);
                                        out.extend_from_slice(&addr_bytes);
                                        out.extend_from_slice(&resp);
                                        let _ = udp_send_client(&udp_w, &out, src_cli).await;
                                    }
                                    Err(e) => {
                                        tracing::warn!(dest = %reply_src, error = %e, "socks5 udp hijack-dns exchange failed");
                                    }
                                }
                            });
                            continue;
                        }
                        RouteDecision::Outbound {
                            outbound,
                            dest: fd,
                            dial_ctx,
                        } => {
                            if outbound.kind() == "dns" {
                                let dns = ctx.router.dns_client();
                                let query = payload.to_vec();
                                let udp_w = udp.clone();
                                let reply_src = dest.clone();
                                let inb_tag = ctx.tag.clone();
                                tokio::spawn(async move {
                                    match dns.exchange_ctx(&query, Some(&inb_tag)).await {
                                        Ok(resp) => {
                                            let addr_bytes = reply_src.encode_socks();
                                            let mut out =
                                                Vec::with_capacity(3 + addr_bytes.len() + resp.len());
                                            out.extend_from_slice(&[0x00, 0x00, 0x00]);
                                            out.extend_from_slice(&addr_bytes);
                                            out.extend_from_slice(&resp);
                                            let _ = udp_send_client(&udp_w, &out, src_cli).await;
                                        }
                                        Err(e) => {
                                            tracing::warn!(dest = %reply_src, error = %e, "socks5 udp dns outbound exchange failed");
                                        }
                                    }
                                });
                                continue;
                            }
                            (outbound, fd, dial_ctx)
                        }
                    };

                    let sess_box = match ob.dial_udp_ctx(&final_dest, &dial_ctx).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::warn!(dest = %final_dest, error = %e, "socks5 udp dial_udp failed");
                            continue;
                        }
                    };
                    let sess: Arc<dyn UdpSession> = Arc::from(sess_box);

                    let activity = crate::relay::UdpActivity::new();
                    let sess_r = sess.clone();
                    let udp_w = udp.clone();
                    let cli_ref = client_addr.clone();
                    let act_r = activity.clone();
                    let handle = tokio::spawn(async move {
                        while let Ok((from_addr, data)) = sess_r.recv().await {
                            act_r.touch(); // replies count as activity
                            let target_cli = *cli_ref.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(cli) = target_cli {
                                let addr_bytes = from_addr.encode_socks();
                                let mut out = Vec::with_capacity(3 + addr_bytes.len() + data.len());
                                out.extend_from_slice(&[0x00, 0x00, 0x00]);
                                out.extend_from_slice(&addr_bytes);
                                out.extend_from_slice(&data);
                                if udp_send_client(&udp_w, &out, cli).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    sessions.insert(
                        dest.clone(),
                        (sess.clone(), final_dest.clone(), activity, handle, udp_permit),
                    );
                    (sess, final_dest)
                };

                if let Err(e) = sess.send(&send_dest, payload).await {
                    tracing::warn!(dest = %send_dest, error = %e, "socks5 udp send failed");
                    if let Some((_, _, _, task, _permit)) = sessions.remove(&dest) {
                        task.abort();
                    }
                }
            }
        }
    }

    for (_, (_, _, _, task, _permit)) in sessions {
        task.abort();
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
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n",
                )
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

    let peer = stream.peer_addr().ok();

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
        if ctx.router.needs_sniff() {
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            stream.flush().await?;
            let sniff_payload = if !leftover.is_empty() {
                Some(leftover.to_vec())
            } else {
                peek_first_packet(&stream).await
            };
            let rctx = RouteContext {
                network: "tcp".into(),
                source: peer,
                sniff_payload,
                dns_query_type: None,
                process_name: None,
                process_path: None,
            };
            match ctx.router.route_decision(&ctx.tag, &dest, &rctx).await? {
                RouteDecision::HijackDns { .. } => {
                    return handle_tcp_dns_hijack(&mut stream, leftover, &ctx.router, &ctx.tag)
                        .await;
                }
                RouteDecision::Outbound {
                    outbound,
                    dest: final_dest,
                    dial_ctx,
                } => {
                    if outbound.kind() == "dns" {
                        return handle_tcp_dns_hijack(&mut stream, leftover, &ctx.router, &ctx.tag)
                            .await;
                    }
                    let permit = crate::relay::try_acquire_established()
                        .ok_or_else(crate::relay::quota_error)?;
                    let mut upstream = outbound.dial_tcp_ctx(&final_dest, &dial_ctx).await?;
                    if !leftover.is_empty() {
                        upstream.write_all(leftover).await?;
                    }
                    let _ = crate::relay::relay_bidirectional_with_permit(
                        &mut stream,
                        &mut upstream,
                        permit,
                    )
                    .await?;
                    Ok(())
                }
            }
        } else {
            let rctx = RouteContext {
                network: "tcp".into(),
                source: peer,
                sniff_payload: None,
                dns_query_type: None,
                process_name: None,
                process_path: None,
            };
            let decision = match ctx.router.route_decision(&ctx.tag, &dest, &rctx).await {
                Ok(d) => d,
                Err(e) => {
                    let _ = stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return Err(e);
                }
            };
            match decision {
                RouteDecision::HijackDns { .. } => {
                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await?;
                    stream.flush().await?;
                    handle_tcp_dns_hijack(&mut stream, leftover, &ctx.router, &ctx.tag).await
                }
                RouteDecision::Outbound {
                    outbound,
                    dest: final_dest,
                    dial_ctx,
                } => {
                    if outbound.kind() == "dns" {
                        stream
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await?;
                        stream.flush().await?;
                        return handle_tcp_dns_hijack(&mut stream, leftover, &ctx.router, &ctx.tag)
                            .await;
                    }
                    let permit = crate::relay::try_acquire_established()
                        .ok_or_else(crate::relay::quota_error)?;
                    let mut upstream = match outbound.dial_tcp_ctx(&final_dest, &dial_ctx).await {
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
                    let _ = crate::relay::relay_bidirectional_with_permit(
                        &mut stream,
                        &mut upstream,
                        permit,
                    )
                    .await?;
                    Ok(())
                }
            }
        }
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
            return Err(anyhow!(
                "http inbound: expected absolute-form http:// URL, got '{target}'"
            ));
        };

        let split_pos = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        // URL authority: strip userinfo (`user[:pass]@host`)
        // before host validation; the dialed/Host authority is
        // the host[:port] part only.
        let authority = match rest[..split_pos].rsplit_once('@') {
            Some((_, host_port)) => host_port,
            None => &rest[..split_pos],
        };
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

        let rctx = RouteContext {
            network: "tcp".into(),
            source: peer,
            sniff_payload: Some(buf[..hdr_end + 4].to_vec()),
            dns_query_type: None,
            process_name: None,
            process_path: None,
        };
        let (ob, final_dest, dial_ctx) =
            match ctx.router.route_decision(&ctx.tag, &dest, &rctx).await {
                Ok(RouteDecision::Outbound {
                    outbound,
                    dest: fd,
                    dial_ctx,
                }) => {
                    if outbound.kind() == "dns" {
                        let _ = stream
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        return Err(anyhow!(
                            "http plain proxy cannot forward to dns outbound '{}'",
                            outbound.tag()
                        ));
                    }
                    (outbound, fd, dial_ctx)
                }
                Ok(RouteDecision::HijackDns { dest: fd }) => {
                    let _ = stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return Err(anyhow!("http plain proxy cannot hijack-dns for {fd}"));
                }
                Err(e) => {
                    let _ = stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return Err(e);
                }
            };
        let permit =
            crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
        let mut upstream = match ob.dial_tcp_ctx(&final_dest, &dial_ctx).await {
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
        let _ = crate::relay::relay_bidirectional_with_permit(&mut stream, &mut upstream, permit)
            .await?;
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
    let (host, port, bracketed) = if let Some(rest) = authority.strip_prefix('[') {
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
        (host, port, true)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>()?;
        (h, port, false)
    } else {
        let port = default_port.ok_or_else(|| anyhow!("missing port in authority: {authority}"))?;
        (authority, port, false)
    };
    if port == 0 {
        return Err(anyhow!("port 0 in authority: {authority}"));
    }
    if bracketed {
        // Bracketed authority must hold a valid IPv6 address.
        let ip: std::net::Ipv6Addr = host
            .parse()
            .map_err(|_| anyhow!("invalid ipv6 authority: {authority}"))?;
        return Ok(Addr::Socket(SocketAddr::new(IpAddr::V6(ip), port)));
    }
    // Unbracketed IPv6 leaves a bare-IPv6 host part after the
    // port split; authority form requires `[v6]:port`.
    if !is_valid_bare_host(host) || host.contains(':') {
        return Err(anyhow!("invalid host in authority: {authority}"));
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

    #[cfg(unix)]
    fn bind_reuse_udp_test(
        addr: SocketAddr,
        peer: Option<SocketAddr>,
    ) -> std::io::Result<UdpSocket> {
        use std::os::unix::io::FromRawFd;
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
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
        let SocketAddr::V4(v4) = addr else {
            unsafe { libc::close(fd) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "v4 only",
            ));
        };
        let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = v4.port().to_be();
        sa.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
        let rc = unsafe {
            libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        std_sock.set_nonblocking(true)?;
        if let Some(p) = peer {
            std_sock.connect(p)?;
        }
        UdpSocket::from_std(std_sock)
    }

    #[tokio::test]
    async fn test_socks5_udp_and_tcp_dns_hijack() {
        // Local UDP DNS stub returning 10.20.30.40 for any A query
        #[cfg(unix)]
        let dns_sock = bind_reuse_udp_test("127.0.0.1:0".parse().unwrap(), None).unwrap();
        #[cfg(not(unix))]
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_local = dns_sock.local_addr().unwrap();
        let dns_port = dns_local.port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await else {
                    break;
                };
                let req = &buf[..n];
                if let Ok((_qname, _qtype, _qclass, q_end)) =
                    crate::dns::parse_dns_query_details(req)
                {
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&req[0..2]);
                    resp.extend_from_slice(&[0x81, 0x80]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&[0, 0, 0, 0]);
                    resp.extend_from_slice(&req[12..q_end]);
                    resp.extend_from_slice(&[
                        0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 20, 30, 40,
                    ]);
                    if let Err(e) = dns_sock.send_to(&resp, peer).await {
                        if e.kind() == std::io::ErrorKind::PermissionDenied {
                            #[cfg(unix)]
                            if let Ok(reply) = bind_reuse_udp_test(dns_local, Some(peer)) {
                                let _ = reply.send(&resp).await;
                            }
                        }
                    }
                }
            }
        });

        let mut reg = Registry::default();
        for (kind, tag) in [("direct", "direct"), ("dns", "dns-out")] {
            let ob = outbound_basic::build(&json!({"type": kind, "tag": tag}), &reg)
                .unwrap()
                .unwrap();
            reg.order.push(tag.into());
            reg.outbounds.insert(tag.into(), ob);
        }
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "udp", "tag": "stub", "server": "127.0.0.1", "server_port": dns_port }
                ],
                "final": "stub"
            },
            "route": {
                "final": "direct",
                "rules": [
                    { "action": "sniff" },
                    { "protocol": "dns", "outbound": "dns-out" },
                    { "port": 5353, "action": "hijack-dns" }
                ]
            }
        });
        let router = Arc::new(Router::new(&cfg, reg).unwrap());
        let port = reserve_port().await;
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

        // 1. SOCKS5 UDP ASSOCIATE -> DNS query to 8.8.8.8:53 hits sniff+protocol=dns -> dns-out
        let mut ctrl = connect_retry(port).await;
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g_resp = [0u8; 2];
        ctrl.read_exact(&mut g_resp).await.unwrap();
        assert_eq!(g_resp, [0x05, 0x00]);

        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut hdr = [0u8; 3];
        ctrl.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[1], 0x00);
        let bnd = read_socks_addr(&mut ctrl).await.unwrap();
        let relay = bnd.resolve().await.unwrap();

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.connect(relay).await.unwrap();
        let dns_dest = Addr::Socket("8.8.8.8:53".parse().unwrap());
        let query = crate::dns::build_query(0x7777, "hijack.test", 1).unwrap();
        let mut pkt = vec![0x00, 0x00, 0x00];
        pkt.extend_from_slice(&dns_dest.encode_socks());
        pkt.extend_from_slice(&query);
        cli_udp.send(&pkt).await.unwrap();

        let mut rbuf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(3), cli_udp.recv(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[0..3], &[0, 0, 0]);
        let (src_addr, consumed) = parse_socks_addr_slice(&rbuf[3..n]).unwrap();
        assert_eq!(src_addr, dns_dest);
        let dns_resp = &rbuf[3 + consumed..n];
        assert_eq!(&dns_resp[0..2], &[0x77, 0x77]);
        let ips = crate::dns::parse_response(dns_resp).unwrap();
        assert_eq!(
            ips,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 30, 40))]
        );

        // 2. SOCKS5 CONNECT to non-53 port 5353 -> hijack-dns over TCP (length-prefixed)
        let mut tcp = connect_retry(port).await;
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        tcp.read_exact(&mut g_resp).await.unwrap();
        let mut creq = vec![0x05, 0x01, 0x00];
        creq.extend_from_slice(&Addr::Socket("8.8.8.8:5353".parse().unwrap()).encode_socks());
        tcp.write_all(&creq).await.unwrap();
        tcp.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[1], 0x00);
        let _ = read_socks_addr(&mut tcp).await.unwrap();

        let q2 = crate::dns::build_query(0x8888, "tcp-hijack.test", 1).unwrap();
        tcp.write_all(&(q2.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp.write_all(&q2).await.unwrap();
        tcp.flush().await.unwrap();

        let rlen = tokio::time::timeout(Duration::from_secs(3), tcp.read_u16())
            .await
            .unwrap()
            .unwrap() as usize;
        let mut resp2 = vec![0u8; rlen];
        tcp.read_exact(&mut resp2).await.unwrap();
        assert_eq!(&resp2[0..2], &[0x88, 0x88]);
        let ips2 = crate::dns::parse_response(&resp2).unwrap();
        assert_eq!(
            ips2,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(10, 20, 30, 40))]
        );
    }

    #[test]
    fn test_local_inbound_strict_config_validation() {
        // Valid baseline (including ephemeral port 0)
        assert!(parse_config(&json!({
            "type": "mixed",
            "tag": "m",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "users": [{"username": "alice", "password": "secret"}]
        }))
        .is_ok());

        // listen_port narrowing wrap (65537 -> 1) and wrong types
        for bad_port in [
            json!(65537),
            json!(65536),
            json!(-1),
            json!("1080"),
            json!(false),
            json!([]),
        ] {
            let err = parse_config(&json!({
                "type": "socks",
                "tag": "s",
                "listen": "127.0.0.1",
                "listen_port": bad_port
            }))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("listen_port"),
                "expected listen_port in: {err}"
            );
        }

        // listen wrong types (including default-like false/0/[])
        for bad_listen in [json!(false), json!(0), json!([]), json!({})] {
            let err = parse_config(&json!({
                "type": "http",
                "tag": "h",
                "listen": bad_listen,
                "listen_port": 8080
            }))
            .unwrap_err()
            .to_string();
            assert!(err.contains("listen"), "expected listen in: {err}");
        }

        // users wrong container type & non-object item
        for bad_users in [json!({}), json!("u"), json!(false), json!(0)] {
            let err = parse_config(&json!({
                "type": "socks",
                "tag": "s",
                "listen_port": 1080,
                "users": bad_users
            }))
            .unwrap_err()
            .to_string();
            assert!(err.contains("users"), "expected users in: {err}");
        }
        let err = parse_config(&json!({
            "type": "socks",
            "tag": "s",
            "listen_port": 1080,
            "users": ["alice"]
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("users[0]"), "expected users[0] in: {err}");

        // users[].username / users[].password wrong types (incl. password without username)
        let err = parse_config(&json!({
            "type": "socks",
            "tag": "s",
            "listen_port": 1080,
            "users": [{"username": 123, "password": "pw"}]
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("username"), "expected username in: {err}");

        let err = parse_config(&json!({
            "type": "http",
            "tag": "h",
            "listen_port": 8080,
            "users": [{"username": "alice", "password": false}]
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("password"), "expected password in: {err}");

        let err = parse_config(&json!({
            "type": "mixed",
            "tag": "m",
            "listen_port": 1080,
            "users": [{"password": 42}]
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("password"), "expected password in: {err}");
    }

    #[test]
    fn test_local_inbound_users_username_and_password_parity() {
        let check_all = |inb: &Value, expect_ok: bool, label: &str| {
            let full_cfg = json!({
                "inbounds": [inb],
                "outbounds": [{"type": "direct", "tag": "d"}]
            });
            let r_val = crate::validate::validate_config(&full_cfg);
            let r_sem = validate_inbound_semantics(inb);
            let r_inb = validate_inbound(inb);
            let r_parse = parse_config(inb);
            assert_eq!(
                r_val.is_ok(),
                expect_ok,
                "{label}: validate_config={r_val:?}"
            );
            assert_eq!(
                r_sem.is_ok(),
                expect_ok,
                "{label}: validate_inbound_semantics={r_sem:?}"
            );
            assert_eq!(
                r_inb.is_ok(),
                expect_ok,
                "{label}: validate_inbound={r_inb:?}"
            );
            assert_eq!(
                r_parse.is_ok(),
                expect_ok,
                "{label}: parse_config={r_parse:?}"
            );
        };

        for kind in ["socks", "http", "mixed"] {
            // Missing or empty username MUST fail everywhere (never silently drop to no-auth)
            for (label, users) in [
                ("empty user object", json!([{}])),
                ("password only", json!([{"password": "secret"}])),
                ("empty username", json!([{"username": ""}])),
                (
                    "empty username with password",
                    json!([{"username": "", "password": "secret"}]),
                ),
                (
                    "null username",
                    json!([{"username": null, "password": "secret"}]),
                ),
                (
                    "valid user followed by empty object",
                    json!([{"username": "alice", "password": "pw"}, {}]),
                ),
            ] {
                let inb = json!({
                    "type": kind,
                    "tag": "in",
                    "listen_port": 1080,
                    "users": users
                });
                check_all(&inb, false, &format!("{kind} {label}"));
            }

            // Explicit password rules: optional / empty / null password allowed with non-empty username,
            // and auth remains enabled (users vec is non-empty).
            for (label, users, expected_pass) in [
                ("username only", json!([{"username": "alice"}]), ""),
                (
                    "explicit empty password",
                    json!([{"username": "alice", "password": ""}]),
                    "",
                ),
                (
                    "null password",
                    json!([{"username": "alice", "password": null}]),
                    "",
                ),
                (
                    "username and password",
                    json!([{"username": "alice", "password": "secret"}]),
                    "secret",
                ),
            ] {
                let inb = json!({
                    "type": kind,
                    "tag": "in",
                    "listen_port": 1080,
                    "users": users
                });
                check_all(&inb, true, &format!("{kind} {label}"));
                let parsed = parse_config(&inb).unwrap();
                assert_eq!(
                    parsed.users,
                    vec![("alice".to_string(), expected_pass.to_string())],
                    "{kind} {label}"
                );
            }

            // Omitted or empty users array remains no-auth
            for (label, inb) in [
                (
                    "omitted users",
                    json!({"type": kind, "tag": "in", "listen_port": 1080}),
                ),
                (
                    "empty users array",
                    json!({"type": kind, "tag": "in", "listen_port": 1080, "users": []}),
                ),
            ] {
                check_all(&inb, true, &format!("{kind} {label}"));
                assert!(parse_config(&inb).unwrap().users.is_empty());
            }
        }

        // Protocol-specific credential constraints:
        // SOCKS5 RFC 1929 255-byte limit on username/password (socks + mixed)
        let long_str = "a".repeat(256);
        for kind in ["socks", "mixed"] {
            check_all(
                &json!({
                    "type": kind, "tag": "in", "listen_port": 1080,
                    "users": [{"username": long_str, "password": "p"}]
                }),
                false,
                &format!("{kind} username > 255B"),
            );
            check_all(
                &json!({
                    "type": kind, "tag": "in", "listen_port": 1080,
                    "users": [{"username": "alice", "password": long_str}]
                }),
                false,
                &format!("{kind} password > 255B"),
            );
        }
        // HTTP Basic auth forbids ':' in username (http + mixed)
        for kind in ["http", "mixed"] {
            check_all(
                &json!({
                    "type": kind, "tag": "in", "listen_port": 8080,
                    "users": [{"username": "a:b", "password": "p"}]
                }),
                false,
                &format!("{kind} username with colon"),
            );
        }
    }
}

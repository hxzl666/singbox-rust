//! VLESS / Trojan / AnyTLS / Naive clients + VLESS/Trojan/AnyTLS inbounds,
//! from public protocol specs. No Concord code used.
//!
//! Implemented: VLESS TCP (uuid, addons skip, tls+transport; response header
//! stripped lazily), Trojan TCP (sha224 hex auth, tls+transport), AnyTLS
//! (sha256 auth + padding, frame codec cmd/sid/len, one stream per session,
//! no session reuse pool), Naive client (HTTPS HTTP/2 CONNECT with Basic
//! auth over hand-written minimal h2).
//! Explicitly unsupported (errors, never faked): VLESS flow
//! xtls-rprx-vision and VLESS encryption, Trojan/AnyTLS/VLESS UDP,
//! Naive server, AnyTLS multi-stream session reuse.
//! Router: crate::route::Router::route(inbound_tag,&Addr)->OutboundRef.

use crate::core::*;
use crate::tls_util::{tls_client, tls_server};
use crate::transport::{bridged, h2_frame, h2_read_frame, hpack_literal, wrap_client, wrap_server};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha224, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn tls_cfg(v: &Value) -> Value {
    v.get("tls").cloned().unwrap_or(Value::Null)
}
fn transport_cfg(v: &Value) -> Value {
    v.get("transport").cloned().unwrap_or(Value::Null)
}

async fn dial_wire(v: &Value, server: &Addr) -> Result<BoxStream> {
    let addr = server.resolve().await?;
    let mut stream = Box::pin(TcpStream::connect(addr).await?) as BoxStream;
    stream = tls_client(stream, &tls_cfg(v), &server.host()).await?;
    stream = wrap_client(stream, &transport_cfg(v), server).await?;
    Ok(stream)
}

async fn accept_wire(stream: BoxStream, v: &Value) -> Result<BoxStream> {
    let stream = tls_server(stream, &tls_cfg(v)).await?;
    wrap_server(stream, &transport_cfg(v)).await
}

fn parse_uuid(sv: &str) -> Result<[u8; 16]> {
    let u = uuid::Uuid::parse_str(sv).map_err(|_| anyhow!("bad uuid: {sv}"))?;
    Ok(*u.as_bytes())
}

/// VLESS/Trojan address encoding: atyp 1=ipv4 2=domain 3=ipv6, port first
/// for VLESS (handled by caller), addr then port here.
fn encode_addr_vless(dest: &Addr) -> Vec<u8> {
    let mut v = Vec::new();
    match dest {
        Addr::Socket(SocketAddr::V4(a)) => {
            v.push(1);
            v.extend_from_slice(&a.ip().octets());
        }
        Addr::Domain(h, _) => {
            v.push(2);
            v.push(h.len() as u8);
            v.extend_from_slice(h.as_bytes());
        }
        Addr::Socket(SocketAddr::V6(a)) => {
            v.push(3);
            v.extend_from_slice(&a.ip().octets());
        }
    }
    v
}
async fn read_addr_vless(stream: &mut BoxStream) -> Result<Addr> {
    // port already read by caller for VLESS; this reads atyp+addr only and
    // returns port 0 placeholder replaced by caller. Instead: full helper
    // below reads port first. Kept internal.
    let atyp = stream.read_u8().await?;
    match atyp {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ok(Addr::Socket(SocketAddr::from((ip, 0))))
        }
        2 => {
            let len = stream.read_u8().await? as usize;
            let mut h = vec![0u8; len];
            stream.read_exact(&mut h).await?;
            Ok(Addr::Domain(String::from_utf8(h)?, 0))
        }
        3 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ok(Addr::Socket(SocketAddr::from((ip, 0))))
        }
        _ => Err(anyhow!("vless bad atyp {atyp}")),
    }
}
fn with_port(addr: Addr, port: u16) -> Addr {
    match addr {
        Addr::Domain(h, _) => Addr::Domain(h, port),
        Addr::Socket(sa) => Addr::Socket(SocketAddr::new(sa.ip(), port)),
    }
}

// ---------------- VLESS ----------------

struct VlessOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    uuid: [u8; 16],
}
#[async_trait]
impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "vless"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let mut wire = dial_wire(&self.cfg, &self.server).await?;
        let mut header = vec![0u8]; // version
        header.extend_from_slice(&self.uuid);
        header.push(0); // addons length
        header.push(1); // cmd TCP
        header.extend_from_slice(&dest.port().to_be_bytes());
        header.extend_from_slice(&encode_addr_vless(dest));
        wire.write_all(&header).await?;
        // Lazily strip response header (version + addons) on downlink.
        Ok(bridged(move |far| async move {
            let (mut far_r, mut far_w) = tokio::io::split(far);
            let (mut wire_r, mut wire_w) = tokio::io::split(wire);
            let up = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut far_r, &mut wire_w).await;
                let _ = wire_w.shutdown().await;
            });
            let mut resp = [0u8; 2];
            if wire_r.read_exact(&mut resp).await.is_ok() {
                let addon_len = resp[1] as usize;
                if addon_len > 0 {
                    let mut addons = vec![0u8; addon_len];
                    let _ = wire_r.read_exact(&mut addons).await;
                }
                let _ = tokio::io::copy(&mut wire_r, &mut far_w).await;
            }
            let _ = far_w.shutdown().await;
            up.abort();
        }))
    }
}

// ---------------- Trojan ----------------

fn trojan_hash(password: &str) -> String {
    hex::encode(Sha224::digest(password.as_bytes()))
}
struct TrojanOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    password: String,
}
#[async_trait]
impl Outbound for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "trojan"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let mut wire = dial_wire(&self.cfg, &self.server).await?;
        let mut header = Vec::new();
        header.extend_from_slice(trojan_hash(&self.password).as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(1); // CONNECT
        header.extend_from_slice(&dest.encode_socks());
        header.extend_from_slice(b"\r\n");
        wire.write_all(&header).await?;
        Ok(wire)
    }
}

// ---------------- AnyTLS ----------------
// Frame: cmd u8 | stream_id u32 BE | length u16 BE | payload
// cmd: 0 padding, 1 SYN, 2 PSH, 3 FIN, 4 settings, 5 alert,
//      6 update-padding-scheme, 7 heartbeat-request, 8 heartbeat-response,
//      9 server-settings
const ANYTLS_SYN: u8 = 1;
const ANYTLS_PSH: u8 = 2;
const ANYTLS_FIN: u8 = 3;
const ANYTLS_SETTINGS: u8 = 4;
const ANYTLS_HEARTBEAT_REQ: u8 = 7;
const ANYTLS_HEARTBEAT_RESP: u8 = 8;

async fn anytls_write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    cmd: u8,
    sid: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    for chunk in payload.chunks(0xffff) {
        let mut head = vec![cmd];
        head.extend_from_slice(&sid.to_be_bytes());
        head.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        w.write_all(&head).await?;
        w.write_all(chunk).await?;
    }
    if payload.is_empty() {
        let mut head = vec![cmd];
        head.extend_from_slice(&sid.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        w.write_all(&head).await?;
    }
    w.flush().await
}
async fn anytls_read_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<Option<(u8, u32, Vec<u8>)>> {
    let mut head = [0u8; 7];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let sid = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let len = u16::from_be_bytes([head[5], head[6]]) as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok(Some((head[0], sid, payload)))
}

fn anytls_bridge(wire: BoxStream, first_payload: Vec<u8>, prefix: Vec<u8>) -> BoxStream {
    bridged(move |far| async move {
        let (mut far_r, mut far_w) = tokio::io::split(far);
        let (mut wire_r, wire_w) = tokio::io::split(wire);
        let wire_w = Arc::new(tokio::sync::Mutex::new(wire_w));
        if !prefix.is_empty() {
            let _ = far_w.write_all(&prefix).await;
        }
        let ww = wire_w.clone();
        let up = tokio::spawn(async move {
            {
                let mut w = ww.lock().await;
                if !first_payload.is_empty()
                    && anytls_write_frame(&mut *w, ANYTLS_PSH, 1, &first_payload)
                        .await
                        .is_err()
                {
                    return;
                }
            }
            let mut buf = vec![0u8; 16384];
            loop {
                match far_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let mut w = ww.lock().await;
                        let _ = anytls_write_frame(&mut *w, ANYTLS_FIN, 1, &[]).await;
                        break;
                    }
                    Ok(n) => {
                        let mut w = ww.lock().await;
                        if anytls_write_frame(&mut *w, ANYTLS_PSH, 1, &buf[..n])
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        loop {
            match anytls_read_frame(&mut wire_r).await {
                Ok(Some((cmd, _sid, payload))) => match cmd {
                    ANYTLS_PSH => {
                        if far_w.write_all(&payload).await.is_err() {
                            break;
                        }
                    }
                    ANYTLS_FIN => break,
                    ANYTLS_HEARTBEAT_REQ => {
                        let mut w = wire_w.lock().await;
                        let _ = anytls_write_frame(&mut *w, ANYTLS_HEARTBEAT_RESP, 0, &[]).await;
                    }
                    _ => {} // padding/settings/alert ignored
                },
                _ => break,
            }
        }
        let _ = far_w.shutdown().await;
        up.abort();
    })
}

struct AnyTlsOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    password: String,
}
#[async_trait]
impl Outbound for AnyTlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "anytls"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let mut wire = dial_wire(&self.cfg, &self.server).await?;
        // auth: sha256(password) + padding_len u16 BE + padding
        let mut auth = Sha256::digest(self.password.as_bytes()).to_vec();
        let pad_len = (rand::random::<u16>() % 128) as usize;
        auth.extend_from_slice(&(pad_len as u16).to_be_bytes());
        let mut pad = vec![0u8; pad_len];
        rand::thread_rng().fill_bytes(&mut pad);
        auth.extend_from_slice(&pad);
        wire.write_all(&auth).await?;
        // settings + SYN, then PSH with dest as first payload via bridge
        anytls_write_frame(
            &mut wire,
            ANYTLS_SETTINGS,
            0,
            b"v=2\nclient=singbox-native\n",
        )
        .await?;
        anytls_write_frame(&mut wire, ANYTLS_SYN, 1, &[]).await?;
        Ok(anytls_bridge(wire, dest.encode_socks(), Vec::new()))
    }
}

// ---------------- Naive (HTTPS h2 CONNECT client) ----------------

struct NaiveOutbound {
    tag: String,
    cfg: Value,
    server: Addr,
    username: String,
    password: String,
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
        if b(&self.cfg, "quic") {
            return Err(anyhow!("naive QUIC/H3 unsupported (HTTPS/H2 only)"));
        }
        let addr = self.server.resolve().await?;
        let raw = Box::pin(TcpStream::connect(addr).await?) as BoxStream;
        // force ALPN h2
        let mut tls = tls_cfg(&self.cfg);
        if tls.is_null() {
            tls = serde_json::json!({"enabled": true});
        }
        if let Some(obj) = tls.as_object_mut() {
            obj.insert("enabled".into(), Value::Bool(true));
            obj.insert(
                "alpn".into(),
                Value::Array(vec![Value::String("h2".into())]),
            );
        }
        let mut wire = tls_client(raw, &tls, &self.server.host()).await?;
        wire.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await?;
        wire.write_all(&h2_frame(4, 0, 0, &[])).await?;
        let authority = dest.to_string();
        let mut hp = Vec::new();
        hp.extend(hpack_literal(":method", "CONNECT"));
        hp.extend(hpack_literal(":authority", &authority));
        if !self.username.is_empty() || !self.password.is_empty() {
            let cred = STANDARD.encode(format!("{}:{}", self.username, self.password));
            hp.extend(hpack_literal("authorization", &format!("Basic {cred}")));
        }
        let mut pad = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut pad);
        hp.extend(hpack_literal("padding", &hex::encode(&pad)));
        if let Some(h) = self.cfg.get("extra_headers").and_then(|x| x.as_object()) {
            for (k, v) in h {
                if let Some(vs) = v.as_str() {
                    hp.extend(hpack_literal(&k.to_lowercase(), vs));
                }
            }
        }
        wire.write_all(&h2_frame(1, 0x4, 1, &hp)).await?;
        // read frames until HEADERS with :status 200 (indexed 0x88 or literal)
        let mut leftover: Vec<u8> = Vec::new();
        loop {
            let (typ, flags, sid, payload) = h2_read_frame(&mut wire)
                .await?
                .ok_or_else(|| anyhow!("naive: eof before CONNECT response"))?;
            match typ {
                1 => {
                    if payload.contains(&0x88) || String::from_utf8_lossy(&payload).contains("200")
                    {
                        break;
                    }
                    return Err(anyhow!("naive CONNECT rejected (non-200 HEADERS)"));
                }
                0 => leftover.extend_from_slice(&payload),
                4 if flags & 0x1 == 0 => {
                    wire.write_all(&h2_frame(4, 0x1, 0, &[])).await?;
                }
                6 if flags & 0x1 == 0 => {
                    wire.write_all(&h2_frame(6, 0x1, 0, &payload)).await?;
                }
                7 => return Err(anyhow!("naive: GOAWAY before CONNECT response")),
                _ => {
                    let _ = sid;
                }
            }
        }
        Ok(bridged(move |far| async move {
            let (mut far_r, mut far_w) = tokio::io::split(far);
            let (mut wire_r, wire_w) = tokio::io::split(wire);
            let wire_w = Arc::new(tokio::sync::Mutex::new(wire_w));
            if !leftover.is_empty() {
                let _ = far_w.write_all(&leftover).await;
            }
            let ww = wire_w.clone();
            let up = tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    match far_r.read(&mut buf).await {
                        Ok(0) | Err(_) => {
                            let mut w = ww.lock().await;
                            let _ = w.write_all(&h2_frame(0, 0x1, 1, &[])).await;
                            break;
                        }
                        Ok(n) => {
                            let mut w = ww.lock().await;
                            if w.write_all(&h2_frame(0, 0, 1, &buf[..n])).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            loop {
                match h2_read_frame(&mut wire_r).await {
                    Ok(Some((typ, flags, sid, payload))) => match typ {
                        0 => {
                            if far_w.write_all(&payload).await.is_err() {
                                break;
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
                        4 if flags & 0x1 == 0 => {
                            let mut w = wire_w.lock().await;
                            let _ = w.write_all(&h2_frame(4, 0x1, 0, &[])).await;
                        }
                        6 if flags & 0x1 == 0 => {
                            let mut w = wire_w.lock().await;
                            let _ = w.write_all(&h2_frame(6, 0x1, 0, &payload)).await;
                        }
                        7 => break,
                        _ => {}
                    },
                    _ => break,
                }
            }
            let _ = far_w.shutdown().await;
            up.abort();
        }))
    }
}

// ---------------- build_outbound ----------------

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    match kind_of(v).as_str() {
        "vless" => {
            let flow = s(v, "flow").unwrap_or("");
            if !flow.is_empty() {
                return Err(anyhow!(
                    "vless flow {flow} unsupported (xtls-rprx-vision not implemented)"
                ));
            }
            let enc = s(v, "encryption").unwrap_or("");
            if !enc.is_empty() && enc != "none" {
                return Err(anyhow!("vless encryption {enc} unsupported"));
            }
            let uuid = parse_uuid(s(v, "uuid").ok_or_else(|| anyhow!("vless: missing uuid"))?)?;
            Ok(Some(Arc::new(VlessOutbound {
                tag: tag_of(v),
                cfg: v.clone(),
                server: server_addr(v)?,
                uuid,
            })))
        }
        "trojan" => Ok(Some(Arc::new(TrojanOutbound {
            tag: tag_of(v),
            cfg: v.clone(),
            server: server_addr(v)?,
            password: s(v, "password")
                .ok_or_else(|| anyhow!("trojan: missing password"))?
                .to_string(),
        }))),
        "anytls" => Ok(Some(Arc::new(AnyTlsOutbound {
            tag: tag_of(v),
            cfg: v.clone(),
            server: server_addr(v)?,
            password: s(v, "password")
                .ok_or_else(|| anyhow!("anytls: missing password"))?
                .to_string(),
        }))),
        "naive" => Ok(Some(Arc::new(NaiveOutbound {
            tag: tag_of(v),
            cfg: v.clone(),
            server: server_addr(v)?,
            username: s(v, "username").unwrap_or("").to_string(),
            password: s(v, "password").unwrap_or("").to_string(),
        }))),
        _ => Ok(None),
    }
}

// ---------------- inbounds ----------------

fn listen_addr(v: &Value) -> Result<SocketAddr> {
    let listen = s(v, "listen").unwrap_or("0.0.0.0");
    let port = u(v, "listen_port")
        .ok_or_else(|| anyhow!("inbound {}: missing listen_port", kind_of(v)))?
        as u16;
    Ok(format!("{listen}:{port}").parse()?)
}

fn user_passwords(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = s(v, "password") {
        out.push(p.to_string());
    }
    for user in arr(v, "users") {
        if let Some(p) = s(user, "password") {
            out.push(p.to_string());
        }
    }
    out
}
fn user_uuids(v: &Value) -> Result<Vec<[u8; 16]>> {
    let mut out = Vec::new();
    if let Some(x) = s(v, "uuid") {
        out.push(parse_uuid(x)?);
    }
    for user in arr(v, "users") {
        let flow = s(user, "flow").unwrap_or("");
        if !flow.is_empty() {
            return Err(anyhow!("vless inbound flow {flow} unsupported"));
        }
        if let Some(x) = s(user, "uuid") {
            out.push(parse_uuid(x)?);
        }
    }
    Ok(out)
}

async fn handle_vless(
    mut stream: BoxStream,
    inbound_tag: &str,
    uuids: Vec<[u8; 16]>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let version = stream.read_u8().await?;
    if version != 0 {
        return Err(anyhow!("vless bad version {version}"));
    }
    let mut uuid = [0u8; 16];
    stream.read_exact(&mut uuid).await?;
    if !uuids.is_empty() && !uuids.contains(&uuid) {
        return Err(anyhow!("vless uuid not authorized"));
    }
    let addon_len = stream.read_u8().await? as usize;
    if addon_len > 0 {
        let mut addons = vec![0u8; addon_len];
        stream.read_exact(&mut addons).await?;
    }
    let cmd = stream.read_u8().await?;
    if cmd != 1 {
        return Err(anyhow!("vless cmd {cmd} unsupported (TCP only)"));
    }
    let port = stream.read_u16().await?;
    let dest = with_port(read_addr_vless(&mut stream).await?, port);
    stream.write_all(&[0u8, 0u8]).await?; // response header
    crate::proto_ss::route_and_copy(&router, inbound_tag, &dest, stream).await
}

async fn handle_trojan(
    mut stream: BoxStream,
    inbound_tag: &str,
    passwords: Vec<String>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let mut hash = vec![0u8; 56];
    stream.read_exact(&mut hash).await?;
    let hash = String::from_utf8(hash)?;
    if !passwords.iter().any(|p| trojan_hash(p) == hash) {
        return Err(anyhow!("trojan auth failed"));
    }
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    let cmd = stream.read_u8().await?;
    if cmd != 1 {
        return Err(anyhow!("trojan cmd {cmd} unsupported (TCP only)"));
    }
    let dest = read_socks_addr(&mut stream).await?;
    stream.read_exact(&mut crlf).await?;
    crate::proto_ss::route_and_copy(&router, inbound_tag, &dest, stream).await
}

async fn handle_anytls(
    mut stream: BoxStream,
    inbound_tag: &str,
    passwords: Vec<String>,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let mut auth = [0u8; 32];
    stream.read_exact(&mut auth).await?;
    if !passwords
        .iter()
        .any(|p| Sha256::digest(p.as_bytes()).as_slice() == auth.as_slice())
    {
        return Err(anyhow!("anytls auth failed"));
    }
    let pad_len = stream.read_u16().await? as usize;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        stream.read_exact(&mut pad).await?;
    }
    // frames until first PSH carrying dest addr
    loop {
        let (cmd, _sid, payload) = anytls_read_frame(&mut stream)
            .await?
            .ok_or_else(|| anyhow!("anytls eof before SYN/PSH"))?;
        match cmd {
            ANYTLS_PSH => {
                let mut cur = std::io::Cursor::new(payload);
                let dest = crate::proto_ss::parse_socks_addr_bytes(&mut cur)?;
                let pos = cur.position() as usize;
                let rest = cur.into_inner()[pos..].to_vec();
                let bridged_stream = anytls_bridge(stream, Vec::new(), rest);
                return crate::proto_ss::route_and_copy(
                    &router,
                    inbound_tag,
                    &dest,
                    bridged_stream,
                )
                .await;
            }
            ANYTLS_SYN | ANYTLS_SETTINGS => continue,
            ANYTLS_HEARTBEAT_REQ => {
                anytls_write_frame(&mut stream, ANYTLS_HEARTBEAT_RESP, 0, &[]).await?;
            }
            _ => continue,
        }
    }
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    let kind = kind_of(&v);
    match kind.as_str() {
        "vless" | "trojan" | "anytls" => {}
        _ => return Ok(None),
    }
    let listener = TcpListener::bind(listen_addr(&v)?).await?;
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let v = v.clone();
        let router = router.clone();
        let kind = kind.clone();
        tokio::spawn(async move {
            let result: Result<()> = async {
                let stream = accept_wire(Box::pin(tcp) as BoxStream, &v).await?;
                match kind.as_str() {
                    "vless" => handle_vless(stream, &tag_of(&v), user_uuids(&v)?, router).await,
                    "trojan" => {
                        handle_trojan(stream, &tag_of(&v), user_passwords(&v), router).await
                    }
                    _ => handle_anytls(stream, &tag_of(&v), user_passwords(&v), router).await,
                }
            }
            .await;
            if let Err(e) = result {
                tracing::debug!("{kind} inbound conn ended: {e}");
            }
        });
    }
}

/// Handle one already-accepted stream as a vless/trojan/anytls inbound
/// connection (used for shadowtls inbound `detour` injection). Applies the
/// inbound's tls/transport wrapping first, like serve_inbound does.
pub async fn handle_stream(
    v: &Value,
    stream: BoxStream,
    router: Arc<crate::route::Router>,
) -> Result<()> {
    let stream = accept_wire(stream, v).await?;
    match kind_of(v).as_str() {
        "vless" => handle_vless(stream, &tag_of(v), user_uuids(v)?, router).await,
        "trojan" => handle_trojan(stream, &tag_of(v), user_passwords(v), router).await,
        "anytls" => handle_anytls(stream, &tag_of(v), user_passwords(v), router).await,
        other => Err(anyhow!("handle_stream unsupported inbound type: {other}")),
    }
}

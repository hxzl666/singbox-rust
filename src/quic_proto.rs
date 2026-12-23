//! QUIC 系协议：Hysteria2 / TUIC v5 / MASQUE，按公开协议规范原生实现（不依赖 Concord）。
//!
//! 入站转发经 crate::route::Router::route(inbound_tag, dest) 选 outbound 后 dial。
//! 完成度说明：
//! - Hysteria2：HTTP/3 auth（手写最小 H3/QPACK literal 编解码）、TCP stream、UDP datagram、
//!   salamander obfs（自定义 UDP socket 包装）。salamander 细节（salt8 + BLAKE2b-256(password||salt)
//!   循环 XOR）未经与上游 hysteria 互通验证；带宽字段仅映射为本地收发窗口提示，未实现 Brutal 拥塞。
//! - TUIC v5：auth/Connect/Packet/Dissociate/Heartbeat。token 派生为
//!   HMAC-SHA256(password, uuid || TLS exporter)，与上游 TUIC 的 exporter 用法可能不一致，未互通验证。
//! - MASQUE：CONNECT-UDP over HTTP/3 extended connect 尽力实现（UDP datagram context_id=0）；
//!   connect-ip 未实现，dial_tcp 返回明确错误。未与真实 MASQUE 服务器互通验证。

use crate::core::{self, Addr, BoxStream, Outbound, OutboundRef, UdpSession};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex};

// ---------- 通用小工具 ----------

fn tls_obj<'a>(v: &'a Value) -> Option<&'a Value> {
    v.get("tls")
}
fn tls_str<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    tls_obj(v).and_then(|t| core::s(t, k))
}
fn listen_addr(v: &Value) -> Result<SocketAddr> {
    let host = core::s(v, "listen").unwrap_or("0.0.0.0");
    let port = core::u(v, "listen_port").ok_or_else(|| anyhow!("missing listen_port"))? as u16;
    let ip: std::net::IpAddr = host.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    Ok(SocketAddr::new(ip, port))
}

/// QUIC varint 编码
fn put_varint(out: &mut Vec<u8>, mut n: u64) {
    if n < 64 {
        out.push(n as u8);
    } else if n < 16384 {
        out.extend_from_slice(&((n as u16) | 0x4000).to_be_bytes());
    } else if n < (1 << 30) {
        out.extend_from_slice(&((n as u32) | 0x8000_0000).to_be_bytes());
    } else {
        n |= 0xc000_0000_0000_0000;
        out.extend_from_slice(&n.to_be_bytes());
    }
}
fn varint_len(first: u8) -> usize {
    1usize << (first >> 6)
}
fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let len = varint_len(buf[0]);
    if buf.len() < len {
        return None;
    }
    let mut n = (buf[0] & 0x3f) as u64;
    for &b in &buf[1..len] {
        n = (n << 8) | b as u64;
    }
    Some((n, len))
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

// ---------- 最小 QPACK（literal 为主 + 常用静态表 indexed 解码） ----------

fn qpack_put_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_val: u8, mut value: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if value < max {
        out.push(prefix_val | value as u8);
        return;
    }
    out.push(prefix_val | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}
fn qpack_get_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<u64> {
    if *pos >= buf.len() {
        bail!("qpack truncated");
    }
    let max = (1u64 << prefix_bits) - 1;
    let mut value = (buf[*pos] as u64) & max;
    *pos += 1;
    if value < max {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            bail!("qpack truncated int");
        }
        let b = buf[*pos];
        *pos += 1;
        value += ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    Ok(value)
}
fn qpack_encode(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00]; // Required Insert Count=0, Delta Base=0
    for (name, value) in headers {
        // Literal Field Line With Literal Name: 001xxxxx
        qpack_put_int(&mut out, 5, 0x20, name.len() as u64);
        out.extend_from_slice(name.as_bytes());
        qpack_put_int(&mut out, 7, 0x00, value.len() as u64);
        out.extend_from_slice(value.as_bytes());
    }
    out
}
fn qpack_static(idx: u64) -> Option<(&'static str, &'static str)> {
    Some(match idx {
        0 => (":authority", ""),
        1 => (":path", "/"),
        15 => (":method", "CONNECT"),
        17 => (":method", "GET"),
        20 => (":method", "POST"),
        22 => (":scheme", "http"),
        23 => (":scheme", "https"),
        25 => (":status", "200"),
        27 => (":status", "404"),
        28 => (":status", "503"),
        _ => return None,
    })
}
fn qpack_decode(buf: &[u8]) -> Result<Vec<(String, String)>> {
    let mut pos = 0usize;
    let _ric = qpack_get_int(buf, &mut pos, 8)?;
    let _base = qpack_get_int(buf, &mut pos, 7)?;
    let mut out = Vec::new();
    while pos < buf.len() {
        let b = buf[pos];
        if b & 0x80 != 0 {
            // Indexed Field Line
            let idx = qpack_get_int(buf, &mut pos, 6)?;
            if let Some((n, v)) = qpack_static(idx) {
                out.push((n.to_string(), v.to_string()));
            }
        } else if b & 0xe0 == 0x20 {
            // Literal With Literal Name
            let nlen = qpack_get_int(buf, &mut pos, 5)? as usize;
            if pos + nlen > buf.len() {
                bail!("qpack name truncated");
            }
            let name = String::from_utf8_lossy(&buf[pos..pos + nlen]).into_owned();
            pos += nlen;
            let vlen = qpack_get_int(buf, &mut pos, 7)? as usize;
            if pos + vlen > buf.len() {
                bail!("qpack value truncated");
            }
            let value = String::from_utf8_lossy(&buf[pos..pos + vlen]).into_owned();
            pos += vlen;
            out.push((name, value));
        } else if b & 0xf0 == 0x50 || b & 0xf0 == 0x10 {
            // Literal With Name Reference (static / post-base 近似按静态表)
            let idx = qpack_get_int(buf, &mut pos, 4)?;
            let name = qpack_static(idx)
                .map(|(n, _)| n.to_string())
                .unwrap_or_default();
            let vlen = qpack_get_int(buf, &mut pos, 7)? as usize;
            if pos + vlen > buf.len() {
                bail!("qpack value truncated");
            }
            let value = String::from_utf8_lossy(&buf[pos..pos + vlen]).into_owned();
            pos += vlen;
            out.push((name, value));
        } else {
            bail!("unsupported qpack field line prefix {b:#x}");
        }
    }
    Ok(out)
}
fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// H3 frame 编码
fn h3_frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, ty);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}
async fn h3_read_headers<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<(String, String)>> {
    loop {
        let ty = read_varint(r).await?;
        let len = read_varint(r).await? as usize;
        if len > 1 << 20 {
            bail!("h3 frame too large");
        }
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload).await?;
        if ty == 0x01 {
            return qpack_decode(&payload);
        }
        // 其他帧（DATA/SETTINGS 等）跳过
    }
}

// ---------- TLS / QUIC 配置 ----------

#[derive(Debug)]
pub(crate) struct InsecureVerifier;
impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn alpn_list(v: &Value, default: &str) -> Vec<Vec<u8>> {
    if let Some(arr) = tls_obj(v)
        .and_then(|t| t.get("alpn"))
        .and_then(|a| a.as_array())
    {
        let list: Vec<Vec<u8>> = arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.as_bytes().to_vec()))
            .collect();
        if !list.is_empty() {
            return list;
        }
    }
    vec![default.as_bytes().to_vec()]
}

fn client_config(v: &Value, default_alpn: &str) -> Result<quinn::ClientConfig> {
    let insecure = tls_obj(v).map(|t| core::b(t, "insecure")).unwrap_or(false);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if insecure {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_list(v, default_alpn);
    cfg.enable_early_data = true;
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
        .map_err(|e| anyhow!("quic client config: {e}"))?;
    let mut cc = quinn::ClientConfig::new(Arc::new(quic_cfg));
    cc.transport_config(Arc::new(transport_config()));
    Ok(cc)
}

fn transport_config() -> quinn::TransportConfig {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(1024u32.into());
    t.max_concurrent_uni_streams(1024u32.into());
    t.datagram_receive_buffer_size(Some(1 << 20));
    t.keep_alive_interval(Some(Duration::from_secs(15)));
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(60)) {
        t.max_idle_timeout(Some(idle));
    }
    t
}

fn parse_pem_certs(pem: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let mut out = Vec::new();
    for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let body: String = block
            .split("-----END CERTIFICATE-----")
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD.decode(body)?;
        out.push(rustls::pki_types::CertificateDer::from(der));
    }
    if out.is_empty() {
        bail!("no certificate in PEM");
    }
    Ok(out)
}
fn parse_pem_key(pem: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use base64::Engine;
    for (begin, kind) in [
        ("-----BEGIN PRIVATE KEY-----", "pkcs8"),
        ("-----BEGIN EC PRIVATE KEY-----", "sec1"),
        ("-----BEGIN RSA PRIVATE KEY-----", "pkcs1"),
    ] {
        if let Some(block) = pem.split(begin).nth(1) {
            let body: String = block
                .split("-----END")
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let der = base64::engine::general_purpose::STANDARD.decode(body)?;
            return Ok(match kind {
                "sec1" => rustls::pki_types::PrivateKeyDer::Sec1(der.into()),
                "pkcs1" => rustls::pki_types::PrivateKeyDer::Pkcs1(der.into()),
                _ => rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
            });
        }
    }
    bail!("no private key in PEM")
}

fn server_config(v: &Value, default_alpn: &str) -> Result<quinn::ServerConfig> {
    let cert_pem = tls_str(v, "certificate")
        .map(|s| s.to_string())
        .or_else(|| tls_str(v, "certificate_path").and_then(|p| std::fs::read_to_string(p).ok()));
    let key_pem = tls_str(v, "key")
        .map(|s| s.to_string())
        .or_else(|| tls_str(v, "key_path").and_then(|p| std::fs::read_to_string(p).ok()));
    let (certs, key) = match (cert_pem, key_pem) {
        (Some(c), Some(k)) => (parse_pem_certs(&c)?, parse_pem_key(&k)?),
        _ => {
            // 无证书时自签（sing-box 需显式证书；此处为可用性兜底，客户端需 insecure）
            let sni = tls_str(v, "server_name").unwrap_or("localhost").to_string();
            let certified =
                rcgen::generate_simple_self_signed(vec![sni]).map_err(|e| anyhow!("rcgen: {e}"))?;
            let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                certified.key_pair.serialize_der().into(),
            );
            (vec![cert], key)
        }
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = alpn_list(v, default_alpn);
    cfg.max_early_data_size = u32::MAX;
    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
        .map_err(|e| anyhow!("quic server config: {e}"))?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    sc.transport_config(Arc::new(transport_config()));
    Ok(sc)
}

// ---------- salamander obfs UDP socket 包装 ----------

fn salamander_xform(password: &[u8], salt: &[u8; 8], data: &mut [u8]) {
    use blake2::{Blake2b, Digest};
    type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
    let mut h = Blake2b256::new();
    h.update(password);
    h.update(salt);
    let ks = h.finalize();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= ks[i % 32];
    }
}

#[derive(Debug)]
struct ObfsSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    password: Vec<u8>,
}
impl quinn::AsyncUdpSocket for ObfsSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        use rand::RngCore;
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or(transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            let mut salt = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut salt);
            let mut buf = Vec::with_capacity(8 + chunk.len());
            buf.extend_from_slice(&salt);
            buf.extend_from_slice(chunk);
            salamander_xform(&self.password, &salt, &mut buf[8..]);
            let t = quinn::udp::Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &buf,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&t)?;
        }
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // 先收进临时缓冲再去混淆（每包多一次拷贝，换实现简单；兼容 GRO 多段）
        let mut storage: Vec<Vec<u8>> = bufs.iter().map(|b| vec![0u8; b.len() + 8]).collect();
        let mut slices: Vec<IoSliceMut<'_>> =
            storage.iter_mut().map(|s| IoSliceMut::new(s)).collect();
        match self.inner.poll_recv(cx, &mut slices, meta) {
            Poll::Ready(Ok(n)) => {
                for i in 0..n {
                    let len = meta[i].len;
                    let stride = if meta[i].stride == 0 {
                        len
                    } else {
                        meta[i].stride.min(len)
                    };
                    if stride <= 8 {
                        meta[i].len = 0;
                        meta[i].stride = 0;
                        continue;
                    }
                    let mut out_pos = 0usize;
                    let new_stride = stride - 8;
                    let mut off = 0usize;
                    while off < len {
                        let seg_end = (off + stride).min(len);
                        let seg = &storage[i][off..seg_end];
                        if seg.len() > 8 {
                            let mut salt = [0u8; 8];
                            salt.copy_from_slice(&seg[..8]);
                            let mut payload = seg[8..].to_vec();
                            salamander_xform(&self.password, &salt, &mut payload);
                            let copy = payload.len().min(bufs[i].len().saturating_sub(out_pos));
                            bufs[i][out_pos..out_pos + copy].copy_from_slice(&payload[..copy]);
                            out_pos += copy;
                        }
                        off = seg_end;
                    }
                    meta[i].len = out_pos;
                    meta[i].stride = new_stride.min(out_pos);
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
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

/// 当未连接 UDP sendmsg/sendto 返回 EPERM（例如受限 seccomp 仅放行 connect+send 的环境）时，
/// 透明回退为同本地端口复用的已连接 peer UDP socket，并统一在 poll_recv 中轮询收包。
#[derive(Debug)]
struct FallbackUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    local_addr: SocketAddr,
    handle: tokio::runtime::Handle,
    peers: std::sync::Mutex<HashMap<SocketAddr, Arc<tokio::net::UdpSocket>>>,
    rx_waker: std::sync::Mutex<Option<std::task::Waker>>,
}
impl FallbackUdpSocket {
    fn send_on_peer(sock: &tokio::net::UdpSocket, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or(transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            sock.try_send(chunk)?;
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
        let entry = map.entry(dest).or_insert_with(|| sock.clone()).clone();
        drop(map);
        if let Some(w) = self.rx_waker.lock().unwrap().take() {
            w.wake();
        }
        Ok(entry)
    }
}
impl quinn::AsyncUdpSocket for FallbackUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        if let Some(peer_sock) = self
            .peers
            .lock()
            .unwrap()
            .get(&transmit.destination)
            .cloned()
        {
            return Self::send_on_peer(&peer_sock, transmit);
        }
        match self.inner.try_send(transmit) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                let peer_sock = self.get_or_create_peer(transmit.destination)?;
                Self::send_on_peer(&peer_sock, transmit)
            }
            other => other,
        }
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // 先保存 waker 再读取 peers，避免与 try_send 插入新 peer socket 的唤醒竞态
        *self.rx_waker.lock().unwrap() = Some(cx.waker().clone());
        if let Poll::Ready(res) = self.inner.poll_recv(cx, bufs, meta) {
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
        self.inner.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn obfs_password(v: &Value) -> Option<Vec<u8>> {
    let obfs = v.get("obfs")?;
    if core::s(obfs, "type") == Some("salamander") {
        core::s(obfs, "password").map(|p| p.as_bytes().to_vec())
    } else {
        None
    }
}

fn make_endpoint(
    bind: SocketAddr,
    server_cfg: Option<quinn::ServerConfig>,
    obfs: Option<Vec<u8>>,
) -> Result<quinn::Endpoint> {
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let std_sock = bind_reuse_udp(bind, None)?;
    let local_addr = std_sock.local_addr()?;
    let inner = runtime.wrap_udp_socket(std_sock)?;
    let base: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(FallbackUdpSocket {
        inner,
        local_addr,
        handle: tokio::runtime::Handle::current(),
        peers: std::sync::Mutex::new(HashMap::new()),
        rx_waker: std::sync::Mutex::new(None),
    });
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match obfs {
        None => base,
        Some(password) => Arc::new(ObfsSocket {
            inner: base,
            password,
        }),
    };
    Ok(quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        server_cfg,
        socket,
        runtime,
    )?)
}

// ---------- QUIC stream 包装为 BoxStream ----------

struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}
impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        tokio::io::AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}
impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
fn box_quic(send: quinn::SendStream, recv: quinn::RecvStream) -> BoxStream {
    Box::pin(QuicStream { send, recv })
}

// ---------- 服务端拨号抽象（测试可注入本地 echo） ----------

type TcpDialer = Arc<
    dyn Fn(Addr) -> Pin<Box<dyn std::future::Future<Output = Result<BoxStream>> + Send>>
        + Send
        + Sync,
>;
type UdpDialer = Arc<
    dyn Fn(Addr) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn UdpSession>>> + Send>>
        + Send
        + Sync,
>;

fn router_dialers(router: Arc<crate::route::Router>, tag: String) -> (TcpDialer, UdpDialer) {
    let r1 = router.clone();
    let t1 = tag.clone();
    let tcp: TcpDialer = Arc::new(move |dest| {
        let r = r1.clone();
        let t = t1.clone();
        Box::pin(async move { r.route(&t, &dest).await?.dial_tcp(&dest).await })
    });
    let udp: UdpDialer = Arc::new(move |dest| {
        let r = router.clone();
        let t = tag.clone();
        Box::pin(async move { r.route(&t, &dest).await?.dial_udp(&dest).await })
    });
    (tcp, udp)
}

async fn relay_bidi(
    mut a_send: quinn::SendStream,
    mut a_recv: quinn::RecvStream,
    upstream: BoxStream,
) {
    let (mut up_r, mut up_w) = tokio::io::split(upstream);
    let t1 = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut a_recv, &mut up_w).await;
        let _ = up_w.shutdown().await;
    });
    let _ = tokio::io::copy(&mut up_r, &mut a_send).await;
    let _ = a_send.finish();
    let _ = t1.await;
}

// ---------- Hysteria2 ----------

const HY2_TCP_REQUEST: u64 = 0x401;

struct Hy2Outbound {
    tag: String,
    server: Addr,
    password: String,
    sni: String,
    client_cfg: quinn::ClientConfig,
    obfs: Option<Vec<u8>>,
    down_mbps: u64,
    conn: Mutex<Option<quinn::Connection>>,
    udp_rx: Mutex<Option<mpsc::Receiver<(u32, Addr, Vec<u8>)>>>,
    next_session: AtomicU32,
}

impl Hy2Outbound {
    async fn connection(&self) -> Result<quinn::Connection> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref() {
            if c.close_reason().is_none() {
                return Ok(c.clone());
            }
        }
        let bind: SocketAddr = if self.server.resolve().await?.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let endpoint = make_endpoint(bind, None, self.obfs.clone())?;
        let addr = self.server.resolve().await?;
        let conn = endpoint
            .connect_with(self.client_cfg.clone(), addr, &self.sni)
            .map_err(|e| anyhow!("hy2 connect: {e}"))?
            .await
            .map_err(|e| anyhow!("hy2 handshake: {e}"))?;
        // HTTP/3 control stream + SETTINGS
        if let Ok(mut uni) = conn.open_uni().await {
            let mut buf = Vec::new();
            put_varint(&mut buf, 0x00); // control stream type
            buf.extend_from_slice(&h3_frame(0x04, &[])); // SETTINGS 空
            let _ = uni.write_all(&buf).await;
        }
        // Auth: POST https://hysteria/auth
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut headers = vec![
            (":method".into(), "POST".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), "hysteria".into()),
            (":path".into(), "/auth".into()),
            ("hysteria-auth".into(), self.password.clone()),
        ];
        if self.down_mbps > 0 {
            headers.push((
                "hysteria-cc-rx".into(),
                (self.down_mbps * 125_000).to_string(),
            ));
        }
        send.write_all(&h3_frame(0x01, &qpack_encode(&headers)))
            .await?;
        let resp = tokio::time::timeout(Duration::from_secs(10), h3_read_headers(&mut recv))
            .await
            .map_err(|_| anyhow!("hy2 auth timeout"))??;
        let status = header_get(&resp, ":status").unwrap_or("");
        if status != "233" {
            bail!("hy2 auth rejected: status {status}");
        }
        // UDP datagram 分发任务
        let (tx, rx) = mpsc::channel::<(u32, Addr, Vec<u8>)>(256);
        let conn2 = conn.clone();
        tokio::spawn(async move {
            while let Ok(dgram) = conn2.read_datagram().await {
                if let Some((sid, addr, payload)) = hy2_udp_decode(&dgram) {
                    if tx.send((sid, addr, payload)).await.is_err() {
                        break;
                    }
                }
            }
        });
        *self.udp_rx.lock().await = Some(rx);
        *guard = Some(conn.clone());
        Ok(conn)
    }
}

fn hy2_udp_encode(session: u32, packet: u16, addr: &Addr, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&session.to_be_bytes());
    out.extend_from_slice(&packet.to_be_bytes());
    out.push(0); // frag id
    out.push(1); // frag count
    let a = addr.to_string();
    put_varint(&mut out, a.len() as u64);
    out.extend_from_slice(a.as_bytes());
    out.extend_from_slice(data);
    out
}
fn parse_host_port(s: &str) -> Result<Addr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(Addr::Socket(sa));
    }
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("bad host:port {s}"))?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    Ok(Addr::Domain(host.to_string(), port.parse()?))
}
fn hy2_udp_decode(buf: &[u8]) -> Option<(u32, Addr, Vec<u8>)> {
    if buf.len() < 8 {
        return None;
    }
    let session = u32::from_be_bytes(buf[0..4].try_into().ok()?);
    // packet_id buf[4..6], frag buf[6], frag_count buf[7]（分片重组未实现，单片为主）
    let (alen, n) = get_varint(&buf[8..])?;
    let start = 8 + n;
    let end = start + alen as usize;
    if end > buf.len() {
        return None;
    }
    let addr = parse_host_port(&String::from_utf8_lossy(&buf[start..end])).ok()?;
    Some((session, addr, buf[end..].to_vec()))
}

struct Hy2UdpSession {
    conn: quinn::Connection,
    session: u32,
    packet: AtomicU16,
    rx: Mutex<mpsc::Receiver<(u32, Addr, Vec<u8>)>>,
}
#[async_trait]
impl UdpSession for Hy2UdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let pkt = self.packet.fetch_add(1, Ordering::Relaxed);
        let buf = hy2_udp_encode(self.session, pkt, dest, data);
        self.conn
            .send_datagram(bytes::Bytes::from(buf))
            .map_err(|e| anyhow!("hy2 udp send: {e}"))
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        // 单 session 占用分发通道；多 session 并发时按 session id 过滤丢弃不匹配包（尽力）
        let mut rx = self.rx.lock().await;
        loop {
            let (sid, addr, data) = rx.recv().await.ok_or_else(|| anyhow!("hy2 udp closed"))?;
            if sid == self.session {
                return Ok((addr, data));
            }
        }
    }
}

#[async_trait]
impl Outbound for Hy2Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "hysteria2"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let conn = self.connection().await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut req = Vec::new();
        put_varint(&mut req, HY2_TCP_REQUEST);
        let a = dest.to_string();
        put_varint(&mut req, a.len() as u64);
        req.extend_from_slice(a.as_bytes());
        put_varint(&mut req, 0); // padding len
        send.write_all(&req).await?;
        let status = recv.read_u8().await?;
        let msg_len = read_varint(&mut recv).await? as usize;
        let mut msg = vec![0u8; msg_len];
        recv.read_exact(&mut msg).await?;
        let pad_len = read_varint(&mut recv).await? as usize;
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            recv.read_exact(&mut pad).await?;
        }
        if status != 0 {
            bail!("hy2 tcp rejected: {}", String::from_utf8_lossy(&msg));
        }
        Ok(box_quic(send, recv))
    }
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let conn = self.connection().await?;
        let session = self.next_session.fetch_add(1, Ordering::Relaxed);
        let rx = self
            .udp_rx
            .lock()
            .await
            .take()
            .ok_or_else(|| anyhow!("hy2 udp channel already in use"))?;
        Ok(Box::new(Hy2UdpSession {
            conn,
            session,
            packet: AtomicU16::new(0),
            rx: Mutex::new(rx),
        }))
    }
}

async fn hy2_serve_conn(
    conn: quinn::Connection,
    passwords: Arc<Vec<String>>,
    tcp_dial: TcpDialer,
    udp_dial: UdpDialer,
) {
    let authed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // datagram 转发
    {
        let conn = conn.clone();
        let authed = authed.clone();
        let udp_dial = udp_dial.clone();
        tokio::spawn(async move {
            let sessions: Arc<Mutex<HashMap<u32, Box<dyn UdpSession>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            while let Ok(dgram) = conn.read_datagram().await {
                if !authed.load(Ordering::Relaxed) {
                    continue;
                }
                let Some((sid, addr, payload)) = hy2_udp_decode(&dgram) else {
                    continue;
                };
                let mut map = sessions.lock().await;
                if !map.contains_key(&sid) {
                    match udp_dial(addr.clone()).await {
                        Ok(sess) => {
                            map.insert(sid, sess);
                        }
                        Err(_) => continue,
                    }
                }
                let sess = map.get(&sid).unwrap();
                let _ = sess.send(&addr, &payload).await;
                // 回包任务：每 session 只起一次（用 sid 标记近似：收到首包时启动）
                // 简化：此处同步等一包回包（超时 5s），适合请求-响应型 UDP
                if let Ok(Ok((src, data))) =
                    tokio::time::timeout(Duration::from_secs(5), sess.recv()).await
                {
                    let out = hy2_udp_encode(sid, 0, &src, &data);
                    let _ = conn.send_datagram(bytes::Bytes::from(out));
                }
            }
        });
    }
    // uni streams（control 等）直接丢弃
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut uni) = conn.accept_uni().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match uni.read(&mut buf).await {
                            Ok(Some(_)) => continue,
                            _ => break,
                        }
                    }
                });
            }
        });
    }
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let passwords = passwords.clone();
        let tcp_dial = tcp_dial.clone();
        let authed = authed.clone();
        tokio::spawn(async move {
            // 首字节区分：H3 HEADERS 帧 0x01 vs hy2 TCP 请求 varint 0x401(编码 0x44 0x01)
            let first = match recv.read_u8().await {
                Ok(b) => b,
                Err(_) => return,
            };
            if first == 0x01 {
                // H3 请求（auth）
                let Ok(len) = read_varint(&mut recv).await else {
                    return;
                };
                let mut payload = vec![0u8; len as usize];
                if recv.read_exact(&mut payload).await.is_err() {
                    return;
                }
                let headers = qpack_decode(&payload).unwrap_or_default();
                let path = header_get(&headers, ":path").unwrap_or("");
                let auth = header_get(&headers, "hysteria-auth").unwrap_or("");
                let ok = path == "/auth" && passwords.iter().any(|p| p == auth);
                if ok {
                    authed.store(true, Ordering::Relaxed);
                }
                let status = if ok { "233" } else { "404" };
                let resp = h3_frame(0x01, &qpack_encode(&[(":status".into(), status.into())]));
                let _ = send.write_all(&resp).await;
                // 保持 auth stream 打开直到客户端关闭
                let mut buf = [0u8; 1024];
                loop {
                    match recv.read(&mut buf).await {
                        Ok(Some(_)) => continue,
                        _ => break,
                    }
                }
            } else {
                // hy2 TCP 请求：已读首字节，需拼回 varint
                let mut head = vec![first];
                let need = varint_len(first);
                while head.len() < need {
                    match recv.read_u8().await {
                        Ok(b) => head.push(b),
                        Err(_) => return,
                    }
                }
                let Some((ty, _)) = get_varint(&head) else {
                    return;
                };
                if ty != HY2_TCP_REQUEST || !authed.load(Ordering::Relaxed) {
                    let _ = send.write_all(&[1, 0, 0]).await;
                    return;
                }
                let Ok(alen) = read_varint(&mut recv).await else {
                    return;
                };
                let mut abuf = vec![0u8; alen as usize];
                if recv.read_exact(&mut abuf).await.is_err() {
                    return;
                }
                let Ok(pad) = read_varint(&mut recv).await else {
                    return;
                };
                if pad > 0 {
                    let mut p = vec![0u8; pad as usize];
                    let _ = recv.read_exact(&mut p).await;
                }
                let dest = match parse_host_port(&String::from_utf8_lossy(&abuf)) {
                    Ok(d) => d,
                    Err(_) => {
                        let _ = send.write_all(&[1, 0, 0]).await;
                        return;
                    }
                };
                match tcp_dial(dest).await {
                    Ok(upstream) => {
                        let _ = send.write_all(&[0, 0, 0]).await; // status ok, msg "", pad 0
                        relay_bidi(send, recv, upstream).await;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let mut resp = vec![1u8];
                        put_varint(&mut resp, msg.len() as u64);
                        resp.extend_from_slice(msg.as_bytes());
                        resp.push(0);
                        let _ = send.write_all(&resp).await;
                    }
                }
            }
        });
    }
}

// ---------- TUIC v5 ----------

fn tuic_token(conn: &quinn::Connection, uuid: &[u8; 16], password: &str) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut exporter = [0u8; 32];
    let _ = conn.export_keying_material(&mut exporter, b"EXPORTER-tuic", uuid);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(password.as_bytes()).unwrap();
    mac.update(uuid);
    mac.update(&exporter);
    mac.finalize().into_bytes().into()
}

fn tuic_write_addr(out: &mut Vec<u8>, addr: &Addr) {
    match addr {
        Addr::Domain(h, p) => {
            out.push(0);
            out.push(h.len() as u8);
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(&p.to_be_bytes());
        }
        Addr::Socket(SocketAddr::V4(s)) => {
            out.push(1);
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
        }
        Addr::Socket(SocketAddr::V6(s)) => {
            out.push(2);
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
        }
    }
}
async fn tuic_read_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<Addr> {
    match r.read_u8().await? {
        0 => {
            let len = r.read_u8().await? as usize;
            let mut h = vec![0u8; len];
            r.read_exact(&mut h).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Domain(String::from_utf8(h)?, port))
        }
        1 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        2 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        t => bail!("tuic bad addr type {t}"),
    }
}
fn tuic_parse_addr(buf: &[u8]) -> Option<(Addr, usize)> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        0 => {
            let len = *buf.get(1)? as usize;
            if buf.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes(buf[2 + len..4 + len].try_into().ok()?);
            Some((Addr::Domain(host, port), 4 + len))
        }
        1 => {
            if buf.len() < 7 {
                return None;
            }
            let ip: [u8; 4] = buf[1..5].try_into().ok()?;
            let port = u16::from_be_bytes(buf[5..7].try_into().ok()?);
            Some((Addr::Socket(SocketAddr::from((ip, port))), 7))
        }
        2 => {
            if buf.len() < 19 {
                return None;
            }
            let ip: [u8; 16] = buf[1..17].try_into().ok()?;
            let port = u16::from_be_bytes(buf[17..19].try_into().ok()?);
            Some((Addr::Socket(SocketAddr::from((ip, port))), 19))
        }
        _ => None,
    }
}

struct TuicOutbound {
    tag: String,
    server: Addr,
    uuid: [u8; 16],
    password: String,
    sni: String,
    client_cfg: quinn::ClientConfig,
    udp_native: bool,
    conn: Mutex<Option<quinn::Connection>>,
    udp_rx: Mutex<Option<mpsc::Receiver<(u16, Addr, Vec<u8>)>>>,
    next_assoc: AtomicU16,
}

impl TuicOutbound {
    async fn connection(&self) -> Result<quinn::Connection> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref() {
            if c.close_reason().is_none() {
                return Ok(c.clone());
            }
        }
        let addr = self.server.resolve().await?;
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let endpoint = make_endpoint(bind, None, None)?;
        let conn = endpoint
            .connect_with(self.client_cfg.clone(), addr, &self.sni)
            .map_err(|e| anyhow!("tuic connect: {e}"))?
            .await
            .map_err(|e| anyhow!("tuic handshake: {e}"))?;
        // Authenticate uni stream
        let mut uni = conn.open_uni().await?;
        let mut buf = vec![5u8, 0u8];
        buf.extend_from_slice(&self.uuid);
        buf.extend_from_slice(&tuic_token(&conn, &self.uuid, &self.password));
        uni.write_all(&buf).await?;
        let _ = uni.finish();
        // UDP 回包分发（uni stream Packet + datagram 两种）
        let (tx, rx) = mpsc::channel::<(u16, Addr, Vec<u8>)>(256);
        {
            let conn2 = conn.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                while let Ok(mut uni) = conn2.accept_uni().await {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let mut head = [0u8; 8];
                        if uni.read_exact(&mut head).await.is_err() {
                            return;
                        }
                        if head[0] != 5 || head[1] != 2 {
                            return;
                        }
                        let assoc = u16::from_be_bytes([head[2], head[3]]);
                        let rest = uni.read_to_end(65536).await.unwrap_or_default();
                        if let Some((addr, n)) = tuic_parse_addr(&rest) {
                            let _ = tx.send((assoc, addr, rest[n..].to_vec())).await;
                        }
                    });
                }
            });
        }
        {
            let conn2 = conn.clone();
            tokio::spawn(async move {
                while let Ok(dgram) = conn2.read_datagram().await {
                    if dgram.len() < 8 || dgram[0] != 5 || dgram[1] != 2 {
                        continue;
                    }
                    let assoc = u16::from_be_bytes([dgram[2], dgram[3]]);
                    if let Some((addr, n)) = tuic_parse_addr(&dgram[8..]) {
                        if tx
                            .send((assoc, addr, dgram[8 + n..].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            });
        }
        *self.udp_rx.lock().await = Some(rx);
        *guard = Some(conn.clone());
        Ok(conn)
    }
}

struct TuicUdpSession {
    conn: quinn::Connection,
    assoc: u16,
    pkt: AtomicU16,
    native: bool,
    rx: Mutex<mpsc::Receiver<(u16, Addr, Vec<u8>)>>,
}
#[async_trait]
impl UdpSession for TuicUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let mut buf = vec![5u8, 2u8];
        buf.extend_from_slice(&self.assoc.to_be_bytes());
        buf.extend_from_slice(&self.pkt.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        buf.push(1); // frag total
        buf.push(0); // frag id
        tuic_write_addr(&mut buf, dest);
        buf.extend_from_slice(data);
        if self.native {
            self.conn
                .send_datagram(bytes::Bytes::from(buf))
                .map_err(|e| anyhow!("tuic udp send: {e}"))
        } else {
            let mut uni = self.conn.open_uni().await?;
            uni.write_all(&buf).await?;
            let _ = uni.finish();
            Ok(())
        }
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut rx = self.rx.lock().await;
        loop {
            let (assoc, addr, data) = rx.recv().await.ok_or_else(|| anyhow!("tuic udp closed"))?;
            if assoc == self.assoc {
                return Ok((addr, data));
            }
        }
    }
}

#[async_trait]
impl Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "tuic"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let conn = self.connection().await?;
        let (mut send, recv) = conn.open_bi().await?;
        let mut buf = vec![5u8, 1u8];
        tuic_write_addr(&mut buf, dest);
        send.write_all(&buf).await?;
        Ok(box_quic(send, recv))
    }
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let conn = self.connection().await?;
        let assoc = self.next_assoc.fetch_add(1, Ordering::Relaxed);
        let rx = self
            .udp_rx
            .lock()
            .await
            .take()
            .ok_or_else(|| anyhow!("tuic udp channel already in use"))?;
        Ok(Box::new(TuicUdpSession {
            conn,
            assoc,
            pkt: AtomicU16::new(0),
            native: self.udp_native,
            rx: Mutex::new(rx),
        }))
    }
}

async fn tuic_serve_conn(
    conn: quinn::Connection,
    users: Arc<Vec<([u8; 16], String)>>,
    tcp_dial: TcpDialer,
    udp_dial: UdpDialer,
) {
    let authed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let udp_sessions: Arc<Mutex<HashMap<u16, Box<dyn UdpSession>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // 处理一个 Packet 包并回包（uni 或 datagram 形态由 native 决定）
    async fn tuic_handle_packet(
        conn: &quinn::Connection,
        sessions: &Arc<Mutex<HashMap<u16, Box<dyn UdpSession>>>>,
        udp_dial: &UdpDialer,
        buf: &[u8],
        native: bool,
    ) {
        if buf.len() < 8 {
            return;
        }
        let assoc = u16::from_be_bytes([buf[2], buf[3]]);
        let Some((addr, n)) = tuic_parse_addr(&buf[8..]) else {
            return;
        };
        let payload = &buf[8 + n..];
        let mut map = sessions.lock().await;
        if !map.contains_key(&assoc) {
            match udp_dial(addr.clone()).await {
                Ok(s) => {
                    map.insert(assoc, s);
                }
                Err(_) => return,
            }
        }
        let sess = map.get(&assoc).unwrap();
        let _ = sess.send(&addr, payload).await;
        if let Ok(Ok((src, data))) = tokio::time::timeout(Duration::from_secs(5), sess.recv()).await
        {
            let mut out = vec![5u8, 2u8];
            out.extend_from_slice(&assoc.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.push(1);
            out.push(0);
            tuic_write_addr(&mut out, &src);
            out.extend_from_slice(&data);
            if native {
                let _ = conn.send_datagram(bytes::Bytes::from(out));
            } else if let Ok(mut uni) = conn.open_uni().await {
                let _ = uni.write_all(&out).await;
                let _ = uni.finish();
            }
        }
    }
    {
        let conn = conn.clone();
        let authed = authed.clone();
        let sessions = udp_sessions.clone();
        let udp_dial = udp_dial.clone();
        tokio::spawn(async move {
            while let Ok(dgram) = conn.read_datagram().await {
                if authed.load(Ordering::Relaxed)
                    && dgram.len() >= 2
                    && dgram[0] == 5
                    && dgram[1] == 2
                {
                    tuic_handle_packet(&conn, &sessions, &udp_dial, &dgram, true).await;
                }
            }
        });
    }
    {
        let conn = conn.clone();
        let authed = authed.clone();
        let users = users.clone();
        let sessions = udp_sessions.clone();
        let udp_dial = udp_dial.clone();
        tokio::spawn(async move {
            while let Ok(mut uni) = conn.accept_uni().await {
                let conn = conn.clone();
                let authed = authed.clone();
                let users = users.clone();
                let sessions = sessions.clone();
                let udp_dial = udp_dial.clone();
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if uni.read_exact(&mut head).await.is_err() || head[0] != 5 {
                        return;
                    }
                    match head[1] {
                        0 => {
                            // Authenticate
                            let mut rest = [0u8; 48];
                            if uni.read_exact(&mut rest).await.is_err() {
                                return;
                            }
                            let uuid: [u8; 16] = rest[..16].try_into().unwrap();
                            let token: [u8; 32] = rest[16..].try_into().unwrap();
                            let ok = users
                                .iter()
                                .any(|(u, p)| *u == uuid && tuic_token(&conn, &uuid, p) == token);
                            if ok {
                                authed.store(true, Ordering::Relaxed);
                            } else {
                                conn.close(0u32.into(), b"auth failed");
                            }
                        }
                        2 => {
                            if !authed.load(Ordering::Relaxed) {
                                return;
                            }
                            let mut h = [0u8; 6];
                            if uni.read_exact(&mut h).await.is_err() {
                                return;
                            }
                            let rest = uni.read_to_end(65536).await.unwrap_or_default();
                            let mut buf = vec![5u8, 2u8];
                            buf.extend_from_slice(&h);
                            buf.extend_from_slice(&rest);
                            tuic_handle_packet(&conn, &sessions, &udp_dial, &buf, false).await;
                        }
                        3 => {
                            let mut a = [0u8; 2];
                            if uni.read_exact(&mut a).await.is_ok() {
                                sessions.lock().await.remove(&u16::from_be_bytes(a));
                            }
                        }
                        _ => {} // heartbeat 等忽略
                    }
                });
            }
        });
    }
    while let Ok((send, mut recv)) = conn.accept_bi().await {
        let tcp_dial = tcp_dial.clone();
        let authed = authed.clone();
        tokio::spawn(async move {
            // 等 auth 完成（最多 5s）
            for _ in 0..50 {
                if authed.load(Ordering::Relaxed) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !authed.load(Ordering::Relaxed) {
                return;
            }
            let mut head = [0u8; 2];
            if recv.read_exact(&mut head).await.is_err() || head != [5, 1] {
                return;
            }
            let Ok(dest) = tuic_read_addr(&mut recv).await else {
                return;
            };
            if let Ok(upstream) = tcp_dial(dest).await {
                relay_bidi(send, recv, upstream).await;
            }
        });
    }
}

// ---------- MASQUE (CONNECT-UDP 尽力) ----------

struct MasqueOutbound {
    tag: String,
    server: Addr,
    sni: String,
    client_cfg: quinn::ClientConfig,
    path_template: Option<String>,
}
#[async_trait]
impl Outbound for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "masque"
    }
    async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
        bail!("masque connect-ip/tcp not implemented (CONNECT-UDP only)")
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let addr = self.server.resolve().await?;
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let endpoint = make_endpoint(bind, None, None)?;
        let conn = endpoint
            .connect_with(self.client_cfg.clone(), addr, &self.sni)
            .map_err(|e| anyhow!("masque connect: {e}"))?
            .await
            .map_err(|e| anyhow!("masque handshake: {e}"))?;
        if let Ok(mut uni) = conn.open_uni().await {
            let mut buf = Vec::new();
            put_varint(&mut buf, 0x00);
            // SETTINGS: ENABLE_CONNECT_PROTOCOL(0x08)=1, H3_DATAGRAM(0x33)=1
            let mut settings = Vec::new();
            put_varint(&mut settings, 0x08);
            put_varint(&mut settings, 1);
            put_varint(&mut settings, 0x33);
            put_varint(&mut settings, 1);
            buf.extend_from_slice(&h3_frame(0x04, &settings));
            let _ = uni.write_all(&buf).await;
        }
        let (mut send, mut recv) = conn.open_bi().await?;
        let path = match &self.path_template {
            Some(t) => t
                .replace("{target_host}", &dest.host())
                .replace("{target_port}", &dest.port().to_string()),
            None => format!("/.well-known/masque/udp/{}/{}/", dest.host(), dest.port()),
        };
        let headers = vec![
            (":method".into(), "CONNECT".into()),
            (":protocol".into(), "connect-udp".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), self.sni.clone()),
            (":path".into(), path),
            ("capsule-protocol".into(), "?1".into()),
        ];
        send.write_all(&h3_frame(0x01, &qpack_encode(&headers)))
            .await?;
        let resp = tokio::time::timeout(Duration::from_secs(10), h3_read_headers(&mut recv))
            .await
            .map_err(|_| anyhow!("masque connect timeout"))??;
        let status = header_get(&resp, ":status").unwrap_or("");
        if !status.starts_with('2') {
            bail!("masque CONNECT-UDP rejected: status {status}");
        }
        // 保持 CONNECT stream 打开
        tokio::spawn(async move {
            let _send = send;
            let mut buf = [0u8; 1024];
            loop {
                match recv.read(&mut buf).await {
                    Ok(Some(_)) => continue,
                    _ => break,
                }
            }
        });
        let (tx, rx) = mpsc::channel::<(Addr, Vec<u8>)>(256);
        {
            let conn2 = conn.clone();
            let dest = dest.clone();
            tokio::spawn(async move {
                while let Ok(dgram) = conn2.read_datagram().await {
                    // HTTP Datagram: quarter stream id varint + context id varint + payload
                    let Some((_, n1)) = get_varint(&dgram) else {
                        continue;
                    };
                    let Some((ctx, n2)) = get_varint(&dgram[n1..]) else {
                        continue;
                    };
                    if ctx != 0 {
                        continue;
                    }
                    if tx
                        .send((dest.clone(), dgram[n1 + n2..].to_vec()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        Ok(Box::new(MasqueUdpSession {
            conn,
            rx: Mutex::new(rx),
        }))
    }
}
struct MasqueUdpSession {
    conn: quinn::Connection,
    rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
}
#[async_trait]
impl UdpSession for MasqueUdpSession {
    async fn send(&self, _dest: &Addr, data: &[u8]) -> Result<()> {
        // quarter stream id 近似取 0（首个 bidi stream id 0），context id 0
        let mut buf = Vec::new();
        put_varint(&mut buf, 0);
        put_varint(&mut buf, 0);
        buf.extend_from_slice(data);
        self.conn
            .send_datagram(bytes::Bytes::from(buf))
            .map_err(|e| anyhow!("masque udp send: {e}"))
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow!("masque udp closed"))
    }
}

// ---------- 构建 / 入站入口 ----------

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    let tag = core::tag_of(v);
    match core::kind_of(v).as_str() {
        "hysteria2" => {
            let server = core::server_addr(v)?;
            let sni = tls_str(v, "server_name")
                .map(|s| s.to_string())
                .unwrap_or_else(|| server.host());
            Ok(Some(Arc::new(Hy2Outbound {
                tag,
                server,
                password: core::s(v, "password").unwrap_or("").to_string(),
                sni,
                client_cfg: client_config(v, "h3")?,
                obfs: obfs_password(v),
                down_mbps: core::u(v, "down_mbps").unwrap_or(0),
                conn: Mutex::new(None),
                udp_rx: Mutex::new(None),
                next_session: AtomicU32::new(1),
            })))
        }
        "tuic" => {
            let server = core::server_addr(v)?;
            let sni = tls_str(v, "server_name")
                .map(|s| s.to_string())
                .unwrap_or_else(|| server.host());
            let uuid_str = core::s(v, "uuid").ok_or_else(|| anyhow!("tuic missing uuid"))?;
            let uuid =
                uuid::Uuid::parse_str(uuid_str).map_err(|e| anyhow!("tuic bad uuid: {e}"))?;
            Ok(Some(Arc::new(TuicOutbound {
                tag,
                server,
                uuid: *uuid.as_bytes(),
                password: core::s(v, "password").unwrap_or("").to_string(),
                sni,
                client_cfg: client_config(v, "h3")?,
                udp_native: core::s(v, "udp_relay_mode") == Some("native"),
                conn: Mutex::new(None),
                udp_rx: Mutex::new(None),
                next_assoc: AtomicU16::new(1),
            })))
        }
        "masque" => {
            let server = core::server_addr(v)?;
            let sni = tls_str(v, "server_name")
                .map(|s| s.to_string())
                .unwrap_or_else(|| server.host());
            Ok(Some(Arc::new(MasqueOutbound {
                tag,
                server,
                sni,
                client_cfg: client_config(v, "h3")?,
                path_template: core::s(v, "path").map(|s| s.to_string()),
            })))
        }
        _ => Ok(None),
    }
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    let kind = core::kind_of(&v);
    let tag = core::tag_of(&v);
    match kind.as_str() {
        "hysteria2" => {
            let mut passwords: Vec<String> = core::arr(&v, "users")
                .iter()
                .filter_map(|u| core::s(u, "password").map(|s| s.to_string()))
                .collect();
            if let Some(p) = core::s(&v, "password") {
                passwords.push(p.to_string());
            }
            let endpoint = make_endpoint(
                listen_addr(&v)?,
                Some(server_config(&v, "h3")?),
                obfs_password(&v),
            )?;
            let (tcp_dial, udp_dial) = router_dialers(router, tag);
            tokio::spawn(async move {
                let passwords = Arc::new(passwords);
                while let Some(incoming) = endpoint.accept().await {
                    let passwords = passwords.clone();
                    let tcp_dial = tcp_dial.clone();
                    let udp_dial = udp_dial.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = incoming.await {
                            hy2_serve_conn(conn, passwords, tcp_dial, udp_dial).await;
                        }
                    });
                }
            });
            Ok(Some(()))
        }
        "tuic" => {
            let mut users: Vec<([u8; 16], String)> = Vec::new();
            for u in core::arr(&v, "users") {
                if let Some(uuid_str) = core::s(u, "uuid") {
                    if let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) {
                        users.push((
                            *uuid.as_bytes(),
                            core::s(u, "password").unwrap_or("").to_string(),
                        ));
                    }
                }
            }
            if let Some(uuid_str) = core::s(&v, "uuid") {
                if let Ok(uuid) = uuid::Uuid::parse_str(uuid_str) {
                    users.push((
                        *uuid.as_bytes(),
                        core::s(&v, "password").unwrap_or("").to_string(),
                    ));
                }
            }
            let endpoint = make_endpoint(listen_addr(&v)?, Some(server_config(&v, "h3")?), None)?;
            let (tcp_dial, udp_dial) = router_dialers(router, tag);
            tokio::spawn(async move {
                let users = Arc::new(users);
                while let Some(incoming) = endpoint.accept().await {
                    let users = users.clone();
                    let tcp_dial = tcp_dial.clone();
                    let udp_dial = udp_dial.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = incoming.await {
                            tuic_serve_conn(conn, users, tcp_dial, udp_dial).await;
                        }
                    });
                }
            });
            Ok(Some(()))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Registry;
    use std::collections::HashMap;

    struct DirectOutbound;
    struct DirectUdp {
        sock: tokio::net::UdpSocket,
    }
    #[async_trait]
    impl UdpSession for DirectUdp {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            let sa = dest.resolve().await?;
            match self.sock.send_to(data, sa).await {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.sock.connect(sa).await?;
                    self.sock.send(data).await?;
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            let mut buf = vec![0u8; 65536];
            let (n, src) = self.sock.recv_from(&mut buf).await?;
            Ok((Addr::Socket(src), buf[..n].to_vec()))
        }
    }
    #[async_trait]
    impl Outbound for DirectOutbound {
        fn tag(&self) -> &str {
            "direct"
        }
        fn kind(&self) -> &str {
            "direct"
        }
        async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
            Ok(Box::pin(
                tokio::net::TcpStream::connect(dest.resolve().await?).await?,
            ))
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            Ok(Box::new(DirectUdp {
                sock: tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
            }))
        }
    }
    fn test_router() -> Arc<crate::route::Router> {
        let mut outbounds: HashMap<String, OutboundRef> = HashMap::new();
        outbounds.insert("direct".into(), Arc::new(DirectOutbound));
        let reg = Registry {
            outbounds,
            order: vec!["direct".into()],
        };
        Arc::new(crate::route::Router::new(&serde_json::json!({}), reg).unwrap())
    }
    async fn echo_servers() -> (SocketAddr, SocketAddr) {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let udp = tokio::net::UdpSocket::from_std(
            bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap(),
        )
        .unwrap();
        let udp_addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, src)) = udp.recv_from(&mut buf).await {
                if let Err(e) = udp.send_to(&buf[..n], src).await {
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        if let Ok(std_reply) = bind_reuse_udp(udp_addr, Some(src)) {
                            if let Ok(reply) = tokio::net::UdpSocket::from_std(std_reply) {
                                let _ = reply.send(&buf[..n]).await;
                            }
                        }
                    }
                }
            }
        });
        (tcp_addr, udp_addr)
    }
    fn free_udp_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn qpack_and_varint_roundtrip() {
        let headers = vec![
            (":method".to_string(), "POST".to_string()),
            ("hysteria-auth".to_string(), "secret".to_string()),
        ];
        let enc = qpack_encode(&headers);
        assert_eq!(qpack_decode(&enc).unwrap(), headers);
        for n in [0u64, 63, 64, 1025, 16383, 1 << 20] {
            let mut buf = Vec::new();
            put_varint(&mut buf, n);
            assert_eq!(get_varint(&buf).unwrap().0, n);
        }
        let (sid, addr, data) = hy2_udp_decode(&hy2_udp_encode(
            7,
            1,
            &Addr::Domain("example.com".into(), 53),
            b"hi",
        ))
        .unwrap();
        assert_eq!(sid, 7);
        assert_eq!(addr.to_string(), "example.com:53");
        assert_eq!(data, b"hi");
    }

    #[tokio::test]
    async fn hysteria2_loopback_tcp_udp() {
        let (tcp_echo, udp_echo) = echo_servers().await;
        let port = free_udp_port();
        serve_inbound(
            serde_json::json!({"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1",
                "listen_port":port,"password":"secret",
                "obfs":{"type":"salamander","password":"obfs-pw"}}),
            test_router(),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let client = build_outbound(&serde_json::json!({"type":"hysteria2","tag":"hy2-out",
            "server":"127.0.0.1","server_port":port,"password":"secret",
            "tls":{"insecure":true,"server_name":"localhost"},
            "obfs":{"type":"salamander","password":"obfs-pw"}}))
        .unwrap()
        .unwrap();
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"hello hy2").await.unwrap();
        let mut buf = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello hy2");
        let udp = client.dial_udp(&Addr::Socket(udp_echo)).await.unwrap();
        udp.send(&Addr::Socket(udp_echo), b"ping").await.unwrap();
        let (_src, data) = tokio::time::timeout(Duration::from_secs(5), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"ping");
        // 错误密码应被拒绝
        let bad = build_outbound(&serde_json::json!({"type":"hysteria2","tag":"hy2-bad",
            "server":"127.0.0.1","server_port":port,"password":"wrong",
            "tls":{"insecure":true,"server_name":"localhost"},
            "obfs":{"type":"salamander","password":"obfs-pw"}}))
        .unwrap()
        .unwrap();
        assert!(bad.dial_tcp(&Addr::Socket(tcp_echo)).await.is_err());
    }

    #[tokio::test]
    async fn tuic_loopback_tcp_udp() {
        let (tcp_echo, udp_echo) = echo_servers().await;
        let port = free_udp_port();
        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        serve_inbound(
            serde_json::json!({"type":"tuic","tag":"tuic-in","listen":"127.0.0.1",
                "listen_port":port,"users":[{"uuid":uuid,"password":"secret"}]}),
            test_router(),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let client = build_outbound(&serde_json::json!({"type":"tuic","tag":"tuic-out",
            "server":"127.0.0.1","server_port":port,"uuid":uuid,"password":"secret",
            "tls":{"insecure":true,"server_name":"localhost"}}))
        .unwrap()
        .unwrap();
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"hello tuic").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello tuic");
        let udp = client.dial_udp(&Addr::Socket(udp_echo)).await.unwrap();
        udp.send(&Addr::Socket(udp_echo), b"ping").await.unwrap();
        let (_src, data) = tokio::time::timeout(Duration::from_secs(5), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"ping");
    }
}

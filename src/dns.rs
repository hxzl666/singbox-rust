//! Pure Rust DNS client supporting UDP (with TC->TCP fallback), TCP,
//! DoT (TLS), DoH (HTTPS), system `local`, and `fakeip` pool allocation.

use crate::core::{arr, s, u};
use anyhow::{anyhow, Result};
use rand::Rng;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

static CRYPTO_INIT: Once = Once::new();

#[allow(deprecated)]
fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn tls_client_config() -> Arc<ClientConfig> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

pub struct DnsClient {
    servers: Vec<DnsServer>,
    default_idx: usize,
}

struct DnsServer {
    tag: String,
    kind: ServerKind,
}

enum ServerKind {
    Udp { host: String, port: u16 },
    Tcp { host: String, port: u16 },
    Tls { host: String, port: u16 },
    Https { host: String, port: u16, path: String },
    Local,
    FakeIp(FakeIpPool),
}

struct FakeIpPool {
    net: u32,
    mask: u32,
    first_host: u32,
    last_host: u32,
    state: Mutex<FakeIpState>,
}

struct FakeIpState {
    forward: HashMap<String, Ipv4Addr>,
    reverse: HashMap<Ipv4Addr, String>,
    next_ip: u32,
}

impl FakeIpPool {
    fn from_cidr(cidr: &str) -> Result<Self> {
        let (ip_s, pfx_s) = cidr
            .split_once('/')
            .ok_or_else(|| anyhow!("invalid fakeip inet4_range: {cidr}"))?;
        let ip: Ipv4Addr = ip_s.parse()?;
        let pfx: u32 = pfx_s.parse()?;
        if pfx > 32 {
            return Err(anyhow!("invalid fakeip prefix > 32: {cidr}"));
        }
        let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
        let net = u32::from(ip) & mask;
        let broadcast = net | !mask;
        let (first_host, last_host) = if pfx <= 30 {
            (net.saturating_add(1), broadcast.saturating_sub(1))
        } else {
            (net, broadcast)
        };
        Ok(Self {
            net,
            mask,
            first_host,
            last_host,
            state: Mutex::new(FakeIpState {
                forward: HashMap::new(),
                reverse: HashMap::new(),
                next_ip: first_host,
            }),
        })
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.net
    }

    fn allocate(&self, host: &str) -> Result<Ipv4Addr> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.lock().unwrap();
        if let Some(&ip) = st.forward.get(&key) {
            return Ok(ip);
        }
        let total = (self.last_host as u64)
            .saturating_sub(self.first_host as u64)
            .saturating_add(1);
        if total == 0 {
            return Err(anyhow!("fakeip pool has no usable addresses"));
        }
        let mut cand = st.next_ip;
        for _ in 0..total {
            let ip = Ipv4Addr::from(cand);
            if !st.reverse.contains_key(&ip) {
                st.forward.insert(key.clone(), ip);
                st.reverse.insert(ip, key);
                st.next_ip = if cand >= self.last_host {
                    self.first_host
                } else {
                    cand + 1
                };
                return Ok(ip);
            }
            cand = if cand >= self.last_host {
                self.first_host
            } else {
                cand + 1
            };
        }
        Err(anyhow!("fakeip pool exhausted"))
    }

    fn reverse(&self, ip: Ipv4Addr) -> Option<String> {
        self.state.lock().unwrap().reverse.get(&ip).cloned()
    }
}

impl DnsClient {
    pub fn new(cfg: &Value) -> Result<Self> {
        let Some(dns_cfg) = cfg.get("dns") else {
            return Ok(Self::default_local());
        };
        let global_fakeip_range = dns_cfg
            .get("fakeip")
            .and_then(|f| s(f, "inet4_range"))
            .unwrap_or("198.18.0.0/15");

        let mut servers = Vec::new();
        for sv in arr(dns_cfg, "servers") {
            servers.push(parse_server(sv, global_fakeip_range)?);
        }
        if servers.is_empty() {
            return Ok(Self::default_local());
        }

        let default_idx = if let Some(final_tag) = s(dns_cfg, "final").filter(|x| !x.is_empty()) {
            servers
                .iter()
                .position(|sv| sv.tag == final_tag)
                .ok_or_else(|| anyhow!("dns.final server '{final_tag}' not found"))?
        } else {
            servers
                .iter()
                .position(|sv| !matches!(sv.kind, ServerKind::FakeIp(_)))
                .unwrap_or(0)
        };

        Ok(Self {
            servers,
            default_idx,
        })
    }

    fn default_local() -> Self {
        Self {
            servers: vec![DnsServer {
                tag: "local".into(),
                kind: ServerKind::Local,
            }],
            default_idx: 0,
        }
    }

    pub async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let primary = &self.servers[self.default_idx];
        if let ServerKind::FakeIp(pool) = &primary.kind {
            let ip = pool.allocate(host)?;
            return Ok(vec![IpAddr::V4(ip)]);
        }

        let mut last_err = match primary.query(host).await {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Ok(_) => anyhow!("dns server '{}' returned no addresses for {host}", primary.tag),
            Err(e) => e,
        };

        for (i, sv) in self.servers.iter().enumerate() {
            if i == self.default_idx || matches!(sv.kind, ServerKind::FakeIp(_)) {
                continue;
            }
            match sv.query(host).await {
                Ok(ips) if !ips.is_empty() => return Ok(ips),
                Ok(_) => {
                    last_err = anyhow!("dns server '{}' returned no addresses for {host}", sv.tag);
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    pub fn reverse_fakeip(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        for sv in &self.servers {
            if let ServerKind::FakeIp(pool) = &sv.kind {
                if let Some(host) = pool.reverse(v4) {
                    return Some(host);
                }
            }
        }
        None
    }

    pub fn is_fakeip(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(v4) = ip else {
            return false;
        };
        self.servers.iter().any(|sv| match &sv.kind {
            ServerKind::FakeIp(pool) => pool.contains(v4),
            _ => false,
        })
    }
}

impl DnsServer {
    async fn query(&self, host: &str) -> Result<Vec<IpAddr>> {
        match &self.kind {
            ServerKind::Local => query_local(host).await,
            ServerKind::FakeIp(pool) => Ok(vec![IpAddr::V4(pool.allocate(host)?)]),
            _ => {
                // Query A and AAAA concurrently and deduplicate; AAAA errors are ignored
                // as long as A succeeds.
                let (a_res, aaaa_res) = tokio::join!(
                    self.query_qtype(host, QTYPE_A),
                    self.query_qtype(host, QTYPE_AAAA)
                );
                match a_res {
                    Ok(mut ips) => {
                        if let Ok(v6_ips) = aaaa_res {
                            for ip in v6_ips {
                                if !ips.contains(&ip) {
                                    ips.push(ip);
                                }
                            }
                        }
                        if ips.is_empty() {
                            Err(anyhow!("no A/AAAA records for {host}"))
                        } else {
                            Ok(ips)
                        }
                    }
                    Err(e) => {
                        if let Ok(v6_ips) = aaaa_res {
                            if !v6_ips.is_empty() {
                                return Ok(v6_ips);
                            }
                        }
                        Err(e)
                    }
                }
            }
        }
    }

    async fn query_qtype(&self, host: &str, qtype: u16) -> Result<Vec<IpAddr>> {
        let id: u16 = rand::thread_rng().gen();
        let req = build_query(id, host, qtype)?;
        let resp = match &self.kind {
            ServerKind::Udp { host: s, port } => query_udp(s, *port, &req).await?,
            ServerKind::Tcp { host: s, port } => query_tcp(s, *port, &req).await?,
            ServerKind::Tls { host: s, port } => query_tls(s, *port, &req).await?,
            ServerKind::Https {
                host: s,
                port,
                path,
            } => query_https(s, *port, path, &req).await?,
            ServerKind::Local | ServerKind::FakeIp(_) => unreachable!(),
        };
        parse_response(&resp)
    }
}

// ============================================================================
// Server config parsing (new and legacy sing-box formats)
// ============================================================================

fn parse_server(v: &Value, default_fakeip_range: &str) -> Result<DnsServer> {
    let tag = s(v, "tag").unwrap_or("").to_string();
    if let Some(kind_str) = s(v, "type") {
        let kind = match kind_str {
            "local" => ServerKind::Local,
            "fakeip" => {
                let range = s(v, "inet4_range").unwrap_or(default_fakeip_range);
                ServerKind::FakeIp(FakeIpPool::from_cidr(range)?)
            }
            "udp" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns udp server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(53) as u16;
                ServerKind::Udp { host, port }
            }
            "tcp" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns tcp server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(53) as u16;
                ServerKind::Tcp { host, port }
            }
            "tls" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns tls server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(853) as u16;
                ServerKind::Tls { host, port }
            }
            "https" => {
                let host = s(v, "server")
                    .ok_or_else(|| anyhow!("dns https server '{tag}' missing server"))?
                    .to_string();
                let port = u(v, "server_port").unwrap_or(443) as u16;
                let path = s(v, "path").unwrap_or("/dns-query").to_string();
                ServerKind::Https { host, port, path }
            }
            other => return Err(anyhow!("unsupported dns server type '{other}'")),
        };
        return Ok(DnsServer { tag, kind });
    }

    // Legacy format: { tag, address }
    let addr = s(v, "address")
        .ok_or_else(|| anyhow!("dns server '{tag}' missing both type and address"))?;
    let kind = if addr == "local" {
        ServerKind::Local
    } else if addr == "fakeip" {
        let range = s(v, "inet4_range").unwrap_or(default_fakeip_range);
        ServerKind::FakeIp(FakeIpPool::from_cidr(range)?)
    } else if let Some(rest) = addr.strip_prefix("https://") {
        let split = rest.find('/').unwrap_or(rest.len());
        let (host, port) = split_host_port(&rest[..split], 443)?;
        let path = if split < rest.len() {
            rest[split..].to_string()
        } else {
            "/dns-query".to_string()
        };
        ServerKind::Https { host, port, path }
    } else if let Some(rest) = addr.strip_prefix("tls://") {
        let (host, port) = split_host_port(rest, 853)?;
        ServerKind::Tls { host, port }
    } else if let Some(rest) = addr.strip_prefix("tcp://") {
        let (host, port) = split_host_port(rest, 53)?;
        ServerKind::Tcp { host, port }
    } else if let Some(rest) = addr.strip_prefix("udp://") {
        let (host, port) = split_host_port(rest, 53)?;
        ServerKind::Udp { host, port }
    } else {
        let (host, port) = split_host_port(addr, 53)?;
        ServerKind::Udp { host, port }
    };
    Ok(DnsServer { tag, kind })
}

fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    let s = input.trim();
    if let Some(after_open) = s.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("invalid ipv6 address: {input}"))?;
        let host = after_open[..close].to_string();
        let tail = &after_open[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()?
        } else {
            default_port
        };
        return Ok((host, port));
    }
    // Bare IPv6 address without brackets
    if s.parse::<Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), default_port));
    }
    if let Some((h, p)) = s.rsplit_once(':') {
        return Ok((h.to_string(), p.parse::<u16>()?));
    }
    Ok((s.to_string(), default_port))
}

// ============================================================================
// Transports: Local / UDP / TCP / DoT / DoH
// ============================================================================

async fn query_local(host: &str) -> Result<Vec<IpAddr>> {
    let addrs = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, 0))).await??;
    let mut out = Vec::new();
    for sa in addrs {
        let ip = sa.ip();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(anyhow!("local dns lookup returned no addresses for {host}"));
    }
    Ok(out)
}

async fn resolve_server(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await??
        .next()
        .ok_or_else(|| anyhow!("failed to resolve dns server {host}:{port}"))
}

async fn query_udp(server: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
    let target = resolve_server(server, port).await?;
    let bind_addr = match target {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(target).await?;
    sock.send(req).await?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(DNS_TIMEOUT, sock.recv(&mut buf)).await??;
    buf.truncate(n);

    // Check TC (truncated) bit in header flags byte 2 (0x02).
    if buf.len() >= 12 && (buf[2] & 0x02) != 0 {
        return query_tcp(server, port, req).await;
    }
    Ok(buf)
}

async fn query_tcp(server: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
    let target = resolve_server(server, port).await?;
    let mut stream = tokio::time::timeout(DNS_TIMEOUT, TcpStream::connect(target)).await??;
    let len = u16::try_from(req.len()).map_err(|_| anyhow!("dns query too large"))?;
    tokio::time::timeout(DNS_TIMEOUT, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(req).await?;
        stream.flush().await?;
        let resp_len = stream.read_u16().await? as usize;
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok::<_, anyhow::Error>(resp)
    })
    .await?
}

async fn query_tls(server: &str, port: u16, req: &[u8]) -> Result<Vec<u8>> {
    let target = resolve_server(server, port).await?;
    let sni = ServerName::try_from(server.to_string())
        .map_err(|_| anyhow!("dns tls: invalid server name '{server}'"))?;
    let connector = TlsConnector::from(tls_client_config());
    let len = u16::try_from(req.len()).map_err(|_| anyhow!("dns query too large"))?;

    tokio::time::timeout(DNS_TIMEOUT, async {
        let tcp = TcpStream::connect(target).await?;
        let mut tls = connector.connect(sni, tcp).await?;
        tls.write_all(&len.to_be_bytes()).await?;
        tls.write_all(req).await?;
        tls.flush().await?;
        let resp_len = tls.read_u16().await? as usize;
        let mut resp = vec![0u8; resp_len];
        tls.read_exact(&mut resp).await?;
        Ok::<_, anyhow::Error>(resp)
    })
    .await?
}

async fn query_https(server: &str, port: u16, path: &str, req: &[u8]) -> Result<Vec<u8>> {
    let target = resolve_server(server, port).await?;
    let sni = ServerName::try_from(server.to_string())
        .map_err(|_| anyhow!("dns https: invalid server name '{server}'"))?;
    let connector = TlsConnector::from(tls_client_config());

    let host_hdr = if port == 443 {
        if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]")
        } else {
            server.to_string()
        }
    } else if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };

    let http_hdr = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        req.len()
    );

    tokio::time::timeout(DNS_TIMEOUT, async {
        let tcp = TcpStream::connect(target).await?;
        let mut tls = connector.connect(sni, tcp).await?;
        tls.write_all(http_hdr.as_bytes()).await?;
        tls.write_all(req).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(1024);
        let mut tmp = [0u8; 2048];
        let hdr_end = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = tls.read(&mut tmp).await?;
            if n == 0 {
                return Err(anyhow!("doh: unexpected EOF reading HTTP response header"));
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let hdr_str = std::str::from_utf8(&raw[..hdr_end])?;
        let status_line = hdr_str.split("\r\n").next().unwrap_or("");
        let code = status_line.split_whitespace().nth(1).unwrap_or("");
        if code != "200" {
            return Err(anyhow!("doh HTTP error: {status_line}"));
        }

        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for line in hdr_str.split("\r\n").skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = v.parse::<usize>().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        let mut body = raw[hdr_end + 4..].to_vec();
        if let Some(cl) = content_length {
            while body.len() < cl {
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(cl);
            Ok(body)
        } else {
            // Read until EOF (Connection: close), then decode chunked if needed.
            loop {
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            if is_chunked {
                decode_chunked(&body)
            } else {
                Ok(body)
            }
        }
    })
    .await?
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(anyhow!("doh: truncated chunked body"));
        };
        let size_str = std::str::from_utf8(&data[..pos])?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(anyhow!("doh: truncated chunk payload"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

// ============================================================================
// DNS Wire Format (RFC 1035)
// ============================================================================

pub(crate) fn build_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(anyhow!("dns: empty query host"));
    }
    let mut pkt = Vec::with_capacity(12 + trimmed.len() + 6);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(anyhow!("dns: invalid label '{label}' in '{host}'"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root terminator
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

pub(crate) fn parse_response(buf: &[u8]) -> Result<Vec<IpAddr>> {
    if buf.len() < 12 {
        return Err(anyhow!("dns response too short ({} bytes)", buf.len()));
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 {
        return Err(anyhow!("dns response error rcode={rcode}"));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 4 > buf.len() {
            return Err(anyhow!("dns response truncated in question"));
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return Err(anyhow!("dns response truncated in answer header"));
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return Err(anyhow!("dns response truncated in rdata"));
        }
        if rclass == 1 {
            if rtype == QTYPE_A && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                ));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let octets: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        pos += rdlen;
    }

    Ok(ips)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    let mut steps = 0usize;
    loop {
        if pos >= buf.len() {
            return Err(anyhow!("dns name out of bounds"));
        }
        steps += 1;
        if steps > 128 {
            return Err(anyhow!("dns name too many labels"));
        }
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // Compression pointer (2 bytes) terminates this name encoding.
            if pos + 1 >= buf.len() {
                return Err(anyhow!("dns compression pointer truncated"));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            if ptr >= buf.len() {
                return Err(anyhow!("dns compression pointer out of bounds"));
            }
            return Ok(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return Err(anyhow!("dns invalid label prefix 0x{len:02x}"));
        }
        pos += 1 + (len as usize);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn test_fakeip_alloc_and_reverse() {
        let cfg = json!({
            "dns": {
                "servers": [
                    { "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }
                ],
                "final": "fake"
            }
        });
        let client = DnsClient::new(&cfg).unwrap();

        let ip1 = client.lookup("example.com").await.unwrap();
        assert_eq!(ip1, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))]);
        assert!(client.is_fakeip(ip1[0]));
        assert_eq!(
            client.reverse_fakeip(ip1[0]).as_deref(),
            Some("example.com")
        );

        // Same host returns same IP.
        let ip1_again = client.lookup("EXAMPLE.COM.").await.unwrap();
        assert_eq!(ip1_again, ip1);

        // Different host gets next IP.
        let ip2 = client.lookup("other.org").await.unwrap();
        assert_eq!(ip2, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))]);
        assert_eq!(client.reverse_fakeip(ip2[0]).as_deref(), Some("other.org"));

        // Outside range is not fakeip.
        assert!(!client.is_fakeip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(client.reverse_fakeip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).is_none());
    }

    #[test]
    fn test_dns_wire_build_and_parse_roundtrip() {
        let query = build_query(0x1234, "example.com", QTYPE_A).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert_eq!(&query[2..4], &[0x01, 0x00]); // RD=1
        assert_eq!(&query[4..6], &[0x00, 0x01]); // QDCOUNT=1

        // Build a matching DNS response packet reusing the question + compressed answer.
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x02; // ANCOUNT=2 (one A + one AAAA)

        // Answer 1: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, 93.184.216.34
        resp.extend_from_slice(&[
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04,
            93, 184, 216, 34,
        ]);
        // Answer 2: pointer to offset 12, TYPE=AAAA(28), CLASS=IN(1), TTL=60, RDLEN=16, 2606:2800:220:1::1
        let v6: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
        resp.extend_from_slice(&[
            0xC0, 0x0C,
            0x00, 0x1C,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x10,
        ]);
        resp.extend_from_slice(&v6.octets());

        let ips = parse_response(&resp).unwrap();
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V6(v6),
            ]
        );
    }

    #[test]
    fn test_default_client_when_dns_missing() {
        let client = DnsClient::new(&json!({})).unwrap();
        assert!(!client.is_fakeip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
    }
}

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Pin<Box<dyn Stream>>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Addr {
    Domain(String, u16),
    Socket(SocketAddr),
}
impl Addr {
    pub fn host(&self) -> String {
        match self {
            Addr::Domain(h, _) => h.clone(),
            Addr::Socket(s) => s.ip().to_string(),
        }
    }
    pub fn port(&self) -> u16 {
        match self {
            Addr::Domain(_, p) => *p,
            Addr::Socket(s) => s.port(),
        }
    }
    /// sing-box / SOCKS address encoding: atyp + addr + port BE
    pub fn encode_socks(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Addr::Domain(h, p) => {
                v.push(3);
                v.push(h.len() as u8);
                v.extend_from_slice(h.as_bytes());
                v.extend_from_slice(&p.to_be_bytes());
            }
            Addr::Socket(SocketAddr::V4(s)) => {
                v.push(1);
                v.extend_from_slice(&s.ip().octets());
                v.extend_from_slice(&s.port().to_be_bytes());
            }
            Addr::Socket(SocketAddr::V6(s)) => {
                v.push(4);
                v.extend_from_slice(&s.ip().octets());
                v.extend_from_slice(&s.port().to_be_bytes());
            }
        }
        v
    }
    pub async fn resolve(&self) -> Result<SocketAddr> {
        match self {
            Addr::Socket(s) => Ok(*s),
            Addr::Domain(h, p) => tokio::net::lookup_host((h.as_str(), *p))
                .await?
                .next()
                .ok_or_else(|| anyhow!("dns resolve failed: {h}")),
        }
    }
}
impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Addr::Domain(h, p) => write!(f, "{h}:{p}"),
            Addr::Socket(s) => write!(f, "{s}"),
        }
    }
}

pub async fn read_socks_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<Addr> {
    use tokio::io::AsyncReadExt;
    let atyp = r.read_u8().await?;
    match atyp {
        1 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        3 => {
            let len = r.read_u8().await? as usize;
            let mut h = vec![0u8; len];
            r.read_exact(&mut h).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Domain(String::from_utf8(h)?, port))
        }
        4 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(Addr::Socket(SocketAddr::from((ip, port))))
        }
        _ => Err(anyhow!("bad address type {atyp}")),
    }
}

#[async_trait]
pub trait Outbound: Send + Sync {
    fn tag(&self) -> &str;
    fn kind(&self) -> &str;
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream>;
    /// UDP: send one datagram, receive replies via callback channel semantics:
    /// default unsupported.
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        Err(anyhow!("udp not supported by outbound {}", self.tag()))
    }
}

#[async_trait]
pub trait UdpSession: Send + Sync {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()>;
    async fn recv(&self) -> Result<(Addr, Vec<u8>)>;
}

pub type OutboundRef = Arc<dyn Outbound>;

#[derive(Default, Clone)]
pub struct Registry {
    pub outbounds: HashMap<String, OutboundRef>,
    pub order: Vec<String>,
}
impl Registry {
    pub fn get(&self, tag: &str) -> Result<OutboundRef> {
        self.outbounds
            .get(tag)
            .cloned()
            .ok_or_else(|| anyhow!("outbound not found: {tag}"))
    }
    pub fn first(&self) -> Result<OutboundRef> {
        let t = self.order.first().ok_or_else(|| anyhow!("no outbounds"))?;
        self.get(t)
    }
}

// config helpers
pub fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str())
}
pub fn u(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(|x| x.as_u64())
}
pub fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(|x| x.as_bool()).unwrap_or(false)
}
pub fn arr<'a>(v: &'a Value, k: &str) -> Vec<&'a Value> {
    v.get(k)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}
pub fn server_addr(v: &Value) -> Result<Addr> {
    let host = s(v, "server").ok_or_else(|| anyhow!("missing server"))?;
    let port = u(v, "server_port").ok_or_else(|| anyhow!("missing server_port"))? as u16;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Ok(Addr::Socket(SocketAddr::new(ip, port)))
    } else {
        Ok(Addr::Domain(host.to_string(), port))
    }
}
pub fn tag_of(v: &Value) -> String {
    s(v, "tag").unwrap_or("").to_string()
}
pub fn kind_of(v: &Value) -> String {
    s(v, "type").unwrap_or("").to_string()
}

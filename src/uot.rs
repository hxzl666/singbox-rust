//! UDP-over-TCP (UoT) v1/v2, as used by sing-box AnyTLS (and
//! shadowsocks `udp_over_tcp`).
//!
//! Wire format (sing-box docs, shared/udp-over-tcp):
//! - The client opens a normal proxy stream to the magic destination
//!   `sp.udp-over-tcp.arpa` (v1) or `sp.v2.udp-over-tcp.arpa` (v2).
//! - v2 request: `isConnect u8 | SOCKS addr (atyp 1/3/4) destination`.
//! - Connect stream packets: `length u16be | data` (fixed destination).
//! - Non-connect packets (v1 stream and v2 isConnect=0):
//!   `uatyp u8 (0=IPv4, 1=IPv6, 2=domain) | addr | port u16be |
//!    length u16be | data`. Note the per-packet address family table
//!   differs from SOCKS (1/3/4) used in the v2 request header.

use crate::core::{Addr, BoxStream, UdpSession};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const UOT_V1_MAGIC: &str = "sp.udp-over-tcp.arpa";
pub const UOT_V2_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";

pub fn magic_version(dest: &Addr) -> Option<u8> {
    match dest {
        Addr::Domain(h, _) if h == UOT_V1_MAGIC => Some(1),
        Addr::Domain(h, _) if h == UOT_V2_MAGIC => Some(2),
        _ => None,
    }
}

fn encode_packet_addr(addr: &Addr, out: &mut Vec<u8>) -> Result<()> {
    match addr {
        Addr::Socket(SocketAddr::V4(s)) => {
            out.push(0);
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
        }
        Addr::Socket(SocketAddr::V6(s)) => {
            out.push(1);
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
        }
        Addr::Domain(h, p) => {
            if h.len() > 255 {
                return Err(anyhow!("uot domain too long: {} > 255", h.len()));
            }
            out.push(2);
            out.push(h.len() as u8);
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
    Ok(())
}

pub fn encode_packet(addr: &Addr, data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(anyhow!("uot packet too large: {} > 65535", data.len()));
    }
    let mut out = Vec::with_capacity(data.len() + 32);
    encode_packet_addr(addr, &mut out)?;
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

pub fn encode_connect_packet(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(anyhow!("uot packet too large: {} > 65535", data.len()));
    }
    let mut out = Vec::with_capacity(data.len() + 2);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

async fn read_packet_addr<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Addr> {
    let atyp = r.read_u8().await?;
    Ok(match atyp {
        0 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Addr::Socket(SocketAddr::from((ip, port)))
        }
        1 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Addr::Socket(SocketAddr::from((ip, port)))
        }
        2 => {
            let len = r.read_u8().await? as usize;
            let mut h = vec![0u8; len];
            r.read_exact(&mut h).await?;
            let port = r.read_u16().await?;
            Addr::Domain(String::from_utf8(h)?, port)
        }
        other => return Err(anyhow!("uot bad address type {other}")),
    })
}

pub async fn read_packet<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<(Addr, Vec<u8>)> {
    let addr = read_packet_addr(r).await?;
    let len = r.read_u16().await? as usize;
    let mut data = vec![0u8; len];
    r.read_exact(&mut data).await?;
    Ok((addr, data))
}

pub async fn read_connect_packet<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let len = r.read_u16().await? as usize;
    let mut data = vec![0u8; len];
    r.read_exact(&mut data).await?;
    Ok(data)
}

/// Client UDP session over an already-opened proxy stream to the magic
/// destination. The UoT request header is written by `new_client`.
pub struct UotClientSession {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<BoxStream>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<BoxStream>>,
    connect_dest: Option<Addr>,
}

impl UotClientSession {
    /// `version` 1 or 2. For v2 we use non-connect format
    /// (isConnect=0) so per-packet destinations/sources are preserved,
    /// matching sing-box/mihomo AnyTLS behaviour.
    pub async fn new_client(
        mut stream: BoxStream,
        version: u8,
        dest: &Addr,
    ) -> Result<Box<dyn UdpSession>> {
        if version == 2 {
            let mut req = vec![0u8]; // isConnect = 0
            req.extend_from_slice(&dest.encode_socks());
            stream.write_all(&req).await?;
            stream.flush().await?;
        } else if version != 1 {
            return Err(anyhow!("uot version {version} unsupported (1 or 2)"));
        }
        let (reader, writer) = tokio::io::split(stream);
        Ok(Box::new(Self {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(writer),
            connect_dest: None,
        }))
    }
}

#[async_trait]
impl UdpSession for UotClientSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let pkt = match &self.connect_dest {
            Some(fixed) => {
                if fixed != dest {
                    return Err(anyhow!(
                        "uot connect session destination mismatch: {dest} != {fixed}"
                    ));
                }
                encode_connect_packet(data)?
            }
            None => encode_packet(dest, data)?,
        };
        let mut w = self.writer.lock().await;
        w.write_all(&pkt).await?;
        w.flush().await?;
        Ok(())
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut r = self.reader.lock().await;
        match &self.connect_dest {
            Some(fixed) => Ok((fixed.clone(), read_connect_packet(&mut *r).await?)),
            None => read_packet(&mut *r).await,
        }
    }
}

/// Server side: serve UoT over `stream` (already past the proxy
/// handshake that carried the magic destination), routing each
/// packet destination through `router`.
pub async fn serve(
    stream: BoxStream,
    version: u8,
    router: Arc<crate::route::Router>,
    inbound_tag: &str,
) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let (connect_dest, request_dest) = if version == 2 {
        let is_connect = reader.read_u8().await?;
        let dest = crate::core::read_socks_addr(&mut reader).await?;
        match is_connect {
            0 => (None, Some(dest)),
            1 => (Some(dest.clone()), Some(dest)),
            other => return Err(anyhow!("uot bad isConnect {other}")),
        }
    } else if version == 1 {
        (None, None)
    } else {
        return Err(anyhow!("uot version {version} unsupported (1 or 2)"));
    };
    let _ = request_dest;
    // dest -> upstream session; reply pumps frame back to the client.
    let mut sessions: HashMap<Addr, Arc<dyn UdpSession>> = HashMap::new();
    let mut pumps: HashMap<Addr, tokio::task::JoinHandle<()>> = HashMap::new();
    let result: Result<()> = async {
        loop {
            let (dest, data) = match &connect_dest {
                Some(fixed) => (fixed.clone(), read_connect_packet(&mut reader).await?),
                None => read_packet(&mut reader).await?,
            };
            let upstream = match sessions.get(&dest) {
                Some(u) => u.clone(),
                None => {
                    if sessions.len() >= crate::relay::UDP_MAX_SESSIONS {
                        continue;
                    }
                    let Some(_permit) = crate::relay::try_acquire_udp_session() else {
                        continue;
                    };
                    // Permit is intentionally leaked into the pump task
                    // lifetime via move below; see pump spawn.
                    let (ob, final_dest, dial_ctx) =
                        match router.route_with_ctx(inbound_tag, &dest, "udp").await {
                            Ok(r) => r,
                            Err(e) => {
                                tracing::debug!("uot route {dest}: {e}");
                                continue;
                            }
                        };
                    let sess: Arc<dyn UdpSession> =
                        match crate::core::dial_udp_routed(&ob, &dest, &final_dest, &dial_ctx).await
                        {
                        Ok(s) => Arc::from(s),
                        Err(e) => {
                            tracing::debug!("uot dial_udp {dest}: {e}");
                            continue;
                        }
                    };
                    sessions.insert(dest.clone(), sess.clone());
                    let pump_sess = sess.clone();
                    let pump_writer = writer.clone();
                    let connect_dest2 = connect_dest.clone();
                    pumps.insert(
                        dest.clone(),
                        tokio::spawn(async move {
                            let _permit = _permit;
                            while let Ok((from, data)) = pump_sess.recv().await {
                                let pkt = match &connect_dest2 {
                                    Some(_) => encode_connect_packet(&data),
                                    None => encode_packet(&from, &data),
                                };
                                let Ok(pkt) = pkt else { break };
                                let mut w = pump_writer.lock().await;
                                if w.write_all(&pkt).await.is_err() || w.flush().await.is_err() {
                                    break;
                                }
                            }
                        }),
                    );
                    sess
                }
            };
            if let Err(e) = upstream.send(&dest, &data).await {
                tracing::debug!("uot upstream send {dest}: {e}");
                sessions.remove(&dest);
                // Abort the reply pump too: a stale pump writing to
                // the shared stream would interleave replies for a
                // recreated session.
                if let Some(pump) = pumps.remove(&dest) {
                    pump.abort();
                }
            }
        }
    }
    .await;
    for (_, p) in pumps {
        p.abort();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn packet_roundtrip_all_families() {
        for addr in [
            Addr::Socket("1.2.3.4:53".parse().unwrap()),
            Addr::Socket("[2001:db8::1]:443".parse().unwrap()),
            Addr::Domain("example.com".into(), 853),
        ] {
            let pkt = encode_packet(&addr, b"hello").unwrap();
            let mut cur = std::io::Cursor::new(pkt);
            let (got_addr, got) = read_packet(&mut cur).await.unwrap();
            assert_eq!(got_addr, addr);
            assert_eq!(got, b"hello");
        }
        assert!(encode_packet(&Addr::Domain("x".into(), 1), &vec![0u8; 65536]).is_err());
        assert_eq!(
            magic_version(&Addr::Domain(UOT_V2_MAGIC.into(), 0)),
            Some(2)
        );
        assert_eq!(magic_version(&Addr::Domain("example.com".into(), 0)), None);
    }
}

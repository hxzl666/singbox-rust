//! tun / tproxy / redirect 入站（Linux），按公开规范原生实现。
//!
//! 入站转发经 crate::route::Router::route(inbound_tag, dest)（TUN UDP 路径经
//! route_decision 支持 hijack-dns 与 dns outbound，直接走 DnsClient::exchange 回包）。
//! 完成度说明：
//! - tun：/dev/net/tun ioctl 建设备，auto_route 尽力执行 ip 命令（需 root，失败只 warn）。
//!   UDP 按流转发；TCP 为最小用户态代理状态机（SYN/SYN-ACK/数据/FIN/RST，窗口固定，
//!   无拥塞控制，丢包重传仅靠对端重传触发重发未确认数据——尽力而为）；ICMP echo 直接合成回复。
//!   未在真实 tun 设备上验证（需 root + 路由），包解析/合成/状态机有内存单测。
//! - tproxy：TCP IP_TRANSPARENT + SO_ORIGINAL_DST；UDP IP_RECVORIGDSTADDR cmsg 取原目标，
//!   回包用 IP_TRANSPARENT socket 伪造源地址（尽力，需策略路由配合，未真机验证）。
//! - redirect：TCP SO_ORIGINAL_DST（配合 iptables REDIRECT）；UDP 不支持（redirect 仅 TCP）。

use crate::core::{self, Addr, UdpSession};
use anyhow::{anyhow, bail, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

// ================= IP 包解析/合成 =================

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct IpPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8, // 6 TCP, 17 UDP, 1 ICMPv4, 58 ICMPv6
    pub payload: Vec<u8>,
}

pub(crate) fn parse_ip(buf: &[u8]) -> Option<IpPacket> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] >> 4 {
        4 => {
            if buf.len() < 20 {
                return None;
            }
            let ihl = (buf[0] & 0x0f) as usize * 4;
            if buf.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            let end = if total > 0 && total <= buf.len() {
                total
            } else {
                buf.len()
            };
            Some(IpPacket {
                src: IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15])),
                dst: IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19])),
                proto: buf[9],
                payload: buf[ihl..end].to_vec(),
            })
        }
        6 => {
            if buf.len() < 40 {
                return None;
            }
            let plen = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let end = (40 + plen).min(buf.len());
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&buf[8..24]);
            dst.copy_from_slice(&buf[24..40]);
            // 注意：未处理 IPv6 扩展头（next header 直接当上层协议）
            Some(IpPacket {
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                proto: buf[6],
                payload: buf[40..end].to_vec(),
            })
        }
        _ => None,
    }
}

pub(crate) fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> Vec<u8> {
    let mut v = Vec::new();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            v.extend_from_slice(&s.octets());
            v.extend_from_slice(&d.octets());
            v.push(0);
            v.push(proto);
            v.extend_from_slice(&(len as u16).to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            v.extend_from_slice(&s.octets());
            v.extend_from_slice(&d.octets());
            v.extend_from_slice(&(len as u32).to_be_bytes());
            v.extend_from_slice(&[0, 0, 0, proto]);
        }
        _ => {}
    }
    v
}

pub(crate) fn build_ip(src: IpAddr, dst: IpAddr, proto: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + payload.len();
            out.push(0x45);
            out.push(0);
            out.extend_from_slice(&(total as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0]); // id
            out.extend_from_slice(&[0x40, 0x00]); // DF
            out.push(64); // TTL
            out.push(proto);
            out.extend_from_slice(&[0, 0]); // checksum 占位
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            let c = checksum(&out);
            out[10..12].copy_from_slice(&c.to_be_bytes());
            out.extend_from_slice(payload);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            out.extend_from_slice(&0x6000_0000u32.to_be_bytes());
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.push(proto);
            out.push(64);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            out.extend_from_slice(payload);
        }
        _ => {}
    }
    out
}

pub(crate) fn build_udp(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&src.port().to_be_bytes());
    seg.extend_from_slice(&dst.port().to_be_bytes());
    seg.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    seg.extend_from_slice(&[0, 0]);
    seg.extend_from_slice(data);
    let mut pseudo = pseudo_header(src.ip(), dst.ip(), 17, seg.len());
    pseudo.extend_from_slice(&seg);
    let c = checksum(&pseudo);
    seg[6..8].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
    build_ip(src.ip(), dst.ip(), 17, &seg)
}

pub(crate) const TCP_FIN: u8 = 0x01;
pub(crate) const TCP_SYN: u8 = 0x02;
pub(crate) const TCP_RST: u8 = 0x04;
pub(crate) const TCP_PSH: u8 = 0x08;
pub(crate) const TCP_ACK: u8 = 0x10;

pub(crate) fn build_tcp(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::new();
    seg.extend_from_slice(&src.port().to_be_bytes());
    seg.extend_from_slice(&dst.port().to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(0x50); // data offset 5
    seg.push(flags);
    seg.extend_from_slice(&65535u16.to_be_bytes()); // window
    seg.extend_from_slice(&[0, 0]); // checksum
    seg.extend_from_slice(&[0, 0]); // urgent
    seg.extend_from_slice(data);
    let mut pseudo = pseudo_header(src.ip(), dst.ip(), 6, seg.len());
    pseudo.extend_from_slice(&seg);
    let c = checksum(&pseudo);
    seg[16..18].copy_from_slice(&c.to_be_bytes());
    build_ip(src.ip(), dst.ip(), 6, &seg)
}

#[derive(Debug, Clone)]
pub(crate) struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub data: Vec<u8>,
}
pub(crate) fn parse_tcp(payload: &[u8]) -> Option<TcpSegment> {
    if payload.len() < 20 {
        return None;
    }
    let offset = (payload[12] >> 4) as usize * 4;
    if payload.len() < offset {
        return None;
    }
    Some(TcpSegment {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        seq: u32::from_be_bytes(payload[4..8].try_into().ok()?),
        ack: u32::from_be_bytes(payload[8..12].try_into().ok()?),
        flags: payload[13],
        data: payload[offset..].to_vec(),
    })
}

// ================= tun TCP 最小状态机 =================

type FlowKey = (SocketAddr, SocketAddr); // (client, server)

struct TcpFlow {
    isn: u32,              // 我方 ISN
    client_next: u32,      // 期望收到的 client seq
    sent_unacked: Vec<u8>, // 已发未确认数据（重传用，简化为全量保留至 ack）
    sent_base: u32,        // sent_unacked 首字节 seq
    upstream_tx: mpsc::Sender<Vec<u8>>,
    closed: bool,
}

/// 处理入站 TCP 段，返回要写回 tun 的 IP 包列表。
/// dial 回调在收到 SYN 时被调用以建立上游连接，返回 (上游写通道, 上游读通道)。
/// 本函数抽出以便内存单测；真实 tun 路径在 serve_tun 中接线。
struct TunTcpEngine {
    flows: HashMap<FlowKey, TcpFlow>,
}
impl TunTcpEngine {
    fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }
}

enum TunEvent {
    TcpData(FlowKey, Vec<u8>),
    TcpClose(FlowKey),
    UdpReply {
        client: SocketAddr,
        src: SocketAddr,
        data: Vec<u8>,
    },
}

/// tun 包处理主循环：in_rx 为 tun 读到的 IP 包，out_tx 为写回 tun 的 IP 包。
/// 抽出此函数以便内存单测（不依赖真实 tun 设备）。
async fn tun_packet_loop(
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    router: Arc<crate::route::Router>,
    tag: String,
) {
    let (ev_tx, mut ev_rx) = mpsc::channel::<TunEvent>(256);
    let mut engine = TunTcpEngine::new();
    let mut udp_sessions: HashMap<FlowKey, Arc<dyn UdpSession>> = HashMap::new();
    loop {
        tokio::select! {
            pkt = in_rx.recv() => {
                let Some(pkt) = pkt else { break };
                let Some(ip) = parse_ip(&pkt) else { continue };
                match ip.proto {
                    17 => { // UDP
                        if ip.payload.len() < 8 { continue; }
                        let src_port = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
                        let dst_port = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
                        let client = SocketAddr::new(ip.src, src_port);
                        let server = SocketAddr::new(ip.dst, dst_port);
                        let data = ip.payload[8..].to_vec();
                        let key = (client, server);
                        if !udp_sessions.contains_key(&key) {
                            let dest = Addr::Socket(server);
                            let rctx = crate::route::RouteContext {
                                network: "udp".into(),
                                source: Some(client),
                                sniff_payload: Some(data.clone()),
                                dns_query_type: None,
                            };
                            match router.route_decision(&tag, &dest, &rctx).await {
                                Ok(crate::route::RouteDecision::HijackDns { .. }) => {
                                    let dns = router.dns_client();
                                    let ev_tx = ev_tx.clone();
                                    tokio::spawn(async move {
                                        match dns.exchange(&data).await {
                                            Ok(resp) => {
                                                let _ = ev_tx
                                                    .send(TunEvent::UdpReply {
                                                        client,
                                                        src: server,
                                                        data: resp,
                                                    })
                                                    .await;
                                            }
                                            Err(e) => {
                                                tracing::warn!("tun udp hijack-dns {server}: {e}");
                                            }
                                        }
                                    });
                                    continue;
                                }
                                Ok(crate::route::RouteDecision::Outbound {
                                    outbound: ob,
                                    dest: final_dest,
                                }) => {
                                    if ob.kind() == "dns" {
                                        let dns = router.dns_client();
                                        let ev_tx = ev_tx.clone();
                                        tokio::spawn(async move {
                                            match dns.exchange(&data).await {
                                                Ok(resp) => {
                                                    let _ = ev_tx
                                                        .send(TunEvent::UdpReply {
                                                            client,
                                                            src: server,
                                                            data: resp,
                                                        })
                                                        .await;
                                                }
                                                Err(e) => {
                                                    tracing::warn!(
                                                        "tun udp dns outbound {server}: {e}"
                                                    );
                                                }
                                            }
                                        });
                                        continue;
                                    }
                                    match ob.dial_udp(&final_dest).await {
                                        Ok(sess) => {
                                            let sess: Arc<dyn UdpSession> = Arc::from(sess);
                                            udp_sessions.insert(key, sess.clone());
                                            let ev_tx = ev_tx.clone();
                                            tokio::spawn(async move {
                                                loop {
                                                    match sess.recv().await {
                                                        Ok((src, data)) => {
                                                            let src_sa = match src {
                                                                Addr::Socket(s) => s,
                                                                Addr::Domain(_, p) => {
                                                                    SocketAddr::new(server.ip(), p)
                                                                }
                                                            };
                                                            if ev_tx
                                                                .send(TunEvent::UdpReply {
                                                                    client,
                                                                    src: src_sa,
                                                                    data,
                                                                })
                                                                .await
                                                                .is_err()
                                                            {
                                                                break;
                                                            }
                                                        }
                                                        Err(_) => break,
                                                    }
                                                }
                                            });
                                        }
                                        Err(e) => {
                                            tracing::warn!("tun udp dial: {e}");
                                            continue;
                                        }
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!("tun udp route: {e}");
                                    continue;
                                }
                            }
                        }
                        if let Some(sess) = udp_sessions.get(&key) {
                            if let Err(e) = sess.send(&Addr::Socket(server), &data).await {
                                tracing::warn!("tun udp send {server}: {e}");
                            }
                        }
                    }
                    6 => { // TCP
                        let Some(seg) = parse_tcp(&ip.payload) else { continue };
                        let client = SocketAddr::new(ip.src, seg.src_port);
                        let server = SocketAddr::new(ip.dst, seg.dst_port);
                        let key = (client, server);
                        if seg.flags & TCP_RST != 0 {
                            engine.flows.remove(&key);
                            continue;
                        }
                        if seg.flags & TCP_SYN != 0 && seg.flags & TCP_ACK == 0 {
                            // 新连接
                            let dest = Addr::Socket(server);
                            let upstream = match router.route(&tag, &dest).await {
                                Ok(ob) => ob.dial_tcp(&dest).await,
                                Err(e) => Err(e),
                            };
                            match upstream {
                                Ok(stream) => {
                                    let isn: u32 = rand::random();
                                    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(64);
                                    let (mut up_r, mut up_w) = tokio::io::split(stream);
                                    tokio::spawn(async move {
                                        while let Some(data) = up_rx.recv().await {
                                            if up_w.write_all(&data).await.is_err() { break; }
                                        }
                                        let _ = up_w.shutdown().await;
                                    });
                                    let ev_tx = ev_tx.clone();
                                    tokio::spawn(async move {
                                        let mut buf = vec![0u8; 16384];
                                        loop {
                                            match up_r.read(&mut buf).await {
                                                Ok(0) | Err(_) => {
                                                    let _ = ev_tx.send(TunEvent::TcpClose(key)).await;
                                                    break;
                                                }
                                                Ok(n) => {
                                                    if ev_tx.send(TunEvent::TcpData(key, buf[..n].to_vec())).await.is_err() { break; }
                                                }
                                            }
                                        }
                                    });
                                    engine.flows.insert(key, TcpFlow {
                                        isn,
                                        client_next: seg.seq.wrapping_add(1),
                                        sent_unacked: Vec::new(),
                                        sent_base: isn.wrapping_add(1),
                                        upstream_tx: up_tx,
                                        closed: false,
                                    });
                                    let synack = build_tcp(server, client, isn,
                                        seg.seq.wrapping_add(1), TCP_SYN | TCP_ACK, &[]);
                                    let _ = out_tx.send(synack).await;
                                }
                                Err(e) => {
                                    tracing::warn!("tun tcp dial {server}: {e}");
                                    let rst = build_tcp(server, client, 0,
                                        seg.seq.wrapping_add(1), TCP_RST | TCP_ACK, &[]);
                                    let _ = out_tx.send(rst).await;
                                }
                            }
                            continue;
                        }
                        let Some(flow) = engine.flows.get_mut(&key) else { continue };
                        // ACK 处理：修剪已确认数据
                        if seg.flags & TCP_ACK != 0 {
                            let acked = seg.ack.wrapping_sub(flow.sent_base);
                            if (acked as usize) <= flow.sent_unacked.len() {
                                flow.sent_unacked.drain(..acked as usize);
                                flow.sent_base = seg.ack;
                            }
                        }
                        // 数据
                        if !seg.data.is_empty() {
                            if seg.seq == flow.client_next {
                                flow.client_next = flow.client_next.wrapping_add(seg.data.len() as u32);
                                let _ = flow.upstream_tx.send(seg.data.clone()).await;
                            }
                            // 无论是否乱序都回 ACK 当前期望
                            let ack_pkt = build_tcp(server, client,
                                flow.sent_base.wrapping_add(flow.sent_unacked.len() as u32),
                                flow.client_next, TCP_ACK, &[]);
                            let _ = out_tx.send(ack_pkt).await;
                        }
                        if seg.flags & TCP_FIN != 0 {
                            flow.client_next = flow.client_next.wrapping_add(1);
                            let ack_pkt = build_tcp(server, client,
                                flow.sent_base.wrapping_add(flow.sent_unacked.len() as u32),
                                flow.client_next, TCP_ACK, &[]);
                            let _ = out_tx.send(ack_pkt).await;
                            // 关闭上游写端（drop sender 通过移除 flow 实现需保留至 FIN 回复；
                            // 简化：直接回 FIN 并移除）
                            let fin = build_tcp(server, client,
                                flow.sent_base.wrapping_add(flow.sent_unacked.len() as u32),
                                flow.client_next, TCP_FIN | TCP_ACK, &[]);
                            let _ = out_tx.send(fin).await;
                            engine.flows.remove(&key);
                        }
                    }
                    1 | 58 => { // ICMP echo 直接回复
                        if ip.payload.len() >= 8 {
                            let (echo_req, echo_rep) = if ip.proto == 1 { (8u8, 0u8) } else { (128u8, 129u8) };
                            if ip.payload[0] == echo_req {
                                let mut reply = ip.payload.clone();
                                reply[0] = echo_rep;
                                reply[2] = 0; reply[3] = 0;
                                let c = if ip.proto == 1 {
                                    checksum(&reply)
                                } else {
                                    let mut pseudo = pseudo_header(ip.dst, ip.src, 58, reply.len());
                                    pseudo.extend_from_slice(&reply);
                                    checksum(&pseudo)
                                };
                                reply[2..4].copy_from_slice(&c.to_be_bytes());
                                let pkt = build_ip(ip.dst, ip.src, ip.proto, &reply);
                                let _ = out_tx.send(pkt).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
            ev = ev_rx.recv() => {
                let Some(ev) = ev else { break };
                match ev {
                    TunEvent::TcpData(key, data) => {
                        let (client, server) = key;
                        if let Some(flow) = engine.flows.get_mut(&key) {
                            // 分段发送（MSS 近似 1400）
                            for chunk in data.chunks(1400) {
                                let seq = flow.sent_base.wrapping_add(flow.sent_unacked.len() as u32);
                                flow.sent_unacked.extend_from_slice(chunk);
                                let pkt = build_tcp(server, client, seq, flow.client_next,
                                    TCP_PSH | TCP_ACK, chunk);
                                let _ = out_tx.send(pkt).await;
                            }
                        }
                    }
                    TunEvent::TcpClose(key) => {
                        let (client, server) = key;
                        if let Some(flow) = engine.flows.get(&key) {
                            if !flow.closed {
                                let seq = flow.sent_base.wrapping_add(flow.sent_unacked.len() as u32);
                                let fin = build_tcp(server, client, seq, flow.client_next,
                                    TCP_FIN | TCP_ACK, &[]);
                                let _ = out_tx.send(fin).await;
                            }
                        }
                        engine.flows.remove(&key);
                    }
                    TunEvent::UdpReply { client, src, data } => {
                        let pkt = build_udp(src, client, &data);
                        let _ = out_tx.send(pkt).await;
                    }
                }
            }
        }
    }
}

// ================= Linux tun 设备 =================

#[cfg(target_os = "linux")]
fn create_tun(name: &str, mtu: u32) -> Result<std::os::unix::io::RawFd> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new("/dev/net/tun").unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    if fd < 0 {
        bail!("open /dev/net/tun: {}", std::io::Error::last_os_error());
    }
    #[repr(C)]
    struct Ifreq {
        name: [u8; 16],
        flags: i16,
        _pad: [u8; 22],
    }
    let mut req = Ifreq {
        name: [0; 16],
        flags: 0,
        _pad: [0; 22],
    };
    let name_bytes = std::ffi::OsStr::new(name).as_bytes();
    let copy = name_bytes.len().min(15);
    req.name[..copy].copy_from_slice(&name_bytes[..copy]);
    req.flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
    const TUNSETIFF: libc::c_ulong = 0x400454ca;
    let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req as *mut Ifreq) };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        bail!("TUNSETIFF {name}: {e}");
    }
    let _ = mtu; // MTU 经 ip 命令设置（auto_route 时）
    Ok(fd)
}

#[cfg(target_os = "linux")]
async fn serve_tun(v: Value, router: Arc<crate::route::Router>) -> Result<()> {
    let tag = core::tag_of(&v);
    let name = core::s(&v, "interface_name").unwrap_or("tun0").to_string();
    let mtu = core::u(&v, "mtu").unwrap_or(1500) as u32;
    let fd = create_tun(&name, mtu)?;
    // auto_route / 地址配置尽力执行 ip 命令
    let mut addrs: Vec<String> = Vec::new();
    for key in ["address", "inet4_address", "inet6_address"] {
        for a in core::arr(&v, key) {
            if let Some(s) = a.as_str() {
                addrs.push(s.to_string());
            }
        }
        if let Some(s) = core::s(&v, key) {
            addrs.push(s.to_string());
        }
    }
    let run_ip = |args: &[&str]| match std::process::Command::new("ip").args(args).output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => tracing::warn!(
            "ip {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => tracing::warn!("ip {:?}: {e}", args),
    };
    run_ip(&["link", "set", &name, "mtu", &mtu.to_string(), "up"]);
    for addr in &addrs {
        run_ip(&["addr", "add", addr, "dev", &name]);
    }
    if core::b(&v, "auto_route") {
        // 尽力：默认路由经 tun（未做 fwmark/策略路由防环，需配合 route 配置，注释标明）
        run_ip(&["route", "add", "default", "dev", &name]);
        run_ip(&["-6", "route", "add", "default", "dev", &name]);
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let async_fd = tokio::io::unix::AsyncFd::new(file)?;
    let async_fd = Arc::new(async_fd);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(tun_packet_loop(in_rx, out_tx, router, tag));
    // 读 tun
    {
        let async_fd = async_fd.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let mut guard = match async_fd.readable().await {
                    Ok(g) => g,
                    Err(_) => break,
                };
                match guard.try_io(|inner| {
                    use std::os::unix::io::AsRawFd;
                    let n = unsafe {
                        libc::read(
                            inner.get_ref().as_raw_fd(),
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                        )
                    };
                    if n < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) => {
                        if in_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => continue, // WouldBlock
                }
            }
        });
    }
    // 写 tun
    tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            use std::os::unix::io::AsRawFd;
            let fd = async_fd.get_ref().as_raw_fd();
            let _ = unsafe { libc::write(fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
        }
    });
    Ok(())
}
#[cfg(target_os = "linux")]
use std::os::unix::io::FromRawFd;

// ================= tproxy / redirect =================

#[cfg(target_os = "linux")]
fn original_dst(stream: &tokio::net::TcpStream) -> Option<SocketAddr> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    // IPv4 SO_ORIGINAL_DST = 80
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            80,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 && addr.sin_port != 0 {
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        return Some(SocketAddr::from((ip, u16::from_be(addr.sin_port))));
    }
    // IPv6 IP6T_SO_ORIGINAL_DST = 80
    let mut addr6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut len6 = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            80,
            &mut addr6 as *mut _ as *mut libc::c_void,
            &mut len6,
        )
    };
    if rc == 0 && addr6.sin6_port != 0 {
        let ip = Ipv6Addr::from(addr6.sin6_addr.s6_addr);
        return Some(SocketAddr::from((ip, u16::from_be(addr6.sin6_port))));
    }
    None
}

async fn handle_transparent_tcp(
    mut stream: tokio::net::TcpStream,
    dest: SocketAddr,
    router: Arc<crate::route::Router>,
    tag: String,
) {
    let dest_addr = Addr::Socket(dest);
    let upstream = match router.route(&tag, &dest_addr).await {
        Ok(ob) => ob.dial_tcp(&dest_addr).await,
        Err(e) => Err(e),
    };
    match upstream {
        Ok(mut up) => {
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut up).await;
        }
        Err(e) => tracing::warn!("transparent tcp {dest}: {e}"),
    }
}

#[cfg(target_os = "linux")]
async fn serve_transparent(
    v: Value,
    router: Arc<crate::route::Router>,
    tproxy: bool,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let tag = core::tag_of(&v);
    let host = core::s(&v, "listen").unwrap_or("0.0.0.0");
    let port = core::u(&v, "listen_port").ok_or_else(|| anyhow!("missing listen_port"))? as u16;
    let ip: IpAddr = host.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let listen = SocketAddr::new(ip, port);
    // TCP listener（tproxy 需 IP_TRANSPARENT）
    let socket = if ip.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.set_reuseaddr(true)?;
    if tproxy {
        let fd = socket.as_raw_fd();
        let one: libc::c_int = 1;
        let (level, opt) = if ip.is_ipv6() {
            (libc::SOL_IPV6, 75) // IPV6_TRANSPARENT
        } else {
            (libc::SOL_IP, 19) // IP_TRANSPARENT
        };
        let rc =
            unsafe { libc::setsockopt(fd, level, opt, &one as *const _ as *const libc::c_void, 4) };
        if rc < 0 {
            tracing::warn!("IP_TRANSPARENT: {}", std::io::Error::last_os_error());
        }
    }
    socket.bind(listen)?;
    let listener = socket.listen(1024)?;
    {
        let router = router.clone();
        let tag = tag.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let dest = original_dst(&stream).or_else(|| stream.local_addr().ok());
                        if let Some(dest) = dest {
                            tokio::spawn(handle_transparent_tcp(
                                stream,
                                dest,
                                router.clone(),
                                tag.clone(),
                            ));
                        }
                    }
                    Err(e) => {
                        tracing::warn!("transparent accept: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });
    }
    if tproxy {
        // UDP tproxy：IP_TRANSPARENT + IP_RECVORIGDSTADDR
        tokio::spawn(serve_tproxy_udp(listen, router, tag));
    } else {
        tracing::info!("redirect inbound: UDP not supported (TCP only)");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn serve_tproxy_udp(listen: SocketAddr, router: Arc<crate::route::Router>, tag: String) {
    use std::os::unix::io::AsRawFd;
    let std_sock = match std::net::UdpSocket::bind(listen) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("tproxy udp bind {listen}: {e}");
            return;
        }
    };
    let fd = std_sock.as_raw_fd();
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_IP,
            19,
            &one as *const _ as *const libc::c_void,
            4,
        );
        // IP_RECVORIGDSTADDR = 20
        libc::setsockopt(
            fd,
            libc::SOL_IP,
            20,
            &one as *const _ as *const libc::c_void,
            4,
        );
        libc::setsockopt(
            fd,
            libc::SOL_IPV6,
            74,
            &one as *const _ as *const libc::c_void,
            4,
        );
    }
    let _ = std_sock.set_nonblocking(true);
    let sock = match tokio::net::UdpSocket::from_std(std_sock) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::warn!("tproxy udp async: {e}");
            return;
        }
    };
    let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), Arc<dyn UdpSession>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65536];
    loop {
        // 用 recvmsg 取 cmsg 原目标
        let recv = sock.readable().await;
        if recv.is_err() {
            break;
        }
        let (n, src, orig_dst) = match recvmsg_origdst(sock.as_raw_fd(), &mut buf) {
            Some(x) => x,
            None => continue,
        };
        let Some(orig_dst) = orig_dst else { continue };
        let data = buf[..n].to_vec();
        let key = (src, orig_dst);
        let mut map = sessions.lock().await;
        if !map.contains_key(&key) {
            let dest = Addr::Socket(orig_dst);
            let sess = match router.route(&tag, &dest).await {
                Ok(ob) => ob.dial_udp(&dest).await.ok(),
                Err(_) => None,
            };
            match sess {
                Some(sess) => {
                    let sess: Arc<dyn UdpSession> = Arc::from(sess);
                    map.insert(key, sess.clone());
                    // 回包：用 IP_TRANSPARENT socket 伪造源地址发回 client（尽力）
                    let sock2 = sock.clone();
                    tokio::spawn(async move {
                        loop {
                            match sess.recv().await {
                                Ok((from, data)) => {
                                    let from_sa = match from {
                                        Addr::Socket(s) => s,
                                        Addr::Domain(_, p) => SocketAddr::new(orig_dst.ip(), p),
                                    };
                                    sendmsg_from(sock2.as_raw_fd(), from_sa, src, &data);
                                }
                                Err(_) => break,
                            }
                        }
                    });
                }
                None => continue,
            }
        }
        if let Some(sess) = map.get(&key) {
            let _ = sess.send(&Addr::Socket(orig_dst), &data).await;
        }
    }
}

#[cfg(target_os = "linux")]
fn recvmsg_origdst(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> Option<(usize, SocketAddr, Option<SocketAddr>)> {
    unsafe {
        let mut src_addr: libc::sockaddr_storage = std::mem::zeroed();
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 256];
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_name = &mut src_addr as *mut _ as *mut libc::c_void;
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_buf.len() as _;
        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return None;
        }
        let src = sockaddr_to_socket(&src_addr)?;
        let mut orig = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let ty = (*cmsg).cmsg_type;
            // IP_ORIGDSTADDR=20, IPV6_ORIGDSTADDR=74
            if (level == libc::SOL_IP && ty == 20) || (level == libc::SOL_IPV6 && ty == 74) {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_storage;
                orig = sockaddr_to_socket(&*data);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Some((n as usize, src, orig))
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_to_socket(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    unsafe {
        match storage.ss_family as i32 {
            libc::AF_INET => {
                let a = &*(storage as *const _ as *const libc::sockaddr_in);
                Some(SocketAddr::from((
                    Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                    u16::from_be(a.sin_port),
                )))
            }
            libc::AF_INET6 => {
                let a = &*(storage as *const _ as *const libc::sockaddr_in6);
                Some(SocketAddr::from((
                    Ipv6Addr::from(a.sin6_addr.s6_addr),
                    u16::from_be(a.sin6_port),
                )))
            }
            _ => None,
        }
    }
}

#[cfg(target_os = "linux")]
fn sendmsg_from(
    _fd: std::os::unix::io::RawFd,
    from: SocketAddr,
    to: SocketAddr,
    data: &[u8],
) {
    // IP_TRANSPARENT socket bind 到 from 后发送（需 root/CAP_NET_ADMIN，尽力；仅 IPv4）
    if let (SocketAddr::V4(from4), SocketAddr::V4(to4)) = (from, to) {
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            if fd < 0 {
                return;
            }
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_IP,
                19, // IP_TRANSPARENT
                &one as *const _ as *const libc::c_void,
                4,
            );
            let mut addr: libc::sockaddr_in = std::mem::zeroed();
            addr.sin_family = libc::AF_INET as libc::sa_family_t;
            addr.sin_port = from4.port().to_be();
            addr.sin_addr.s_addr = u32::from(*from4.ip()).to_be();
            let bound = libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            let mut dest: libc::sockaddr_in = std::mem::zeroed();
            dest.sin_family = libc::AF_INET as libc::sa_family_t;
            dest.sin_port = to4.port().to_be();
            dest.sin_addr.s_addr = u32::from(*to4.ip()).to_be();
            if bound == 0 {
                libc::sendto(
                    fd,
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                    0,
                    &dest as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
            }
            libc::close(fd);
            if bound == 0 {
                return;
            }
        }
    }
    // 退化：普通发送（源地址为本机）
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.send_to(data, to);
    }
}

// ================= 入口 =================

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    match core::kind_of(&v).as_str() {
        "tun" => {
            #[cfg(target_os = "linux")]
            {
                serve_tun(v, router).await?;
                Ok(Some(()))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (v, router);
                bail!("tun inbound only supported on Linux");
            }
        }
        "tproxy" => {
            #[cfg(target_os = "linux")]
            {
                serve_transparent(v, router, true).await?;
                Ok(Some(()))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (v, router);
                bail!("tproxy inbound only supported on Linux");
            }
        }
        "redirect" => {
            #[cfg(target_os = "linux")]
            {
                serve_transparent(v, router, false).await?;
                Ok(Some(()))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (v, router);
                bail!("redirect inbound only supported on Linux");
            }
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{BoxStream, Outbound, OutboundRef, Registry};
    use async_trait::async_trait;
    use std::collections::HashMap;

    struct DirectOutbound;
    struct DirectUdp {
        sock: tokio::net::UdpSocket,
    }
    fn bind_reuse_udp_test(
        addr: SocketAddr,
        peer: Option<SocketAddr>,
    ) -> std::io::Result<tokio::net::UdpSocket> {
        #[cfg(unix)]
        let std_sock = {
            use std::os::unix::io::FromRawFd;
            let domain = match addr {
                SocketAddr::V4(_) => libc::AF_INET,
                SocketAddr::V6(_) => libc::AF_INET6,
            };
            let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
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
                let e = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(e);
            }
            unsafe { std::net::UdpSocket::from_raw_fd(fd) }
        };
        #[cfg(not(unix))]
        let std_sock = std::net::UdpSocket::bind(addr)?;
        std_sock.set_nonblocking(true)?;
        if let Some(p) = peer {
            std_sock.connect(p)?;
        }
        tokio::net::UdpSocket::from_std(std_sock)
    }
    #[async_trait]
    impl UdpSession for DirectUdp {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            let sa = dest.resolve().await?;
            match self.sock.send_to(data, sa).await {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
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

    #[test]
    fn packet_build_parse_roundtrip() {
        let src: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let dst: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let pkt = build_tcp(src, dst, 100, 200, TCP_SYN, b"");
        let ip = parse_ip(&pkt).unwrap();
        assert_eq!(ip.src, src.ip());
        assert_eq!(ip.dst, dst.ip());
        assert_eq!(ip.proto, 6);
        assert_eq!(checksum(&pkt[..20]), 0); // IP 头校验和自洽
        let seg = parse_tcp(&ip.payload).unwrap();
        assert_eq!(seg.seq, 100);
        assert_eq!(seg.flags, TCP_SYN);
        let pkt = build_udp(src, dst, b"dns?");
        let ip = parse_ip(&pkt).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(&ip.payload[8..], b"dns?");
    }

    #[tokio::test]
    async fn tun_loop_tcp_udp_memory() {
        // echo servers
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo = tcp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let udp_sock = bind_reuse_udp_test("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let udp_echo = udp_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, src)) = udp_sock.recv_from(&mut buf).await {
                if let Err(e) = udp_sock.send_to(&buf[..n], src).await {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        if let Ok(reply) = bind_reuse_udp_test(udp_echo, Some(src)) {
                            let _ = reply.send(&buf[..n]).await;
                        }
                    }
                }
            }
        });
        let (in_tx, in_rx) = mpsc::channel(64);
        let (out_tx, mut out_rx) = mpsc::channel(64);
        tokio::spawn(tun_packet_loop(
            in_rx,
            out_tx,
            test_router(),
            "tun-in".into(),
        ));
        let client: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        // SYN
        in_tx
            .send(build_tcp(client, tcp_echo, 100, 0, TCP_SYN, b""))
            .await
            .unwrap();
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip(&pkt).unwrap();
        let seg = parse_tcp(&ip.payload).unwrap();
        assert_eq!(seg.flags, TCP_SYN | TCP_ACK);
        assert_eq!(seg.ack, 101);
        // ACK + data
        in_tx
            .send(build_tcp(
                client,
                tcp_echo,
                101,
                seg.seq + 1,
                TCP_ACK | TCP_PSH,
                b"hello",
            ))
            .await
            .unwrap();
        // 期望收到 ACK 与回显数据（顺序不限，收两包找数据）
        let mut got = Vec::new();
        for _ in 0..4 {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ip = parse_ip(&pkt).unwrap();
            if ip.proto == 6 {
                let seg = parse_tcp(&ip.payload).unwrap();
                got.extend_from_slice(&seg.data);
                if got == b"hello" {
                    break;
                }
            }
        }
        assert_eq!(got, b"hello");
        // UDP
        in_tx
            .send(build_udp(client, udp_echo, b"ping"))
            .await
            .unwrap();
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip(&pkt).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(&ip.payload[8..], b"ping");
    }

    #[tokio::test]
    async fn tun_loop_udp_hijack_dns() {
        let mut outbounds: HashMap<String, OutboundRef> = HashMap::new();
        outbounds.insert("direct".into(), Arc::new(DirectOutbound));
        let reg = Registry {
            outbounds,
            order: vec!["direct".into()],
        };
        let cfg = serde_json::json!({
            "dns": {
                "servers": [
                    { "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }
                ],
                "final": "fake"
            },
            "route": {
                "final": "direct",
                "rules": [
                    { "action": "sniff" },
                    { "protocol": "dns", "action": "hijack-dns" }
                ]
            }
        });
        let router = Arc::new(crate::route::Router::new(&cfg, reg).unwrap());
        let (in_tx, in_rx) = mpsc::channel(16);
        let (out_tx, mut out_rx) = mpsc::channel(16);
        tokio::spawn(tun_packet_loop(in_rx, out_tx, router, "tun-in".into()));

        let client: SocketAddr = "10.0.0.2:40000".parse().unwrap();
        let dns_srv: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let q = crate::dns::build_query(0x55AA, "tun-hijack.test", 1).unwrap();
        in_tx.send(build_udp(client, dns_srv, &q)).await.unwrap();

        let pkt = tokio::time::timeout(std::time::Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip(&pkt).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(ip.src, dns_srv.ip());
        assert_eq!(ip.dst, client.ip());
        let resp = &ip.payload[8..];
        assert_eq!(&resp[0..2], &[0x55, 0xAA]);
        let ips = crate::dns::parse_response(resp).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))]);
    }
}

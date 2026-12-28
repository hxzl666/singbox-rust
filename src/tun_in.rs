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
            if ihl < 20 || buf.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            // total < ihl would make buf[ihl..end] panic; total
            // beyond the buffer is a truncated packet.
            if total != 0 && (total < ihl || total > buf.len()) {
                return None;
            }
            let end = if total > 0 { total } else { buf.len() };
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
            let end = 40usize.checked_add(plen)?;
            if end > buf.len() {
                return None;
            }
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
    if offset < 20 || payload.len() < offset {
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

/// TUN flow-table bounds, aligned with the relay established quota:
/// refuse new flows past the cap instead of growing the table (and
/// per-flow unacked buffers) without limit; reap flows idle past the
/// relay idle bound (900s) and UDP sessions idle past 300s.
///
/// Unacked download data is bounded per-flow AND globally. The
/// upstream reader task reserves budget (per-flow + global) *before*
/// reading each chunk from the upstream socket, so a client that
/// stops ACKing applies real backpressure to the upstream TCP
/// window instead of buffering without limit or getting FINed:
/// the flow stays alive, data resumes when ACKs free budget.
/// Reservations are RAII in the reader (abort-safe) and transfer to
/// the flow's `sent_unacked` accounting on delivery; ACKs and flow
/// removal release them and notify waiting readers.
const TUN_MAX_FLOWS: usize = 512;
#[cfg(not(test))]
const TUN_MAX_UNACKED_BYTES: usize = 4 * 1024 * 1024;
#[cfg(test)]
const TUN_MAX_UNACKED_BYTES: usize = 64 * 1024;
#[cfg(not(test))]
const TUN_GLOBAL_UNACKED_BYTES: usize = 32 * 1024 * 1024;
#[cfg(test)]
const TUN_GLOBAL_UNACKED_BYTES: usize = 128 * 1024;
const TUN_READ_CHUNK: usize = 16 * 1024;
#[cfg(not(test))]
const TUN_FLOW_IDLE: std::time::Duration = std::time::Duration::from_secs(900);
#[cfg(test)]
const TUN_FLOW_IDLE: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(not(test))]
const TUN_UDP_IDLE: std::time::Duration = std::time::Duration::from_secs(300);
#[cfg(test)]
const TUN_UDP_IDLE: std::time::Duration = std::time::Duration::from_millis(400);
#[cfg(not(test))]
const TUN_REAP_TICK: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(test)]
const TUN_REAP_TICK: std::time::Duration = std::time::Duration::from_millis(50);
/// Our FIN retransmit interval: a FIN dropped by a full out_tx must
/// not hang the flow until the 900s idle reap.
#[cfg(not(test))]
const TUN_FIN_RETX: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(test)]
const TUN_FIN_RETX: std::time::Duration = std::time::Duration::from_millis(50);

struct TunBudget {
    used: std::sync::atomic::AtomicUsize,
    notify: tokio::sync::Notify,
}

impl TunBudget {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            used: std::sync::atomic::AtomicUsize::new(0),
            notify: tokio::sync::Notify::new(),
        })
    }
    fn try_reserve(&self, n: usize) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        self.used
            .try_update(SeqCst, SeqCst, |cur| {
                cur.checked_add(n)
                    .filter(|&v| v <= TUN_GLOBAL_UNACKED_BYTES)
            })
            .is_ok()
    }
    fn release(&self, n: usize) {
        use std::sync::atomic::Ordering::SeqCst;
        if n > 0 {
            let _ = self
                .used
                .try_update(SeqCst, SeqCst, |cur| Some(cur.saturating_sub(n)));
            self.notify.notify_waiters();
        }
    }
}

/// Per-flow unacked counter shared with the upstream reader task:
/// counts reserved in-flight chunks + `sent_unacked` bytes.
struct FlowShared {
    unacked: std::sync::atomic::AtomicUsize,
}

impl FlowShared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            unacked: std::sync::atomic::AtomicUsize::new(0),
        })
    }
    fn sub(&self, n: usize) {
        use std::sync::atomic::Ordering::SeqCst;
        let _ = self
            .unacked
            .try_update(SeqCst, SeqCst, |cur| Some(cur.saturating_sub(n)));
    }
}

/// RAII reservation held by the reader task between reserving budget
/// and delivering the chunk to the packet loop. Dropping it (EOF,
/// error, task abort on flow removal) releases the budget; delivery
/// disarms it because accounting transfers to the flow.
struct TunReservation {
    budget: Arc<TunBudget>,
    shared: Arc<FlowShared>,
    n: usize,
}

impl TunReservation {
    fn disarm(mut self) {
        self.n = 0;
    }
}

impl Drop for TunReservation {
    fn drop(&mut self) {
        if self.n > 0 {
            self.shared.sub(self.n);
            self.budget.release(self.n);
        }
    }
}

/// Wait until both the per-flow cap and the global budget have room
/// for one read chunk, then reserve it. Notified on every release.
async fn tun_reserve_chunk(budget: &Arc<TunBudget>, shared: &Arc<FlowShared>) -> TunReservation {
    use std::sync::atomic::Ordering::SeqCst;
    loop {
        let notified = budget.notify.notified();
        tokio::pin!(notified);
        let _ = notified.as_mut().enable();
        if shared.unacked.load(SeqCst) + TUN_READ_CHUNK <= TUN_MAX_UNACKED_BYTES
            && budget.try_reserve(TUN_READ_CHUNK)
        {
            shared.unacked.fetch_add(TUN_READ_CHUNK, SeqCst);
            return TunReservation {
                budget: budget.clone(),
                shared: shared.clone(),
                n: TUN_READ_CHUNK,
            };
        }
        notified.await;
    }
}

struct TcpFlow {
    generation: u64,
    client_isn: u32,
    isn: u32,
    client_next: u32, // 期望收到的 client seq
    sent_unacked: std::collections::VecDeque<u8>,
    sent_base: u32, // sent_unacked 首字节 seq
    upstream_tx: Option<mpsc::Sender<Vec<u8>>>,
    last_active: tokio::time::Instant,
    last_retransmit: Option<tokio::time::Instant>,
    /// Half-close state: client FIN seen (upload shut down),
    /// upstream EOF seen (our FIN sent at fin_seq), FIN ACKed.
    /// Flow is removed only when both directions are done and the
    /// FIN is ACKed (or idle reap / RST) -- never on first FIN/EOF,
    /// which would truncate the other direction.
    client_fin: bool,
    upstream_eof: bool,
    fin_seq: Option<u32>,
    fin_acked: bool,
    last_fin_sent: Option<tokio::time::Instant>,
    shared: Arc<FlowShared>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
    /// Established-connection quota slot, taken before dialling.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl TcpFlow {
    fn next_seq(&self) -> u32 {
        self.sent_base.wrapping_add(self.sent_unacked.len() as u32)
    }
    fn fully_closed(&self) -> bool {
        self.client_fin && self.upstream_eof && self.fin_acked && self.sent_unacked.is_empty()
    }
}

struct TunUdpSession {
    send_tx: mpsc::Sender<Vec<u8>>,
    last_active: tokio::time::Instant,
    generation: u64,
    recv_task: tokio::task::JoinHandle<()>,
    send_task: tokio::task::JoinHandle<()>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

struct TunTcpEngine {
    flows: HashMap<FlowKey, TcpFlow>,
}
impl TunTcpEngine {
    fn new() -> Self {
        Self {
            flows: HashMap::new(),
        }
    }
    /// Remove a flow: release its unacked budget, abort its
    /// upstream tasks (reader reservation guard releases any
    /// in-flight chunk), return the flow for FIN construction.
    fn remove_flow(&mut self, budget: &TunBudget, key: &FlowKey) -> Option<TcpFlow> {
        let flow = self.flows.remove(key)?;
        flow.shared.sub(flow.sent_unacked.len());
        budget.release(flow.sent_unacked.len());
        flow.reader_task.abort();
        flow.writer_task.abort();
        Some(flow)
    }
}

enum TunEvent {
    // generation guards every event: a replaced flow (same key,
    // new SYN) must never receive the old flow's data/close.
    TcpData(FlowKey, u64, Vec<u8>),
    TcpClose(FlowKey, u64),
    TcpWriterClosed(FlowKey, u64),
    TcpDialed {
        key: FlowKey,
        generation: u64,
        client_seq: u32,
        permit: tokio::sync::OwnedSemaphorePermit,
        result: std::result::Result<crate::core::BoxStream, String>,
    },
    UdpDialed {
        key: FlowKey,
        generation: u64,
        sess: Option<Arc<dyn UdpSession>>,
        permit: tokio::sync::OwnedSemaphorePermit,
    },
    UdpReply {
        key: Option<FlowKey>,
        generation: u64,
        client: SocketAddr,
        src: SocketAddr,
        data: Vec<u8>,
    },
    UdpClosed {
        key: FlowKey,
        generation: u64,
    },
}

/// Pending dials are bounded in time as well as count: a dial
/// that never answers must not pin the pending slot (its late
/// result is dropped by generation mismatch).
const TUN_DIAL_PENDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const TUN_UDP_PENDING_QUEUE: usize = 16;

/// tun 包处理主循环：in_rx 为 tun 读到的 IP 包，out_tx 为写回 tun 的 IP 包。
/// 抽出此函数以便内存单测（不依赖真实 tun 设备）。
///
/// The packet loop never blocks: route/dial runs in spawned
/// tasks (results return as generation-tagged events), UDP sends
/// go through per-session queues, and writes to the tun use
/// try_send (drop = TCP retransmit / UDP loss semantics). One
/// slow dial or a full output channel cannot stall every flow.
async fn tun_packet_loop(
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    router: Arc<crate::route::Router>,
    tag: String,
) {
    let (ev_tx, mut ev_rx) = mpsc::channel::<TunEvent>(256);
    let mut engine = TunTcpEngine::new();
    let mut udp_sessions: HashMap<FlowKey, TunUdpSession> = HashMap::new();
    let mut tcp_pending: HashMap<FlowKey, (u64, tokio::time::Instant)> = HashMap::new();
    let mut udp_pending: HashMap<FlowKey, (u64, tokio::time::Instant, Vec<Vec<u8>>)> =
        HashMap::new();
    let mut next_generation: u64 = 1;
    macro_rules! next_gen {
        () => {{
            let g = next_generation;
            next_generation = next_generation.wrapping_add(1);
            if next_generation == 0 {
                next_generation = 1;
            }
            g
        }};
    }
    let budget = TunBudget::new();
    let mut reap = tokio::time::interval(TUN_REAP_TICK);
    reap.tick().await; // consume immediate first tick
    let mut fin_retx = tokio::time::interval(TUN_FIN_RETX);
    fin_retx.tick().await;
    loop {
        tokio::select! {
            _ = fin_retx.tick() => {
                // Retransmit unACKed FINs (dropped by full out_tx /
                // tun loss): without this the client waits in
                // LAST_ACK/CLOSE_WAIT until the idle reap.
                let now = tokio::time::Instant::now();
                for (key, flow) in engine.flows.iter_mut() {
                    if let Some(seq) = flow.fin_seq {
                        if !flow.fin_acked
                            && flow
                                .last_fin_sent
                                .map(|t| now.duration_since(t) >= TUN_FIN_RETX)
                                .unwrap_or(true)
                        {
                            flow.last_fin_sent = Some(now);
                            let (client, server) = *key;
                            let fin = build_tcp(server, client, seq, flow.client_next,
                                TCP_FIN | TCP_ACK, &[]);
                            let _ = out_tx.try_send(fin);
                        }
                    }
                }
            }
            _ = reap.tick() => {
                let now = tokio::time::Instant::now();
                let stale: Vec<FlowKey> = engine.flows.iter()
                    .filter(|(_, f)| now.duration_since(f.last_active) >= TUN_FLOW_IDLE)
                    .map(|(k, _)| *k)
                    .collect();
                for key in stale {
                    if let Some(flow) = engine.remove_flow(&budget, &key) {
                        let (client, server) = key;
                        let seq = flow.sent_base.wrapping_add(flow.sent_unacked.len() as u32);
                        let fin = build_tcp(server, client, seq, flow.client_next,
                            TCP_FIN | TCP_ACK, &[]);
                        let _ = out_tx.try_send(fin);
                    }
                }
                // UDP sessions idle past TUN_UDP_IDLE are reaped:
                // aborting the tasks drops the session/socket
                // instead of pinning it in the table forever.
                let stale_udp: Vec<FlowKey> = udp_sessions.iter()
                    .filter(|(_, s)| now.duration_since(s.last_active) >= TUN_UDP_IDLE)
                    .map(|(k, _)| *k)
                    .collect();
                for key in stale_udp {
                    if let Some(sess) = udp_sessions.remove(&key) {
                        sess.recv_task.abort();
                        sess.send_task.abort();
                    }
                }
                tcp_pending.retain(|_, (_, since)| {
                    now.duration_since(*since) < TUN_DIAL_PENDING_TIMEOUT
                });
                udp_pending.retain(|_, (_, since, _)| {
                    now.duration_since(*since) < TUN_DIAL_PENDING_TIMEOUT
                });
            }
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
                        if let Some(entry) = udp_sessions.get_mut(&key) {
                            // Per-session send queue: a stalled
                            // session drops datagrams instead of
                            // blocking the packet loop. Only an
                            // accepted datagram counts as activity.
                            if entry.send_tx.try_send(data).is_ok() {
                                entry.last_active = tokio::time::Instant::now();
                            }
                            continue;
                        }
                        if let Some((_, _, queued)) = udp_pending.get_mut(&key) {
                            let queued_bytes: usize =
                                queued.iter().map(|q| q.len()).sum();
                            if queued.len() < TUN_UDP_PENDING_QUEUE
                                && queued_bytes + data.len() <= 64 * 1024
                            {
                                queued.push(data);
                            }
                            continue;
                        }
                        if udp_sessions.len() + udp_pending.len() >= TUN_MAX_FLOWS {
                            continue;
                        }
                        let Some(udp_permit) = crate::relay::try_acquire_udp_session()
                        else {
                            continue;
                        };
                        let generation = next_gen!();
                        udp_pending.insert(
                            key,
                            (generation, tokio::time::Instant::now(), vec![data.clone()]),
                        );
                        let router = router.clone();
                        let tag = tag.clone();
                        let ev_tx = ev_tx.clone();
                        tokio::spawn(async move {
                            let dest = Addr::Socket(server);
                            // Overall dial deadline: pending reap
                            // alone would let hung dial tasks pile
                            // up past the table bound.
                            let sess = tokio::time::timeout(
                                std::time::Duration::from_secs(30),
                                async {
                            let rctx = crate::route::RouteContext {
                                network: "udp".into(),
                                source: Some(client),
                                sniff_payload: Some(data.clone()),
                                dns_query_type: None,
                            };
                            match router.route_decision(&tag, &dest, &rctx).await {
                                Ok(crate::route::RouteDecision::HijackDns { .. }) => {
                                    let dns = router.dns_client();
                                    if let Ok(resp) = dns.exchange_ctx(&data, Some(&tag)).await {
                                        let _ = ev_tx
                                            .send(TunEvent::UdpReply {
                                                key: None,
                                                generation: 0,
                                                client,
                                                src: server,
                                                data: resp,
                                            })
                                            .await;
                                    }
                                    None
                                }
                                Ok(crate::route::RouteDecision::Outbound {
                                    outbound: ob,
                                    dest: final_dest,
                                }) => {
                                    if ob.kind() == "dns" {
                                        let dns = router.dns_client();
                                        if let Ok(resp) = dns.exchange_ctx(&data, Some(&tag)).await {
                                            let _ = ev_tx
                                                .send(TunEvent::UdpReply {
                                                    key: None,
                                                    generation: 0,
                                                    client,
                                                    src: server,
                                                    data: resp,
                                                })
                                                .await;
                                        }
                                        None
                                    } else {
                                        match ob.dial_udp(&final_dest).await {
                                            Ok(sess) => {
                                                Some(Arc::from(sess) as Arc<dyn UdpSession>)
                                            }
                                            Err(e) => {
                                                tracing::warn!("tun udp dial: {e}");
                                                None
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!("tun udp route: {e}");
                                    None
                                }
                            }
                                },
                            )
                            .await
                            .unwrap_or(None);
                            let _ = ev_tx
                                .send(TunEvent::UdpDialed {
                                    key,
                                    generation,
                                    sess,
                                    permit: udp_permit,
                                })
                                .await;
                        });
                    }
                    6 => { // TCP
                        let Some(seg) = parse_tcp(&ip.payload) else { continue };
                        let client = SocketAddr::new(ip.src, seg.src_port);
                        let server = SocketAddr::new(ip.dst, seg.dst_port);
                        let key = (client, server);
                        if seg.flags & TCP_RST != 0 {
                            engine.remove_flow(&budget, &key);
                            tcp_pending.remove(&key);
                            continue;
                        }
                        if seg.flags & TCP_SYN != 0 && seg.flags & TCP_ACK == 0 {
                            if tcp_pending.contains_key(&key) {
                                continue; // SYN retransmit while dialling
                            }
                            // SYN retransmit of a live flow (SYNACK
                            // lost): resend SYNACK, never replace
                            // the flow / re-dial.
                            if let Some(flow) = engine.flows.get(&key) {
                                if seg.seq == flow.client_isn {
                                    let synack = build_tcp(server, client, flow.isn,
                                        flow.client_isn.wrapping_add(1),
                                        TCP_SYN | TCP_ACK, &[]);
                                    let _ = out_tx.try_send(synack);
                                    continue;
                                }
                            }
                            if !engine.flows.contains_key(&key)
                                && engine.flows.len() + tcp_pending.len() >= TUN_MAX_FLOWS
                            {
                                let rst = build_tcp(server, client, 0,
                                    seg.seq.wrapping_add(1), TCP_RST | TCP_ACK, &[]);
                                let _ = out_tx.try_send(rst);
                                continue;
                            }
                            // Replacing a stale flow: remove it
                            // *before* taking the established permit
                            // so its own slot does not cause a
                            // spurious RST.
                            engine.remove_flow(&budget, &key);
                            let Some(permit) = crate::relay::try_acquire_established() else {
                                let rst = build_tcp(server, client, 0,
                                    seg.seq.wrapping_add(1), TCP_RST | TCP_ACK, &[]);
                                let _ = out_tx.try_send(rst);
                                continue;
                            };
                            let generation = next_gen!();
                            tcp_pending
                                .insert(key, (generation, tokio::time::Instant::now()));
                            let router = router.clone();
                            let tag = tag.clone();
                            let ev_tx = ev_tx.clone();
                            let client_seq = seg.seq;
                            tokio::spawn(async move {
                                let dest = Addr::Socket(server);
                                let result = tokio::time::timeout(
                                    std::time::Duration::from_secs(70),
                                    async {
                                        match router.route(&tag, &dest).await {
                                            Ok(ob) => ob
                                                .dial_tcp(&dest)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Err(e) => Err(e.to_string()),
                                        }
                                    },
                                )
                                .await
                                .unwrap_or_else(|_| Err("tun tcp dial timeout".to_string()));
                                let _ = ev_tx
                                    .send(TunEvent::TcpDialed {
                                        key,
                                        generation,
                                        client_seq,
                                        permit,
                                        result,
                                    })
                                    .await;
                            });
                            continue;
                        }
                        let Some(flow) = engine.flows.get_mut(&key) else { continue };
                        // Activity counts only real progress (ACK
                        // advance / accepted upload / FIN): duplicate
                        // ACK or retransmit drip must not keep a dead
                        // flow alive forever.
                        if seg.flags & TCP_ACK != 0 {
                            let acked = seg.ack.wrapping_sub(flow.sent_base);
                            let window = flow.sent_unacked.len();
                            if acked > 0 && (acked as usize) <= window {
                                flow.sent_unacked.drain(..acked as usize);
                                flow.sent_base = seg.ack;
                                flow.shared.sub(acked as usize);
                                budget.release(acked as usize);
                                flow.last_active = tokio::time::Instant::now();
                                if flow.sent_unacked.is_empty()
                                    && flow.sent_unacked.capacity() > 64 * 1024
                                {
                                    flow.sent_unacked.shrink_to_fit();
                                }
                            } else if flow.fin_seq.is_some()
                                && acked as usize == window + 1
                            {
                                // ACK of our FIN (data + FIN seq).
                                flow.sent_unacked.clear();
                                flow.sent_base = seg.ack;
                                flow.shared.sub(window);
                                budget.release(window);
                                flow.fin_acked = true;
                                flow.last_active = tokio::time::Instant::now();
                            } else if acked == 0
                                && !flow.sent_unacked.is_empty()
                                && seg.data.is_empty()
                                && seg.flags & TCP_FIN == 0
                            {
                                // Duplicate ACK: our download packet
                                // was likely dropped (out_tx full /
                                // tun loss). Rate-limited retransmit
                                // of the first unacked segment --
                                // without it the hole is permanent.
                                let now = tokio::time::Instant::now();
                                let due = flow
                                    .last_retransmit
                                    .map(|t| {
                                        now.duration_since(t)
                                            >= std::time::Duration::from_millis(200)
                                    })
                                    .unwrap_or(true);
                                if due {
                                    flow.last_retransmit = Some(now);
                                    let chunk: Vec<u8> = flow
                                        .sent_unacked
                                        .iter()
                                        .take(1400)
                                        .copied()
                                        .collect();
                                    let pkt = build_tcp(
                                        server,
                                        client,
                                        flow.sent_base,
                                        flow.client_next,
                                        TCP_PSH | TCP_ACK,
                                        &chunk,
                                    );
                                    let _ = out_tx.try_send(pkt);
                                }
                            }
                        }
                        if !seg.data.is_empty() && !flow.client_fin {
                            if seg.seq == flow.client_next {
                                let accepted = flow
                                    .upstream_tx
                                    .as_ref()
                                    .map(|tx| tx.try_send(seg.data.clone()).is_ok())
                                    .unwrap_or(false);
                                if accepted {
                                    flow.client_next = flow
                                        .client_next
                                        .wrapping_add(seg.data.len() as u32);
                                    flow.last_active = tokio::time::Instant::now();
                                }
                            }
                            let ack_pkt = build_tcp(server, client,
                                flow.next_seq(), flow.client_next, TCP_ACK, &[]);
                            let _ = out_tx.try_send(ack_pkt);
                        }
                        if seg.flags & TCP_FIN != 0 && flow.client_fin {
                            // Retransmitted client FIN (our ACK was
                            // lost): re-ACK, or the client sits in
                            // LAST_ACK retransmitting forever when no
                            // download data carries the ACK.
                            let fin_seq = seg.seq.wrapping_add(seg.data.len() as u32);
                            if fin_seq.wrapping_add(1) == flow.client_next {
                                let ack_pkt = build_tcp(server, client,
                                    flow.next_seq(), flow.client_next, TCP_ACK, &[]);
                                let _ = out_tx.try_send(ack_pkt);
                            }
                        }
                        if seg.flags & TCP_FIN != 0 && !flow.client_fin {
                            let fin_seq = seg.seq.wrapping_add(seg.data.len() as u32);
                            if fin_seq == flow.client_next {
                                flow.client_next = flow.client_next.wrapping_add(1);
                                flow.client_fin = true;
                                flow.last_active = tokio::time::Instant::now();
                                // Half-close: shut down upstream write
                                // (writer drains then shutdowns);
                                // download continues until upstream
                                // EOF + FIN ACK.
                                drop(flow.upstream_tx.take());
                                let ack_pkt = build_tcp(server, client,
                                    flow.next_seq(), flow.client_next, TCP_ACK, &[]);
                                let _ = out_tx.try_send(ack_pkt);
                            } else {
                                let ack_pkt = build_tcp(server, client,
                                    flow.next_seq(), flow.client_next, TCP_ACK, &[]);
                                let _ = out_tx.try_send(ack_pkt);
                            }
                        }
                        if flow.fully_closed() {
                            engine.remove_flow(&budget, &key);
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
                                let _ = out_tx.try_send(pkt);
                            }
                        }
                    }
                    _ => {}
                }
            }
            ev = ev_rx.recv() => {
                let Some(ev) = ev else { break };
                match ev {
                    TunEvent::TcpDialed { key, generation, client_seq, permit, result } => {
                        let (client, server) = key;
                        if tcp_pending.get(&key).map(|(g, _)| *g) != Some(generation) {
                            continue; // superseded / reaped: drop stream+permit
                        }
                        tcp_pending.remove(&key);
                        match result {
                            Ok(stream) => {
                                let isn: u32 = rand::random();
                                let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(8);
                                let (mut up_r, mut up_w) = tokio::io::split(stream);
                                let writer_task = {
                                    let ev_tx = ev_tx.clone();
                                    tokio::spawn(async move {
                                        while let Some(data) = up_rx.recv().await {
                                            if up_w.write_all(&data).await.is_err() {
                                                // Upload leg dead: tell the
                                                // packet loop instead of
                                                // ACKing data into a hole.
                                                let _ = ev_tx
                                                    .send(TunEvent::TcpWriterClosed(
                                                        key, generation,
                                                    ))
                                                    .await;
                                                break;
                                            }
                                        }
                                        let _ = up_w.shutdown().await;
                                    })
                                };
                                let shared = FlowShared::new();
                                let reader_task = {
                                    let ev_tx = ev_tx.clone();
                                    let budget = budget.clone();
                                    let shared = shared.clone();
                                    tokio::spawn(async move {
                                        let mut buf = vec![0u8; TUN_READ_CHUNK];
                                        loop {
                                            let mut reservation =
                                                tun_reserve_chunk(&budget, &shared).await;
                                            match up_r.read(&mut buf).await {
                                                Ok(0) | Err(_) => {
                                                    drop(reservation);
                                                    let _ = ev_tx
                                                        .send(TunEvent::TcpClose(key, generation))
                                                        .await;
                                                    break;
                                                }
                                                Ok(n) => {
                                                    if n < TUN_READ_CHUNK {
                                                        let excess = TUN_READ_CHUNK - n;
                                                        reservation.n = n;
                                                        shared.sub(excess);
                                                        budget.release(excess);
                                                    }
                                                    let data = buf[..n].to_vec();
                                                    if ev_tx
                                                        .send(TunEvent::TcpData(key, generation, data))
                                                        .await
                                                        .is_err()
                                                    {
                                                        drop(reservation);
                                                        break;
                                                    }
                                                    reservation.disarm();
                                                }
                                            }
                                        }
                                    })
                                };
                                engine.flows.insert(key, TcpFlow {
                                    generation,
                                    client_isn: client_seq,
                                    isn,
                                    client_next: client_seq.wrapping_add(1),
                                    sent_unacked: std::collections::VecDeque::new(),
                                    sent_base: isn.wrapping_add(1),
                                    upstream_tx: Some(up_tx),
                                    last_active: tokio::time::Instant::now(),
                                    last_retransmit: None,
                                    client_fin: false,
                                    upstream_eof: false,
                                    fin_seq: None,
                                    fin_acked: false,
                                    last_fin_sent: None,
                                    shared,
                                    reader_task,
                                    writer_task,
                                    _permit: permit,
                                });
                                let synack = build_tcp(server, client, isn,
                                    client_seq.wrapping_add(1), TCP_SYN | TCP_ACK, &[]);
                                let _ = out_tx.try_send(synack);
                            }
                            Err(e) => {
                                tracing::warn!("tun tcp dial {server}: {e}");
                                let rst = build_tcp(server, client, 0,
                                    client_seq.wrapping_add(1), TCP_RST | TCP_ACK, &[]);
                                let _ = out_tx.try_send(rst);
                            }
                        }
                    }
                    TunEvent::UdpDialed { key, generation, sess, permit } => {
                        let (client, server) = key;
                        // Generation check *before* remove: a late
                        // dial from a superseded pending entry must
                        // not delete the newer pending entry.
                        if udp_pending.get(&key).map(|(g, _, _)| *g) != Some(generation) {
                            continue;
                        }
                        let Some((_, _, queued)) = udp_pending.remove(&key) else {
                            continue;
                        };
                        let Some(sess) = sess else { continue };
                        let (send_tx, mut send_rx) = mpsc::channel::<Vec<u8>>(16);
                        let send_task = {
                            let sess = sess.clone();
                            let ev_tx = ev_tx.clone();
                            tokio::spawn(async move {
                                while let Some(data) = send_rx.recv().await {
                                    if sess.send(&Addr::Socket(server), &data).await.is_err() {
                                        let _ = ev_tx
                                            .send(TunEvent::UdpClosed { key, generation })
                                            .await;
                                        break;
                                    }
                                }
                            })
                        };
                        let recv_task = {
                            let ev_tx = ev_tx.clone();
                            let recv_sess = sess.clone();
                            tokio::spawn(async move {
                                loop {
                                    match recv_sess.recv().await {
                                        Ok((src, data)) => {
                                            let src_sa = match src {
                                                Addr::Socket(s) => s,
                                                Addr::Domain(_, p) => {
                                                    SocketAddr::new(server.ip(), p)
                                                }
                                            };
                                            if ev_tx
                                                .try_send(TunEvent::UdpReply {
                                                    key: Some(key),
                                                    generation,
                                                    client,
                                                    src: src_sa,
                                                    data,
                                                })
                                                .is_err()
                                            {
                                                continue; // drop datagram, not session
                                            }
                                        }
                                        Err(_) => {
                                            let _ = ev_tx
                                                .send(TunEvent::UdpClosed { key, generation })
                                                .await;
                                            break;
                                        }
                                    }
                                }
                            })
                        };
                        for data in queued {
                            let _ = send_tx.try_send(data);
                        }
                        udp_sessions.insert(key, TunUdpSession {
                            send_tx,
                            last_active: tokio::time::Instant::now(),
                            generation,
                            recv_task,
                            send_task,
                            _permit: permit,
                        });
                    }
                    TunEvent::TcpData(key, generation, data) => {
                        let (client, server) = key;
                        match engine.flows.get_mut(&key) {
                            Some(flow) if flow.generation == generation => {
                                flow.last_active = tokio::time::Instant::now();
                                flow.sent_unacked.reserve_exact(data.len());
                                for chunk in data.chunks(1400) {
                                    let seq = flow.next_seq();
                                    flow.sent_unacked.extend(chunk.iter().copied());
                                    let pkt = build_tcp(server, client, seq, flow.client_next,
                                        TCP_PSH | TCP_ACK, chunk);
                                    let _ = out_tx.try_send(pkt);
                                }
                            }
                            _ => {
                                // Stale generation / flow gone: release
                                // the chunk's reservation accounting,
                                // never inject into the new flow.
                                budget.release(data.len());
                            }
                        }
                    }
                    TunEvent::TcpClose(key, generation) => {
                        let (client, server) = key;
                        if let Some(flow) = engine.flows.get_mut(&key) {
                            if flow.generation == generation && !flow.upstream_eof {
                                // Upstream EOF: FIN after queued
                                // download data; upload may continue
                                // (half-close). Removal waits for
                                // client FIN + FIN ACK, or idle reap.
                                flow.upstream_eof = true;
                                flow.last_active = tokio::time::Instant::now();
                                let seq = flow.next_seq();
                                flow.fin_seq = Some(seq);
                                flow.last_fin_sent = Some(tokio::time::Instant::now());
                                let fin = build_tcp(server, client, seq, flow.client_next,
                                    TCP_FIN | TCP_ACK, &[]);
                                let _ = out_tx.try_send(fin);
                                if flow.fully_closed() {
                                    engine.remove_flow(&budget, &key);
                                }
                            }
                        }
                    }
                    TunEvent::TcpWriterClosed(key, generation) => {
                        let (client, server) = key;
                        let current = engine
                            .flows
                            .get(&key)
                            .map(|f| f.generation == generation && !f.client_fin)
                            .unwrap_or(false);
                        if current {
                            if let Some(flow) = engine.remove_flow(&budget, &key) {
                                let rst = build_tcp(server, client, flow.next_seq(),
                                    flow.client_next, TCP_RST | TCP_ACK, &[]);
                                let _ = out_tx.try_send(rst);
                            }
                        }
                    }
                    TunEvent::UdpReply { key, generation, client, src, data } => {
                        if let Some(key) = key {
                            if let Some(entry) = udp_sessions.get_mut(&key) {
                                if entry.generation == generation {
                                    entry.last_active = tokio::time::Instant::now();
                                } else {
                                    continue; // stale session reply
                                }
                            } else {
                                continue;
                            }
                        }
                        let pkt = build_udp(src, client, &data);
                        let _ = out_tx.try_send(pkt);
                    }
                    TunEvent::UdpClosed { key, generation } => {
                        if udp_sessions
                            .get(&key)
                            .map(|s| s.generation == generation)
                            .unwrap_or(false)
                        {
                            if let Some(sess) = udp_sessions.remove(&key) {
                                sess.recv_task.abort();
                                sess.send_task.abort();
                            }
                        }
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
    // SAFETY: fd was opened O_NONBLOCK by create_tun and is owned
    // exclusively by `file` for the AsyncFd's lifetime.
    let async_fd = unsafe { tokio::io::unix::AsyncFd::register(file)? };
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
    let Some(permit) = crate::relay::try_acquire_established() else {
        return; // quota full: refuse-new before dialling
    };
    let upstream = match router.route(&tag, &dest_addr).await {
        Ok(ob) => ob.dial_tcp(&dest_addr).await,
        Err(e) => Err(e),
    };
    match upstream {
        Ok(mut up) => {
            let _ =
                crate::relay::relay_bidirectional_with_permit(&mut stream, &mut up, permit).await;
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
                        let Some(pending) = crate::relay::try_acquire_pending() else {
                            drop(stream);
                            continue;
                        };
                        let dest = original_dst(&stream).or_else(|| stream.local_addr().ok());
                        if let Some(dest) = dest {
                            tokio::spawn(crate::relay::with_pending(
                                pending,
                                handle_transparent_tcp(stream, dest, router.clone(), tag.clone()),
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

/// Consecutive tproxy send errors tolerated before the flow is
/// declared dead. A single transient error (ENOBUFS under burst,
/// a momentary route flap) drops one datagram -- UDP senders
/// retransmit -- instead of killing the flow and forcing a
/// redial; a persistently broken session still dies promptly.
#[cfg(target_os = "linux")]
const TPROXY_SEND_MAX_CONSEC_ERRORS: u32 = 8;

/// Drain one tproxy flow's ordered send queue. Returns `true`
/// when the flow is dead (a send stalled past `send_timeout`, or
/// `TPROXY_SEND_MAX_CONSEC_ERRORS` sends failed in a row) and the
/// caller should remove it so the next datagram redials;
/// `false` when the queue simply closed.
#[cfg(target_os = "linux")]
async fn tproxy_send_pump(
    sess: Arc<dyn UdpSession>,
    dest: SocketAddr,
    mut rx: mpsc::Receiver<(Vec<u8>, crate::relay::QueuedUdpBytes)>,
    send_timeout: std::time::Duration,
) -> bool {
    let mut consec_errors = 0u32;
    while let Some((data, _charge)) = rx.recv().await {
        match tokio::time::timeout(send_timeout, sess.send(&Addr::Socket(dest), &data)).await {
            Ok(Ok(())) => consec_errors = 0,
            Ok(Err(_)) => {
                consec_errors += 1;
                if consec_errors >= TPROXY_SEND_MAX_CONSEC_ERRORS {
                    return true;
                }
            }
            // Wedged send: the session itself is stuck, not a
            // transient error -- kill the flow now.
            Err(_) => return true,
        }
    }
    false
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
    struct TproxyUdpEntry {
        sess: Option<Arc<dyn UdpSession>>,
        activity: crate::relay::UdpActivity,
        /// Ordered send queue drained by one sender task per flow:
        /// a slow upstream send must not stall the receive loop,
        /// and per-packet spawned sends reordered datagrams
        /// (QUIC-over-tproxy suffers). Bounded count + bytes;
        /// excess drops (UDP senders retransmit). Datagrams
        /// arriving during dial queue in order behind the first.
        send_tx: mpsc::Sender<(Vec<u8>, crate::relay::QueuedUdpBytes)>,
        queued: Arc<std::sync::atomic::AtomicUsize>,
        _send_task: Option<crate::transport::AbortOnDrop>,
        _reply_task: Option<crate::transport::AbortOnDrop>,
        _permit: tokio::sync::OwnedSemaphorePermit,
    }
    fn tproxy_enqueue(e: &TproxyUdpEntry, data: Vec<u8>) {
        if let Some(charge) = crate::relay::try_charge_udp_queued(&e.queued, data.len()) {
            let _ = e.send_tx.try_send((data, charge));
        }
    }
    let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), TproxyUdpEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65536];
    loop {
        // Periodic wakeup for idle reap even with no traffic.
        match tokio::time::timeout(std::time::Duration::from_secs(30), sock.readable()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => break,
            Err(_) => {
                sessions.lock().await.retain(|_, e| !e.activity.expired());
                continue;
            }
        }
        let (n, src, orig_dst) = match recvmsg_origdst(sock.as_raw_fd(), &mut buf) {
            Some(x) => x,
            None => continue,
        };
        let Some(orig_dst) = orig_dst else { continue };
        let data = buf[..n].to_vec();
        let key = (src, orig_dst);
        // Placeholder first, dial outside the lock: one slow dial
        // must not block every other UDP flow (previously route,
        // dial and send all ran under the table lock, and the
        // table had no cap or idle reap at all).
        let (activity, send_rx) = {
            let mut map = sessions.lock().await;
            map.retain(|_, e| !e.activity.expired());
            if let Some(e) = map.get(&key) {
                e.activity.touch();
                tproxy_enqueue(e, data);
                continue;
            }
            if map.len() >= TUN_MAX_FLOWS {
                continue;
            }
            let Some(permit) = crate::relay::try_acquire_udp_session() else {
                continue;
            };
            let activity = crate::relay::UdpActivity::new();
            let (send_tx, send_rx) = mpsc::channel(crate::relay::UDP_SEND_QUEUE_CAP);
            let entry = TproxyUdpEntry {
                sess: None,
                activity: activity.clone(),
                send_tx,
                queued: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                _send_task: None,
                _reply_task: None,
                _permit: permit,
            };
            tproxy_enqueue(&entry, data);
            map.insert(key, entry);
            (activity, send_rx)
        };
        // Dial in a spawned task (first datagram already queued): a slow dest (route +
        // dial up to the timed wrapper bound) must not head-of-line
        // block every other tproxy UDP flow in the receive loop.
        // Bounded by the placeholder table cap.
        let sessions2 = sessions.clone();
        let router2 = router.clone();
        let tag2 = tag.clone();
        let sock2 = sock.clone();
        tokio::spawn(async move {
            let dest = Addr::Socket(orig_dst);
            let sess = match router2.route(&tag2, &dest).await {
                Ok(ob) => ob.dial_udp(&dest).await.ok(),
                Err(_) => None,
            };
            let Some(sess) = sess else {
                let mut map = sessions2.lock().await;
                if map
                    .get(&key)
                    .map(|e| e.activity.ptr_eq(&activity) && e.sess.is_none())
                    .unwrap_or(false)
                {
                    map.remove(&key);
                }
                return;
            };
            let sess: Arc<dyn UdpSession> = Arc::from(sess);
            // Sender pump: ordered queue drain. Transient send
            // errors drop single datagrams; only a 5s stall or
            // persistent errors remove the flow (next datagram
            // redials) instead of pinning it.
            let send_sess = sess.clone();
            let send_sessions = sessions2.clone();
            let send_activity = activity.clone();
            let send_task = crate::transport::AbortOnDrop(tokio::spawn(async move {
                let dead = tproxy_send_pump(
                    send_sess,
                    orig_dst,
                    send_rx,
                    std::time::Duration::from_secs(5),
                )
                .await;
                if dead {
                    // Remove by activity identity, not sess: the
                    // pump can die before the dial task installs
                    // `sess` (placeholder still `None`), and a
                    // sess-ptr check would miss, leaving a flow
                    // whose send queue is gone but whose activity
                    // keeps being touched -- a permanent black
                    // hole. Activity is unique per entry, so a
                    // replaced entry is never removed.
                    let mut map = send_sessions.lock().await;
                    if map
                        .get(&key)
                        .map(|e| e.activity.ptr_eq(&send_activity))
                        .unwrap_or(false)
                    {
                        map.remove(&key);
                    }
                }
            }));
            {
                let mut map = sessions2.lock().await;
                match map.get_mut(&key) {
                    // Pump already finished (died and its removal
                    // is queued behind this lock): remove the
                    // placeholder instead of installing a dead
                    // send queue.
                    Some(e)
                        if e.activity.ptr_eq(&activity)
                            && e.sess.is_none()
                            && send_task.0.is_finished() =>
                    {
                        map.remove(&key);
                    }
                    Some(e) if e.activity.ptr_eq(&activity) && e.sess.is_none() => {
                        let reply_sess = sess.clone();
                        let reply_activity = activity.clone();
                        let reply_sessions = sessions2.clone();
                        let task = tokio::spawn(async move {
                            loop {
                                match reply_sess.recv().await {
                                    Ok((from, data)) => {
                                        reply_activity.touch();
                                        let from_sa = match from {
                                            Addr::Socket(s) => s,
                                            Addr::Domain(_, p) => SocketAddr::new(orig_dst.ip(), p),
                                        };
                                        sendmsg_from(sock2.as_raw_fd(), from_sa, src, &data);
                                    }
                                    Err(_) => break,
                                }
                            }
                            let mut map = reply_sessions.lock().await;
                            if map
                                .get(&key)
                                .and_then(|e| e.sess.as_ref())
                                .map(|s| Arc::ptr_eq(s, &reply_sess))
                                .unwrap_or(false)
                            {
                                map.remove(&key);
                            }
                        });
                        e.sess = Some(sess.clone());
                        e._reply_task = Some(crate::transport::AbortOnDrop(task));
                        e._send_task = Some(send_task);
                    }
                    _ => return, // reaped while dialling (send_task aborts on drop)
                }
            }
        });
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
fn sendmsg_from(_fd: std::os::unix::io::RawFd, from: SocketAddr, to: SocketAddr, data: &[u8]) {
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

    #[test]
    fn parse_malformed_ip_tcp_no_panic() {
        // IPv4 ihl=60 but total length 20: buf[60..20] would panic.
        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x4f;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert!(parse_ip(&pkt).is_none());
        // ihl below minimum header size.
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x44;
        assert!(parse_ip(&pkt).is_none());
        // total beyond buffer (truncated).
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&100u16.to_be_bytes());
        assert!(parse_ip(&pkt).is_none());
        // IPv6 payload length beyond buffer.
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&100u16.to_be_bytes());
        assert!(parse_ip(&pkt).is_none());
        // TCP data offset below minimum.
        let mut seg = vec![0u8; 20];
        seg[12] = 0x40;
        assert!(parse_tcp(&seg).is_none());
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
    struct CountingUdpOutbound {
        dials: Arc<std::sync::atomic::AtomicUsize>,
    }
    struct CountingUdpSession {
        tx: mpsc::Sender<(Addr, Vec<u8>)>,
        rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
    }
    #[async_trait]
    impl UdpSession for CountingUdpSession {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            self.tx
                .send((dest.clone(), data.to_vec()))
                .await
                .map_err(|_| anyhow!("echo closed"))
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow!("echo closed"))
        }
    }
    #[async_trait]
    impl Outbound for CountingUdpOutbound {
        fn tag(&self) -> &str {
            "counting"
        }
        fn kind(&self) -> &str {
            "direct"
        }
        async fn dial_tcp(&self, _dest: &Addr) -> Result<BoxStream> {
            Err(anyhow!("counting outbound: tcp unsupported"))
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            self.dials
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let (tx, rx) = mpsc::channel(16);
            Ok(Box::new(CountingUdpSession {
                tx,
                rx: Mutex::new(rx),
            }))
        }
    }

    #[tokio::test]
    async fn tun_udp_session_idle_reaped_and_redialed() {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut outbounds: HashMap<String, OutboundRef> = HashMap::new();
        outbounds.insert(
            "counting".into(),
            Arc::new(CountingUdpOutbound {
                dials: dials.clone(),
            }),
        );
        let reg = Registry {
            outbounds,
            order: vec!["counting".into()],
        };
        let router = Arc::new(crate::route::Router::new(&serde_json::json!({}), reg).unwrap());
        let (in_tx, in_rx) = mpsc::channel(64);
        let (out_tx, mut out_rx) = mpsc::channel(64);
        tokio::spawn(tun_packet_loop(in_rx, out_tx, router, "tun-in".into()));
        let client: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
        for round in 0..3 {
            in_tx
                .send(build_udp(client, server, b"ping"))
                .await
                .unwrap();
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ip = parse_ip(&pkt).unwrap();
            assert_eq!(&ip.payload[8..], b"ping", "round {round}");
            if round == 0 {
                // Immediate second packet reuses the session.
                assert_eq!(dials.load(std::sync::atomic::Ordering::Relaxed), 1);
            }
            if round == 1 {
                assert_eq!(
                    dials.load(std::sync::atomic::Ordering::Relaxed),
                    1,
                    "active UDP session was reaped early"
                );
                // Idle past TUN_UDP_IDLE (400ms test) + reap tick.
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            }
        }
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "idle UDP session was not reaped/re-dialed"
        );
    }

    #[tokio::test]
    async fn tun_tcp_unacked_backpressure_not_fin_and_resumes_on_ack() {
        // Upstream floods 256KiB; client ACKs nothing at first.
        // Test caps: per-flow unacked 64KiB, global 128KiB.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(&vec![b'd'; 256 * 1024]).await;
                let _ = s.flush().await;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
        });
        let (in_tx, in_rx) = mpsc::channel(256);
        let (out_tx, mut out_rx) = mpsc::channel(1024);
        tokio::spawn(tun_packet_loop(
            in_rx,
            out_tx,
            test_router(),
            "tun-in".into(),
        ));
        let client: SocketAddr = "10.0.0.2:23456".parse().unwrap();
        in_tx
            .send(build_tcp(client, server_addr, 100, 0, TCP_SYN, b""))
            .await
            .unwrap();
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let synack = parse_tcp(&parse_ip(&pkt).unwrap().payload).unwrap();
        assert_eq!(synack.flags, TCP_SYN | TCP_ACK);
        let base = synack.seq.wrapping_add(1);
        in_tx
            .send(build_tcp(client, server_addr, 101, base, TCP_ACK, b""))
            .await
            .unwrap();
        let mut received: usize = 0;
        let mut first_round = true;
        for _round in 0..12 {
            // Collect until 600ms of silence (backpressure point).
            loop {
                match tokio::time::timeout(std::time::Duration::from_millis(600), out_rx.recv())
                    .await
                {
                    Ok(Some(pkt)) => {
                        let ip = parse_ip(&pkt).unwrap();
                        let seg = parse_tcp(&ip.payload).unwrap();
                        assert_eq!(
                            seg.flags & TCP_FIN,
                            0,
                            "flow FINed for unacked over-cap instead of backpressure"
                        );
                        if !seg.data.is_empty() {
                            assert_eq!(
                                seg.seq,
                                base.wrapping_add(received as u32),
                                "download stream has a hole"
                            );
                            received += seg.data.len();
                        }
                    }
                    _ => break,
                }
            }
            if first_round {
                assert!(
                    received <= TUN_MAX_UNACKED_BYTES,
                    "unacked {received} exceeded per-flow cap {TUN_MAX_UNACKED_BYTES}"
                );
                assert!(received > 0, "no download data at all");
                first_round = false;
            }
            if received >= 256 * 1024 {
                break;
            }
            // ACK everything received: budget frees, reader resumes.
            in_tx
                .send(build_tcp(
                    client,
                    server_addr,
                    101,
                    base.wrapping_add(received as u32),
                    TCP_ACK,
                    b"",
                ))
                .await
                .unwrap();
        }
        assert_eq!(received, 256 * 1024, "download did not resume/complete");
    }
    #[test]
    fn tun_global_unacked_budget_cap_and_release() {
        let budget = TunBudget::new();
        assert!(budget.try_reserve(TUN_GLOBAL_UNACKED_BYTES));
        assert!(!budget.try_reserve(1), "global unacked budget exceeded");
        budget.release(TUN_GLOBAL_UNACKED_BYTES);
        assert!(budget.try_reserve(TUN_READ_CHUNK));
        budget.release(TUN_READ_CHUNK);
        assert_eq!(budget.used.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn tun_fin_reack_and_fin_retransmit() {
        // Flow A (echo upstream stays open): client FIN retransmit
        // must be re-ACKed or the client sits in LAST_ACK.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        // Flow B (upstream closes immediately): our FIN, unACKed,
        // must be retransmitted instead of hanging to idle reap.
        let close_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let close_addr = close_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = close_listener.accept().await {
                drop(s);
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
        let client: SocketAddr = "10.0.0.2:23456".parse().unwrap();
        async fn recv_seg(out_rx: &mut mpsc::Receiver<Vec<u8>>) -> TcpSegment {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
                .await
                .expect("timed out waiting for tun packet")
                .unwrap();
            parse_tcp(&parse_ip(&pkt).unwrap().payload).unwrap()
        }
        // --- Flow A ---
        in_tx
            .send(build_tcp(client, echo_addr, 100, 0, TCP_SYN, b""))
            .await
            .unwrap();
        let synack = recv_seg(&mut out_rx).await;
        assert_eq!(synack.flags, TCP_SYN | TCP_ACK);
        for attempt in 0..2 {
            in_tx
                .send(build_tcp(
                    client,
                    echo_addr,
                    101,
                    synack.seq.wrapping_add(1),
                    TCP_FIN | TCP_ACK,
                    b"",
                ))
                .await
                .unwrap();
            let ack = recv_seg(&mut out_rx).await;
            assert_eq!(ack.ack, 102, "client FIN attempt {attempt} not ACKed");
        }
        // --- Flow B ---
        let client_b: SocketAddr = "10.0.0.2:23457".parse().unwrap();
        in_tx
            .send(build_tcp(client_b, close_addr, 100, 0, TCP_SYN, b""))
            .await
            .unwrap();
        let mut fin_count = 0;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while fin_count < 2 {
            let pkt = tokio::time::timeout_at(deadline, out_rx.recv())
                .await
                .expect("no FIN retransmit")
                .unwrap();
            let seg = parse_tcp(&parse_ip(&pkt).unwrap().payload).unwrap();
            if seg.flags & TCP_FIN != 0 {
                fin_count += 1;
            }
        }
    }

    #[cfg(target_os = "linux")]
    struct FlakyUdp {
        /// Fail this many sends first (usize::MAX = always).
        fail_first: std::sync::atomic::AtomicUsize,
        stall: bool,
        attempted: std::sync::Mutex<Vec<Vec<u8>>>,
    }
    #[cfg(target_os = "linux")]
    #[async_trait]
    impl UdpSession for FlakyUdp {
        async fn send(&self, _dest: &Addr, data: &[u8]) -> Result<()> {
            self.attempted.lock().unwrap().push(data.to_vec());
            if self.stall {
                std::future::pending::<()>().await;
            }
            if self
                .fail_first
                .try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| n.checked_sub(1),
                )
                .is_ok()
            {
                anyhow::bail!("transient send error (ENOBUFS)");
            }
            Ok(())
        }
        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            std::future::pending().await
        }
    }

    #[cfg(target_os = "linux")]
    fn pump_queue(payloads: &[&[u8]]) -> mpsc::Receiver<(Vec<u8>, crate::relay::QueuedUdpBytes)> {
        let (tx, rx) = mpsc::channel(64);
        let queued = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for p in payloads {
            let charge = crate::relay::try_charge_udp_queued(&queued, p.len()).unwrap();
            tx.try_send((p.to_vec(), charge)).unwrap();
        }
        rx
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tproxy_pump_tolerates_transient_errors_kills_on_persistent_or_stall() {
        let dest: SocketAddr = "127.0.0.1:53".parse().unwrap();
        // Two transient errors then success: flow survives, every
        // datagram attempted in order, queue close ends the pump.
        let sess = Arc::new(FlakyUdp {
            fail_first: std::sync::atomic::AtomicUsize::new(2),
            stall: false,
            attempted: std::sync::Mutex::new(Vec::new()),
        });
        let dead = tproxy_send_pump(
            sess.clone(),
            dest,
            pump_queue(&[b"a", b"b", b"c", b"d"]),
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(!dead, "transient errors killed the flow");
        assert_eq!(
            *sess.attempted.lock().unwrap(),
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
        );
        // Persistent errors: dead after exactly the threshold,
        // later datagrams not attempted.
        let sess = Arc::new(FlakyUdp {
            fail_first: std::sync::atomic::AtomicUsize::new(usize::MAX),
            stall: false,
            attempted: std::sync::Mutex::new(Vec::new()),
        });
        let payloads: Vec<&[u8]> = vec![b"x"; 20];
        let dead = tproxy_send_pump(
            sess.clone(),
            dest,
            pump_queue(&payloads),
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(dead, "persistent errors did not kill the flow");
        assert_eq!(
            sess.attempted.lock().unwrap().len(),
            TPROXY_SEND_MAX_CONSEC_ERRORS as usize
        );
        // A wedged send still kills immediately at the timeout.
        let sess = Arc::new(FlakyUdp {
            fail_first: std::sync::atomic::AtomicUsize::new(0),
            stall: true,
            attempted: std::sync::Mutex::new(Vec::new()),
        });
        let dead = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tproxy_send_pump(
                sess,
                dest,
                pump_queue(&[b"a"]),
                std::time::Duration::from_millis(50),
            ),
        )
        .await
        .expect("stalled pump not killed at timeout");
        assert!(dead);
    }
}

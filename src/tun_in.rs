//! tun / tproxy / redirect 入站（Linux），按公开规范原生实现。
//!
//! 入站转发经 crate::route::Router::route(inbound_tag, dest)（TUN UDP 路径经
//! route_decision 支持 hijack-dns 与 dns outbound，直接走 DnsClient::exchange 回包）。
//! 完成度说明：
//! - tun：/dev/net/tun ioctl 建设备（Linux only；Windows/macOS/Android
//!   平台差异如实报错，不假装支持）。auto_route 用主路由表 split-default
//!   / route_address / route_exclude_address 真接线；strict_route 与
//!   iproute2 策略路由（table/rule/fwmark）未实现，配置即明确报错；
//!   地址/MTU/路由命令失败即报错
//!   （不再只 warn）。udp_timeout、endpoint_independent_nat、dns_mode/
//!   dns_address hijack 真接线；stack=gvisor/mixed、auto_redirect、
//!   platform、include/exclude uid/interface、route_*_set、netns、
//!   multi_queue、loopback_address、exclude_mptcp 等未实现项配置即
//!   明确报错，绝不吞参。gso 为上游已弃用字段：false 接受、true 报错。
//!   UDP 按流转发；TCP 为最小用户态代理状态机（SYN/SYN-ACK/数据/FIN/RST，窗口固定，
//!   无拥塞控制，丢包重传仅靠对端重传触发重发未确认数据——尽力而为）；ICMP echo 直接合成回复。
//!   IPv6 扩展头（hop-by-hop/routing/dest-opts）跳过解析，分片包丢弃。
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
            // Walk IPv6 extension headers: hop-by-hop(0), routing(43),
            // destination-options(60) are (next, len8) TLVs; fragment(44)
            // is dropped (no reassembly); AH(51) length is in 4B units-2.
            let mut proto = buf[6];
            let mut off = 40usize;
            loop {
                match proto {
                    0 | 43 | 60 => {
                        if off + 2 > end {
                            return None;
                        }
                        let next = buf[off];
                        let hdr_len = (buf[off + 1] as usize + 1) * 8;
                        if off + hdr_len > end {
                            return None;
                        }
                        proto = next;
                        off += hdr_len;
                    }
                    51 => {
                        if off + 2 > end {
                            return None;
                        }
                        let next = buf[off];
                        let hdr_len = (buf[off + 1] as usize + 2) * 4;
                        if off + hdr_len > end {
                            return None;
                        }
                        proto = next;
                        off += hdr_len;
                    }
                    44 => return None, // fragment: no reassembly
                    _ => break,
                }
            }
            Some(IpPacket {
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                proto,
                payload: buf[off..end].to_vec(),
            })
        }
        _ => None,
    }
}

pub(crate) fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&last) = rem.first() {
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
/// Fast-retransmit duplicate-ACK threshold (RFC 5681).
const TUN_DUP_ACK_THRESHOLD: u8 = 3;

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
    dup_ack_count: u8,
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
    budget: Arc<TunBudget>,
    budget_released: bool,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
    /// Established-connection quota slot, taken before dialling.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for TcpFlow {
    fn drop(&mut self) {
        if !self.budget_released {
            self.budget_released = true;
            let n = self.sent_unacked.len();
            if n > 0 {
                self.shared.sub(n);
                self.budget.release(n);
            }
        }
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl TcpFlow {
    fn next_seq(&self) -> u32 {
        self.sent_base.wrapping_add(self.sent_unacked.len() as u32)
    }
    fn fully_closed(&self) -> bool {
        self.client_fin && self.upstream_eof && self.fin_acked && self.sent_unacked.is_empty()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TunOptions {
    pub udp_timeout: std::time::Duration,
    pub endpoint_independent_nat: bool,
    pub dns_hijack_addrs: Vec<IpAddr>,
    /// Optional link MTU (bytes). When set, downstream TCP payload segments are
    /// bounded so IP header (20B v4 / 40B v6) + 20B TCP header + payload <= mtu.
    /// `None` preserves the legacy 1400B TCP segment payload size.
    pub mtu: Option<u16>,
}
impl Default for TunOptions {
    fn default() -> Self {
        Self {
            udp_timeout: TUN_UDP_IDLE,
            endpoint_independent_nat: false,
            dns_hijack_addrs: Vec::new(),
            mtu: None,
        }
    }
}

fn tun_tcp_mss(is_ipv6: bool, mtu: Option<u16>) -> usize {
    match mtu {
        Some(m) => {
            let hdr_overhead = if is_ipv6 { 60 } else { 40 };
            (m as usize).saturating_sub(hdr_overhead).clamp(256, 1400)
        }
        None => 1400,
    }
}

struct TunUdpSession {
    send_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    last_active: tokio::time::Instant,
    generation: u64,
    recv_task: tokio::task::JoinHandle<()>,
    send_task: tokio::task::JoinHandle<()>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for TunUdpSession {
    fn drop(&mut self) {
        self.recv_task.abort();
        self.send_task.abort();
    }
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
        let mut flow = self.flows.remove(key)?;
        if !flow.budget_released {
            flow.budget_released = true;
            flow.shared.sub(flow.sent_unacked.len());
            budget.release(flow.sent_unacked.len());
        }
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
#[cfg(test)]
pub(crate) async fn tun_packet_loop(
    in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    router: Arc<crate::route::Router>,
    tag: String,
) {
    tun_packet_loop_opts(in_rx, out_tx, router, tag, TunOptions::default()).await
}

pub(crate) async fn tun_packet_loop_opts(
    mut in_rx: mpsc::Receiver<Vec<u8>>,
    out_tx: mpsc::Sender<Vec<u8>>,
    router: Arc<crate::route::Router>,
    tag: String,
    opts: TunOptions,
) {
    let (ev_tx, mut ev_rx) = mpsc::channel::<TunEvent>(256);
    let mut engine = TunTcpEngine::new();
    let mut udp_sessions: HashMap<FlowKey, TunUdpSession> = HashMap::new();
    let mut tcp_pending: HashMap<FlowKey, (u64, tokio::time::Instant)> = HashMap::new();
    type PendingUdpEntry = (u64, tokio::time::Instant, Vec<(SocketAddr, Vec<u8>)>);
    let mut udp_pending: HashMap<FlowKey, PendingUdpEntry> = HashMap::new();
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
                    .filter(|(_, s)| now.duration_since(s.last_active) >= opts.udp_timeout)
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
                        // dns_address hijack: port-53 traffic to a
                        // configured DNS address goes to the DNS
                        // client directly (hijack-dns semantics).
                        if dst_port == 53 && opts.dns_hijack_addrs.contains(&ip.dst) {
                            let Some(_dns_permit) = crate::relay::try_acquire_udp_session()
                            else {
                                continue;
                            };
                            let dns = router.dns_client();
                            let out_tx2 = out_tx.clone();
                            tokio::spawn(async move {
                                let _dns_permit = _dns_permit;
                                if let Ok(resp) = dns.exchange(&data).await {
                                    let _ = out_tx2.try_send(build_udp(server, client, &resp));
                                }
                            });
                            continue;
                        }
                        // Endpoint-independent NAT: one upstream
                        // session per client endpoint, destinations
                        // vary per datagram. Otherwise per-flow.
                        let key = if opts.endpoint_independent_nat {
                            let unspec: SocketAddr = if client.is_ipv6() {
                                "[::]:0".parse().unwrap()
                            } else {
                                "0.0.0.0:0".parse().unwrap()
                            };
                            (client, unspec)
                        } else {
                            (client, server)
                        };
                        if let Some(entry) = udp_sessions.get_mut(&key) {
                            // Per-session send queue: a stalled
                            // session drops datagrams instead of
                            // blocking the packet loop. Only an
                            // accepted datagram counts as activity.
                            if entry.send_tx.try_send((server, data)).is_ok() {
                                entry.last_active = tokio::time::Instant::now();
                            }
                            continue;
                        }
                        if let Some((_, _, queued)) = udp_pending.get_mut(&key) {
                            let queued_bytes: usize =
                                queued.iter().map(|q| q.1.len()).sum();
                            if queued.len() < TUN_UDP_PENDING_QUEUE
                                && queued_bytes + data.len() <= 64 * 1024
                            {
                                queued.push((server, data));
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
                            (
                                generation,
                                tokio::time::Instant::now(),
                                vec![(server, data.clone())],
                            ),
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
                                process_name: None,
                                process_path: None,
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
                                    dial_ctx,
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
                                        match ob.dial_udp_ctx(&final_dest, &dial_ctx).await {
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
                            let dns_hijack = server.port() == 53
                                && opts.dns_hijack_addrs.contains(&server.ip());
                            tokio::spawn(async move {
                                let dest = Addr::Socket(server);
                                if dns_hijack {
                                    // TCP DNS hijack: length-prefixed
                                    // queries answered by the DNS
                                    // client, never dialed to the
                                    // fake hijack address.
                                    let (near, mut far) = tokio::io::duplex(65536);
                                    let dns = router.dns_client();
                                    tokio::spawn(async move {
                                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                                        while let Ok(len) = far.read_u16().await {
                                            let mut q = vec![0u8; len as usize];
                                            if far.read_exact(&mut q).await.is_err() {
                                                break;
                                            }
                                            let Ok(resp) = dns.exchange(&q).await else {
                                                break;
                                            };
                                            if far.write_u16(resp.len() as u16).await.is_err()
                                                || far.write_all(&resp).await.is_err()
                                                || far.flush().await.is_err()
                                            {
                                                break;
                                            }
                                        }
                                    });
                                    let _ = ev_tx
                                        .send(TunEvent::TcpDialed {
                                            key,
                                            generation,
                                            client_seq,
                                            permit,
                                            result: Ok(Box::pin(near)
                                                as crate::core::BoxStream),
                                        })
                                        .await;
                                    return;
                                }
                                let result = tokio::time::timeout(
                                    std::time::Duration::from_secs(70),
                                    async {
                                        let rctx = crate::route::RouteContext {
                                            network: "tcp".into(),
                                            source: Some(client),
                                            ..Default::default()
                                        };
                                        match router.route_decision(&tag, &dest, &rctx).await {
                                            Ok(crate::route::RouteDecision::Outbound {
                                                outbound: ob,
                                                dest: final_dest,
                                                dial_ctx,
                                            }) => ob
                                                .dial_tcp_ctx(&final_dest, &dial_ctx)
                                                .await
                                                .map_err(|e| e.to_string()),
                                            Ok(crate::route::RouteDecision::HijackDns { dest }) => {
                                                Err(format!(
                                                    "route matched hijack-dns for {dest}; caller must use route_decision() and DNS hijack path"
                                                ))
                                            }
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
                                flow.dup_ack_count = 0;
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
                                flow.dup_ack_count = 0;
                                flow.shared.sub(window);
                                budget.release(window);
                                flow.fin_acked = true;
                                flow.last_active = tokio::time::Instant::now();
                            } else if acked == 0
                                && !flow.sent_unacked.is_empty()
                                && seg.data.is_empty()
                                && seg.flags & TCP_FIN == 0
                            {
                                // Fast retransmit on 3 consecutive duplicate
                                // ACKs (RFC 5681): a single non-advancing ACK
                                // (e.g. initial SYN-ACK ACK after
                                // server-speaks-first data, or reordering)
                                // must not trigger a spurious retransmit.
                                // Rate-limited to 200ms.
                                flow.dup_ack_count = flow.dup_ack_count.saturating_add(1);
                                if flow.dup_ack_count >= TUN_DUP_ACK_THRESHOLD {
                                    let now = tokio::time::Instant::now();
                                    let due = flow
                                        .last_retransmit
                                        .map(|t| {
                                            now.duration_since(t)
                                                >= std::time::Duration::from_millis(200)
                                        })
                                        .unwrap_or(true);
                                    if due {
                                        flow.dup_ack_count = 0;
                                        flow.last_retransmit = Some(now);
                                        let mss = tun_tcp_mss(client.is_ipv6(), opts.mtu);
                                        let chunk: Vec<u8> = flow
                                            .sent_unacked
                                            .iter()
                                            .take(mss)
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
                                    dup_ack_count: 0,
                                    client_fin: false,
                                    upstream_eof: false,
                                    fin_seq: None,
                                    fin_acked: false,
                                    last_fin_sent: None,
                                    shared,
                                    budget: budget.clone(),
                                    budget_released: false,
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
                        let (send_tx, mut send_rx) =
                            mpsc::channel::<(SocketAddr, Vec<u8>)>(16);
                        // Last real destination (EINAT key server is
                        // unspecified): domain-source replies use it.
                        let last_dest = Arc::new(std::sync::Mutex::new(
                            queued.first().map(|q| q.0).unwrap_or(server),
                        ));
                        let send_task = {
                            let sess = sess.clone();
                            let ev_tx = ev_tx.clone();
                            let last_dest = last_dest.clone();
                            tokio::spawn(async move {
                                while let Some((dest_sa, data)) = send_rx.recv().await {
                                    *last_dest.lock().unwrap() = dest_sa;
                                    if sess.send(&Addr::Socket(dest_sa), &data).await.is_err() {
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
                            let last_dest = last_dest.clone();
                            tokio::spawn(async move {
                                loop {
                                    match recv_sess.recv().await {
                                        Ok((src, data)) => {
                                            let src_sa = match src {
                                                Addr::Socket(s) => s,
                                                Addr::Domain(_, p) => SocketAddr::new(
                                                    last_dest.lock().unwrap().ip(),
                                                    p,
                                                ),
                                            };
                                            match ev_tx.try_send(TunEvent::UdpReply {
                                                key: Some(key),
                                                generation,
                                                client,
                                                src: src_sa,
                                                data,
                                            }) {
                                                Ok(()) => {}
                                                Err(mpsc::error::TrySendError::Full(_)) => {
                                                    continue; // drop datagram, not session
                                                }
                                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                                    break; // packet loop closed; release UdpSession
                                                }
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
                        for item in queued {
                            let _ = send_tx.try_send(item);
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
                                let mss = tun_tcp_mss(client.is_ipv6(), opts.mtu);
                                for chunk in data.chunks(mss) {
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

// ================= TUN config (upstream field alignment) =================

#[derive(Clone, Debug)]
pub(crate) struct TunConfig {
    pub name: String,
    pub mtu: u32,
    pub addresses: Vec<String>,
    pub auto_route: bool,
    pub route_address: Vec<String>,
    pub route_exclude_address: Vec<String>,
    pub opts: TunOptions,
}

fn tun_str_list(v: &Value, key: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    match v.get(key) {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => out.push(s.clone()),
        Some(Value::Array(a)) => {
            for item in a {
                out.push(
                    item.as_str()
                        .ok_or_else(|| {
                            anyhow!("tun {key} unsupported: entries must be strings (got non-string entry {item})")
                        })?
                        .to_string(),
                );
            }
        }
        Some(other) => return Err(anyhow!("tun {key} must be string or array, got {other}")),
    }
    Ok(out)
}

fn parse_duration_value(v: &Value, key: &str) -> Result<Option<std::time::Duration>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(|s| crate::core::duration_from_secs_f64(s).map(Some))
            .ok_or_else(|| anyhow!("tun {key}: bad duration"))?,
        Some(Value::String(s)) => crate::core::parse_go_duration(s)
            .map(Some)
            .map_err(|e| anyhow!("tun {key}: {e}")),
        Some(other) => Err(anyhow!("tun {key} must be duration, got {other}")),
    }
}

/// Known tun inbound keys: every field read below plus upstream
/// listen fields (type/tag/listen/listen_port/address-family bind
/// fields are read by generic inbound plumbing; listen/listen_port
/// are rejected for tun where inapplicable further down).
const TUN_KNOWN_FIELDS: &[&str] = &[
    "type",
    "tag",
    "listen",
    "listen_port",
    "interface_name",
    "mtu",
    "address",
    "inet4_address",
    "inet6_address",
    "auto_route",
    "strict_route",
    "route_address",
    "route_exclude_address",
    "inet4_route_address",
    "inet6_route_address",
    "inet4_route_exclude_address",
    "inet6_route_exclude_address",
    "dns_mode",
    "dns_address",
    "udp_timeout",
    "endpoint_independent_nat",
    "stack",
    // known-but-unsupported upstream fields (rejected below when set):
    "auto_redirect",
    "multi_queue",
    "exclude_mptcp",
    "gso",
    "auto_redirect_input_mark",
    "auto_redirect_output_mark",
    "auto_redirect_reset_mark",
    "auto_redirect_nfqueue",
    "auto_redirect_iproute2_fallback_rule_index",
    "udp_mapping",
    "udp_filtering",
    "udp_nat_max",
    "route_address_set",
    "route_exclude_address_set",
    "include_interface",
    "exclude_interface",
    "include_uid",
    "exclude_uid",
    "include_uid_range",
    "exclude_uid_range",
    "include_android_user",
    "include_android_package",
    "exclude_android_package",
    "include_package",
    "exclude_package",
    "loopback_address",
    "netns",
    "platform",
    "iproute2_table_index",
    "iproute2_rule_index",
];

pub(crate) fn parse_tun_config(v: &Value) -> Result<TunConfig> {
    parse_tun_config_inner(v, true)
}

fn parse_tun_config_inner(v: &Value, require_address: bool) -> Result<TunConfig> {
    let Some(obj) = v.as_object() else {
        return Err(anyhow!("tun inbound must be an object, got {v}"));
    };
    for key in obj.keys() {
        if !TUN_KNOWN_FIELDS.contains(&key.as_str()) {
            return Err(anyhow!(
                "tun unknown field '{key}' unsupported in this kernel"
            ));
        }
    }
    let _ = core::s_strict(v, "type", "tun")?;
    let _ = core::s_strict(v, "tag", "tun")?;
    // `listen`/`listen_port` are not upstream TUN inbound fields
    // (TunInboundOptions has no listen options): strict upstream
    // JSON decoding rejects them at any value, including the zero
    // value, so both validate and parse reject any non-null.
    // Contrast the upstream-but-unimplemented fields below, where
    // an explicit zero value is indistinguishable from absent in
    // Go and is accepted, matching upstream.
    let _ = core::s_strict(v, "listen", "tun")?;
    if v.get("listen").is_some_and(|x| !x.is_null()) {
        return Err(anyhow!("tun listen is not a tun field"));
    }
    // Non-string include/exclude uid entries (e.g. numbers) must
    // fail loud here with the param name, before tun_str_list's
    // generic handling could be bypassed.
    for key in [
        "include_uid",
        "exclude_uid",
        "include_uid_range",
        "exclude_uid_range",
    ] {
        if let Some(arr) = v.get(key).and_then(|x| x.as_array()) {
            if arr.iter().any(|x| !x.is_string()) {
                return Err(anyhow!(
                    "tun {key} unsupported in this kernel (non-string uid entries)"
                ));
            }
        }
    }
    // Fields that exist upstream but are not implemented here:
    // explicit error when set, never swallowed. Type is validated
    // first (b_strict/u_strict/s_strict): a wrong-typed value such
    // as "auto_redirect": "true" must loud-fail too, not fall
    // through to the boolean/number/string default.
    let unsupported_bool = ["auto_redirect", "multi_queue", "exclude_mptcp", "gso"];
    for key in unsupported_bool {
        if core::b_strict(v, key, "tun")? {
            return Err(anyhow!(
                "tun {key}=true unsupported in this kernel (Linux userspace stack)"
            ));
        }
    }
    // Upstream TUN fields not implemented here: an explicit zero
    // value (0 / "") is the Go zero value, indistinguishable from
    // absent upstream (which then applies its defaults), so it is
    // accepted; any non-default value loud-fails. Type is checked
    // first so a wrong-typed default-like value still errors.
    for key in [
        "auto_redirect_input_mark",
        "auto_redirect_output_mark",
        "auto_redirect_reset_mark",
        "auto_redirect_nfqueue",
        "auto_redirect_iproute2_fallback_rule_index",
    ] {
        if core::u_strict(v, key, "tun")?.unwrap_or(0) != 0 {
            return Err(anyhow!("tun {key} unsupported in this kernel"));
        }
    }
    for key in ["udp_mapping", "udp_filtering"] {
        if core::s_strict(v, key, "tun")?.is_some_and(|s| !s.is_empty()) {
            return Err(anyhow!("tun {key} unsupported in this kernel"));
        }
    }
    if core::u_strict(v, "udp_nat_max", "tun")?.unwrap_or(0) != 0 {
        return Err(anyhow!("tun udp_nat_max unsupported in this kernel"));
    }
    for key in [
        "route_address_set",
        "route_exclude_address_set",
        "include_interface",
        "exclude_interface",
        "include_uid",
        "exclude_uid",
        "include_uid_range",
        "exclude_uid_range",
        "include_android_user",
        "include_android_package",
        "exclude_android_package",
        "include_package",
        "exclude_package",
        "loopback_address",
    ] {
        if !tun_str_list(v, key)?.is_empty()
            || v.get(key)
                .is_some_and(|x| x.as_array().is_some_and(|a| !a.is_empty()))
        {
            return Err(anyhow!("tun {key} unsupported in this kernel"));
        }
    }
    if core::s_strict(v, "netns", "tun")?.is_some_and(|s| !s.is_empty()) {
        return Err(anyhow!("tun netns unsupported in this kernel"));
    }
    match v.get("platform") {
        None | Some(Value::Null) => {}
        Some(Value::Object(o)) if o.is_empty() => {}
        Some(Value::Object(_)) => {
            return Err(anyhow!(
                "tun platform options unsupported in this kernel (no platform http_proxy)"
            ));
        }
        Some(other) => {
            return Err(anyhow!("tun platform must be an object, got {other}"));
        }
    }

    if v.get("listen_port").is_some_and(|x| !x.is_null()) {
        return Err(anyhow!("tun listen_port is not a tun field"));
    }
    match core::s_strict(v, "stack", "tun")?.unwrap_or("") {
        "" | "system" => {}
        "gvisor" | "mixed" => {
            return Err(anyhow!(
                "tun stack gvisor/mixed unsupported in this kernel (custom userspace stack only)"
            ))
        }
        other => return Err(anyhow!("tun stack '{other}' invalid")),
    }
    // iproute2 policy routing is not wired (no fwmark exemption on
    // outbound sockets): explicit non-zero indices loud-fail, never
    // swallowed. 0 is the Go zero value (upstream substitutes its
    // default table/rule index), so it is accepted like absent.
    for key in ["iproute2_table_index", "iproute2_rule_index"] {
        if core::u_strict(v, key, "tun")?.unwrap_or(0) != 0 {
            return Err(anyhow!(
                "tun {key} unsupported in this kernel (policy routing not implemented)"
            ));
        }
    }
    let name = core::s_strict(v, "interface_name", "tun")?
        .filter(|s| !s.is_empty())
        .unwrap_or("tun0")
        .to_string();
    if name.len() > 15 || name.contains(|c: char| c.is_whitespace() || c == '/') {
        return Err(anyhow!("tun interface_name '{name}' invalid"));
    }
    let mtu = core::u_strict_range(v, "mtu", "tun", 576, 65535)?.unwrap_or(9000) as u32;
    let mut addresses = Vec::new();
    for key in ["address", "inet4_address", "inet6_address"] {
        addresses.extend(tun_str_list(v, key)?);
    }
    if require_address && addresses.is_empty() {
        return Err(anyhow!("tun address is required"));
    }
    for a in &addresses {
        if crate::vpn::parse_cidr(a).is_none() {
            return Err(anyhow!("tun address '{a}' invalid prefix"));
        }
    }
    let auto_route = core::b_strict(v, "auto_route", "tun")?;
    let strict_route = core::b_strict(v, "strict_route", "tun")?;
    let mut route_address = tun_str_list(v, "route_address")?;
    route_address.extend(tun_str_list(v, "inet4_route_address")?);
    route_address.extend(tun_str_list(v, "inet6_route_address")?);
    let mut route_exclude_address = tun_str_list(v, "route_exclude_address")?;
    route_exclude_address.extend(tun_str_list(v, "inet4_route_exclude_address")?);
    route_exclude_address.extend(tun_str_list(v, "inet6_route_exclude_address")?);
    for a in route_address.iter().chain(route_exclude_address.iter()) {
        if crate::vpn::parse_cidr(a).is_none() {
            return Err(anyhow!("tun route address '{a}' invalid prefix"));
        }
    }
    if !auto_route && (!route_address.is_empty() || !route_exclude_address.is_empty()) {
        return Err(anyhow!(
            "tun route_address/route_exclude_address require auto_route=true"
        ));
    }
    if strict_route {
        // Upstream strict_route installs policy routing + fwmark
        // exemption; only adding unreachable defaults would still
        // leak LAN/more-specific routes, so loud-fail instead of
        // approximating.
        return Err(anyhow!(
            "tun strict_route unsupported in this kernel (policy routing/fwmark not implemented)"
        ));
    }
    // DNS hijack wiring.
    let dns_mode = core::s_strict(v, "dns_mode", "tun")?.unwrap_or("");
    if !matches!(dns_mode, "" | "hijack" | "disabled" | "native") {
        return Err(anyhow!("tun dns_mode '{dns_mode}' invalid"));
    }
    if dns_mode == "native" {
        return Err(anyhow!(
            "tun dns_mode=native unsupported in this kernel (no systemd-resolved wiring); use hijack"
        ));
    }
    let dns_address = tun_str_list(v, "dns_address")?;
    let mut dns_hijack_addrs: Vec<IpAddr> = Vec::new();
    for a in &dns_address {
        dns_hijack_addrs.push(
            a.parse()
                .map_err(|_| anyhow!("tun dns_address '{a}' invalid IP"))?,
        );
    }
    let hijack_default = dns_mode == "hijack" || (dns_mode.is_empty() && auto_route);
    if dns_hijack_addrs.is_empty() && hijack_default {
        // Upstream: next address after the first v4 and first v6 entry.
        let mut seen4 = false;
        let mut seen6 = false;
        for a in &addresses {
            if let Some((ip, _)) = crate::vpn::parse_cidr(a) {
                match ip {
                    IpAddr::V4(v4) if !seen4 => {
                        seen4 = true;
                        dns_hijack_addrs
                            .push(IpAddr::V4(Ipv4Addr::from(u32::from(v4).wrapping_add(1))));
                    }
                    IpAddr::V6(v6) if !seen6 => {
                        seen6 = true;
                        dns_hijack_addrs
                            .push(IpAddr::V6(Ipv6Addr::from(u128::from(v6).wrapping_add(1))));
                    }
                    _ => {}
                }
            }
        }
    }
    if dns_mode == "disabled" && dns_address.is_empty() {
        dns_hijack_addrs.clear();
    }
    let udp_timeout =
        parse_duration_value(v, "udp_timeout")?.unwrap_or(std::time::Duration::from_secs(300));
    Ok(TunConfig {
        name,
        mtu,
        addresses,
        auto_route,
        route_address,
        route_exclude_address,
        opts: TunOptions {
            udp_timeout,
            endpoint_independent_nat: core::b_strict(v, "endpoint_independent_nat", "tun")?,
            dns_hijack_addrs,
            mtu: None,
        },
    })
}

pub fn validate_tun_inbound(v: &Value) -> Result<()> {
    parse_tun_config(v)?;
    Ok(())
}

/// Pure construction of the `ip` commands for a TUN config.
/// `default_gw`/`default_gw6`: (gateway, device) discovered before
/// TUN routes are installed, required for route_exclude_address.
pub(crate) fn tun_ip_commands(
    cfg: &TunConfig,
    default_gw: Option<&(String, String)>,
    default_gw6: Option<&(String, String)>,
) -> Result<Vec<Vec<String>>> {
    let mut cmds: Vec<Vec<String>> = Vec::new();
    let mut cmd = |parts: &[&str]| {
        cmds.push(parts.iter().map(|s| s.to_string()).collect());
    };
    cmd(&["link", "set", &cfg.name, "mtu", &cfg.mtu.to_string(), "up"]);
    for addr in &cfg.addresses {
        cmd(&["addr", "replace", addr, "dev", &cfg.name]);
    }
    if cfg.auto_route {
        let has_v6 = cfg
            .addresses
            .iter()
            .any(|a| crate::vpn::parse_cidr(a).is_some_and(|(ip, _)| ip.is_ipv6()));
        let routes: Vec<String> = if cfg.route_address.is_empty() {
            // Split-default: preserves the original default route so
            // exclude routes and gateway discovery keep working.
            let mut r = vec!["0.0.0.0/1".to_string(), "128.0.0.0/1".to_string()];
            if has_v6 {
                r.push("::/1".to_string());
                r.push("8000::/1".to_string());
            }
            r
        } else {
            cfg.route_address.clone()
        };
        for route in &routes {
            if route.contains(':') {
                cmd(&["-6", "route", "replace", route, "dev", &cfg.name]);
            } else {
                cmd(&["route", "replace", route, "dev", &cfg.name]);
            }
        }
        for excl in &cfg.route_exclude_address {
            if excl.contains(':') {
                let (gw, dev) = default_gw6.ok_or_else(|| {
                    anyhow!("tun route_exclude_address {excl}: no IPv6 default gateway discovered")
                })?;
                cmd(&["-6", "route", "replace", excl, "via", gw, "dev", dev]);
            } else {
                let (gw, dev) = default_gw.ok_or_else(|| {
                    anyhow!("tun route_exclude_address {excl}: no IPv4 default gateway discovered")
                })?;
                cmd(&["route", "replace", excl, "via", gw, "dev", dev]);
            }
        }
    }
    Ok(cmds)
}

/// Pure construction of cleanup `ip` commands reversing what
/// `tun_ip_commands` installed: delete exclude routes and
/// split-default/route_address routes, then link down. Routes via
/// the tun device itself vanish when the device disappears; the
/// exclude routes (via the original gateway) and a lingering
/// device do not, so they are deleted explicitly. SIGKILL cannot
/// run this — see the registry note in `serve_tun`.
pub(crate) fn tun_cleanup_commands(cfg: &TunConfig) -> Vec<Vec<String>> {
    let mut cmds: Vec<Vec<String>> = Vec::new();
    let mut cmd = |parts: &[&str]| {
        cmds.push(parts.iter().map(|s| s.to_string()).collect());
    };
    if cfg.auto_route {
        let has_v6 = cfg
            .addresses
            .iter()
            .any(|a| crate::vpn::parse_cidr(a).is_some_and(|(ip, _)| ip.is_ipv6()));
        let routes: Vec<String> = if cfg.route_address.is_empty() {
            let mut r = vec!["0.0.0.0/1".to_string(), "128.0.0.0/1".to_string()];
            if has_v6 {
                r.push("::/1".to_string());
                r.push("8000::/1".to_string());
            }
            r
        } else {
            cfg.route_address.clone()
        };
        for route in &routes {
            if route.contains(':') {
                cmd(&["-6", "route", "delete", route, "dev", &cfg.name]);
            } else {
                cmd(&["route", "delete", route, "dev", &cfg.name]);
            }
        }
        for excl in &cfg.route_exclude_address {
            // Gateway unknown at cleanup time: delete by prefix on
            // any nexthop is not expressible; the installed exclude
            // route is `replace <prefix> via <gw> dev <dev>` — we
            // delete by prefix (ip route delete <prefix>) which
            // removes the matching route regardless of nexthop.
            if excl.contains(':') {
                cmd(&["-6", "route", "delete", excl]);
            } else {
                cmd(&["route", "delete", excl]);
            }
        }
    }
    cmd(&["link", "set", &cfg.name, "down"]);
    cmds
}

/// Process-global registry of TUN cleanup command sets.
static TUN_CLEANUPS: std::sync::OnceLock<std::sync::Mutex<Vec<Vec<Vec<String>>>>> =
    std::sync::OnceLock::new();
static TUN_HANDLER_INSTALLED: std::sync::OnceLock<()> = std::sync::OnceLock::new();

fn tun_cleanup_registry() -> &'static std::sync::Mutex<Vec<Vec<Vec<String>>>> {
    TUN_CLEANUPS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

#[cfg(target_os = "linux")]
fn install_tun_cleanup_handler() {
    TUN_HANDLER_INSTALLED.get_or_init(|| {
        tokio::spawn(async move {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(_) => return,
                };
            let mut int =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()) {
                    Ok(s) => s,
                    Err(_) => return,
                };
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
            // Best-effort: run every registered cleanup, then exit.
            // This handler is only installed from serve_tun.
            let all = tun_cleanup_registry()
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            for set in &all {
                for args in set {
                    let _ = std::process::Command::new("ip").args(args).output();
                }
            }
            std::process::exit(0);
        });
    });
}

fn discover_default_gw(v6: bool) -> Option<(String, String)> {
    let mut args = Vec::new();
    if v6 {
        args.push("-6");
    }
    args.extend(["route", "show", "default"]);
    let out = std::process::Command::new("ip").args(&args).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let mut gw = None;
        let mut dev = None;
        for w in parts.windows(2) {
            if w[0] == "via" {
                gw = Some(w[1].to_string());
            }
            if w[0] == "dev" {
                dev = Some(w[1].to_string());
            }
        }
        if let (Some(gw), Some(dev)) = (gw, dev) {
            return Some((gw, dev));
        }
    }
    None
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
    let cfg = parse_tun_config(&v)?;
    let tag = core::s_strict(&v, "tag", "tun")?.unwrap_or("").to_string();
    // Discover gateways before installing TUN routes (exclude routes
    // bypass the TUN via the original default gateway).
    let gw = if cfg.route_exclude_address.iter().any(|a| !a.contains(':')) {
        discover_default_gw(false)
    } else {
        None
    };
    let gw6 = if cfg.route_exclude_address.iter().any(|a| a.contains(':')) {
        discover_default_gw(true)
    } else {
        None
    };
    let commands = tun_ip_commands(&cfg, gw.as_ref(), gw6.as_ref())?;
    let fd = create_tun(&cfg.name, cfg.mtu)?;
    // Address/MTU/route setup failures are fatal: silently running
    // without the requested routes would leak traffic outside TUN.
    // Note: no fwmark exemption for our own outbound sockets yet, so
    // auto_route users must exclude proxy server addresses via
    // route_exclude_address / route rules (documented limitation).
    for args in &commands {
        let out = std::process::Command::new("ip")
            .args(args)
            .output()
            .map_err(|e| anyhow!("ip {args:?}: {e}"))?;
        if !out.status.success() {
            unsafe { libc::close(fd) };
            bail!(
                "ip {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }
    // Register best-effort cleanup (SIGTERM/SIGINT). SIGKILL cannot
    // clean up: routes via the tun dev vanish with the interface,
    // but exclude routes may remain and must be removed manually.
    {
        let cleanup = tun_cleanup_commands(&cfg);
        if let Ok(mut g) = tun_cleanup_registry().lock() {
            g.push(cleanup);
        }
        install_tun_cleanup_handler();
    }
    let opts = cfg.opts.clone();
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    // SAFETY: fd was opened O_NONBLOCK by create_tun and is owned
    // exclusively by `file` for the AsyncFd's lifetime.
    let async_fd = unsafe { tokio::io::unix::AsyncFd::register(file)? };
    let async_fd = Arc::new(async_fd);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(tun_packet_loop_opts(in_rx, out_tx, router, tag, opts));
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
    // Keep the inbound alive: returning here would let Engine::run
    // finish (tun-only config) and the process exit, destroying the
    // device and its routes. The SIGTERM/SIGINT cleanup handler
    // exits the process after removing routes.
    std::future::pending::<()>().await;
    #[allow(unreachable_code)]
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
    let peer = stream.peer_addr().ok();
    let rctx = crate::route::RouteContext {
        network: "tcp".into(),
        source: peer,
        ..Default::default()
    };
    let upstream = match router.route_decision(&tag, &dest_addr, &rctx).await {
        Ok(crate::route::RouteDecision::Outbound {
            outbound: ob,
            dest: final_dest,
            dial_ctx,
        }) => ob.dial_tcp_ctx(&final_dest, &dial_ctx).await,
        Ok(crate::route::RouteDecision::HijackDns { dest }) => Err(anyhow!(
            "route matched hijack-dns for {dest}; caller must use route_decision() and DNS hijack path"
        )),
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

pub(crate) fn parse_transparent_config(v: &Value, tproxy: bool) -> Result<(String, IpAddr, u16)> {
    let kind = if tproxy { "tproxy" } else { "redirect" };
    if !v.is_object() {
        return Err(anyhow!("{kind} inbound must be an object, got {v}"));
    }
    let _ = core::s_strict(v, "type", kind)?;
    let tag = core::s_strict(v, "tag", kind)?.unwrap_or("").to_string();
    let ctx = if tag.is_empty() {
        format!("{kind} inbound")
    } else {
        format!("{kind} inbound '{tag}'")
    };
    if tproxy && core::s_strict(v, "network", &ctx)?.is_some_and(|s| !s.is_empty()) {
        return Err(anyhow!("{ctx}: field 'network' is not implemented"));
    }
    let ip = core::parse_listen_ip(v, &ctx, "0.0.0.0")?;
    // 0..=65535 allows ephemeral listen while preventing narrowing wraps (e.g. 65537 -> 1).
    let port = core::u16_strict(v, "listen_port", &ctx)?
        .ok_or_else(|| anyhow!("{ctx}: missing listen_port"))?;
    Ok((tag, ip, port))
}

pub fn validate_transparent_inbound(v: &Value, tproxy: bool) -> Result<()> {
    let kind = if tproxy { "tproxy" } else { "redirect" };
    crate::validate::validate_inbound_schema_for(kind, v, &format!("{kind} inbound"))?;
    parse_transparent_config(v, tproxy).map(|_| ())
}

#[cfg(target_os = "linux")]
async fn serve_transparent(
    v: Value,
    router: Arc<crate::route::Router>,
    tproxy: bool,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let kind = if tproxy { "tproxy" } else { "redirect" };
    crate::validate::validate_inbound_schema_for(kind, &v, &format!("{kind} inbound"))?;
    let (tag, ip, port) = parse_transparent_config(&v, tproxy)?;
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
            let rctx = crate::route::RouteContext {
                network: "udp".into(),
                source: Some(src),
                ..Default::default()
            };
            let sess = match router2.route_decision(&tag2, &dest, &rctx).await {
                Ok(crate::route::RouteDecision::Outbound {
                    outbound: ob,
                    dest: final_dest,
                    dial_ctx,
                }) => ob.dial_udp_ctx(&final_dest, &dial_ctx).await.ok(),
                _ => None,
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
                            while let Ok((from, data)) = reply_sess.recv().await {
                                reply_activity.touch();
                                let from_sa = match from {
                                    Addr::Socket(s) => s,
                                    Addr::Domain(_, p) => SocketAddr::new(orig_dst.ip(), p),
                                };
                                sendmsg_from(sock2.as_raw_fd(), from_sa, src, &data);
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
                    _ => {} // reaped while dialling (send_task aborts on drop)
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
    match core::s_strict(&v, "type", "inbound")?.unwrap_or("") {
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
        async fn dial_tcp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<BoxStream> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_tcp(dest).await
        }
        async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
            let bind = match dest {
                Addr::Socket(a) if a.is_ipv6() => "[::]:0",
                _ => "127.0.0.1:0",
            };
            Ok(Box::new(DirectUdp {
                sock: tokio::net::UdpSocket::bind(bind).await?,
            }))
        }
        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_udp(dest).await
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
        async fn dial_tcp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<BoxStream> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_tcp(dest).await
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
        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_udp(dest).await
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
            while let Ok(Some(pkt)) =
                tokio::time::timeout(std::time::Duration::from_millis(600), out_rx.recv()).await
            {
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

    #[tokio::test]
    async fn tun_tcp_dup_ack_fast_retransmit_threshold() {
        // Server speaks immediately on accept (4200B = 3 x 1400B segments)
        // with distinct per-segment fill bytes so retransmits are verifiable.
        let mut payload = vec![b'A'; 1400];
        payload.extend_from_slice(&[b'B'; 1400]);
        payload.extend_from_slice(&[b'C'; 1400]);
        let payload_send = payload.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(&payload_send).await;
                let _ = s.flush().await;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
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
        let client: SocketAddr = "10.0.0.2:23458".parse().unwrap();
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

        // Drain all 4200B of initial server data BEFORE sending any ACK,
        // guaranteeing sent_unacked is non-empty when the first ACK arrives.
        let mut received = 0usize;
        while received < payload.len() {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let seg = parse_tcp(&parse_ip(&pkt).unwrap().payload).unwrap();
            assert_eq!(seg.seq, base.wrapping_add(received as u32));
            received += seg.data.len();
        }
        assert_eq!(received, 4200);

        // 1st and 2nd non-advancing ACKs (including initial SYN-ACK ACK
        // arriving after server-speaks-first data) must NOT retransmit.
        for dup in 1..=2 {
            in_tx
                .send(build_tcp(client, server_addr, 101, base, TCP_ACK, b""))
                .await
                .unwrap();
            let unexpected =
                tokio::time::timeout(std::time::Duration::from_millis(80), out_rx.recv()).await;
            assert!(unexpected.is_err(), "spurious retransmit on dup ACK #{dup}");
        }

        // 3rd consecutive dup ACK triggers fast retransmit of first 1400B.
        in_tx
            .send(build_tcp(client, server_addr, 101, base, TCP_ACK, b""))
            .await
            .unwrap();
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(2), out_rx.recv())
            .await
            .expect("missing fast retransmit on 3rd dup ACK")
            .unwrap();
        let retx = parse_tcp(&parse_ip(&pkt).unwrap().payload).unwrap();
        assert_eq!(retx.seq, base);
        assert_eq!(retx.data, payload[..1400]);

        // Immediate burst of 3 more dup ACKs within 200ms is rate-limited.
        for _ in 0..3 {
            in_tx
                .send(build_tcp(client, server_addr, 101, base, TCP_ACK, b""))
                .await
                .unwrap();
        }
        let limited =
            tokio::time::timeout(std::time::Duration::from_millis(80), out_rx.recv()).await;
        assert!(limited.is_err(), "retransmit rate limit (200ms) bypassed");

        // Advancing ACK resets dup_ack_count and moves sent_base forward.
        let next_base = base.wrapping_add(1400);
        in_tx
            .send(build_tcp(client, server_addr, 101, next_base, TCP_ACK, b""))
            .await
            .unwrap();
        // Wait past the 200ms retransmit rate limit.
        tokio::time::sleep(std::time::Duration::from_millis(220)).await;

        // Counter was reset by the advancing ACK: 2 dup ACKs must not fire.
        for dup in 1..=2 {
            in_tx
                .send(build_tcp(client, server_addr, 101, next_base, TCP_ACK, b""))
                .await
                .unwrap();
            let unexpected =
                tokio::time::timeout(std::time::Duration::from_millis(80), out_rx.recv()).await;
            assert!(
                unexpected.is_err(),
                "spurious retransmit after ACK advance on dup ACK #{dup}"
            );
        }

        // 3rd dup ACK at new base retransmits the second 1400B segment.
        in_tx
            .send(build_tcp(client, server_addr, 101, next_base, TCP_ACK, b""))
            .await
            .unwrap();
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(2), out_rx.recv())
            .await
            .expect("missing fast retransmit after ACK advance on 3rd dup ACK")
            .unwrap();
        let retx2 = parse_tcp(&parse_ip(&pkt).unwrap().payload).unwrap();
        assert_eq!(retx2.seq, next_base);
        assert_eq!(retx2.data, payload[1400..2800]);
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

    #[test]
    fn tun_config_validation_and_route_commands() {
        use serde_json::json;
        let cfg = parse_tun_config(&json!({
            "type": "tun", "tag": "tun-in", "interface_name": "tun9",
            "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 1400, "auto_route": true,
            "route_exclude_address": ["192.168.0.0/16"],
            "endpoint_independent_nat": true, "udp_timeout": "60s"
        }))
        .unwrap();
        assert_eq!(cfg.mtu, 1400);
        assert!(cfg.opts.endpoint_independent_nat);
        assert_eq!(cfg.opts.udp_timeout, std::time::Duration::from_secs(60));
        // dns hijack default with auto_route: next addr after first v4/v6
        assert!(cfg
            .opts
            .dns_hijack_addrs
            .contains(&"172.18.0.2".parse::<IpAddr>().unwrap()));
        let gw = ("192.168.1.1".to_string(), "eth0".to_string());
        let cmds = tun_ip_commands(&cfg, Some(&gw), None).unwrap();
        let flat: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert!(
            flat.iter().any(|c| c == "route replace 0.0.0.0/1 dev tun9"),
            "{flat:?}"
        );
        assert!(
            flat.iter()
                .any(|c| c == "route replace 192.168.0.0/16 via 192.168.1.1 dev eth0"),
            "{flat:?}"
        );
        assert!(
            flat.iter()
                .any(|c| c.contains("addr replace 172.18.0.1/30")),
            "{flat:?}"
        );
        // exclude without gateway errors
        assert!(tun_ip_commands(&cfg, None, None).is_err());
        // custom route_address
        let cfg2 = parse_tun_config(&json!({
            "type": "tun", "address": ["172.18.0.1/30"], "auto_route": true,
            "route_address": ["10.0.0.0/8"], "dns_mode": "disabled"
        }))
        .unwrap();
        assert!(cfg2.opts.dns_hijack_addrs.is_empty());
        let cmds2 = tun_ip_commands(&cfg2, None, None).unwrap();
        assert!(cmds2
            .iter()
            .any(|c| c.join(" ") == "route replace 10.0.0.0/8 dev tun0"));
        // unsupported params explicit errors, never swallowed
        for bad in [
            json!({"type":"tun","address":["172.18.0.1/30"],"stack":"gvisor"}),
            json!({"type":"tun","address":["172.18.0.1/30"],"auto_redirect":true}),
            json!({"type":"tun","address":["172.18.0.1/30"],"include_uid":[1000]}),
            json!({"type":"tun","address":["172.18.0.1/30"],"platform":{"http_proxy":{"enabled":true}}}),
            json!({"type":"tun","address":["172.18.0.1/30"],"route_address":["10.0.0.0/8"]}),
            json!({"type":"tun","address":["172.18.0.1/30"],"dns_mode":"native"}),
            json!({"type":"tun","mtu":1400}),
            json!({"type":"tun","address":["bogus"]}),
            json!({"type":"tun","address":["172.18.0.1/30"],"auto_route":true,"strict_route":true}),
            json!({"type":"tun","address":["172.18.0.1/30"],"iproute2_table_index":2022}),
            json!({"type":"tun","address":["172.18.0.1/30"],"include_package":["com.example"]}),
            json!({"type":"tun","address":[123]}),
        ] {
            assert!(parse_tun_config(&bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn ipv6_extension_headers_parsed_fragment_dropped() {
        // IPv6 + hop-by-hop (next=17) + UDP payload
        let mut pkt = vec![0x60, 0, 0, 0, 0, 16, 0, 64];
        pkt.extend_from_slice(&[0u8; 15]);
        pkt.push(1);
        pkt.extend_from_slice(&[0u8; 15]);
        pkt.push(2);
        pkt.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]); // hbh, len 8
        pkt.extend_from_slice(&[0x04, 0xd2, 0x00, 0x35, 0, 8, 0, 0]); // udp hdr
        let parsed = parse_ip(&pkt).unwrap();
        assert_eq!(parsed.proto, 17);
        assert_eq!(parsed.payload.len(), 8);
        // fragment header -> dropped
        let mut frag = pkt.clone();
        frag[6] = 44;
        assert!(parse_ip(&frag).is_none());
    }
    #[test]
    fn tun_loud_fail_matrix() {
        let base = |extra: serde_json::Value| {
            let mut v = serde_json::json!({"type":"tun","address":["172.18.0.1/30"]});
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        let cases: Vec<(serde_json::Value, &str)> = vec![
            (serde_json::json!({"strict_route":true}), "strict_route"),
            (serde_json::json!({"stack":"gvisor"}), "stack"),
            (serde_json::json!({"stack":"mixed"}), "stack"),
            (serde_json::json!({"auto_redirect":true}), "auto_redirect"),
            (serde_json::json!({"multi_queue":true}), "multi_queue"),
            (serde_json::json!({"netns":"ns1"}), "netns"),
            (
                serde_json::json!({"route_address_set":["x"]}),
                "route_address_set",
            ),
            (
                serde_json::json!({"route_exclude_address_set":["x"]}),
                "route_exclude_address_set",
            ),
            (serde_json::json!({"include_uid":[1000]}), "include_uid"),
            (serde_json::json!({"exclude_uid":[1000]}), "exclude_uid"),
            (
                serde_json::json!({"include_uid_range":["0-1000"]}),
                "include_uid_range",
            ),
            (
                serde_json::json!({"exclude_uid_range":["0-1000"]}),
                "exclude_uid_range",
            ),
            (
                serde_json::json!({"include_interface":["eth0"]}),
                "include_interface",
            ),
            (
                serde_json::json!({"exclude_interface":["eth0"]}),
                "exclude_interface",
            ),
            (
                serde_json::json!({"include_package":["com.example"]}),
                "include_package",
            ),
            (
                serde_json::json!({"exclude_package":["com.example"]}),
                "exclude_package",
            ),
            (
                serde_json::json!({"include_android_user":[0]}),
                "include_android_user",
            ),
            (
                serde_json::json!({"iproute2_table_index":2022}),
                "iproute2_table_index",
            ),
            (
                serde_json::json!({"iproute2_rule_index":100}),
                "iproute2_rule_index",
            ),
            (
                serde_json::json!({"platform":{"http_proxy":{"enabled":true}}}),
                "platform",
            ),
            (
                serde_json::json!({"bogus_field_xyz":true}),
                "bogus_field_xyz",
            ),
        ];
        for (extra, name) in cases {
            let err = parse_tun_config(&base(extra))
                .err()
                .unwrap_or_else(|| panic!("{name} must be rejected"));
            assert!(
                err.to_string().contains(name),
                "{name}: error '{err}' must mention param"
            );
        }
    }

    #[test]
    fn tun_wrong_typed_fields_loud_fail() {
        // TUN-LOUD-01: unimplemented (and implemented) fields given
        // the wrong JSON type must not read as their default and
        // bypass loud-fail, e.g. "auto_redirect": "true".
        let base = |extra: serde_json::Value| {
            let mut v = serde_json::json!({"type":"tun","address":["172.18.0.1/30"]});
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        for (extra, name) in [
            (serde_json::json!({"auto_redirect":"true"}), "auto_redirect"),
            (serde_json::json!({"auto_redirect":1}), "auto_redirect"),
            (serde_json::json!({"auto_redirect":""}), "auto_redirect"),
            (serde_json::json!({"multi_queue":"true"}), "multi_queue"),
            (serde_json::json!({"exclude_mptcp":0}), "exclude_mptcp"),
            (serde_json::json!({"gso":"true"}), "gso"),
            (serde_json::json!({"udp_nat_max":"1024"}), "udp_nat_max"),
            (serde_json::json!({"udp_nat_max":true}), "udp_nat_max"),
            (serde_json::json!({"udp_nat_max":-1}), "udp_nat_max"),
            (serde_json::json!({"udp_nat_max":1.5}), "udp_nat_max"),
            (serde_json::json!({"netns":123}), "netns"),
            (serde_json::json!({"platform":"x"}), "platform"),
            (serde_json::json!({"listen_port":"1080"}), "listen_port"),
            (serde_json::json!({"stack":123}), "stack"),
            (serde_json::json!({"strict_route":"true"}), "strict_route"),
            (serde_json::json!({"auto_route":"true"}), "auto_route"),
            (
                serde_json::json!({"endpoint_independent_nat":"true"}),
                "endpoint_independent_nat",
            ),
            (serde_json::json!({"mtu":"1400"}), "mtu"),
            (serde_json::json!({"mtu":4294968796u64}), "mtu"),
            (serde_json::json!({"mtu":65536}), "mtu"),
            (serde_json::json!({"mtu":575}), "mtu"),
            (serde_json::json!({"mtu":""}), "mtu"),
            (serde_json::json!({"mtu":false}), "mtu"),
            (serde_json::json!({"interface_name":123}), "interface_name"),
            (
                serde_json::json!({"interface_name":false}),
                "interface_name",
            ),
            (serde_json::json!({"dns_mode":123}), "dns_mode"),
            (serde_json::json!({"dns_mode":false}), "dns_mode"),
            (serde_json::json!({"tag":123}), "tag"),
            (serde_json::json!({"listen":false}), "listen"),
            (serde_json::json!({"platform":[]}), "platform"),
            (serde_json::json!({"udp_timeout":false}), "udp_timeout"),
        ] {
            let err = parse_tun_config(&base(extra))
                .err()
                .unwrap_or_else(|| panic!("{name} wrong type must be rejected"));
            assert!(
                err.to_string().contains(name),
                "{name}: error '{err}' must mention param"
            );
        }

        // Transparent (tproxy/redirect) inbound strict checks: listen, listen_port wrap, tag
        for tproxy in [true, false] {
            let kind = if tproxy { "tproxy" } else { "redirect" };
            assert!(parse_transparent_config(
                &serde_json::json!({"type": kind, "tag": "t", "listen": "127.0.0.1", "listen_port": 7893}),
                tproxy
            )
            .is_ok());

            for bad_port in [
                serde_json::json!(65537),
                serde_json::json!(65536),
                serde_json::json!("7893"),
                serde_json::json!(""),
                serde_json::json!(false),
            ] {
                let err = parse_transparent_config(
                    &serde_json::json!({"type": kind, "tag": "t", "listen_port": bad_port}),
                    tproxy,
                )
                .unwrap_err()
                .to_string();
                assert!(err.contains("listen_port"), "{kind}: {err}");
            }

            for bad_listen in [
                serde_json::json!(false),
                serde_json::json!(0),
                serde_json::json!([]),
            ] {
                let err = parse_transparent_config(
                    &serde_json::json!({"type": kind, "tag": "t", "listen": bad_listen, "listen_port": 7893}),
                    tproxy,
                )
                .unwrap_err()
                .to_string();
                assert!(err.contains("listen"), "{kind}: {err}");
            }
        }
        // Correct-typed unimplemented fields still loud-fail.
        for extra in [
            serde_json::json!({"auto_redirect":true}),
            serde_json::json!({"udp_nat_max":1024}),
            serde_json::json!({"netns":"ns1"}),
            serde_json::json!({"strict_route":true}),
        ] {
            assert!(parse_tun_config(&base(extra)).is_err());
        }
        // Correct-typed defaults / nulls and implemented fields are
        // unaffected.
        let cfg = parse_tun_config(&base(serde_json::json!({
            "auto_redirect": false, "multi_queue": false,
            "udp_nat_max": 0, "netns": "", "platform": {},
            "stack": "system", "mtu": 1400, "auto_route": true,
            "endpoint_independent_nat": true, "gso": null
        })))
        .unwrap();
        assert_eq!(cfg.mtu, 1400);
        assert!(cfg.auto_route);
        assert!(cfg.opts.endpoint_independent_nat);
    }

    #[test]
    fn tun_cleanup_commands_cover_routes_and_link_down() {
        let cfg = parse_tun_config(&serde_json::json!({
            "type":"tun","interface_name":"tun9","address":["172.18.0.1/30"],
            "auto_route":true,"route_exclude_address":["192.168.0.0/16"],"dns_mode":"disabled"
        }))
        .unwrap();
        let flat: Vec<String> = tun_cleanup_commands(&cfg)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert!(
            flat.iter().any(|c| c == "route delete 0.0.0.0/1 dev tun9"),
            "{flat:?}"
        );
        assert!(
            flat.iter()
                .any(|c| c == "route delete 128.0.0.0/1 dev tun9"),
            "{flat:?}"
        );
        assert!(
            flat.iter().any(|c| c == "route delete 192.168.0.0/16"),
            "{flat:?}"
        );
        assert!(flat.iter().any(|c| c == "link set tun9 down"), "{flat:?}");
        // explicit route_address variant
        let cfg2 = parse_tun_config(&serde_json::json!({
            "type":"tun","interface_name":"tun9","address":["172.18.0.1/30"],
            "auto_route":true,"route_address":["10.0.0.0/8"],"dns_mode":"disabled"
        }))
        .unwrap();
        let flat2: Vec<String> = tun_cleanup_commands(&cfg2)
            .iter()
            .map(|c| c.join(" "))
            .collect();
        assert!(
            flat2
                .iter()
                .any(|c| c == "route delete 10.0.0.0/8 dev tun9"),
            "{flat2:?}"
        );
        assert!(!flat2.iter().any(|c| c.contains("0.0.0.0/1")), "{flat2:?}");
    }

    #[tokio::test]
    async fn tun_loop_ipv6_tcp_udp_memory() {
        // TCP echo over IPv6 loopback
        let tcp_listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let tcp_echo = tcp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let udp_sock = bind_reuse_udp_test("[::1]:0".parse().unwrap(), None).unwrap();
        let udp_echo = udp_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, src)) = udp_sock.recv_from(&mut buf).await {
                if udp_sock.send_to(&buf[..n], src).await.is_err() {
                    if let Ok(reply) = bind_reuse_udp_test(udp_echo, Some(src)) {
                        let _ = reply.send(&buf[..n]).await;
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
        let client: SocketAddr = "[fd00::2]:12345".parse().unwrap();
        in_tx
            .send(build_tcp(client, tcp_echo, 100, 0, TCP_SYN, b""))
            .await
            .unwrap();
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let ip = parse_ip(&pkt).unwrap();
        assert!(ip.src.is_ipv6());
        let seg = parse_tcp(&ip.payload).unwrap();
        assert_eq!(seg.flags, TCP_SYN | TCP_ACK);
        assert_eq!(seg.ack, 101);
        in_tx
            .send(build_tcp(
                client,
                tcp_echo,
                101,
                seg.seq.wrapping_add(1),
                TCP_ACK | TCP_PSH,
                b"v6hello",
            ))
            .await
            .unwrap();
        let mut got = Vec::new();
        for _ in 0..4 {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ip = parse_ip(&pkt).unwrap();
            if ip.proto == 6 {
                let s = parse_tcp(&ip.payload).unwrap();
                got.extend_from_slice(&s.data);
                if got == b"v6hello" {
                    break;
                }
            }
        }
        assert_eq!(got, b"v6hello");
        // FIN handshake: client FIN -> tun ACKs; (upstream still open for echo)
        in_tx
            .send(build_tcp(
                client,
                tcp_echo,
                108,
                seg.seq.wrapping_add(1).wrapping_add(7),
                TCP_FIN | TCP_ACK,
                b"",
            ))
            .await
            .unwrap();
        // UDP echo over IPv6 (fresh client port to avoid flow reuse confusion)
        let uclient: SocketAddr = "[fd00::2]:40001".parse().unwrap();
        in_tx
            .send(build_udp(uclient, udp_echo, b"v6udp"))
            .await
            .unwrap();
        let mut got_udp = Vec::new();
        for _ in 0..20 {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ip = parse_ip(&pkt).unwrap();
            if ip.proto == 17 && ip.dst == uclient.ip() {
                got_udp = ip.payload[8..].to_vec();
                if got_udp == b"v6udp" {
                    break;
                }
            }
        }
        assert_eq!(got_udp, b"v6udp");
    }

    #[tokio::test]
    async fn tun_loop_tcp_hijack_dns() {
        // Mirror tun_loop_udp_hijack_dns setup (fakeip dns + sniff/hijack-dns rules),
        // but drive it via dns_hijack_addrs TCP path: SYN to hijack addr :53.
        // NOTE divergence (documented): addr-based hijack in tun_packet_loop_opts
        // bypasses route_decision entirely (checked before route) for both UDP
        // and TCP; route-rule hijack-dns still applies to non-hijack addrs via
        // route_decision (UDP). TCP to non-hijack addrs goes via router.route().
        let mut outbounds: HashMap<String, OutboundRef> = HashMap::new();
        outbounds.insert("direct".into(), Arc::new(DirectOutbound));
        let reg = Registry {
            outbounds,
            order: vec!["direct".into()],
        };
        let cfg = serde_json::json!({
            "dns": { "servers": [{ "type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/15" }], "final": "fake" },
            "route": { "final": "direct" }
        });
        let router = Arc::new(crate::route::Router::new(&cfg, reg).unwrap());
        let opts = TunOptions {
            dns_hijack_addrs: vec![IpAddr::V4(Ipv4Addr::new(172, 18, 0, 2))],
            ..TunOptions::default()
        };
        let (in_tx, in_rx) = mpsc::channel(64);
        let (out_tx, mut out_rx) = mpsc::channel(64);
        tokio::spawn(tun_packet_loop_opts(
            in_rx,
            out_tx,
            router,
            "tun-in".into(),
            opts,
        ));
        let client: SocketAddr = "10.0.0.2:40000".parse().unwrap();
        let dns_srv: SocketAddr = "172.18.0.2:53".parse().unwrap();
        in_tx
            .send(build_tcp(client, dns_srv, 100, 0, TCP_SYN, b""))
            .await
            .unwrap();
        let pkt = tokio::time::timeout(std::time::Duration::from_secs(3), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let seg = parse_tcp(&parse_ip(&pkt).unwrap().payload).unwrap();
        assert_eq!(seg.flags, TCP_SYN | TCP_ACK);
        let server_seq = seg.seq.wrapping_add(1);
        let q = crate::dns::build_query(0x66BB, "tun-tcp-hijack.test", 1).unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(&(q.len() as u16).to_be_bytes());
        wire.extend_from_slice(&q);
        in_tx
            .send(build_tcp(
                client,
                dns_srv,
                101,
                server_seq,
                TCP_ACK | TCP_PSH,
                &wire,
            ))
            .await
            .unwrap();
        let mut got: Vec<u8> = Vec::new();
        for _ in 0..6 {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(3), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let ip = parse_ip(&pkt).unwrap();
            if ip.proto == 6 {
                let s = parse_tcp(&ip.payload).unwrap();
                got.extend_from_slice(&s.data);
                if got.len() >= 2 && got.len() >= 2 + u16::from_be_bytes([got[0], got[1]]) as usize
                {
                    break;
                }
            }
        }
        assert!(got.len() >= 2, "no TCP DNS reply, got {got:?}");
        let rlen = u16::from_be_bytes([got[0], got[1]]) as usize;
        assert_eq!(got.len() - 2, rlen);
        let resp = &got[2..2 + rlen];
        assert_eq!(&resp[0..2], &[0x66, 0xBB]);
        let ips = crate::dns::parse_response(resp).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))]);
    }

    #[tokio::test]
    async fn tun_two_instances_concurrent_memory() {
        // Two tun_packet_loop_opts instances run concurrently and
        // independently (memory). Same interface_name on a real
        // device is an OS-level EBUSY collision at TUNSETIFF time,
        // not something parse_tun_config can detect process-wide.
        let (in1_tx, in1_rx) = mpsc::channel(64);
        let (out1_tx, mut out1_rx) = mpsc::channel(64);
        tokio::spawn(tun_packet_loop(
            in1_rx,
            out1_tx,
            test_router(),
            "tun-a".into(),
        ));
        let (in2_tx, in2_rx) = mpsc::channel(64);
        let (out2_tx, mut out2_rx) = mpsc::channel(64);
        tokio::spawn(tun_packet_loop(
            in2_rx,
            out2_tx,
            test_router(),
            "tun-b".into(),
        ));
        let udp_sock = bind_reuse_udp_test("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let server = udp_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, src)) = udp_sock.recv_from(&mut buf).await {
                if udp_sock.send_to(&buf[..n], src).await.is_err() {
                    if let Ok(reply) = bind_reuse_udp_test(server, Some(src)) {
                        let _ = reply.send(&buf[..n]).await;
                    }
                }
            }
        });
        let client: SocketAddr = "10.0.0.2:11111".parse().unwrap();
        in1_tx
            .send(build_udp(client, server, b"one"))
            .await
            .unwrap();
        in2_tx
            .send(build_udp(client, server, b"two"))
            .await
            .unwrap();
        let p1 = tokio::time::timeout(std::time::Duration::from_secs(3), out1_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let p2 = tokio::time::timeout(std::time::Duration::from_secs(3), out2_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&parse_ip(&p1).unwrap().payload[8..], b"one");
        assert_eq!(&parse_ip(&p2).unwrap().payload[8..], b"two");
    }
}

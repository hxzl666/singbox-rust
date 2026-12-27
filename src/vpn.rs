//! VPN 系 outbound：WireGuard / OpenVPN client / Psiphon，按公开协议规范原生实现。
//!
//! 完成度说明：
//! - WireGuard：boringtun Tunn + smoltcp 用户态 IP 栈，TCP/UDP dial 可用；多 peer 时按
//!   allowed_ips 选首个匹配 peer 建隧道（单隧道，非多隧道并行）；endpoint 形态配置
//!   （peers[]/address[]）在此作为 outbound 处理，endpoint 入站未接 engine。
//! - OpenVPN：控制通道（hard reset / 可靠层 ack / tls-auth HMAC-SHA1）、TLS 内 key-method-2
//!   认证、PUSH_REPLY 解析、PRF 派生、P_DATA_V2 AES-256-GCM 数据通道 + smoltcp 栈。
//!   tls-crypt 为尽力实现。以上均未与真实 OpenVPN server 互通验证，细节（静态密钥分块、
//!   AEAD nonce/AAD、key expansion 布局）按公开规范记忆实现，可能需对真实服务器修正。
//! - Psiphon：用自有 psiphon-rust crate，list 模式（官方 list 验签下载 + region/protocol
//!   过滤逐个尝试）与 manual server_entry；每 outbound 独立 Instance/session，多实例隔离；
//!   TCP dial 走 direct-tcpip；UDP dial 走 udpgw（经 direct-tcpip 127.0.0.1:7300，支持
//!   REBIND 首包、端口 53 forward_dns、keepalive 跳过与定时保活、多目标同 session），
//!   已通过本地模拟 udpgw 服务器单元测试，**未与真实官方 Psiphon 服务器互通验证**。

use crate::core::{self, Addr, BoxStream, Outbound, OutboundRef, UdpSession};
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

// ================= 用户态 IP 栈（smoltcp）桥接 =================

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};

struct QueueDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}
struct QueueRx(Vec<u8>);
impl RxToken for QueueRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}
struct QueueTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for QueueTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        if self.0.len() < 256 {
            self.0.push_back(buf);
        }
        r
    }
}
impl Device for QueueDevice {
    type RxToken<'a> = QueueRx;
    type TxToken<'a> = QueueTx<'a>;
    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((QueueRx(pkt), QueueTx(&mut self.tx)))
    }
    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        // Backpressure: if the tunnel is not draining, tell
        // smoltcp to retry later instead of queueing packets
        // (and retransmits) without bound.
        if self.tx.len() >= 256 {
            return None;
        }
        Some(QueueTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(64);
        let mut cksum = ChecksumCapabilities::default();
        cksum.ipv4 = Checksum::Tx;
        cksum.tcp = Checksum::Tx;
        cksum.udp = Checksum::Tx;
        cksum.icmpv4 = Checksum::Tx;
        cksum.icmpv6 = Checksum::Tx;
        caps.checksum = cksum;
        caps
    }
}

/// channel 桥接的字节流（栈任务与应用之间）
struct ChannelStream {
    rx: mpsc::Receiver<Vec<u8>>,
    leftover: VecDeque<u8>,
    tx: Option<mpsc::Sender<Vec<u8>>>,
    reserve: Option<
        std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            mpsc::OwnedPermit<Vec<u8>>,
                            mpsc::error::SendError<()>,
                        >,
                    > + Send,
            >,
        >,
    >,
    write_closed: bool,
}
impl tokio::io::AsyncRead for ChannelStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.leftover.is_empty() {
            match self.rx.poll_recv(cx) {
                std::task::Poll::Ready(Some(data)) => self.leftover.extend(data),
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        let n = self.leftover.len().min(buf.remaining());
        let chunk: Vec<u8> = self.leftover.drain(..n).collect();
        buf.put_slice(&chunk);
        std::task::Poll::Ready(Ok(()))
    }
}
impl tokio::io::AsyncWrite for ChannelStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.write_closed {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            )));
        }
        // Bounded channel + reserve: app write speed is throttled
        // by tunnel drain instead of queueing without limit. The
        // reserve future is stored so its waker registration (and
        // queue place) survives across polls.
        if self.reserve.is_none() {
            let Some(tx) = self.tx.as_ref() else {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                )));
            };
            self.reserve = Some(Box::pin(tx.clone().reserve_owned()));
        }
        let reserve = self.reserve.as_mut().unwrap();
        match reserve.as_mut().poll(cx) {
            std::task::Poll::Ready(Ok(permit)) => {
                self.reserve = None;
                let take = buf.len().min(16 * 1024);
                permit.send(buf[..take].to_vec());
                std::task::Poll::Ready(Ok(take))
            }
            std::task::Poll::Ready(Err(_)) => {
                self.reserve = None;
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "stack closed",
                )))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.write_closed = true;
        // Dropping the sender notifies the stack (from_app
        // disconnect -> app_closed -> sock.close() FIN). Merely
        // setting a flag left the FIN unsent and half-close hung
        // until the relay idle reap.
        drop(self.tx.take());
        drop(self.reserve.take());
        std::task::Poll::Ready(Ok(()))
    }
}

struct TcpConnState {
    to_app: mpsc::Sender<Vec<u8>>,
    from_app: mpsc::Receiver<Vec<u8>>,
    pending_to_stack: VecDeque<u8>,
    pending_to_app: VecDeque<u8>,
    app_closed: bool,
}
impl TcpConnState {
    fn new() -> (Self, ChannelStream) {
        // 8 x <=16KiB chunks = 128KiB/conn queued to app (was 64 =
        // 1MiB/conn x 512 conns); backpressure via pending_to_app +
        // smoltcp window when the app consumer is slow.
        let (to_app_tx, to_app_rx) = mpsc::channel(8);
        let (from_app_tx, from_app_rx) = mpsc::channel(16);
        (
            Self {
                to_app: to_app_tx,
                from_app: from_app_rx,
                pending_to_stack: VecDeque::new(),
                pending_to_app: VecDeque::new(),
                app_closed: false,
            },
            ChannelStream {
                rx: to_app_rx,
                leftover: VecDeque::new(),
                tx: Some(from_app_tx),
                reserve: None,
                write_closed: false,
            },
        )
    }
}

enum StackCmd {
    Tcp {
        dest: SocketAddr,
        state: TcpConnState,
    },
    UdpOpen {
        id: u64,
        port: Option<u16>,
        rx_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    },
    UdpSend {
        id: u64,
        dest: SocketAddr,
        data: Vec<u8>,
    },
    #[cfg(test)]
    Listen {
        port: u16,
        tx: mpsc::Sender<BoxStream>,
    },
}

#[derive(Clone)]
pub(crate) struct StackHandle {
    cmd_tx: mpsc::Sender<StackCmd>,
    next_udp: Arc<AtomicU32>,
}
impl StackHandle {
    pub(crate) async fn dial_tcp(&self, dest: SocketAddr) -> Result<BoxStream> {
        let (state, client) = TcpConnState::new();
        self.cmd_tx
            .send(StackCmd::Tcp { dest, state })
            .await
            .map_err(|_| anyhow!("ip stack closed"))?;
        Ok(Box::pin(client))
    }
    pub(crate) async fn dial_udp(&self) -> Result<StackUdpSession> {
        let id = self.next_udp.fetch_add(1, Ordering::Relaxed) as u64;
        Ok(StackUdpSession {
            id,
            cmd_tx: self.cmd_tx.clone(),
            rx: Mutex::new(None),
        })
    }
    #[cfg(test)]
    pub(crate) async fn listen_tcp(&self, port: u16) -> Result<mpsc::Receiver<BoxStream>> {
        let (tx, rx) = mpsc::channel(16);
        self.cmd_tx
            .send(StackCmd::Listen { port, tx })
            .await
            .map_err(|_| anyhow!("ip stack closed"))?;
        Ok(rx)
    }
    /// 绑定固定 UDP 端口（用于测试/服务端侧在 smoltcp 栈上接收并回包）
    #[cfg(test)]
    pub(crate) async fn bind_udp(&self, port: u16) -> Result<StackUdpSession> {
        let id = self.next_udp.fetch_add(1, Ordering::Relaxed) as u64;
        let (tx, rx) = mpsc::channel(64);
        self.cmd_tx
            .send(StackCmd::UdpOpen {
                id,
                port: Some(port),
                rx_tx: tx,
            })
            .await
            .map_err(|_| anyhow!("ip stack closed"))?;
        Ok(StackUdpSession {
            id,
            cmd_tx: self.cmd_tx.clone(),
            rx: Mutex::new(Some(rx)),
        })
    }
}

pub(crate) struct StackUdpSession {
    id: u64,
    cmd_tx: mpsc::Sender<StackCmd>,
    rx: Mutex<Option<mpsc::Receiver<(Addr, Vec<u8>)>>>,
}
#[async_trait]
impl UdpSession for StackUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let dest_sa = dest.resolve().await?;
        // 首次 send 时打开 socket 并绑定回包通道
        {
            let mut guard = self.rx.lock().await;
            if guard.is_none() {
                let (tx, rx) = mpsc::channel(64);
                self.cmd_tx
                    .send(StackCmd::UdpOpen {
                        id: self.id,
                        port: None,
                        rx_tx: tx,
                    })
                    .await
                    .map_err(|_| anyhow!("ip stack closed"))?;
                *guard = Some(rx);
            }
        }
        self.cmd_tx
            .send(StackCmd::UdpSend {
                id: self.id,
                dest: dest_sa,
                data: data.to_vec(),
            })
            .await
            .map_err(|_| anyhow!("ip stack closed"))
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut guard = self.rx.lock().await;
        let rx = guard
            .as_mut()
            .ok_or_else(|| anyhow!("udp session not opened (send first)"))?;
        rx.recv().await.ok_or_else(|| anyhow!("udp session closed"))
    }
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

/// 启动 smoltcp 栈任务。inbound_rx: 隧道收到的 IP 包；outbound_tx: 待隧道发送的 IP 包。
pub(crate) fn spawn_stack(
    local_addrs: Vec<IpAddr>,
    mtu: usize,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
) -> StackHandle {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<StackCmd>(64);
    let handle = StackHandle {
        cmd_tx,
        next_udp: Arc::new(AtomicU32::new(1)),
    };
    tokio::spawn(async move {
        let start = StdInstant::now();
        let mut device = QueueDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        };
        let mut config = IfaceConfig::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            for ip in &local_addrs {
                // /0 前缀：隧道内任意目标都视为可达（无网关概念）
                let _ = addrs.push(IpCidr::new(to_smol_ip(*ip), 0));
            }
        });
        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_conns: HashMap<SocketHandle, TcpConnState> = HashMap::new();
        let mut udp_conns: HashMap<u64, (SocketHandle, mpsc::Sender<(Addr, Vec<u8>)>)> =
            HashMap::new();
        let mut listeners: HashMap<SocketHandle, (u16, mpsc::Sender<BoxStream>)> = HashMap::new();
        let mut next_port: u16 = 40000;
        let mut alloc_port = || {
            next_port = next_port.wrapping_add(1);
            if next_port < 1024 {
                next_port = 40000;
            }
            next_port
        };
        loop {
            // 收命令
            while let Ok(cmd) = cmd_rx.try_recv() {
                match cmd {
                    StackCmd::Tcp { dest, state } => {
                        if tcp_conns.len() >= 512 {
                            continue; // drop state: client sees EOF
                        }
                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        let port = alloc_port();
                        let remote = IpEndpoint::new(to_smol_ip(dest.ip()), dest.port());
                        if sock.connect(iface.context(), remote, port).is_ok() {
                            let h = sockets.add(sock);
                            tcp_conns.insert(h, state);
                        }
                    }
                    StackCmd::UdpOpen { id, port, rx_tx } => {
                        if udp_conns.len() >= 256 || udp_conns.contains_key(&id) {
                            continue;
                        }
                        let rx_buf = udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 64],
                            vec![0u8; 64 * 1024],
                        );
                        let tx_buf = udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 64],
                            vec![0u8; 64 * 1024],
                        );
                        let mut sock = udp::Socket::new(rx_buf, tx_buf);
                        let bind_port = match port {
                            Some(p) => p,
                            None => alloc_port(),
                        };
                        if sock.bind(bind_port).is_ok() {
                            let h = sockets.add(sock);
                            udp_conns.insert(id, (h, rx_tx));
                        }
                    }
                    StackCmd::UdpSend { id, dest, data } => {
                        if let Some((h, _)) = udp_conns.get(&id) {
                            let sock = sockets.get_mut::<udp::Socket>(*h);
                            let remote = IpEndpoint::new(to_smol_ip(dest.ip()), dest.port());
                            let _ = sock.send_slice(&data, remote);
                        }
                    }
                    #[cfg(test)]
                    StackCmd::Listen { port, tx } => {
                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        if sock.listen(port).is_ok() {
                            let h = sockets.add(sock);
                            listeners.insert(h, (port, tx));
                        }
                    }
                }
            }
            // 收隧道 IP 包
            let mut inbound_closed = false;
            loop {
                if device.rx.len() >= 256 {
                    break; // leave in channel: backpressure
                }
                match inbound_rx.try_recv() {
                    Ok(pkt) => device.rx.push_back(pkt),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        inbound_closed = true;
                        break;
                    }
                }
            }
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            iface.poll(now, &mut device, &mut sockets);
            // 发出 IP 包
            while let Some(pkt) = device.tx.pop_front() {
                if let Err(e) = outbound_tx.try_send(pkt) {
                    // Put it back: dropping here loses the packet
                    // and (for SYN/FIN) can hang the flow.
                    device.tx.push_front(e.into_inner());
                    break;
                }
            }
            if outbound_tx.is_closed()
                || (inbound_closed && device.rx.is_empty() && device.tx.is_empty())
            {
                break;
            }
            // TCP 连接数据桥接
            let mut dead = Vec::new();
            for (h, state) in tcp_conns.iter_mut() {
                // app -> pending
                while state.pending_to_stack.len() < 64 * 1024 {
                    match state.from_app.try_recv() {
                        Ok(data) => state.pending_to_stack.extend(data),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            state.app_closed = true;
                            break;
                        }
                    }
                }
                let sock = sockets.get_mut::<tcp::Socket>(*h);
                // pending -> stack
                if sock.can_send() && !state.pending_to_stack.is_empty() {
                    let buf: Vec<u8> = state
                        .pending_to_stack
                        .iter()
                        .take(16 * 1024)
                        .copied()
                        .collect();
                    if let Ok(n) = sock.send_slice(&buf) {
                        state.pending_to_stack.drain(..n);
                    }
                }
                if state.app_closed
                    && state.pending_to_stack.is_empty()
                    && sock.state() != tcp::State::Closed
                    && sock.state() != tcp::State::Listen
                {
                    sock.close();
                }
                if state.app_closed && state.to_app.is_closed() {
                    sock.abort();
                }
                // stack -> pending_to_app
                if sock.can_recv() && state.pending_to_app.is_empty() {
                    let mut buf = vec![0u8; 16384];
                    if let Ok(n) = sock.recv_slice(&mut buf) {
                        if n > 0 {
                            state.pending_to_app.extend(&buf[..n]);
                        }
                    }
                }
                // pending_to_app -> app
                if !state.pending_to_app.is_empty() {
                    let data: Vec<u8> = state.pending_to_app.iter().copied().collect();
                    match state.to_app.try_send(data) {
                        Ok(()) => state.pending_to_app.clear(),
                        Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            sock.abort();
                        }
                    }
                }
                if sock.state() == tcp::State::Closed {
                    dead.push(*h);
                }
            }
            for h in dead {
                tcp_conns.remove(&h);
                sockets.remove(h);
            }
            // 监听 accept
            let mut accepted = Vec::new();
            for (h, (port, _tx)) in listeners.iter() {
                let sock = sockets.get_mut::<tcp::Socket>(*h);
                if sock.is_active() && sock.state() != tcp::State::Listen {
                    accepted.push((*h, *port));
                }
            }
            for (h, port) in accepted {
                if let Some((_p, tx)) = listeners.remove(&h) {
                    let (state, client) = TcpConnState::new();
                    tcp_conns.insert(h, state);
                    let _ = tx.try_send(Box::pin(client) as BoxStream);
                    // 重新监听同端口
                    let rx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                    let tx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                    if sock.listen(port).is_ok() {
                        let nh = sockets.add(sock);
                        listeners.insert(nh, (port, tx));
                    }
                }
            }
            // UDP 回包; reap sessions whose owner dropped them
            // (socket + buffers freed, handle not leaked on wrap).
            let dead_udp: Vec<u64> = udp_conns
                .iter()
                .filter(|(_, (_, tx))| tx.is_closed())
                .map(|(id, _)| *id)
                .collect();
            for id in dead_udp {
                if let Some((h, _tx)) = udp_conns.remove(&id) {
                    sockets.remove(h);
                }
            }
            for (_id, (h, tx)) in udp_conns.iter() {
                let sock = sockets.get_mut::<udp::Socket>(*h);
                while let Ok((data, meta)) = sock.recv() {
                    let src = match meta.endpoint.addr {
                        IpAddress::Ipv4(v4) => SocketAddr::from((v4, meta.endpoint.port)),
                        IpAddress::Ipv6(v6) => SocketAddr::from((v6, meta.endpoint.port)),
                    };
                    let _ = tx.try_send((Addr::Socket(src), data.to_vec()));
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    handle
}

// ================= WireGuard =================

fn b64_key(s: &str) -> Result<[u8; 32]> {
    use base64::Engine;
    let v = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| anyhow!("bad base64 key: {e}"))?;
    v.try_into().map_err(|_| anyhow!("key must be 32 bytes"))
}

#[derive(Clone)]
struct WgPeer {
    public_key: [u8; 32],
    endpoint: Addr,
    allowed_ips: Vec<(IpAddr, u8)>,
    preshared_key: Option<[u8; 32]>,
    keepalive: Option<u16>,
}
pub(crate) fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    if let Some((ip, prefix)) = s.split_once('/') {
        Some((ip.parse().ok()?, prefix.parse().ok()?))
    } else {
        let ip: IpAddr = s.parse().ok()?;
        Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
    }
}
fn cidr_contains(net: &(IpAddr, u8), ip: IpAddr) -> bool {
    match (net.0, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u32::MAX << (32 - net.1.min(32))
            };
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u128::MAX << (128 - net.1.min(128))
            };
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

struct WgOutbound {
    tag: String,
    private_key: [u8; 32],
    peers: Vec<WgPeer>,
    local_addrs: Vec<IpAddr>,
    mtu: usize,
    reserved: [u8; 3],
    listen_port: u16,
    stack: Mutex<Option<StackHandle>>,
}

impl WgOutbound {
    fn peer_for(&self, dest: &Addr) -> Result<&WgPeer> {
        if let Addr::Socket(sa) = dest {
            for p in &self.peers {
                if p.allowed_ips.is_empty()
                    || p.allowed_ips.iter().any(|n| cidr_contains(n, sa.ip()))
                {
                    return Ok(p);
                }
            }
            bail!("wireguard: dest {dest} not in any peer allowed_ips");
        }
        Ok(&self.peers[0])
    }
    async fn stack(&self, dest: &Addr) -> Result<StackHandle> {
        let mut guard = self.stack.lock().await;
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        let peer = self.peer_for(dest)?.clone();
        let endpoint = peer.endpoint.resolve().await?;
        let bind: SocketAddr = if endpoint.is_ipv6() {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, self.listen_port))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.listen_port))
        };
        let udp = Arc::new(tokio::net::UdpSocket::bind(bind).await?);
        udp.connect(endpoint).await?;
        let tunn = Arc::new(std::sync::Mutex::new(
            boringtun::noise::Tunn::new(
                boringtun::x25519::StaticSecret::from(self.private_key),
                boringtun::x25519::PublicKey::from(peer.public_key),
                peer.preshared_key,
                peer.keepalive,
                rand::random(),
                None,
            )
            .map_err(|e| anyhow!("boringtun: {e}"))?,
        ));
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256); // 隧道 -> 栈 (IP包)
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256); // 栈 -> 隧道 (IP包)
        let reserved = self.reserved;
        // 发送任务：IP包 -> encapsulate -> UDP；并定时 keepalive/握手重试
        {
            let udp = udp.clone();
            let tunn = tunn.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tokio::select! {
                        pkt = out_rx.recv() => {
                            let Some(pkt) = pkt else { break };
                            let mut dst = vec![0u8; pkt.len() + 64];
                            let res = {
                                let mut t = tunn.lock().unwrap();
                                match t.encapsulate(&pkt, &mut dst) {
                                    boringtun::noise::TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                                    _ => None,
                                }
                            };
                            if let Some(mut b) = res {
                                if b.len() >= 4 { b[1..4].copy_from_slice(&reserved); }
                                let _ = udp.send(&b).await;
                            }
                        }
                        _ = tick.tick() => {
                            // 触发握手/keepalive：encapsulate 空包
                            let mut dst = vec![0u8; 256];
                            let res = {
                                let mut t = tunn.lock().unwrap();
                                match t.encapsulate(&[], &mut dst) {
                                    boringtun::noise::TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                                    _ => None,
                                }
                            };
                            if let Some(mut b) = res {
                                if b.len() >= 4 { b[1..4].copy_from_slice(&reserved); }
                                let _ = udp.send(&b).await;
                            }
                        }
                    }
                }
            });
        }
        // 接收任务：UDP -> decapsulate -> IP包给栈；握手响应回发
        {
            let udp = udp.clone();
            let tunn = tunn.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match udp.recv(&mut buf).await {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    let mut datagram = buf[..n].to_vec();
                    if datagram.len() >= 4 {
                        datagram[1..4].copy_from_slice(&[0, 0, 0]);
                    }
                    let mut dst = vec![0u8; 65536];
                    let mut first = true;
                    loop {
                        let res = {
                            let mut t = tunn.lock().unwrap();
                            let input: &[u8] = if first { &datagram } else { &[] };
                            match t.decapsulate(None, input, &mut dst) {
                                boringtun::noise::TunnResult::WriteToNetwork(b) => {
                                    (Some(b.to_vec()), None, true)
                                }
                                boringtun::noise::TunnResult::WriteToTunnelV4(b, _) => {
                                    (None, Some(b.to_vec()), true)
                                }
                                boringtun::noise::TunnResult::WriteToTunnelV6(b, _) => {
                                    (None, Some(b.to_vec()), true)
                                }
                                _ => (None, None, false),
                            }
                        };
                        first = false;
                        if let Some(mut b) = res.0 {
                            if b.len() >= 4 {
                                b[1..4].copy_from_slice(&reserved);
                            }
                            let _ = udp.send(&b).await;
                        }
                        if let Some(pkt) = res.1 {
                            if !pkt.is_empty() {
                                let _ = in_tx.send(pkt).await;
                            }
                        }
                        if !res.2 {
                            break;
                        }
                    }
                }
            });
        }
        let stack = spawn_stack(self.local_addrs.clone(), self.mtu, in_rx, out_tx);
        *guard = Some(stack.clone());
        Ok(stack)
    }
}

#[async_trait]
impl Outbound for WgOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "wireguard"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let stack = self.stack(dest).await?;
        let sa = dest.resolve().await?;
        stack.dial_tcp(sa).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let stack = self.stack(dest).await?;
        Ok(Box::new(stack.dial_udp().await?))
    }
}

fn parse_wireguard(v: &Value) -> Result<OutboundRef> {
    let tag = core::tag_of(v);
    let private_key = b64_key(
        core::s(v, "private_key").ok_or_else(|| anyhow!("wireguard missing private_key"))?,
    )?;
    let mut local_addrs: Vec<IpAddr> = Vec::new();
    for key in ["local_address", "address"] {
        for a in core::arr(v, key) {
            if let Some(s) = a.as_str() {
                if let Some((ip, _)) = parse_cidr(s) {
                    local_addrs.push(ip);
                }
            }
        }
        if let Some(s) = core::s(v, key) {
            if let Some((ip, _)) = parse_cidr(s) {
                local_addrs.push(ip);
            }
        }
    }
    if local_addrs.is_empty() {
        local_addrs.push("10.0.0.2".parse().unwrap());
    }
    let mut peers = Vec::new();
    for p in core::arr(v, "peers") {
        let public_key = b64_key(
            core::s(p, "public_key").ok_or_else(|| anyhow!("wg peer missing public_key"))?,
        )?;
        let endpoint = if let Some(ep) = core::s(p, "endpoint") {
            // "host:port"
            let (h, port) = ep
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("bad wg endpoint"))?;
            let port: u16 = port.parse()?;
            match h.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
                Ok(ip) => Addr::Socket(SocketAddr::new(ip, port)),
                Err(_) => Addr::Domain(h.to_string(), port),
            }
        } else if core::s(p, "address").is_some() {
            let host = core::s(p, "address").unwrap();
            let port = core::u(p, "port").unwrap_or(51820) as u16;
            match host.parse::<IpAddr>() {
                Ok(ip) => Addr::Socket(SocketAddr::new(ip, port)),
                Err(_) => Addr::Domain(host.to_string(), port),
            }
        } else {
            bail!("wg peer missing endpoint/address");
        };
        let allowed_ips = core::arr(p, "allowed_ips")
            .iter()
            .filter_map(|a| a.as_str().and_then(parse_cidr))
            .collect();
        peers.push(WgPeer {
            public_key,
            endpoint,
            allowed_ips,
            preshared_key: core::s(p, "pre_shared_key").map(b64_key).transpose()?,
            keepalive: core::u(p, "persistent_keepalive_interval").map(|n| n as u16),
        });
    }
    if peers.is_empty() {
        // 旧式 outbound 形态：peer_public_key + server/server_port
        let public_key = b64_key(
            core::s(v, "peer_public_key")
                .ok_or_else(|| anyhow!("wireguard missing peer_public_key/peers"))?,
        )?;
        peers.push(WgPeer {
            public_key,
            endpoint: core::server_addr(v)?,
            allowed_ips: core::arr(v, "allowed_ips")
                .iter()
                .filter_map(|a| a.as_str().and_then(parse_cidr))
                .collect(),
            preshared_key: core::s(v, "pre_shared_key").map(b64_key).transpose()?,
            keepalive: core::u(v, "persistent_keepalive_interval").map(|n| n as u16),
        });
    }
    let mut reserved = [0u8; 3];
    if let Some(arr) = v.get("reserved").and_then(|r| r.as_array()) {
        for (i, x) in arr.iter().take(3).enumerate() {
            reserved[i] = x.as_u64().unwrap_or(0) as u8;
        }
    }
    Ok(Arc::new(WgOutbound {
        tag,
        private_key,
        peers,
        local_addrs,
        mtu: core::u(v, "mtu").unwrap_or(1280) as usize,
        reserved,
        listen_port: core::u(v, "listen_port").unwrap_or(0) as u16,
        stack: Mutex::new(None),
    }))
}

// ================= OpenVPN client =================
//
// 控制通道包（UDP）：
//   [opcode<<3|key_id][session_id 8B][ack 数组: count u8 + packet_id u32BE* + remote_session_id 8B(有ack时)]
//   [packet_id u32BE][payload]
// tls-auth 在 opcode 后插入：[HMAC-SHA1 20B][packet_id u32BE][timestamp u32BE]，HMAC 覆盖其后全部。
// 数据通道 P_DATA_V2：[opcode 9<<3|key_id][peer_id 3B][packet_id u32BE][AES-256-GCM 密文+tag]
//   nonce = packet_id BE || implicit_iv(8B)，AAD = 头部字节 || packet_id BE。

const OVPN_P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
const OVPN_P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
const OVPN_P_CONTROL_V1: u8 = 4;
const OVPN_P_ACK_V1: u8 = 5;
const OVPN_P_DATA_V2: u8 = 9;

fn parse_static_key(text: &str) -> Result<[u8; 256]> {
    let mut hex_str = String::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.contains("BEGIN OpenVPN Static key") {
            inside = true;
            continue;
        }
        if line.contains("END OpenVPN Static key") {
            break;
        }
        if inside {
            hex_str.push_str(line);
        }
    }
    if hex_str.is_empty() {
        // 也接受纯 hex
        hex_str = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    }
    let bytes = hex::decode(hex_str.trim()).map_err(|e| anyhow!("static key hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("static key must be 256 bytes"))
}

#[derive(Clone)]
enum OvpnTlsWrap {
    None,
    Auth { key: [u8; 256], direction: u8 },
    Crypt { key: [u8; 256] },
}
impl OvpnTlsWrap {
    fn hmac_key(&self, sending: bool) -> Option<&[u8]> {
        match self {
            OvpnTlsWrap::Auth { key, direction } => {
                // 静态密钥 4x64 分块：[cipher0, hmac0, cipher1, hmac1]
                // key_direction=1 的客户端发送用块组 1、接收用块组 0（尽力，未互通验证）
                let group = if sending { *direction } else { 1 - *direction };
                let start = group as usize * 128 + 64;
                Some(&key[start..start + 64])
            }
            _ => None,
        }
    }
    /// 给控制包加 tls-auth/tls-crypt 包装。packet_id/timestamp 仅 tls-auth 用。
    fn wrap(&self, packet_id: u32, plain: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, Mac};
        match self {
            OvpnTlsWrap::None => plain.to_vec(),
            OvpnTlsWrap::Auth { .. } => {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                let mut body = Vec::new();
                body.extend_from_slice(&packet_id.to_be_bytes());
                body.extend_from_slice(&ts.to_be_bytes());
                body.extend_from_slice(&plain[1..]); // session_id 起
                let mut mac =
                    Hmac::<sha1::Sha1>::new_from_slice(self.hmac_key(true).unwrap()).unwrap();
                mac.update(&body);
                let tag = mac.finalize().into_bytes();
                let mut out = vec![plain[0]];
                out.extend_from_slice(&tag);
                out.extend_from_slice(&body);
                out
            }
            OvpnTlsWrap::Crypt { key } => {
                // 尽力实现：[opcode][session_id][HMAC-SHA256 32B][CTR 加密(packet_id|ts|其余)]
                // 密钥取静态密钥前/后半（发送用后半），IV = HMAC 前 16B。未互通验证。
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                let mut inner = Vec::new();
                inner.extend_from_slice(&packet_id.to_be_bytes());
                inner.extend_from_slice(&ts.to_be_bytes());
                inner.extend_from_slice(&plain[9..]); // ack 数组起
                let hmac_key = &key[128 + 64..128 + 128];
                let cipher_key = &key[128..128 + 32];
                let mut mac = Hmac::<sha2::Sha256>::new_from_slice(hmac_key).unwrap();
                mac.update(&plain[..9]); // opcode+session_id
                mac.update(&inner);
                let tag = mac.finalize().into_bytes();
                let mut enc = inner.clone();
                ovpn_ctr_xform(cipher_key, &tag[..16], &mut enc);
                let mut out = Vec::new();
                out.extend_from_slice(&plain[..9]);
                out.extend_from_slice(&tag);
                out.extend_from_slice(&enc);
                out
            }
        }
    }
    fn unwrap(&self, packet: &[u8]) -> Result<Vec<u8>> {
        use hmac::{Hmac, Mac};
        match self {
            OvpnTlsWrap::None => Ok(packet.to_vec()),
            OvpnTlsWrap::Auth { .. } => {
                if packet.len() < 1 + 20 + 8 {
                    bail!("tls-auth packet too short");
                }
                let tag = &packet[1..21];
                let body = &packet[21..];
                let mut mac =
                    Hmac::<sha1::Sha1>::new_from_slice(self.hmac_key(false).unwrap()).unwrap();
                mac.update(body);
                mac.verify_slice(tag)
                    .map_err(|_| anyhow!("tls-auth HMAC mismatch"))?;
                let mut out = vec![packet[0]];
                out.extend_from_slice(&body[8..]); // 去 packet_id+timestamp
                Ok(out)
            }
            OvpnTlsWrap::Crypt { key } => {
                if packet.len() < 9 + 32 + 8 {
                    bail!("tls-crypt packet too short");
                }
                let tag = &packet[9..41];
                let mut inner = packet[41..].to_vec();
                let cipher_key = &key[..32];
                ovpn_ctr_xform(cipher_key, &tag[..16], &mut inner);
                let hmac_key = &key[64..128];
                let mut mac = Hmac::<sha2::Sha256>::new_from_slice(hmac_key).unwrap();
                mac.update(&packet[..9]);
                mac.update(&inner);
                mac.verify_slice(tag)
                    .map_err(|_| anyhow!("tls-crypt HMAC mismatch"))?;
                let mut out = Vec::new();
                out.extend_from_slice(&packet[..9]);
                out.extend_from_slice(&inner[8..]);
                Ok(out)
            }
        }
    }
}
fn ovpn_ctr_xform(key: &[u8], iv: &[u8], data: &mut [u8]) {
    use aes::cipher::{KeyIvInit, StreamCipher};
    type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
    let mut cipher = Aes256Ctr::new_from_slices(key, iv).expect("aes ctr key/iv");
    cipher.apply_keystream(data);
}

/// OpenVPN PRF（TLS 1.0 风格 MD5+SHA1 P_hash XOR）
fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..16].copy_from_slice(&md5::compute(key).0);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = md5::compute(&inner).0;
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&inner_hash);
    md5::compute(&outer).0
}
fn ovpn_prf(secret: &[u8], label: &str, seed: &[u8], out_len: usize) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    fn p_hash<F: Fn(&[u8], &[u8]) -> Vec<u8>>(
        mac_fn: F,
        secret: &[u8],
        seed: &[u8],
        out_len: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut a = mac_fn(secret, seed);
        while out.len() < out_len {
            let mut data = a.clone();
            data.extend_from_slice(seed);
            out.extend_from_slice(&mac_fn(secret, &data));
            a = mac_fn(secret, &a);
        }
        out.truncate(out_len);
        out
    }
    let mut full_seed = label.as_bytes().to_vec();
    full_seed.extend_from_slice(seed);
    let half = (secret.len() + 1) / 2;
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let a = p_hash(|k, d| hmac_md5(k, d).to_vec(), s1, &full_seed, out_len);
    let b = p_hash(
        |k, d| {
            let mut mac = Hmac::<sha1::Sha1>::new_from_slice(k).unwrap();
            mac.update(d);
            mac.finalize().into_bytes().to_vec()
        },
        s2,
        &full_seed,
        out_len,
    );
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

struct OvpnDataKeys {
    send_key: [u8; 32],
    send_hmac: [u8; 64],
    send_iv: [u8; 8],
    recv_key: [u8; 32],
    recv_hmac: [u8; 64],
    recv_iv: [u8; 8],
    peer_id: u32,
    cbc: bool,
}
fn ovpn_derive_keys(
    pre_master: &[u8; 48],
    client_r1: &[u8; 32],
    server_r1: &[u8; 32],
    client_r2: &[u8; 32],
    server_r2: &[u8; 32],
    client_session: &[u8; 8],
    server_session: &[u8; 8],
) -> OvpnDataKeys {
    let mut seed = Vec::new();
    seed.extend_from_slice(client_r1);
    seed.extend_from_slice(server_r1);
    let master = ovpn_prf(pre_master, "OpenVPN master secret", &seed, 48);
    let mut seed2 = Vec::new();
    seed2.extend_from_slice(client_r2);
    seed2.extend_from_slice(server_r2);
    seed2.extend_from_slice(client_session);
    seed2.extend_from_slice(server_session);
    // key expansion: 4x64 [send_cipher, send_hmac, recv_cipher, recv_hmac]
    let keys = ovpn_prf(&master, "OpenVPN key expansion", &seed2, 256);
    let mut send_key = [0u8; 32];
    send_key.copy_from_slice(&keys[0..32]);
    let mut send_hmac = [0u8; 64];
    send_hmac.copy_from_slice(&keys[64..128]);
    let mut send_iv = [0u8; 8];
    send_iv.copy_from_slice(&keys[64..72]);
    let mut recv_key = [0u8; 32];
    recv_key.copy_from_slice(&keys[128..160]);
    let mut recv_hmac = [0u8; 64];
    recv_hmac.copy_from_slice(&keys[192..256]);
    let mut recv_iv = [0u8; 8];
    recv_iv.copy_from_slice(&keys[192..200]);
    OvpnDataKeys {
        send_key,
        send_hmac,
        send_iv,
        recv_key,
        recv_hmac,
        recv_iv,
        peer_id: 0,
        cbc: false,
    }
}
fn ovpn_cbc_xform(key: &[u8], iv: &[u8; 16], data: &mut [u8], encrypt: bool) {
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    let cipher = aes::Aes128::new_from_slice(&key[..16]).unwrap();
    let mut prev = *iv;
    for chunk in data.chunks_mut(16) {
        if chunk.len() < 16 {
            break;
        }
        let mut block = aes::Block::clone_from_slice(chunk);
        if encrypt {
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            cipher.encrypt_block(&mut block);
            prev.copy_from_slice(&block);
            chunk.copy_from_slice(&block);
        } else {
            let ct = *chunk.first_chunk::<16>().unwrap();
            cipher.decrypt_block(&mut block);
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            prev = ct;
            chunk.copy_from_slice(&block);
        }
    }
}
fn ovpn_data_encrypt(keys: &OvpnDataKeys, packet_id: u32, ip_pkt: &[u8]) -> Vec<u8> {
    if keys.cbc {
        // P_DATA_V1 CBC: [opcode 6<<3][HMAC-SHA1 20B][packet_id][IV 16B][AES-128-CBC]
        use hmac::{Hmac, Mac};
        let iv: [u8; 16] = rand::random();
        let mut plain = Vec::with_capacity(4 + ip_pkt.len() + 16);
        plain.extend_from_slice(&packet_id.to_be_bytes());
        plain.extend_from_slice(ip_pkt);
        let pad = 16 - (plain.len() % 16);
        plain.extend(std::iter::repeat_n(pad as u8, pad));
        ovpn_cbc_xform(&keys.send_key, &iv, &mut plain, true);
        let mut body = Vec::new();
        body.extend_from_slice(&iv);
        body.extend_from_slice(&plain);
        let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&keys.send_hmac[..20]).unwrap();
        mac.update(&body);
        let tag = mac.finalize().into_bytes();
        let mut out = vec![6 << 3];
        out.extend_from_slice(&tag);
        out.extend_from_slice(&body);
        return out;
    }
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    let mut header = vec![OVPN_P_DATA_V2 << 3];
    header.extend_from_slice(&keys.peer_id.to_be_bytes()[1..]); // peer_id 3B
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
    nonce[4..].copy_from_slice(&keys.send_iv);
    let mut aad = header.clone();
    aad.extend_from_slice(&packet_id.to_be_bytes());
    let cipher = Aes256Gcm::new_from_slice(&keys.send_key).unwrap();
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ip_pkt,
                aad: &aad,
            },
        )
        .unwrap_or_default();
    let mut out = header;
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.extend_from_slice(&ct);
    out
}
fn ovpn_data_decrypt(keys: &OvpnDataKeys, packet: &[u8]) -> Result<Vec<u8>> {
    if keys.cbc {
        use hmac::{Hmac, Mac};
        // [opcode][HMAC 20B][IV 16B][ct(pid+payload)]
        if packet.len() < 1 + 20 + 16 + 16 {
            bail!("cbc data packet too short");
        }
        let tag = &packet[1..21];
        let body = &packet[21..];
        let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&keys.recv_hmac[..20]).unwrap();
        mac.update(body);
        mac.verify_slice(tag)
            .map_err(|_| anyhow!("openvpn cbc HMAC mismatch"))?;
        let iv: [u8; 16] = body[0..16].try_into().unwrap();
        let mut plain = body[16..].to_vec();
        if plain.len() % 16 != 0 {
            bail!("cbc ct not block aligned");
        }
        ovpn_cbc_xform(&keys.recv_key, &iv, &mut plain, false);
        let pad = *plain.last().unwrap_or(&0) as usize;
        if pad == 0 || pad > 16 || pad > plain.len() {
            bail!("cbc bad padding");
        }
        plain.truncate(plain.len() - pad);
        if plain.len() < 4 {
            bail!("cbc plain too short");
        }
        return Ok(plain[4..].to_vec());
    }
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    // P_DATA_V2: [opcode][peer_id 3B][packet_id 4B][ct]; P_DATA_V1: [opcode][packet_id 4B][ct]
    let hdr_len = if packet.first().map(|b| b >> 3) == Some(6) {
        5
    } else {
        8
    };
    if packet.len() < hdr_len {
        bail!("data packet too short");
    }
    let packet_id = u32::from_be_bytes(packet[hdr_len - 4..hdr_len].try_into().unwrap());
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
    nonce[4..].copy_from_slice(&keys.recv_iv);
    let aad = &packet[..hdr_len];
    let cipher = Aes256Gcm::new_from_slice(&keys.recv_key).unwrap();
    cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &packet[hdr_len..],
                aad,
            },
        )
        .map_err(|_| anyhow!("openvpn data decrypt failed"))
}

struct OvpnOutbound {
    tag: String,
    server: Addr,
    username: String,
    password: String,
    wrap: OvpnTlsWrap,
    ca_pem: Option<String>,
    cert_pem: Option<String>,
    key_pem: Option<String>,
    server_name: Option<String>,
    cipher: String,
    auth: String,
    tcp: bool,
    mtu: usize,
    stack: Mutex<Option<StackHandle>>,
}

fn parse_pem_private_key(pem: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    use base64::Engine;
    for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"] {
        let begin = format!("-----BEGIN {label}-----");
        if let Some(block) = pem.split(&begin).nth(1) {
            let body: String = block
                .split(&format!("-----END {label}-----"))
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let der = base64::engine::general_purpose::STANDARD.decode(body)?;
            return Ok(match label {
                "RSA PRIVATE KEY" => rustls::pki_types::PrivateKeyDer::Pkcs1(der.into()),
                "EC PRIVATE KEY" => rustls::pki_types::PrivateKeyDer::Sec1(der.into()),
                _ => rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
            });
        }
    }
    bail!("no PEM private key found")
}

/// OpenVPN 默认只验 CA 链（remote-cert-tls），不验主机名（除非
/// verify-x509-name）。rustls 默认验名会对 IP 节点误拒，故自定义：
/// webpki 验链，名称仅在配置 server_name 时验。
#[derive(Debug)]
struct OvpnServerVerifier {
    anchors: Vec<rustls::pki_types::TrustAnchor<'static>>,
    verify_name: Option<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}
impl rustls::client::danger::ServerCertVerifier for OvpnServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let ee = webpki::EndEntityCert::try_from(end_entity).map_err(|e| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(e),
            )))
        })?;
        ee.verify_for_usage(
            self.provider.signature_verification_algorithms.all,
            &self.anchors,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(e),
            )))
        })?;
        if let Some(name) = &self.verify_name {
            let sn = rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|_| rustls::Error::General("openvpn server_name invalid".into()))?;
            ee.verify_is_valid_for_subject_name(&sn).map_err(|e| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::Other(
                    rustls::OtherError(Arc::new(e)),
                ))
            })?;
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// OpenVPN 池的客户端证书常为旧版 X.509，rustls with_client_auth_cert 的
/// 版本校验会拒绝；自定义 resolver 直接提供证书链，不做本地版本校验。
#[derive(Debug)]
struct OvpnCertResolver(Arc<rustls::sign::CertifiedKey>);
impl rustls::client::ResolvesClientCert for OvpnCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

#[derive(Default)]
struct OvpnCtrlState {
    next_expected: u32,
    buffer: std::collections::BTreeMap<u32, Vec<u8>>,
}
type OvpnAckCtx = (
    mpsc::Sender<Vec<u8>>,
    [u8; 8],
    OvpnTlsWrap,
    Arc<std::sync::atomic::AtomicU32>,
);

#[allow(clippy::too_many_arguments)]
async fn handle_ovpn_packet(
    packet: &[u8],
    wrap: &OvpnTlsWrap,
    server_session: &Arc<Mutex<[u8; 8]>>,
    pending_acks: &Arc<Mutex<Vec<u32>>>,
    unacked: &Arc<Mutex<HashMap<u32, Vec<u8>>>>,
    data_keys: &Arc<Mutex<Option<Arc<OvpnDataKeys>>>>,
    ctrl_in_tx: &mpsc::Sender<Vec<u8>>,
    data_in_tx: &mpsc::Sender<Vec<u8>>,
    ctrl_state: &Arc<Mutex<OvpnCtrlState>>,
    ack_ctx: &OvpnAckCtx,
) {
    if packet.is_empty() {
        return;
    }
    let opcode = packet[0] >> 3;
    if opcode == OVPN_P_DATA_V2 || opcode == 6 {
        // P_DATA_V2 (9) / P_DATA_V1 (6)
        if let Some(keys) = data_keys.lock().await.clone() {
            if let Ok(ip_pkt) = ovpn_data_decrypt(&keys, packet) {
                let _ = data_in_tx.send(ip_pkt).await;
            }
        }
        return;
    }
    let plain = match wrap.unwrap(packet) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!("openvpn unwrap failed: {e}");
            return;
        }
    };
    if plain.len() < 10 {
        return;
    }
    let opcode = plain[0] >> 3;
    let mut remote_session = [0u8; 8];
    remote_session.copy_from_slice(&plain[1..9]);
    *server_session.lock().await = remote_session;
    let ack_count = plain[9] as usize;
    let mut pos = 10;
    for _ in 0..ack_count {
        if pos + 4 <= plain.len() {
            let ack = u32::from_be_bytes(plain[pos..pos + 4].try_into().unwrap());
            unacked.lock().await.remove(&ack);
            pos += 4;
        }
    }
    if ack_count > 0 {
        pos += 8;
    }
    if opcode == OVPN_P_ACK_V1 {
        return;
    }
    if pos + 4 > plain.len() {
        return;
    }
    let pid = u32::from_be_bytes(plain[pos..pos + 4].try_into().unwrap());
    pos += 4;
    pending_acks.lock().await.push(pid);
    // 立即纯 ACK（仅 UDP；TCP 可靠且 SoftEther 对纯 ACK 敏感）
    if ack_ctx.3.load(Ordering::Relaxed) != u32::MAX {
        let (pkt_tx, client_session, wrap, next_pid) = ack_ctx;
        let ack_pid = next_pid.fetch_add(1, Ordering::Relaxed);
        let mut ack_pkt = vec![OVPN_P_ACK_V1 << 3];
        ack_pkt.extend_from_slice(client_session);
        ack_pkt.push(1);
        ack_pkt.extend_from_slice(&pid.to_be_bytes());
        ack_pkt.extend_from_slice(&remote_session);
        let wrapped = wrap.wrap(ack_pid, &ack_pkt);
        let _ = pkt_tx.send(wrapped).await;
    }
    if opcode == OVPN_P_CONTROL_V1 && pos < plain.len() {
        // 去重 + 按 pid 重排后才喂 TLS
        let mut ready = Vec::new();
        {
            let mut st = ctrl_state.lock().await;
            if pid >= st.next_expected {
                st.buffer
                    .entry(pid)
                    .or_insert_with(|| plain[pos..].to_vec());
            }
            loop {
                let expected = st.next_expected;
                match st.buffer.remove(&expected) {
                    Some(payload) => {
                        ready.push(payload);
                        st.next_expected += 1;
                    }
                    None => break,
                }
            }
        }
        for payload in ready {
            let _ = ctrl_in_tx.send(payload).await;
        }
    } else if opcode == OVPN_P_CONTROL_HARD_RESET_SERVER_V2 {
        // hard reset 占 pid 0，推进期望序号
        let mut st = ctrl_state.lock().await;
        if st.next_expected == 0 {
            st.next_expected = 1;
        }
    }
}

impl OvpnOutbound {
    async fn connect_stack(&self) -> Result<StackHandle> {
        let server_sa = self.server.resolve().await?;
        // 统一包通道：UDP 直接发包；TCP 按 OpenVPN TCP 帧 [u16BE 长度][包] 收发
        let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(512);
        let (ctrl_in_tx, mut ctrl_in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (data_in_tx, mut data_in_rx) = mpsc::channel::<Vec<u8>>(256);
        let tap_state = Arc::new(Mutex::new(TapState::default()));
        let data_keys: Arc<Mutex<Option<Arc<OvpnDataKeys>>>> = Arc::new(Mutex::new(None));
        let server_session = Arc::new(Mutex::new([0u8; 8]));
        let pending_acks = Arc::new(Mutex::new(Vec::<u32>::new()));
        let unacked = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let client_session: [u8; 8] = rand::random();
        let next_pid = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let ctrl_state = Arc::new(Mutex::new(OvpnCtrlState::default()));
        // ACK 的 tls-auth replay pid 独立计数，不能占用控制消息 pid 序号
        let ack_ctx: OvpnAckCtx = (
            pkt_tx.clone(),
            client_session,
            self.wrap.clone(),
            Arc::new(std::sync::atomic::AtomicU32::new(if self.tcp {
                u32::MAX
            } else {
                1_000_000
            })),
        );
        if self.tcp {
            let stream = tokio::time::timeout(
                Duration::from_secs(15),
                tokio::net::TcpStream::connect(server_sa),
            )
            .await
            .map_err(|_| anyhow!("openvpn TCP connect timeout"))??;
            let _ = stream.set_nodelay(true);
            let (mut rd, mut wr) = stream.into_split();
            tokio::spawn(async move {
                while let Some(pkt) = pkt_rx.recv().await {
                    if pkt.len() > u16::MAX as usize {
                        continue;
                    }
                    if wr
                        .write_all(&(pkt.len() as u16).to_be_bytes())
                        .await
                        .is_err()
                        || wr.write_all(&pkt).await.is_err()
                    {
                        break;
                    }
                }
            });
            let wrap = self.wrap.clone();
            let (ss, pa, ua, dk) = (
                server_session.clone(),
                pending_acks.clone(),
                unacked.clone(),
                data_keys.clone(),
            );
            let ctrl_state = ctrl_state.clone();
            let ack_ctx = ack_ctx.clone();
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 2];
                    if rd.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut packet = vec![0u8; len];
                    if rd.read_exact(&mut packet).await.is_err() {
                        break;
                    }
                    handle_ovpn_packet(
                        &packet,
                        &wrap,
                        &ss,
                        &pa,
                        &ua,
                        &dk,
                        &ctrl_in_tx,
                        &data_in_tx,
                        &ctrl_state,
                        &ack_ctx,
                    )
                    .await;
                }
            });
        } else {
            let udp = Arc::new(tokio::net::UdpSocket::bind("0.0.0.0:0").await?);
            udp.connect(server_sa).await?;
            let udp_tx = udp.clone();
            tokio::spawn(async move {
                while let Some(pkt) = pkt_rx.recv().await {
                    let _ = udp_tx.send(&pkt).await;
                }
            });
            let wrap = self.wrap.clone();
            let (ss, pa, ua, dk) = (
                server_session.clone(),
                pending_acks.clone(),
                unacked.clone(),
                data_keys.clone(),
            );
            let ctrl_state = ctrl_state.clone();
            let ack_ctx = ack_ctx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match udp.recv(&mut buf).await {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    handle_ovpn_packet(
                        &buf[..n],
                        &wrap,
                        &ss,
                        &pa,
                        &ua,
                        &dk,
                        &ctrl_in_tx,
                        &data_in_tx,
                        &ctrl_state,
                        &ack_ctx,
                    )
                    .await;
                }
            });
        }
        // 控制包发送闭包
        let send_control = {
            let pkt_tx = pkt_tx.clone();
            let wrap = self.wrap.clone();
            let server_session = server_session.clone();
            let next_pid = next_pid.clone();
            let pending_acks = pending_acks.clone();
            let unacked = unacked.clone();
            move |opcode: u8, payload: Vec<u8>| {
                let pkt_tx = pkt_tx.clone();
                let wrap = wrap.clone();
                let server_session = server_session.clone();
                let next_pid = next_pid.clone();
                let pending_acks = pending_acks.clone();
                let unacked = unacked.clone();
                async move {
                    let pid = next_pid.fetch_add(1, Ordering::Relaxed);
                    let mut acks: Vec<u32> = {
                        let mut g = pending_acks.lock().await;
                        std::mem::take(&mut *g)
                    };
                    acks.sort_unstable();
                    acks.dedup();
                    if acks.len() > 8 {
                        acks = acks.split_off(acks.len() - 8);
                    }
                    let mut pkt = vec![opcode << 3];
                    pkt.extend_from_slice(&client_session);
                    pkt.push(acks.len() as u8);
                    for a in &acks {
                        pkt.extend_from_slice(&a.to_be_bytes());
                    }
                    if !acks.is_empty() {
                        pkt.extend_from_slice(&*server_session.lock().await);
                    }
                    pkt.extend_from_slice(&pid.to_be_bytes());
                    pkt.extend_from_slice(&payload);
                    let wrapped = wrap.wrap(pid, &pkt);
                    unacked.lock().await.insert(pid, wrapped.clone());
                    let _ = pkt_tx.send(wrapped).await;
                    pid
                }
            }
        };

        // TLS 桥：duplex 一端给 rustls，另一端 <-> 控制包 payload
        let (tls_side, bridge_side) = tokio::io::duplex(64 * 1024);

        // 重传未 ack 控制包（TCP 本身可靠，不重传）
        if !self.tcp {
            let pkt_tx = pkt_tx.clone();
            let unacked = unacked.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let pkts: Vec<Vec<u8>> = unacked.lock().await.values().cloned().collect();
                    for p in pkts {
                        let _ = pkt_tx.send(p).await;
                    }
                }
            });
        }
        // bridge: ctrl payload -> duplex; duplex -> ctrl payload
        {
            let send_control = send_control.clone();
            tokio::spawn(async move {
                let (mut br, mut bw) = tokio::io::split(bridge_side);
                let t = tokio::spawn(async move {
                    while let Some(payload) = ctrl_in_rx.recv().await {
                        if bw.write_all(&payload).await.is_err() {
                            break;
                        }
                    }
                });
                let mut buf = vec![0u8; 8192];
                loop {
                    match br.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            send_control(OVPN_P_CONTROL_V1, buf[..n].to_vec()).await;
                        }
                    }
                }
                t.abort();
            });
        }
        // Hard reset
        send_control(OVPN_P_CONTROL_HARD_RESET_CLIENT_V2, Vec::new()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        // TLS client（CA 给了则验，否则 insecure 兜底并在注释标明）
        let provider = Arc::new(crate::tls_util::ring_provider());
        let tls_builder = if let Some(ca) = &self.ca_pem {
            let mut anchors = Vec::new();
            for cert in parse_pem_certs_pub(ca)? {
                let anchor = webpki::anchor_from_trusted_cert(&cert)
                    .map_err(|e| anyhow!("openvpn CA cert: {e:?}"))?
                    .to_owned();
                anchors.push(anchor);
            }
            rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(OvpnServerVerifier {
                    anchors,
                    verify_name: self.server_name.clone(),
                    provider: provider.clone(),
                }))
        } else {
            rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::quic_proto::InsecureVerifier))
        };
        let tls_cfg = match (&self.cert_pem, &self.key_pem) {
            (Some(cert), Some(key)) => {
                let signing_key = provider
                    .key_provider
                    .load_private_key(parse_pem_private_key(key)?)
                    .map_err(|e| anyhow!("openvpn client key: {e}"))?;
                let certified = Arc::new(rustls::sign::CertifiedKey::new(
                    parse_pem_certs_pub(cert)?,
                    signing_key,
                ));
                tls_builder.with_client_cert_resolver(Arc::new(OvpnCertResolver(certified)))
            }
            _ => tls_builder.with_no_client_auth(),
        };
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
        let sni = rustls::pki_types::ServerName::try_from(self.server.host())
            .unwrap_or_else(|_| rustls::pki_types::ServerName::try_from("localhost").unwrap());
        let mut tls =
            tokio::time::timeout(Duration::from_secs(15), connector.connect(sni, tls_side))
                .await
                .map_err(|_| anyhow!("openvpn TLS timeout"))?
                .map_err(|e| anyhow!("openvpn TLS: {e}"))?;

        // key-method-2
        let mut pre_master = [0u8; 48];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut pre_master);
        }
        let client_r1: [u8; 32] = rand::random();
        let client_r2: [u8; 32] = rand::random();
        let proto_name = if self.tcp { "TCPv4_CLIENT" } else { "UDPv4" };
        let keysize = if self.cipher.contains("128") {
            128
        } else {
            256
        };
        let options = format!("V4,dev-type tap,link-mtu 1550,tun-mtu 1500,proto {proto_name},cipher {},auth {},keysize {keysize},key-method 2,tls-client", self.cipher, self.auth);
        let mut key_msg = Vec::new();
        key_msg.extend_from_slice(&0u32.to_be_bytes());
        key_msg.push(2); // key method
        key_msg.extend_from_slice(&pre_master);
        key_msg.extend_from_slice(&client_r1);
        key_msg.extend_from_slice(&client_r2);
        key_msg.extend_from_slice(&(options.len() as u16 + 1).to_be_bytes());
        key_msg.extend_from_slice(options.as_bytes());
        key_msg.push(0);
        key_msg.extend_from_slice(&(self.username.len() as u16 + 1).to_be_bytes());
        key_msg.extend_from_slice(self.username.as_bytes());
        key_msg.push(0);
        key_msg.extend_from_slice(&(self.password.len() as u16 + 1).to_be_bytes());
        key_msg.extend_from_slice(self.password.as_bytes());
        key_msg.push(0);
        let peer_info = format!(
            "IV_VER=2.5.11\nIV_PLAT=linux\nIV_PROTO={}\nIV_CIPHERS={}\nIV_TCPNL=1\n",
            (1 << 1) | (1 << 2) | (1 << 4),
            self.cipher
        );
        key_msg.extend_from_slice(&(peer_info.len() as u16 + 1).to_be_bytes());
        key_msg.extend_from_slice(peer_info.as_bytes());
        key_msg.push(0);
        tls.write_all(&key_msg).await?;

        // 读 server key + PUSH_REPLY（流式累积解析）
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut push_requested = false;
        let (server_r1, server_r2, push) = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    bail!("openvpn server closed during key exchange");
                }
                buf.extend_from_slice(&tmp[..n]);
                tracing::info!(
                    "openvpn key exchange recv {} bytes total {} push={} auth_failed={}",
                    n,
                    buf.len(),
                    buf.windows(10).any(|w| w == b"PUSH_REPLY"),
                    buf.windows(11).any(|w| w == b"AUTH_FAILED")
                );
                if let Some(parsed) = parse_server_key_push(&buf) {
                    return Ok::<_, anyhow::Error>(parsed);
                }
                // server key 已完整但无 PUSH：发 PUSH_REQUEST（标准流程）
                if !push_requested && buf.len() >= 71 {
                    let olen = u16::from_be_bytes(buf[69..71].try_into().unwrap()) as usize;
                    if buf.len() >= 71 + olen {
                        push_requested = true;
                        tls.write_all(b"PUSH_REQUEST\0").await?;
                    }
                }
                if buf.windows(11).any(|w| w == b"AUTH_FAILED") {
                    bail!("openvpn AUTH_FAILED");
                }
            }
        })
        .await
        .map_err(|_| anyhow!("openvpn key exchange timeout"))??;
        tracing::info!("openvpn push: {push}");
        // ifconfig 提取本地 IP
        let local_ip = parse_push_ifconfig(&push).unwrap_or_else(|| "10.8.0.2".parse().unwrap());
        let server_session_now = *server_session.lock().await;
        let mut keys = ovpn_derive_keys(
            &pre_master,
            &client_r1,
            &server_r1,
            &client_r2,
            &server_r2,
            &client_session,
            &server_session_now,
        );
        if let Some(pid) = parse_push_peer_id(&push) {
            keys.peer_id = pid;
        }
        keys.cbc = self.cipher.to_ascii_uppercase().contains("CBC")
            || push.to_ascii_uppercase().contains("CIPHER AES-128-CBC")
            || push.to_ascii_uppercase().contains("CIPHER AES-256-CBC");
        let keys = Arc::new(keys);
        *data_keys.lock().await = Some(keys.clone());
        // 保持 TLS 连接存活（控制通道 ping/renegotiation 未实现）
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                match tls.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    _ => continue,
                }
            }
        });
        // 数据通道发送
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        {
            let pkt_tx = pkt_tx.clone();
            let tap_out = tap_state.clone();
            tokio::spawn(async move {
                let mut pid: u32 = 1;
                while let Some(ip_pkt) = out_rx.recv().await {
                    let payload = {
                        let st = tap_out.lock().await;
                        if st.enabled && !ip_pkt.is_empty() && ip_pkt[0] >> 4 == 4 {
                            let dst = st.gw_mac.unwrap_or([0xff; 6]);
                            let mut f = Vec::with_capacity(14 + ip_pkt.len());
                            f.extend_from_slice(&dst);
                            f.extend_from_slice(&st.mac);
                            f.extend_from_slice(&[0x08, 0x00]);
                            f.extend_from_slice(&ip_pkt);
                            f
                        } else if st.enabled && ip_pkt.len() >= 14 {
                            ip_pkt.clone() // 已是 ethernet 帧（ARP 回复）
                        } else {
                            ip_pkt.clone()
                        }
                    };
                    let pkt = ovpn_data_encrypt(&keys, pid, &payload);
                    pid = pid.wrapping_add(1);
                    let _ = pkt_tx.send(pkt).await;
                }
            });
        }
        let mut local_ip = local_ip;
        let (stack_in_tx, stack_in_rx) = mpsc::channel::<Vec<u8>>(256);
        {
            let tap_fwd = tap_state.clone();
            let out_reply = out_tx.clone();
            tokio::spawn(async move {
                while let Some(frame) = data_in_rx.recv().await {
                    let (enabled, mac, my_ip) = {
                        let st = tap_fwd.lock().await;
                        (st.enabled, st.mac, st.local_ip)
                    };
                    if !enabled {
                        let _ = stack_in_tx.send(frame).await;
                        continue;
                    }
                    if frame.len() < 14 {
                        continue;
                    }
                    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
                    match ethertype {
                        0x0800 => {
                            let ip = &frame[14..];
                            if dhcp_parse(ip, &tap_fwd).await {
                                continue;
                            }
                            let _ = stack_in_tx.send(ip.to_vec()).await;
                        }
                        0x0806 if frame.len() >= 42 => {
                            let arp = &frame[14..42];
                            let oper = u16::from_be_bytes([arp[6], arp[7]]);
                            let sender_mac: [u8; 6] = arp[8..14].try_into().unwrap();
                            let sender_ip = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
                            let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
                            {
                                let mut st = tap_fwd.lock().await;
                                if Some(sender_ip) == st.gateway {
                                    st.gw_mac = Some(sender_mac);
                                }
                            }
                            if oper == 1 && Some(target_ip) == my_ip {
                                let mut f = Vec::with_capacity(42);
                                f.extend_from_slice(&sender_mac);
                                f.extend_from_slice(&mac);
                                f.extend_from_slice(&[0x08, 0x06]);
                                let mut a = arp.to_vec();
                                a[6] = 0;
                                a[7] = 2;
                                a[8..14].copy_from_slice(&mac);
                                a[14..18].copy_from_slice(&target_ip.octets());
                                a[18..24].copy_from_slice(&sender_mac);
                                a[24..28].copy_from_slice(&sender_ip.octets());
                                f.extend_from_slice(&a);
                                let _ = out_reply.send(f).await;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
        if parse_push_ifconfig(&push).is_none() {
            // TAP 模式（SoftEther/VPN Gate）：DHCP 取址 + ARP 网关
            let mac: [u8; 6] = {
                let mut m = [0u8; 6];
                m[0] = 0x02;
                m[1..].copy_from_slice(&rand::random::<[u8; 5]>());
                m
            };
            {
                let mut st = tap_state.lock().await;
                st.enabled = true;
                st.mac = mac;
            }
            let xid: u32 = rand::random();
            let mut offered = None;
            for _ in 0..3 {
                let _ = out_tx.send(dhcp_packet(mac, xid, 1, None, None)).await;
                for _ in 0..50 {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    if let Some(o) = tap_state.lock().await.dhcp_offer {
                        offered = Some(o);
                        break;
                    }
                }
                if offered.is_some() {
                    break;
                }
            }
            let (ip, server_id, gateway) =
                offered.ok_or_else(|| anyhow!("openvpn tap DHCP offer timeout"))?;
            {
                let mut st = tap_state.lock().await;
                st.local_ip = Some(ip);
                st.gateway = gateway;
            }
            let _ = out_tx
                .send(dhcp_packet(mac, xid, 3, Some(ip), Some(server_id)))
                .await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            if let Some(gw) = gateway {
                for _ in 0..3 {
                    let mut f = Vec::with_capacity(42);
                    f.extend_from_slice(&[0xff; 6]);
                    f.extend_from_slice(&mac);
                    f.extend_from_slice(&[0x08, 0x06]);
                    f.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 1]);
                    f.extend_from_slice(&mac);
                    f.extend_from_slice(&ip.octets());
                    f.extend_from_slice(&[0; 6]);
                    f.extend_from_slice(&gw.octets());
                    let _ = out_tx.send(f).await;
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    if tap_state.lock().await.gw_mac.is_some() {
                        break;
                    }
                }
            }
            local_ip = IpAddr::V4(ip);
            tracing::info!("openvpn tap dhcp ip={ip} gateway={gateway:?}");
        }
        Ok(spawn_stack(vec![local_ip], self.mtu, stack_in_rx, out_tx))
    }
    async fn stack(&self) -> Result<StackHandle> {
        let mut guard = self.stack.lock().await;
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        let s = self.connect_stack().await?;
        *guard = Some(s.clone());
        Ok(s)
    }
}

#[derive(Default)]
struct TapState {
    enabled: bool,
    mac: [u8; 6],
    gw_mac: Option<[u8; 6]>,
    local_ip: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    dhcp_offer: Option<(Ipv4Addr, Ipv4Addr, Option<Ipv4Addr>)>,
}

fn dhcp_packet(
    mac: [u8; 6],
    xid: u32,
    msg_type: u8,
    requested: Option<Ipv4Addr>,
    server: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut bootp = vec![0u8; 236];
    bootp[0] = 1;
    bootp[1] = 1;
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10] = 0x80; // broadcast flag
    if let Some(ip) = requested {
        bootp[12..16].copy_from_slice(&ip.octets());
    }
    bootp[28..34].copy_from_slice(&mac);
    let mut opts = vec![99, 130, 83, 99, 53, 1, msg_type, 55, 4, 1, 3, 6, 15];
    if let Some(ip) = requested {
        opts.extend_from_slice(&[50, 4]);
        opts.extend_from_slice(&ip.octets());
    }
    if let Some(srv) = server {
        opts.extend_from_slice(&[54, 4]);
        opts.extend_from_slice(&srv.octets());
    }
    opts.push(255);
    bootp.extend_from_slice(&opts);
    let udp_len = 8 + bootp.len();
    let mut pkt = Vec::with_capacity(20 + udp_len);
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0x40, 0x00, 64, 17, 0, 0]);
    pkt.extend_from_slice(&[0, 0, 0, 0]);
    pkt.extend_from_slice(&[255, 255, 255, 255]);
    let csum = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(&68u16.to_be_bytes());
    pkt.extend_from_slice(&67u16.to_be_bytes());
    pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&bootp);
    pkt
}

fn ip_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for i in (0..hdr.len()).step_by(2) {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

async fn dhcp_parse(ip: &[u8], tap: &Arc<Mutex<TapState>>) -> bool {
    if ip.len() < 28 || ip[0] >> 4 != 4 || ip[9] != 17 {
        return false;
    }
    let ihl = (ip[0] & 0x0f) as usize * 4;
    if ip.len() < ihl + 8 {
        return false;
    }
    let dst_port = u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]);
    if dst_port != 68 {
        return false;
    }
    let bootp = &ip[ihl + 8..];
    if bootp.len() < 240 || bootp[0] != 2 {
        return true;
    }
    let yiaddr = Ipv4Addr::new(bootp[16], bootp[17], bootp[18], bootp[19]);
    let mut server_id = Ipv4Addr::new(bootp[20], bootp[21], bootp[22], bootp[23]);
    let mut gateway = None;
    let mut i = 240;
    while i + 1 < bootp.len() {
        let code = bootp[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = bootp[i + 1] as usize;
        let val = &bootp[i + 2..(i + 2 + len).min(bootp.len())];
        match code {
            54 if val.len() == 4 => server_id = Ipv4Addr::new(val[0], val[1], val[2], val[3]),
            3 if val.len() >= 4 => gateway = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
            _ => {}
        }
        i += 2 + len;
    }
    if yiaddr != Ipv4Addr::UNSPECIFIED {
        tap.lock().await.dhcp_offer = Some((yiaddr, server_id, gateway));
    }
    true
}

fn parse_server_key_push(buf: &[u8]) -> Option<([u8; 32], [u8; 32], String)> {
    // server key: [0 u32][key_method u8][random1 32][random2 32][options len u16 + str]
    // 其后 PUSH_REPLY,...\0
    if buf.len() < 4 + 1 + 64 + 2 {
        return None;
    }
    let r1: [u8; 32] = buf[5..37].try_into().ok()?;
    let r2: [u8; 32] = buf[37..69].try_into().ok()?;
    let olen = u16::from_be_bytes(buf[69..71].try_into().ok()?) as usize;
    let push_start = 71 + olen;
    if buf.len() <= push_start {
        return None;
    }
    // options 后可能有 username/password/peer-info 三个字符串，再跟 PUSH_REPLY
    let rest = &buf[push_start..];
    let idx = rest
        .windows(10)
        .position(|w| w == b"PUSH_REPLY")
        .unwrap_or(0);
    let push = String::from_utf8_lossy(&rest[idx..])
        .trim_matches('\0')
        .to_string();
    if push.contains("PUSH_REPLY") {
        Some((r1, r2, push))
    } else {
        None
    }
}
fn parse_push_peer_id(push: &str) -> Option<u32> {
    let idx = push.find("peer-id ")?;
    push[idx + 8..]
        .split(|c: char| c == ' ' || c == ',')
        .next()?
        .parse()
        .ok()
}
fn parse_push_ifconfig(push: &str) -> Option<IpAddr> {
    // PUSH_REPLY,...,ifconfig 10.8.0.2 255.255.255.0,...
    let idx = push.find("ifconfig ")?;
    let rest = &push[idx + 9..];
    let ip_str = rest.split(|c: char| c == ' ' || c == ',').next()?;
    ip_str.parse().ok()
}
fn parse_pem_certs_pub(pem: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use base64::Engine;
    let mut out = Vec::new();
    for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let body: String = block
            .split("-----END CERTIFICATE-----")
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD.decode(body)?;
        out.push(rustls::pki_types::CertificateDer::from(der));
    }
    Ok(out)
}

#[async_trait]
impl Outbound for OvpnOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "openvpn"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let stack = self.stack().await?;
        stack.dial_tcp(dest.resolve().await?).await
    }
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let stack = self.stack().await?;
        Ok(Box::new(stack.dial_udp().await?))
    }
}

fn parse_openvpn(v: &Value) -> Result<OutboundRef> {
    let read_key = |path_key: &str, inline_key: &str| -> Result<Option<[u8; 256]>> {
        if let Some(s) = core::s(v, inline_key) {
            return Ok(Some(parse_static_key(s)?));
        }
        if let Some(p) = core::s(v, path_key) {
            let text =
                std::fs::read_to_string(p).map_err(|e| anyhow!("read {path_key} {p}: {e}"))?;
            return Ok(Some(parse_static_key(&text)?));
        }
        Ok(None)
    };
    let wrap = if let Some(key) = read_key("tls_crypt_path", "tls_crypt")? {
        OvpnTlsWrap::Crypt { key }
    } else if let Some(key) = read_key("tls_auth_path", "tls_auth")? {
        OvpnTlsWrap::Auth {
            key,
            direction: core::u(v, "key_direction").unwrap_or(1) as u8,
        }
    } else {
        OvpnTlsWrap::None
    };
    let read_pem = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(val) = core::s(v, k) {
                if k.ends_with("_path") {
                    if let Ok(text) = std::fs::read_to_string(val) {
                        return Some(text);
                    }
                } else {
                    return Some(val.to_string());
                }
            }
        }
        None
    };
    let ca_pem = read_pem(&["ca", "ca_path"]);
    let cert_pem = read_pem(&[
        "cert",
        "certificate",
        "client_cert",
        "cert_path",
        "certificate_path",
        "client_cert_path",
    ]);
    let key_pem = read_pem(&[
        "key",
        "private_key",
        "client_key",
        "key_path",
        "private_key_path",
        "client_key_path",
    ]);
    let proto = ["protocol", "proto", "network", "transport"]
        .iter()
        .find_map(|k| core::s(v, k))
        .unwrap_or("udp")
        .to_ascii_lowercase();
    let tcp = match proto.as_str() {
        "tcp" | "tcp-client" | "tcp4" | "tcp4-client" | "tcpv4" | "tcpv4-client" => true,
        "udp" | "udp4" | "udpv4" => false,
        other => bail!("openvpn protocol unsupported: {other}"),
    };
    Ok(Arc::new(OvpnOutbound {
        tag: core::tag_of(v),
        server: core::server_addr(v)?,
        username: core::s(v, "username").unwrap_or("").to_string(),
        password: core::s(v, "password").unwrap_or("").to_string(),
        wrap,
        ca_pem,
        cert_pem,
        key_pem,
        cipher: core::s(v, "cipher").unwrap_or("AES-256-GCM").to_string(),
        auth: core::s(v, "auth").unwrap_or("SHA256").to_string(),
        server_name: ["server_name", "tls_server_name", "verify_x509_name"]
            .iter()
            .find_map(|k| core::s(v, k))
            .map(|s| s.to_string()),
        tcp,
        mtu: core::u(v, "mtu").unwrap_or(1400) as usize,
        stack: Mutex::new(None),
    }))
}

// ================= Psiphon =================

use psiphon_rust::config::{OutboundConfig as PsiConfig, Protocol as PsiProtocol};
use psiphon_rust::instance::{
    BoxStream as PsiBoxStream, Instance as PsiInstance, InstanceSession as PsiSession,
    ReconnectPolicy, TcpDialFuture, TcpDialer as PsiTcpDialer,
};
use psiphon_rust::meek::MeekDialer;
use psiphon_rust::server_entry::ServerEntry as PsiEntry;
use psiphon_rust::server_list::{
    download_server_list, filter_entries, verify_and_parse, DEFAULT_SERVER_LIST_URL,
    DEFAULT_SIGNATURE_PUBLIC_KEY,
};
use psiphon_rust::tls_ossh::TlsOsshDialer;
use psiphon_rust::udpgw::{
    UdpgwFrame, UdpgwPacket, UdpgwStreamDecoder, DEFAULT_UDPGW_INTERCEPT_HOST,
    DEFAULT_UDPGW_INTERCEPT_PORT, UDPGW_MAX_PAYLOAD_SIZE,
};
use std::sync::atomic::AtomicBool;

static NEXT_UDPGW_CONN_ID: AtomicU16 = AtomicU16::new(1);

fn alloc_udpgw_conn_id() -> u16 {
    loop {
        let id = NEXT_UDPGW_CONN_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Psiphon udpgw 会话（每 UdpSession 独占一条 SSH direct-tcpip 127.0.0.1:7300 通道）。
///
/// 取舍说明：选择每 session 独立一条 udpgw channel（而非多 session 共享单 channel + conn_id 分发），
/// 优点是生命周期隔离简单、单个 session 关闭或读出错不会影响其他 UDP 会话，也便于直接基于任意流测试；
/// 代价是每次 dial_udp 会多开一条 SSH direct-tcpip channel。
/// 注：未与真实官方 Psiphon 服务器互通验证。
struct PsiphonUdpSession<W: tokio::io::AsyncWrite + Unpin + Send + 'static> {
    conn_id: u16,
    first_send: AtomicBool,
    writer: Arc<Mutex<W>>,
    rx: Mutex<mpsc::Receiver<Result<(Addr, Vec<u8>)>>>,
}

#[async_trait]
impl<W: tokio::io::AsyncWrite + Unpin + Send + 'static> UdpSession for PsiphonUdpSession<W> {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if data.len() > UDPGW_MAX_PAYLOAD_SIZE {
            bail!(
                "psiphon udpgw payload too large: {} > {}",
                data.len(),
                UDPGW_MAX_PAYLOAD_SIZE
            );
        }
        // udpgw 协议仅携带 IP 地址；允许同一 session 向不同目标发包（conn_id 不变，remote_addr 随每次 dest 变化）
        let remote_addr = dest
            .resolve()
            .await
            .map_err(|e| anyhow!("psiphon udpgw resolve {dest}: {e}"))?;
        // 首包带 REBIND 标志（discard_existing_conn=true），清理服务端同 conn_id 旧绑定
        let discard_existing_conn = self.first_send.swap(false, Ordering::AcqRel);
        // 目的端口 53 时置 forward_dns=true，触发 Psiphon 服务端透明 DNS 转发语义
        let forward_dns = remote_addr.port() == 53;
        let pkt = UdpgwPacket {
            conn_id: self.conn_id,
            remote_addr,
            discard_existing_conn,
            forward_dns,
            payload: data.to_vec(),
        };
        let encoded = UdpgwFrame::Data(pkt)
            .encode()
            .map_err(|e| anyhow!("psiphon udpgw encode: {e}"))?;
        let mut w = self.writer.lock().await;
        w.write_all(&encoded)
            .await
            .map_err(|e| anyhow!("psiphon udpgw write: {e}"))?;
        w.flush()
            .await
            .map_err(|e| anyhow!("psiphon udpgw flush: {e}"))?;
        Ok(())
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("psiphon udpgw session closed"))?
    }
}

/// 将任意异步流包装为 Psiphon udpgw UdpSession（可注入真实 SSH channel 或测试用本地 TCP 桩）。
async fn udpgw_session_over_stream<S>(stream: S, dest: &Addr) -> Result<Box<dyn UdpSession>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // udpgw 仅认 IP，提前解析初始目标域名；解析失败直接报错
    let _ = dest
        .resolve()
        .await
        .map_err(|e| anyhow!("psiphon udpgw resolve {dest}: {e}"))?;
    let conn_id = alloc_udpgw_conn_id();
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));
    let (tx, rx) = mpsc::channel::<Result<(Addr, Vec<u8>)>>(64);
    // 读端后台任务：使用 UdpgwStreamDecoder 流式解帧，自动跳过 keepalive 帧
    tokio::spawn(async move {
        let mut decoder = UdpgwStreamDecoder::new();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => {
                    let _ = tx.send(Err(anyhow!("psiphon udpgw stream EOF"))).await;
                    break;
                }
                Ok(n) => {
                    decoder.push(&buf[..n]);
                    loop {
                        match decoder.next_data_packet() {
                            Ok(Some(pkt)) => {
                                if pkt.conn_id != conn_id {
                                    continue;
                                }
                                if tx
                                    .send(Ok((Addr::Socket(pkt.remote_addr), pkt.payload)))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let _ = tx.send(Err(anyhow!("psiphon udpgw decode: {e}"))).await;
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(anyhow!("psiphon udpgw read: {e}"))).await;
                    break;
                }
            }
        }
    });
    // 定时发送 udpgw keepalive（每 30s），避免长连接空闲时被服务端回收；持 Weak，session 销毁时自动退出
    let weak_writer = Arc::downgrade(&writer);
    tokio::spawn(async move {
        let first = tokio::time::Instant::now() + Duration::from_secs(30);
        let mut tick = tokio::time::interval_at(first, Duration::from_secs(30));
        loop {
            tick.tick().await;
            let Some(w) = weak_writer.upgrade() else {
                break;
            };
            let Ok(frame) = UdpgwFrame::keepalive(conn_id).encode() else {
                break;
            };
            let mut guard = w.lock().await;
            if guard.write_all(&frame).await.is_err() || guard.flush().await.is_err() {
                break;
            }
        }
    });
    Ok(Box::new(PsiphonUdpSession {
        conn_id,
        first_send: AtomicBool::new(true),
        writer,
        rx: Mutex::new(rx),
    }))
}

// live_dual 示例中的公开 propagation/sponsor ID（配置未给时默认）
const PSI_DEFAULT_PROPAGATION: &str = "24BCA4EE20BEB92C";
const PSI_DEFAULT_SPONSOR: &str = "721AE60D76700F5A";
const PSI_DEFAULT_PROTOCOLS: &[&str] = &[
    "OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
];

struct Held {
    // 必须与 session 一同保活：PsiInstance Drop 会调用 Inner::stop() 并触发
    // session.begin_disconnect()，提前 drop 会导致后续 direct-tcpip 报 session closed。
    _instance: PsiInstance,
    session: Arc<PsiSession>,
}

struct RealTcpDialer;
impl PsiTcpDialer for RealTcpDialer {
    fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> TcpDialFuture<'a> {
        Box::pin(async move {
            let stream =
                tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect(dst))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp timeout")
                    })??;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream) as PsiBoxStream)
        })
    }
}

struct PsiphonOutbound {
    tag: String,
    config: PsiConfig,
    manual_entries: Vec<PsiEntry>,
    list_url: String,
    list_file: Option<String>,
    session: Mutex<Option<Arc<Held>>>,
}

impl PsiphonOutbound {
    async fn try_entry(&self, entry: &PsiEntry, protocol: PsiProtocol) -> Result<Arc<Held>> {
        let mut cfg = self.config.clone();
        cfg.protocols = vec![protocol];
        let inst = PsiInstance::with_policy_and_timeout(
            &cfg,
            entry.clone(),
            ReconnectPolicy::default(),
            Duration::from_secs(15),
        );
        let work = async {
            match protocol {
                PsiProtocol::Ossh => {
                    let dialer = RealTcpDialer;
                    inst.connect_session(&dialer).await
                }
                PsiProtocol::TlsOssh => {
                    let dialer = TlsOsshDialer::new(Arc::new(entry.clone()), None);
                    inst.connect_session(&dialer).await
                }
                PsiProtocol::UnfrontedMeek => {
                    let dialer = MeekDialer::new(Arc::new(entry.clone()), false, None);
                    inst.connect_session(&dialer).await
                }
                PsiProtocol::UnfrontedMeekHttps => {
                    let dialer = MeekDialer::new(Arc::new(entry.clone()), true, None);
                    inst.connect_session(&dialer).await
                }
            }
        };
        let session = tokio::time::timeout(Duration::from_secs(25), work)
            .await
            .map_err(|_| anyhow!("psiphon connect timeout"))?
            .map_err(|e| anyhow!("psiphon connect: {e}"))?;
        Ok(Arc::new(Held {
            _instance: inst,
            session,
        }))
    }
    async fn session(&self) -> Result<Arc<Held>> {
        let mut guard = self.session.lock().await;
        if let Some(h) = guard.as_ref() {
            if !h.session.is_closed() {
                return Ok(h.clone());
            }
        }
        // 旧会话已关闭，释放旧 Held（drop 触发 stop 清理）后再重连
        *guard = None;
        let mut last_err = anyhow!("psiphon: no entries to try");
        if !self.manual_entries.is_empty() {
            for protocol in &self.config.protocols {
                for entry in &self.manual_entries {
                    match self.try_entry(entry, *protocol).await {
                        Ok(h) => {
                            *guard = Some(h.clone());
                            return Ok(h);
                        }
                        Err(e) => last_err = e,
                    }
                }
            }
            return Err(last_err);
        }
        // list 模式：下载官方 list（验签）或读本地文件
        let parsed = if let Some(path) = &self.list_file {
            let bytes = std::fs::read(path)?;
            verify_and_parse(&bytes, DEFAULT_SIGNATURE_PUBLIC_KEY)
                .map_err(|e| anyhow!("psiphon list parse: {e}"))?
        } else {
            download_server_list(
                &self.list_url,
                DEFAULT_SIGNATURE_PUBLIC_KEY,
                Duration::from_secs(30),
            )
            .await
            .map_err(|e| anyhow!("psiphon list download: {e}"))?
        };
        for protocol in &self.config.protocols {
            let candidates = filter_entries(
                &parsed.entries,
                self.config.egress_region.as_deref(),
                *protocol,
            );
            for entry in candidates.into_iter().take(8) {
                match self.try_entry(entry, *protocol).await {
                    Ok(h) => {
                        *guard = Some(h.clone());
                        return Ok(h);
                    }
                    Err(e) => last_err = e,
                }
            }
        }
        Err(last_err)
    }
}

#[async_trait]
impl Outbound for PsiphonOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "psiphon"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        let held = self.session().await?;
        let stream = held
            .session
            .open_direct_tcpip(&dest.host(), dest.port())
            .await
            .map_err(|e| anyhow!("psiphon direct-tcpip: {e}"))?;
        Ok(Box::pin(stream))
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        // 先校验/解析 dest（udpgw 仅认 IP）
        let _ = dest
            .resolve()
            .await
            .map_err(|e| anyhow!("psiphon udpgw resolve {dest}: {e}"))?;
        let session = self.session().await?;
        let stream = session
            .session
            .open_direct_tcpip(DEFAULT_UDPGW_INTERCEPT_HOST, DEFAULT_UDPGW_INTERCEPT_PORT)
            .await
            .map_err(|e| anyhow!("psiphon udpgw direct-tcpip: {e}"))?;
        udpgw_session_over_stream(stream, dest).await
    }
}

fn parse_psiphon_outbound(v: &Value) -> Result<PsiphonOutbound> {
    let tag = {
        let t = core::tag_of(v);
        if t.is_empty() {
            "psiphon".to_string()
        } else {
            t
        }
    };
    let protocols: Vec<String> = core::arr(v, "protocols")
        .iter()
        .filter_map(|p| p.as_str().map(|s| s.to_string()))
        .collect();
    let protocols = if protocols.is_empty() {
        PSI_DEFAULT_PROTOCOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        protocols
    };
    let cfg_json = serde_json::json!({
        "type": "psiphon",
        "tag": tag,
        "egress_region": core::s(v, "egress_region"),
        "protocols": protocols,
        "propagation_channel_id": core::s(v, "propagation_channel_id").unwrap_or(PSI_DEFAULT_PROPAGATION),
        "sponsor_id": core::s(v, "sponsor_id").unwrap_or(PSI_DEFAULT_SPONSOR),
    });
    let config = PsiConfig::from_json_str(&cfg_json.to_string())
        .map_err(|e| anyhow!("psiphon config: {e}"))?;
    let mut manual_entries = Vec::new();
    if let Some(entry) = core::s(v, "server_entry") {
        manual_entries
            .push(PsiEntry::decode(entry).map_err(|e| anyhow!("psiphon server_entry: {e}"))?);
    }
    for e in core::arr(v, "server_entries") {
        if let Some(s) = e.as_str() {
            manual_entries
                .push(PsiEntry::decode(s).map_err(|e| anyhow!("psiphon server_entries: {e}"))?);
        }
    }
    Ok(PsiphonOutbound {
        tag,
        config,
        manual_entries,
        list_url: core::s(v, "server_list_url")
            .unwrap_or(DEFAULT_SERVER_LIST_URL)
            .to_string(),
        list_file: core::s(v, "server_list_file").map(|s| s.to_string()),
        session: Mutex::new(None),
    })
}

fn parse_psiphon(v: &Value) -> Result<OutboundRef> {
    Ok(Arc::new(parse_psiphon_outbound(v)?))
}

// ================= 入口 =================

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    match core::kind_of(v).as_str() {
        "wireguard" => Ok(Some(parse_wireguard(v)?)),
        "openvpn" => Ok(Some(parse_openvpn(v)?)),
        "psiphon" => Ok(Some(parse_psiphon(v)?)),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wg_keys() -> ([u8; 32], [u8; 32]) {
        let private: [u8; 32] = rand::random();
        let public =
            boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(private));
        (private, *public.as_bytes())
    }
    fn free_udp_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn openvpn_static_key_and_tls_auth_roundtrip() {
        let mut text = String::from("-----BEGIN OpenVPN Static key V1-----\n");
        for i in 0..16 {
            text.push_str(&hex::encode([i as u8; 16]));
            text.push('\n');
        }
        text.push_str("-----END OpenVPN Static key V1-----\n");
        let key = parse_static_key(&text).unwrap();
        let sender = OvpnTlsWrap::Auth { key, direction: 1 };
        let receiver = OvpnTlsWrap::Auth { key, direction: 0 };
        let plain = {
            let mut p = vec![OVPN_P_CONTROL_V1 << 3];
            p.extend_from_slice(&[1u8; 8]); // session id
            p.push(0); // ack count
            p.extend_from_slice(&7u32.to_be_bytes()); // packet id
            p.extend_from_slice(b"tls-bytes");
            p
        };
        let wrapped = sender.wrap(7, &plain);
        assert_eq!(receiver.unwrap(&wrapped).unwrap(), plain);
        // 篡改应失败
        let mut bad = wrapped.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(receiver.unwrap(&bad).is_err());
    }

    #[test]
    fn openvpn_data_channel_roundtrip_and_prf() {
        let keys = OvpnDataKeys {
            send_key: [3u8; 32],
            send_hmac: [0u8; 64],
            send_iv: [4u8; 8],
            recv_key: [3u8; 32],
            recv_hmac: [0u8; 64],
            recv_iv: [4u8; 8],
            peer_id: 5,
            cbc: false,
        };
        let ip_pkt = [0x45u8; 40];
        let enc = ovpn_data_encrypt(&keys, 42, &ip_pkt);
        assert_eq!(ovpn_data_decrypt(&keys, &enc).unwrap(), ip_pkt);
        let a = ovpn_prf(&[1u8; 48], "OpenVPN master secret", &[2u8; 64], 48);
        let b = ovpn_prf(&[1u8; 48], "OpenVPN master secret", &[2u8; 64], 48);
        assert_eq!(a, b);
        assert_eq!(a.len(), 48);
        assert_eq!(
            parse_push_ifconfig("PUSH_REPLY,route 10.8.0.1,ifconfig 10.8.0.2 255.255.255.0"),
            Some("10.8.0.2".parse().unwrap())
        );
    }

    #[test]
    fn config_parse_psiphon_openvpn() {
        let ob = build_outbound(&serde_json::json!({"type":"psiphon","tag":"psi",
            "egress_region":"US","protocols":["OSSH","TLS-OSSH"]}))
        .unwrap()
        .unwrap();
        assert_eq!(ob.kind(), "psiphon");
        assert!(
            build_outbound(&serde_json::json!({"type":"psiphon","tag":"psi",
            "server_entry":"not-a-valid-entry"}))
            .is_err()
        );
        let ob = build_outbound(&serde_json::json!({"type":"openvpn","tag":"ovpn",
            "server":"127.0.0.1","server_port":1194,"username":"u","password":"p"}))
        .unwrap()
        .unwrap();
        assert_eq!(ob.kind(), "openvpn");
        assert!(
            build_outbound(&serde_json::json!({"type":"direct","tag":"d"}))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn psiphon_default_and_explicit_protocols() {
        let expected_default = vec![
            PsiProtocol::Ossh,
            PsiProtocol::TlsOssh,
            PsiProtocol::UnfrontedMeek,
            PsiProtocol::UnfrontedMeekHttps,
        ];
        // 未提供 protocols 时使用默认四协议（按顺序）
        let ob_omitted = parse_psiphon_outbound(&serde_json::json!({
            "type": "psiphon",
            "tag": "psi-default"
        }))
        .unwrap();
        assert_eq!(ob_omitted.config.protocols, expected_default);

        // protocols 为空数组时同样使用默认四协议
        let ob_empty = parse_psiphon_outbound(&serde_json::json!({
            "type": "psiphon",
            "tag": "psi-empty",
            "protocols": []
        }))
        .unwrap();
        assert_eq!(ob_empty.config.protocols, expected_default);

        // 显式指定时保持用户顺序
        let ob_explicit = parse_psiphon_outbound(&serde_json::json!({
            "type": "psiphon",
            "tag": "psi-explicit",
            "protocols": ["UNFRONTED-MEEK-HTTPS-OSSH", "TLS-OSSH", "OSSH"]
        }))
        .unwrap();
        assert_eq!(
            ob_explicit.config.protocols,
            vec![
                PsiProtocol::UnfrontedMeekHttps,
                PsiProtocol::TlsOssh,
                PsiProtocol::Ossh,
            ]
        );
    }

    #[tokio::test]
    async fn wireguard_loopback_tcp() {
        let (a_priv, a_pub) = wg_keys();
        let (b_priv, b_pub) = wg_keys();
        let port_a = free_udp_port();
        let port_b = free_udp_port();
        let mk = |tag: &str,
                  private: [u8; 32],
                  peer_pub: [u8; 32],
                  peer_port: u16,
                  local: &str,
                  listen: u16| WgOutbound {
            tag: tag.into(),
            private_key: private,
            peers: vec![WgPeer {
                public_key: peer_pub,
                endpoint: Addr::Socket(SocketAddr::from(([127, 0, 0, 1], peer_port))),
                allowed_ips: vec![("0.0.0.0".parse().unwrap(), 0)],
                preshared_key: None,
                keepalive: Some(5),
            }],
            local_addrs: vec![local.parse().unwrap()],
            mtu: 1280,
            reserved: [0; 3],
            listen_port: listen,
            stack: Mutex::new(None),
        };
        let a = mk("wg-a", a_priv, b_pub, port_b, "10.0.0.1", port_a);
        let b = mk("wg-b", b_priv, a_pub, port_a, "10.0.0.2", port_b);
        // B 侧监听 8080 echo
        let dest_b = Addr::Socket("10.0.0.2:8080".parse().unwrap());
        let b_stack = b.stack(&dest_b).await.unwrap();
        let mut accept_rx = b_stack.listen_tcp(8080).await.unwrap();
        tokio::spawn(async move {
            while let Some(s) = accept_rx.recv().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(s);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let mut stream = tokio::time::timeout(Duration::from_secs(15), a.dial_tcp(&dest_b))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"hello wg").await.unwrap();
        let mut buf = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello wg");
    }

    /// Psiphon udpgw 单元测试（本地 TCP 桩模拟 udpgw 服务器；未与真实官方 Psiphon 服务器互通验证）
    #[tokio::test]
    async fn psiphon_udpgw_mock_echo_keepalive_and_limits() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<UdpgwPacket>::new()));
        let seen_srv = seen.clone();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut dec = UdpgwStreamDecoder::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                dec.push(&buf[..n]);
                while let Ok(Some(pkt)) = dec.next_data_packet() {
                    seen_srv.lock().await.push(pkt.clone());
                    // 先插一帧 keepalive 验证客户端 recv 会自动跳过
                    let ka = UdpgwFrame::keepalive(pkt.conn_id).encode().unwrap();
                    let _ = sock.write_all(&ka).await;
                    let echo = UdpgwFrame::Data(UdpgwPacket {
                        conn_id: pkt.conn_id,
                        remote_addr: pkt.remote_addr,
                        discard_existing_conn: false,
                        forward_dns: pkt.forward_dns,
                        payload: pkt.payload,
                    })
                    .encode()
                    .unwrap();
                    let _ = sock.write_all(&echo).await;
                    let _ = sock.flush().await;
                }
            }
        });

        let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let dns_dest = Addr::Socket("8.8.8.8:53".parse().unwrap());
        let sess = udpgw_session_over_stream(client_stream, &dns_dest)
            .await
            .unwrap();

        // 首包到 53 端口：应置 REBIND + forward_dns，跳过服务端回的 keepalive 收到回显
        sess.send(&dns_dest, b"dns-query").await.unwrap();
        let (src1, data1) = tokio::time::timeout(Duration::from_secs(5), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src1, dns_dest);
        assert_eq!(data1, b"dns-query");

        // 第二包换不同目标且非 53 端口：conn_id 保持不变，REBIND=false，forward_dns=false
        let other_dest = Addr::Socket("1.1.1.1:4444".parse().unwrap());
        sess.send(&other_dest, b"udp-payload").await.unwrap();
        let (src2, data2) = tokio::time::timeout(Duration::from_secs(5), sess.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src2, other_dest);
        assert_eq!(data2, b"udp-payload");

        // 超大 payload 应明确报错
        let huge = vec![0xABu8; UDPGW_MAX_PAYLOAD_SIZE + 1];
        assert!(sess.send(&other_dest, &huge).await.is_err());

        // 校验服务端实际收到的帧语义
        let pkts = seen.lock().await;
        assert_eq!(pkts.len(), 2);
        assert_eq!(pkts[0].conn_id, pkts[1].conn_id);
        assert!(pkts[0].discard_existing_conn);
        assert!(pkts[0].forward_dns);
        assert!(!pkts[1].discard_existing_conn);
        assert!(!pkts[1].forward_dns);
    }

    /// 真连官方 Psiphon 验出口（需外网，手动跑：cargo test -- --ignored）
    #[tokio::test]
    #[ignore]
    async fn psiphon_live_us() {
        let ob = build_outbound(&serde_json::json!({"type":"psiphon","tag":"psi-live",
            "egress_region":"US","protocols":["OSSH"]}))
        .unwrap()
        .unwrap();
        let mut stream = ob
            .dial_tcp(&Addr::Domain("ip-api.com".into(), 80))
            .await
            .unwrap();
        stream
            .write_all(b"GET /json HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("\"countryCode\":\"US\""), "resp: {text}");
    }
}

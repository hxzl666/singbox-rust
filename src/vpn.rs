//! VPN 系 outbound：WireGuard / OpenVPN client / Psiphon，按公开协议规范原生实现。
//!
//! 完成度说明：
//! - WireGuard：boringtun 多 peer（单 UDP socket、每 peer 一个 Tunn、
//!   allowed_ips 最长前缀选 peer、入站源地址 cryptokey 校验、endpoint
//!   roaming 学习）+ smoltcp 用户态 IP 栈；endpoint 形态
//!   （peers[]/address[]/listen_port）作为 outbound 注册且入站包经
//!   Router 转发（本地地址进栈、其余走路由），engine 启动时 eager
//!   建栈。system=true/workers/peers[].tag 明确报错不吞参；mtu 默认
//!   endpoint 1408 / 旧 outbound 1280；udp_timeout 接入转发 UDP 会话。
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

type ReservePermitFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>,
            > + Send,
    >,
>;

/// channel 桥接的字节流（栈任务与应用之间）
struct ChannelStream {
    rx: mpsc::Receiver<Vec<u8>>,
    leftover: VecDeque<u8>,
    tx: Option<mpsc::Sender<Vec<u8>>>,
    reserve: Option<ReservePermitFuture>,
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
    ready_tx: Option<tokio::sync::oneshot::Sender<Result<()>>>,
    connect_started: StdInstant,
    connect_timeout: Duration,
}
impl TcpConnState {
    fn new() -> (Self, ChannelStream) {
        Self::new_with_ready(None, Duration::from_secs(15))
    }

    fn new_with_ready(
        ready_tx: Option<tokio::sync::oneshot::Sender<Result<()>>>,
        connect_timeout: Duration,
    ) -> (Self, ChannelStream) {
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
                ready_tx,
                connect_started: StdInstant::now(),
                connect_timeout,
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
        self.dial_tcp_timeout(dest, Duration::from_secs(15)).await
    }
    pub(crate) async fn dial_tcp_timeout(
        &self,
        dest: SocketAddr,
        timeout: Duration,
    ) -> Result<BoxStream> {
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (state, client) = TcpConnState::new_with_ready(Some(ready_tx), timeout);
        self.cmd_tx
            .send(StackCmd::Tcp { dest, state })
            .await
            .map_err(|_| anyhow!("ip stack closed"))?;
        match tokio::time::timeout(timeout, ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(Box::pin(client)),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(anyhow!("tcp connect to {dest} closed before established")),
            Err(_) => Err(anyhow!("tcp connect to {dest} timed out after {timeout:?}")),
        }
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

type UdpRecvRx = mpsc::Receiver<(Addr, Vec<u8>)>;

pub(crate) struct StackUdpSession {
    id: u64,
    cmd_tx: mpsc::Sender<StackCmd>,
    rx: Mutex<Option<UdpRecvRx>>,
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
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
) -> StackHandle {
    spawn_stack_udp_timeout(
        local_addrs,
        mtu,
        inbound_rx,
        outbound_tx,
        Duration::from_secs(300),
    )
}

pub(crate) fn spawn_stack_udp_timeout(
    local_addrs: Vec<IpAddr>,
    mtu: usize,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    udp_timeout: Duration,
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
        type StackUdpConnEntry = (SocketHandle, mpsc::Sender<(Addr, Vec<u8>)>, StdInstant);
        let mut udp_conns: HashMap<u64, StackUdpConnEntry> = HashMap::new();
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
                    StackCmd::Tcp { dest, mut state } => {
                        if state.ready_tx.as_ref().is_some_and(|tx| tx.is_closed()) {
                            // Caller already cancelled/dropped dial future before socket creation (C10).
                            continue;
                        }
                        if tcp_conns.len() >= 512 {
                            if let Some(tx) = state.ready_tx.take() {
                                let _ = tx.send(Err(anyhow!("ip stack tcp connection limit reached")));
                            }
                            continue;
                        }
                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        let port = alloc_port();
                        let remote = IpEndpoint::new(to_smol_ip(dest.ip()), dest.port());
                        match sock.connect(iface.context(), remote, port) {
                            Ok(()) => {
                                let h = sockets.add(sock);
                                tcp_conns.insert(h, state);
                            }
                            Err(e) => {
                                if let Some(tx) = state.ready_tx.take() {
                                    let _ = tx.send(Err(anyhow!(
                                        "ip stack tcp connect to {dest} failed: {e:?}"
                                    )));
                                }
                            }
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
                            udp_conns.insert(id, (h, rx_tx, StdInstant::now()));
                        }
                    }
                    StackCmd::UdpSend { id, dest, data } => {
                        if let Some((h, _, last)) = udp_conns.get_mut(&id) {
                            *last = StdInstant::now();
                            let h = *h;
                            let sock = sockets.get_mut::<udp::Socket>(h);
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
                let sock = sockets.get_mut::<tcp::Socket>(*h);
                if let Some(ref tx) = state.ready_tx {
                    if tx.is_closed() {
                        // Caller cancelled/dropped dial future (e.g. Happy Eyeballs loser):
                        // immediately abort the smoltcp socket and reclaim resources.
                        state.ready_tx = None;
                        sock.abort();
                        dead.push(*h);
                        continue;
                    }
                    match sock.state() {
                        tcp::State::Closed => {
                            if let Some(tx) = state.ready_tx.take() {
                                let _ = tx.send(Err(anyhow!("ip stack tcp connect refused or reset")));
                            }
                            dead.push(*h);
                            continue;
                        }
                        tcp::State::SynSent | tcp::State::SynReceived => {
                            if state.connect_started.elapsed() >= state.connect_timeout {
                                if let Some(tx) = state.ready_tx.take() {
                                    let _ = tx.send(Err(anyhow!("ip stack tcp connect timed out")));
                                }
                                sock.abort();
                                dead.push(*h);
                            }
                            continue;
                        }
                        _ => {
                            // Reached Established (or CloseWait/FinWait if peer immediately closed):
                            // handshake succeeded!
                            if let Some(tx) = state.ready_tx.take() {
                                let _ = tx.send(Ok(()));
                            }
                        }
                    }
                }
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
                .filter(|(_, (_, tx, last))| tx.is_closed() || last.elapsed() >= udp_timeout)
                .map(|(id, _)| *id)
                .collect();
            for id in dead_udp {
                if let Some((h, _tx, _)) = udp_conns.remove(&id) {
                    sockets.remove(h);
                }
            }
            for (h, tx, last) in udp_conns.values_mut() {
                let sock = sockets.get_mut::<udp::Socket>(*h);
                while let Ok((data, meta)) = sock.recv() {
                    let src = match meta.endpoint.addr {
                        IpAddress::Ipv4(v4) => SocketAddr::from((v4, meta.endpoint.port)),
                        IpAddress::Ipv6(v6) => SocketAddr::from((v6, meta.endpoint.port)),
                    };
                    *last = StdInstant::now();
                    let _ = tx.try_send((Addr::Socket(src), data.to_vec()));
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    });
    handle
}

// ================= WireGuard =================

pub(crate) fn b64_key(s: &str) -> Result<[u8; 32]> {
    use base64::Engine;
    let v = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| anyhow!("bad base64 key: {e}"))?;
    v.try_into().map_err(|_| anyhow!("key must be 32 bytes"))
}

pub(crate) fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    if let Some((ip, prefix)) = s.split_once('/') {
        let ip: IpAddr = ip.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        Some((ip, prefix))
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

#[derive(Clone)]
pub(crate) struct WgPeer {
    pub(crate) public_key: [u8; 32],
    /// None = server-side peer: endpoint learned from handshake (roaming).
    pub(crate) endpoint: Option<Addr>,
    pub(crate) allowed_ips: Vec<(IpAddr, u8)>,
    pub(crate) preshared_key: Option<[u8; 32]>,
    pub(crate) keepalive: Option<u16>,
    pub(crate) reserved: [u8; 3],
}

fn peer_route_prefix(peer: &WgPeer, ip: IpAddr) -> Option<u8> {
    peer.allowed_ips
        .iter()
        .filter(|n| cidr_contains(n, ip))
        .map(|n| n.1)
        .max()
}

/// Longest-prefix cryptokey routing across peers. A single peer with
/// empty allowed_ips is the legacy fallback; with multiple peers an
/// empty allowed_ips peer routes nothing (upstream semantics).
fn wg_peer_index_for(peers: &[WgPeer], ip: IpAddr, legacy_fallback: bool) -> Option<usize> {
    let mut best: Option<(u8, usize)> = None;
    for (i, p) in peers.iter().enumerate() {
        if let Some(prefix) = peer_route_prefix(p, ip) {
            if best.is_none_or(|(bp, _)| prefix > bp) {
                best = Some((prefix, i));
            }
        }
    }
    if let Some((_, i)) = best {
        return Some(i);
    }
    if legacy_fallback && peers.len() == 1 && peers[0].allowed_ips.is_empty() {
        return Some(0);
    }
    None
}

fn ip_packet_addrs(pkt: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some((
            IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
            IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
        )),
        6 if pkt.len() >= 40 => {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            d.copy_from_slice(&pkt[24..40]);
            Some((IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d))))
        }
        _ => None,
    }
}

struct WgPeerState {
    cfg: WgPeer,
    tunn: std::sync::Mutex<boringtun::noise::Tunn>,
    endpoint: Mutex<Option<SocketAddr>>,
}

pub(crate) struct WgOutbound {
    tag: String,
    private_key: [u8; 32],
    peers: Vec<WgPeer>,
    local_addrs: Vec<IpAddr>,
    mtu: usize,
    listen_port: u16,
    udp_timeout: Duration,
    endpoint_form: bool,
    bootstrap_resolver: Arc<crate::dns::BootstrapResolver>,
    dns: std::sync::Mutex<Option<Arc<crate::dns::DnsClient>>>,
    stack: Mutex<Option<StackHandle>>,
    router: std::sync::Mutex<Option<Arc<crate::route::Router>>>,
    self_weak: std::sync::Mutex<Option<std::sync::Weak<WgOutbound>>>,
}

/// Bind UDP sockets for WireGuard: separate IPv4 and IPv6 sockets on
/// the same port (IPV6_V6ONLY), so v4 peers are reached from a v4
/// socket and v6 peers from a v6 socket. A single dual-stack socket
/// sending to IPv4-mapped addresses is not reliable in every
/// environment (observed EPERM), and plain V4 send_to on a v6 socket
/// fails EAFNOSUPPORT.
/// UDP socket with nonblocking + close-on-exec. SOCK_NONBLOCK /
/// SOCK_CLOEXEC are Linux-only; on other unix (macOS) set the flags
/// via fcntl after creation.
#[cfg(unix)]
unsafe fn wg_udp_socket(family: libc::c_int) -> libc::c_int {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let ty = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let ty = libc::SOCK_DGRAM;
    let fd = libc::socket(family, ty, 0);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    if fd >= 0 {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }
    fd
}
fn wg_bind_sockets(listen_port: u16) -> Result<Vec<Arc<tokio::net::UdpSocket>>> {
    let mut sockets = Vec::new();
    let mut port = listen_port;
    // IPv6 first (V6ONLY), then IPv4 on the same port.
    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;
        unsafe {
            let fd = wg_udp_socket(libc::AF_INET6);
            if fd >= 0 {
                let one: libc::c_int = 1;
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
                addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                addr.sin6_port = listen_port.to_be();
                addr.sin6_addr = libc::in6addr_any;
                if libc::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                ) == 0
                {
                    let std_sock = std::net::UdpSocket::from_raw_fd(fd);
                    if let Ok(local) = std_sock.local_addr() {
                        port = local.port();
                    }
                    if let Ok(s) = tokio::net::UdpSocket::from_std(std_sock) {
                        sockets.push(Arc::new(s));
                    }
                } else {
                    libc::close(fd);
                }
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;
        unsafe {
            let fd = wg_udp_socket(libc::AF_INET);
            if fd >= 0 {
                let one: libc::c_int = 1;
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                let mut addr: libc::sockaddr_in = std::mem::zeroed();
                addr.sin_family = libc::AF_INET as libc::sa_family_t;
                addr.sin_port = port.to_be();
                addr.sin_addr.s_addr = libc::INADDR_ANY.to_be();
                if libc::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ) == 0
                {
                    let std_sock = std::net::UdpSocket::from_raw_fd(fd);
                    if let Ok(s) = tokio::net::UdpSocket::from_std(std_sock) {
                        sockets.push(Arc::new(s));
                    }
                } else {
                    libc::close(fd);
                }
            }
        }
    }
    #[cfg(not(unix))]
    match std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)) {
        Ok(std_sock) => {
            let _ = std_sock.set_nonblocking(true);
            if let Ok(s) = tokio::net::UdpSocket::from_std(std_sock) {
                sockets.push(Arc::new(s));
            }
        }
        Err(e) => {
            if sockets.is_empty() {
                return Err(anyhow!("wireguard bind udp {listen_port}: {e}"));
            }
        }
    }
    if sockets.is_empty() {
        return Err(anyhow!("wireguard bind udp {listen_port}: no socket"));
    }
    Ok(sockets)
}

/// Connected UDP socket bound to `bind_port` with SO_REUSEADDR
/// (unix), connected to `endpoint`. None on failure.
fn wg_connected_socket(endpoint: SocketAddr, bind_port: u16) -> Option<Arc<tokio::net::UdpSocket>> {
    #[cfg(unix)]
    {
        use std::os::unix::io::FromRawFd;
        unsafe {
            let family = if endpoint.is_ipv4() {
                libc::AF_INET
            } else {
                libc::AF_INET6
            };
            let fd = wg_udp_socket(family);
            if fd < 0 {
                return None;
            }
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if endpoint.is_ipv6() {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &one as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let bound = if endpoint.is_ipv4() {
                let mut addr: libc::sockaddr_in = std::mem::zeroed();
                addr.sin_family = libc::AF_INET as libc::sa_family_t;
                addr.sin_port = bind_port.to_be();
                addr.sin_addr.s_addr = libc::INADDR_ANY.to_be();
                libc::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ) == 0
            } else {
                let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
                addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                addr.sin6_port = bind_port.to_be();
                addr.sin6_addr = libc::in6addr_any;
                libc::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                ) == 0
            };
            if !bound {
                libc::close(fd);
                return None;
            }
            let std_sock = std::net::UdpSocket::from_raw_fd(fd);
            std_sock.connect(endpoint).ok()?;
            let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
            return Some(Arc::new(sock));
        }
    }
    #[allow(unreachable_code)]
    {
        let bind: SocketAddr = if endpoint.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, bind_port))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, bind_port))
        };
        let std_sock = std::net::UdpSocket::bind(bind).ok()?;
        std_sock.set_nonblocking(true).ok()?;
        std_sock.connect(endpoint).ok()?;
        tokio::net::UdpSocket::from_std(std_sock).ok().map(Arc::new)
    }
}

impl WgOutbound {
    async fn ensure_stack(&self) -> Result<StackHandle> {
        let mut guard = self.stack.lock().await;
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
        // UDP sockets (v4+v6) shared by all peers; listen_port is
        // the server-mode port.
        let udp_sockets = wg_bind_sockets(self.listen_port)?;
        let mut peer_states: Vec<Arc<WgPeerState>> = Vec::new();
        for peer in &self.peers {
            let tunn = boringtun::noise::Tunn::new(
                boringtun::x25519::StaticSecret::from(self.private_key),
                boringtun::x25519::PublicKey::from(peer.public_key),
                peer.preshared_key,
                peer.keepalive,
                rand::random(),
                None,
            )
            .map_err(|e| anyhow!("boringtun: {e}"))?;
            let endpoint = match &peer.endpoint {
                Some(Addr::Socket(sa)) => Some(*sa),
                Some(Addr::Domain(host, port)) => {
                    // Leak surface 5: resolve WG peer endpoint via persistent isolated
                    // BootstrapResolver whitelisted strictly to peer endpoint hosts.
                    let ips = self.bootstrap_resolver.resolve(host, *port).await?;
                    ips.into_iter().next()
                }
                None => None,
            };
            peer_states.push(Arc::new(WgPeerState {
                cfg: peer.clone(),
                tunn: std::sync::Mutex::new(tunn),
                endpoint: Mutex::new(endpoint),
            }));
        }
        let peer_states = Arc::new(peer_states);
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256); // stack-bound IP packets
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256); // stack -> peers
                                                                  // Endpoint inbound forwarding: peer packets addressed outside
                                                                  // local_addrs go through the router like a TUN inbound;
                                                                  // replies merge back into the peer-routing channel.
        let (fwd_in_tx, fwd_in_rx) = mpsc::channel::<Vec<u8>>(256);
        let (fwd_out_tx, mut fwd_out_rx) = mpsc::channel::<Vec<u8>>(256);
        if let Some(router) = self.router.lock().unwrap().clone() {
            let tag = self.tag.clone();
            let opts = crate::tun_in::TunOptions {
                udp_timeout: self.udp_timeout,
                endpoint_independent_nat: false,
                dns_hijack_addrs: Vec::new(),
                mtu: None,
            };
            tokio::spawn(crate::tun_in::tun_packet_loop_opts(
                fwd_in_rx, fwd_out_tx, router, tag, opts,
            ));
            let out_tx2 = out_tx.clone();
            tokio::spawn(async move {
                while let Some(pkt) = fwd_out_rx.recv().await {
                    if out_tx2.send(pkt).await.is_err() {
                        break;
                    }
                }
            });
        } else {
            drop(fwd_out_tx);
            tokio::spawn(async move {
                let mut rx = fwd_in_rx;
                while rx.recv().await.is_some() {}
            });
        }
        // Datagram channel: listen sockets and per-endpoint
        // connected sockets feed one processor (peer identification
        // must be serialized per Tunn anyway).
        let listen_port = self.listen_port;
        let endpoint_form = self.endpoint_form;
        let (dg_tx, mut dg_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(256);
        // Per-endpoint connected UDP sockets for sending. Connected
        // sockets (send, not send_to) are required in environments
        // where unconnected send_to is blocked (EPERM), and they
        // also pin the source for roaming peers. Replies arriving
        // on a connected socket feed the same processor; the peer
        // learns the connected socket's ephemeral source port via
        // roaming, as with any NAT.
        type SenderCache =
            Arc<Mutex<std::collections::HashMap<SocketAddr, Arc<tokio::net::UdpSocket>>>>;
        let senders: SenderCache = Arc::new(Mutex::new(std::collections::HashMap::new()));
        async fn wg_sender(
            cache: &SenderCache,
            dg_tx: &mpsc::Sender<(Vec<u8>, SocketAddr)>,
            endpoint: SocketAddr,
            listen_port: u16,
        ) -> Option<Arc<tokio::net::UdpSocket>> {
            if let Some(s) = cache.lock().await.get(&endpoint) {
                return Some(s.clone());
            }
            // Bind the connected sender to listen_port (SO_REUSEADDR
            // shared with the listen sockets) so replies originate
            // from the port peers expect; a connected peer socket
            // drops datagrams from any other source port. Fall back
            // to ephemeral if the reuse bind fails.
            let sock = wg_connected_socket(endpoint, listen_port)
                .or_else(|| wg_connected_socket(endpoint, 0))?;
            cache.lock().await.insert(endpoint, sock.clone());
            let rx_sock = sock.clone();
            let dg_tx = dg_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok(n) = rx_sock.recv(&mut buf).await {
                    if dg_tx.send((buf[..n].to_vec(), endpoint)).await.is_err() {
                        break;
                    }
                }
            });
            Some(sock)
        }
        // Listen sockets -> processor.
        for udp in udp_sockets {
            let dg_tx = dg_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, src)) = udp.recv_from(&mut buf).await {
                    if dg_tx.send((buf[..n].to_vec(), src)).await.is_err() {
                        break;
                    }
                }
            });
        }
        // Send task: route each IP packet to a peer by longest-prefix
        // allowed_ips, encapsulate, send to that peer's endpoint.
        // A 1s tick drives handshake initiation / persistent keepalive
        // per peer with a known endpoint.
        {
            let senders = senders.clone();
            let dg_tx = dg_tx.clone();
            let peers = peer_states.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tokio::select! {
                        pkt = out_rx.recv() => {
                            let Some(pkt) = pkt else { break };
                            let Some((_, dst)) = ip_packet_addrs(&pkt) else { continue };
                            let cfgs: Vec<WgPeer> = peers.iter().map(|p| p.cfg.clone()).collect();
                            let Some(idx) = wg_peer_index_for(&cfgs, dst, !endpoint_form) else {
                                tracing::debug!("wireguard: no peer allowed_ips for {dst}, drop");
                                continue;
                            };
                            let peer = &peers[idx];
                            let Some(endpoint) = *peer.endpoint.lock().await else {
                                tracing::debug!("wireguard: peer endpoint unknown yet, drop packet to {dst}");
                                continue;
                            };
                            let mut buf = vec![0u8; pkt.len() + 64];
                            let res = {
                                let mut t = peer.tunn.lock().unwrap();
                                match t.encapsulate(&pkt, &mut buf) {
                                    boringtun::noise::TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                                    _ => None,
                                }
                            };
                            if let Some(mut b) = res {
                                if b.len() >= 4 && b[0] == 4 { b[1..4].copy_from_slice(&peer.cfg.reserved); }
                                if let Some(s) = wg_sender(&senders, &dg_tx, endpoint, listen_port).await {
                                    let _ = s.send(&b).await;
                                }
                            }
                        }
                        _ = tick.tick() => {
                            for peer in peers.iter() {
                                let Some(endpoint) = *peer.endpoint.lock().await else { continue };
                                let mut buf = vec![0u8; 256];
                                let res = {
                                    let mut t = peer.tunn.lock().unwrap();
                                    match t.encapsulate(&[], &mut buf) {
                                        boringtun::noise::TunnResult::WriteToNetwork(b) => Some(b.to_vec()),
                                        _ => None,
                                    }
                                };
                                if let Some(mut b) = res {
                                    if b.len() >= 4 && b[0] == 4 { b[1..4].copy_from_slice(&peer.cfg.reserved); }
                                    if let Some(s) = wg_sender(&senders, &dg_tx, endpoint, listen_port).await {
                                        let _ = s.send(&b).await;
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }
        // Processor: identify the peer (endpoint match first, then
        // try each Tunn), validate inner source against that peer's
        // allowed_ips (cryptokey routing), learn roaming endpoint,
        // deliver to stack (local dst) or router forwarding.
        // Incoming datagrams are passed unchanged: reserved bytes
        // are covered by handshake MAC1, zeroing them would break
        // peers sending non-zero reserved.
        {
            let peers = peer_states.clone();
            let local_addrs = self.local_addrs.clone();
            let senders = senders.clone();
            tokio::spawn(async move {
                while let Some((datagram, src)) = dg_rx.recv().await {
                    let mut order: Vec<usize> = (0..peers.len()).collect();
                    for (i, peer) in peers.iter().enumerate() {
                        if *peer.endpoint.lock().await == Some(src) {
                            order.retain(|&x| x != i);
                            order.insert(0, i);
                            break;
                        }
                    }
                    for idx in order {
                        let peer = &peers[idx];
                        let mut dst = vec![0u8; 65536];
                        let mut first = true;
                        let mut handled = false;
                        loop {
                            let res = {
                                let mut t = peer.tunn.lock().unwrap();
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
                                    boringtun::noise::TunnResult::Err(_) => (None, None, false),
                                    // Done: not proof this peer owns
                                    // the packet (a handshake initiation
                                    // for another peer also yields
                                    // Done/Err here); keep trying peers.
                                    // Only WriteToNetwork/WriteToTunnel
                                    // mark the peer as identified.
                                    _ => (None, None, false),
                                }
                            };
                            first = false;
                            if res.0.is_some() || res.1.is_some() {
                                handled = true;
                                // Roaming: learn/update peer endpoint.
                                *peer.endpoint.lock().await = Some(src);
                            }
                            if let Some(mut b) = res.0 {
                                if b.len() >= 4 && b[0] == 4 {
                                    b[1..4].copy_from_slice(&peer.cfg.reserved);
                                }
                                if let Some(s) = wg_sender(&senders, &dg_tx, src, listen_port).await
                                {
                                    let _ = s.send(&b).await;
                                }
                            }
                            if let Some(pkt) = res.1 {
                                if !pkt.is_empty() {
                                    if let Some((inner_src, inner_dst)) = ip_packet_addrs(&pkt) {
                                        let cfgs: Vec<WgPeer> =
                                            peers.iter().map(|p| p.cfg.clone()).collect();
                                        let allowed = peer_route_prefix(&peer.cfg, inner_src)
                                            .is_some()
                                            || (!endpoint_form
                                                && peers.len() == 1
                                                && peer.cfg.allowed_ips.is_empty());
                                        // Source must route back via this
                                        // peer (longest prefix), not merely
                                        // be inside its allowed_ips.
                                        let routes_here =
                                            wg_peer_index_for(&cfgs, inner_src, !endpoint_form)
                                                == Some(idx);
                                        if !allowed || !routes_here {
                                            tracing::debug!(
                                                "wireguard: drop packet src {inner_src} not routed via peer {idx}"
                                            );
                                        } else if local_addrs.contains(&inner_dst) {
                                            let _ = in_tx.send(pkt).await;
                                        } else {
                                            let _ = fwd_in_tx.send(pkt).await;
                                        }
                                    }
                                }
                            }
                            if !res.2 {
                                break;
                            }
                        }
                        if handled {
                            break;
                        }
                    }
                }
            });
        }
        let stack = spawn_stack_udp_timeout(
            self.local_addrs.clone(),
            self.mtu,
            in_rx,
            out_tx,
            self.udp_timeout,
        );
        *guard = Some(stack.clone());
        Ok(stack)
    }
}

async fn resolve_wg_target(
    tag: &str,
    peers: &[WgPeer],
    endpoint_form: bool,
    dns: Option<&Arc<crate::dns::DnsClient>>,
    dest: &Addr,
    ctx: &core::DialContext,
) -> Result<SocketAddr> {
    match dest {
        Addr::Socket(s) => {
            ctx.constraint.check_ip(s.ip())?;
            if wg_peer_index_for(peers, s.ip(), !endpoint_form).is_none() {
                bail!("wireguard: dest {dest} not in any peer allowed_ips");
            }
            Ok(*s)
        }
        Addr::Domain(host, port) => {
            let strat = match ctx.constraint.required_family() {
                Some(core::IpFamily::V4) => "ipv4_only",
                Some(core::IpFamily::V6) => "ipv6_only",
                None => "",
            };
            let ips: Vec<IpAddr> = if let Some(dns_client) = dns {
                dns_client
                    .lookup_with_constraint(host, None, strat, ctx)
                    .await?
            } else {
                // Fail-closed (A-P1-4 / C4): never fall back to bare OS `dest.resolve()`
                // on WireGuard domain targets (physical NIC DNS leak / wrong-family risk).
                bail!(
                    "wireguard '{tag}': cannot resolve domain '{host}' without attached DnsClient (fail-closed)"
                );
            };
            let mut matched = None;
            let mut family_ok = false;
            for ip in ips {
                if ctx.constraint.check_ip(ip).is_ok() {
                    family_ok = true;
                    if wg_peer_index_for(peers, ip, !endpoint_form).is_some() {
                        matched = Some(SocketAddr::new(ip, *port));
                        break;
                    }
                }
            }
            match matched {
                Some(sa) => Ok(sa),
                None if !family_ok => bail!(
                    "wireguard '{tag}': egress constraint violation — no resolved IP for '{host}' matches {:?}",
                    ctx.constraint
                ),
                None => bail!("wireguard: dest {dest} not in any peer allowed_ips"),
            }
        }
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
    fn attach_dns(&self, dns: Arc<crate::dns::DnsClient>) {
        self.bootstrap_resolver.attach_dns(dns.clone());
        *self.dns.lock().unwrap() = Some(dns);
    }
    fn attach_router(&self, router: Arc<crate::route::Router>) {
        *self.router.lock().unwrap() = Some(router);
    }
    fn is_endpoint_server(&self) -> bool {
        self.endpoint_form
            && (self.listen_port > 0 || self.peers.iter().any(|p| p.endpoint.is_none()))
    }
    async fn start(&self) -> Result<()> {
        // Endpoint semantics: device starts with the engine; peers
        // without endpoints wait for handshakes on listen_port.
        // Bind/resolve failures are fatal here, as upstream.
        let weak = self.self_weak.lock().unwrap().clone();
        if let Some(this) = weak.and_then(|w| w.upgrade()) {
            this.ensure_stack().await?;
        }
        Ok(())
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        self.dial_tcp_ctx(dest, &core::DialContext::default()).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &core::DialContext) -> Result<BoxStream> {
        ctx.constraint.check_tunnel(&self.tag)?;
        let dns = self.dns.lock().unwrap().clone();
        let sa = resolve_wg_target(
            &self.tag,
            &self.peers,
            self.endpoint_form,
            dns.as_ref(),
            dest,
            ctx,
        )
        .await?;
        let stack = self.ensure_stack().await?;
        stack.dial_tcp(sa).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        self.dial_udp_ctx(dest, &core::DialContext::default()).await
    }
    async fn dial_udp_ctx(
        &self,
        dest: &Addr,
        ctx: &core::DialContext,
    ) -> Result<Box<dyn UdpSession>> {
        ctx.constraint.check_tunnel(&self.tag)?;
        let dns = self.dns.lock().unwrap().clone();
        let _sa = resolve_wg_target(
            &self.tag,
            &self.peers,
            self.endpoint_form,
            dns.as_ref(),
            dest,
            ctx,
        )
        .await?;
        let stack = self.ensure_stack().await?;
        let inner = stack.dial_udp().await?;
        Ok(Box::new(WgConstrainedUdpSession {
            inner,
            peers: self.peers.clone(),
            endpoint_form: self.endpoint_form,
            tag: self.tag.clone(),
            dns,
            ctx: ctx.clone(),
        }))
    }
}

struct WgConstrainedUdpSession {
    inner: StackUdpSession,
    peers: Vec<WgPeer>,
    endpoint_form: bool,
    tag: String,
    dns: Option<Arc<crate::dns::DnsClient>>,
    ctx: core::DialContext,
}

#[async_trait]
impl UdpSession for WgConstrainedUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        self.ctx.constraint.check_tunnel(&self.tag)?;
        let sa = resolve_wg_target(
            &self.tag,
            &self.peers,
            self.endpoint_form,
            self.dns.as_ref(),
            dest,
            &self.ctx,
        )
        .await?;
        self.inner.send(&Addr::Socket(sa), data).await
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.inner.recv().await
    }
}

fn parse_reserved(v: &Value, key: &str) -> Result<Option<[u8; 3]>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            if arr.len() != 3 {
                return Err(anyhow!("wireguard reserved must be 3 bytes"));
            }
            let mut out = [0u8; 3];
            for (i, x) in arr.iter().enumerate() {
                let n = x
                    .as_u64()
                    .ok_or_else(|| anyhow!("wireguard reserved entries must be numbers"))?;
                if n > 255 {
                    return Err(anyhow!("wireguard reserved entry {n} > 255"));
                }
                out[i] = n as u8;
            }
            Ok(Some(out))
        }
        Some(other) => Err(anyhow!("wireguard reserved must be array, got {other}")),
    }
}

/// String-or-array config fields must not swallow wrong JSON types
/// (e.g. `"address": 123` silently becoming "no addresses").
fn wg_str_list<'a>(v: &'a Value, key: &str, ctx: &str) -> Result<Vec<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s.as_str()]),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for (idx, item) in a.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow!("{ctx} {key}[{idx}] must be a string, got {item}"))?;
                out.push(s);
            }
            Ok(out)
        }
        Some(other) => Err(anyhow!(
            "{ctx} {key} must be a string or array, got {other}"
        )),
    }
}

fn parse_allowed_ips(v: &Value, ctx: &str) -> Result<Vec<(IpAddr, u8)>> {
    let mut out = Vec::new();
    for s in wg_str_list(v, "allowed_ips", ctx)? {
        out.push(parse_cidr(s).ok_or_else(|| anyhow!("{ctx} allowed_ips '{s}' invalid"))?);
    }
    Ok(out)
}

fn parse_wg_duration(v: &Value, key: &str) -> Result<Option<Duration>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .map(|s| core::duration_from_secs_f64(s).map(Some))
            .ok_or_else(|| anyhow!("wireguard {key}: bad duration"))?,
        Some(Value::String(s)) => core::parse_go_duration(s)
            .map(Some)
            .map_err(|e| anyhow!("wireguard {key}: {e}")),
        Some(other) => Err(anyhow!("wireguard {key} must be duration, got {other}")),
    }
}

/// Parse a WireGuard peer `endpoint` (`host:port` or
/// `[v6]:port`, port 1..=65535). Unbracketed IPv6 is ambiguous
/// (would misparse the last group as the port): reject. The host
/// must be non-empty and the bracketed form must hold a valid
/// IPv6 address (`:51820`, `[]:51820`, `[not-v6]:51820` are not
/// endpoints). Shared by the builder and `validate_config`
/// (VALIDATE-WIREGUARD-ENDPOINT-SEMANTICS-01).
pub(crate) fn parse_wg_endpoint(ep: &str) -> Result<Addr> {
    let (h, port, bracketed) = if let Some(rest) = ep.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("bad wg endpoint '{ep}'"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| anyhow!("bad wg endpoint '{ep}'"))?;
        (host, port, true)
    } else {
        if ep.matches(':').count() != 1 {
            return Err(anyhow!(
                "bad wg endpoint '{ep}' (expected host:port or [v6]:port)"
            ));
        }
        let (host, port) = ep.rsplit_once(':').unwrap();
        (host, port, false)
    };
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow!("bad wg endpoint port in '{ep}'"))?;
    if port == 0 {
        return Err(anyhow!("bad wg endpoint port 0 in '{ep}'"));
    }
    if bracketed {
        let ip: std::net::Ipv6Addr = h
            .parse()
            .map_err(|_| anyhow!("bad wg endpoint '{ep}' (bracketed host must be IPv6)"))?;
        return Ok(Addr::Socket(SocketAddr::new(IpAddr::V6(ip), port)));
    }
    if !core::is_valid_bare_host(h) {
        return Err(anyhow!("bad wg endpoint '{ep}' (invalid host)"));
    }
    Ok(match h.parse::<IpAddr>() {
        Ok(ip) => Addr::Socket(SocketAddr::new(ip, port)),
        Err(_) => Addr::Domain(h.to_string(), port),
    })
}

/// Peer `address` + `port` form (no `endpoint`): `address` is a
/// bare host (IP or domain, no brackets, non-empty). Shared by
/// the builder and `validate_config` so an empty/bracketed host
/// cannot slip through as an empty domain.
fn parse_wg_peer_address(host: &str, port: u16, ctx: &str) -> Result<Addr> {
    if !core::is_valid_bare_host(host) {
        return Err(anyhow!("{ctx} address '{host}' is not a valid host"));
    }
    Ok(match host.parse::<IpAddr>() {
        Ok(ip) => Addr::Socket(SocketAddr::new(ip, port)),
        Err(_) => Addr::Domain(host.to_string(), port),
    })
}

struct ParsedWgCfg {
    tag: String,
    private_key: [u8; 32],
    peers: Vec<WgPeer>,
    local_addrs: Vec<IpAddr>,
    mtu: usize,
    listen_port: u16,
    udp_timeout: Duration,
    endpoint_form: bool,
}

fn parse_wireguard_cfg(v: &Value) -> Result<ParsedWgCfg> {
    if !v.is_object() {
        return Err(anyhow!("wireguard must be an object, got {v}"));
    }
    let tag = core::s_strict(v, "tag", "wireguard")?
        .unwrap_or("")
        .to_string();
    if core::b_strict(v, "system", "wireguard")? {
        return Err(anyhow!(
            "wireguard system=true unsupported in this kernel (userspace stack only)"
        ));
    }
    if core::s_strict(v, "name", "wireguard")?.is_some_and(|s| !s.is_empty()) {
        return Err(anyhow!(
            "wireguard name is only for system interface (system=false here)"
        ));
    }
    if core::u_strict(v, "workers", "wireguard")?.is_some_and(|n| n != 0) {
        return Err(anyhow!(
            "wireguard workers unsupported in this kernel (single worker)"
        ));
    }
    // Upstream endpoint fields not implemented here: explicit zero
    // value ("" / false) is indistinguishable from absent in Go and
    // accepted, matching validate; non-default loud-fails. (Same
    // default-parity rule as TUN, VALIDATE-TUN-DEFAULT-PARITY-01.)
    for key in ["udp_mapping", "udp_filtering", "interface_name", "network"] {
        if core::s_strict(v, key, "wireguard")?.is_some_and(|s| !s.is_empty()) {
            return Err(anyhow!("wireguard {key} unsupported in this kernel"));
        }
    }
    if core::b_strict(v, "gso", "wireguard")? {
        return Err(anyhow!("wireguard gso unsupported in this kernel"));
    }
    if core::u_strict(v, "udp_nat_max", "wireguard")?.unwrap_or(0) != 0 {
        return Err(anyhow!("wireguard udp_nat_max unsupported in this kernel"));
    }
    let peers_arr = core::arr_strict(v, "peers", "wireguard")?;
    let endpoint_form = !peers_arr.is_empty() || v.get("address").is_some_and(|x| !x.is_null());
    let private_key = b64_key(
        core::s_strict(v, "private_key", "wireguard")?
            .ok_or_else(|| anyhow!("wireguard missing private_key"))?,
    )?;
    let mut local_addrs: Vec<IpAddr> = Vec::new();
    for key in ["local_address", "address"] {
        for s in wg_str_list(v, key, "wireguard")? {
            let (ip, _) = parse_cidr(s).ok_or_else(|| anyhow!("wireguard {key} '{s}' invalid"))?;
            local_addrs.push(ip);
        }
    }
    if local_addrs.is_empty() {
        if endpoint_form {
            return Err(anyhow!("wireguard address is required (endpoint form)"));
        }
        local_addrs.push("10.0.0.2".parse().unwrap());
    }
    let top_reserved = parse_reserved(v, "reserved")?.unwrap_or([0; 3]);
    let mut peers = Vec::new();
    for (idx, p) in peers_arr.into_iter().enumerate() {
        let pctx = format!("wireguard peers[{idx}]");
        if !p.is_object() {
            return Err(anyhow!("{pctx} must be an object, got {p}"));
        }
        if core::s_strict(p, "tag", &pctx)?.is_some_and(|s| !s.is_empty()) {
            return Err(anyhow!(
                "wireguard peers[].tag route selection unsupported in this kernel"
            ));
        }
        let public_key = b64_key(
            core::s_strict(p, "public_key", &pctx)?
                .ok_or_else(|| anyhow!("{pctx} missing public_key"))?,
        )?;
        let p_endpoint = core::s_strict(p, "endpoint", &pctx)?;
        let p_address = core::s_strict(p, "address", &pctx)?;
        let p_port = core::u16_strict(p, "port", &pctx)?;
        let endpoint = if let Some(ep) = p_endpoint {
            Some(parse_wg_endpoint(ep)?)
        } else if let Some(host) = p_address {
            let port = p_port.ok_or_else(|| anyhow!("{pctx} address set but port missing"))?;
            if port == 0 {
                return Err(anyhow!("{pctx} port must be in 1..=65535, got 0"));
            }
            Some(parse_wg_peer_address(host, port, &pctx)?)
        } else {
            None // server-side peer, endpoint learned from handshake
        };
        let keepalive =
            core::u16_strict(p, "persistent_keepalive_interval", &pctx)?.filter(|&n| n != 0);
        peers.push(WgPeer {
            public_key,
            endpoint,
            allowed_ips: parse_allowed_ips(p, &pctx)?,
            preshared_key: core::s_strict(p, "pre_shared_key", &pctx)?
                .map(b64_key)
                .transpose()?,
            keepalive,
            reserved: parse_reserved(p, "reserved")?.unwrap_or(top_reserved),
        });
    }
    if peers.is_empty() {
        if endpoint_form {
            return Err(anyhow!("wireguard peers is required (endpoint form)"));
        }
        // Legacy outbound form: peer_public_key + server/server_port.
        let public_key = b64_key(
            core::s_strict(v, "peer_public_key", "wireguard")?
                .ok_or_else(|| anyhow!("wireguard missing peer_public_key/peers"))?,
        )?;
        let keepalive =
            core::u16_strict(v, "persistent_keepalive_interval", "wireguard")?.filter(|&n| n != 0);
        let srv = core::server_addr(v)?;
        if srv.port() == 0 {
            return Err(anyhow!("wireguard server_port must be in 1..=65535, got 0"));
        }
        peers.push(WgPeer {
            public_key,
            endpoint: Some(srv),
            allowed_ips: parse_allowed_ips(v, "wireguard")?,
            preshared_key: core::s_strict(v, "pre_shared_key", "wireguard")?
                .map(b64_key)
                .transpose()?,
            keepalive,
            reserved: top_reserved,
        });
    }
    // 0..=65535 allows ephemeral/omitted listen_port for client-side peers; server peers check != 0 below.
    let listen_port = core::u16_strict(v, "listen_port", "wireguard")?.unwrap_or(0);
    if listen_port == 0 && peers.iter().any(|p| p.endpoint.is_none()) {
        return Err(anyhow!(
            "wireguard peer without address requires listen_port (server endpoint)"
        ));
    }
    let mtu = core::u_strict_range(v, "mtu", "wireguard", 576, 65535)?.unwrap_or(if endpoint_form {
        1408
    } else {
        1280
    }) as usize;
    let udp_timeout = parse_wg_duration(v, "udp_timeout")?.unwrap_or(Duration::from_secs(300));
    Ok(ParsedWgCfg {
        tag,
        private_key,
        peers,
        local_addrs,
        mtu,
        listen_port,
        udp_timeout,
        endpoint_form,
    })
}

/// `validate_config` entry point (wireguard endpoint/outbound):
/// shares the exact builder parser `parse_wireguard_cfg` (keys,
/// endpoints, address/port pairing, legacy aliasing, keepalive
/// u16 range, server-peer listen_port, required fields) so
/// validate, Engine::new, check, and direct build_outbound cannot
/// drift.
pub(crate) fn validate_wireguard_semantics(v: &Value) -> Result<()> {
    parse_wireguard_cfg(v).map(|_| ())
}

impl WgOutbound {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts_with_bootstrap(
        tag: String,
        private_key: [u8; 32],
        peers: Vec<WgPeer>,
        local_addrs: Vec<IpAddr>,
        mtu: usize,
        listen_port: u16,
        udp_timeout: Duration,
        endpoint_form: bool,
        bootstrap_dns: Option<SocketAddr>,
        bootstrap_dns_tag: Option<String>,
    ) -> Arc<Self> {
        let allowed_hosts: Vec<String> = peers
            .iter()
            .filter_map(|p| match &p.endpoint {
                Some(Addr::Domain(host, _)) => Some(host.clone()),
                _ => None,
            })
            .collect();
        let bootstrap_resolver = Arc::new(crate::dns::BootstrapResolver::with_dns_tag(
            tag.clone(),
            allowed_hosts,
            bootstrap_dns,
            bootstrap_dns_tag,
        ));
        let ob = Arc::new(WgOutbound {
            tag,
            private_key,
            peers,
            local_addrs,
            mtu,
            listen_port,
            udp_timeout,
            endpoint_form,
            bootstrap_resolver,
            dns: std::sync::Mutex::new(None),
            stack: Mutex::new(None),
            router: std::sync::Mutex::new(None),
            self_weak: std::sync::Mutex::new(None),
        });
        *ob.self_weak.lock().unwrap() = Some(Arc::downgrade(&ob));
        ob
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        tag: String,
        private_key: [u8; 32],
        peers: Vec<WgPeer>,
        local_addrs: Vec<IpAddr>,
        mtu: usize,
        listen_port: u16,
        udp_timeout: Duration,
        endpoint_form: bool,
    ) -> Arc<Self> {
        Self::from_parts_with_bootstrap(
            tag,
            private_key,
            peers,
            local_addrs,
            mtu,
            listen_port,
            udp_timeout,
            endpoint_form,
            None,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn bootstrap_resolver(&self) -> &Arc<crate::dns::BootstrapResolver> {
        &self.bootstrap_resolver
    }
}

fn parse_wireguard(v: &Value) -> Result<OutboundRef> {
    crate::validate::validate_wireguard_schema(v, "wireguard")?;
    let cfg = parse_wireguard_cfg(v)?;
    Ok(WgOutbound::from_parts(
        cfg.tag,
        cfg.private_key,
        cfg.peers,
        cfg.local_addrs,
        cfg.mtu,
        cfg.listen_port,
        cfg.udp_timeout,
        cfg.endpoint_form,
    ))
}

// ================= OpenVPN client =================
//
// 控制通道包（UDP）：
//   plain = [opcode<<3|key_id (1B)][session_id (8B)]
//           [ack_count (1B)][ack_pids (4B BE * N)][remote_session_id (8B, if N>0)]
//           [message_packet_id (4B BE, omitted for P_ACK_V1)][payload...]
//
// tls-auth (OpenVPN swap_hmac wire layout):
//   wire = [opcode<<3|key_id (1B)][session_id (8B)][HMAC (H B)][replay_pid (4B BE)][ts (4B BE)][plain[9..]]
//   HMAC = HMAC_<auth>(key[group*128+64 .. +H], replay_pid || ts || plain[0..])
//   key_direction=1 (client): send group=1, recv group=0; key_direction=0 (server): send group=0, recv group=1.
//
// tls-crypt (OpenVPN tls_crypt_wrap wire layout, always AES-256-CTR + HMAC-SHA256):
//   header = [opcode<<3|key_id (1B)][session_id (8B)][replay_pid (4B BE)][ts (4B BE)] (17B plaintext)
//   tag    = HMAC-SHA256(hmac_key[..32], header || plain[9..]) (32B)
//   ct     = AES-256-CTR(cipher_key[..32], iv=tag[..16], plain[9..])
//   wire   = header || tag || ct
//   client uses KEY_DIRECTION_INVERSE (send group=1, recv group=0).
//
// 数据通道 P_DATA_V2 (AES-256-GCM):
//   wire  = [opcode 9<<3|key_id (1B)][peer_id (3B BE)][packet_id (4B BE)][GCM tag (16B)][ciphertext]
//   nonce = packet_id BE (4B) || implicit_iv (8B), AAD = [opcode(1)][peer_id(3)][packet_id(4)] (8B).

const OVPN_P_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
const OVPN_P_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
const OVPN_P_CONTROL_V1: u8 = 4;
const OVPN_P_ACK_V1: u8 = 5;
const OVPN_P_DATA_V2: u8 = 9;
/// Max TLS payload chunk per P_CONTROL_V1 packet (stays comfortably inside OpenVPN tls-mtu 1250).
const OVPN_CTRL_CHUNK_SIZE: usize = 1000;
/// Bounded sliding replay window (64 packets, matching OpenVPN's default `--replay-window 64`).
const OVPN_REPLAY_WINDOW_SIZE: u32 = 64;
/// Maximum allowed clock skew for initial/new-epoch control-channel timestamps.
const OVPN_CTRL_MAX_TS_SKEW_SECS: u32 = 300;
/// Maximum age for accepting out-of-order lower packet IDs within the control replay window.
const OVPN_CTRL_REPLAY_TIME_SECS: u32 = 60;
/// Hard stop for outgoing 32-bit packet IDs before wrap (mirrors OpenVPN `PACKET_ID_WRAP_TRIGGER`),
/// preventing GCM nonce (`packet_id || implicit_iv`) reuse under the same session key.
const OVPN_DATA_PID_LIMIT: u32 = 0xff00_0000;

fn ovpn_now_secs() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OvpnCipher {
    Aes128Gcm,
    Aes256Gcm,
    Aes128Cbc,
    Aes256Cbc,
}
impl OvpnCipher {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "AES-128-GCM" => Ok(Self::Aes128Gcm),
            "AES-256-GCM" => Ok(Self::Aes256Gcm),
            "AES-128-CBC" => Ok(Self::Aes128Cbc),
            "AES-256-CBC" => Ok(Self::Aes256Cbc),
            _ => bail!(
                "openvpn cipher unsupported: {s} (supported: AES-128-GCM, AES-256-GCM, AES-128-CBC, AES-256-CBC)"
            ),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "AES-128-GCM",
            Self::Aes256Gcm => "AES-256-GCM",
            Self::Aes128Cbc => "AES-128-CBC",
            Self::Aes256Cbc => "AES-256-CBC",
        }
    }
    fn key_bits(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes128Cbc => 128,
            Self::Aes256Gcm | Self::Aes256Cbc => 256,
        }
    }
}

/// Bounded 64-packet sliding replay window for 32-bit OpenVPN packet IDs.
/// Rejects `pid == 0`, duplicate packet IDs, and packets older than `max_id - 63`.
#[derive(Default, Debug)]
struct OvpnReplayWindow {
    max_id: u32,
    bitmap: u64,
}
impl OvpnReplayWindow {
    fn new() -> Self {
        Self::default()
    }
    fn check_and_accept(&mut self, pid: u32) -> Result<()> {
        if pid == 0 {
            bail!("openvpn replay: packet_id 0 rejected");
        }
        if self.max_id == 0 {
            self.max_id = pid;
            self.bitmap = 1;
            return Ok(());
        }
        if pid > self.max_id {
            let shift = pid - self.max_id;
            if shift >= OVPN_REPLAY_WINDOW_SIZE {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_id = pid;
            return Ok(());
        }
        let diff = self.max_id - pid;
        if diff >= OVPN_REPLAY_WINDOW_SIZE {
            bail!(
                "openvpn replay: packet_id {pid} outside window (max {})",
                self.max_id
            );
        }
        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            bail!("openvpn replay: duplicate packet_id {pid}");
        }
        self.bitmap |= mask;
        Ok(())
    }
}

/// Session-scoped control-channel replay window for `tls-auth` / `tls-crypt`
/// long-form packet IDs `(ts, pid)`. Must only be updated after authentication succeeds.
#[derive(Default, Debug)]
struct OvpnCtrlReplayWindow {
    initialized: bool,
    max_ts: u32,
    last_advance_secs: u32,
    pid_window: OvpnReplayWindow,
}
impl OvpnCtrlReplayWindow {
    fn new() -> Self {
        Self::default()
    }
    fn check_and_accept(&mut self, pid: u32, ts: u32, now_secs: u32) -> Result<()> {
        if pid == 0 || ts == 0 {
            bail!("openvpn control replay: invalid pid={pid} ts={ts}");
        }
        if !self.initialized {
            if ts.abs_diff(now_secs) > OVPN_CTRL_MAX_TS_SKEW_SECS {
                bail!(
                    "openvpn control replay: initial timestamp {ts} outside allowed skew from {now_secs}"
                );
            }
            self.initialized = true;
            self.max_ts = ts;
            self.last_advance_secs = now_secs;
            self.pid_window = OvpnReplayWindow::new();
            return self.pid_window.check_and_accept(pid);
        }
        if ts < self.max_ts {
            bail!(
                "openvpn control replay: stale timestamp {ts} < {}",
                self.max_ts
            );
        }
        if ts > self.max_ts {
            if ts > now_secs.saturating_add(OVPN_CTRL_MAX_TS_SKEW_SECS) {
                bail!(
                    "openvpn control replay: future timestamp {ts} exceeds allowed skew from {now_secs}"
                );
            }
            self.max_ts = ts;
            self.last_advance_secs = now_secs;
            self.pid_window = OvpnReplayWindow::new();
            return self.pid_window.check_and_accept(pid);
        }
        // Same timestamp epoch (`ts == self.max_ts`).
        if pid <= self.pid_window.max_id
            && now_secs.saturating_sub(self.last_advance_secs) > OVPN_CTRL_REPLAY_TIME_SECS
        {
            bail!(
                "openvpn control replay: out-of-order pid={pid} expired (max {})",
                self.pid_window.max_id
            );
        }
        let advancing = pid > self.pid_window.max_id;
        self.pid_window.check_and_accept(pid)?;
        if advancing {
            self.last_advance_secs = now_secs;
        }
        Ok(())
    }
}

/// Strictly monotonic data-channel packet ID allocator that stops before wrapping
/// so a session key can never reuse a 96-bit GCM nonce (`pid || implicit_iv`).
#[derive(Debug, Clone)]
struct OvpnDataPidAllocator {
    next_pid: u32,
    exhausted: bool,
}
impl OvpnDataPidAllocator {
    fn new() -> Self {
        Self::starting_at(1)
    }
    fn starting_at(start: u32) -> Self {
        Self {
            next_pid: start,
            exhausted: start == 0 || start > OVPN_DATA_PID_LIMIT,
        }
    }
    fn alloc(&mut self) -> Result<u32> {
        if self.exhausted || self.next_pid == 0 || self.next_pid > OVPN_DATA_PID_LIMIT {
            self.exhausted = true;
            bail!("openvpn data packet_id limit reached; refusing nonce reuse");
        }
        let pid = self.next_pid;
        if pid == OVPN_DATA_PID_LIMIT {
            self.exhausted = true;
        } else {
            self.next_pid = pid + 1;
        }
        Ok(pid)
    }
}

fn alloc_ctrl_wrap_pid(counter: &AtomicU32) -> Result<u32> {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur == 0 || cur > OVPN_DATA_PID_LIMIT {
            bail!("openvpn control wrap packet_id limit reached");
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(pid) => return Ok(pid),
            Err(next) => cur = next,
        }
    }
}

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
        if inside && !line.is_empty() && !line.starts_with('#') {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OvpnAuthDigest {
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}
impl OvpnAuthDigest {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "MD5" => Ok(Self::Md5),
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA384" | "SHA-384" => Ok(Self::Sha384),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            _ => bail!("openvpn auth digest unsupported: {s}"),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }
    fn digest_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        use hmac::{Hmac, Mac};
        // OpenVPN `init_key_ctx` uses `md_kt_size(digest)` bytes of `key->hmac`.
        let k = &key[..key.len().min(self.digest_len())];
        match self {
            Self::Md5 => {
                let mut data = Vec::new();
                for p in parts {
                    data.extend_from_slice(p);
                }
                hmac_md5(k, &data).to_vec()
            }
            Self::Sha1 => {
                let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha256 => {
                let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut mac = <Hmac<sha2::Sha384> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.finalize().into_bytes().to_vec()
            }
            Self::Sha512 => {
                let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.finalize().into_bytes().to_vec()
            }
        }
    }
    fn verify(self, key: &[u8], parts: &[&[u8]], tag: &[u8]) -> Result<()> {
        use hmac::{Hmac, Mac};
        let k = &key[..key.len().min(self.digest_len())];
        match self {
            Self::Md5 => {
                let mut data = Vec::new();
                for p in parts {
                    data.extend_from_slice(p);
                }
                let expected = hmac_md5(k, &data);
                if tag.len() != expected.len() {
                    bail!("tls-auth HMAC mismatch");
                }
                let diff = expected
                    .iter()
                    .zip(tag.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b));
                if diff != 0 {
                    bail!("tls-auth HMAC mismatch");
                }
                Ok(())
            }
            Self::Sha1 => {
                let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.verify_slice(tag)
                    .map_err(|_| anyhow!("tls-auth HMAC mismatch"))
            }
            Self::Sha256 => {
                let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.verify_slice(tag)
                    .map_err(|_| anyhow!("tls-auth HMAC mismatch"))
            }
            Self::Sha384 => {
                let mut mac = <Hmac<sha2::Sha384> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.verify_slice(tag)
                    .map_err(|_| anyhow!("tls-auth HMAC mismatch"))
            }
            Self::Sha512 => {
                let mut mac = <Hmac<sha2::Sha512> as Mac>::new_from_slice(k).unwrap();
                for p in parts {
                    mac.update(p);
                }
                mac.verify_slice(tag)
                    .map_err(|_| anyhow!("tls-auth HMAC mismatch"))
            }
        }
    }
}

#[derive(Clone)]
enum OvpnTlsWrap {
    None,
    Auth {
        key: [u8; 256],
        direction: u8,
        digest: OvpnAuthDigest,
    },
    Crypt {
        key: [u8; 256],
        /// Client = 1 (`KEY_DIRECTION_INVERSE`), server = 0 (`KEY_DIRECTION_NORMAL`).
        direction: u8,
    },
}
impl OvpnTlsWrap {
    fn auth_hmac_key(&self, sending: bool) -> Option<(&[u8], OvpnAuthDigest)> {
        match self {
            OvpnTlsWrap::Auth {
                key,
                direction,
                digest,
            } => {
                // Static key layout: 2 x (64B cipher + 64B hmac).
                // OpenVPN `key_direction_state_init`:
                //   direction=0 (server): send=keys[0], recv=keys[1]
                //   direction=1 (client): send=keys[1], recv=keys[0]
                // OpenVPN `init_key_ctx` passes `md_kt_size(digest)` bytes of `key->hmac`.
                let group = if sending { *direction } else { 1 - *direction } as usize;
                let start = group * 128 + 64;
                Some((&key[start..start + digest.digest_len()], *digest))
            }
            _ => None,
        }
    }
    fn crypt_keys(&self, sending: bool) -> Option<(&[u8], &[u8])> {
        match self {
            OvpnTlsWrap::Crypt { key, direction } => {
                // OpenVPN `tls_crypt_kt()`: AES-256-CTR (32B) + HMAC-SHA256 (32B).
                // Client uses KEY_DIRECTION_INVERSE (direction=1): send=keys[1], recv=keys[0].
                let group = if sending { *direction } else { 1 - *direction } as usize;
                let cipher_start = group * 128;
                let hmac_start = cipher_start + 64;
                Some((
                    &key[cipher_start..cipher_start + 32],
                    &key[hmac_start..hmac_start + 32],
                ))
            }
            _ => None,
        }
    }
    /// 给控制包加 tls-auth/tls-crypt 包装。`replay_pid` 必须从 1 起单调递增。
    fn wrap(&self, replay_pid: u32, ts: u32, plain: &[u8]) -> Vec<u8> {
        use hmac::{Hmac, Mac};
        match self {
            OvpnTlsWrap::None => plain.to_vec(),
            OvpnTlsWrap::Auth { .. } => {
                assert!(plain.len() >= 9, "control packet must include opcode + sid");
                let (hmac_key, digest) = self.auth_hmac_key(true).unwrap();
                let pid_bytes = replay_pid.to_be_bytes();
                let ts_bytes = ts.to_be_bytes();
                // Pre-swap HMAC input: [replay_pid(4)][ts(4)][opcode(1)][session_id(8)][rest...]
                let tag = digest.hmac(hmac_key, &[&pid_bytes, &ts_bytes, plain]);
                // Post-swap wire layout: [opcode(1)][session_id(8)][HMAC(H)][replay_pid(4)][ts(4)][rest...]
                let mut out = Vec::with_capacity(plain.len() + tag.len() + 8);
                out.extend_from_slice(&plain[..9]);
                out.extend_from_slice(&tag);
                out.extend_from_slice(&pid_bytes);
                out.extend_from_slice(&ts_bytes);
                out.extend_from_slice(&plain[9..]);
                out
            }
            OvpnTlsWrap::Crypt { .. } => {
                assert!(plain.len() >= 9, "control packet must include opcode + sid");
                let (cipher_key, hmac_key) = self.crypt_keys(true).unwrap();
                // OpenVPN `tls_crypt_wrap`:
                //   AD header (17B plaintext) = [opcode(1)][session_id(8)][replay_pid(4)][ts(4)]
                //   tag = HMAC-SHA256(hmac_key[..32], header || plain[9..])
                //   ct  = AES-256-CTR(cipher_key[..32], iv=tag[..16], plain[9..])
                //   wire = header || tag || ct
                let mut header = [0u8; 17];
                header[..9].copy_from_slice(&plain[..9]);
                header[9..13].copy_from_slice(&replay_pid.to_be_bytes());
                header[13..17].copy_from_slice(&ts.to_be_bytes());
                let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(hmac_key).unwrap();
                mac.update(&header);
                mac.update(&plain[9..]);
                let tag = mac.finalize().into_bytes();
                let mut enc = plain[9..].to_vec();
                ovpn_ctr_xform(cipher_key, &tag[..16], &mut enc);
                let mut out = Vec::with_capacity(17 + 32 + enc.len());
                out.extend_from_slice(&header);
                out.extend_from_slice(&tag);
                out.extend_from_slice(&enc);
                out
            }
        }
    }
    fn unwrap(
        &self,
        packet: &[u8],
        replay: &mut OvpnCtrlReplayWindow,
        now_secs: u32,
    ) -> Result<Vec<u8>> {
        use hmac::{Hmac, Mac};
        match self {
            OvpnTlsWrap::None => Ok(packet.to_vec()),
            OvpnTlsWrap::Auth { .. } => {
                let (hmac_key, digest) = self.auth_hmac_key(false).unwrap();
                let hlen = digest.digest_len();
                if packet.len() < 9 + hlen + 8 {
                    bail!("tls-auth packet too short");
                }
                let hdr = &packet[..9];
                let tag = &packet[9..9 + hlen];
                let pid_ts = &packet[9 + hlen..9 + hlen + 8];
                let rest = &packet[9 + hlen + 8..];
                // Pre-swap HMAC input: [replay_pid(4)][ts(4)][opcode(1)][session_id(8)][rest...]
                digest.verify(hmac_key, &[pid_ts, hdr, rest], tag)?;
                // Only check and update the replay window AFTER authentication succeeds.
                let replay_pid = u32::from_be_bytes(pid_ts[..4].try_into().unwrap());
                let replay_ts = u32::from_be_bytes(pid_ts[4..8].try_into().unwrap());
                replay.check_and_accept(replay_pid, replay_ts, now_secs)?;
                let mut out = Vec::with_capacity(9 + rest.len());
                out.extend_from_slice(hdr);
                out.extend_from_slice(rest);
                Ok(out)
            }
            OvpnTlsWrap::Crypt { .. } => {
                let (cipher_key, hmac_key) = self.crypt_keys(false).unwrap();
                if packet.len() < 17 + 32 {
                    bail!("tls-crypt packet too short");
                }
                let header = &packet[..17];
                let tag = &packet[17..49];
                let mut pt = packet[49..].to_vec();
                ovpn_ctr_xform(cipher_key, &tag[..16], &mut pt);
                let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(hmac_key).unwrap();
                mac.update(header);
                mac.update(&pt);
                mac.verify_slice(tag)
                    .map_err(|_| anyhow!("tls-crypt HMAC mismatch"))?;
                // Only check and update the replay window AFTER authentication succeeds.
                let replay_pid = u32::from_be_bytes(header[9..13].try_into().unwrap());
                let replay_ts = u32::from_be_bytes(header[13..17].try_into().unwrap());
                replay.check_and_accept(replay_pid, replay_ts, now_secs)?;
                let mut out = Vec::with_capacity(9 + pt.len());
                out.extend_from_slice(&packet[..9]);
                out.extend_from_slice(&pt);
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
    let half = secret.len().div_ceil(2);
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
    cipher: OvpnCipher,
    auth: OvpnAuthDigest,
    recv_replay: std::sync::Mutex<OvpnReplayWindow>,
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
        cipher: OvpnCipher::Aes256Gcm,
        auth: OvpnAuthDigest::Sha256,
        recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
    }
}
fn ovpn_cbc_xform(key: &[u8], iv: &[u8; 16], data: &mut [u8], encrypt: bool, aes256: bool) {
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    let mut prev = *iv;
    if aes256 {
        let cipher = aes::Aes256::new_from_slice(&key[..32]).unwrap();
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
    } else {
        let cipher = aes::Aes128::new_from_slice(&key[..16]).unwrap();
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
}
fn ovpn_data_encrypt(keys: &OvpnDataKeys, packet_id: u32, ip_pkt: &[u8]) -> Result<Vec<u8>> {
    if packet_id == 0 {
        bail!("openvpn data encrypt: packet_id 0 rejected");
    }
    match keys.cipher {
        OvpnCipher::Aes128Cbc | OvpnCipher::Aes256Cbc => {
            // P_DATA_V1 CBC: [opcode 6<<3][HMAC(auth)][IV 16B][AES-{128,256}-CBC(pid || payload || PKCS7)]
            let iv: [u8; 16] = rand::random();
            let mut plain = Vec::with_capacity(4 + ip_pkt.len() + 16);
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.extend_from_slice(ip_pkt);
            let pad = 16 - (plain.len() % 16);
            plain.extend(std::iter::repeat_n(pad as u8, pad));
            ovpn_cbc_xform(
                &keys.send_key,
                &iv,
                &mut plain,
                true,
                keys.cipher == OvpnCipher::Aes256Cbc,
            );
            let mut body = Vec::with_capacity(16 + plain.len());
            body.extend_from_slice(&iv);
            body.extend_from_slice(&plain);
            let tag = keys.auth.hmac(&keys.send_hmac, &[&body]);
            let mut out = Vec::with_capacity(1 + tag.len() + body.len());
            out.push(6 << 3);
            out.extend_from_slice(&tag);
            out.extend_from_slice(&body);
            Ok(out)
        }
        OvpnCipher::Aes128Gcm | OvpnCipher::Aes256Gcm => {
            use aes_gcm::aead::AeadInPlace;
            use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
            // OpenVPN P_DATA_V2 AEAD wire layout:
            //   [opcode 9<<3|key_id (1B)][peer_id (3B BE)][packet_id (4B BE)][GCM tag (16B)][ciphertext]
            //   nonce = packet_id (4B BE) || implicit_iv (8B), AAD = packet[..8]
            let mut out = Vec::with_capacity(8 + 16 + ip_pkt.len());
            out.push(OVPN_P_DATA_V2 << 3);
            out.extend_from_slice(&keys.peer_id.to_be_bytes()[1..]); // peer_id 3B
            out.extend_from_slice(&packet_id.to_be_bytes());
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
            nonce[4..].copy_from_slice(&keys.send_iv);
            let mut ct = ip_pkt.to_vec();
            let tag = match keys.cipher {
                OvpnCipher::Aes128Gcm => {
                    let cipher = Aes128Gcm::new_from_slice(&keys.send_key[..16]).unwrap();
                    cipher
                        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &out, &mut ct)
                        .map_err(|_| anyhow!("aes-128-gcm encrypt failed"))?
                }
                OvpnCipher::Aes256Gcm => {
                    let cipher = Aes256Gcm::new_from_slice(&keys.send_key[..32]).unwrap();
                    cipher
                        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &out, &mut ct)
                        .map_err(|_| anyhow!("aes-256-gcm encrypt failed"))?
                }
                _ => unreachable!(),
            };
            out.extend_from_slice(&tag);
            out.extend_from_slice(&ct);
            Ok(out)
        }
    }
}
fn ovpn_data_decrypt(keys: &OvpnDataKeys, packet: &[u8]) -> Result<Vec<u8>> {
    match keys.cipher {
        OvpnCipher::Aes128Cbc | OvpnCipher::Aes256Cbc => {
            // [opcode][HMAC(auth)][IV 16B][ct(pid+payload+pad)]
            let hlen = keys.auth.digest_len();
            if packet.len() < 1 + hlen + 16 + 16 {
                bail!("cbc data packet too short");
            }
            let tag = &packet[1..1 + hlen];
            let body = &packet[1 + hlen..];
            keys.auth
                .verify(&keys.recv_hmac, &[body], tag)
                .map_err(|_| anyhow!("openvpn cbc HMAC mismatch"))?;
            let iv: [u8; 16] = body[0..16].try_into().unwrap();
            let mut plain = body[16..].to_vec();
            if !plain.len().is_multiple_of(16) {
                bail!("cbc ct not block aligned");
            }
            ovpn_cbc_xform(
                &keys.recv_key,
                &iv,
                &mut plain,
                false,
                keys.cipher == OvpnCipher::Aes256Cbc,
            );
            let pad = *plain.last().unwrap_or(&0) as usize;
            if pad == 0
                || pad > 16
                || pad > plain.len()
                || !plain[plain.len() - pad..].iter().all(|&b| b == pad as u8)
            {
                bail!("cbc bad padding");
            }
            plain.truncate(plain.len() - pad);
            if plain.len() < 4 {
                bail!("cbc plain too short");
            }
            let packet_id = u32::from_be_bytes(plain[..4].try_into().unwrap());
            // Check and update key-scoped replay window AFTER HMAC & decryption succeed.
            keys.recv_replay
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_accept(packet_id)?;
            Ok(plain[4..].to_vec())
        }
        OvpnCipher::Aes128Gcm | OvpnCipher::Aes256Gcm => {
            use aes_gcm::aead::AeadInPlace;
            use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
            // P_DATA_V2: [opcode(1)][peer_id(3)][packet_id(4)][tag(16)][ct], AAD = packet[..8]
            // P_DATA_V1: [opcode(1)][packet_id(4)][tag(16)][ct],             AAD = packet[1..5]
            let is_v1 = packet.first().map(|b| b >> 3) == Some(6);
            let hdr_len = if is_v1 { 5 } else { 8 };
            if packet.len() < hdr_len + 16 {
                bail!("data packet too short");
            }
            let packet_id = u32::from_be_bytes(packet[hdr_len - 4..hdr_len].try_into().unwrap());
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&packet_id.to_be_bytes());
            nonce[4..].copy_from_slice(&keys.recv_iv);
            let aad = if is_v1 { &packet[1..5] } else { &packet[..8] };
            let tag = aes_gcm::Tag::from_slice(&packet[hdr_len..hdr_len + 16]);
            let mut pt = packet[hdr_len + 16..].to_vec();
            match keys.cipher {
                OvpnCipher::Aes128Gcm => {
                    let cipher = Aes128Gcm::new_from_slice(&keys.recv_key[..16]).unwrap();
                    cipher
                        .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut pt, tag)
                        .map_err(|_| anyhow!("openvpn data decrypt failed"))?;
                }
                OvpnCipher::Aes256Gcm => {
                    let cipher = Aes256Gcm::new_from_slice(&keys.recv_key[..32]).unwrap();
                    cipher
                        .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut pt, tag)
                        .map_err(|_| anyhow!("openvpn data decrypt failed"))?;
                }
                _ => unreachable!(),
            }
            // Check and update key-scoped replay window AFTER AEAD authentication succeeds.
            keys.recv_replay
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_accept(packet_id)?;
            Ok(pt)
        }
    }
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
    cipher: OvpnCipher,
    auth: OvpnAuthDigest,
    tcp: bool,
    mtu: usize,
    bootstrap_resolver: Arc<crate::dns::BootstrapResolver>,
    dns: std::sync::Mutex<Option<Arc<crate::dns::DnsClient>>>,
    stack: Mutex<Option<(StackHandle, Arc<AtomicBool>)>>,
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
#[derive(Clone)]
struct OvpnAckCtx {
    pkt_tx: mpsc::Sender<Vec<u8>>,
    client_session: [u8; 8],
    wrap: OvpnTlsWrap,
    /// Shared strictly-monotonic replay-protection packet ID for ALL outgoing
    /// control-channel packets (starts at 1; OpenVPN rejects packet_id == 0).
    next_wrap_pid: Arc<AtomicU32>,
    wrap_ts: u32,
    send_immediate_ack: bool,
    hard_reset_ready: Arc<tokio::sync::Notify>,
}

#[allow(clippy::too_many_arguments)]
async fn handle_ovpn_packet(
    packet: &[u8],
    wrap: &OvpnTlsWrap,
    ctrl_replay: &Arc<Mutex<OvpnCtrlReplayWindow>>,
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
            match ovpn_data_decrypt(&keys, packet) {
                Ok(ip_pkt) => {
                    let _ = data_in_tx.send(ip_pkt).await;
                }
                Err(e) => {
                    tracing::warn!("{e}");
                }
            }
        }
        return;
    }
    let plain = {
        let mut replay = ctrl_replay.lock().await;
        match wrap.unwrap(packet, &mut replay, ovpn_now_secs()) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("openvpn unwrap failed: {e}");
                return;
            }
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
    if ack_ctx.send_immediate_ack {
        let Ok(wrap_pid) = alloc_ctrl_wrap_pid(&ack_ctx.next_wrap_pid) else {
            tracing::error!("openvpn control wrap pid limit reached; dropping immediate ACK");
            return;
        };
        let mut ack_pkt = vec![OVPN_P_ACK_V1 << 3];
        ack_pkt.extend_from_slice(&ack_ctx.client_session);
        ack_pkt.push(1);
        ack_pkt.extend_from_slice(&pid.to_be_bytes());
        ack_pkt.extend_from_slice(&remote_session);
        let wrapped = ack_ctx.wrap.wrap(wrap_pid, ack_ctx.wrap_ts, &ack_pkt);
        let _ = ack_ctx.pkt_tx.send(wrapped).await;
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
        // hard reset 占 pid 0，推进期望序号并通知主握手协程
        {
            let mut st = ctrl_state.lock().await;
            if st.next_expected == 0 {
                st.next_expected = 1;
            }
        }
        ack_ctx.hard_reset_ready.notify_one();
    }
}

impl OvpnOutbound {
    async fn connect_stack(&self) -> Result<(StackHandle, Arc<AtomicBool>)> {
        // Leak surface 5 (A-P1-4): resolve OpenVPN server endpoint strictly through
        // whitelisted BootstrapResolver rather than bare `self.server.resolve()`.
        let server_sa = match &self.server {
            Addr::Socket(sa) => *sa,
            Addr::Domain(host, port) => self
                .bootstrap_resolver
                .resolve(host, *port)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    anyhow!(
                        "openvpn '{}': bootstrap dns returned no addresses for '{host}'",
                        self.tag
                    )
                })?,
        };
        // 统一包通道：UDP 直接发包；TCP 按 OpenVPN TCP 帧 [u16BE 长度][包] 收发
        let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(512);
        let (ctrl_in_tx, mut ctrl_in_rx) = mpsc::channel::<Vec<u8>>(64);
        let (data_in_tx, mut data_in_rx) = mpsc::channel::<Vec<u8>>(256);
        let tap_state = Arc::new(Mutex::new(TapState::default()));
        let data_keys: Arc<Mutex<Option<Arc<OvpnDataKeys>>>> = Arc::new(Mutex::new(None));
        let ctrl_replay = Arc::new(Mutex::new(OvpnCtrlReplayWindow::new()));
        let session_dead = Arc::new(AtomicBool::new(false));
        let server_session = Arc::new(Mutex::new([0u8; 8]));
        let pending_acks = Arc::new(Mutex::new(Vec::<u32>::new()));
        let unacked = Arc::new(Mutex::new(HashMap::<u32, Vec<u8>>::new()));
        let client_session: [u8; 8] = rand::random();
        let next_msg_pid = Arc::new(AtomicU32::new(0));
        // Control-channel replay-protection packet_id starts at 1 (OpenVPN rejects 0)
        // and is shared across HARD_RESET, P_CONTROL_V1, P_ACK_V1, and retransmits.
        let next_wrap_pid = Arc::new(AtomicU32::new(1));
        let wrap_ts = ovpn_now_secs();
        let hard_reset_ready = Arc::new(tokio::sync::Notify::new());
        let ctrl_state = Arc::new(Mutex::new(OvpnCtrlState::default()));
        let ack_ctx = OvpnAckCtx {
            pkt_tx: pkt_tx.clone(),
            client_session,
            wrap: self.wrap.clone(),
            next_wrap_pid: next_wrap_pid.clone(),
            wrap_ts,
            send_immediate_ack: !self.tcp,
            hard_reset_ready: hard_reset_ready.clone(),
        };
        if self.tcp {
            let stream = tokio::time::timeout(
                Duration::from_secs(15),
                tokio::net::TcpStream::connect(server_sa),
            )
            .await
            .map_err(|_| anyhow!("openvpn TCP connect timeout"))??;
            let _ = stream.set_nodelay(true);
            let (mut rd, mut wr) = stream.into_split();
            let dead_wr = session_dead.clone();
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
                dead_wr.store(true, Ordering::Release);
            });
            let wrap = self.wrap.clone();
            let ctrl_replay = ctrl_replay.clone();
            let (ss, pa, ua, dk) = (
                server_session.clone(),
                pending_acks.clone(),
                unacked.clone(),
                data_keys.clone(),
            );
            let ctrl_state = ctrl_state.clone();
            let ack_ctx = ack_ctx.clone();
            let dead_rd = session_dead.clone();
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
                        &ctrl_replay,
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
                dead_rd.store(true, Ordering::Release);
            });
        } else {
            let udp = Arc::new(tokio::net::UdpSocket::bind("0.0.0.0:0").await?);
            udp.connect(server_sa).await?;
            let udp_tx = udp.clone();
            let dead_wr = session_dead.clone();
            tokio::spawn(async move {
                while let Some(pkt) = pkt_rx.recv().await {
                    let _ = udp_tx.send(&pkt).await;
                }
                dead_wr.store(true, Ordering::Release);
            });
            let wrap = self.wrap.clone();
            let ctrl_replay = ctrl_replay.clone();
            let (ss, pa, ua, dk) = (
                server_session.clone(),
                pending_acks.clone(),
                unacked.clone(),
                data_keys.clone(),
            );
            let ctrl_state = ctrl_state.clone();
            let ack_ctx = ack_ctx.clone();
            let dead_rd = session_dead.clone();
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
                        &ctrl_replay,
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
                dead_rd.store(true, Ordering::Release);
            });
        }
        // 控制包发送闭包
        let send_control = {
            let pkt_tx = pkt_tx.clone();
            let wrap = self.wrap.clone();
            let server_session = server_session.clone();
            let next_msg_pid = next_msg_pid.clone();
            let next_wrap_pid = next_wrap_pid.clone();
            let pending_acks = pending_acks.clone();
            let unacked = unacked.clone();
            move |opcode: u8, payload: Vec<u8>| {
                let pkt_tx = pkt_tx.clone();
                let wrap = wrap.clone();
                let server_session = server_session.clone();
                let next_msg_pid = next_msg_pid.clone();
                let next_wrap_pid = next_wrap_pid.clone();
                let pending_acks = pending_acks.clone();
                let unacked = unacked.clone();
                async move {
                    let msg_pid = next_msg_pid.fetch_add(1, Ordering::Relaxed);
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
                    pkt.extend_from_slice(&msg_pid.to_be_bytes());
                    pkt.extend_from_slice(&payload);
                    // Store plain control packet so UDP retransmits allocate a fresh replay pid.
                    unacked.lock().await.insert(msg_pid, pkt.clone());
                    let Ok(wrap_pid) = alloc_ctrl_wrap_pid(&next_wrap_pid) else {
                        tracing::error!("openvpn control wrap pid limit reached");
                        return msg_pid;
                    };
                    let wrapped = wrap.wrap(wrap_pid, wrap_ts, &pkt);
                    let _ = pkt_tx.send(wrapped).await;
                    msg_pid
                }
            }
        };

        // TLS 桥：duplex 一端给 rustls，另一端 <-> 控制包 payload
        let (tls_side, bridge_side) = tokio::io::duplex(64 * 1024);

        // 重传未 ack 控制包（TCP 本身可靠，不重传）
        if !self.tcp {
            let pkt_tx = pkt_tx.clone();
            let unacked = unacked.clone();
            let wrap = self.wrap.clone();
            let next_wrap_pid = next_wrap_pid.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if pkt_tx.is_closed() {
                        break;
                    }
                    let pkts: Vec<Vec<u8>> = unacked.lock().await.values().cloned().collect();
                    for p in pkts {
                        let Ok(wrap_pid) = alloc_ctrl_wrap_pid(&next_wrap_pid) else {
                            return;
                        };
                        let wrapped = wrap.wrap(wrap_pid, wrap_ts, &p);
                        if pkt_tx.send(wrapped).await.is_err() {
                            return;
                        }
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
                let mut buf = vec![0u8; OVPN_CTRL_CHUNK_SIZE];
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
        // Hard reset: send HARD_RESET_CLIENT_V2 and wait briefly for HARD_RESET_SERVER_V2
        send_control(OVPN_P_CONTROL_HARD_RESET_CLIENT_V2, Vec::new()).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), hard_reset_ready.notified()).await;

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
        let sni_host = self
            .server_name
            .clone()
            .unwrap_or_else(|| self.server.host());
        let sni = rustls::pki_types::ServerName::try_from(sni_host)
            .unwrap_or_else(|_| rustls::pki_types::ServerName::try_from("localhost").unwrap());
        let mut tls =
            tokio::time::timeout(Duration::from_secs(15), connector.connect(sni, tls_side))
                .await
                .map_err(|_| anyhow!("openvpn TLS timeout"))?
                .map_err(|e| anyhow!("openvpn TLS: {e}"))?;
        tracing::info!("openvpn TLS handshake completed");

        // key-method-2
        let mut pre_master = [0u8; 48];
        {
            use rand::RngCore;
            rand::thread_rng().fill_bytes(&mut pre_master);
        }
        let client_r1: [u8; 32] = rand::random();
        let client_r2: [u8; 32] = rand::random();
        let proto_name = if self.tcp { "TCPv4_CLIENT" } else { "UDPv4" };
        let keysize = self.cipher.key_bits();
        let options = format!(
            "V4,dev-type tun,link-mtu 1550,tun-mtu 1500,proto {proto_name},cipher {},auth {},keysize {keysize},key-method 2,tls-client",
            self.cipher.as_str(),
            self.auth.as_str()
        );
        let mut key_msg = Vec::new();
        key_msg.extend_from_slice(&0u32.to_be_bytes());
        key_msg.push(2); // key method
        key_msg.extend_from_slice(&pre_master);
        key_msg.extend_from_slice(&client_r1);
        key_msg.extend_from_slice(&client_r2);
        key_msg.extend_from_slice(&(options.len() as u16 + 1).to_be_bytes());
        key_msg.extend_from_slice(options.as_bytes());
        key_msg.push(0);
        if self.username.is_empty() && self.password.is_empty() {
            key_msg.extend_from_slice(&0u16.to_be_bytes());
            key_msg.extend_from_slice(&0u16.to_be_bytes());
        } else {
            key_msg.extend_from_slice(&(self.username.len() as u16 + 1).to_be_bytes());
            key_msg.extend_from_slice(self.username.as_bytes());
            key_msg.push(0);
            key_msg.extend_from_slice(&(self.password.len() as u16 + 1).to_be_bytes());
            key_msg.extend_from_slice(self.password.as_bytes());
            key_msg.push(0);
        }
        let peer_info = format!(
            "IV_VER=2.5.11\nIV_PLAT=linux\nIV_NCP=2\nIV_PROTO={}\nIV_CIPHERS={}\nIV_TCPNL=1\n",
            (1 << 1) | (1 << 2) | (1 << 4),
            self.cipher.as_str()
        );
        key_msg.extend_from_slice(&(peer_info.len() as u16 + 1).to_be_bytes());
        key_msg.extend_from_slice(peer_info.as_bytes());
        key_msg.push(0);
        tls.write_all(&key_msg).await?;
        tls.flush().await?;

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
                        tls.flush().await?;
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
        keys.cipher = match parse_push_cipher(&push) {
            Some(pushed) => OvpnCipher::parse(pushed)
                .map_err(|_| anyhow!("openvpn server negotiated unsupported cipher: {pushed}"))?,
            None => self.cipher,
        };
        keys.auth = self.auth;
        let keys = Arc::new(keys);
        *data_keys.lock().await = Some(keys.clone());
        // 保持 TLS 连接存活（控制通道 ping/renegotiation 未实现）
        let dead_tls = session_dead.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 4096];
            loop {
                match tls.read(&mut b).await {
                    Ok(0) | Err(_) => break,
                    _ => continue,
                }
            }
            dead_tls.store(true, Ordering::Release);
        });
        // 数据通道发送
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        {
            let pkt_tx = pkt_tx.clone();
            let tap_out = tap_state.clone();
            let dead_tx = session_dead.clone();
            let data_keys_tx = data_keys.clone();
            tokio::spawn(async move {
                let mut pid_alloc = OvpnDataPidAllocator::new();
                while let Some(ip_pkt) = out_rx.recv().await {
                    let pid = match pid_alloc.alloc() {
                        Ok(pid) => pid,
                        Err(e) => {
                            tracing::error!(
                                "{e}; terminating openvpn data session to prevent nonce reuse"
                            );
                            dead_tx.store(true, Ordering::Release);
                            *data_keys_tx.lock().await = None;
                            break;
                        }
                    };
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
                        } else {
                            // 已是 ethernet 帧（ARP 回复）或非 TAP 模式
                            ip_pkt.clone()
                        }
                    };
                    let pkt = match ovpn_data_encrypt(&keys, pid, &payload) {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::error!("openvpn data encrypt failed: {e}");
                            dead_tx.store(true, Ordering::Release);
                            *data_keys_tx.lock().await = None;
                            break;
                        }
                    };
                    if pkt_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
                dead_tx.store(true, Ordering::Release);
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
        Ok((
            spawn_stack(vec![local_ip], self.mtu, stack_in_rx, out_tx),
            session_dead,
        ))
    }
    async fn stack(&self) -> Result<StackHandle> {
        let mut guard = self.stack.lock().await;
        if let Some((s, dead)) = guard.as_ref() {
            if !dead.load(Ordering::Acquire) {
                return Ok(s.clone());
            }
            *guard = None;
        }
        let (s, dead) = self.connect_stack().await?;
        *guard = Some((s.clone(), dead));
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
    // options 后可能有 username/password/peer-info 三个字符串，再跟 NUL 结尾的 PUSH_REPLY
    let rest = &buf[push_start..];
    let idx = rest.windows(10).position(|w| w == b"PUSH_REPLY")?;
    let after = &rest[idx..];
    let nul_pos = after.iter().position(|&b| b == 0)?;
    let push = String::from_utf8_lossy(&after[..nul_pos]).to_string();
    Some((r1, r2, push))
}
fn parse_push_peer_id(push: &str) -> Option<u32> {
    let idx = push.find("peer-id ")?;
    push[idx + 8..].split([' ', ',']).next()?.parse().ok()
}
fn parse_push_cipher(push: &str) -> Option<&str> {
    for part in push.split(',') {
        let mut words = part.split_whitespace();
        if words
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("cipher"))
        {
            if let Some(c) = words.next() {
                return Some(c);
            }
        }
    }
    None
}
fn parse_push_ifconfig(push: &str) -> Option<IpAddr> {
    // PUSH_REPLY,...,ifconfig 10.8.0.2 255.255.255.0,...
    let idx = push.find("ifconfig ")?;
    let rest = &push[idx + 9..];
    let ip_str = rest.split([' ', ',']).next()?;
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

async fn resolve_tunnel_target(
    kind: &str,
    tag: &str,
    dns: Option<&Arc<crate::dns::DnsClient>>,
    dest: &Addr,
    ctx: &core::DialContext,
) -> Result<SocketAddr> {
    match dest {
        Addr::Socket(s) => {
            ctx.constraint.check_ip(s.ip())?;
            Ok(*s)
        }
        Addr::Domain(host, port) => {
            if let Some(dns_client) = dns {
                let strat = match ctx.constraint.required_family() {
                    Some(core::IpFamily::V4) => "ipv4_only",
                    Some(core::IpFamily::V6) => "ipv6_only",
                    None => "",
                };
                let ips = dns_client
                    .lookup_with_constraint(host, None, strat, ctx)
                    .await?;
                ips.into_iter()
                    .find(|ip| ctx.constraint.check_ip(*ip).is_ok())
                    .map(|ip| SocketAddr::new(ip, *port))
                    .ok_or_else(|| {
                        anyhow!("{kind} '{tag}': no IP matching egress constraint for '{host}'")
                    })
            } else if ctx.constraint != core::EgressConstraint::Unconstrained {
                bail!(
                    "{kind} '{tag}': cannot resolve domain '{host}' under constrained DialContext without attached DnsClient (fail-closed)"
                );
            } else {
                dest.resolve().await
            }
        }
    }
}

struct OvpnConstrainedUdpSession {
    inner: StackUdpSession,
    tag: String,
    dns: Option<Arc<crate::dns::DnsClient>>,
    ctx: core::DialContext,
}

#[async_trait]
impl UdpSession for OvpnConstrainedUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        self.ctx.constraint.check_tunnel(&self.tag)?;
        let sa =
            resolve_tunnel_target("openvpn", &self.tag, self.dns.as_ref(), dest, &self.ctx).await?;
        self.inner.send(&Addr::Socket(sa), data).await
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.inner.recv().await
    }
}

#[async_trait]
impl Outbound for OvpnOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "openvpn"
    }
    fn attach_dns(&self, dns: Arc<crate::dns::DnsClient>) {
        self.bootstrap_resolver.attach_dns(dns.clone());
        *self.dns.lock().unwrap() = Some(dns);
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        self.dial_tcp_ctx(dest, &core::DialContext::default()).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &core::DialContext) -> Result<BoxStream> {
        ctx.constraint.check_tunnel(&self.tag)?;
        let dns = self.dns.lock().unwrap().clone();
        let sa = resolve_tunnel_target("openvpn", &self.tag, dns.as_ref(), dest, ctx).await?;
        let stack = self.stack().await?;
        stack.dial_tcp(sa).await
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        self.dial_udp_ctx(dest, &core::DialContext::default()).await
    }
    async fn dial_udp_ctx(
        &self,
        dest: &Addr,
        ctx: &core::DialContext,
    ) -> Result<Box<dyn UdpSession>> {
        ctx.constraint.check_tunnel(&self.tag)?;
        let dns = self.dns.lock().unwrap().clone();
        let _sa = resolve_tunnel_target("openvpn", &self.tag, dns.as_ref(), dest, ctx).await?;
        let stack = self.stack().await?;
        let inner = stack.dial_udp().await?;
        Ok(Box::new(OvpnConstrainedUdpSession {
            inner,
            tag: self.tag.clone(),
            dns,
            ctx: ctx.clone(),
        }))
    }
}

/// OpenVPN transport selector: first present of
/// protocol/proto/network/transport wins (later aliases are
/// type-checked but inert, exactly like the builder); absent
/// defaults to UDP. Returns true for TCP.
fn parse_openvpn_proto(v: &Value) -> Result<bool> {
    let mut proto_val: Option<&str> = None;
    for k in ["protocol", "proto", "network", "transport"] {
        if let Some(val) = core::s_strict(v, k, "openvpn")? {
            if proto_val.is_none() {
                proto_val = Some(val);
            }
        }
    }
    let proto = proto_val.unwrap_or("udp").to_ascii_lowercase();
    match proto.as_str() {
        "tcp" | "tcp-client" | "tcp4" | "tcp4-client" | "tcpv4" | "tcpv4-client" => Ok(true),
        "udp" | "udp4" | "udpv4" => Ok(false),
        other => bail!("openvpn protocol unsupported: {other}"),
    }
}

/// Effective openvpn verify name: first non-empty of
/// `server_name` / `tls_server_name` / `verify_x509_name`
/// (empty = unset, later aliases still type-checked). The name
/// is handed to `ServerName::try_from` at cert-verify time, so
/// its format is checked here, shared by builder and validate
/// (TLS-SNI-FORMAT-01 sweep).
fn parse_openvpn_server_name(v: &Value) -> Result<Option<String>> {
    let mut server_name: Option<String> = None;
    for k in ["server_name", "tls_server_name", "verify_x509_name"] {
        if let Some(val) = core::s_strict(v, k, "openvpn")?.filter(|x| !x.is_empty()) {
            if server_name.is_none() {
                core::check_server_name(val, &format!("openvpn {k}"))?;
                server_name = Some(val.to_string());
            }
        }
    }
    Ok(server_name)
}

/// Read an OpenVPN inline PEM/key field as string or array of strings
/// (matching sing-box `Listable[string]` / `validate.rs` `StrOrList`).
/// Empty string or empty array is treated as unset (Go zero value).
fn ovpn_str_or_list(v: &Value, key: &str) -> Result<Option<String>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok((!s.is_empty()).then(|| s.clone())),
        Some(Value::Array(a)) => {
            let mut parts = Vec::with_capacity(a.len());
            for (idx, item) in a.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow!("openvpn {key}[{idx}] must be a string, got {item}"))?;
                parts.push(s);
            }
            let joined = parts.join("\n");
            Ok((!joined.is_empty()).then_some(joined))
        }
        Some(other) => Err(anyhow!(
            "openvpn {key} must be a string or array of strings, got {other}"
        )),
    }
}

fn parse_openvpn_cipher(v: &Value) -> Result<OvpnCipher> {
    match core::s_strict(v, "cipher", "openvpn")? {
        Some(s) => OvpnCipher::parse(s),
        None => Ok(OvpnCipher::Aes256Gcm),
    }
}

fn parse_openvpn_auth(v: &Value) -> Result<OvpnAuthDigest> {
    match core::s_strict(v, "auth", "openvpn")? {
        Some(s) => OvpnAuthDigest::parse(s),
        None => Ok(OvpnAuthDigest::Sha256),
    }
}

fn parse_openvpn_tls_wrap(v: &Value, auth: OvpnAuthDigest) -> Result<OvpnTlsWrap> {
    // OvpnTlsWrap::Auth computes `1 - *direction`, so only 0 and 1 are valid (matching upstream).
    let key_direction =
        core::u_strict_range(v, "key_direction", "openvpn", 0, 1)?.unwrap_or(1) as u8;
    let tls_crypt_inline = ovpn_str_or_list(v, "tls_crypt")?;
    let tls_crypt_path = core::s_strict(v, "tls_crypt_path", "openvpn")?.filter(|s| !s.is_empty());
    let tls_auth_inline = ovpn_str_or_list(v, "tls_auth")?;
    let tls_auth_path = core::s_strict(v, "tls_auth_path", "openvpn")?.filter(|s| !s.is_empty());
    let load_key =
        |inline: Option<String>, path: Option<&str>, path_key: &str| -> Result<Option<[u8; 256]>> {
            let from_inline = match inline {
                Some(s) => Some(parse_static_key(&s)?),
                None => None,
            };
            let from_path = match path {
                Some(p) => {
                    let text = std::fs::read_to_string(p)
                        .map_err(|e| anyhow!("openvpn read {path_key} {p}: {e}"))?;
                    Some(parse_static_key(&text)?)
                }
                None => None,
            };
            Ok(from_inline.or(from_path))
        };
    let crypt_key = load_key(tls_crypt_inline, tls_crypt_path, "tls_crypt_path")?;
    let auth_key = load_key(tls_auth_inline, tls_auth_path, "tls_auth_path")?;
    if let Some(key) = crypt_key {
        // tls-crypt always uses KEY_DIRECTION_INVERSE (1) on client.
        Ok(OvpnTlsWrap::Crypt { key, direction: 1 })
    } else if let Some(key) = auth_key {
        Ok(OvpnTlsWrap::Auth {
            key,
            direction: key_direction,
            digest: auth,
        })
    } else {
        Ok(OvpnTlsWrap::None)
    }
}

/// Read OpenVPN inline PEM or `*_path` fields (`ca`/`ca_path`,
/// `cert`/`certificate`/`client_cert` + `*_path`,
/// `key`/`private_key`/`client_key` + `*_path`).
/// Every non-empty `*_path` field must exist and be readable; I/O errors
/// fail loudly instead of being swallowed or deferred to dial time.
fn parse_openvpn_pems(v: &Value) -> Result<(Option<String>, Option<String>, Option<String>)> {
    let read_pem = |keys: &[&str]| -> Result<Option<String>> {
        let mut chosen: Option<String> = None;
        for k in keys {
            if k.ends_with("_path") {
                if let Some(val) = core::s_strict(v, k, "openvpn")?.filter(|s| !s.is_empty()) {
                    let text = std::fs::read_to_string(val)
                        .map_err(|e| anyhow!("openvpn read {k} {val}: {e}"))?;
                    if chosen.is_none() {
                        chosen = Some(text);
                    }
                }
            } else if let Some(val) = ovpn_str_or_list(v, k)? {
                if chosen.is_none() {
                    chosen = Some(val);
                }
            }
        }
        Ok(chosen)
    };
    let ca_pem = read_pem(&["ca", "ca_path"])?;
    let cert_pem = read_pem(&[
        "cert",
        "certificate",
        "client_cert",
        "cert_path",
        "certificate_path",
        "client_cert_path",
    ])?;
    let key_pem = read_pem(&[
        "key",
        "private_key",
        "client_key",
        "key_path",
        "private_key_path",
        "client_key_path",
    ])?;
    Ok((ca_pem, cert_pem, key_pem))
}

/// `validate_config` entry point (openvpn): required server/port,
/// protocol alias enum, cipher/auth whitelist, verify name,
/// tls_crypt/tls_auth static key format/file, and CA/cert/key path
/// readability via the builder's shared parsers.
pub(crate) fn validate_openvpn_semantics(v: &Value) -> Result<()> {
    let server = core::server_addr(v)?;
    if server.port() == 0 {
        return Err(anyhow!("openvpn server_port must be in 1..=65535, got 0"));
    }
    parse_openvpn_proto(v)?;
    parse_openvpn_cipher(v)?;
    let auth = parse_openvpn_auth(v)?;
    parse_openvpn_server_name(v)?;
    parse_openvpn_tls_wrap(v, auth)?;
    parse_openvpn_pems(v)?;
    Ok(())
}

/// `validate_config` entry point (psiphon): protocols enum and
/// server-entry decoding via the builder's parser (no file or
/// network access in that parser).
pub(crate) fn validate_psiphon_semantics(v: &Value) -> Result<()> {
    parse_psiphon_outbound(v).map(|_| ())
}

fn parse_openvpn(v: &Value) -> Result<OutboundRef> {
    if !v.is_object() {
        return Err(anyhow!("openvpn must be an object, got {v}"));
    }
    crate::validate::validate_outbound_schema_for("openvpn", v, "openvpn")?;
    let cipher = parse_openvpn_cipher(v)?;
    let auth = parse_openvpn_auth(v)?;
    let wrap = parse_openvpn_tls_wrap(v, auth)?;
    let (ca_pem, cert_pem, key_pem) = parse_openvpn_pems(v)?;
    let tcp = parse_openvpn_proto(v)?;
    let tag = core::s_strict(v, "tag", "openvpn")?
        .unwrap_or("")
        .to_string();
    let server = core::server_addr(v)?;
    if server.port() == 0 {
        return Err(anyhow!("openvpn server_port must be in 1..=65535, got 0"));
    }
    let username = core::s_strict(v, "username", "openvpn")?
        .unwrap_or("")
        .to_string();
    let password = core::s_strict(v, "password", "openvpn")?
        .unwrap_or("")
        .to_string();
    let server_name = parse_openvpn_server_name(v)?;
    let mtu = core::u_strict_range(v, "mtu", "openvpn", 576, 65535)?.unwrap_or(1400) as usize;
    let allowed_hosts: Vec<String> = match &server {
        Addr::Domain(host, _) => vec![host.clone()],
        Addr::Socket(_) => Vec::new(),
    };
    let bootstrap_resolver = Arc::new(crate::dns::BootstrapResolver::new(
        tag.clone(),
        allowed_hosts,
        None,
    ));
    Ok(Arc::new(OvpnOutbound {
        tag,
        server,
        username,
        password,
        wrap,
        ca_pem,
        cert_pem,
        key_pem,
        cipher,
        auth,
        server_name,
        tcp,
        mtu,
        bootstrap_resolver,
        dns: std::sync::Mutex::new(None),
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
type PsiphonUdpRx = mpsc::Receiver<Result<(Addr, Vec<u8>)>>;

struct PsiphonUdpSession<W: tokio::io::AsyncWrite + Unpin + Send + 'static> {
    conn_id: u16,
    first_send: AtomicBool,
    writer: Arc<Mutex<W>>,
    rx: Mutex<PsiphonUdpRx>,
    tag: String,
    dns: Option<Arc<crate::dns::DnsClient>>,
    ctx: core::DialContext,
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
        self.ctx.constraint.check_tunnel(&self.tag)?;
        // udpgw 协议仅携带 IP 地址；允许同一 session 向不同目标发包（conn_id 不变，remote_addr 随每次 dest 变化）
        // 每次 send() 均通过 resolve_tunnel_target 复检 EgressConstraint（严禁受约束时裸 resolve() 或跨族发包）
        let remote_addr =
            resolve_tunnel_target("psiphon", &self.tag, self.dns.as_ref(), dest, &self.ctx)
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
#[cfg(test)]
async fn udpgw_session_over_stream<S>(stream: S, dest: &Addr) -> Result<Box<dyn UdpSession>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    udpgw_session_over_stream_ctx(
        stream,
        dest,
        "psiphon".to_string(),
        None,
        core::DialContext::default(),
    )
    .await
}

async fn udpgw_session_over_stream_ctx<S>(
    stream: S,
    dest: &Addr,
    tag: String,
    dns: Option<Arc<crate::dns::DnsClient>>,
    ctx: core::DialContext,
) -> Result<Box<dyn UdpSession>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    ctx.constraint.check_tunnel(&tag)?;
    // udpgw 仅认 IP，提前解析初始目标并执行 EgressConstraint 校验；失败直接报错
    let _ = resolve_tunnel_target("psiphon", &tag, dns.as_ref(), dest, &ctx)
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
        tag,
        dns,
        ctx,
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
    dns: std::sync::Mutex<Option<Arc<crate::dns::DnsClient>>>,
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
    fn attach_dns(&self, dns: Arc<crate::dns::DnsClient>) {
        *self.dns.lock().unwrap() = Some(dns);
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        self.dial_tcp_ctx(dest, &core::DialContext::default()).await
    }
    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &core::DialContext) -> Result<BoxStream> {
        ctx.constraint.check_tunnel(&self.tag)?;
        match dest {
            Addr::Socket(sa) => ctx.constraint.check_ip(sa.ip())?,
            Addr::Domain(_, _) if ctx.constraint.required_family().is_some() => {
                bail!(
                    "psiphon '{}': FamilyBound domain target '{dest}' cannot enforce remote IP family (fail-closed)",
                    self.tag
                );
            }
            Addr::Domain(_, _) => {}
        }
        let held = self.session().await?;
        let stream = held
            .session
            .open_direct_tcpip(&dest.host(), dest.port())
            .await
            .map_err(|e| anyhow!("psiphon direct-tcpip: {e}"))?;
        Ok(Box::pin(stream))
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        self.dial_udp_ctx(dest, &core::DialContext::default()).await
    }
    async fn dial_udp_ctx(
        &self,
        dest: &Addr,
        ctx: &core::DialContext,
    ) -> Result<Box<dyn UdpSession>> {
        ctx.constraint.check_tunnel(&self.tag)?;
        let dns = self.dns.lock().unwrap().clone();
        let initial_sa = resolve_tunnel_target("psiphon", &self.tag, dns.as_ref(), dest, ctx)
            .await
            .map_err(|e| anyhow!("psiphon udpgw resolve {dest}: {e}"))?;
        let session = self.session().await?;
        let stream = session
            .session
            .open_direct_tcpip(DEFAULT_UDPGW_INTERCEPT_HOST, DEFAULT_UDPGW_INTERCEPT_PORT)
            .await
            .map_err(|e| anyhow!("psiphon udpgw direct-tcpip: {e}"))?;
        udpgw_session_over_stream_ctx(
            stream,
            &Addr::Socket(initial_sa),
            self.tag.clone(),
            dns,
            ctx.clone(),
        )
        .await
    }
}

fn parse_psiphon_outbound(v: &Value) -> Result<PsiphonOutbound> {
    if !v.is_object() {
        return Err(anyhow!("psiphon must be an object, got {v}"));
    }
    let tag = core::s_strict(v, "tag", "psiphon")?
        .filter(|t| !t.is_empty())
        .unwrap_or("psiphon")
        .to_string();
    let mut protocols = Vec::new();
    for (idx, p) in core::arr_strict(v, "protocols", "psiphon")?
        .into_iter()
        .enumerate()
    {
        let s = p
            .as_str()
            .ok_or_else(|| anyhow!("psiphon protocols[{idx}] must be a string, got {p}"))?;
        protocols.push(s.to_string());
    }
    let protocols = if protocols.is_empty() {
        PSI_DEFAULT_PROTOCOLS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        protocols
    };
    let egress_region = core::s_strict(v, "egress_region", "psiphon")?;
    let propagation_channel_id =
        core::s_strict(v, "propagation_channel_id", "psiphon")?.unwrap_or(PSI_DEFAULT_PROPAGATION);
    let sponsor_id = core::s_strict(v, "sponsor_id", "psiphon")?.unwrap_or(PSI_DEFAULT_SPONSOR);
    let cfg_json = serde_json::json!({
        "type": "psiphon",
        "tag": tag,
        "egress_region": egress_region,
        "protocols": protocols,
        "propagation_channel_id": propagation_channel_id,
        "sponsor_id": sponsor_id,
    });
    let config = PsiConfig::from_json_str(&cfg_json.to_string())
        .map_err(|e| anyhow!("psiphon config: {e}"))?;
    let mut manual_entries = Vec::new();
    if let Some(entry) = core::s_strict(v, "server_entry", "psiphon")? {
        manual_entries
            .push(PsiEntry::decode(entry).map_err(|e| anyhow!("psiphon server_entry: {e}"))?);
    }
    for (idx, e) in core::arr_strict(v, "server_entries", "psiphon")?
        .into_iter()
        .enumerate()
    {
        let s = e
            .as_str()
            .ok_or_else(|| anyhow!("psiphon server_entries[{idx}] must be a string, got {e}"))?;
        manual_entries
            .push(PsiEntry::decode(s).map_err(|e| anyhow!("psiphon server_entries: {e}"))?);
    }
    let list_url = core::s_strict(v, "server_list_url", "psiphon")?
        .unwrap_or(DEFAULT_SERVER_LIST_URL)
        .to_string();
    let list_file = core::s_strict(v, "server_list_file", "psiphon")?.map(|s| s.to_string());
    Ok(PsiphonOutbound {
        tag,
        config,
        manual_entries,
        list_url,
        list_file,
        dns: std::sync::Mutex::new(None),
        session: Mutex::new(None),
    })
}

fn parse_psiphon(v: &Value) -> Result<OutboundRef> {
    Ok(Arc::new(parse_psiphon_outbound(v)?))
}

// ================= 入口 =================

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    match core::s_strict(v, "type", "outbound")?.unwrap_or("") {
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
        use hmac::{Hmac, Mac};

        let mut text =
            String::from("# 2048 bit OpenVPN static key\n-----BEGIN OpenVPN Static key V1-----\n");
        for i in 0..16u8 {
            let mut row = [0u8; 16];
            for (j, b) in row.iter_mut().enumerate() {
                *b = i.wrapping_mul(16).wrapping_add(j as u8);
            }
            text.push_str(&hex::encode(row));
            text.push('\n');
        }
        text.push_str("-----END OpenVPN Static key V1-----\n");
        let key = parse_static_key(&text).unwrap();
        assert_eq!(key[0], 0x00);
        assert_eq!(key[255], 0xff);

        // HARD_RESET_CLIENT_V2 plain packet (14B): opcode(1) + sid(8) + ack_count(1) + msg_pid(4)
        let hard_reset = {
            let mut p = vec![OVPN_P_CONTROL_HARD_RESET_CLIENT_V2 << 3];
            p.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
            p.push(0);
            p.extend_from_slice(&0u32.to_be_bytes());
            p
        };
        let replay_pid: u32 = 1;
        let ts: u32 = 0x6700_1234;

        // 1) SHA256 tls-auth (OV1 config: client dir=1, server dir=0)
        let client = OvpnTlsWrap::Auth {
            key,
            direction: 1,
            digest: OvpnAuthDigest::Sha256,
        };
        let server = OvpnTlsWrap::Auth {
            key,
            direction: 0,
            digest: OvpnAuthDigest::Sha256,
        };
        let wrapped = client.wrap(replay_pid, ts, &hard_reset);
        // Wire layout: [opcode(1)][sid(8)][HMAC-SHA256(32)][replay_pid(4)][ts(4)][rest(5)] = 54B
        assert_eq!(wrapped.len(), 1 + 8 + 32 + 4 + 4 + 5);
        assert_eq!(&wrapped[0..9], &hard_reset[0..9]);
        assert_eq!(&wrapped[41..45], &replay_pid.to_be_bytes());
        assert_eq!(&wrapped[45..49], &ts.to_be_bytes());
        assert_eq!(&wrapped[49..], &hard_reset[9..]);

        // Independent OpenVPN swap_hmac verification:
        //   client send uses keys[1].hmac[0..32] = key[192..224]
        //   HMAC input = replay_pid(4) || ts(4) || opcode(1) || sid(8) || rest(5)
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key[192..224]).unwrap();
        mac.update(&replay_pid.to_be_bytes());
        mac.update(&ts.to_be_bytes());
        mac.update(&hard_reset);
        assert_eq!(&wrapped[9..41], mac.finalize().into_bytes().as_slice());

        // Bytes [224..256] (beyond md_kt_size(SHA256)=32) must NOT affect HMAC
        let mut key_tail_mut = key;
        key_tail_mut[224] ^= 0xff;
        let client_tail_mut = OvpnTlsWrap::Auth {
            key: key_tail_mut,
            direction: 1,
            digest: OvpnAuthDigest::Sha256,
        };
        assert_eq!(client_tail_mut.wrap(replay_pid, ts, &hard_reset), wrapped);

        // Server unwraps client packet, and client unwraps server packet (uses keys[0].hmac[0..32] = key[64..96])
        let mut srv_replay = OvpnCtrlReplayWindow::new();
        let mut cli_replay = OvpnCtrlReplayWindow::new();
        assert_eq!(
            server.unwrap(&wrapped, &mut srv_replay, ts).unwrap(),
            hard_reset
        );
        let srv_wrapped = server.wrap(1, ts, &hard_reset);
        assert_eq!(
            client.unwrap(&srv_wrapped, &mut cli_replay, ts).unwrap(),
            hard_reset
        );

        // Tampering opcode, session_id, tag, replay_pid, ts, or payload must all fail
        for idx in [0, 4, 10, 42, 46, wrapped.len() - 1] {
            let mut bad = wrapped.clone();
            bad[idx] ^= 1;
            let mut r = OvpnCtrlReplayWindow::new();
            assert!(
                server.unwrap(&bad, &mut r, ts).is_err(),
                "tampering byte {idx} must fail"
            );
        }

        // 2) SHA1 tls-auth (20B HMAC, key[192..212])
        let c_sha1 = OvpnTlsWrap::Auth {
            key,
            direction: 1,
            digest: OvpnAuthDigest::Sha1,
        };
        let s_sha1 = OvpnTlsWrap::Auth {
            key,
            direction: 0,
            digest: OvpnAuthDigest::Sha1,
        };
        let plain = {
            let mut p = vec![OVPN_P_CONTROL_V1 << 3];
            p.extend_from_slice(&[1u8; 8]);
            p.push(0);
            p.extend_from_slice(&7u32.to_be_bytes());
            p.extend_from_slice(b"tls-bytes");
            p
        };
        let w_sha1 = c_sha1.wrap(7, ts, &plain);
        assert_eq!(w_sha1.len(), 9 + 20 + 8 + (plain.len() - 9));
        let mut mac1 = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&key[192..212]).unwrap();
        mac1.update(&7u32.to_be_bytes());
        mac1.update(&ts.to_be_bytes());
        mac1.update(&plain);
        assert_eq!(&w_sha1[9..29], mac1.finalize().into_bytes().as_slice());
        let mut sha1_replay = OvpnCtrlReplayWindow::new();
        assert_eq!(s_sha1.unwrap(&w_sha1, &mut sha1_replay, ts).unwrap(), plain);
    }

    #[test]
    fn openvpn_tls_crypt_wire_layout_and_vectors() {
        use hmac::{Hmac, Mac};

        let mut key = [0u8; 256];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        let client = OvpnTlsWrap::Crypt { key, direction: 1 };
        let server = OvpnTlsWrap::Crypt { key, direction: 0 };

        let plain = {
            let mut p = vec![OVPN_P_CONTROL_HARD_RESET_CLIENT_V2 << 3];
            p.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]);
            p.push(0); // ack_count
            p.extend_from_slice(&0u32.to_be_bytes()); // msg_pid
            p
        };
        let replay_pid: u32 = 1;
        let ts: u32 = 0x6700_5678;

        let wrapped = client.wrap(replay_pid, ts, &plain);
        // OpenVPN tls_crypt_wrap layout:
        //   [opcode(1)][sid(8)][replay_pid(4)][ts(4)][HMAC-SHA256(32)][AES-256-CTR(plain[9..])]
        assert_eq!(wrapped.len(), 17 + 32 + (plain.len() - 9));
        assert_eq!(&wrapped[0..9], &plain[0..9]);
        assert_eq!(&wrapped[9..13], &replay_pid.to_be_bytes());
        assert_eq!(&wrapped[13..17], &ts.to_be_bytes());

        // Independently compute expected tag and ciphertext with OpenVPN key slices:
        //   client send = keys[1]: cipher = key[128..160], hmac = key[192..224] (32B!)
        let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&key[192..224]).unwrap();
        mac.update(&wrapped[0..17]);
        mac.update(&plain[9..]);
        let expected_tag = mac.finalize().into_bytes();
        assert_eq!(&wrapped[17..49], expected_tag.as_slice());

        let mut expected_ct = plain[9..].to_vec();
        ovpn_ctr_xform(&key[128..160], &expected_tag[..16], &mut expected_ct);
        assert_eq!(&wrapped[49..], expected_ct.as_slice());

        // Bytes [224..256] (beyond 32B SHA256 hmac key) must NOT affect tls-crypt output
        let mut key_tail_mut = key;
        key_tail_mut[224] ^= 0xff;
        let client_tail_mut = OvpnTlsWrap::Crypt {
            key: key_tail_mut,
            direction: 1,
        };
        assert_eq!(client_tail_mut.wrap(replay_pid, ts, &plain), wrapped);

        // Bidirectional client <-> server roundtrip
        let mut srv_replay = OvpnCtrlReplayWindow::new();
        let mut cli_replay = OvpnCtrlReplayWindow::new();
        assert_eq!(server.unwrap(&wrapped, &mut srv_replay, ts).unwrap(), plain);
        let srv_msg = {
            let mut p = vec![OVPN_P_CONTROL_V1 << 3];
            p.extend_from_slice(&[0x10; 8]);
            p.push(1);
            p.extend_from_slice(&0u32.to_be_bytes());
            p.extend_from_slice(&plain[1..9]);
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(b"server-tls-handshake-record");
            p
        };
        let srv_wrapped = server.wrap(1, ts, &srv_msg);
        assert_eq!(
            client.unwrap(&srv_wrapped, &mut cli_replay, ts).unwrap(),
            srv_msg
        );

        // Tampering opcode, sid, pid, ts, tag, or ciphertext must fail
        for idx in [0, 5, 10, 14, 20, wrapped.len() - 1] {
            let mut bad = wrapped.clone();
            bad[idx] ^= 1;
            let mut r = OvpnCtrlReplayWindow::new();
            assert!(
                server.unwrap(&bad, &mut r, ts).is_err(),
                "tls-crypt tamper at byte {idx} must fail"
            );
        }
    }

    #[test]
    fn openvpn_data_channel_roundtrip_and_prf() {
        use aes_gcm::aead::AeadInPlace;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

        let keys = OvpnDataKeys {
            send_key: [3u8; 32],
            send_hmac: [0u8; 64],
            send_iv: [4u8; 8],
            recv_key: [3u8; 32],
            recv_hmac: [0u8; 64],
            recv_iv: [4u8; 8],
            peer_id: 0x010203,
            cipher: OvpnCipher::Aes256Gcm,
            auth: OvpnAuthDigest::Sha256,
            recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
        };
        let ip_pkt = [0x45u8; 40];
        let enc = ovpn_data_encrypt(&keys, 42, &ip_pkt).unwrap();
        // OpenVPN P_DATA_V2 AEAD wire layout:
        //   [opcode(1)][peer_id(3)][packet_id(4)][GCM tag(16)][ciphertext(40)] = 64B
        assert_eq!(enc.len(), 8 + 16 + ip_pkt.len());
        assert_eq!(enc[0], OVPN_P_DATA_V2 << 3);
        assert_eq!(&enc[1..4], &[0x01, 0x02, 0x03]);
        assert_eq!(&enc[4..8], &42u32.to_be_bytes());
        // Verify tag is at [8..24] BEFORE ciphertext [24..], matching OpenVPN crypto.c & DCO
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&42u32.to_be_bytes());
        nonce[4..].copy_from_slice(&keys.send_iv);
        let mut expected_ct = ip_pkt.to_vec();
        let expected_tag = Aes256Gcm::new_from_slice(&keys.send_key)
            .unwrap()
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &enc[..8], &mut expected_ct)
            .unwrap();
        assert_eq!(&enc[8..24], expected_tag.as_slice());
        assert_eq!(&enc[24..], expected_ct.as_slice());
        assert_eq!(ovpn_data_decrypt(&keys, &enc).unwrap(), ip_pkt);

        // Tampering header (AAD), tag, or ciphertext must fail
        for idx in [0, 3, 7, 12, 30] {
            let mut bad = enc.clone();
            bad[idx] ^= 1;
            assert!(ovpn_data_decrypt(&keys, &bad).is_err());
        }

        // RFC 2202 test case 2 for HMAC-MD5: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hex::encode(hmac_md5(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );

        let a = ovpn_prf(&[1u8; 48], "OpenVPN master secret", &[2u8; 64], 48);
        let b = ovpn_prf(&[1u8; 48], "OpenVPN master secret", &[2u8; 64], 48);
        assert_eq!(a, b);
        assert_eq!(a.len(), 48);

        assert_eq!(
            parse_push_ifconfig("PUSH_REPLY,route 10.8.0.1,ifconfig 10.8.0.2 255.255.255.0"),
            Some("10.8.0.2".parse().unwrap())
        );

        // parse_server_key_push must wait for NUL-terminated PUSH_REPLY (not truncate mid-stream)
        let mut srv_buf = Vec::new();
        srv_buf.extend_from_slice(&0u32.to_be_bytes());
        srv_buf.push(2);
        srv_buf.extend_from_slice(&[0xaa; 32]);
        srv_buf.extend_from_slice(&[0xbb; 32]);
        let opts = b"V4,dev-type tun\0";
        srv_buf.extend_from_slice(&(opts.len() as u16).to_be_bytes());
        srv_buf.extend_from_slice(opts);
        srv_buf.extend_from_slice(b"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 0");
        assert!(parse_server_key_push(&srv_buf).is_none());
        srv_buf.push(0);
        let (r1, r2, push) = parse_server_key_push(&srv_buf).unwrap();
        assert_eq!(r1, [0xaa; 32]);
        assert_eq!(r2, [0xbb; 32]);
        assert_eq!(push, "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 0");
    }

    #[tokio::test]
    async fn openvpn_inbound_replay_protection() {
        let mut key = [0u8; 256];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(29).wrapping_add(7);
        }
        let plain = {
            let mut p = vec![OVPN_P_CONTROL_V1 << 3];
            p.extend_from_slice(&[0xaa; 8]);
            p.push(0);
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(b"ctrl-payload");
            p
        };
        let now: u32 = 1_750_000_000;

        // 1) Control channel tls-auth and tls-crypt replay windows
        let wraps = [
            (
                "tls-auth",
                OvpnTlsWrap::Auth {
                    key,
                    direction: 1,
                    digest: OvpnAuthDigest::Sha256,
                },
                OvpnTlsWrap::Auth {
                    key,
                    direction: 0,
                    digest: OvpnAuthDigest::Sha256,
                },
            ),
            (
                "tls-crypt",
                OvpnTlsWrap::Crypt { key, direction: 1 },
                OvpnTlsWrap::Crypt { key, direction: 0 },
            ),
        ];
        for (label, sender, receiver) in wraps {
            let mut replay = OvpnCtrlReplayWindow::new();

            // pid=0 or ts=0 must be rejected even with valid MAC
            let bad_pid0 = sender.wrap(0, now, &plain);
            assert!(
                receiver.unwrap(&bad_pid0, &mut replay, now).is_err(),
                "{label}: pid=0 must fail"
            );
            let bad_ts0 = sender.wrap(1, 0, &plain);
            assert!(
                receiver.unwrap(&bad_ts0, &mut replay, now).is_err(),
                "{label}: ts=0 must fail"
            );

            // Initial packet outside clock-skew tolerance must be rejected without initializing window
            let stale_init = sender.wrap(1, now - OVPN_CTRL_MAX_TS_SKEW_SECS - 1, &plain);
            assert!(
                receiver.unwrap(&stale_init, &mut replay, now).is_err(),
                "{label}: stale initial ts must fail"
            );
            let future_init = sender.wrap(1, now + OVPN_CTRL_MAX_TS_SKEW_SECS + 1, &plain);
            assert!(
                receiver.unwrap(&future_init, &mut replay, now).is_err(),
                "{label}: far-future initial ts must fail"
            );

            // Legitimate pid=1 succeeds; exact replay fails
            let p1 = sender.wrap(1, now, &plain);
            assert_eq!(receiver.unwrap(&p1, &mut replay, now).unwrap(), plain);
            assert!(
                receiver.unwrap(&p1, &mut replay, now).is_err(),
                "{label}: duplicate pid=1 must fail"
            );

            // Forged/tampered packet with huge pid must fail auth and MUST NOT advance replay window
            let mut forged = sender.wrap(9999, now, &plain);
            let last = forged.len() - 1;
            forged[last] ^= 0xff;
            assert!(receiver.unwrap(&forged, &mut replay, now).is_err());

            // Legitimate pid=2 still succeeds after forged high-pid packet
            let p2 = sender.wrap(2, now, &plain);
            assert_eq!(receiver.unwrap(&p2, &mut replay, now).unwrap(), plain);

            // Out-of-order within window: jump to 10, then accept 7 once, reject 7 replay
            let p10 = sender.wrap(10, now, &plain);
            assert_eq!(receiver.unwrap(&p10, &mut replay, now).unwrap(), plain);
            let p7 = sender.wrap(7, now, &plain);
            assert_eq!(receiver.unwrap(&p7, &mut replay, now).unwrap(), plain);
            assert!(receiver.unwrap(&p7, &mut replay, now).is_err());

            // Out-of-order packet rejected after replay time window expires, while advancing pid still works
            let p6 = sender.wrap(6, now, &plain);
            assert!(
                receiver
                    .unwrap(&p6, &mut replay, now + OVPN_CTRL_REPLAY_TIME_SECS + 1)
                    .is_err(),
                "{label}: expired out-of-order pid must fail"
            );
            let p100 = sender.wrap(100, now, &plain);
            assert_eq!(
                receiver.unwrap(&p100, &mut replay, now + 3600).unwrap(),
                plain,
                "{label}: advancing pid in same epoch must still succeed later"
            );

            // Outside 64-packet window: max=100 -> pid=36 (diff=64) fails, pid=37 (diff=63) succeeds
            let p36 = sender.wrap(36, now, &plain);
            assert!(
                receiver.unwrap(&p36, &mut replay, now + 3600).is_err(),
                "{label}: pid=36 outside 64-pkt window must fail"
            );
            let p37 = sender.wrap(37, now, &plain);
            assert_eq!(
                receiver.unwrap(&p37, &mut replay, now + 3600).unwrap(),
                plain,
                "{label}: pid=37 on window boundary must succeed"
            );

            // Timestamp epoch jump accepted; older timestamp epoch then rejected
            let new_ts = now + 3610;
            let p_new_epoch = sender.wrap(1, new_ts, &plain);
            assert_eq!(
                receiver.unwrap(&p_new_epoch, &mut replay, new_ts).unwrap(),
                plain
            );
            let p_old_epoch = sender.wrap(101, now, &plain);
            assert!(
                receiver.unwrap(&p_old_epoch, &mut replay, new_ts).is_err(),
                "{label}: old ts after epoch advance must fail"
            );

            // Separate session replay window is independent
            let mut other_session = OvpnCtrlReplayWindow::new();
            assert_eq!(
                receiver.unwrap(&p1, &mut other_session, now).unwrap(),
                plain
            );
        }

        // 2) Data channel replay window across GCM (128 & 256) and CBC (128 & 256)
        let mk_keys = |cipher: OvpnCipher| OvpnDataKeys {
            send_key: [0x11; 32],
            send_hmac: [0x22; 64],
            send_iv: [0x33; 8],
            recv_key: [0x11; 32],
            recv_hmac: [0x22; 64],
            recv_iv: [0x33; 8],
            peer_id: 7,
            cipher,
            auth: OvpnAuthDigest::Sha256,
            recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
        };
        let ip_pkt = [0x45u8; 40];
        for cipher in [
            OvpnCipher::Aes128Gcm,
            OvpnCipher::Aes256Gcm,
            OvpnCipher::Aes128Cbc,
            OvpnCipher::Aes256Cbc,
        ] {
            let keys = mk_keys(cipher);
            assert!(ovpn_data_encrypt(&keys, 0, &ip_pkt).is_err());

            let d1 = ovpn_data_encrypt(&keys, 1, &ip_pkt).unwrap();
            assert_eq!(ovpn_data_decrypt(&keys, &d1).unwrap(), ip_pkt);
            assert!(
                ovpn_data_decrypt(&keys, &d1).is_err(),
                "{cipher:?}: duplicate data packet must be rejected"
            );

            // Forged high-pid packet must fail auth without advancing replay window
            let mut forged = ovpn_data_encrypt(&keys, 5000, &ip_pkt).unwrap();
            let last = forged.len() - 1;
            forged[last] ^= 0x55;
            assert!(ovpn_data_decrypt(&keys, &forged).is_err());

            let d2 = ovpn_data_encrypt(&keys, 2, &ip_pkt).unwrap();
            assert_eq!(ovpn_data_decrypt(&keys, &d2).unwrap(), ip_pkt);

            // Out-of-order & window boundary
            let d100 = ovpn_data_encrypt(&keys, 100, &ip_pkt).unwrap();
            assert_eq!(ovpn_data_decrypt(&keys, &d100).unwrap(), ip_pkt);
            let d36 = ovpn_data_encrypt(&keys, 36, &ip_pkt).unwrap();
            assert!(
                ovpn_data_decrypt(&keys, &d36).is_err(),
                "{cipher:?}: pid=36 outside window must fail"
            );
            let d37 = ovpn_data_encrypt(&keys, 37, &ip_pkt).unwrap();
            assert_eq!(ovpn_data_decrypt(&keys, &d37).unwrap(), ip_pkt);
            assert!(ovpn_data_decrypt(&keys, &d37).is_err());

            // Fresh derived keys have an independent replay window
            let keys2 = mk_keys(cipher);
            assert_eq!(ovpn_data_decrypt(&keys2, &d1).unwrap(), ip_pkt);
        }

        // 3) End-to-end handle_ovpn_packet drops replayed control and data packets
        let wrap_cli = OvpnTlsWrap::Auth {
            key,
            direction: 1,
            digest: OvpnAuthDigest::Sha256,
        };
        let wrap_srv = OvpnTlsWrap::Auth {
            key,
            direction: 0,
            digest: OvpnAuthDigest::Sha256,
        };
        let ctrl_replay = Arc::new(Mutex::new(OvpnCtrlReplayWindow::new()));
        let server_session = Arc::new(Mutex::new([0u8; 8]));
        let pending_acks = Arc::new(Mutex::new(Vec::new()));
        let unacked = Arc::new(Mutex::new(HashMap::new()));
        let keys = Arc::new(mk_keys(OvpnCipher::Aes128Gcm));
        let data_keys = Arc::new(Mutex::new(Some(keys.clone())));
        let (pkt_tx, mut pkt_rx) = mpsc::channel(16);
        let (ctrl_in_tx, mut ctrl_in_rx) = mpsc::channel(16);
        let (data_in_tx, mut data_in_rx) = mpsc::channel(16);
        let ctrl_state = Arc::new(Mutex::new(OvpnCtrlState {
            next_expected: 1,
            buffer: std::collections::BTreeMap::new(),
        }));
        let ack_ctx = OvpnAckCtx {
            pkt_tx,
            client_session: [0xbb; 8],
            wrap: wrap_cli.clone(),
            next_wrap_pid: Arc::new(AtomicU32::new(1)),
            wrap_ts: ovpn_now_secs(),
            send_immediate_ack: true,
            hard_reset_ready: Arc::new(tokio::sync::Notify::new()),
        };

        // Replayed data packet delivered only once
        let d_pkt = ovpn_data_encrypt(&keys, 1, &ip_pkt).unwrap();
        handle_ovpn_packet(
            &d_pkt,
            &wrap_cli,
            &ctrl_replay,
            &server_session,
            &pending_acks,
            &unacked,
            &data_keys,
            &ctrl_in_tx,
            &data_in_tx,
            &ctrl_state,
            &ack_ctx,
        )
        .await;
        assert_eq!(data_in_rx.try_recv().unwrap(), ip_pkt);
        handle_ovpn_packet(
            &d_pkt,
            &wrap_cli,
            &ctrl_replay,
            &server_session,
            &pending_acks,
            &unacked,
            &data_keys,
            &ctrl_in_tx,
            &data_in_tx,
            &ctrl_state,
            &ack_ctx,
        )
        .await;
        assert!(data_in_rx.try_recv().is_err());

        // Replayed tls-auth control packet delivered and ACKed only once
        let c_pkt = wrap_srv.wrap(1, ovpn_now_secs(), &plain);
        handle_ovpn_packet(
            &c_pkt,
            &wrap_cli,
            &ctrl_replay,
            &server_session,
            &pending_acks,
            &unacked,
            &data_keys,
            &ctrl_in_tx,
            &data_in_tx,
            &ctrl_state,
            &ack_ctx,
        )
        .await;
        assert_eq!(ctrl_in_rx.try_recv().unwrap(), b"ctrl-payload");
        assert!(pkt_rx.try_recv().is_ok()); // immediate ACK emitted once
        handle_ovpn_packet(
            &c_pkt,
            &wrap_cli,
            &ctrl_replay,
            &server_session,
            &pending_acks,
            &unacked,
            &data_keys,
            &ctrl_in_tx,
            &data_in_tx,
            &ctrl_state,
            &ack_ctx,
        )
        .await;
        assert!(ctrl_in_rx.try_recv().is_err());
        assert!(pkt_rx.try_recv().is_err()); // no duplicate ACK on replayed control packet
    }

    #[test]
    fn openvpn_cipher_variants_and_whitelist_parity() {
        use aes_gcm::aead::AeadInPlace;
        use aes_gcm::{Aes128Gcm, KeyInit, Nonce};

        // 1) AES-128-GCM uses 16-byte key (bytes [16..32] ignored) and interoperates with Aes128Gcm
        let mut send_key = [0u8; 32];
        for (i, b) in send_key.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        let mut send_key_tail_mut = send_key;
        send_key_tail_mut[16] ^= 0xff;
        let k128 = OvpnDataKeys {
            send_key,
            send_hmac: [0x55; 64],
            send_iv: [0x77; 8],
            recv_key: send_key,
            recv_hmac: [0x55; 64],
            recv_iv: [0x77; 8],
            peer_id: 0x0a0b0c,
            cipher: OvpnCipher::Aes128Gcm,
            auth: OvpnAuthDigest::Sha256,
            recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
        };
        let k128_tail = OvpnDataKeys {
            send_key: send_key_tail_mut,
            recv_key: send_key_tail_mut,
            ..OvpnDataKeys {
                send_key,
                send_hmac: [0x55; 64],
                send_iv: [0x77; 8],
                recv_key: send_key,
                recv_hmac: [0x55; 64],
                recv_iv: [0x77; 8],
                peer_id: 0x0a0b0c,
                cipher: OvpnCipher::Aes128Gcm,
                auth: OvpnAuthDigest::Sha256,
                recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
            }
        };
        let ip_pkt = [0x45u8; 36];
        let enc128 = ovpn_data_encrypt(&k128, 9, &ip_pkt).unwrap();
        assert_eq!(enc128, ovpn_data_encrypt(&k128_tail, 9, &ip_pkt).unwrap());
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&9u32.to_be_bytes());
        nonce[4..].copy_from_slice(&k128.send_iv);
        let mut expected_ct = ip_pkt.to_vec();
        let expected_tag = Aes128Gcm::new_from_slice(&send_key[..16])
            .unwrap()
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &enc128[..8], &mut expected_ct)
            .unwrap();
        assert_eq!(&enc128[8..24], expected_tag.as_slice());
        assert_eq!(&enc128[24..], expected_ct.as_slice());
        assert_eq!(ovpn_data_decrypt(&k128, &enc128).unwrap(), ip_pkt);

        // AES-256-GCM receiver must NOT decrypt AES-128-GCM ciphertext
        let k256 = OvpnDataKeys {
            send_key,
            send_hmac: [0x55; 64],
            send_iv: [0x77; 8],
            recv_key: send_key,
            recv_hmac: [0x55; 64],
            recv_iv: [0x77; 8],
            peer_id: 0x0a0b0c,
            cipher: OvpnCipher::Aes256Gcm,
            auth: OvpnAuthDigest::Sha256,
            recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
        };
        assert!(ovpn_data_decrypt(&k256, &enc128).is_err());

        // 2) AES-128-CBC vs AES-256-CBC use distinct key lengths & configured auth digest
        let k_cbc128 = OvpnDataKeys {
            send_key,
            send_hmac: [0x99; 64],
            send_iv: [0; 8],
            recv_key: send_key_tail_mut, // bytes [16..32] differ -> still decrypts AES-128-CBC
            recv_hmac: [0x99; 64],
            recv_iv: [0; 8],
            peer_id: 0,
            cipher: OvpnCipher::Aes128Cbc,
            auth: OvpnAuthDigest::Sha1,
            recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
        };
        let enc_cbc128 = ovpn_data_encrypt(&k_cbc128, 3, &ip_pkt).unwrap();
        assert_eq!(ovpn_data_decrypt(&k_cbc128, &enc_cbc128).unwrap(), ip_pkt);

        let k_cbc256_ok = OvpnDataKeys {
            send_key,
            send_hmac: [0x99; 64],
            send_iv: [0; 8],
            recv_key: send_key,
            recv_hmac: [0x99; 64],
            recv_iv: [0; 8],
            peer_id: 0,
            cipher: OvpnCipher::Aes256Cbc,
            auth: OvpnAuthDigest::Sha256,
            recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
        };
        let k_cbc256_bad_tail = OvpnDataKeys {
            send_key,
            send_hmac: [0x99; 64],
            send_iv: [0; 8],
            recv_key: send_key_tail_mut, // mutating upper 16B breaks AES-256-CBC
            recv_hmac: [0x99; 64],
            recv_iv: [0; 8],
            peer_id: 0,
            cipher: OvpnCipher::Aes256Cbc,
            auth: OvpnAuthDigest::Sha256,
            recv_replay: std::sync::Mutex::new(OvpnReplayWindow::new()),
        };
        let enc_cbc256 = ovpn_data_encrypt(&k_cbc256_ok, 4, &ip_pkt).unwrap();
        assert_eq!(
            ovpn_data_decrypt(&k_cbc256_ok, &enc_cbc256).unwrap(),
            ip_pkt
        );
        // Either padding fails or decrypted plaintext mismatches when upper 16 key bytes differ
        if let Ok(pt) = ovpn_data_decrypt(&k_cbc256_bad_tail, &enc_cbc256) {
            assert_ne!(pt, ip_pkt);
        }

        // 3) PUSH_REPLY cipher negotiation parser
        assert_eq!(
            parse_push_cipher(
                "PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-128-GCM"
            ),
            Some("AES-128-GCM")
        );
        assert_eq!(
            parse_push_cipher("PUSH_REPLY,route 10.8.0.1,cipher AES-256-CBC,peer-id 1"),
            Some("AES-256-CBC")
        );
        assert_eq!(
            parse_push_cipher("PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0"),
            None
        );

        // 4) Validate + builder whitelist parity for cipher and auth (even without tls-auth)
        let base = serde_json::json!({
            "type": "openvpn",
            "tag": "ovpn",
            "server": "127.0.0.1",
            "server_port": 1194
        });
        for ok_cipher in [
            "AES-128-GCM",
            "AES-256-GCM",
            "AES-128-CBC",
            "AES-256-CBC",
            "aes-128-gcm",
        ] {
            let mut v = base.clone();
            v["cipher"] = serde_json::json!(ok_cipher);
            assert!(
                validate_openvpn_semantics(&v).is_ok(),
                "ok cipher {ok_cipher}"
            );
            assert!(parse_openvpn(&v).is_ok(), "parse ok cipher {ok_cipher}");
            assert!(
                crate::validate::validate_config(&serde_json::json!({"outbounds": [v]})).is_ok(),
                "validate_config ok cipher {ok_cipher}"
            );
        }
        for bad_cipher in [
            "BF-CBC",
            "CHACHA20-POLY1305",
            "AES-192-GCM",
            "none",
            "",
            "AES-128-CTR",
        ] {
            let mut v = base.clone();
            v["cipher"] = serde_json::json!(bad_cipher);
            assert!(
                validate_openvpn_semantics(&v).is_err(),
                "bad cipher {bad_cipher}"
            );
            assert!(parse_openvpn(&v).is_err(), "parse bad cipher {bad_cipher}");
            assert!(
                crate::validate::validate_config(&serde_json::json!({"outbounds": [v]})).is_err(),
                "validate_config bad cipher {bad_cipher}"
            );
        }
        for ok_auth in [
            "MD5", "SHA1", "SHA-1", "SHA256", "SHA-256", "SHA384", "SHA-384", "SHA512", "sha256",
        ] {
            let mut v = base.clone();
            v["auth"] = serde_json::json!(ok_auth);
            assert!(validate_openvpn_semantics(&v).is_ok(), "ok auth {ok_auth}");
            assert!(parse_openvpn(&v).is_ok(), "parse ok auth {ok_auth}");
            assert!(
                crate::validate::validate_config(&serde_json::json!({"outbounds": [v]})).is_ok(),
                "validate_config ok auth {ok_auth}"
            );
        }
        for bad_auth in ["NOT-A-DIGEST", "SHA224", "BLAKE2S", "none", "", "S_H_A_1"] {
            let mut v = base.clone();
            v["auth"] = serde_json::json!(bad_auth);
            assert!(
                validate_openvpn_semantics(&v).is_err(),
                "bad auth {bad_auth}"
            );
            assert!(parse_openvpn(&v).is_err(), "parse bad auth {bad_auth}");
            assert!(
                crate::validate::validate_config(&serde_json::json!({"outbounds": [v]})).is_err(),
                "validate_config bad auth {bad_auth}"
            );
        }
    }

    #[test]
    fn openvpn_data_pid_allocator_no_wrap() {
        let mut alloc = OvpnDataPidAllocator::new();
        assert_eq!(alloc.alloc().unwrap(), 1);
        assert_eq!(alloc.alloc().unwrap(), 2);

        // Boundary at OVPN_DATA_PID_LIMIT: last allowed value succeeds, next fails permanently (no wrap)
        let mut near_end = OvpnDataPidAllocator::starting_at(OVPN_DATA_PID_LIMIT - 1);
        assert_eq!(near_end.alloc().unwrap(), OVPN_DATA_PID_LIMIT - 1);
        assert_eq!(near_end.alloc().unwrap(), OVPN_DATA_PID_LIMIT);
        assert!(near_end.alloc().is_err());
        assert!(near_end.alloc().is_err());

        // Invalid starting points (0 or above limit) fail immediately
        assert!(OvpnDataPidAllocator::starting_at(0).alloc().is_err());
        assert!(OvpnDataPidAllocator::starting_at(OVPN_DATA_PID_LIMIT + 1)
            .alloc()
            .is_err());
        assert!(OvpnDataPidAllocator::starting_at(u32::MAX).alloc().is_err());

        // Control wrap PID atomic allocator also stops before wrapping
        let ctrl_pid = AtomicU32::new(OVPN_DATA_PID_LIMIT);
        assert_eq!(alloc_ctrl_wrap_pid(&ctrl_pid).unwrap(), OVPN_DATA_PID_LIMIT);
        assert!(alloc_ctrl_wrap_pid(&ctrl_pid).is_err());
        assert!(alloc_ctrl_wrap_pid(&ctrl_pid).is_err());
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
                endpoint: Some(Addr::Socket(SocketAddr::from(([127, 0, 0, 1], peer_port)))),
                allowed_ips: vec![("0.0.0.0".parse().unwrap(), 0)],
                preshared_key: None,
                keepalive: Some(5),
                reserved: [0; 3],
            }],
            local_addrs: vec![local.parse().unwrap()],
            mtu: 1280,
            listen_port: listen,
            udp_timeout: Duration::from_secs(300),
            endpoint_form: true,
            bootstrap_resolver: Arc::new(crate::dns::BootstrapResolver::new(tag, std::iter::empty(), None)),
            dns: std::sync::Mutex::new(None),
            stack: Mutex::new(None),
            router: std::sync::Mutex::new(None),
            self_weak: std::sync::Mutex::new(None),
        };
        let a = mk("wg-a", a_priv, b_pub, port_b, "10.0.0.1", port_a);
        let b = mk("wg-b", b_priv, a_pub, port_a, "10.0.0.2", port_b);
        // B 侧监听 8080 echo
        let dest_b = Addr::Socket("10.0.0.2:8080".parse().unwrap());
        let b_stack = b.ensure_stack().await.unwrap();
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

    #[test]
    fn wg_peer_longest_prefix_and_config_validation() {
        let mk_peer = |allowed: Vec<(IpAddr, u8)>| WgPeer {
            public_key: [1u8; 32],
            endpoint: None,
            allowed_ips: allowed,
            preshared_key: None,
            keepalive: None,
            reserved: [0; 3],
        };
        let peers = vec![
            mk_peer(vec![("0.0.0.0".parse().unwrap(), 0)]),
            mk_peer(vec![("10.0.0.0".parse().unwrap(), 8)]),
            mk_peer(vec![("10.1.0.0".parse().unwrap(), 16)]),
        ];
        assert_eq!(
            wg_peer_index_for(&peers, "10.1.2.3".parse().unwrap(), false),
            Some(2)
        );
        assert_eq!(
            wg_peer_index_for(&peers, "10.2.3.4".parse().unwrap(), false),
            Some(1)
        );
        assert_eq!(
            wg_peer_index_for(&peers, "8.8.8.8".parse().unwrap(), false),
            Some(0)
        );
        // config validation: system/workers/bad allowed_ips/no listen for server peer
        let (priv_key, _pub) = wg_keys();
        let priv_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(priv_key)
        };
        let base = serde_json::json!({
            "type": "wireguard", "tag": "wg", "address": ["10.0.0.1/32"],
            "private_key": priv_b64,
            "peers": [{"public_key": priv_b64, "address": "127.0.0.1", "port": 51820,
                       "allowed_ips": ["0.0.0.0/0"]}]
        });
        assert!(parse_wireguard(&base).is_ok());
        let mut v = base.clone();
        v["system"] = serde_json::json!(true);
        assert!(parse_wireguard(&v).is_err());
        let mut v = base.clone();
        v["peers"][0]["allowed_ips"] = serde_json::json!(["bogus"]);
        assert!(parse_wireguard(&v).is_err());
        let mut v = base.clone();
        v["peers"][0].as_object_mut().unwrap().remove("address");
        v["peers"][0].as_object_mut().unwrap().remove("port");
        assert!(
            parse_wireguard(&v).is_err(),
            "server peer needs listen_port"
        );
        v["listen_port"] = serde_json::json!(51821);
        assert!(parse_wireguard(&v).is_ok());
    }

    #[test]
    fn wireguard_wrong_typed_fields_loud_fail() {
        // Same class as TUN-LOUD-01: wrong JSON type must not read
        // as the default and bypass unimplemented-field gates.
        let (priv_key, _pub) = wg_keys();
        let priv_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(priv_key)
        };
        let base = serde_json::json!({
            "type": "wireguard", "tag": "wg", "address": ["10.0.0.1/32"],
            "private_key": priv_b64,
            "peers": [{"public_key": priv_b64, "address": "127.0.0.1", "port": 51820,
                       "allowed_ips": ["0.0.0.0/0"]}]
        });
        assert!(parse_wireguard(&base).is_ok());
        for (key, val) in [
            ("system", serde_json::json!("true")),
            ("system", serde_json::json!(1)),
            ("workers", serde_json::json!("2")),
            ("udp_nat_max", serde_json::json!("1024")),
            ("name", serde_json::json!(123)),
            ("mtu", serde_json::json!("1400")),
            ("listen_port", serde_json::json!("51820")),
            ("address", serde_json::json!(123)),
            ("peers", serde_json::json!("x")),
            // correct-typed unimplemented fields still loud-fail
            ("system", serde_json::json!(true)),
            ("workers", serde_json::json!(2)),
            ("udp_nat_max", serde_json::json!(1024)),
        ] {
            let mut v = base.clone();
            v[key] = val;
            assert!(parse_wireguard(&v).is_err(), "{key} must be rejected");
        }
        for (key, val) in [
            ("port", serde_json::json!("51820")),
            ("port", serde_json::json!(65537)),
            ("port", serde_json::json!(65536)),
            ("port", serde_json::json!(0)),
            ("port", serde_json::json!(false)),
            ("endpoint", serde_json::json!(false)),
            ("address", serde_json::json!(123)),
            ("public_key", serde_json::json!(false)),
            ("pre_shared_key", serde_json::json!(false)),
            ("persistent_keepalive_interval", serde_json::json!("25")),
            ("persistent_keepalive_interval", serde_json::json!(65536)),
            ("allowed_ips", serde_json::json!(123)),
            ("tag", serde_json::json!(123)),
        ] {
            let mut v = base.clone();
            v["peers"][0][key] = val;
            let err = parse_wireguard(&v)
                .err()
                .unwrap_or_else(|| panic!("peers.{key} must be rejected"))
                .to_string();
            assert!(err.contains(key), "peers.{key}: {err}");
        }
        // Non-object peer entry & mtu wrap & private_key wrong type & legacy form
        let mut v = base.clone();
        v["peers"] = serde_json::json!(["not-an-object"]);
        assert!(parse_wireguard(&v).is_err());

        let mut v = base.clone();
        v["mtu"] = serde_json::json!(4294968796u64);
        assert!(parse_wireguard(&v)
            .err()
            .unwrap()
            .to_string()
            .contains("mtu"));

        let mut v = base.clone();
        v["private_key"] = serde_json::json!(false);
        assert!(parse_wireguard(&v)
            .err()
            .unwrap()
            .to_string()
            .contains("private_key"));

        let legacy_bad_port = serde_json::json!({
            "type": "wireguard", "tag": "wg-leg",
            "private_key": priv_b64, "peer_public_key": priv_b64,
            "server": "127.0.0.1", "server_port": 0
        });
        assert!(parse_wireguard(&legacy_bad_port)
            .err()
            .unwrap()
            .to_string()
            .contains("server_port"));

        // Correct-typed defaults and implemented fields unaffected.
        let mut v = base.clone();
        v["system"] = serde_json::json!(false);
        v["workers"] = serde_json::json!(0);
        v["udp_nat_max"] = serde_json::json!(0);
        v["mtu"] = serde_json::json!(1400);
        assert!(parse_wireguard(&v).is_ok());
    }

    #[test]
    fn openvpn_and_psiphon_strict_config_validation() {
        let ovpn_base = serde_json::json!({
            "type": "openvpn",
            "tag": "ovpn",
            "server": "127.0.0.1",
            "server_port": 1194
        });
        assert!(parse_openvpn(&ovpn_base).is_ok());

        // OPENVPN-DIRECTION-01: key_direction narrowing wrap (257 -> 1) and out-of-range (2)
        for bad_dir in [
            serde_json::json!(257),
            serde_json::json!(256),
            serde_json::json!(2),
            serde_json::json!(-1),
            serde_json::json!("1"),
            serde_json::json!(false),
        ] {
            let mut v = ovpn_base.clone();
            v["key_direction"] = bad_dir;
            let err = parse_openvpn(&v)
                .err()
                .expect("bad key_direction must fail")
                .to_string();
            assert!(err.contains("key_direction"), "got: {err}");
        }
        // Valid key_direction 0 and 1
        for ok_dir in [0, 1] {
            let mut v = ovpn_base.clone();
            v["key_direction"] = serde_json::json!(ok_dir);
            assert!(parse_openvpn(&v).is_ok());
        }

        // OPENVPN-TYPE-01: wrong types on all OpenVPN string/numeric fields
        for (field, val) in [
            ("username", serde_json::json!(123)),
            ("username", serde_json::json!(false)),
            ("password", serde_json::json!(false)),
            ("protocol", serde_json::json!(123)),
            ("proto", serde_json::json!(false)),
            ("network", serde_json::json!([])),
            ("transport", serde_json::json!({})),
            ("cipher", serde_json::json!(0)),
            ("auth", serde_json::json!(false)),
            ("server_name", serde_json::json!(123)),
            ("tls_server_name", serde_json::json!(false)),
            ("verify_x509_name", serde_json::json!([])),
            ("tls_crypt", serde_json::json!(false)),
            ("tls_crypt_path", serde_json::json!(0)),
            ("tls_auth", serde_json::json!(123)),
            ("tls_auth_path", serde_json::json!(false)),
            ("ca", serde_json::json!(123)),
            ("ca_path", serde_json::json!(false)),
            ("cert", serde_json::json!(123)),
            ("key", serde_json::json!(false)),
            ("mtu", serde_json::json!(4294968796u64)),
            ("mtu", serde_json::json!("")),
            ("server_port", serde_json::json!(0)),
            ("server_port", serde_json::json!(65537)),
        ] {
            let mut v = ovpn_base.clone();
            v[field] = val;
            let err = parse_openvpn(&v)
                .err()
                .unwrap_or_else(|| panic!("openvpn {field} must fail"))
                .to_string();
            assert!(err.contains(field), "openvpn {field}: {err}");
        }

        // OPENVPN-PATH-01: nonexistent or unreadable PEM/key paths must loud-fail in
        // BOTH validate_openvpn_semantics (`check -c`) and parse_openvpn (`run -c`).
        let missing = "/nonexistent/singbox-ovpn-missing-file.pem";
        for path_field in [
            "ca_path",
            "cert_path",
            "certificate_path",
            "client_cert_path",
            "key_path",
            "private_key_path",
            "client_key_path",
            "tls_auth_path",
            "tls_crypt_path",
        ] {
            let mut v = ovpn_base.clone();
            v[path_field] = serde_json::json!(missing);
            let err_sem = validate_openvpn_semantics(&v)
                .err()
                .unwrap_or_else(|| {
                    panic!("validate_openvpn_semantics must reject missing {path_field}")
                })
                .to_string();
            assert!(
                err_sem.contains(path_field),
                "validate_openvpn_semantics {path_field}: {err_sem}"
            );
            let err_parse = parse_openvpn(&v)
                .err()
                .unwrap_or_else(|| panic!("parse_openvpn must reject missing {path_field}"))
                .to_string();
            assert!(
                err_parse.contains(path_field),
                "parse_openvpn {path_field}: {err_parse}"
            );
            // Also verify full validate_config (`sing-box check`) rejects it
            let full_cfg = serde_json::json!({"outbounds": [v]});
            assert!(
                crate::validate::validate_config(&full_cfg).is_err(),
                "validate_config must reject missing {path_field}"
            );
        }

        // Existing directory (unreadable as file) must also fail loudly
        let dir_path = std::env::temp_dir();
        let mut v_dir = ovpn_base.clone();
        v_dir["ca_path"] = serde_json::json!(dir_path.to_str().unwrap());
        assert!(validate_openvpn_semantics(&v_dir).is_err());
        assert!(parse_openvpn(&v_dir).is_err());

        // Existing readable files for ca_path / cert_path / key_path pass both check and parse
        let tmp_base =
            std::env::temp_dir().join(format!("singbox_ovpn_path_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_base);
        let ca_f = tmp_base.join("ca.crt");
        let cert_f = tmp_base.join("client.crt");
        let key_f = tmp_base.join("client.key");
        let ta_f = tmp_base.join("ta.key");
        std::fs::write(
            &ca_f,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(
            &cert_f,
            "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(
            &key_f,
            "-----BEGIN PRIVATE KEY-----\nCCCC\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let mut ta_text = String::from("-----BEGIN OpenVPN Static key V1-----\n");
        for _ in 0..16 {
            ta_text.push_str("00112233445566778899aabbccddeeff\n");
        }
        ta_text.push_str("-----END OpenVPN Static key V1-----\n");
        std::fs::write(&ta_f, &ta_text).unwrap();

        let mut v_ok = ovpn_base.clone();
        v_ok["ca_path"] = serde_json::json!(ca_f.to_str().unwrap());
        v_ok["cert_path"] = serde_json::json!(cert_f.to_str().unwrap());
        v_ok["key_path"] = serde_json::json!(key_f.to_str().unwrap());
        v_ok["tls_auth_path"] = serde_json::json!(ta_f.to_str().unwrap());
        v_ok["key_direction"] = serde_json::json!(1);
        assert!(validate_openvpn_semantics(&v_ok).is_ok());
        assert!(parse_openvpn(&v_ok).is_ok());
        assert!(
            crate::validate::validate_config(&serde_json::json!({"outbounds": [v_ok]})).is_ok()
        );
        let _ = std::fs::remove_dir_all(&tmp_base);

        // Psiphon strict fields: strings, arrays, array items
        let psi_base = serde_json::json!({"type": "psiphon", "tag": "psi"});
        assert!(parse_psiphon_outbound(&psi_base).is_ok());
        for (field, val) in [
            ("tag", serde_json::json!(123)),
            ("egress_region", serde_json::json!(false)),
            ("propagation_channel_id", serde_json::json!(0)),
            ("sponsor_id", serde_json::json!([])),
            ("server_entry", serde_json::json!(123)),
            ("server_entries", serde_json::json!({})),
            ("server_entries", serde_json::json!([123])),
            ("server_list_url", serde_json::json!(false)),
            ("server_list_file", serde_json::json!(0)),
            ("protocols", serde_json::json!("OSSH")),
            ("protocols", serde_json::json!({})),
            ("protocols", serde_json::json!([123])),
        ] {
            let mut v = psi_base.clone();
            v[field] = val;
            let err = parse_psiphon_outbound(&v)
                .err()
                .unwrap_or_else(|| panic!("psiphon {field} must fail"))
                .to_string();
            assert!(err.contains(field), "psiphon {field}: {err}");
        }
    }

    #[tokio::test]
    async fn wireguard_multi_peer_loopback() {
        // A has two peers B (10.0.1.0/24) and C (10.0.2.0/24); dialing
        // each range must reach the correct peer's stack echo.
        let (a_priv, a_pub) = wg_keys();
        let (b_priv, b_pub) = wg_keys();
        let (c_priv, c_pub) = wg_keys();
        let (port_a, port_b, port_c) = (free_udp_port(), free_udp_port(), free_udp_port());
        let mk_peer = |pub_key: [u8; 32], port: u16, allowed: &str| WgPeer {
            public_key: pub_key,
            endpoint: Some(Addr::Socket(SocketAddr::from(([127, 0, 0, 1], port)))),
            allowed_ips: vec![parse_cidr(allowed).unwrap()],
            preshared_key: None,
            keepalive: Some(5),
            reserved: [0; 3],
        };
        let mk_ob = |tag: &str, private: [u8; 32], peers: Vec<WgPeer>, local: &str, listen: u16| {
            WgOutbound {
                tag: tag.into(),
                private_key: private,
                peers,
                local_addrs: vec![local.parse().unwrap()],
                mtu: 1280,
                listen_port: listen,
                udp_timeout: Duration::from_secs(300),
                endpoint_form: true,
                bootstrap_resolver: Arc::new(crate::dns::BootstrapResolver::new(tag, std::iter::empty(), None)),
                dns: std::sync::Mutex::new(None),
                stack: Mutex::new(None),
                router: std::sync::Mutex::new(None),
                self_weak: std::sync::Mutex::new(None),
            }
        };
        let a = mk_ob(
            "wg-a",
            a_priv,
            vec![
                mk_peer(b_pub, port_b, "10.0.1.0/24"),
                mk_peer(c_pub, port_c, "10.0.2.0/24"),
            ],
            "10.0.0.1",
            port_a,
        );
        let b = mk_ob(
            "wg-b",
            b_priv,
            vec![mk_peer(a_pub, port_a, "10.0.0.0/24")],
            "10.0.1.1",
            port_b,
        );
        let c = mk_ob(
            "wg-c",
            c_priv,
            vec![mk_peer(a_pub, port_a, "10.0.0.0/24")],
            "10.0.2.1",
            port_c,
        );
        for (ob, _name) in [(&b, "b"), (&c, "c")] {
            let stack = ob.ensure_stack().await.unwrap();
            let mut accept_rx = stack.listen_tcp(8080).await.unwrap();
            tokio::spawn(async move {
                while let Some(s) = accept_rx.recv().await {
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(s);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });
        }
        for (dest_ip, msg) in [("10.0.1.1", b"via-b-peer"), ("10.0.2.1", b"via-c-peer")] {
            let dest = Addr::Socket(format!("{dest_ip}:8080").parse().unwrap());
            let mut stream = tokio::time::timeout(Duration::from_secs(15), a.dial_tcp(&dest))
                .await
                .unwrap()
                .unwrap();
            stream.write_all(msg).await.unwrap();
            let mut buf = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf, msg);
        }
        // dest outside all allowed_ips is an explicit error
        let bad = Addr::Socket("192.0.2.1:8080".parse().unwrap());
        assert!(a.dial_tcp(&bad).await.is_err());
    }

    #[tokio::test]
    async fn r_p2_1_ovpn_and_psiphon_udp_session_constraint_enforcement() {
        // 1. OpenVPN: dial_udp_ctx under TunnelOnly without DnsClient MUST fail closed on Domain
        //    (must NOT fall through to StackUdpSession bare resolve() or touch self.stack()).
        let ovpn = parse_openvpn(&serde_json::json!({
            "type": "openvpn",
            "tag": "ovpn-test",
            "server": "198.51.100.1",
            "server_port": 1194,
            "username": "u",
            "password": "p",
            "ca": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
        }))
        .unwrap();
        let ctx_ovpn_tunnel = core::DialContext {
            constraint: core::EgressConstraint::TunnelOnly {
                tag: "ovpn-test".into(),
            },
            ..Default::default()
        };
        let err_ovpn_nodns = ovpn
            .dial_udp_ctx(&Addr::Domain("example.com".into(), 53), &ctx_ovpn_tunnel)
            .await
            .err()
            .expect("ovpn TunnelOnly domain without DnsClient must fail closed")
            .to_string();
        assert!(
            err_ovpn_nodns.contains("fail-closed"),
            "unexpected ovpn fail-closed error: {err_ovpn_nodns}"
        );

        // With local-only DnsClient attached, TunnelOnly MUST still reject domain (no physical NIC DNS leak).
        let local_dns = Arc::new(
            crate::dns::DnsClient::new(&serde_json::json!({
                "dns": {
                    "servers": [{ "type": "local", "tag": "local" }]
                }
            }))
            .unwrap(),
        );
        ovpn.attach_dns(local_dns.clone());
        let err_ovpn_local = ovpn
            .dial_udp_ctx(&Addr::Domain("example.com".into(), 53), &ctx_ovpn_tunnel)
            .await
            .err()
            .expect("ovpn TunnelOnly with local DNS must fail closed")
            .to_string();
        assert!(
            err_ovpn_local.contains("local") || err_ovpn_local.contains("forbids"),
            "unexpected ovpn local-dns rejection: {err_ovpn_local}"
        );

        // 2. OvpnConstrainedUdpSession: subsequent send() re-checks EgressConstraint and only emits
        //    pre-resolved SocketAddr to StackUdpSession (never bare resolve()).
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<StackCmd>(16);
        let stack_no_dns = StackUdpSession {
            id: 1,
            cmd_tx: cmd_tx.clone(),
            rx: Mutex::new(None),
        };
        let sess_nodns = OvpnConstrainedUdpSession {
            inner: stack_no_dns,
            tag: "ovpn-test".into(),
            dns: None,
            ctx: ctx_ovpn_tunnel.clone(),
        };
        let err_sess_dom = sess_nodns
            .send(&Addr::Domain("leak.example".into(), 53), b"hi")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_sess_dom.contains("fail-closed"),
            "OvpnConstrainedUdpSession::send must reject Domain without DnsClient: {err_sess_dom}"
        );
        assert!(
            cmd_rx.try_recv().is_err(),
            "failed send must emit zero StackCmd packets"
        );

        let hosts_dns = Arc::new(
            crate::dns::DnsClient::new(&serde_json::json!({
                "dns": {
                    "servers": [{
                        "type": "hosts",
                        "tag": "h",
                        "predefined": {
                            "dual.test": ["2001:db8::9", "198.51.100.7"],
                            "v6only.test": ["2001:db8::9"]
                        }
                    }]
                }
            }))
            .unwrap(),
        );
        let ctx_ovpn_v4 = core::DialContext {
            constraint: core::EgressConstraint::FamilyBound {
                family: core::IpFamily::V4,
                target: Box::new(core::EgressConstraint::TunnelOnly {
                    tag: "ovpn-test".into(),
                }),
            },
            ..Default::default()
        };
        let sess_v4 = OvpnConstrainedUdpSession {
            inner: StackUdpSession {
                id: 2,
                cmd_tx: cmd_tx.clone(),
                rx: Mutex::new(None),
            },
            tag: "ovpn-test".into(),
            dns: Some(hosts_dns.clone()),
            ctx: ctx_ovpn_v4,
        };
        // Cross-family IPv6 literal MUST be rejected on subsequent send()
        let err_ovpn_v6 = sess_v4
            .send(&Addr::Socket("[2001:db8::1]:443".parse().unwrap()), b"x")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_ovpn_v6.contains("expected IPv4"),
            "OvpnConstrainedUdpSession must reject IPv6 under FamilyBound(V4): {err_ovpn_v6}"
        );
        // IPv6-only domain MUST be rejected under FamilyBound(V4)
        assert!(
            sess_v4
                .send(&Addr::Domain("v6only.test".into(), 443), b"x")
                .await
                .is_err(),
            "OvpnConstrainedUdpSession must reject v6only domain under FamilyBound(V4)"
        );
        // Dual-stack domain MUST resolve via attached DnsClient to the IPv4 entry and send SocketAddr
        sess_v4
            .send(&Addr::Domain("dual.test".into(), 4444), b"ovpn-ok")
            .await
            .unwrap();
        let mut saw_send = None;
        while let Ok(cmd) = cmd_rx.try_recv() {
            if let StackCmd::UdpSend { dest, data, .. } = cmd {
                saw_send = Some((dest, data));
            }
        }
        assert_eq!(
            saw_send,
            Some(("198.51.100.7:4444".parse().unwrap(), b"ovpn-ok".to_vec())),
            "OvpnConstrainedUdpSession must forward resolved IPv4 SocketAddr"
        );

        // 3. Psiphon: dial_udp_ctx without DnsClient fails closed on constrained Domain
        let psi = parse_psiphon(&serde_json::json!({
            "type": "psiphon",
            "tag": "psi-test"
        }))
        .unwrap();
        let ctx_psi_tunnel = core::DialContext {
            constraint: core::EgressConstraint::TunnelOnly {
                tag: "psi-test".into(),
            },
            ..Default::default()
        };
        let err_psi_nodns = psi
            .dial_udp_ctx(&Addr::Domain("example.com".into(), 53), &ctx_psi_tunnel)
            .await
            .err()
            .expect("psiphon TunnelOnly domain without DnsClient must fail closed")
            .to_string();
        assert!(
            err_psi_nodns.contains("fail-closed"),
            "unexpected psiphon fail-closed error: {err_psi_nodns}"
        );

        // 4. PsiphonUdpSession: subsequent send() re-checks EgressConstraint (FamilyBound + TunnelOnly)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut dec = UdpgwStreamDecoder::new();
                    let mut buf = vec![0u8; 8192];
                    loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        dec.push(&buf[..n]);
                        while let Ok(Some(pkt)) = dec.next_data_packet() {
                            let echo = UdpgwFrame::Data(UdpgwPacket {
                                conn_id: pkt.conn_id,
                                remote_addr: pkt.remote_addr,
                                discard_existing_conn: false,
                                forward_dns: pkt.forward_dns,
                                payload: pkt.payload,
                            })
                            .encode()
                            .unwrap();
                            if sock.write_all(&echo).await.is_err()
                                || sock.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let ctx_psi_v4 = core::DialContext {
            constraint: core::EgressConstraint::FamilyBound {
                family: core::IpFamily::V4,
                target: Box::new(core::EgressConstraint::TunnelOnly {
                    tag: "psi-test".into(),
                }),
            },
            ..Default::default()
        };
        let initial_v4 = Addr::Socket("8.8.8.8:53".parse().unwrap());

        // 4a. Without DnsClient: opened on v4 socket, subsequent Domain and IPv6 sends MUST fail closed
        let s1 = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let psi_sess_nodns =
            udpgw_session_over_stream_ctx(s1, &initial_v4, "psi-test".into(), None, ctx_psi_v4.clone())
                .await
                .unwrap();
        let err_psi_send_dom = psi_sess_nodns
            .send(&Addr::Domain("leak.example".into(), 443), b"bad")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_psi_send_dom.contains("fail-closed"),
            "PsiphonUdpSession::send must reject Domain without DnsClient: {err_psi_send_dom}"
        );
        let err_psi_send_v6 = psi_sess_nodns
            .send(&Addr::Socket("[2001:db8::1]:443".parse().unwrap()), b"bad")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err_psi_send_v6.contains("expected IPv4"),
            "PsiphonUdpSession::send must reject IPv6 under FamilyBound(V4): {err_psi_send_v6}"
        );
        // Valid IPv4 socket send still succeeds
        let ok_v4 = Addr::Socket("1.1.1.1:4444".parse().unwrap());
        psi_sess_nodns.send(&ok_v4, b"psi-v4-ok").await.unwrap();
        let (src, data) = tokio::time::timeout(Duration::from_secs(5), psi_sess_nodns.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, ok_v4);
        assert_eq!(data, b"psi-v4-ok");

        // 4b. With hosts DnsClient: subsequent dual-stack Domain resolves to IPv4, v6only fails closed
        let s2 = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let psi_sess_hosts = udpgw_session_over_stream_ctx(
            s2,
            &initial_v4,
            "psi-test".into(),
            Some(hosts_dns),
            ctx_psi_v4,
        )
        .await
        .unwrap();
        assert!(
            psi_sess_hosts
                .send(&Addr::Domain("v6only.test".into(), 4444), b"bad")
                .await
                .is_err(),
            "PsiphonUdpSession::send must reject v6only domain under FamilyBound(V4)"
        );
        psi_sess_hosts
            .send(&Addr::Domain("dual.test".into(), 4444), b"psi-dom-ok")
            .await
            .unwrap();
        let (src2, data2) = tokio::time::timeout(Duration::from_secs(5), psi_sess_hosts.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src2, Addr::Socket("198.51.100.7:4444".parse().unwrap()));
        assert_eq!(data2, b"psi-dom-ok");

        // 4c. With local-only DnsClient under TunnelOnly: subsequent Domain send MUST fail closed
        let s3 = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let psi_sess_local = udpgw_session_over_stream_ctx(
            s3,
            &initial_v4,
            "psi-test".into(),
            Some(local_dns),
            ctx_psi_tunnel,
        )
        .await
        .unwrap();
        assert!(
            psi_sess_local
                .send(&Addr::Domain("example.com".into(), 53), b"bad")
                .await
                .is_err(),
            "PsiphonUdpSession::send under TunnelOnly must reject local-only DNS"
        );
    }
}

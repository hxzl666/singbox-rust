//! QUIC 系协议：Hysteria2 / TUIC v5 / MASQUE，按公开协议规范原生实现。
//!
//! 入站转发经 crate::route::Router::route(inbound_tag, dest) 选 outbound 后 dial。
//! 完成度说明：
//! - Hysteria2：HTTP/3 auth（QPACK 含 Huffman/静态表）、TCP stream、UDP datagram、
//!   salamander obfs（自定义 UDP socket 包装）。salamander 细节（salt8 + BLAKE2b-256(password||salt)
//!   循环 XOR）未经与上游 hysteria 互通验证。窗口默认 8/20MiB（与 Concord/官方一致，env 可调小，小内存机需盯 RSS）；
//!   带宽字段接按上游 `apernet/hysteria` / `sing-quic` 逐状态移植的 Brutal CC
//!   （vendored `quinn-proto` 独立传输层 pacer + 精确包计数，见
//!   docs/hysteria2-brutal.md），无带宽/协商为 auto 时回退 quinn BBR（experimental）。
//! - TUIC v5：auth/Connect/Packet/Dissociate/Heartbeat。token 派生为
//!   HMAC-SHA256(password, uuid || TLS exporter)，与上游 TUIC 的 exporter 用法可能不一致，未互通验证。
//! - MASQUE：支持 CONNECT-UDP（RFC 9298）、connect-tcp（draft-ietf-httpbis-connect-tcp，
//!   DATA=0x08 / FINAL_DATA=0x09 capsule over H3 DATA frame）与 connect-ip（RFC 9484，
//!   ADDRESS_ASSIGN/ADDRESS_REQUEST/ROUTE_ADVERTISEMENT capsule + HTTP Datagram IP 包 +
//!   复用 vpn::spawn_stack smoltcp 用户态 IP 栈）。以上均仅经本地 loopback 自测验证，
//!   未与真实 MASQUE / Cloudflare WARP 服务器互通验证。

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

// ---------- QUIC connection lifetime guards ----------
//
// Shared-connection rule: hy2/tuic outbounds cache ONE QUIC connection
// and multiplex many streams over it. A single stream's failure
// (stream credit exhausted, peer resets that stream, dest refused)
// must never close the shared connection and kill every other
// in-flight stream. Only a truly dead connection (close_reason set /
// ConnectionError closed variants) is closed and evicted from the
// cache; a stalled open (timeout with the connection still alive) is
// evicted from the cache *without* closing, so existing streams keep
// running while new dials build a fresh connection instead of
// queueing behind a zombie. Fresh, not-yet-cached connections
// (handshake/auth, MASQUE per-dial) may be closed on any failure:
// nothing else shares them yet.

/// Server-side auth deadline: a QUIC connection that has not
/// authenticated within this window is closed, so handshake-only
/// scanners cannot pin a full QUIC connection state indefinitely
/// (keep-alive stays on for compatibility; see transport_config).
const QUIC_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// open_bi/open_uni deadline. These only block when the peer is dead
/// or stream credit is exhausted; waiting forever leaks the dial task
/// and keeps a zombie connection in the outbound cache.
const QUIC_OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Authenticated server connection with no active stream and no
/// datagram activity for this long is closed by the watchdog. This
/// bounds abandoned-but-alive clients even though keep-alive pings
/// keep the QUIC idle timer from firing; active streams are bounded
/// by the relay idle/half-close clocks instead.
const QUIC_CONN_IDLE: Duration = Duration::from_secs(900);
const QUIC_WATCHDOG_TICK: Duration = Duration::from_secs(30);
/// QUIC transport keep-alive interval shared by all QUIC kinds using
/// `transport_config_for` (hysteria2, hysteria, tuic, masque).
/// Aligned with upstream `sing-box v1.14.11` (`sing-quic/hysteria2`,
/// `sing-quic/hysteria`, `sing-quic/tuic`: `KeepAlivePeriod = 10s`,
/// `MaxIdleTimeout = 30s`). 10s sends 3 PINGs per 30s window
/// (`<= max_idle / 3`) and gives 3 chances to keep short carrier/campus
/// NAT UDP mappings (~30s) live.
const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(10);
/// Local QUIC transport `max_idle_timeout`. Aligned with upstream
/// `sing-box v1.14.11` (`quic-go.populateConfig` default and
/// `sing-quic/hysteria2` / `hysteria` / `tuic` client+server all set
/// `MaxIdleTimeout = 30s`). RFC 9000 negotiates effective idle timeout
/// as `min(local, peer)` (with 0 meaning disabled), so effective idle
/// is capped at `<= 30s` while `QUIC_KEEP_ALIVE = 10s` keeps live
/// connections alive without pinning dead peers past 30s.
const QUIC_MAX_IDLE: Duration = Duration::from_secs(30);

pub(crate) enum OpenStreamFail {
    /// Connection is truly dead: close it and evict from cache.
    Dead(anyhow::Error),
    /// Open stalled / transient error but connection may be alive:
    /// do NOT close it (other streams may be fine); evict from the
    /// cache so new dials do not reuse it.
    Stalled(anyhow::Error),
}

impl OpenStreamFail {
    fn into_error(self) -> anyhow::Error {
        match self {
            OpenStreamFail::Dead(e) | OpenStreamFail::Stalled(e) => e,
        }
    }
}

fn classify_open_error(
    conn: &quinn::Connection,
    what: &str,
    e: quinn::ConnectionError,
) -> OpenStreamFail {
    use quinn::ConnectionError as CE;
    let dead = conn.close_reason().is_some()
        || matches!(
            e,
            CE::ConnectionClosed(_)
                | CE::ApplicationClosed(_)
                | CE::Reset
                | CE::TimedOut
                | CE::LocallyClosed
        );
    let err = anyhow!("quic {what} failed: {e}");
    if dead {
        OpenStreamFail::Dead(err)
    } else {
        OpenStreamFail::Stalled(err)
    }
}

pub(crate) async fn open_bi_timed(
    conn: &quinn::Connection,
) -> std::result::Result<(quinn::SendStream, quinn::RecvStream), OpenStreamFail> {
    match tokio::time::timeout(QUIC_OPEN_STREAM_TIMEOUT, conn.open_bi()).await {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(e)) => Err(classify_open_error(conn, "open_bi", e)),
        Err(_) if conn.close_reason().is_some() => Err(OpenStreamFail::Dead(anyhow!(
            "quic open_bi timed out, connection dead: {:?}",
            conn.close_reason()
        ))),
        Err(_) => Err(OpenStreamFail::Stalled(anyhow!(
            "quic open_bi timed out (stream credit / peer stall)"
        ))),
    }
}

async fn open_uni_timed(
    conn: &quinn::Connection,
) -> std::result::Result<quinn::SendStream, OpenStreamFail> {
    match tokio::time::timeout(QUIC_OPEN_STREAM_TIMEOUT, conn.open_uni()).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(classify_open_error(conn, "open_uni", e)),
        Err(_) if conn.close_reason().is_some() => Err(OpenStreamFail::Dead(anyhow!(
            "quic open_uni timed out, connection dead: {:?}",
            conn.close_reason()
        ))),
        Err(_) => Err(OpenStreamFail::Stalled(anyhow!(
            "quic open_uni timed out (stream credit / peer stall)"
        ))),
    }
}

/// Per-connection state cached by a shared-connection outbound.
/// Everything belonging to one QUIC connection (H3 critical
/// streams, UDP route table) lives inside this state, never in
/// outbound-global fields: a reconnect must not drop the previous
/// connection's critical streams or steal its UDP receiver while
/// its streams/sessions are still alive.
pub(crate) trait CachedConnState: Send + Sync {
    fn conn(&self) -> &quinn::Connection;
}

/// Handle an open-stream failure on a *shared cached* connection:
/// close only if truly dead, always evict from cache so the next
/// dial builds fresh, never kill sibling streams.
pub(crate) async fn shared_open_fail<T: CachedConnState>(
    cache: &Mutex<Option<Arc<T>>>,
    conn: &quinn::Connection,
    fail: OpenStreamFail,
) -> anyhow::Error {
    if matches!(fail, OpenStreamFail::Dead(_)) {
        conn.close(0u32.into(), b"connection dead");
    }
    evict_cached_conn(cache, conn).await;
    fail.into_error()
}

/// Handle an open-stream failure on a fresh, unshared connection
/// (handshake/auth, MASQUE): closing it leaks nothing and kills
/// nothing else.
pub(crate) fn fresh_open_fail(conn: &quinn::Connection, fail: OpenStreamFail) -> anyhow::Error {
    conn.close(0u32.into(), b"open stream failed");
    fail.into_error()
}

/// Evict from cache iff the connection is truly dead (used after
/// stream write errors, which are usually stream-level resets).
pub(crate) async fn evict_if_dead<T: CachedConnState>(
    cache: &Mutex<Option<Arc<T>>>,
    conn: &quinn::Connection,
) {
    if conn.close_reason().is_some() {
        evict_cached_conn(cache, conn).await;
    }
}

/// Best-effort uni stream (H3 control/QPACK, TUIC packet replies):
/// bounded wait so a dead peer cannot hang the caller, but failure
/// is not fatal here and never closes a shared connection -- the
/// following open_bi/auth path classifies a truly dead connection.
async fn open_uni_best_effort(conn: &quinn::Connection) -> Option<quinn::SendStream> {
    match tokio::time::timeout(QUIC_OPEN_STREAM_TIMEOUT, conn.open_uni()).await {
        Ok(Ok(s)) => Some(s),
        _ => None,
    }
}

/// Drop a dead/stalled connection from an outbound's cache (only if
/// the cache still holds this exact connection) so the next dial
/// builds a fresh one instead of reusing a zombie. Does not close
/// the connection: existing streams keep their state Arc alive.
pub(crate) async fn evict_cached_conn<T: CachedConnState>(
    cache: &Mutex<Option<Arc<T>>>,
    conn: &quinn::Connection,
) {
    let mut guard = cache.lock().await;
    if guard
        .as_ref()
        .map(|c| c.conn().stable_id() == conn.stable_id())
        .unwrap_or(false)
    {
        *guard = None;
    }
}

/// UDP session bounds (client routes per connection and server
/// sessions per connection): refuse new past the cap, reap idle.
pub(crate) const QUIC_MAX_UDP_SESSIONS: usize = crate::relay::UDP_MAX_SESSIONS;
pub(crate) const QUIC_UDP_IDLE: Duration = crate::relay::UDP_SESSION_IDLE;
pub(crate) const QUIC_UDP_REAP_TICK: Duration = Duration::from_secs(30);
/// Stream head / request write deadline on QUIC streams.
pub(crate) const QUIC_STREAM_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-connection QUIC datagram receive buffer (see transport_config
/// for the aggregate bound: 512 conns x 128KiB = 64MiB).
const QUIC_DATAGRAM_RECV_BUFFER: usize = 128 << 10;

pub(crate) async fn write_all_timed(
    w: &mut quinn::SendStream,
    buf: &[u8],
    what: &str,
) -> Result<()> {
    tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, w.write_all(buf))
        .await
        .map_err(|_| anyhow!("quic {what} write timeout"))?
        .map_err(|e| anyhow!("quic {what} write: {e}"))
}

/// Client UDP route table for one QUIC connection: session id ->
/// that session's own receiver. The datagram dispatcher routes by
/// id (try_send: a full/dead session drops its datagram, never
/// blocks the dispatcher or steals another session's packets).
pub(crate) type UdpRoutes<K> = Arc<std::sync::Mutex<HashMap<K, mpsc::Sender<(Addr, Vec<u8>)>>>>;

pub(crate) fn udp_route_register<K: std::hash::Hash + Eq>(
    routes: &UdpRoutes<K>,
    id: K,
) -> Result<mpsc::Receiver<(Addr, Vec<u8>)>> {
    let mut map = routes.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= QUIC_MAX_UDP_SESSIONS {
        bail!("quic udp: max sessions per connection exceeded");
    }
    // Duplicate id must never overwrite a live session's route
    // (id wrap-around: tuic u16 / hy2 u32): the overwritten session
    // would steal replies and its Drop would unregister the new
    // session. Caller retries with the next id.
    if map.contains_key(&id) {
        bail!("quic udp: session id already in use");
    }
    let (tx, rx) = mpsc::channel(64);
    map.insert(id, tx);
    Ok(rx)
}

pub(crate) fn udp_route_dispatch<K: std::hash::Hash + Eq>(
    routes: &UdpRoutes<K>,
    id: &K,
    addr: Addr,
    data: Vec<u8>,
) {
    let tx = routes
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id)
        .cloned();
    if let Some(tx) = tx {
        let _ = tx.try_send((addr, data));
    }
}

pub(crate) fn udp_route_unregister<K: std::hash::Hash + Eq>(routes: &UdpRoutes<K>, id: &K) {
    routes.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
}

/// Server-side UDP session table for one QUIC connection: capped,
/// idle-reaped, each session with its own reply pump and ordered
/// send queue (the datagram loop never blocks on one session's
/// reply *or* on a slow upstream send).
struct ServerUdpEntry {
    /// `None` while the upstream dial is in flight (placeholder):
    /// the dial runs *outside* the table lock so one slow dial
    /// cannot block every other session, the reaper, or reply-pump
    /// cleanup. Datagrams arriving during dial queue (bounded) in
    /// order behind the first.
    sess: Option<Arc<dyn UdpSession>>,
    activity: crate::relay::UdpActivity,
    /// Ordered send queue drained by the per-session sender task.
    /// Inline `sess.send().await` on the datagram loop let one
    /// slow upstream (e.g. mieru writer lock + write_all, no
    /// timeout) stall every session on the connection; spawning
    /// per datagram would reorder. Queue full / byte budget full
    /// drops the datagram (UDP senders retransmit).
    send_tx: mpsc::Sender<(Addr, Vec<u8>, crate::relay::QueuedUdpBytes)>,
    queued: Arc<std::sync::atomic::AtomicUsize>,
    _send_task: Option<crate::transport::AbortOnDrop>,
    _reply_task: Option<crate::transport::AbortOnDrop>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

fn server_udp_enqueue(entry: &ServerUdpEntry, addr: Addr, payload: Vec<u8>) {
    let Some(charge) = crate::relay::try_charge_udp_queued(&entry.queued, payload.len()) else {
        return;
    };
    // try_send: full/dead queue drops, never blocks the loop.
    let _ = entry.send_tx.try_send((addr, payload, charge));
}

/// Get-or-spawn-dial one server UDP session and enqueue `payload`
/// in per-session order. Only the table lock is awaited on the
/// datagram loop; the dial itself runs in a spawned task that
/// back-fills the placeholder and starts the reply + sender pumps.
async fn server_udp_session<K, F>(
    sessions: &ServerUdpSessions<K>,
    key: K,
    addr: Addr,
    payload: Vec<u8>,
    udp_dial: &UdpDialer,
    spawn_reply: F,
) where
    K: std::hash::Hash + Eq + Clone + Send + Sync + 'static,
    F: FnOnce(Arc<dyn UdpSession>, crate::relay::UdpActivity) -> crate::transport::AbortOnDrop
        + Send
        + 'static,
{
    let (activity, mut send_rx) = {
        let mut map = sessions.lock().await;
        if let Some(e) = map.get(&key) {
            e.activity.touch();
            server_udp_enqueue(e, addr, payload);
            return;
        }
        if map.len() >= QUIC_MAX_UDP_SESSIONS {
            return;
        }
        let Some(permit) = crate::relay::try_acquire_udp_session() else {
            return;
        };
        let activity = crate::relay::UdpActivity::new();
        let (send_tx, send_rx) = mpsc::channel(crate::relay::UDP_SEND_QUEUE_CAP);
        let entry = ServerUdpEntry {
            sess: None,
            activity: activity.clone(),
            send_tx,
            queued: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            _send_task: None,
            _reply_task: None,
            _permit: permit,
        };
        server_udp_enqueue(&entry, addr.clone(), payload);
        map.insert(key.clone(), entry);
        (activity, send_rx)
    };
    let sessions = sessions.clone();
    let udp_dial = udp_dial.clone();
    tokio::spawn(async move {
        let sess: Arc<dyn UdpSession> = match udp_dial(addr).await {
            Ok(s) => Arc::from(s),
            Err(_) => {
                let mut map = sessions.lock().await;
                if map
                    .get(&key)
                    .map(|e| e.activity.ptr_eq(&activity) && e.sess.is_none())
                    .unwrap_or(false)
                {
                    map.remove(&key);
                }
                return;
            }
        };
        // Sender pump: drains the ordered queue; a send error or
        // 5s stall (wedged upstream writer) removes the session
        // instead of pinning the queue/task.
        let send_sess = sess.clone();
        let send_sessions = sessions.clone();
        let send_key = key.clone();
        let send_activity = activity.clone();
        let send_task = crate::transport::AbortOnDrop(tokio::spawn(async move {
            while let Some((dest, data, _charge)) = send_rx.recv().await {
                let sent =
                    tokio::time::timeout(Duration::from_secs(5), send_sess.send(&dest, &data))
                        .await;
                if !matches!(sent, Ok(Ok(()))) {
                    // By activity, not sess: the pump can die
                    // before `sess` is installed (placeholder
                    // still `None`); a sess-ptr check would miss
                    // and leave a permanently black-holed entry
                    // whose activity keeps being touched.
                    server_udp_remove_if_activity(&send_sessions, &send_key, &send_activity).await;
                    break;
                }
            }
        }));
        let mut map = sessions.lock().await;
        match map.get_mut(&key) {
            // Pump already finished (died, removal queued behind
            // this lock): remove the placeholder instead of
            // installing a dead send queue.
            Some(e)
                if e.activity.ptr_eq(&activity)
                    && e.sess.is_none()
                    && send_task.0.is_finished() =>
            {
                map.remove(&key);
            }
            Some(e) if e.activity.ptr_eq(&activity) && e.sess.is_none() => {
                let task = spawn_reply(sess.clone(), activity.clone());
                e.sess = Some(sess);
                e._reply_task = Some(task);
                e._send_task = Some(send_task);
                activity.touch();
            }
            // Reaped/replaced while dialling: drop fresh session
            // (send_task aborts with its AbortOnDrop).
            _ => {}
        }
    });
}

/// Remove a server UDP entry only if it is still the entry that
/// owns `activity` (unique per entry, installed or placeholder).
async fn server_udp_remove_if_activity<K: std::hash::Hash + Eq + Sync>(
    sessions: &ServerUdpSessions<K>,
    key: &K,
    activity: &crate::relay::UdpActivity,
) {
    let mut map = sessions.lock().await;
    if map
        .get(key)
        .map(|e| e.activity.ptr_eq(activity))
        .unwrap_or(false)
    {
        map.remove(key);
    }
}

/// Remove a server UDP entry only if it still holds `sess`.
async fn server_udp_remove_if<K: std::hash::Hash + Eq + Sync>(
    sessions: &ServerUdpSessions<K>,
    key: &K,
    sess: &Arc<dyn UdpSession>,
) {
    let mut map = sessions.lock().await;
    if map
        .get(key)
        .and_then(|e| e.sess.as_ref())
        .map(|s| Arc::ptr_eq(s, sess))
        .unwrap_or(false)
    {
        map.remove(key);
    }
}

type ServerUdpSessions<K> = Arc<Mutex<HashMap<K, ServerUdpEntry>>>;

/// Prune idle entries; returns nothing (dropping entries aborts
/// their reply pumps and drops the upstream sessions/sockets).
async fn server_udp_prune<K: std::hash::Hash + Eq + Clone>(
    sessions: &ServerUdpSessions<K>,
    idle: Duration,
) {
    let mut map = sessions.lock().await;
    map.retain(|_, e| e.activity.idle_for() < idle);
}

fn spawn_server_udp_reaper<K: std::hash::Hash + Eq + Clone + Send + 'static>(
    conn: &quinn::Connection,
    sessions: &ServerUdpSessions<K>,
) {
    let conn = conn.clone();
    let sessions = sessions.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(QUIC_UDP_REAP_TICK).await;
            if conn.close_reason().is_some() {
                sessions.lock().await.clear();
                break;
            }
            server_udp_prune(&sessions, QUIC_UDP_IDLE).await;
        }
    });
}

/// Server connection activity for the idle watchdog (monotonic).
pub(crate) struct ConnActivity {
    last_ms: std::sync::atomic::AtomicU64,
    active_streams: std::sync::atomic::AtomicUsize,
}

impl ConnActivity {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            last_ms: std::sync::atomic::AtomicU64::new(crate::relay::monotonic_ms()),
            active_streams: std::sync::atomic::AtomicUsize::new(0),
        })
    }
    pub(crate) fn touch(&self) {
        self.last_ms
            .store(crate::relay::monotonic_ms(), Ordering::Relaxed);
    }
    pub(crate) fn stream_started(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }
    pub(crate) fn stream_ended(&self) {
        // Saturating: a double stream_ended must not underflow to a
        // huge count that makes the connection un-reapable.
        let _ = self
            .active_streams
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            });
        self.touch();
    }
    pub(crate) fn active_streams(&self) -> usize {
        self.active_streams.load(Ordering::Relaxed)
    }
    pub(crate) fn idle_for(&self) -> Duration {
        Duration::from_millis(
            crate::relay::monotonic_ms().saturating_sub(self.last_ms.load(Ordering::Relaxed)),
        )
    }
    fn should_reap(&self, authed: bool, idle_limit: Duration) -> bool {
        authed && self.active_streams() == 0 && self.idle_for() >= idle_limit
    }
}

/// RAII guard for ConnActivity active stream accounting so early
/// returns cannot leak `active_streams` and wedge the idle watchdog.
pub(crate) struct StreamActivityGuard {
    activity: Arc<ConnActivity>,
}

impl StreamActivityGuard {
    pub(crate) fn new(activity: &Arc<ConnActivity>) -> Self {
        activity.stream_started();
        Self {
            activity: activity.clone(),
        }
    }
}

impl Drop for StreamActivityGuard {
    fn drop(&mut self) {
        self.activity.stream_ended();
    }
}

fn diag_tag(tag: &str) -> &str {
    if tag.is_empty() {
        "-"
    } else {
        tag
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QuicDiagTiming {
    negotiated_idle_timeout_ms: Option<u64>,
    last_rx_ms: Option<u64>,
    timer_lateness_ms: u64,
}

impl QuicDiagTiming {
    fn from_conn(conn: &quinn::Connection) -> Self {
        Self::from_stats(&conn.stats(), std::time::Instant::now())
    }

    fn from_stats(stats: &quinn::ConnectionStats, now: std::time::Instant) -> Self {
        let negotiated_idle_timeout_ms = stats
            .negotiated_idle_timeout
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let last_rx_ms = stats.last_rx.map(|rx| {
            u64::try_from(now.saturating_duration_since(rx).as_millis()).unwrap_or(u64::MAX)
        });
        let lateness = stats
            .idle_timer_lateness
            .unwrap_or(stats.max_timer_lateness);
        let timer_lateness_ms = u64::try_from(lateness.as_millis()).unwrap_or(u64::MAX);
        Self {
            negotiated_idle_timeout_ms,
            last_rx_ms,
            timer_lateness_ms,
        }
    }
}

fn fmt_opt_ms(v: Option<u64>) -> String {
    match v {
        Some(ms) => ms.to_string(),
        None => "none".to_string(),
    }
}

fn format_conn_watchdog_reap_msg(
    tag: &str,
    peer: SocketAddr,
    idle_secs: u64,
    active_streams: usize,
    timing: QuicDiagTiming,
) -> String {
    let tag = diag_tag(tag);
    let nit = fmt_opt_ms(timing.negotiated_idle_timeout_ms);
    let lrx = fmt_opt_ms(timing.last_rx_ms);
    let tl = timing.timer_lateness_ms;
    format!(
        "quic server conn watchdog reaping idle conn: tag={tag} peer={peer} idle_secs={idle_secs} active_streams={active_streams} negotiated_idle_timeout_ms={nit} last_rx_ms={lrx} timer_lateness_ms={tl}"
    )
}

fn format_server_conn_closed_msg(
    proto: &str,
    tag: &str,
    peer: SocketAddr,
    close_reason: Option<&quinn::ConnectionError>,
    is_authed: bool,
    active_streams: usize,
    idle_secs: u64,
    timing: QuicDiagTiming,
) -> String {
    let tag = diag_tag(tag);
    let nit = fmt_opt_ms(timing.negotiated_idle_timeout_ms);
    let lrx = fmt_opt_ms(timing.last_rx_ms);
    let tl = timing.timer_lateness_ms;
    format!(
        "{proto} server conn closed: tag={tag} peer={peer} reason={close_reason:?} authed={is_authed} active_streams={active_streams} idle_secs={idle_secs} negotiated_idle_timeout_ms={nit} last_rx_ms={lrx} timer_lateness_ms={tl}"
    )
}

pub(crate) fn log_server_conn_closed(
    proto: &str,
    tag: &str,
    conn: &quinn::Connection,
    is_authed: bool,
    activity: &ConnActivity,
) {
    let close_reason = conn.close_reason();
    let timing = QuicDiagTiming::from_conn(conn);
    let msg = format_server_conn_closed_msg(
        proto,
        tag,
        conn.remote_address(),
        close_reason.as_ref(),
        is_authed,
        activity.active_streams(),
        activity.idle_for().as_secs(),
        timing,
    );
    if is_authed {
        tracing::info!("{msg}");
    } else {
        tracing::debug!("{msg}");
    }
}

pub(crate) fn spawn_conn_watchdog(
    tag: Arc<str>,
    conn: &quinn::Connection,
    authed: &Arc<std::sync::atomic::AtomicBool>,
    masquerade_active: Option<&Arc<std::sync::atomic::AtomicBool>>,
    activity: &Arc<ConnActivity>,
) {
    let conn = conn.clone();
    let authed = authed.clone();
    let masquerade_active = masquerade_active.cloned();
    let activity = activity.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = conn.closed() => break,
                _ = tokio::time::sleep(QUIC_WATCHDOG_TICK) => {}
            }
            if conn.close_reason().is_some() {
                break;
            }
            let established = authed.load(Ordering::Relaxed)
                || masquerade_active
                    .as_ref()
                    .is_some_and(|m| m.load(Ordering::Relaxed));
            if activity.should_reap(established, QUIC_CONN_IDLE) {
                tracing::warn!(
                    "{}",
                    format_conn_watchdog_reap_msg(
                        &tag,
                        conn.remote_address(),
                        activity.idle_for().as_secs(),
                        activity.active_streams(),
                        QuicDiagTiming::from_conn(&conn),
                    )
                );
                conn.close(0u32.into(), b"idle timeout");
                // Connection buffers die with the serve tasks;
                // give the allocator a chance to return the pages.
                tokio::spawn(async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    trim_allocator();
                });
                break;
            }
        }
    });
}

/// Spawn the server auth deadline for one accepted connection. The
/// pending permit (quota for not-yet-established connections) is
/// released as soon as the connection authenticates (or enters
/// masquerade HTTP/3 mode), or when the deadline closes it.
pub(crate) fn spawn_auth_deadline(
    conn: &quinn::Connection,
    authed: &Arc<std::sync::atomic::AtomicBool>,
    masquerade_active: Option<&Arc<std::sync::atomic::AtomicBool>>,
    pending: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let conn = conn.clone();
    let authed = authed.clone();
    let masquerade_active = masquerade_active.cloned();
    tokio::spawn(async move {
        let _pending = pending;
        let deadline = tokio::time::Instant::now() + QUIC_AUTH_TIMEOUT;
        loop {
            if authed.load(Ordering::Relaxed)
                || masquerade_active
                    .as_ref()
                    .is_some_and(|m| m.load(Ordering::Relaxed))
                || conn.close_reason().is_some()
            {
                return; // pending released by drop
            }
            if tokio::time::Instant::now() >= deadline {
                conn.close(0u32.into(), b"auth timeout");
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
}

fn tls_obj<'a>(v: &'a Value, ctx: &str) -> Result<Option<&'a Value>> {
    match v.get("tls") {
        None | Some(Value::Null) => Ok(None),
        Some(t) if t.is_object() => Ok(Some(t)),
        Some(other) => Err(anyhow!("{ctx} tls must be an object, got {other}")),
    }
}
pub(crate) fn tls_str<'a>(v: &'a Value, k: &str, ctx: &str) -> Result<Option<&'a str>> {
    match tls_obj(v, ctx)? {
        None => Ok(None),
        Some(t) => core::s_strict(t, k, &format!("{ctx} tls")),
    }
}
pub(crate) fn listen_addr(v: &Value, ctx: &str) -> Result<SocketAddr> {
    let ip = core::parse_listen_ip(v, ctx, "0.0.0.0")?;
    // 0..=65535 allows ephemeral listen while preventing narrowing wraps (e.g. 65537 -> 1).
    let port = core::u16_strict(v, "listen_port", ctx)?
        .ok_or_else(|| anyhow!("{ctx}: missing listen_port"))?;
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
async fn read_varint_opt<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<u64>> {
    let mut one = [0u8; 1];
    let got = r.read(&mut one).await?;
    if got == 0 {
        return Ok(None);
    }
    let first = one[0];
    let len = varint_len(first);
    let mut n = (first & 0x3f) as u64;
    for _ in 1..len {
        n = (n << 8) | r.read_u8().await? as u64;
    }
    Ok(Some(n))
}
fn varint_encoded_len(n: u64) -> usize {
    if n < 64 {
        1
    } else if n < 16384 {
        2
    } else if n < (1 << 30) {
        4
    } else {
        8
    }
}

// ---------- QPACK（RFC 9204，含 Huffman/静态表，动态表容量 0） ----------
// 真实客户端（quic-go/sing-box）会 Huffman 编码字符串并引用静态表，
// 手写 literal-only 解码会把 hysteria-auth 解析错位导致 auth 失败。
fn qpack_encode(headers: &[(String, String)]) -> Vec<u8> {
    let mut enc = simoom_qpack::Encoder::new();
    let fields: Vec<(&[u8], &[u8])> = headers
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    let mut out = Vec::new();
    enc.encode(0, &fields, &mut out);
    out
}
fn qpack_decode(buf: &[u8]) -> Result<Vec<(String, String)>> {
    let mut dec = simoom_qpack::Decoder::new(0, 0, 1 << 20);
    match dec.decode(0, buf) {
        Ok(simoom_qpack::Decoded::Fields(fields)) => Ok(fields
            .into_iter()
            .map(|f| {
                (
                    String::from_utf8_lossy(&f.name).into_owned(),
                    String::from_utf8_lossy(&f.value).into_owned(),
                )
            })
            .collect()),
        Ok(simoom_qpack::Decoded::Blocked) => bail!("qpack blocked (dynamic table)"),
        Err(e) => bail!("qpack decode: {e}"),
    }
}
pub(crate) fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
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
        crate::tls_util::ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn alpn_list(v: &Value, default: &str, ctx: &str) -> Result<Vec<Vec<u8>>> {
    let Some(t) = tls_obj(v, ctx)? else {
        return Ok(vec![default.as_bytes().to_vec()]);
    };
    let tctx = format!("{ctx} tls");
    match t.get("alpn") {
        None | Some(Value::Null) => Ok(vec![default.as_bytes().to_vec()]),
        Some(Value::String(s)) => {
            if s.is_empty() {
                Ok(vec![default.as_bytes().to_vec()])
            } else {
                Ok(vec![s.as_bytes().to_vec()])
            }
        }
        Some(Value::Array(arr)) => {
            let mut list = Vec::with_capacity(arr.len());
            for (idx, x) in arr.iter().enumerate() {
                let s = x
                    .as_str()
                    .ok_or_else(|| anyhow!("{tctx} alpn[{idx}] must be a string, got {x}"))?;
                list.push(s.as_bytes().to_vec());
            }
            if list.is_empty() {
                Ok(vec![default.as_bytes().to_vec()])
            } else {
                Ok(list)
            }
        }
        Some(other) => Err(anyhow!(
            "{tctx} alpn must be a string or array, got {other}"
        )),
    }
}

fn quic_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // Go 客户端（hy2）只给 MLKEM+X25519 key_share 时，rustls 选 MLKEM 后
    // 握手卡住不发 ServerHello；限制为经典组强制选 X25519/secp256/secp384。
    let mut provider = crate::tls_util::ring_provider();
    // 顺序关键：ring 默认 secp384r1 排 X25519 前，Go 客户端 key_share 只有
    // MLKEM+X25519 时服务端发 HelloRetryRequest 要 secp384r1，quic-go 不处理
    // QUIC 里的 HRR 只重传 Initial，握手死等。X25519 必须排最前直接选中。
    provider
        .kx_groups
        .retain(|g| matches!(g.name(), rustls::NamedGroup::X25519));
    provider.kx_groups.sort_by_key(|g| match g.name() {
        rustls::NamedGroup::X25519 => 0,
        rustls::NamedGroup::secp256r1 => 1,
        _ => 2,
    });
    Arc::new(provider)
}

pub(crate) fn build_client_config(
    v: &Value,
    default_alpn: &str,
    ctx: &str,
    warn_utls: bool,
) -> Result<(quinn::ClientConfig, Option<Arc<Hy2CcState>>)> {
    let tls = tls_obj(v, ctx)?;
    let tctx = format!("{ctx} tls");
    let insecure = if let Some(t) = tls {
        crate::validate::validate_tls(t, &tctx, false)?;
        if crate::reality::reality_enabled_strict(t)? {
            bail!("{ctx}: tls.reality is not supported on QUIC outbounds");
        }
        if warn_utls {
            crate::tls_util::warn_utls_quic_if_enabled(t);
        }
        core::b_strict(t, "insecure", &tctx)?
    } else {
        false
    };
    let kind = core::s_strict(v, "type", ctx)?.unwrap_or("");
    let parrot = if kind == "hysteria2" {
        crate::chrome_parrot::parse_hy2_outbound_enabled(v)?
    } else {
        false
    };
    if parrot && warn_utls {
        crate::chrome_parrot::warn_approx_once();
    }
    let tls_val = tls.unwrap_or(&Value::Null);
    let provider = if parrot {
        crate::chrome_parrot::crypto_provider()
    } else {
        quic_provider()
    };
    let builder = crate::ech::client_builder_with_ech_or_versions(
        provider.clone(),
        tls_val,
        &tctx,
        Some(&[&rustls::version::TLS13]),
    )?;
    let mut cfg = if parrot {
        let base_verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> = if insecure {
            crate::tls_util::validate_client_ca(tls_val)?;
            Arc::new(InsecureVerifier)
        } else {
            let roots = crate::tls_util::client_root_cert_store(tls_val)?;
            rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .map_err(|e| anyhow!("{tctx} verifier: {e}"))?
        };
        let verifier = crate::chrome_parrot::wrap_verifier(base_verifier, &provider);
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if insecure {
        crate::tls_util::validate_client_ca(tls_val)?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        let roots = crate::tls_util::client_root_cert_store(tls_val)?;
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_list(v, default_alpn, ctx)?;
    if parrot {
        // ChromeParrot disables 0-RTT and session resumption (matching
        // apernet/quic-go ChromeParrot / uTLS Chrome QUIC spec).
        cfg.enable_early_data = false;
        cfg.resumption = rustls::client::Resumption::disabled();
    } else {
        cfg.enable_early_data = true;
    }
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(cfg)
        .map_err(|e| anyhow!("quic client config: {e}"))?;
    let mut cc = quinn::ClientConfig::new(Arc::new(quic_cfg));
    if parrot {
        crate::chrome_parrot::apply_client_config(&mut cc);
    }
    let (tc, brutal_rate) = transport_config_for(v, false, None)?;
    cc.transport_config(Arc::new(tc));
    Ok((cc, brutal_rate))
}

pub(crate) fn client_config(
    v: &Value,
    default_alpn: &str,
    ctx: &str,
) -> Result<(quinn::ClientConfig, Option<Arc<Hy2CcState>>)> {
    build_client_config(v, default_alpn, ctx, true)
}

// ---------- Hysteria2 窗口 / 拥塞控制 ----------
//
// 窗口：默认 stream 8MiB / conn 20MiB（保持 2:5 比例，与 Concord/官方一致），
// env SINGBOX_HY2_STREAM_WINDOW / SINGBOX_HY2_CONN_WINDOW（字节）仍可调
// （下限 64KiB、上限 8/20MiB clamp，即默认=上限，可按需调小）。sing-box
// hy2 配置本身无窗口字段，故不发明配置字段、只走 env 内部调优。窗口是流控
// 上限而非预分配：quinn 仅按在途/慢读积压字节物化缓冲区；单连接最坏物化占用
// = conn 窗口 20MiB。RSS 风险：香港2 等 488MB 内存小机在大窗口下多连接慢读时
// 物化占用风险上升，部署后需盯 RSS，必要时用 env 调小。
const HY2_STREAM_WINDOW_DEFAULT: u64 = 8 << 20; // 8MiB
const HY2_CONN_WINDOW_DEFAULT: u64 = 20 << 20; // 20MiB
const HY2_STREAM_WINDOW_MAX: u64 = 8 << 20;
const HY2_CONN_WINDOW_MAX: u64 = 20 << 20;

fn hy2_window_env(env_key: &str, max: u64) -> Option<u64> {
    std::env::var(env_key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(64 << 10, max))
}

fn hy2_window(env_key: &str, default: u64, max: u64) -> u64 {
    hy2_window_env(env_key, max).unwrap_or(default)
}

mod cc_atomic {
    pub(super) use std::hint::spin_loop;
    pub(super) use std::sync::atomic::{fence, AtomicU64, Ordering};
}
include!("hy2_cc_state.rs");

/// Sliding-window ACK-rate estimator matching upstream Hysteria Brutal
/// (`apernet/hysteria` / `sing-quic`): 5 slots x 1s circular window
/// indexed by `sec % 5`, counting exact ack-eliciting packets (`+1` per
/// `on_ack`, `+lost_packets` per `on_lost_packets`). Samples older than
/// 5s expire naturally; below `ACK_RATE_MIN_SAMPLE_PACKETS` (50) the
/// estimate stays `1.0` (no compensation). `ack_rate` is floored at
/// `ACK_RATE_FLOOR` (`0.8`), capping loss compensation `1 / ack_rate`
/// at `1.25`.
const BRUTAL_PKT_INFO_SLOT_COUNT: usize = 5;
const ACK_RATE_MIN_SAMPLE_PACKETS: u64 = 50;
const ACK_RATE_FLOOR: f64 = 0.8;
const BRUTAL_CWND_MULTIPLIER: f64 = 2.0;
const BRUTAL_MIN_CWND_MTUS: u64 = 4;
const BRUTAL_INITIAL_RTT: Duration = Duration::from_millis(100);
const BRUTAL_MAX_RTT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct AckRateEstimator {
    epoch: std::time::Instant,
    // (second index, acked packets, lost packets) per slot
    slots: [(u64, u64, u64); BRUTAL_PKT_INFO_SLOT_COUNT],
}

impl AckRateEstimator {
    fn new(now: std::time::Instant) -> Self {
        Self {
            epoch: now,
            slots: [(u64::MAX, 0, 0); BRUTAL_PKT_INFO_SLOT_COUNT],
        }
    }
    fn second(&self, now: std::time::Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs()
    }
    fn record(&mut self, now: std::time::Instant, acked_pkts: u64, lost_pkts: u64) {
        if acked_pkts == 0 && lost_pkts == 0 {
            return;
        }
        let sec = self.second(now);
        let slot = &mut self.slots[(sec % BRUTAL_PKT_INFO_SLOT_COUNT as u64) as usize];
        if slot.0 != sec {
            *slot = (sec, 0, 0);
        }
        slot.1 = slot.1.saturating_add(acked_pkts);
        slot.2 = slot.2.saturating_add(lost_pkts);
    }
    fn ack_rate(&self, now: std::time::Instant) -> f64 {
        let sec = self.second(now);
        let (mut acked, mut lost) = (0u64, 0u64);
        for &(slot_sec, a, l) in &self.slots {
            if slot_sec != u64::MAX && sec.saturating_sub(slot_sec) < BRUTAL_PKT_INFO_SLOT_COUNT as u64
            {
                acked = acked.saturating_add(a);
                lost = lost.saturating_add(l);
            }
        }
        let total = acked.saturating_add(lost);
        if total < ACK_RATE_MIN_SAMPLE_PACKETS {
            return 1.0;
        }
        (acked as f64 / total as f64).clamp(ACK_RATE_FLOOR, 1.0)
    }
    fn reset(&mut self) {
        self.slots = [(u64::MAX, 0, 0); BRUTAL_PKT_INFO_SLOT_COUNT];
    }
}

/// Upstream-aligned Hysteria Brutal congestion controller ported
/// state-for-state from `apernet/hysteria` (`brutal.go`) / `sing-quic`
/// onto vendored `quinn-proto 0.11.19` (`Controller::pacing_rate` +
/// `Controller::on_lost_packets`).
///
/// State & formulas (in Brutal mode, `rate_bps > 0`):
/// - `ack_rate`: cached effective ack rate in `[0.8, 1.0]` from the
///   5x1s exact packet-count sliding window (min sample 50 packets;
///   initial `1.0`), updated on `on_ack` (`+1` ack-eliciting packet)
///   and `on_lost_packets` (`+lost_packets` ack-eliciting packets).
/// - `cwnd = max(4 * mtu, 2 * (rate_bps / 8) * smoothed_rtt / ack_rate)`
///   (`2 * BDP * comp`, pre-sample RTT fallback `100ms`).
/// - `pacing_rate = (rate_bps / 8) / ack_rate` bytes/s, fed directly
///   to `quinn-proto`'s transport `Pacer` (decoupled from `cwnd` and
///   from RTT, covering all streams, datagrams, headers, and QUIC
///   retransmissions with no application-layer limiter).
/// - No slow start: `initial_window()` returns `cwnd()` directly.
/// - RTO / persistent congestion: no-op on Brutal (`on_congestion_event`
///   delegates only to BBR; `on_lost_packets` still records the lost
///   packets without resetting the estimator).
/// - Rate change (`Hy2CcState::set` to a different value): bumps
///   `generation`, resetting `estimator` and `ack_rate = 1.0`.
///
/// When `rate_bps == 0` ("auto"), the controller delegates `window()`,
/// `initial_window()`, `pacing_rate()` (`None`), and `metrics()` to
/// quinn's BBR controller. BBR and `self.rtt` are updated in both modes
/// so a post-auth mode switch starts with warm BBR/RTT state, while
/// Brutal's `estimator` resets cleanly on every rate change.
struct Brutal {
    cc: Arc<Hy2CcState>,
    mtu: u64,
    rtt: Option<Duration>,
    estimator: AckRateEstimator,
    ack_rate: f64,
    seen_gen: u64,
    bbr: Box<dyn quinn::congestion::Controller>,
}
impl Brutal {
    fn new(cc: Arc<Hy2CcState>, now: std::time::Instant, mtu: u16) -> Self {
        let bbr = quinn::congestion::ControllerFactory::build(
            Arc::new(quinn::congestion::BbrConfig::default()),
            now,
            mtu,
        );
        let (_, seen_gen) = cc.snapshot();
        Self {
            cc,
            mtu: mtu as u64,
            rtt: None,
            estimator: AckRateEstimator::new(now),
            ack_rate: 1.0,
            seen_gen,
            bbr,
        }
    }
    fn sync_snapshot(&mut self) -> u64 {
        let (rate, gen) = self.cc.snapshot();
        if gen != self.seen_gen {
            self.seen_gen = gen;
            self.estimator.reset();
            self.ack_rate = 1.0;
        }
        rate
    }
    fn effective_ack_rate_for(&self, gen: u64) -> f64 {
        if gen != self.seen_gen {
            1.0
        } else {
            self.ack_rate
        }
    }
    #[cfg(test)]
    fn loss_comp(&self) -> f64 {
        let (_, gen) = self.cc.snapshot();
        1.0 / self.effective_ack_rate_for(gen)
    }
    fn record_ack_packet(&mut self, now: std::time::Instant) {
        let rate = self.sync_snapshot();
        if rate > 0 {
            // quinn-proto invokes on_ack once per newly acknowledged
            // ack-eliciting packet on the current validated path
            // (connection/mod.rs:on_packet_acked).
            self.estimator.record(now, 1, 0);
            self.ack_rate = self.estimator.ack_rate(now);
        }
    }
    fn cwnd_for(&self, rate_bps: u64, gen: u64) -> u64 {
        let rate_bytes = rate_bps as f64 / 8.0; // bytes/s, >0 in Brutal mode
        let rtt = self
            .rtt
            .unwrap_or(BRUTAL_INITIAL_RTT)
            .min(BRUTAL_MAX_RTT);
        let comp = 1.0 / self.effective_ack_rate_for(gen);
        let cwnd = rate_bytes * rtt.as_secs_f64() * BRUTAL_CWND_MULTIPLIER * comp;
        (cwnd as u64).max(BRUTAL_MIN_CWND_MTUS * self.mtu)
    }
}
impl quinn::congestion::Controller for Brutal {
    fn on_sent(&mut self, now: std::time::Instant, bytes: u64, last_packet_number: u64) {
        self.bbr.on_sent(now, bytes, last_packet_number);
        let _ = self.sync_snapshot();
    }
    fn on_ack(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.bbr.on_ack(now, sent, bytes, app_limited, rtt);
        self.record_ack_packet(now);
        let r = rtt.get();
        if !r.is_zero() {
            // rtt.get() is already quinn's smoothed RTT estimate.
            self.rtt = Some(r);
        }
    }
    fn on_end_acks(
        &mut self,
        now: std::time::Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.bbr
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }
    fn on_congestion_event(
        &mut self,
        now: std::time::Instant,
        sent: std::time::Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // Upstream Brutal treats RTO / persistent congestion as a no-op
        // (no cwnd cut, no estimator reset). Lost packets are accounted
        // accurately via `on_lost_packets`. Only delegate to BBR here.
        self.bbr
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }
    fn on_lost_packets(
        &mut self,
        now: std::time::Instant,
        lost_packets: u64,
        _lost_bytes: u64,
        _is_persistent_congestion: bool,
    ) {
        let rate = self.sync_snapshot();
        if rate > 0 && lost_packets > 0 {
            // Symmetric with on_ack: exact ack-eliciting packet count on
            // the current validated path, never reset or dropped on
            // persistent congestion / RTO.
            self.estimator.record(now, 0, lost_packets);
            self.ack_rate = self.estimator.ack_rate(now);
        }
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.bbr.on_mtu_update(new_mtu);
    }
    fn window(&self) -> u64 {
        let (rate, gen) = self.cc.snapshot();
        if rate == 0 {
            self.bbr.window()
        } else {
            self.cwnd_for(rate, gen)
        }
    }
    fn pacing_rate(&self) -> Option<u64> {
        let (rate, gen) = self.cc.snapshot();
        if rate == 0 {
            None
        } else {
            // Bytes/s for quinn-proto's independent transport pacer:
            // rate_bytes * comp = (rate_bps / 8) / ack_rate.
            let bytes_per_sec = (rate as f64 / 8.0) / self.effective_ack_rate_for(gen);
            Some((bytes_per_sec.round() as u64).max(1))
        }
    }
    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        let (rate, gen) = self.cc.snapshot();
        if rate == 0 {
            return self.bbr.metrics();
        }
        let mut m = quinn::congestion::ControllerMetrics::default();
        m.congestion_window = self.cwnd_for(rate, gen);
        // ControllerMetrics::pacing_rate is in bits/s; matches the
        // independent transport pacer rate across all RTT/rate regimes,
        // including the 4*mtu cwnd floor.
        m.pacing_rate =
            Some(((rate as f64) / self.effective_ack_rate_for(gen)).round() as u64);
        m
    }
    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(Brutal {
            cc: self.cc.clone(),
            mtu: self.mtu,
            rtt: self.rtt,
            estimator: self.estimator.clone(),
            ack_rate: self.ack_rate,
            seen_gen: self.seen_gen,
            bbr: self.bbr.clone_box(),
        })
    }
    fn initial_window(&self) -> u64 {
        let (rate, gen) = self.cc.snapshot();
        if rate == 0 {
            self.bbr.initial_window()
        } else {
            // Upstream Brutal has no slow start: start directly at cwnd
            // while the independent transport pacer governs send rate.
            self.cwnd_for(rate, gen)
        }
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}
#[derive(Clone)]
pub(crate) struct BrutalConfig {
    pub(crate) cc: Arc<Hy2CcState>,
}
impl quinn::congestion::ControllerFactory for BrutalConfig {
    fn build(
        self: Arc<Self>,
        now: std::time::Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(Brutal::new(self.cc.clone(), now, current_mtu))
    }
}

/// Optional read-only Hysteria2 congestion-controller stats export path.
/// When `SINGBOX_HY2_CC_STATS_PATH` is set to a non-empty file path, each
/// live hy2 QUIC connection appends one JSONL sample every 100ms directly
/// from `quinn::Connection::stats()` (`path.cwnd` = real `Brutal::window()`,
/// `path.rtt` = smoothed RTT, `path.current_mtu`, packet/loss counters) and
/// `Hy2CcState::rate()`. When unset (production default), this is a zero-cost
/// no-op with no spawned task and no config-schema change (`brutal_debug` in
/// JSON configs remains loud-fail).
const HY2_CC_STATS_ENV: &str = "SINGBOX_HY2_CC_STATS_PATH";
const HY2_CC_STATS_INTERVAL: Duration = Duration::from_millis(100);

fn hy2_cc_stats_path_from_env() -> Option<std::path::PathBuf> {
    std::env::var(HY2_CC_STATS_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
}

fn format_hy2_cc_stats_line(
    ts_secs: f64,
    role: &str,
    tag: &str,
    rate_bps: u64,
    stats: &quinn::ConnectionStats,
) -> Vec<u8> {
    let mut line = serde_json::to_vec(&serde_json::json!({
        "ts": ts_secs,
        "role": role,
        "tag": tag,
        "rate_bps": rate_bps,
        "cwnd_bytes": stats.path.cwnd,
        "rtt_ms": stats.path.rtt.as_secs_f64() * 1000.0,
        "min_rtt_ms": stats.path.min_rtt.as_secs_f64() * 1000.0,
        "mtu": stats.path.current_mtu,
        "sent_packets": stats.path.sent_packets,
        "lost_packets": stats.path.lost_packets,
        "lost_bytes": stats.path.lost_bytes,
        "congestion_events": stats.path.congestion_events,
    }))
    .unwrap_or_default();
    line.push(b'\n');
    line
}

pub(crate) fn spawn_hy2_cc_stats_sampler_to_path(
    path: std::path::PathBuf,
    role: &'static str,
    tag: Arc<str>,
    conn: &quinn::Connection,
    cc: Option<Arc<Hy2CcState>>,
) -> tokio::task::JoinHandle<()> {
    let conn = conn.clone();
    tokio::spawn(async move {
        use std::io::Write;
        let mut file = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(
                    "hy2 cc stats export open {} failed: {e}",
                    path.display()
                );
                return;
            }
        };
        let mut ticker = tokio::time::interval(HY2_CC_STATS_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = conn.closed() => break,
                _ = ticker.tick() => {}
            }
            let ts_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            let stats = conn.stats();
            let rate_bps = cc.as_ref().map(|c| c.rate()).unwrap_or(0);
            let line = format_hy2_cc_stats_line(ts_secs, role, &tag, rate_bps, &stats);
            if let Err(e) = file.write_all(&line) {
                tracing::warn!(
                    "hy2 cc stats export write {} failed: {e}",
                    path.display()
                );
                break;
            }
        }
    })
}

pub(crate) fn spawn_hy2_cc_stats_sampler(
    role: &'static str,
    tag: Arc<str>,
    conn: &quinn::Connection,
    cc: Option<Arc<Hy2CcState>>,
) {
    if let Some(path) = hy2_cc_stats_path_from_env() {
        let _ = spawn_hy2_cc_stats_sampler_to_path(path, role, tag, conn, cc);
    }
}

/// Return freed heap pages to the OS after a QUIC connection (and
/// its buffers) is dropped. glibc arenas otherwise keep the peak
/// RSS resident indefinitely on a long-lived process. No-op where
/// malloc_trim does not exist (musl, non-Linux): there the idle
/// connection close alone bounds retention.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub(crate) fn trim_allocator() {
    // SAFETY: malloc_trim is thread-safe and takes a pad size.
    unsafe {
        libc::malloc_trim(0);
    }
}
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub(crate) fn trim_allocator() {}

/// Server-side hy2 bandwidth negotiation (official sing-box semantics,
/// server point of view): inbound `up_mbps` is the server send rate,
/// `down_mbps` is the server receive rate advertised as
/// Hysteria-CC-RX (bytes/s). The client advertises its receive rate
/// the same way in the auth request; 0/absent means BBR ("auto").
struct Hy2ServerDecision {
    /// Hysteria-CC-RX value for the auth response: bytes/s, "0" =
    /// unlimited, "auto" = client must use BBR.
    reply_cc_rx: String,
    /// Server send rate for this connection; 0 = BBR.
    send_rate_bps: u64,
    /// Reject the auth (ignore_client_bandwidth with down_mbps set
    /// denies BBR clients).
    reject: bool,
}
fn hy2_server_negotiate(
    up_mbps: u64,
    down_mbps: u64,
    ignore_client_bandwidth: bool,
    client_cc_rx_bytes: u64,
) -> Hy2ServerDecision {
    if ignore_client_bandwidth && down_mbps == 0 {
        // Force BBR in both directions; up_mbps has no effect.
        return Hy2ServerDecision {
            reply_cc_rx: "auto".into(),
            send_rate_bps: 0,
            reject: false,
        };
    }
    if client_cc_rx_bytes == 0 {
        if ignore_client_bandwidth {
            // down_mbps set here: deny clients that want BBR.
            return Hy2ServerDecision {
                reply_cc_rx: (down_mbps.saturating_mul(125_000)).to_string(),
                send_rate_bps: 0,
                reject: true,
            };
        }
        // No client download rate: BBR both directions.
        return Hy2ServerDecision {
            reply_cc_rx: "auto".into(),
            send_rate_bps: 0,
            reject: false,
        };
    }
    let mut rate_bps = client_cc_rx_bytes.saturating_mul(8);
    if up_mbps > 0 {
        rate_bps = rate_bps.min(up_mbps.saturating_mul(1_000_000));
    }
    Hy2ServerDecision {
        reply_cc_rx: (down_mbps.saturating_mul(125_000)).to_string(),
        send_rate_bps: rate_bps,
        reject: false,
    }
}

/// Client-side send rate after the auth response. `up_mbps` is the
/// client's own send rate; 0 means BBR regardless of the reply.
/// Reply "auto" forces BBR, numeric >0 caps at the server receive
/// rate, "0"/absent/unparseable means unlimited server receive.
fn hy2_client_negotiate(up_mbps: u64, server_cc_rx: Option<&str>) -> u64 {
    if up_mbps == 0 {
        return 0;
    }
    let local = up_mbps.saturating_mul(1_000_000);
    match server_cc_rx {
        Some("auto") => 0,
        Some(s) => match s.parse::<u64>() {
            Ok(rx) if rx > 0 => local.min(rx.saturating_mul(8)),
            _ => local,
        },
        None => local,
    }
}

/// Upper bound for Hysteria2 `up_mbps` / `down_mbps` so `mbps * 1_000_000`
/// (bps) and `mbps * 125_000` (bytes/s) never overflow `u64`.
const HY2_MAX_MBPS: u64 = u64::MAX / 1_000_000;

/// hy2 本端发送方向带宽（Mbps）：出站与入站都是 up_mbps（各自
/// 视角的上传；入站 up_mbps 即服务端发送、客户端下载，down_mbps
/// 是本端接收带宽、经 Hysteria-CC-RX 通告对端）。旧代码入站误用
/// down_mbps 作发送速率、up_mbps 作通告，已按官方语义修正。
fn hy2_send_mbps(v: &Value) -> Result<u64> {
    Ok(core::u_strict_range(v, "up_mbps", "hysteria2", 0, HY2_MAX_MBPS)?.unwrap_or(0))
}

pub(crate) fn transport_config_for(
    v: &Value,
    server: bool,
    cc_override: Option<Arc<Hy2CcState>>,
) -> Result<(quinn::TransportConfig, Option<Arc<Hy2CcState>>)> {
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(512u32.into());
    t.max_concurrent_uni_streams(256u32.into());
    // Aggregate bound: datagram 128KiB/conn. hy2 窗口默认
    // 8/20MiB（与 Concord/官方一致，env 可在 64KiB..=8/20MiB 内调小）
    // 是流控上限非预分配，quinn 仅物化在途/慢读字节；单连接最坏物化占用
    // = conn 窗口 20MiB。RSS 风险：香港2 等 488MB 内存小机大窗口下多连接
    // 慢读时物化占用风险上升，部署后需盯 RSS，必要时用 env 调小。
    t.datagram_receive_buffer_size(Some(QUIC_DATAGRAM_RECV_BUFFER));
    // Keep-alive and idle timeout on both sides for all QUIC kinds sharing
    // transport_config_for (hysteria2, hysteria, tuic, masque):
    // Upstream `sing-box v1.14.11` (`quic-go.populateConfig`,
    // `sing-quic/hysteria2`, `hysteria`, `tuic`) sets `MaxIdleTimeout=30s`
    // and `KeepAlivePeriod=10s` on both client and server. RFC 9000
    // negotiates effective idle timeout as `min(local, peer)` (0 = opt-out),
    // so advertising 30s locally caps effective idle at <= 30s while
    // `QUIC_KEEP_ALIVE=10s` (`<= 30s/3`) gives 3 PINGs per 30s window and
    // refreshes ~30s NAT UDP mappings. Disabling keep-alive server-side
    // also dropped authenticated idle connections whose clients do not
    // ping. Lifetime is bounded at the application layer instead:
    // unauthenticated connections die at the 10s auth deadline,
    // authenticated connections with no active stream/datagram activity
    // die at the 900s watchdog, and active streams are bounded by the
    // relay clocks. A silently dead peer still hits effective QUIC idle
    // timeout (<= 30s) when PINGs go unanswered.
    t.keep_alive_interval(Some(QUIC_KEEP_ALIVE));
    if let Ok(idle) = quinn::IdleTimeout::try_from(QUIC_MAX_IDLE) {
        t.max_idle_timeout(Some(idle));
    }
    let mut brutal_rate = None;
    let kind = core::s_strict(v, "type", "quic")?.unwrap_or("");
    if kind == "hysteria2" {
        let parrot = !server && crate::chrome_parrot::parse_hy2_outbound_enabled(v)?;
        if parrot {
            // Chrome QUIC parrot (client-only): 30s idle, 6MiB/15MiB windows,
            // 100 bidi / 103 uni streams, 1250 initial/min MTU. Keep-alive
            // stays at 10s (<= 30s / 3).
            crate::chrome_parrot::apply_transport(&mut t);
            // Explicit env overrides take precedence for internal tuning
            // (intentionally deviating from the Chrome receive-window
            // fingerprint when set).
            let env_sw = hy2_window_env("SINGBOX_HY2_STREAM_WINDOW", HY2_STREAM_WINDOW_MAX);
            let env_cw = hy2_window_env("SINGBOX_HY2_CONN_WINDOW", HY2_CONN_WINDOW_MAX);
            if env_sw.is_some() || env_cw.is_some() {
                let sw = env_sw.unwrap_or(crate::chrome_parrot::INITIAL_STREAM_RECEIVE_WINDOW);
                let cw = env_cw
                    .unwrap_or(crate::chrome_parrot::INITIAL_CONNECTION_RECEIVE_WINDOW)
                    .max(sw);
                t.stream_receive_window((sw as u32).into());
                t.receive_window((cw as u32).into());
            }
        } else {
            let sw = hy2_window(
                "SINGBOX_HY2_STREAM_WINDOW",
                HY2_STREAM_WINDOW_DEFAULT,
                HY2_STREAM_WINDOW_MAX,
            );
            let cw = hy2_window(
                "SINGBOX_HY2_CONN_WINDOW",
                HY2_CONN_WINDOW_DEFAULT,
                HY2_CONN_WINDOW_MAX,
            )
            .max(sw);
            t.stream_receive_window((sw as u32).into());
            t.receive_window((cw as u32).into());
        }
        // Always install the delegating controller for hy2 so the
        // mode can switch after auth negotiation. Client starts at
        // its configured up_mbps (0 = BBR); server starts at 0 (BBR)
        // until per-connection negotiation sets the rate, unless the
        // caller supplied the per-connection state via cc_override.
        let initial_bps = if server {
            0
        } else {
            hy2_send_mbps(v)?.saturating_mul(1_000_000)
        };
        let cc = cc_override.unwrap_or_else(|| Hy2CcState::new(initial_bps));
        t.congestion_controller_factory(Arc::new(BrutalConfig { cc: cc.clone() }));
        brutal_rate = Some(cc);
    } else if kind == "hysteria" {
        brutal_rate = crate::proto_hysteria::apply_transport_config(v, server, &mut t, cc_override);
    } else {
        t.receive_window((1u32 << 20).into());
        t.stream_receive_window((128u32 << 10).into());
    }
    Ok((t, brutal_rate))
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

pub(crate) fn validate_server_tls_fields(v: &Value, default_alpn: &str, ctx: &str) -> Result<()> {
    if let Some(t) = tls_obj(v, ctx)? {
        let tctx = format!("{ctx} tls");
        crate::validate::validate_tls(t, &tctx, true)?;
        if crate::reality::reality_enabled_strict(t)? {
            bail!("{ctx}: tls.reality is not supported on QUIC inbounds");
        }
    }
    let _ = alpn_list(v, default_alpn, ctx)?;
    Ok(())
}

pub(crate) fn server_config(
    v: &Value,
    default_alpn: &str,
    ctx: &str,
) -> Result<quinn::ServerConfig> {
    validate_server_tls_fields(v, default_alpn, ctx)?;
    let acme_cfg = if let Some(t) = tls_obj(v, ctx)? {
        crate::acme::AcmeConfig::parse(t)?
    } else {
        None
    };
    let provider = quic_provider();
    let mut cfg = if let Some(acme_cfg) = acme_cfg {
        // QUIC runs over UDP so inbound TLS-ALPN-01 cannot run on the QUIC socket itself;
        // HTTP-01 and dedicated TCP `alternative_tls_port` still work via AcmeManager.
        // Note: `server_config` is sync; `manager_for` spawns the background obtain task
        // when called inside a Tokio runtime, and QUIC handshakes fail until the cert is ready.
        if acme_cfg.disable_http_challenge && acme_cfg.alternative_tls_port == 0 {
            tracing::warn!(
                "{ctx}: QUIC inbound has tls.acme with HTTP-01 disabled and no alternative_tls_port; TLS-ALPN-01 cannot run over UDP QUIC"
            );
        }
        let mgr = crate::acme::manager_for(acme_cfg)?;
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(mgr.resolver())
    } else {
        let (cert_pem, key_pem) = if let Some(t) = tls_obj(v, ctx)? {
            (
                crate::tls_util::pem_from_cfg(t, "certificate", "certificate_path")?,
                crate::tls_util::pem_from_cfg(t, "key", "key_path")?,
            )
        } else {
            (None, None)
        };
        let sni_opt = tls_str(v, "server_name", ctx)?.filter(|s| !s.is_empty());
        let (certs, key) = match (cert_pem, key_pem) {
            (Some(c), Some(k)) => (parse_pem_certs(&c)?, parse_pem_key(&k)?),
            _ => {
                // 无证书时自签（sing-box 需显式证书；此处为可用性兜底，客户端需 insecure）
                let sni = sni_opt.unwrap_or("localhost").to_string();
                let certified = rcgen::generate_simple_self_signed(vec![sni])
                    .map_err(|e| anyhow!("rcgen: {e}"))?;
                let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
                let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                    certified.key_pair.serialize_der().into(),
                );
                (vec![cert], key)
            }
        };
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)?
    };
    cfg.alpn_protocols = alpn_list(v, default_alpn, ctx)?;
    cfg.max_early_data_size = u32::MAX;
    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(cfg)
        .map_err(|e| anyhow!("quic server config: {e}"))?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    sc.transport_config(Arc::new(transport_config_for(v, true, None)?.0));
    Ok(sc)
}

// ---------- salamander / xplus obfs UDP socket 包装 ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ObfsKind {
    /// Hysteria2 salamander: [8B salt][payload XOR BLAKE2b-256(password || salt) 循环]
    Salamander(Vec<u8>),
    /// Hysteria v1 xplus: [16B salt][payload XOR SHA-256(key || salt) 循环]
    XPlus(Vec<u8>),
}

impl ObfsKind {
    pub(crate) fn salt_len(&self) -> usize {
        match self {
            ObfsKind::Salamander(_) => 8,
            ObfsKind::XPlus(_) => 16,
        }
    }

    pub(crate) fn xform(&self, salt: &[u8], data: &mut [u8]) {
        match self {
            ObfsKind::Salamander(password) => {
                let mut s = [0u8; 8];
                s.copy_from_slice(&salt[..8]);
                salamander_xform(password, &s, data);
            }
            ObfsKind::XPlus(key) => {
                let mut s = [0u8; 16];
                s.copy_from_slice(&salt[..16]);
                xplus_xform(key, &s, data);
            }
        }
    }
}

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

pub(crate) fn xplus_xform(key: &[u8], salt: &[u8; 16], data: &mut [u8]) {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(key);
    h.update(salt);
    let ks = h.finalize();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= ks[i % 32];
    }
}

// ---------- Hysteria2 端口跳跃（outbound-only）----------

const HY2_HOP_INTERVAL_DEFAULT: Duration = Duration::from_secs(30);
/// Upstream `sing-box v1.14.11` (`github.com/sagernet/sing-quic/hysteria.NewHopConn`)
/// minimum `hop_interval` / `hop_interval_max` floor (`"hop interval must be at least 5 seconds"`).
/// Values below 5s are rejected in both validation and runtime construction (no clamping, no superset).
const HY2_HOP_INTERVAL_MIN: Duration = Duration::from_secs(5);
/// Connected-peer fallback socket cap for hopping clients in EPERM
/// sandboxes so hopping connections keep enough sockets for in-flight
/// replies while bounding fds per connection.
const HY2_HOP_FALLBACK_MAX_PEERS: usize = 16;
/// Idle TTL bounds for EPERM connected-peer fallback sockets on hopping
/// clients: `clamp(2 * hop_interval, 10s, 60s)`.
const HY2_HOP_FALLBACK_IDLE_TTL_MIN: Duration = Duration::from_secs(10);
const HY2_HOP_FALLBACK_IDLE_TTL_MAX: Duration = Duration::from_secs(60);

fn hy2_hop_fallback_idle_ttl(hop_interval: Duration) -> Duration {
    hop_interval
        .saturating_mul(2)
        .clamp(HY2_HOP_FALLBACK_IDLE_TTL_MIN, HY2_HOP_FALLBACK_IDLE_TTL_MAX)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Hy2HopConfig {
    /// Sorted, merged inclusive port ranges (`1 <= start <= end <= 65535`).
    /// Always non-empty.
    ranges: Vec<(u16, u16)>,
    /// Total distinct ports across `ranges` (`>= 1`).
    total_ports: u32,
    /// Minimum hop interval (`>= 5s` when parsed from config, matching upstream `NewHopConn`).
    interval: Duration,
    /// Optional maximum hop interval (`>= interval`). When `Some(max)`,
    /// each hop delay is sampled uniformly from `[interval, max]`.
    interval_max: Option<Duration>,
}

impl Hy2HopConfig {
    fn from_ranges(
        mut raw: Vec<(u16, u16)>,
        interval: Duration,
        interval_max: Option<Duration>,
    ) -> Self {
        raw.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(raw.len());
        for (s, e) in raw {
            if let Some(last) = merged.last_mut() {
                if s <= last.1.saturating_add(1) {
                    if e > last.1 {
                        last.1 = e;
                    }
                    continue;
                }
            }
            merged.push((s, e));
        }
        let total_ports: u32 = merged
            .iter()
            .map(|&(s, e)| u32::from(e) - u32::from(s) + 1)
            .sum();
        Self {
            ranges: merged,
            total_ports,
            interval,
            interval_max,
        }
    }

    fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|&(s, e)| port >= s && port <= e)
    }

    /// Pick a port uniformly across all merged ranges. When `current` is
    /// `Some(c)` and there is more than one port in the set, picks
    /// uniformly among the remaining ports so every hop changes port.
    fn pick_port(&self, current: Option<u16>) -> u16 {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let exclude = current.filter(|&c| self.total_ports > 1 && self.contains(c));
        let count = if exclude.is_some() {
            self.total_ports - 1
        } else {
            self.total_ports
        };
        let mut idx = rng.gen_range(0..count);
        for &(s, e) in &self.ranges {
            let len = u32::from(e) - u32::from(s) + 1;
            if let Some(ex) = exclude {
                if ex >= s && ex <= e {
                    let before = u32::from(ex - s);
                    if idx < before {
                        return s + idx as u16;
                    }
                    let after = len - before - 1;
                    if idx - before < after {
                        return ex + 1 + (idx - before) as u16;
                    }
                    idx -= len - 1;
                    continue;
                }
            }
            if idx < len {
                return s + idx as u16;
            }
            idx -= len;
        }
        unreachable!("Hy2HopConfig ranges must be non-empty")
    }

    fn next_delay(&self) -> Duration {
        match self.interval_max {
            Some(max) if max > self.interval => {
                use rand::Rng;
                let span = max.as_nanos() - self.interval.as_nanos();
                if span <= u64::MAX as u128 {
                    let offset = rand::thread_rng().gen_range(0..=(span as u64));
                    self.interval + Duration::from_nanos(offset)
                } else {
                    let secs =
                        rand::thread_rng().gen_range(self.interval.as_secs()..=max.as_secs());
                    Duration::from_secs(secs)
                }
            }
            _ => self.interval,
        }
    }
}

fn parse_hy2_port_num(s: &str, entry: &str) -> Result<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("hysteria2 server_ports: invalid port '{entry}'");
    }
    let port: u16 = s
        .parse()
        .map_err(|_| anyhow!("hysteria2 server_ports: port out of range in '{entry}'"))?;
    if port == 0 {
        bail!("hysteria2 server_ports: port must be in 1..=65535, got '{entry}'");
    }
    Ok(port)
}

fn parse_hy2_port_entry(entry: &str) -> Result<(u16, u16)> {
    if entry.is_empty() {
        bail!("hysteria2 server_ports: empty port entry");
    }
    let has_colon = entry.contains(':');
    let has_dash = entry.contains('-');
    if has_colon && has_dash {
        bail!("hysteria2 server_ports: invalid port range '{entry}'");
    }
    if has_colon || has_dash {
        let sep = if has_colon { ':' } else { '-' };
        let mut parts = entry.split(sep);
        let a = parts.next().unwrap_or("");
        let b = parts.next().unwrap_or("");
        if parts.next().is_some() || a.is_empty() || b.is_empty() {
            bail!("hysteria2 server_ports: invalid port range '{entry}'");
        }
        let start = parse_hy2_port_num(a, entry)?;
        let end = parse_hy2_port_num(b, entry)?;
        if start > end {
            bail!("hysteria2 server_ports: reversed port range '{entry}' ({start} > {end})");
        }
        Ok((start, end))
    } else {
        let p = parse_hy2_port_num(entry, entry)?;
        Ok((p, p))
    }
}

/// Shared parser for hysteria2 outbound `server_ports`, `hop_interval`,
/// and `hop_interval_max`. Used by both `validate_hy2_fields` /
/// `validate_outbound_semantics` and `build_outbound` so validation and
/// runtime construction never drift.
fn parse_hy2_hop_config(v: &Value) -> Result<Option<Hy2HopConfig>> {
    let mut raw_ranges = Vec::new();
    match v.get("server_ports") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => {
            if !s.is_empty() {
                raw_ranges.push(parse_hy2_port_entry(s)?);
            }
        }
        Some(Value::Array(arr)) => {
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!(
                        "hysteria2 server_ports must be a string or array of strings, got {item}"
                    );
                };
                raw_ranges.push(parse_hy2_port_entry(s)?);
            }
        }
        Some(other) => {
            bail!("hysteria2 server_ports must be a string or array of strings, got {other}");
        }
    }

    let raw_interval = match core::s_strict(v, "hop_interval", "hysteria2")? {
        None | Some("") => None,
        Some(s) => {
            let d =
                core::parse_go_duration(s).map_err(|e| anyhow!("hysteria2 hop_interval: {e}"))?;
            if d < HY2_HOP_INTERVAL_MIN {
                bail!("hysteria2 hop_interval ({d:?}) must be at least 5s");
            }
            Some(d)
        }
    };
    let raw_interval_max = match core::s_strict(v, "hop_interval_max", "hysteria2")? {
        None | Some("") => None,
        Some(s) => {
            let d = core::parse_go_duration(s)
                .map_err(|e| anyhow!("hysteria2 hop_interval_max: {e}"))?;
            if d < HY2_HOP_INTERVAL_MIN {
                bail!("hysteria2 hop_interval_max ({d:?}) must be at least 5s");
            }
            Some(d)
        }
    };

    let eff_raw_interval = raw_interval.unwrap_or(HY2_HOP_INTERVAL_DEFAULT);
    if let Some(max) = raw_interval_max {
        if max < eff_raw_interval {
            bail!(
                "hysteria2 hop_interval_max ({max:?}) must be >= hop_interval ({eff_raw_interval:?})"
            );
        }
    }

    if raw_ranges.is_empty() {
        return Ok(None);
    }

    Ok(Some(Hy2HopConfig::from_ranges(
        raw_ranges,
        eff_raw_interval,
        raw_interval_max,
    )))
}

/// Shared hysteria2 outbound target address parser: when `server_ports`
/// (`hop`) is set, `server_port` may be omitted or 0 (and is ignored,
/// while wrong JSON types or >65535 still loud-fail). When `hop` is
/// absent, `server_port` in `1..=65535` is required.
fn parse_hy2_outbound_target(v: &Value, hop: Option<&Hy2HopConfig>) -> Result<Addr> {
    let host = core::s_strict(v, "server", "hysteria2")?
        .ok_or_else(|| anyhow!("hysteria2 missing server"))?;
    if !core::is_valid_bare_host(host) {
        bail!("hysteria2 server '{host}' is not a valid host");
    }
    let port_opt = core::u16_strict(v, "server_port", "hysteria2")?;
    let port = if let Some(h) = hop {
        // Placeholder port; Hy2Outbound::connection picks a fresh random
        // port from `h` for each QUIC connection.
        h.ranges[0].0
    } else {
        let p = port_opt.ok_or_else(|| anyhow!("hysteria2 missing server_port"))?;
        if p == 0 {
            bail!("hysteria2 server_port must be in 1..=65535, got 0");
        }
        p
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Ok(Addr::Socket(SocketAddr::new(ip, port)))
    } else {
        Ok(Addr::Domain(host.to_string(), port))
    }
}

fn same_ip(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (std::net::IpAddr::V6(v6), std::net::IpAddr::V4(v4))
        | (std::net::IpAddr::V4(v4), std::net::IpAddr::V6(v6)) => v6.to_ipv4_mapped() == Some(v4),
        _ => false,
    }
}

#[derive(Debug)]
struct HopState {
    current_port: u16,
    next_hop: std::time::Instant,
}

/// Outbound-only UDP socket wrapper implementing Hysteria2 port hopping.
///
/// Layered above `FallbackUdpSocket` and below `ObfsSocket`:
/// - `ObfsSocket` operates on payload bytes and sees a stable logical
///   peer address, while `HopSocket` rewrites the wire destination port
///   right before `FallbackUdpSocket` transmits and rewrites the source
///   port back to `initial_peer.port()` right after `FallbackUdpSocket`
///   receives.
/// - Rewriting incoming `meta[i].addr` back to `initial_peer.port()`
///   (matching upstream udphop's `ReadFrom` semantics) hides port hops
///   from quinn so it does not treat every hop as a peer path migration.
#[derive(Debug)]
struct HopSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    config: Hy2HopConfig,
    initial_peer: SocketAddr,
    state: std::sync::Mutex<HopState>,
}

impl HopSocket {
    fn new(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        config: Hy2HopConfig,
        initial_peer: SocketAddr,
    ) -> Self {
        let now = std::time::Instant::now();
        let next_hop = now + config.next_delay();
        Self {
            inner,
            config,
            initial_peer,
            state: std::sync::Mutex::new(HopState {
                current_port: initial_peer.port(),
                next_hop,
            }),
        }
    }
}

impl quinn::AsyncUdpSocket for HopSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let port = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = std::time::Instant::now();
            if now >= st.next_hop {
                let new_port = self.config.pick_port(Some(st.current_port));
                if new_port != st.current_port {
                    tracing::debug!(
                        "hy2 port hop: {} -> {} (peer {})",
                        st.current_port,
                        new_port,
                        self.initial_peer.ip()
                    );
                    st.current_port = new_port;
                }
                st.next_hop = now + self.config.next_delay();
            }
            st.current_port
        };
        let mut dest = transmit.destination;
        dest.set_port(port);
        let t = quinn::udp::Transmit {
            destination: dest,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&t)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => {
                for m in &mut meta[..n] {
                    if same_ip(m.addr.ip(), self.initial_peer.ip()) {
                        m.addr.set_port(self.initial_peer.port());
                    }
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
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[derive(Debug)]
struct ObfsSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    kind: ObfsKind,
}
impl quinn::AsyncUdpSocket for ObfsSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        use rand::RngCore;
        let salt_len = self.kind.salt_len();
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or(transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            let mut salt = [0u8; 16];
            let salt_slice = &mut salt[..salt_len];
            rand::thread_rng().fill_bytes(salt_slice);
            let mut buf = Vec::with_capacity(salt_len + chunk.len());
            buf.extend_from_slice(salt_slice);
            buf.extend_from_slice(chunk);
            self.kind.xform(salt_slice, &mut buf[salt_len..]);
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
        let salt_len = self.kind.salt_len();
        let extra = salt_len * self.inner.max_receive_segments().max(1);
        let mut storage: Vec<Vec<u8>> = bufs.iter().map(|b| vec![0u8; b.len() + extra]).collect();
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
                    if stride <= salt_len {
                        meta[i].len = 0;
                        meta[i].stride = 0;
                        continue;
                    }
                    let mut out_pos = 0usize;
                    let new_stride = stride - salt_len;
                    let mut off = 0usize;
                    while off < len {
                        let seg_end = (off + stride).min(len);
                        let seg = &storage[i][off..seg_end];
                        if seg.len() > salt_len {
                            let mut payload = seg[salt_len..].to_vec();
                            self.kind.xform(&seg[..salt_len], &mut payload);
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
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

pub(crate) fn bind_reuse_udp(
    addr: SocketAddr,
    peer: Option<SocketAddr>,
) -> io::Result<std::net::UdpSocket> {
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
            // UDP 队列：默认 rmem（常 208KiB）丢包环境下收包队列
            // 溢出是间歇 timeout 主因之一。放大到 2MiB（受
            // net.core.rmem_max 钳制，best-effort）；SO_RXQ_OVFL
            // 让溢出可计数排查。无 obfs 服务端走 quinn 标准
            // socket 不经此路径，其队列仍为系统默认（待 netem
            // 对照确认是否需切换）。
            let buf: libc::c_int = 2 << 20;
            for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    &buf as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            #[cfg(target_os = "linux")]
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                40, // SO_RXQ_OVFL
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

#[derive(Debug)]
struct PeerEntry {
    sock: Arc<tokio::net::UdpSocket>,
    last_tx: std::time::Instant,
    last_rx: Option<std::time::Instant>,
    seq: u64,
}

impl PeerEntry {
    fn last_activity(&self) -> std::time::Instant {
        match self.last_rx {
            Some(rx) if rx > self.last_tx => rx,
            _ => self.last_tx,
        }
    }
}

/// 当未连接 UDP sendmsg/sendto 返回 EPERM（例如受限 seccomp 仅放行 connect+send 的环境）时，
/// 透明回退为同本地端口复用的已连接 peer UDP socket，并统一在 poll_recv 中轮询收包。
///
/// 注意：必须直接持有 tokio::net::UdpSocket + quinn::udp::UdpSocketState 并调用
#[derive(Debug, Default)]
struct PeerTable {
    map: HashMap<SocketAddr, PeerEntry>,
    /// Most recently transmitted peer address, protected from premature
    /// TTL/LRU eviction so in-flight replies on the current hop survive.
    /// Stored inside the same mutex as `map` so eviction decisions never
    /// observe a stale active-peer snapshot and lock-ordering deadlocks
    /// between `peers` and `active_peer` are impossible.
    active_peer: Option<SocketAddr>,
}

/// `UdpSocketState::try_send`（而不是通过 `runtime.wrap_udp_socket` 包装），因为 quinn
/// 默认的 `TokioRuntime::UdpSocket::try_send` 调用 `UdpSocketState::send` 会静默吞掉除
/// `WouldBlock` 之外的所有错误（含 `EPERM`）并返回 `Ok(())`，导致回退永远不会被触发。
#[derive(Debug)]
struct FallbackUdpSocket {
    io: Arc<tokio::net::UdpSocket>,
    udp_state: quinn::udp::UdpSocketState,
    local_addr: SocketAddr,
    handle: tokio::runtime::Handle,
    /// Map of destination -> connected peer socket + tx/rx/seq metadata,
    /// together with the current `active_peer` under one atomic mutex.
    peers: std::sync::Mutex<PeerTable>,
    peer_seq: std::sync::atomic::AtomicU64,
    /// Optional cap on connected peer sockets (set for hopping clients
    /// in EPERM environments to bound fds across port hops; `None` =
    /// unlimited for multi-client servers and normal clients).
    max_peers: Option<usize>,
    /// Optional idle TTL for lazy eviction of stale peer sockets on
    /// hopping clients (`clamp(2 * hop_interval, 10s, 60s)`).
    idle_ttl: Option<Duration>,
    fallback_active: std::sync::atomic::AtomicBool,
    blocked_peer: std::sync::Mutex<Option<Arc<tokio::net::UdpSocket>>>,
    rx_waker: std::sync::Mutex<Option<std::task::Waker>>,
}

#[derive(Debug)]
struct FallbackUdpPoller {
    sock: Arc<FallbackUdpSocket>,
}

impl quinn::UdpPoller for FallbackUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        if let Some(peer) = self.sock.blocked_peer.lock().unwrap().clone() {
            return match peer.poll_send_ready(cx) {
                Poll::Ready(res) => {
                    *self.sock.blocked_peer.lock().unwrap() = None;
                    Poll::Ready(res)
                }
                Poll::Pending => Poll::Pending,
            };
        }
        self.sock.io.poll_send_ready(cx)
    }
}

impl FallbackUdpSocket {
    fn new(
        io: Arc<tokio::net::UdpSocket>,
        udp_state: quinn::udp::UdpSocketState,
        local_addr: SocketAddr,
        handle: tokio::runtime::Handle,
        max_peers: Option<usize>,
        idle_ttl: Option<Duration>,
        fallback_active: bool,
    ) -> Self {
        Self {
            io,
            udp_state,
            local_addr,
            handle,
            peers: std::sync::Mutex::new(PeerTable::default()),
            peer_seq: std::sync::atomic::AtomicU64::new(0),
            max_peers,
            idle_ttl,
            fallback_active: std::sync::atomic::AtomicBool::new(fallback_active),
            blocked_peer: std::sync::Mutex::new(None),
            rx_waker: std::sync::Mutex::new(None),
        }
    }

    /// Evict expired (idle TTL) and excess (LRU) peers while holding `peers`
    /// lock. Protects `active` from eviction unless `max_peers == Some(1)`
    /// leaves no other candidate.
    fn evict_peers_locked(
        map: &mut HashMap<SocketAddr, PeerEntry>,
        dest: SocketAddr,
        active: Option<SocketAddr>,
        max_peers: Option<usize>,
        idle_ttl: Option<Duration>,
        now: std::time::Instant,
    ) -> Vec<Arc<tokio::net::UdpSocket>> {
        let mut evicted = Vec::new();
        if let Some(ttl) = idle_ttl {
            let expired: Vec<SocketAddr> = map
                .iter()
                .filter(|(&addr, e)| {
                    addr != dest
                        && Some(addr) != active
                        && now.saturating_duration_since(e.last_activity()) >= ttl
                })
                .map(|(&addr, _)| addr)
                .collect();
            for addr in expired {
                if let Some(old) = map.remove(&addr) {
                    evicted.push(old.sock);
                }
            }
        }
        if let Some(max) = max_peers {
            while map.len() >= max && max > 0 && !map.contains_key(&dest) {
                let candidate = map
                    .iter()
                    .filter(|(&addr, _)| Some(addr) != active)
                    .min_by_key(|(_, e)| (e.last_activity(), e.seq))
                    .map(|(&addr, _)| addr)
                    .or_else(|| {
                        map.iter()
                            .min_by_key(|(_, e)| (e.last_activity(), e.seq))
                            .map(|(&addr, _)| addr)
                    });
                let Some(oldest) = candidate else {
                    break;
                };
                if let Some(old) = map.remove(&oldest) {
                    evicted.push(old.sock);
                }
            }
        }
        evicted
    }

    fn send_on_peer(
        &self,
        sock: &Arc<tokio::net::UdpSocket>,
        transmit: &quinn::udp::Transmit,
    ) -> io::Result<()> {
        let seg_size = transmit
            .segment_size
            .filter(|&s| s > 0)
            .unwrap_or(transmit.contents.len().max(1));
        for chunk in transmit.contents.chunks(seg_size) {
            // 直接对已连接 peer socket 做 send(2)，绕过 tokio readiness：
            // 实测 from_std 注册的 peer socket 首次 try_send 返回 WouldBlock 后
            // poll_send_ready 永不 Ready（writable readiness 不投递），导致 QUIC
            // driver 永久等待。fd 本身是非阻塞的，send 返回 WouldBlock 才是真满。
            #[cfg(unix)]
            let send_res = {
                use std::os::unix::io::AsRawFd;
                let rc = unsafe {
                    libc::send(
                        sock.as_raw_fd(),
                        chunk.as_ptr() as *const libc::c_void,
                        chunk.len(),
                        0,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            };
            #[cfg(not(unix))]
            let send_res = sock.try_send(chunk);
            match send_res {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    *self.blocked_peer.lock().unwrap() = Some(sock.clone());
                    return Err(e);
                }
                // 与 quinn-udp::UdpSocketState::send 一致：非 WouldBlock UDP 发送错误（如 MTU probe EMSGSIZE）不致命
                Err(_) => return Ok(()),
            }
        }
        Ok(())
    }
    fn get_or_create_peer(&self, dest: SocketAddr) -> io::Result<Arc<tokio::net::UdpSocket>> {
        {
            let mut st = self.peers.lock().unwrap();
            if let Some(entry) = st.map.get_mut(&dest) {
                let now = std::time::Instant::now();
                let seq = self.peer_seq.fetch_add(1, Ordering::Relaxed);
                entry.last_tx = now;
                entry.seq = seq;
                let sock = entry.sock.clone();
                st.active_peer = Some(dest);
                return Ok(sock);
            }
        }
        let std_sock = bind_reuse_udp(self.local_addr, Some(dest))?;
        let _guard = self.handle.enter();
        let sock = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
        let evicted;
        let entry = {
            let mut st = self.peers.lock().unwrap();
            let now = std::time::Instant::now();
            let seq = self.peer_seq.fetch_add(1, Ordering::Relaxed);
            // Read the live active_peer under the exact same lock that runs
            // eviction, protecting both the prior active_peer and `dest`,
            // then atomically advance active_peer to `dest`.
            let current_active = st.active_peer;
            evicted = Self::evict_peers_locked(
                &mut st.map,
                dest,
                current_active,
                self.max_peers,
                self.idle_ttl,
                now,
            );
            let e = st.map.entry(dest).or_insert_with(|| PeerEntry {
                sock: sock.clone(),
                last_tx: now,
                last_rx: None,
                seq,
            });
            e.last_tx = now;
            e.seq = seq;
            let ret = e.sock.clone();
            st.active_peer = Some(dest);
            ret
        };
        if !evicted.is_empty() {
            let mut blocked = self.blocked_peer.lock().unwrap();
            if let Some(b) = blocked.as_ref() {
                if evicted.iter().any(|s| Arc::ptr_eq(s, b)) {
                    *blocked = None;
                }
            }
        }
        if let Some(w) = self.rx_waker.lock().unwrap().take() {
            w.wake();
        }
        Ok(entry)
    }
    fn poll_inner_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                self.udp_state.recv((&*self.io).into(), bufs, meta)
            }) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}
impl quinn::AsyncUdpSocket for FallbackUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(FallbackUdpPoller { sock: self })
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let existing = {
            let mut st = self.peers.lock().unwrap();
            if let Some(e) = st.map.get_mut(&transmit.destination) {
                e.last_tx = std::time::Instant::now();
                e.seq = self.peer_seq.fetch_add(1, Ordering::Relaxed);
                let sock = e.sock.clone();
                st.active_peer = Some(transmit.destination);
                Some(sock)
            } else {
                None
            }
        };
        if let Some(peer_sock) = existing {
            return self.send_on_peer(&peer_sock, transmit);
        }
        if self.fallback_active.load(Ordering::Relaxed) {
            let peer_sock = self.get_or_create_peer(transmit.destination)?;
            return self.send_on_peer(&peer_sock, transmit);
        }
        let res = self.io.try_io(tokio::io::Interest::WRITABLE, || {
            self.udp_state.try_send((&*self.io).into(), transmit)
        });
        match res {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                self.fallback_active.store(true, Ordering::Relaxed);
                let peer_sock = self.get_or_create_peer(transmit.destination)?;
                self.send_on_peer(&peer_sock, transmit)
            }
            // 与 quinn-udp::UdpSocketState::send 语义一致：非 WouldBlock UDP 发送错误（如 EMSGSIZE）不致命
            Err(e) => {
                tracing::warn!("quic udp send error (swallowed): {e}");
                Ok(())
            }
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
        if let Poll::Ready(res) = self.poll_inner_recv(cx, bufs, meta) {
            return Poll::Ready(res);
        }
        let peers: Vec<(SocketAddr, Arc<tokio::net::UdpSocket>)> = {
            let st = self.peers.lock().unwrap();
            if st.map.is_empty() {
                return Poll::Pending;
            }
            st.map.iter().map(|(&a, e)| (a, e.sock.clone())).collect()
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
            let rx_now = std::time::Instant::now();
            let mut st = self.peers.lock().unwrap();
            for m in &meta[..filled] {
                if let Some(entry) = st.map.get_mut(&m.addr) {
                    entry.last_rx = Some(rx_now);
                }
            }
            Poll::Ready(Ok(filled))
        } else {
            Poll::Pending
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
    fn may_fragment(&self) -> bool {
        self.udp_state.may_fragment()
    }
    fn max_transmit_segments(&self) -> usize {
        if self.fallback_active.load(Ordering::Relaxed) {
            1
        } else {
            self.udp_state.max_gso_segments()
        }
    }
    fn max_receive_segments(&self) -> usize {
        self.udp_state.gro_segments()
    }
}

/// Shared Hysteria2 `obfs` object parser used by both config validation
/// (`validate::validate_obfs`) and runtime builders (`build_hy2_outbound`,
/// `parse_hy2_inbound_cfg`, `validate_outbound_semantics`).
///
/// Matches upstream sing-box `protocol/hysteria2`: when `type == "salamander"`,
/// a non-empty `password` is required (missing, null, and explicit empty `""`
/// are all rejected consistently rather than diverging between no-obfs and
/// empty-key obfs).
pub(crate) fn parse_hy2_obfs_object(obfs: &Value, octx: &str) -> Result<Option<Vec<u8>>> {
    let obj = obfs
        .as_object()
        .ok_or_else(|| anyhow!("{octx} must be a JSON object, got {obfs}"))?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "type" | "password") {
            return Err(anyhow!("{octx}: unknown field '{k}'"));
        }
    }
    let ty = core::s_strict(obfs, "type", octx)?;
    let pw = core::s_strict(obfs, "password", octx)?;
    match ty {
        None | Some("") => {
            if pw.is_some() {
                return Err(anyhow!(
                    "{octx}: obfs.type is required when obfs.password is set (supported: 'salamander')"
                ));
            }
            Ok(None)
        }
        Some("salamander") => match pw {
            None | Some("") => Err(anyhow!(
                "{octx}: missing obfs password (obfs.password must be non-empty when obfs.type is 'salamander')"
            )),
            Some(p) => Ok(Some(p.as_bytes().to_vec())),
        },
        Some(other) => Err(anyhow!("{octx}: unsupported obfs type '{other}'")),
    }
}

fn obfs_password(v: &Value, ctx: &str) -> Result<Option<Vec<u8>>> {
    let obfs = match v.get("obfs") {
        None | Some(Value::Null) => return Ok(None),
        Some(o) => o,
    };
    let octx = format!("{ctx} obfs");
    parse_hy2_obfs_object(obfs, &octx)
}

/// Probe whether unconnected UDP `sendto` is permitted in this
/// environment (some seccomp sandboxes only allow connect+send and
/// return EPERM for sendto). Sends one byte to the loopback discard
/// port from a throwaway socket; only PermissionDenied counts as
/// restricted, any other outcome keeps the standard socket path.
fn udp_sendto_permitted(ipv6: bool) -> bool {
    let (bind, dest) = if ipv6 {
        ("[::1]:0", "[::1]:9")
    } else {
        ("127.0.0.1:0", "127.0.0.1:9")
    };
    let Ok(sock) = std::net::UdpSocket::bind(bind) else {
        return true;
    };
    match sock.send_to(&[0u8], dest) {
        Ok(_) => true,
        Err(e) => e.kind() != io::ErrorKind::PermissionDenied,
    }
}

fn make_base_udp_socket(
    bind: SocketAddr,
    max_peers: Option<usize>,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>> {
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let std_sock = bind_reuse_udp(bind, None)?;
    if udp_sendto_permitted(bind.is_ipv6()) {
        return Ok(runtime.wrap_udp_socket(std_sock)?);
    }
    let local_addr = std_sock.local_addr()?;
    let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into())?;
    let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
    Ok(Arc::new(FallbackUdpSocket::new(
        io,
        udp_state,
        local_addr,
        tokio::runtime::Handle::current(),
        max_peers,
        None,
        true,
    )))
}

fn make_endpoint_from_socket_with_config(
    base: Arc<dyn quinn::AsyncUdpSocket>,
    server_cfg: Option<quinn::ServerConfig>,
    obfs: Option<ObfsKind>,
    endpoint_cfg: quinn::EndpointConfig,
) -> Result<quinn::Endpoint> {
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match obfs {
        None => base,
        Some(kind) => Arc::new(ObfsSocket { inner: base, kind }),
    };
    Ok(quinn::Endpoint::new_with_abstract_socket(
        endpoint_cfg,
        server_cfg,
        socket,
        runtime,
    )?)
}

fn make_endpoint_from_socket(
    base: Arc<dyn quinn::AsyncUdpSocket>,
    server_cfg: Option<quinn::ServerConfig>,
    obfs: Option<ObfsKind>,
) -> Result<quinn::Endpoint> {
    make_endpoint_from_socket_with_config(base, server_cfg, obfs, quinn::EndpointConfig::default())
}

pub(crate) fn make_endpoint(
    bind: SocketAddr,
    server_cfg: Option<quinn::ServerConfig>,
    obfs: Option<ObfsKind>,
) -> Result<quinn::Endpoint> {
    make_endpoint_with_hop_and_config(
        bind,
        server_cfg,
        obfs,
        None,
        quinn::EndpointConfig::default(),
    )
}

fn make_endpoint_with_hop_and_config(
    bind: SocketAddr,
    server_cfg: Option<quinn::ServerConfig>,
    obfs: Option<ObfsKind>,
    hop: Option<(Hy2HopConfig, SocketAddr)>,
    endpoint_cfg: quinn::EndpointConfig,
) -> Result<quinn::Endpoint> {
    // 无 obfs 的服务端走 quinn 标准 socket：自定义 FallbackUdpSocket 与
    // quic-go 客户端握手不兼容（ServerHello 后无 Handshake flight）。
    // 例外：受限环境（seccomp 仅放行 connect+send，未连接 sendto 返回
    // EPERM）下标准 socket 的回复会被 quinn 静默吞掉、握手永远完不成；
    // 探测到 EPERM 时改走 FallbackUdpSocket 的已连接 peer socket 回退。
    if obfs.is_none() && hop.is_none() {
        if let Some(cfg) = server_cfg {
            if !udp_sendto_permitted(bind.is_ipv6()) {
                tracing::warn!(
                    "quic server: unconnected UDP sendto denied (EPERM); using connected-peer fallback socket"
                );
            } else {
                return Ok(quinn::Endpoint::server(cfg, bind)?);
            }
            // fall through to FallbackUdpSocket with server_cfg
            let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
            let std_sock = bind_reuse_udp(bind, None)?;
            let local_addr = std_sock.local_addr()?;
            let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into())?;
            let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
            let socket: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(FallbackUdpSocket::new(
                io,
                udp_state,
                local_addr,
                tokio::runtime::Handle::current(),
                None,
                None,
                true,
            ));
            return Ok(quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(cfg),
                socket,
                runtime,
            )?);
        }
    }
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow!("no quinn runtime"))?;
    let std_sock = bind_reuse_udp(bind, None)?;
    // Normal hosts bypass FallbackUdpSocket completely (zero peer-map, zero
    // extra fds); only EPERM-restricted sandboxes wrap in FallbackUdpSocket.
    let base: Arc<dyn quinn::AsyncUdpSocket> = if udp_sendto_permitted(bind.is_ipv6()) {
        runtime.wrap_udp_socket(std_sock)?
    } else {
        let local_addr = std_sock.local_addr()?;
        let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into())?;
        let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
        let max_peers = hop.as_ref().map(|_| HY2_HOP_FALLBACK_MAX_PEERS);
        let idle_ttl = hop
            .as_ref()
            .map(|(cfg, _)| hy2_hop_fallback_idle_ttl(cfg.interval));
        Arc::new(FallbackUdpSocket::new(
            io,
            udp_state,
            local_addr,
            tokio::runtime::Handle::current(),
            max_peers,
            idle_ttl,
            true,
        ))
    };
    let hopped: Arc<dyn quinn::AsyncUdpSocket> = match hop {
        None => base,
        Some((cfg, initial_peer)) => Arc::new(HopSocket::new(base, cfg, initial_peer)),
    };
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match obfs {
        None => hopped,
        Some(kind) => Arc::new(ObfsSocket {
            inner: hopped,
            kind,
        }),
    };
    Ok(quinn::Endpoint::new_with_abstract_socket(
        endpoint_cfg,
        server_cfg,
        socket,
        runtime,
    )?)
}

// ---------- QUIC stream 包装为 BoxStream ----------

struct QuicStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    /// Per-connection state kept alive for this stream's lifetime
    /// (H3 critical streams / UDP routes of its connection).
    _keep: Option<Arc<dyn Send + Sync>>,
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
pub(crate) fn box_quic_state<T: Send + Sync + 'static>(
    state: Arc<T>,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> BoxStream {
    Box::pin(QuicStream {
        send,
        recv,
        _keep: Some(state),
    })
}

/// Hysteria2 TCP stream: the server's response head (status, message,
/// padding) is parsed lazily on first read, never during dial. Some
/// servers only send the head together with the first data back, so
/// blocking dial on it deadlocks against clients that speak first
/// (e.g. TLS ClientHello).
struct Hy2TcpStream {
    _state: Arc<Hy2ConnState>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _activity: Hy2ActivityGuard,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    head: Vec<u8>,
    head_done: bool,
    leftover: Vec<u8>,
    leftover_pos: usize,
}

/// Try to parse a hy2 TCP response head from `buf`.
/// Returns Ok(Some(used)) on success status, Err on refusal/invalid,
/// Ok(None) if more bytes are needed.
fn parse_hy2_tcp_response(buf: &[u8]) -> io::Result<Option<usize>> {
    if buf.is_empty() {
        return Ok(None);
    }
    let status = buf[0];
    let Some((msg_len, n1)) = get_varint(&buf[1..]) else {
        return Ok(None);
    };
    let msg_start = 1 + n1;
    let Some(msg_end) = usize::try_from(msg_len)
        .ok()
        .and_then(|l| msg_start.checked_add(l))
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hy2 tcp response msg_len overflow",
        ));
    };
    if buf.len() < msg_end {
        return Ok(None);
    }
    let Some((pad_len, n2)) = get_varint(&buf[msg_end..]) else {
        return Ok(None);
    };
    let Some(used) = usize::try_from(pad_len)
        .ok()
        .and_then(|l| msg_end.checked_add(n2).and_then(|x| x.checked_add(l)))
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hy2 tcp response pad_len overflow",
        ));
    };
    if buf.len() < used {
        return Ok(None);
    }
    if status != 0 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!(
                "hy2 tcp rejected: {}",
                String::from_utf8_lossy(&buf[msg_start..msg_end])
            ),
        ));
    }
    Ok(Some(used))
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.head_done {
                if self.leftover_pos < self.leftover.len() {
                    let rest = &self.leftover[self.leftover_pos..];
                    let take = rest.len().min(buf.remaining());
                    buf.put_slice(&rest[..take]);
                    self.leftover_pos += take;
                    return Poll::Ready(Ok(()));
                }
                return tokio::io::AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf);
            }
            match parse_hy2_tcp_response(&self.head) {
                Ok(Some(used)) => {
                    self.leftover = self.head[used..].to_vec();
                    self.leftover_pos = 0;
                    self.head.clear();
                    self.head_done = true;
                }
                Ok(None) => {
                    if self.head.len() > 1 << 20 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "oversized hy2 tcp response",
                        )));
                    }
                    let mut chunk = [0u8; 2048];
                    let mut read = ReadBuf::new(&mut chunk);
                    match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.recv), cx, &mut read) {
                        Poll::Ready(Ok(())) => {
                            let got = read.filled();
                            if got.is_empty() {
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            self.head.extend_from_slice(got);
                        }
                        other => return other,
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}
impl AsyncWrite for Hy2TcpStream {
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

// ---------- 服务端拨号抽象（测试可注入本地 echo） ----------

pub(crate) type TcpDialer = Arc<
    dyn Fn(Addr) -> Pin<Box<dyn std::future::Future<Output = Result<BoxStream>> + Send>>
        + Send
        + Sync,
>;
pub(crate) type UdpDialer = Arc<
    dyn Fn(Addr) -> Pin<Box<dyn std::future::Future<Output = Result<Box<dyn UdpSession>>> + Send>>
        + Send
        + Sync,
>;

pub(crate) fn router_dialers(
    router: Arc<crate::route::Router>,
    tag: String,
) -> (TcpDialer, UdpDialer) {
    let r1 = router.clone();
    let t1 = tag.clone();
    let tcp: TcpDialer = Arc::new(move |dest| {
        let r = r1.clone();
        let t = t1.clone();
        Box::pin(async move {
            // Established quota taken before dialling; the permit
            // rides inside the returned stream and relay_bidi uses
            // the unmetered relay entry point (counted once).
            let permit =
                crate::relay::try_acquire_established().ok_or_else(crate::relay::quota_error)?;
            let (ob, final_dest, dial_ctx) = r.route_with_ctx(&t, &dest, "tcp").await?;
            let upstream = ob.dial_tcp_ctx(&final_dest, &dial_ctx).await?;
            Ok(Box::pin(crate::relay::wrap_with_permit(upstream, permit)) as BoxStream)
        })
    });
    let udp: UdpDialer = Arc::new(move |dest| {
        let r = router.clone();
        let t = tag.clone();
        Box::pin(async move {
            let (ob, final_dest, dial_ctx) = r.route_with_ctx(&t, &dest, "udp").await?;
            crate::core::dial_udp_routed(&ob, &dest, &final_dest, &dial_ctx).await
        })
    });
    (tcp, udp)
}

pub(crate) async fn relay_bidi<AW: AsyncWrite + Unpin>(
    mut a_send: AW,
    mut a_recv: quinn::RecvStream,
    upstream: BoxStream,
) {
    let (mut up_r, mut up_w) = tokio::io::split(upstream);
    // Unified relay: half-close propagation + idle/half-close
    // reaping. Established quota was taken before dialling and the
    // permit rides inside `upstream`, so we use `relay_split_counted`
    // (registers + counts traffic without taking a second permit).
    // Previously paired io::copy tasks waited forever on a silent
    // half-closed peer, pinning the QUIC stream (and its flow-control
    // buffers) indefinitely.
    crate::relay::release_pending();
    let _ = crate::relay::relay_split_counted(&mut a_recv, &mut a_send, &mut up_r, &mut up_w).await;
    // relay_split propagates shutdown(Write) on EOF; the explicit
    // finish() the concrete SendStream version did is subsumed.
}

// ---------- Hysteria2 ----------

const HY2_TCP_REQUEST: u64 = 0x401;

struct Hy2Outbound {
    tag: String,
    server: Option<Addr>,
    hop: Option<Hy2HopConfig>,
    realm: Option<crate::hy2_realm::Hy2RealmConfig>,
    password: String,
    sni: String,
    client_cfg: quinn::ClientConfig,
    chrome_parrot: bool,
    obfs: Option<ObfsKind>,
    up_mbps: u64,
    down_mbps: u64,
    /// Per-connection CC state (shared with the transport config):
    /// reset to up_mbps on every new connection attempt, then set
    /// from the server's Hysteria-CC-RX reply after auth
    /// (0 = BBR). Resetting matters: a previous connection's lower
    /// cap or "auto" must not leak into the next connection.
    cc: Option<Arc<Hy2CcState>>,
    conn: Arc<Mutex<Option<Arc<Hy2ConnState>>>>,
    /// Serialises connection establishment only; the cache lock
    /// itself is never held across handshake/auth, so cache reads
    /// and eviction are not blocked for seconds by a slow handshake.
    connecting: Mutex<()>,
    next_session: AtomicU32,
}

/// Everything owned by one hy2 QUIC connection. Kept alive by
/// every stream/session using it; a reconnect builds a fresh
/// state and never touches this one's critical streams or UDP
/// routes.
/// Max concurrent TCP streams on one hy2 QUIC connection. Peers
/// (including this kernel's server) advertise 512 bidi streams and
/// the auth stream occupies one, leaving 511 for TCP. Beyond that,
/// `open_bi` queues for stream credit until the 10s open timeout:
/// a slow, opaque failure. A semaphore makes the (512th) dial
/// fast-fail with an explicit error instead. If a peer advertises
/// fewer streams, the open timeout path still applies.
const HY2_MAX_TCP_STREAMS_PER_CONN: usize = 511;
/// Idle client connection close: with keep-alive on, a cached hy2
/// connection (endpoint, socket, buffers, route table) otherwise
/// lives forever and pins peak RSS. After this long with no active
/// TCP stream or UDP session the connection is closed and evicted;
/// the next dial reconnects. Env override is internal tuning only
/// (sing-box has no such config field), like the hy2 windows.
const HY2_CLIENT_IDLE_CLOSE: Duration = Duration::from_secs(60);
fn hy2_client_idle_close() -> Duration {
    std::env::var("SINGBOX_HY2_CLIENT_IDLE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map(Duration::from_secs)
        .unwrap_or(HY2_CLIENT_IDLE_CLOSE)
}
fn try_acquire_hy2_stream(
    sem: &Arc<tokio::sync::Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit> {
    sem.clone().try_acquire_owned().map_err(|_| {
        anyhow!(
            "hy2 stream limit reached: {HY2_MAX_TCP_STREAMS_PER_CONN} concurrent TCP streams on one QUIC connection; refusing fast instead of waiting for stream credit"
        )
    })
}

struct Hy2ConnState {
    conn: quinn::Connection,
    stream_sem: Arc<tokio::sync::Semaphore>,
    gate: Hy2IdleGate,
    last_activity: std::sync::Mutex<std::time::Instant>,
    // H3 control/QPACK uni streams + auth stream must stay open
    // for the connection's lifetime: closing the control stream
    // is H3_CLOSED_CRITICAL_STREAM and strict servers drop the
    // whole connection.
    _h3_streams: Vec<quinn::SendStream>,
    udp_routes: UdpRoutes<u32>,
}
impl CachedConnState for Hy2ConnState {
    fn conn(&self) -> &quinn::Connection {
        &self.conn
    }
}
impl Hy2ConnState {
    fn touch(&self) {
        *self.last_activity.lock().unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
    }
    fn idle_for(&self) -> Duration {
        self.last_activity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }
    fn should_idle_close(&self, limit: Duration) -> bool {
        idle_close_due(self.gate.active(), self.idle_for(), limit)
    }
}

fn idle_close_due(active: usize, idle_for: Duration, limit: Duration) -> bool {
    active == 0 && idle_for >= limit
}

/// Atomic claim/close coordination between new dials and the idle
/// reaper (HY2-02).
///
/// The race: a dial fetched the cached connection but had not yet
/// registered activity when the reaper saw `active == 0` past the
/// idle limit and closed the connection under it, failing that dial.
/// `touch()` alone cannot fix it — the reaper may already have
/// passed its check.
///
/// Protocol (all SeqCst, so claim and close linearise):
/// - Dial claims *before* opening any stream: increment `active`,
///   then check `closing`. If closing, undo and report failure so
///   the caller evicts and redials on a fresh connection.
/// - Reaper first CASes `closing` false->true, then rechecks
///   `active`. If a claim landed first, `active > 0`: abort, clear
///   `closing`, stay alive. If `active == 0`, no claim can succeed
///   afterwards (it would observe `closing`), so closing is safe.
///
/// Either the claim precedes the reaper's recheck (reaper aborts)
/// or the reaper's CAS precedes the claim's `closing` check (claim
/// fails cleanly and the dial retries) — never a close under a
/// claimed dial.
#[derive(Default)]
struct Hy2IdleGate {
    active: std::sync::atomic::AtomicUsize,
    closing: std::sync::atomic::AtomicBool,
}

impl Hy2IdleGate {
    fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Register a new stream/session. False means the reaper has
    /// begun idle-closing this connection; the caller must not use
    /// it and should redial fresh.
    fn try_claim(&self) -> bool {
        self.active.fetch_add(1, Ordering::SeqCst);
        if self.closing.load(Ordering::SeqCst) {
            self.release();
            return false;
        }
        true
    }

    fn release(&self) {
        let _ = self
            .active
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_sub(1))
            });
    }

    /// Reaper side: begin idle close iff still unclaimed. On true,
    /// no future claim can succeed, so the caller may close the
    /// connection. On false, a claim won the race and `closing` has
    /// been cleared again.
    fn try_begin_close(&self) -> bool {
        if self
            .closing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return false;
        }
        if self.active.load(Ordering::SeqCst) == 0 {
            true
        } else {
            self.closing.store(false, Ordering::SeqCst);
            false
        }
    }
}

/// RAII active-stream/session claim for the idle-close reaper.
/// Created at dial time (inside `connection()`), before any stream
/// is opened, and held for the stream/session lifetime.
struct Hy2ActivityGuard(Arc<Hy2ConnState>);
impl Hy2ActivityGuard {
    /// Claim `state` for a new dial; `None` when the idle reaper is
    /// already closing it (caller evicts and redials fresh).
    fn try_new(state: Arc<Hy2ConnState>) -> Option<Self> {
        if state.gate.try_claim() {
            state.touch();
            Some(Self(state))
        } else {
            None
        }
    }
}
impl Drop for Hy2ActivityGuard {
    fn drop(&mut self) {
        self.0.gate.release();
        self.0.touch();
    }
}

fn format_hy2_idle_reaper_msg(
    tag: &str,
    peer: SocketAddr,
    idle_secs: u64,
    timing: QuicDiagTiming,
) -> String {
    let tag = diag_tag(tag);
    let nit = fmt_opt_ms(timing.negotiated_idle_timeout_ms);
    let lrx = fmt_opt_ms(timing.last_rx_ms);
    let tl = timing.timer_lateness_ms;
    format!(
        "hy2 client idle reaper closing cached conn: tag={tag} peer={peer} idle_secs={idle_secs} negotiated_idle_timeout_ms={nit} last_rx_ms={lrx} timer_lateness_ms={tl}"
    )
}

/// Close + evict a cached client connection once it has been idle
/// (no TCP stream / UDP session) past the limit, then return freed
/// heap pages to the OS. Weak reference: never keeps the state
/// alive by itself.
fn spawn_hy2_idle_reaper(
    tag: Arc<str>,
    cache: Arc<Mutex<Option<Arc<Hy2ConnState>>>>,
    state: &Arc<Hy2ConnState>,
    idle_limit: Duration,
) {
    let weak = Arc::downgrade(state);
    let tick = (idle_limit / 4).clamp(Duration::from_millis(100), Duration::from_secs(10));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tick).await;
            let Some(state) = weak.upgrade() else { return };
            if state.conn.close_reason().is_some() {
                return;
            }
            // try_begin_close rechecks the claim count under the
            // gate protocol: a dial that claimed after the idle
            // check aborts the close; a dial claiming after this
            // point observes `closing` and redials fresh instead of
            // being closed under (HY2-02).
            if state.should_idle_close(idle_limit) && state.gate.try_begin_close() {
                tracing::debug!(
                    "{}",
                    format_hy2_idle_reaper_msg(
                        &tag,
                        state.conn.remote_address(),
                        state.idle_for().as_secs(),
                        QuicDiagTiming::from_conn(&state.conn),
                    )
                );
                state.conn.close(0u32.into(), b"idle timeout");
                evict_cached_conn(&cache, &state.conn).await;
                drop(state);
                trim_allocator();
                return;
            }
        }
    });
}

impl Hy2Outbound {
    /// Fetch (or establish) the cached connection *and claim it* for
    /// the new dial in the same step. The returned guard must be
    /// held for the stream/session lifetime; claiming here, before
    /// any stream is opened, is what closes the idle-reaper race
    /// (HY2-02). A cached connection the reaper has begun closing
    /// fails the claim, is evicted, and a fresh one is established
    /// instead of failing the dial.
    async fn connection(&self) -> Result<(Arc<Hy2ConnState>, Hy2ActivityGuard)> {
        // Fast path: cache lock held only for the check/clone.
        let cached = self.conn.lock().await.clone();
        if let Some(c) = cached {
            if c.conn.close_reason().is_none() {
                if let Some(guard) = Hy2ActivityGuard::try_new(c.clone()) {
                    return Ok((c, guard));
                }
                // Reaper is idle-closing it: evict and fall through
                // to establish a fresh connection.
                evict_cached_conn(&self.conn, &c.conn).await;
            }
        }
        // Slow path: one establisher at a time (connecting mutex),
        // but the cache lock is dropped across handshake/auth so
        // eviction and cache reads never block behind it. Waiters
        // re-check the cache after acquiring `connecting`.
        let _connecting = self.connecting.lock().await;
        let cached = self.conn.lock().await.clone();
        if let Some(c) = cached {
            if c.conn.close_reason().is_none() {
                if let Some(guard) = Hy2ActivityGuard::try_new(c.clone()) {
                    return Ok((c, guard));
                }
                evict_cached_conn(&self.conn, &c.conn).await;
            }
        }
        if let Some(cc) = &self.cc {
            cc.set(self.up_mbps.saturating_mul(1_000_000));
            cc.reset_estimator();
        }
        let ep_cfg = if self.chrome_parrot {
            crate::chrome_parrot::endpoint_config()
        } else {
            quinn::EndpointConfig::default()
        };
        let (endpoint, addr) = if let Some(realm_cfg) = &self.realm {
            let bind = crate::hy2_realm::choose_outbound_realm_bind(realm_cfg).await;
            let base_sock = match make_base_udp_socket(bind, None) {
                Ok(s) => s,
                Err(_)
                    if bind.is_ipv6()
                        && realm_cfg.ip_version == crate::hy2_realm::IpVersion::Any =>
                {
                    make_base_udp_socket("0.0.0.0:0".parse().unwrap(), None)?
                }
                Err(e) => return Err(e),
            };
            let punched_peer = crate::hy2_realm::dial_outbound_realm(realm_cfg, &base_sock).await?;
            let endpoint =
                make_endpoint_from_socket_with_config(base_sock, None, self.obfs.clone(), ep_cfg)?;
            (endpoint, punched_peer)
        } else {
            let server = self
                .server
                .as_ref()
                .ok_or_else(|| anyhow!("hy2 outbound missing server"))?;
            let resolved = server.resolve().await?;
            let bind: SocketAddr = if resolved.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let (addr, hop_arg) = match &self.hop {
                Some(cfg) => {
                    let initial_port = cfg.pick_port(None);
                    let initial_peer = SocketAddr::new(resolved.ip(), initial_port);
                    (initial_peer, Some((cfg.clone(), initial_peer)))
                }
                None => (resolved, None),
            };
            let endpoint =
                make_endpoint_with_hop_and_config(bind, None, self.obfs.clone(), hop_arg, ep_cfg)?;
            (endpoint, addr)
        };
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            endpoint
                .connect_with(self.client_cfg.clone(), addr, &self.sni)
                .map_err(|e| anyhow!("hy2 connect: {e}"))?,
        )
        .await
        .map_err(|_| anyhow!("hy2 handshake timeout"))?
        .map_err(|e| anyhow!("hy2 handshake: {e}"))?;
        // HTTP/3 control stream + SETTINGS, plus QPACK encoder/decoder
        // streams. All three are critical streams: keep them open (stored
        // in self.h3_streams) instead of dropping them after writing.
        let mut h3_streams = Vec::new();
        if let Some(mut uni) = open_uni_best_effort(&conn).await {
            let mut settings = Vec::new();
            put_varint(&mut settings, 0x01); // QPACK_MAX_TABLE_CAPACITY
            put_varint(&mut settings, 0);
            put_varint(&mut settings, 0x07); // QPACK_BLOCKED_STREAMS
            put_varint(&mut settings, 0);
            put_varint(&mut settings, 0x33); // H3_DATAGRAM
            put_varint(&mut settings, 1);
            let mut buf = Vec::new();
            put_varint(&mut buf, 0x00); // control stream type
            buf.extend_from_slice(&h3_frame(0x04, &settings));
            let _ = write_all_timed(&mut uni, &buf, "uni").await;
            h3_streams.push(uni);
        }
        for ty in [0x02u64, 0x03] {
            // QPACK encoder (0x02) / decoder (0x03) stream type
            if let Some(mut uni) = open_uni_best_effort(&conn).await {
                let mut buf = Vec::new();
                put_varint(&mut buf, ty);
                let _ = write_all_timed(&mut uni, &buf, "uni").await;
                h3_streams.push(uni);
            }
        }
        // Auth: POST https://hysteria/auth (fresh unshared conn:
        // closing it on failure kills nothing else)
        let (mut send, mut recv) = match open_bi_timed(&conn).await {
            Ok(pair) => pair,
            Err(f) => return Err(fresh_open_fail(&conn, f)),
        };
        let mut headers = vec![
            (":method".into(), "POST".into()),
            (":scheme".into(), "https".into()),
            (":authority".into(), "hysteria".into()),
            (":path".into(), "/auth".into()),
            ("hysteria-auth".into(), self.password.clone()),
        ];
        // Official clients always send Hysteria-CC-RX (0 = leave it to the
        // congestion controller) and a random Hysteria-Padding header.
        headers.push((
            "hysteria-cc-rx".into(),
            (self.down_mbps.saturating_mul(125_000)).to_string(),
        ));
        headers.push(("hysteria-padding".into(), "x".repeat(64)));
        if let Err(e) = write_all_timed(
            &mut send,
            &h3_frame(0x01, &qpack_encode(&headers)),
            "hy2 auth",
        )
        .await
        {
            conn.close(0u32.into(), b"hy2 auth write failed");
            return Err(e);
        }
        // Finish the request stream like official clients do; some H3
        // servers only dispatch the request once it is half-closed.
        let _ = send.finish();
        let resp =
            match tokio::time::timeout(Duration::from_secs(10), h3_read_headers(&mut recv)).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    let reason = conn.close_reason();
                    conn.close(0u32.into(), b"hy2 auth read failed");
                    bail!("hy2 auth read: {e} (close: {reason:?})");
                }
                Err(_) => {
                    conn.close(0u32.into(), b"hy2 auth timeout");
                    bail!("hy2 auth timeout");
                }
            };
        let status = header_get(&resp, ":status").unwrap_or("");
        tracing::debug!("hy2 auth status={status} headers={resp:?}");
        if status != "233" {
            conn.close(0u32.into(), b"hy2 auth rejected");
            bail!("hy2 auth rejected: status {status}");
        }
        // Server Hysteria-CC-RX: "auto" forces BBR, numeric caps the
        // send rate at the server receive bandwidth, 0/absent is
        // unlimited. See hy2_client_negotiate.
        if let Some(cc) = &self.cc {
            cc.set(hy2_client_negotiate(
                self.up_mbps,
                header_get(&resp, "hysteria-cc-rx"),
            ));
        }
        spawn_hy2_cc_stats_sampler(
            "client",
            Arc::from(self.tag.as_str()),
            &conn,
            self.cc.clone(),
        );
        // Keep the auth stream halves alive with the H3 streams,
        // inside this connection's own state.
        h3_streams.push(send);
        let _ = recv;
        // UDP datagram dispatcher for THIS connection only: routes
        // by session id to each session's own receiver.
        let udp_routes: UdpRoutes<u32> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        {
            let conn2 = conn.clone();
            let routes = udp_routes.clone();
            tokio::spawn(async move {
                while let Ok(dgram) = conn2.read_datagram().await {
                    if let Some((sid, addr, payload)) = hy2_udp_decode(&dgram) {
                        udp_route_dispatch(&routes, &sid, addr, payload);
                    }
                }
                routes.lock().unwrap_or_else(|e| e.into_inner()).clear();
            });
        }
        let state = Arc::new(Hy2ConnState {
            conn,
            stream_sem: Arc::new(tokio::sync::Semaphore::new(HY2_MAX_TCP_STREAMS_PER_CONN)),
            gate: Hy2IdleGate::default(),
            last_activity: std::sync::Mutex::new(std::time::Instant::now()),
            _h3_streams: h3_streams,
            udp_routes,
        });
        // Claim before publishing/spawning the reaper: a fresh
        // connection cannot be closing, so this cannot fail.
        let guard = Hy2ActivityGuard::try_new(state.clone())
            .expect("fresh hy2 connection cannot be idle-closing");
        *self.conn.lock().await = Some(state.clone());
        spawn_hy2_idle_reaper(
            Arc::from(self.tag.as_str()),
            self.conn.clone(),
            &state,
            hy2_client_idle_close(),
        );
        Ok((state, guard))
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
        if sa.port() == 0 {
            return Err(anyhow!("bad host:port {s} (port 0)"));
        }
        return Ok(Addr::Socket(sa));
    }
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("bad host:port {s}"))?;
    let port: u16 = port.parse().map_err(|_| anyhow!("bad host:port {s}"))?;
    if port == 0 {
        return Err(anyhow!("bad host:port {s} (port 0)"));
    }
    if let Some(rest) = host.strip_prefix('[') {
        // Bracketed form must hold a valid IPv6 address (the
        // SocketAddr parse above already accepted valid ones, so
        // anything reaching here bracketed is malformed).
        let inner = rest
            .strip_suffix(']')
            .ok_or_else(|| anyhow!("bad host:port {s}"))?;
        let ip: std::net::Ipv6Addr = inner.parse().map_err(|_| anyhow!("bad host:port {s}"))?;
        return Ok(Addr::Socket(SocketAddr::new(
            std::net::IpAddr::V6(ip),
            port,
        )));
    }
    // Unbracketed IPv6 leaves a bare-IPv6 host part after the
    // port split; wire form requires `[v6]:port`.
    if !core::is_valid_bare_host(host) || host.contains(':') {
        return Err(anyhow!("bad host:port {s} (invalid host)"));
    }
    Ok(Addr::Domain(host.to_string(), port))
}
fn hy2_udp_decode(buf: &[u8]) -> Option<(u32, Addr, Vec<u8>)> {
    if buf.len() < 8 {
        return None;
    }
    let session = u32::from_be_bytes(buf[0..4].try_into().ok()?);
    // packet_id buf[4..6], frag buf[6], frag_count buf[7]（分片重组未实现，单片为主）
    let (alen, n) = get_varint(&buf[8..])?;
    let start = 8 + n;
    let end = start.checked_add(usize::try_from(alen).ok()?)?;
    if end > buf.len() {
        return None;
    }
    let addr = parse_host_port(&String::from_utf8_lossy(&buf[start..end])).ok()?;
    Some((session, addr, buf[end..].to_vec()))
}

struct Hy2UdpSession {
    state: Arc<Hy2ConnState>,
    _activity: Hy2ActivityGuard,
    session: u32,
    packet: AtomicU16,
    rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
}
impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        udp_route_unregister(&self.state.udp_routes, &self.session);
    }
}
#[async_trait]
impl UdpSession for Hy2UdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        let pkt = self.packet.fetch_add(1, Ordering::Relaxed);
        let buf = hy2_udp_encode(self.session, pkt, dest, data);
        self.state.touch();
        self.state
            .conn
            .send_datagram(bytes::Bytes::from(buf))
            .map_err(|e| anyhow!("hy2 udp send: {e}"))
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        // Own receiver: dispatcher already routed by session id.
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow!("hy2 udp closed"))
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
        // Claimed inside connection(): the idle reaper cannot close
        // this connection under the dial from here on (HY2-02).
        let (state, activity) = self.connection().await?;
        // Fast-fail past the per-connection stream cap instead of
        // queueing in open_bi for the 10s stream-credit timeout.
        let permit = try_acquire_hy2_stream(&state.stream_sem)?;
        let conn = &state.conn;
        let (mut send, recv) = match open_bi_timed(conn).await {
            Ok(pair) => pair,
            // Shared connection: close only if truly dead, evict
            // from cache either way, never kill sibling streams.
            Err(f) => return Err(shared_open_fail(&self.conn, conn, f).await),
        };
        let mut req = Vec::new();
        put_varint(&mut req, HY2_TCP_REQUEST);
        let a = dest.to_string();
        put_varint(&mut req, a.len() as u64);
        req.extend_from_slice(a.as_bytes());
        put_varint(&mut req, 0); // padding len
        if let Err(e) = write_all_timed(&mut send, &req, "hy2 tcp request").await {
            // Stream-level reset is not connection death.
            evict_if_dead(&self.conn, conn).await;
            return Err(e);
        }
        // Do not wait for the response head here (see Hy2TcpStream).
        Ok(Box::pin(Hy2TcpStream {
            _activity: activity,
            _state: state,
            _permit: permit,
            send,
            recv,
            head: Vec::new(),
            head_done: false,
            leftover: Vec::new(),
            leftover_pos: 0,
        }))
    }
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let (state, activity) = self.connection().await?;
        // Skip ids still in use after wrap-around instead of
        // overwriting a live session's route.
        let mut attempt = 0;
        let (session, rx) = loop {
            let session = self.next_session.fetch_add(1, Ordering::Relaxed);
            match udp_route_register(&state.udp_routes, session) {
                Ok(rx) => break (session, rx),
                Err(e) => {
                    attempt += 1;
                    if attempt >= 1024 {
                        return Err(e);
                    }
                }
            }
        };
        Ok(Box::new(Hy2UdpSession {
            _activity: activity,
            state,
            session,
            packet: AtomicU16::new(0),
            rx: Mutex::new(rx),
        }))
    }
}

// ---------- Hysteria2 masquerade (HTTP/3 fallback server) ----------
//
// Memory / allocation bounds (RSS-conscious):
// - Global masquerade concurrency semaphore (`MASQ_MAX_CONCURRENT_REQUESTS`
//   = 16, shared across all connections/inbounds). Excess requests are
//   fast-rejected with HTTP/3 503 Service Unavailable before reading the
//   request body or touching disk/upstream.
// - Incoming H3 request bodies are read under the same permit and capped
//   at 2 MiB (discarded without buffering in `string`/`file` modes;
//   buffered only for `proxy`, written without duplication, and dropped
//   before streaming the upstream response). Worst-case buffered bytes
//   across all 16 permits: 16 * 2 MiB = 32 MiB (+ <= 1.3 MiB header/chunk
//   buffers, bounded well under 64 MiB total).
// - Skipped unknown/trailer H3 frames are bounded to 1 MiB per frame
//   and 2 MiB total per request.
// - `file` mode is Unix-only at runtime: `serve_inbound` /
//   `Hy2MasqueradeRuntime::prepare` pins the root directory fd once at
//   startup and opens targets via fd-relative `openat` + `O_NOFOLLOW`
//   (no symlink TOCTOU escape). On non-Unix platforms, `file` masquerade
//   is rejected with a loud error at serve startup / runtime prepare (no
//   canonicalize-then-open fallback). Config `check`/`validate` remains
//   cross-platform shape-only validation.
// - `file` mode streams arbitrary file sizes in 16 KiB H3 DATA chunks
//   with per-chunk idle timeout (`MASQ_STREAM_IDLE_TIMEOUT = 30s`),
//   `Accept-Ranges: bytes`, single-range `Range` (206/416),
//   `Last-Modified` / `If-Modified-Since` (304), 301 trailing-slash
//   redirect on directories, `index.html`, and sorted HTML directory
//   listings aligned with upstream Go `http.FileServer` (using `fdopendir`
//   on the pinned `O_NOFOLLOW` directory fd).
// - `proxy` mode streams request/response bodies without artificial
//   2 MiB / 64 MiB volume caps (64 KiB header buffer cap) over pooled
//   HTTPS ALPN `["h2", "http/1.1"]` or streaming HTTP/1.1 with staged
//   connect / header TTFB / per-chunk idle timeouts.

const MASQ_MAX_CONCURRENT_REQUESTS: usize = 128;
const MASQ_MAX_CONCURRENT_ENV: &str = "SINGBOX_HY2_MASQ_MAX_CONCURRENT";
const MASQ_MAX_CONCURRENT_MIN: usize = 1;
const MASQ_MAX_CONCURRENT_MAX: usize = 512;
const MASQ_MAX_SKIP_BYTES: usize = 2 * 1024 * 1024;
const MASQ_MAX_UNKNOWN_FRAME: u64 = 1 << 20;
pub(crate) const MASQ_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MASQ_MAX_PROXY_RESP_HEADERS: usize = 64 * 1024;
pub(crate) const MASQ_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const MASQ_PROXY_RESP_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MASQ_H3_DATA_CHUNK: usize = 16 * 1024;

fn masquerade_max_concurrent_from_env() -> usize {
    match std::env::var(MASQ_MAX_CONCURRENT_ENV) {
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(n) if n > 0 => n.clamp(MASQ_MAX_CONCURRENT_MIN, MASQ_MAX_CONCURRENT_MAX),
            _ => MASQ_MAX_CONCURRENT_REQUESTS,
        },
        Err(_) => MASQ_MAX_CONCURRENT_REQUESTS,
    }
}

fn masquerade_request_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(masquerade_max_concurrent_from_env())))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hy2ProxyTarget {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// `host` or `[ipv6]` with `:port` appended when port differs from the
    /// scheme default (80/443).
    pub(crate) authority: String,
    pub(crate) base_path: String,
    pub(crate) base_query: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Hy2Masquerade {
    File {
        directory: std::path::PathBuf,
    },
    Proxy {
        target: Hy2ProxyTarget,
        rewrite_host: bool,
    },
    String {
        status_code: u16,
        headers: Vec<(String, String)>,
        content: String,
    },
}

/// Masquerade file root pinned at serve startup on Unix: canonicalized once
/// and held open as a directory descriptor so every request uses `openat`
/// relative to the pinned root inode and post-startup path/symlink swaps
/// cannot redirect serving outside the startup root.
#[cfg(unix)]
#[derive(Debug, Clone)]
struct PinnedMasqRoot {
    #[allow(dead_code)]
    directory: std::path::PathBuf,
    dir_fd: Arc<std::os::fd::OwnedFd>,
}

#[cfg(unix)]
impl PinnedMasqRoot {
    fn open(directory: &std::path::Path) -> Result<Self> {
        use std::ffi::CString;
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let meta = std::fs::metadata(directory).map_err(|e| {
            anyhow!(
                "hysteria2 inbound masquerade file directory '{}' not accessible: {e}",
                directory.display()
            )
        })?;
        if !meta.is_dir() {
            bail!(
                "hysteria2 inbound masquerade file directory '{}' is not a directory",
                directory.display()
            );
        }
        let canon = std::fs::canonicalize(directory).map_err(|e| {
            anyhow!(
                "hysteria2 inbound masquerade file directory '{}' canonicalize failed: {e}",
                directory.display()
            )
        })?;
        let canon_c = CString::new(canon.as_os_str().as_bytes()).map_err(|_| {
            anyhow!(
                "hysteria2 inbound masquerade file directory '{}' contains NUL byte",
                directory.display()
            )
        })?;
        // `canon` has already resolved any configured symlink root once at
        // startup; O_NOFOLLOW rejects a race swapping `canon` to a symlink
        // between canonicalize() and open().
        let raw = unsafe {
            libc::open(
                canon_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOTDIR) {
                bail!(
                    "hysteria2 inbound masquerade file directory '{}' is not a directory",
                    directory.display()
                );
            }
            bail!(
                "hysteria2 inbound masquerade file directory '{}' open failed: {err}",
                directory.display()
            );
        }
        let dir_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
        Ok(Self {
            directory: canon,
            dir_fd,
        })
    }
}

#[derive(Debug, Clone)]
enum Hy2MasqueradeRuntime {
    #[cfg(unix)]
    File(PinnedMasqRoot),
    Proxy {
        target: Hy2ProxyTarget,
        rewrite_host: bool,
    },
    String {
        status_code: u16,
        headers: Vec<(String, String)>,
        content: String,
    },
}

impl Hy2MasqueradeRuntime {
    fn prepare(cfg: Hy2Masquerade) -> Result<Self> {
        match cfg {
            Hy2Masquerade::File { directory } => {
                #[cfg(unix)]
                {
                    Ok(Self::File(PinnedMasqRoot::open(&directory)?))
                }
                #[cfg(not(unix))]
                {
                    bail!(
                        "hysteria2 inbound masquerade file mode ('{}') is not supported on non-Unix platforms (requires Unix fd-pinned openat + O_NOFOLLOW to prevent symlink TOCTOU)",
                        directory.display()
                    );
                }
            }
            Hy2Masquerade::Proxy {
                target,
                rewrite_host,
            } => Ok(Self::Proxy {
                target,
                rewrite_host,
            }),
            Hy2Masquerade::String {
                status_code,
                headers,
                content,
            } => Ok(Self::String {
                status_code,
                headers,
                content,
            }),
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct MasqueradeResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MasqWriteErr {
    MidStream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MasqStreamErr {
    Overloaded,
    MidStream,
}

pub(crate) fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub(crate) fn is_valid_header_value(s: &str) -> bool {
    !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn percent_decode_strict(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                bail!("truncated percent escape");
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| anyhow!("invalid utf-8 in percent escape"))?;
            let val =
                u8::from_str_radix(hex, 16).map_err(|_| anyhow!("invalid hex escape '%{hex}'"))?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|e| anyhow!("invalid utf-8 after percent decode: {e}"))
}

fn parse_file_url(url: &str) -> Result<std::path::PathBuf> {
    if url.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        bail!("hysteria2 masquerade file URL contains control characters");
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        bail!("hysteria2 masquerade invalid file URL: {url}");
    };
    if !scheme.eq_ignore_ascii_case("file") {
        bail!("hysteria2 masquerade invalid file URL scheme: {url}");
    }
    if rest.contains('?') || rest.contains('#') {
        bail!("hysteria2 masquerade file URL must not contain query or fragment: {url}");
    }
    let raw_path = if rest.starts_with('/') {
        rest
    } else if let Some(slash) = rest.find('/') {
        let host = &rest[..slash];
        if !host.eq_ignore_ascii_case("localhost") {
            bail!("hysteria2 masquerade file URL rejects non-localhost host '{host}': {url}");
        }
        &rest[slash..]
    } else {
        bail!("hysteria2 masquerade file URL missing path: {url}");
    };
    let decoded = percent_decode_strict(raw_path)
        .map_err(|e| anyhow!("hysteria2 masquerade file URL invalid path '{url}': {e}"))?;
    if decoded.is_empty() || decoded.bytes().any(|b| b == 0) {
        bail!("hysteria2 masquerade file URL has empty or invalid path: {url}");
    }
    Ok(std::path::PathBuf::from(decoded))
}

fn parse_http_proxy_url(url: &str) -> Result<Hy2ProxyTarget> {
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("hysteria2 masquerade proxy url contains whitespace or control characters: {url}");
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        bail!("hysteria2 masquerade proxy url missing scheme: {url}");
    };
    let (https, default_port) = if scheme.eq_ignore_ascii_case("https") {
        (true, 443u16)
    } else if scheme.eq_ignore_ascii_case("http") {
        (false, 80u16)
    } else {
        bail!("hysteria2 masquerade proxy url must use http:// or https:// scheme, got '{url}'");
    };
    let split_idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority_raw = &rest[..split_idx];
    let tail = &rest[split_idx..];
    if authority_raw.is_empty() {
        bail!("hysteria2 masquerade proxy url missing host: {url}");
    }
    if authority_raw.contains('@') {
        bail!("hysteria2 masquerade proxy url userinfo is not supported: {url}");
    }
    let (host, port, is_ipv6) = if let Some(after_open) = authority_raw.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| anyhow!("hysteria2 masquerade proxy url invalid ipv6: {url}"))?;
        let host = &after_open[..close];
        let after = &after_open[close + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| anyhow!("hysteria2 masquerade proxy url invalid port: {url}"))?
        } else if after.is_empty() {
            default_port
        } else {
            bail!("hysteria2 masquerade proxy url invalid ipv6 authority: {url}");
        };
        let _: std::net::Ipv6Addr = host
            .parse()
            .map_err(|_| anyhow!("hysteria2 masquerade proxy url invalid ipv6: {url}"))?;
        (host.to_string(), port, true)
    } else if let Some(colon) = authority_raw.rfind(':') {
        let host = &authority_raw[..colon];
        let port = authority_raw[colon + 1..]
            .parse::<u16>()
            .map_err(|_| anyhow!("hysteria2 masquerade proxy url invalid port: {url}"))?;
        if !core::is_valid_bare_host(host) || host.contains(':') {
            bail!("hysteria2 masquerade proxy url invalid host: {url}");
        }
        (host.to_string(), port, false)
    } else {
        if !core::is_valid_bare_host(authority_raw) || authority_raw.contains(':') {
            bail!("hysteria2 masquerade proxy url invalid host: {url}");
        }
        (authority_raw.to_string(), default_port, false)
    };
    if port == 0 {
        bail!("hysteria2 masquerade proxy url port must be 1..=65535: {url}");
    }
    let host_fmt = if is_ipv6 {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let authority = if port == default_port {
        host_fmt
    } else {
        format!("{host_fmt}:{port}")
    };
    let without_frag = tail.split('#').next().unwrap_or("");
    let (path_part, query_part) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };
    let base_query = query_part.filter(|q| !q.is_empty()).map(|q| q.to_string());
    Ok(Hy2ProxyTarget {
        https,
        host,
        port,
        authority,
        base_path: path_part.to_string(),
        base_query,
    })
}

/// Parse and strictly validate Hysteria2 inbound `masquerade`.
///
/// Shape/format validation happens here (shared by `validate_config`,
/// `validate_inbound`, `check`, and `serve_inbound`) so offline config
/// checks of Unix server configs succeed cross-platform (consistent with
/// TLS `certificate_path`/`key_path`). Runtime preparation in
/// `serve_inbound` / `Hy2MasqueradeRuntime::prepare` pins the `file`
/// directory fd on Unix before binding the UDP socket, and rejects `file`
/// masquerade with a loud error on non-Unix platforms (no
/// canonicalize-then-open symlink TOCTOU path).
fn parse_hy2_masquerade(v: &Value) -> Result<Option<Hy2Masquerade>> {
    let Some(m) = v.get("masquerade") else {
        return Ok(None);
    };
    match m {
        Value::Null => Ok(None),
        Value::String(s) => {
            if s.is_empty() {
                return Ok(None);
            }
            let Some((scheme, _)) = s.split_once("://") else {
                bail!(
                    "hysteria2 masquerade string must be a file://, http://, or https:// URL, got '{s}'"
                );
            };
            if scheme.eq_ignore_ascii_case("file") {
                let directory = parse_file_url(s)?;
                Ok(Some(Hy2Masquerade::File { directory }))
            } else if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
                let target = parse_http_proxy_url(s)?;
                Ok(Some(Hy2Masquerade::Proxy {
                    target,
                    rewrite_host: false,
                }))
            } else {
                bail!(
                    "hysteria2 masquerade URL scheme '{scheme}' unsupported (expected file, http, or https)"
                );
            }
        }
        Value::Object(obj) => {
            if obj.is_empty() {
                return Ok(None);
            }
            let ctx = "hysteria2 masquerade";
            let ty = core::s_strict(m, "type", ctx)?
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("{ctx}: missing required field 'type'"))?;
            match ty {
                "file" => {
                    for k in obj.keys() {
                        if !matches!(k.as_str(), "type" | "directory") {
                            bail!("{ctx} (file): unknown field '{k}'");
                        }
                    }
                    let dir = core::s_strict(m, "directory", ctx)?
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            anyhow!("{ctx} (file): missing required field 'directory'")
                        })?;
                    if dir.bytes().any(|b| b == 0) {
                        bail!("{ctx} (file): directory contains NUL byte");
                    }
                    Ok(Some(Hy2Masquerade::File {
                        directory: std::path::PathBuf::from(dir),
                    }))
                }
                "proxy" => {
                    for k in obj.keys() {
                        if !matches!(k.as_str(), "type" | "url" | "rewrite_host") {
                            bail!("{ctx} (proxy): unknown field '{k}'");
                        }
                    }
                    let url = core::s_strict(m, "url", ctx)?
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| anyhow!("{ctx} (proxy): missing required field 'url'"))?;
                    let target = parse_http_proxy_url(url)?;
                    let rewrite_host = core::b_strict(m, "rewrite_host", ctx)?;
                    Ok(Some(Hy2Masquerade::Proxy {
                        target,
                        rewrite_host,
                    }))
                }
                "string" => {
                    for k in obj.keys() {
                        if !matches!(k.as_str(), "type" | "status_code" | "headers" | "content") {
                            bail!("{ctx} (string): unknown field '{k}'");
                        }
                    }
                    let status_code = core::u_strict_range(m, "status_code", ctx, 100, 599)?
                        .unwrap_or(200) as u16;
                    let mut headers = Vec::new();
                    if let Some(hval) = obj.get("headers").filter(|x| !x.is_null()) {
                        let hobj = hval.as_object().ok_or_else(|| {
                            anyhow!("{ctx} (string): headers must be an object, got {hval}")
                        })?;
                        for (name, val) in hobj {
                            if name.starts_with(':') || !is_http_token(name) {
                                bail!("{ctx} (string): invalid header name '{name}'");
                            }
                            let lower = name.to_ascii_lowercase();
                            match val {
                                Value::String(s) => {
                                    if !is_valid_header_value(s) {
                                        bail!("{ctx} (string): invalid header value for '{name}'");
                                    }
                                    headers.push((lower, s.clone()));
                                }
                                Value::Array(arr) => {
                                    for (idx, item) in arr.iter().enumerate() {
                                        let s = item.as_str().ok_or_else(|| {
                                            anyhow!(
                                                "{ctx} (string): headers['{name}'][{idx}] must be a string, got {item}"
                                            )
                                        })?;
                                        if !is_valid_header_value(s) {
                                            bail!(
                                                "{ctx} (string): invalid header value for '{name}'[{idx}]"
                                            );
                                        }
                                        headers.push((lower.clone(), s.to_string()));
                                    }
                                }
                                other => {
                                    bail!(
                                        "{ctx} (string): headers['{name}'] must be a string or array of strings, got {other}"
                                    );
                                }
                            }
                        }
                    }
                    // Upstream requires `content` present; empty string "" is allowed.
                    let content = match obj.get("content") {
                        Some(Value::String(s)) => s.clone(),
                        None | Some(Value::Null) => {
                            bail!("{ctx} (string): missing required field 'content'")
                        }
                        Some(other) => {
                            bail!("{ctx} (string): content must be a string, got {other}")
                        }
                    };
                    Ok(Some(Hy2Masquerade::String {
                        status_code,
                        headers,
                        content,
                    }))
                }
                other => bail!("{ctx}: invalid type '{other}' (expected file, proxy, or string)"),
            }
        }
        other => bail!("hysteria2 masquerade must be a string or object, got {other}"),
    }
}

async fn write_all_timed_dur<W: AsyncWrite + Unpin>(
    w: &mut W,
    buf: &[u8],
    what: &str,
    timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(timeout, w.write_all(buf))
        .await
        .map_err(|_| anyhow!("quic {what} write timeout"))?
        .map_err(|e| anyhow!("quic {what} write: {e}"))
}

async fn write_all_timed_io<W: AsyncWrite + Unpin>(
    w: &mut W,
    buf: &[u8],
    what: &str,
) -> Result<()> {
    write_all_timed_dur(w, buf, what, QUIC_STREAM_IO_TIMEOUT).await
}

pub(crate) async fn h3_write_headers<W: AsyncWrite + Unpin>(
    send: &mut W,
    status: u16,
    headers: &[(String, String)],
) -> Result<()> {
    let mut h3_headers = Vec::with_capacity(headers.len() + 1);
    h3_headers.push((":status".to_string(), status.to_string()));
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if lower.is_empty() || lower.starts_with(':') || !is_http_token(&lower) {
            continue;
        }
        if !is_valid_header_value(v) {
            continue;
        }
        h3_headers.push((lower, v.clone()));
    }
    let head_frame = h3_frame(0x01, &qpack_encode(&h3_headers));
    write_all_timed_io(send, &head_frame, "masquerade headers").await
}

pub(crate) async fn h3_write_data_chunk_timed<W: AsyncWrite + Unpin>(
    send: &mut W,
    chunk: &[u8],
    timeout: Duration,
) -> Result<()> {
    if chunk.is_empty() {
        return Ok(());
    }
    let mut hdr = Vec::with_capacity(10);
    put_varint(&mut hdr, 0x00);
    put_varint(&mut hdr, chunk.len() as u64);
    write_all_timed_dur(send, &hdr, "masquerade data header", timeout).await?;
    write_all_timed_dur(send, chunk, "masquerade data", timeout).await
}

async fn h3_write_data_chunk<W: AsyncWrite + Unpin>(send: &mut W, chunk: &[u8]) -> Result<()> {
    h3_write_data_chunk_timed(send, chunk, MASQ_STREAM_IDLE_TIMEOUT).await
}

async fn h3_write_full_response<W: AsyncWrite + Unpin>(
    send: &mut W,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> std::result::Result<(), MasqWriteErr> {
    h3_write_headers(send, status, headers)
        .await
        .map_err(|_| MasqWriteErr::MidStream)?;
    for chunk in body.chunks(MASQ_H3_DATA_CHUNK) {
        h3_write_data_chunk(send, chunk)
            .await
            .map_err(|_| MasqWriteErr::MidStream)?;
    }
    Ok(())
}

async fn h3_write_plain_response<W: AsyncWrite + Unpin>(
    send: &mut W,
    status: u16,
    body: &[u8],
    is_head: bool,
) -> std::result::Result<(), MasqWriteErr> {
    let headers = vec![
        ("content-type".into(), "text/plain; charset=utf-8".into()),
        ("content-length".into(), body.len().to_string()),
    ];
    let send_body = if is_head { &[][..] } else { body };
    h3_write_full_response(send, status, &headers, send_body).await
}

#[cfg(unix)]
fn masquerade_content_type(path: &std::path::Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref().unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "xml" => "application/xml; charset=utf-8",
        "txt" | "log" | "md" => "text/plain; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

#[cfg(unix)]
enum OpenedMasqTarget {
    File {
        file: tokio::fs::File,
        size: u64,
        mtime_secs: Option<i64>,
        content_type: &'static str,
    },
    DirListing {
        html: Vec<u8>,
        mtime_secs: Option<i64>,
    },
    RedirectDir,
}

#[cfg(unix)]
enum OpenedMasqUnix {
    File(std::fs::File, u64, Option<i64>, &'static str),
    DirListing(Vec<u8>, Option<i64>),
    RedirectDir,
}

#[cfg(unix)]
fn civil_year_from_unix_secs(unix_secs: i64) -> Option<i64> {
    let days = unix_secs.div_euclid(86_400);
    let z = days.checked_add(719_468)?;
    let era = if z >= 0 { z } else { z.checked_sub(146_096)? } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    Some(y + if month <= 2 { 1 } else { 0 })
}

#[cfg(unix)]
fn current_utc_year() -> i64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0);
    civil_year_from_unix_secs(secs).unwrap_or(1970)
}

#[cfg(unix)]
fn format_http_date(unix_secs: i64) -> Option<String> {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix_secs.div_euclid(86_400);
    let sec_of_day = unix_secs.rem_euclid(86_400);
    let hour = sec_of_day / 3600;
    let min = (sec_of_day % 3600) / 60;
    let sec = sec_of_day % 60;
    let wday = (days + 4).rem_euclid(7) as usize;
    // Howard Hinnant's civil_from_days
    let z = days.checked_add(719_468)?;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    if !(0..=9999).contains(&year) {
        return None;
    }
    Some(format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WDAYS[wday],
        day,
        MONS[(month - 1) as usize],
        year,
        hour,
        min,
        sec
    ))
}

#[cfg(unix)]
fn parse_http_month(s: &str) -> Option<u32> {
    match s {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

#[cfg(unix)]
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(0..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => if is_leap { 29 } else { 28 },
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year.checked_sub(if month <= 2 { 1 } else { 0 })?;
    let era = if y >= 0 { y } else { y.checked_sub(399)? } / 400;
    let yoe = u64::try_from(y.checked_sub(era.checked_mul(400)?)?).ok()?;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let doe_i64 = i64::try_from(doe).ok()?;
    era.checked_mul(146_097)?
        .checked_add(doe_i64)?
        .checked_sub(719_468)
}

#[cfg(unix)]
fn parse_hms(s: &str) -> Option<(i64, i64, i64)> {
    let mut parts = s.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let sec: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=60).contains(&sec) {
        return None;
    }
    Some((h, m, sec.min(59)))
}

#[cfg(unix)]
fn unix_secs_from_parts(year: i64, month: u32, day: u32, h: i64, m: i64, sec: i64) -> Option<i64> {
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(h.checked_mul(3600)?)?
        .checked_add(m.checked_mul(60)?)?
        .checked_add(sec)
}

/// Parse RFC 9110 HTTP-date (IMF-fixdate, obsolete RFC 850, or ANSI C asctime)
/// using `now_year` for the RFC 9110 §5.6.7 50-year two-digit year pivot.
#[cfg(unix)]
fn parse_http_date_with_now_year(raw: &str, now_year: i64) -> Option<i64> {
    let s = raw.trim();
    if let Some((_, rest)) = s.split_once(',') {
        let rest = rest.trim();
        let toks: Vec<&str> = rest.split_whitespace().collect();
        if toks.len() == 5 && toks[4] == "GMT" {
            // IMF-fixdate: "06 Nov 1994 08:49:37 GMT"
            let day: u32 = toks[0].parse().ok()?;
            let month = parse_http_month(toks[1])?;
            let year: i64 = toks[2].parse().ok()?;
            let (h, m, sec) = parse_hms(toks[3])?;
            return unix_secs_from_parts(year, month, day, h, m, sec);
        } else if toks.len() == 3 && toks[2] == "GMT" {
            // RFC 850: "06-Nov-94 08:49:37 GMT"
            let dparts: Vec<&str> = toks[0].split('-').collect();
            if dparts.len() != 3 || dparts[2].len() != 2 || !dparts[2].bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let day: u32 = dparts[0].parse().ok()?;
            let month = parse_http_month(dparts[1])?;
            let yy: i64 = dparts[2].parse().ok()?;
            // RFC 9110 §5.6.7: interpret a 2-digit year that appears more than 50 years
            // in the future as the most recent year in the past with the same last 2 digits.
            let mut year = (now_year / 100) * 100 + yy;
            if year > now_year + 50 {
                year -= 100;
            } else if year <= now_year - 50 {
                year += 100;
            }
            let (h, m, sec) = parse_hms(toks[1])?;
            return unix_secs_from_parts(year, month, day, h, m, sec);
        }
        return None;
    }
    // ANSI C asctime: "Sun Nov  6 08:49:37 1994"
    let toks: Vec<&str> = s.split_whitespace().collect();
    if toks.len() == 5 {
        let month = parse_http_month(toks[1])?;
        let day: u32 = toks[2].parse().ok()?;
        let (h, m, sec) = parse_hms(toks[3])?;
        let year: i64 = toks[4].parse().ok()?;
        return unix_secs_from_parts(year, month, day, h, m, sec);
    }
    None
}

/// Parse RFC 9110 HTTP-date (IMF-fixdate, obsolete RFC 850, or ANSI C asctime).
#[cfg(unix)]
fn parse_http_date(raw: &str) -> Option<i64> {
    parse_http_date_with_now_year(raw, current_utc_year())
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum SingleByteRange {
    Ignore,
    Unsatisfiable,
    Range { start: u64, end: u64 },
}

/// Parse RFC 9110 single-range `Range: bytes=...` header. Multi-range requests
/// degrade cleanly to `Ignore` (full 200 response); inverted (`start > end`) or
/// out-of-bounds single ranges return `Unsatisfiable` (HTTP 416), matching
/// upstream Go `http.FileServer`.
#[cfg(unix)]
fn parse_single_byte_range(header: &str, file_size: u64) -> SingleByteRange {
    let trimmed = header.trim();
    let Some(prefix) = trimmed.as_bytes().get(..6) else {
        return SingleByteRange::Ignore;
    };
    if !prefix.eq_ignore_ascii_case(b"bytes=") {
        return SingleByteRange::Ignore;
    }
    let spec = trimmed[6..].trim();
    if spec.is_empty() || spec.contains(',') {
        return SingleByteRange::Ignore;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return SingleByteRange::Ignore;
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() && end_s.is_empty() {
        return SingleByteRange::Ignore;
    }
    if start_s.is_empty() {
        let Ok(suffix) = end_s.parse::<u64>() else {
            return SingleByteRange::Ignore;
        };
        if suffix == 0 || file_size == 0 {
            return SingleByteRange::Unsatisfiable;
        }
        let len = suffix.min(file_size);
        return SingleByteRange::Range {
            start: file_size - len,
            end: file_size - 1,
        };
    }
    let Ok(start) = start_s.parse::<u64>() else {
        return SingleByteRange::Ignore;
    };
    if end_s.is_empty() {
        if start >= file_size {
            return SingleByteRange::Unsatisfiable;
        }
        return SingleByteRange::Range {
            start,
            end: file_size - 1,
        };
    }
    let Ok(end) = end_s.parse::<u64>() else {
        return SingleByteRange::Ignore;
    };
    if start > end || start >= file_size {
        return SingleByteRange::Unsatisfiable;
    }
    SingleByteRange::Range {
        start,
        end: end.min(file_size - 1),
    }
}

#[cfg(unix)]
fn map_openat_errno(errno: Option<i32>) -> u16 {
    match errno {
        Some(libc::ELOOP) | Some(libc::EACCES) | Some(libc::EPERM) => 403,
        _ => 404,
    }
}

#[cfg(unix)]
fn fstat_fd(fd: &std::os::fd::OwnedFd) -> std::result::Result<libc::stat, u16> {
    use std::os::fd::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
        return Err(404);
    }
    Ok(st)
}

#[cfg(unix)]
fn open_index_html_raw_fd(
    dir_raw_fd: std::os::fd::RawFd,
) -> std::result::Result<(std::fs::File, u64, Option<i64>, &'static str), u16> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let idx_raw = unsafe {
        libc::openat(
            dir_raw_fd,
            c"index.html".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if idx_raw < 0 {
        return Err(map_openat_errno(io::Error::last_os_error().raw_os_error()));
    }
    let idx_fd = unsafe { OwnedFd::from_raw_fd(idx_raw) };
    let st = fstat_fd(&idx_fd)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(404);
    }
    let size = u64::try_from(st.st_size).map_err(|_| 404u16)?;
    let mtime_secs = i64::try_from(st.st_mtime).ok();
    Ok((
        std::fs::File::from(idx_fd),
        size,
        mtime_secs,
        masquerade_content_type(std::path::Path::new("index.html")),
    ))
}

#[cfg(unix)]
fn html_escape_dir_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(unix)]
fn percent_encode_path_segment(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Generate a sorted HTML directory listing directly from an open directory fd
/// (`O_NOFOLLOW | O_DIRECTORY`), matching upstream Go `net/http.FileServer`'s
/// `dirList` format without following symlinks.
#[cfg(unix)]
fn render_dir_listing_raw_fd(
    dir_raw_fd: std::os::fd::RawFd,
) -> std::result::Result<(Vec<u8>, Option<i64>), u16> {
    use std::ffi::CStr;
    const MAX_DIR_ENTRIES: usize = 65_536;

    let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
    let mtime_secs = if unsafe { libc::fstat(dir_raw_fd, &mut dir_st) } == 0 {
        i64::try_from(dir_st.st_mtime).ok()
    } else {
        None
    };

    // dup + F_SETFD(FD_CLOEXEC) because fdopendir takes ownership of the fd.
    let dup_fd = unsafe { libc::fcntl(dir_raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(500);
    }
    // Rewind the duplicated directory stream offset before reading.
    unsafe {
        libc::lseek(dup_fd, 0, libc::SEEK_SET);
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        unsafe {
            libc::close(dup_fd);
        }
        return Err(500);
    }

    let mut entries: Vec<(Vec<u8>, bool)> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(dirp) };
        if ent.is_null() {
            break;
        }
        let name_cstr = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let name_bytes = name_cstr.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let is_dir = unsafe {
            libc::fstatat(
                dir_raw_fd,
                name_cstr.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        entries.push((name_bytes.to_vec(), is_dir));
        if entries.len() >= MAX_DIR_ENTRIES {
            break;
        }
    }
    unsafe {
        libc::closedir(dirp);
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut html = String::from("<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n");
    for (name_bytes, is_dir) in entries {
        let mut href = percent_encode_path_segment(&name_bytes);
        let display_raw = String::from_utf8_lossy(&name_bytes);
        let mut display = html_escape_dir_name(&display_raw);
        if is_dir {
            href.push('/');
            display.push('/');
        }
        html.push_str("<a href=\"");
        html.push_str(&href);
        html.push_str("\">");
        html.push_str(&display);
        html.push_str("</a>\n");
    }
    html.push_str("</pre>\n");
    Ok((html.into_bytes(), mtime_secs))
}

#[cfg(unix)]
fn open_dir_index_or_listing_raw_fd(
    dir_raw_fd: std::os::fd::RawFd,
) -> std::result::Result<OpenedMasqUnix, u16> {
    match open_index_html_raw_fd(dir_raw_fd) {
        Ok((file, size, mtime_secs, ct)) => Ok(OpenedMasqUnix::File(file, size, mtime_secs, ct)),
        Err(403) => Err(403),
        Err(_) => {
            let (html, mtime_secs) = render_dir_listing_raw_fd(dir_raw_fd)?;
            Ok(OpenedMasqUnix::DirListing(html, mtime_secs))
        }
    }
}

/// Open a masquerade target file or directory relative to the startup-pinned
/// `root_fd` without following any symlinks inside `root_fd` (eliminating both
/// root-swap and intra-tree TOCTOU escapes). Type, size, and mtime are verified
/// via `fstat` on the opened descriptor itself.
#[cfg(unix)]
fn open_masquerade_file_unix(
    root_fd: &std::os::fd::OwnedFd,
    segments: &[String],
    has_trailing_slash: bool,
) -> std::result::Result<OpenedMasqUnix, u16> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    if segments.is_empty() {
        return open_dir_index_or_listing_raw_fd(root_fd.as_raw_fd());
    }

    // Walk intermediate directories from the pinned `root_fd` with
    // openat + O_DIRECTORY | O_NOFOLLOW. `held_dir` owns any intermediate fd
    // opened during traversal; `root_fd` remains borrowed and open.
    let mut held_dir: Option<OwnedFd> = None;
    for seg in &segments[..segments.len() - 1] {
        let cur_raw = held_dir
            .as_ref()
            .map_or_else(|| root_fd.as_raw_fd(), |f| f.as_raw_fd());
        let seg_c = CString::new(seg.as_bytes()).map_err(|_| 403u16)?;
        let next_raw = unsafe {
            libc::openat(
                cur_raw,
                seg_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            let errno = io::Error::last_os_error().raw_os_error();
            // On Linux, openat(O_DIRECTORY | O_NOFOLLOW) on a symlink returns
            // ENOTDIR rather than ELOOP; classify symlinks as 403 on the error
            // path while keeping regular-file prefixes as 404.
            if errno == Some(libc::ENOTDIR) {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(cur_raw, seg_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                } == 0
                    && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
                {
                    return Err(403);
                }
            }
            return Err(map_openat_errno(errno));
        }
        held_dir = Some(unsafe { OwnedFd::from_raw_fd(next_raw) });
    }

    // Open final component relative to parent dir fd with O_NOFOLLOW + O_NONBLOCK
    // (O_NONBLOCK prevents blocking indefinitely on FIFOs before fstat rejects them).
    let parent_raw = held_dir
        .as_ref()
        .map_or_else(|| root_fd.as_raw_fd(), |f| f.as_raw_fd());
    let last = &segments[segments.len() - 1];
    let last_c = CString::new(last.as_bytes()).map_err(|_| 403u16)?;
    let target_raw = unsafe {
        libc::openat(
            parent_raw,
            last_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if target_raw < 0 {
        return Err(map_openat_errno(io::Error::last_os_error().raw_os_error()));
    }
    let target_fd = unsafe { OwnedFd::from_raw_fd(target_raw) };
    let st = fstat_fd(&target_fd)?;
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => {
            let size = u64::try_from(st.st_size).map_err(|_| 404u16)?;
            let mtime_secs = i64::try_from(st.st_mtime).ok();
            Ok(OpenedMasqUnix::File(
                std::fs::File::from(target_fd),
                size,
                mtime_secs,
                masquerade_content_type(std::path::Path::new(last)),
            ))
        }
        // Align with upstream Go `http.FileServer`: redirect missing trailing
        // slash on directories (301), otherwise serve `index.html` or HTML dir listing.
        // Reject forbidden/symlink `index.html` with 403 before redirecting.
        libc::S_IFDIR => {
            if !has_trailing_slash {
                if matches!(open_index_html_raw_fd(target_fd.as_raw_fd()), Err(403)) {
                    return Err(403);
                }
                return Ok(OpenedMasqUnix::RedirectDir);
            }
            open_dir_index_or_listing_raw_fd(target_fd.as_raw_fd())
        }
        _ => Err(404),
    }
}

#[cfg(unix)]
async fn open_masquerade_file(
    root: &PinnedMasqRoot,
    segments: &[String],
    has_trailing_slash: bool,
) -> std::result::Result<OpenedMasqTarget, u16> {
    let root_fd = Arc::clone(&root.dir_fd);
    let segs = segments.to_vec();
    match tokio::task::spawn_blocking(move || {
        open_masquerade_file_unix(&root_fd, &segs, has_trailing_slash)
    })
    .await
    .map_err(|_| 500u16)??
    {
        OpenedMasqUnix::File(file, size, mtime_secs, content_type) => Ok(OpenedMasqTarget::File {
            file: tokio::fs::File::from_std(file),
            size,
            mtime_secs,
            content_type,
        }),
        OpenedMasqUnix::DirListing(html, mtime_secs) => {
            Ok(OpenedMasqTarget::DirListing { html, mtime_secs })
        }
        OpenedMasqUnix::RedirectDir => Ok(OpenedMasqTarget::RedirectDir),
    }
}

#[cfg(unix)]
async fn stream_reader_to_h3_with_idle_timeout<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    mut remaining: u64,
    send: &mut W,
    idle_timeout: Duration,
) -> std::result::Result<(), MasqWriteErr> {
    let mut buf = vec![0u8; MASQ_H3_DATA_CHUNK];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = match tokio::time::timeout(idle_timeout, reader.read(&mut buf[..want])).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                tracing::debug!("hy2 masquerade file read error: {e}");
                return Err(MasqWriteErr::MidStream);
            }
            Err(_) => {
                tracing::debug!("hy2 masquerade file read idle timeout");
                return Err(MasqWriteErr::MidStream);
            }
        };
        if n == 0 {
            tracing::debug!("hy2 masquerade file truncated while streaming");
            return Err(MasqWriteErr::MidStream);
        }
        if let Err(e) = h3_write_data_chunk_timed(send, &buf[..n], idle_timeout).await {
            tracing::debug!("hy2 masquerade file h3 write error: {e}");
            return Err(MasqWriteErr::MidStream);
        }
        remaining -= n as u64;
    }
    Ok(())
}

#[cfg(unix)]
async fn masquerade_file_stream<W: AsyncWrite + Unpin>(
    root: &PinnedMasqRoot,
    method: &str,
    path: &str,
    req_headers: &[(String, String)],
    send: &mut W,
) -> std::result::Result<(), MasqWriteErr> {
    masquerade_file_stream_with_idle(root, method, path, req_headers, send, MASQ_STREAM_IDLE_TIMEOUT)
        .await
}

#[cfg(unix)]
async fn masquerade_file_stream_with_idle<W: AsyncWrite + Unpin>(
    root: &PinnedMasqRoot,
    method: &str,
    path: &str,
    req_headers: &[(String, String)],
    send: &mut W,
    idle_timeout: Duration,
) -> std::result::Result<(), MasqWriteErr> {
    use tokio::io::AsyncSeekExt;
    let is_head = method == "HEAD";
    if method != "GET" && !is_head {
        let body = b"Method Not Allowed\n";
        let headers = vec![
            ("content-type".into(), "text/plain; charset=utf-8".into()),
            ("content-length".into(), body.len().to_string()),
            ("allow".into(), "GET, HEAD".into()),
        ];
        return h3_write_full_response(send, 405, &headers, body).await;
    }
    let without_frag = path.split('#').next().unwrap_or("");
    let (raw_path, raw_query) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };
    let raw_path = if raw_path.is_empty() { "/" } else { raw_path };
    if !raw_path.starts_with('/') {
        return h3_write_plain_response(send, 404, b"404 page not found\n", is_head).await;
    }
    let has_trailing_slash = raw_path.ends_with('/');
    let Ok(decoded) = percent_decode_strict(raw_path) else {
        return h3_write_plain_response(send, 400, b"400 bad request\n", is_head).await;
    };
    if decoded.bytes().any(|b| b == 0 || b == b'\\') {
        return h3_write_plain_response(send, 403, b"403 forbidden\n", is_head).await;
    }
    let mut segments = Vec::new();
    for seg in decoded.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return h3_write_plain_response(send, 403, b"403 forbidden\n", is_head).await;
        }
        let mut comps = std::path::Path::new(seg).components();
        if !matches!(comps.next(), Some(std::path::Component::Normal(_))) || comps.next().is_some()
        {
            return h3_write_plain_response(send, 403, b"403 forbidden\n", is_head).await;
        }
        segments.push(seg.to_string());
    }

    let opened = match open_masquerade_file(root, &segments, has_trailing_slash).await {
        Ok(f) => f,
        Err(403) => return h3_write_plain_response(send, 403, b"403 forbidden\n", is_head).await,
        Err(500) => return h3_write_plain_response(send, 500, b"file read error\n", is_head).await,
        Err(_) => {
            return h3_write_plain_response(send, 404, b"404 page not found\n", is_head).await;
        }
    };

    let (mut file, file_size, file_mtime_secs, file_content_type) = match opened {
        OpenedMasqTarget::RedirectDir => {
            let last_enc = segments
                .last()
                .map(|s| percent_encode_path_segment(s.as_bytes()))
                .unwrap_or_default();
            let loc = match raw_query {
                Some(q) if !q.is_empty() => format!("{last_enc}/?{q}"),
                _ => format!("{last_enc}/"),
            };
            let headers = vec![("location".into(), loc)];
            return h3_write_full_response(send, 301, &headers, &[]).await;
        }
        OpenedMasqTarget::DirListing { html, mtime_secs } => {
            let last_mod = mtime_secs.and_then(format_http_date);
            if let (Some(mtime), Some(ims_raw)) = (
                mtime_secs,
                header_get(req_headers, "if-modified-since"),
            ) {
                if let Some(ims_secs) = parse_http_date(ims_raw) {
                    if mtime <= ims_secs {
                        let mut headers = Vec::new();
                        if let Some(lm) = last_mod {
                            headers.push(("last-modified".into(), lm));
                        }
                        return h3_write_headers(send, 304, &headers)
                            .await
                            .map_err(|_| MasqWriteErr::MidStream);
                    }
                }
            }
            let mut headers = vec![
                ("content-type".into(), "text/html; charset=utf-8".into()),
                ("content-length".into(), html.len().to_string()),
            ];
            if let Some(lm) = last_mod {
                headers.push(("last-modified".into(), lm));
            }
            let send_body = if is_head { &[][..] } else { html.as_slice() };
            return h3_write_full_response(send, 200, &headers, send_body).await;
        }
        OpenedMasqTarget::File {
            file,
            size,
            mtime_secs,
            content_type,
        } => (file, size, mtime_secs, content_type),
    };

    let last_mod = file_mtime_secs.and_then(format_http_date);

    // RFC 9110 §13.1.3: If-Modified-Since (applies to GET/HEAD).
    if let (Some(mtime), Some(ims_raw)) = (
        file_mtime_secs,
        header_get(req_headers, "if-modified-since"),
    ) {
        if let Some(ims_secs) = parse_http_date(ims_raw) {
            if mtime <= ims_secs {
                let mut headers = Vec::new();
                if let Some(lm) = last_mod {
                    headers.push(("last-modified".into(), lm));
                }
                return h3_write_headers(send, 304, &headers)
                    .await
                    .map_err(|_| MasqWriteErr::MidStream);
            }
        }
    }

    let range_res = header_get(req_headers, "range")
        .map(|h| parse_single_byte_range(h, file_size))
        .unwrap_or(SingleByteRange::Ignore);

    match range_res {
        SingleByteRange::Unsatisfiable => {
            let body = b"Range Not Satisfiable\n";
            let headers = vec![
                ("content-type".into(), "text/plain; charset=utf-8".into()),
                ("content-length".into(), body.len().to_string()),
                ("content-range".into(), format!("bytes */{file_size}")),
            ];
            let send_body = if is_head { &[][..] } else { body };
            return h3_write_full_response(send, 416, &headers, send_body).await;
        }
        SingleByteRange::Range { start, end } => {
            if !is_head && start > 0 {
                if let Err(e) = file.seek(io::SeekFrom::Start(start)).await {
                    tracing::debug!("hy2 masquerade file seek({start}) failed: {e}");
                    return h3_write_plain_response(send, 500, b"file read error\n", is_head).await;
                }
            }
            let part_len = end - start + 1;
            let mut headers = vec![
                ("content-type".into(), file_content_type.into()),
                ("content-length".into(), part_len.to_string()),
                (
                    "content-range".into(),
                    format!("bytes {start}-{end}/{file_size}"),
                ),
                ("accept-ranges".into(), "bytes".into()),
            ];
            if let Some(lm) = last_mod {
                headers.push(("last-modified".into(), lm));
            }
            h3_write_headers(send, 206, &headers)
                .await
                .map_err(|_| MasqWriteErr::MidStream)?;
            if is_head {
                return Ok(());
            }
            return stream_reader_to_h3_with_idle_timeout(&mut file, part_len, send, idle_timeout)
                .await;
        }
        SingleByteRange::Ignore => {}
    }

    let mut headers = vec![
        ("content-type".into(), file_content_type.into()),
        ("content-length".into(), file_size.to_string()),
        ("accept-ranges".into(), "bytes".into()),
    ];
    if let Some(lm) = last_mod {
        headers.push(("last-modified".into(), lm));
    }
    h3_write_headers(send, 200, &headers)
        .await
        .map_err(|_| MasqWriteErr::MidStream)?;
    if is_head || file_size == 0 {
        return Ok(());
    }
    stream_reader_to_h3_with_idle_timeout(&mut file, file_size, send, idle_timeout).await
}

pub(crate) fn join_proxy_target(target: &Hy2ProxyTarget, req_path: &str) -> String {
    let without_frag = req_path.split('#').next().unwrap_or("");
    let (rp, rq) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };
    let joined_path = if target.base_path.is_empty() || target.base_path == "/" {
        if rp.is_empty() {
            "/".to_string()
        } else if rp.starts_with('/') {
            rp.to_string()
        } else {
            format!("/{rp}")
        }
    } else {
        let b = target.base_path.trim_end_matches('/');
        let r = rp.trim_start_matches('/');
        if r.is_empty() {
            if rp.starts_with('/') || target.base_path.ends_with('/') {
                format!("{b}/")
            } else {
                b.to_string()
            }
        } else {
            format!("{b}/{r}")
        }
    };
    let bq = target.base_query.as_deref().filter(|s| !s.is_empty());
    let rq = rq.filter(|s| !s.is_empty());
    match (bq, rq) {
        (Some(a), Some(b)) => format!("{joined_path}?{a}&{b}"),
        (Some(a), None) => format!("{joined_path}?{a}"),
        (None, Some(b)) => format!("{joined_path}?{b}"),
        (None, None) => joined_path,
    }
}

pub(crate) fn parse_connection_tokens(headers: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("connection") {
            for tok in v.split(',') {
                let t = tok.trim();
                if !t.is_empty() {
                    out.push(t.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

pub(crate) fn is_hop_by_hop_header(name_lower: &str, conn_tokens: &[String]) -> bool {
    matches!(
        name_lower,
        "connection" | "keep-alive" | "te" | "trailer" | "transfer-encoding" | "upgrade"
    ) || name_lower.starts_with("proxy-")
        || conn_tokens.iter().any(|t| t == name_lower)
}

struct H1BufReader<'a, R> {
    stream: &'a mut R,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a, R: AsyncRead + Unpin> H1BufReader<'a, R> {
    fn new(stream: &'a mut R) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(4096),
            pos: 0,
        }
    }

    fn buffered(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn fill(&mut self, timeout: Duration) -> Result<usize> {
        let mut tmp = vec![0u8; 8192];
        let n = tokio::time::timeout(timeout, self.stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("upstream read idle timeout"))??;
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    async fn read_until_double_crlf(&mut self, cap: usize, timeout: Duration) -> Result<Vec<u8>> {
        tokio::time::timeout(timeout, async {
            loop {
                let b = self.buffered();
                if let Some(idx) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                    if idx > cap {
                        bail!("upstream response headers exceed {cap}B cap");
                    }
                    let head = b[..idx].to_vec();
                    self.consume(idx + 4);
                    return Ok(head);
                }
                if b.len() >= cap {
                    bail!("upstream response headers exceed {cap}B cap");
                }
                if self.fill(timeout).await? == 0 {
                    bail!("upstream EOF before end of response headers");
                }
            }
        })
        .await
        .map_err(|_| anyhow!("upstream response header timeout"))?
    }

    async fn read_line_crlf(&mut self, cap: usize, idle_timeout: Duration) -> Result<Vec<u8>> {
        loop {
            let b = self.buffered();
            if let Some(idx) = b.windows(2).position(|w| w == b"\r\n") {
                if idx > cap {
                    bail!("upstream chunk line exceeds {cap}B cap");
                }
                let line = b[..idx].to_vec();
                self.consume(idx + 2);
                return Ok(line);
            }
            if b.len() >= cap {
                bail!("upstream chunk line exceeds {cap}B cap");
            }
            if self.fill(idle_timeout).await? == 0 {
                bail!("upstream EOF in chunk line");
            }
        }
    }

    async fn stream_exact<W: AsyncWrite + Unpin>(
        &mut self,
        mut need: u64,
        send: &mut W,
        idle_timeout: Duration,
    ) -> Result<()> {
        while need > 0 {
            if !self.buffered().is_empty() {
                let take = need
                    .min(self.buffered().len() as u64)
                    .min(MASQ_H3_DATA_CHUNK as u64) as usize;
                let start = self.pos;
                let end = self.pos + take;
                h3_write_data_chunk_timed(send, &self.buf[start..end], idle_timeout).await?;
                self.consume(take);
                need -= take as u64;
                continue;
            }
            if self.fill(idle_timeout).await? == 0 {
                bail!("upstream EOF before reading {need} remaining bytes");
            }
        }
        Ok(())
    }

    async fn stream_to_eof<W: AsyncWrite + Unpin>(
        &mut self,
        send: &mut W,
        idle_timeout: Duration,
    ) -> Result<()> {
        while !self.buffered().is_empty() {
            let take = self.buffered().len().min(MASQ_H3_DATA_CHUNK);
            let start = self.pos;
            let end = self.pos + take;
            h3_write_data_chunk_timed(send, &self.buf[start..end], idle_timeout).await?;
            self.consume(take);
        }
        let mut tmp = vec![0u8; MASQ_H3_DATA_CHUNK];
        loop {
            let n = tokio::time::timeout(idle_timeout, self.stream.read(&mut tmp))
                .await
                .map_err(|_| anyhow!("upstream response body idle timeout"))??;
            if n == 0 {
                break;
            }
            h3_write_data_chunk_timed(send, &tmp[..n], idle_timeout).await?;
        }
        Ok(())
    }
}

pub(crate) enum ProxyStreamErr {
    /// Failed before committing H3 response headers; caller may send 502.
    BeforeHeaders(anyhow::Error),
    /// Failed after H3 response headers were written; caller must reset stream.
    AfterHeaders(anyhow::Error),
}

/// Request body classification prepared before committing upstream headers.
pub(crate) enum H1PrefetchedBody {
    /// Request declared an explicit valid `Content-Length` header; stream exact bytes.
    Fixed(u64),
    /// Entire body was <= 16 KiB and reached EOF during initial peek.
    BufferedSmall(Vec<u8>),
    /// Body exceeds initial peek without `Content-Length`; stream chunked / H2 DATA.
    Chunked { first: Vec<u8> },
}

fn parse_req_content_length(req_headers: &[(String, String)]) -> Result<Option<u64>> {
    let mut cl: Option<u64> = None;
    for (k, v) in req_headers {
        if k.eq_ignore_ascii_case("content-length") {
            let parsed: u64 = v
                .trim()
                .parse()
                .map_err(|_| anyhow!("invalid request content-length '{v}'"))?;
            if let Some(prev) = cl {
                if prev != parsed {
                    bail!("conflicting request content-length headers");
                }
            }
            cl = Some(parsed);
        }
    }
    Ok(cl)
}

async fn prepare_proxy_body<R: AsyncRead + Unpin>(
    req_headers: &[(String, String)],
    req_body: &mut H3ReqBodyReader<'_, R>,
) -> std::result::Result<H1PrefetchedBody, H3ReqBodyErr> {
    match parse_req_content_length(req_headers) {
        Ok(Some(cl)) => Ok(H1PrefetchedBody::Fixed(cl)),
        Ok(None) => {
            let (buf, is_eof) = req_body.peek_initial(MASQ_H3_DATA_CHUNK).await?;
            if is_eof {
                Ok(H1PrefetchedBody::BufferedSmall(buf))
            } else {
                Ok(H1PrefetchedBody::Chunked { first: buf })
            }
        }
        Err(e) => Err(H3ReqBodyErr::Malformed(e)),
    }
}

async fn stream_h1_response_streaming<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    stream: &mut R,
    is_head: bool,
    send: &mut W,
    headers_committed: &std::sync::atomic::AtomicBool,
    idle_timeout: Duration,
) -> std::result::Result<(), ProxyStreamErr> {
    let mut reader = H1BufReader::new(stream);
    let mut interim_count = 0usize;
    let (status, raw_headers) = loop {
        let head_bytes = reader
            .read_until_double_crlf(MASQ_MAX_PROXY_RESP_HEADERS, MASQ_PROXY_RESP_HEADER_TIMEOUT)
            .await
            .map_err(ProxyStreamErr::BeforeHeaders)?;
        let head_str = std::str::from_utf8(&head_bytes).map_err(|_| {
            ProxyStreamErr::BeforeHeaders(anyhow!("upstream response headers not utf-8"))
        })?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| ProxyStreamErr::BeforeHeaders(anyhow!("empty upstream response")))?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(ProxyStreamErr::BeforeHeaders(anyhow!(
                "unexpected upstream HTTP version: {version}"
            )));
        }
        let code_str = parts.next().ok_or_else(|| {
            ProxyStreamErr::BeforeHeaders(anyhow!("missing upstream status code"))
        })?;
        let status: u16 = code_str.parse().map_err(|_| {
            ProxyStreamErr::BeforeHeaders(anyhow!("invalid upstream status code: {code_str}"))
        })?;
        if !(100..=599).contains(&status) {
            return Err(ProxyStreamErr::BeforeHeaders(anyhow!(
                "upstream status code out of range: {status}"
            )));
        }
        let mut raw_headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(ProxyStreamErr::BeforeHeaders(anyhow!(
                    "malformed upstream header line"
                )));
            };
            let k = k.trim();
            let v = v.trim();
            if is_http_token(k) && is_valid_header_value(v) {
                raw_headers.push((k.to_ascii_lowercase(), v.to_string()));
            }
        }
        if (100..=199).contains(&status) && status != 101 {
            interim_count += 1;
            if interim_count > 5 {
                return Err(ProxyStreamErr::BeforeHeaders(anyhow!(
                    "too many 1xx interim responses from upstream"
                )));
            }
            continue;
        }
        break (status, raw_headers);
    };

    let conn_tokens = parse_connection_tokens(&raw_headers);
    let mut is_chunked = false;
    let mut content_length: Option<u64> = None;
    for (k, v) in &raw_headers {
        if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        } else if k == "content-length" {
            let parsed: u64 = v.parse().map_err(|_| {
                ProxyStreamErr::BeforeHeaders(anyhow!("invalid upstream content-length: {v}"))
            })?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(ProxyStreamErr::BeforeHeaders(anyhow!(
                        "conflicting upstream content-length headers"
                    )));
                }
            }
            content_length = Some(parsed);
        }
    }

    let no_body = is_head || (100..=199).contains(&status) || status == 204 || status == 304;
    let mut out_headers = Vec::with_capacity(raw_headers.len() + 1);
    for (k, v) in raw_headers {
        if k.starts_with(':') || is_hop_by_hop_header(&k, &conn_tokens) {
            continue;
        }
        if k == "content-length" {
            continue;
        }
        out_headers.push((k, v));
    }
    if !is_chunked && (is_head || !no_body) {
        if let Some(cl) = content_length {
            out_headers.push(("content-length".into(), cl.to_string()));
        }
    }

    headers_committed.store(true, Ordering::Release);
    h3_write_headers(send, status, &out_headers)
        .await
        .map_err(ProxyStreamErr::AfterHeaders)?;

    if no_body {
        return Ok(());
    }

    if is_chunked {
        loop {
            let line = reader
                .read_line_crlf(4096, idle_timeout)
                .await
                .map_err(ProxyStreamErr::AfterHeaders)?;
            let line_str = std::str::from_utf8(&line)
                .map_err(|_| ProxyStreamErr::AfterHeaders(anyhow!("non-utf8 chunk size line")))?;
            let size_hex = line_str.split(';').next().unwrap_or("").trim();
            let chunk_size = u64::from_str_radix(size_hex, 16).map_err(|_| {
                ProxyStreamErr::AfterHeaders(anyhow!("invalid chunk size '{size_hex}'"))
            })?;
            if chunk_size == 0 {
                let mut trailer_lines = 0usize;
                loop {
                    let tline = reader
                        .read_line_crlf(4096, idle_timeout)
                        .await
                        .map_err(ProxyStreamErr::AfterHeaders)?;
                    if tline.is_empty() {
                        break;
                    }
                    trailer_lines += 1;
                    if trailer_lines > 64 {
                        return Err(ProxyStreamErr::AfterHeaders(anyhow!(
                            "too many chunked trailers"
                        )));
                    }
                }
                break;
            }
            reader
                .stream_exact(chunk_size, send, idle_timeout)
                .await
                .map_err(ProxyStreamErr::AfterHeaders)?;
            let crlf = reader
                .read_line_crlf(4, idle_timeout)
                .await
                .map_err(ProxyStreamErr::AfterHeaders)?;
            if !crlf.is_empty() {
                return Err(ProxyStreamErr::AfterHeaders(anyhow!(
                    "missing CRLF after chunk payload"
                )));
            }
        }
    } else if let Some(cl) = content_length {
        reader
            .stream_exact(cl, send, idle_timeout)
            .await
            .map_err(ProxyStreamErr::AfterHeaders)?;
    } else {
        reader
            .stream_to_eof(send, idle_timeout)
            .await
            .map_err(ProxyStreamErr::AfterHeaders)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_h1_exchange_prefetched<S, R, W>(
    stream: S,
    method: &str,
    full_target: &str,
    host_hdr: &str,
    req_headers: &[(String, String)],
    prefetched: H1PrefetchedBody,
    req_body: &mut H3ReqBodyReader<'_, R>,
    send: &mut W,
    proto_label: &str,
    idle_timeout: Duration,
) -> std::result::Result<(), ProxyStreamErr>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut req_head = Vec::with_capacity(512);
    req_head.extend_from_slice(method.as_bytes());
    req_head.push(b' ');
    req_head.extend_from_slice(full_target.as_bytes());
    req_head.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req_head.extend_from_slice(host_hdr.as_bytes());
    req_head.extend_from_slice(b"\r\nConnection: close\r\n");

    let conn_tokens = parse_connection_tokens(req_headers);
    for (k, v) in req_headers {
        if k.starts_with(':') {
            continue;
        }
        let lower = k.to_ascii_lowercase();
        if lower == "host"
            || lower == "content-length"
            || is_hop_by_hop_header(&lower, &conn_tokens)
        {
            continue;
        }
        if !is_http_token(&lower) || !is_valid_header_value(v) {
            continue;
        }
        req_head.extend_from_slice(lower.as_bytes());
        req_head.extend_from_slice(b": ");
        req_head.extend_from_slice(v.as_bytes());
        req_head.extend_from_slice(b"\r\n");
    }
    // Emit strictly either Content-Length OR Transfer-Encoding: chunked (never both).
    match &prefetched {
        H1PrefetchedBody::Fixed(cl) => {
            req_head.extend_from_slice(format!("content-length: {cl}\r\n").as_bytes());
        }
        H1PrefetchedBody::BufferedSmall(buf) => {
            if !buf.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
                req_head.extend_from_slice(format!("content-length: {}\r\n", buf.len()).as_bytes());
            }
        }
        H1PrefetchedBody::Chunked { .. } => {
            req_head.extend_from_slice(b"transfer-encoding: chunked\r\n");
        }
    }
    req_head.extend_from_slice(b"\r\n");

    let (mut up_rd, mut up_wr) = tokio::io::split(stream);
    write_all_timed_dur(
        &mut up_wr,
        &req_head,
        &format!("proxy {proto_label} head"),
        idle_timeout,
    )
    .await
    .map_err(ProxyStreamErr::BeforeHeaders)?;
    drop(req_head);

    let is_head = method == "HEAD";
    let headers_committed = std::sync::atomic::AtomicBool::new(false);

    let upload_fut = async {
        match prefetched {
            H1PrefetchedBody::Fixed(expected_cl) => {
                let mut sent: u64 = 0;
                let mut buf = vec![0u8; MASQ_H3_DATA_CHUNK];
                loop {
                    let n = req_body
                        .next_chunk(&mut buf)
                        .await
                        .map_err(|e| anyhow!("proxy {proto_label} read req body: {e:?}"))?;
                    if n == 0 {
                        break;
                    }
                    sent = sent
                        .checked_add(n as u64)
                        .ok_or_else(|| anyhow!("request body length overflow"))?;
                    if sent > expected_cl {
                        bail!("request body exceeded declared content-length {expected_cl}");
                    }
                    write_all_timed_dur(
                        &mut up_wr,
                        &buf[..n],
                        &format!("proxy {proto_label} body"),
                        idle_timeout,
                    )
                    .await?;
                }
                if sent != expected_cl {
                    bail!("request body truncated: got {sent}B, declared {expected_cl}B");
                }
            }
            H1PrefetchedBody::BufferedSmall(buf) => {
                if !buf.is_empty() {
                    write_all_timed_dur(
                        &mut up_wr,
                        &buf,
                        &format!("proxy {proto_label} body"),
                        idle_timeout,
                    )
                    .await?;
                }
            }
            H1PrefetchedBody::Chunked { first } => {
                if !first.is_empty() {
                    let hdr = format!("{:x}\r\n", first.len());
                    write_all_timed_dur(
                        &mut up_wr,
                        hdr.as_bytes(),
                        &format!("proxy {proto_label} chunk hdr"),
                        idle_timeout,
                    )
                    .await?;
                    write_all_timed_dur(
                        &mut up_wr,
                        &first,
                        &format!("proxy {proto_label} chunk"),
                        idle_timeout,
                    )
                    .await?;
                    write_all_timed_dur(
                        &mut up_wr,
                        b"\r\n",
                        &format!("proxy {proto_label} chunk crlf"),
                        idle_timeout,
                    )
                    .await?;
                }
                let mut buf = vec![0u8; MASQ_H3_DATA_CHUNK];
                loop {
                    let n = req_body
                        .next_chunk(&mut buf)
                        .await
                        .map_err(|e| anyhow!("proxy {proto_label} read req body: {e:?}"))?;
                    if n == 0 {
                        break;
                    }
                    let hdr = format!("{n:x}\r\n");
                    write_all_timed_dur(
                        &mut up_wr,
                        hdr.as_bytes(),
                        &format!("proxy {proto_label} chunk hdr"),
                        idle_timeout,
                    )
                    .await?;
                    write_all_timed_dur(
                        &mut up_wr,
                        &buf[..n],
                        &format!("proxy {proto_label} chunk"),
                        idle_timeout,
                    )
                    .await?;
                    write_all_timed_dur(
                        &mut up_wr,
                        b"\r\n",
                        &format!("proxy {proto_label} chunk crlf"),
                        idle_timeout,
                    )
                    .await?;
                }
                write_all_timed_dur(
                    &mut up_wr,
                    b"0\r\n\r\n",
                    &format!("proxy {proto_label} chunk end"),
                    idle_timeout,
                )
                .await?;
            }
        }
        tokio::time::timeout(idle_timeout, up_wr.flush())
            .await
            .map_err(|_| anyhow!("proxy {proto_label} flush timeout"))?
            .map_err(|e| anyhow!("proxy {proto_label} flush: {e}"))?;
        Ok::<(), anyhow::Error>(())
    };

    let resp_fut =
        stream_h1_response_streaming(&mut up_rd, is_head, send, &headers_committed, idle_timeout);

    tokio::pin!(upload_fut);
    tokio::pin!(resp_fut);
    let mut upload_done = false;
    loop {
        if upload_done {
            return resp_fut.await;
        }
        tokio::select! {
            biased;
            r = &mut resp_fut => {
                return r;
            }
            u = &mut upload_fut => {
                match u {
                    Ok(()) => upload_done = true,
                    Err(e) => {
                        return Err(if headers_committed.load(Ordering::Acquire) {
                            ProxyStreamErr::AfterHeaders(e)
                        } else {
                            ProxyStreamErr::BeforeHeaders(e)
                        });
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn masquerade_proxy_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    target: &Hy2ProxyTarget,
    rewrite_host: bool,
    method: &str,
    path: &str,
    authority: &str,
    req_headers: &[(String, String)],
    prefetched: H1PrefetchedBody,
    req_body: &mut H3ReqBodyReader<'_, R>,
    send: &mut W,
) -> std::result::Result<(), ProxyStreamErr> {
    if !is_http_token(method) {
        return Err(ProxyStreamErr::BeforeHeaders(anyhow!(
            "invalid HTTP method"
        )));
    }
    if path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ProxyStreamErr::BeforeHeaders(anyhow!(
            "invalid request path"
        )));
    }
    if target.https {
        let tls_cfg = crate::hy2_masq_h2::masquerade_https_client_config()
            .map_err(ProxyStreamErr::BeforeHeaders)?;
        crate::hy2_masq_h2::proxy_https_dual_stack(
            crate::hy2_masq_h2::MasqH2Pool::global(),
            tls_cfg,
            target,
            rewrite_host,
            method,
            path,
            authority,
            req_headers,
            prefetched,
            req_body,
            send,
            MASQ_STREAM_IDLE_TIMEOUT,
        )
        .await
    } else {
        let full_target = join_proxy_target(target, path);
        let host_hdr = if rewrite_host {
            target.authority.as_str()
        } else if !authority.is_empty() && is_valid_header_value(authority) {
            authority
        } else if let Some(h) = header_get(req_headers, "host").filter(|h| is_valid_header_value(h))
        {
            h
        } else {
            target.authority.as_str()
        };
        let tcp = crate::hy2_masq_h2::connect_proxy_tcp(target)
            .await
            .map_err(ProxyStreamErr::BeforeHeaders)?;
        proxy_h1_exchange_prefetched(
            tcp,
            method,
            &full_target,
            host_hdr,
            req_headers,
            prefetched,
            req_body,
            send,
            "http",
            MASQ_STREAM_IDLE_TIMEOUT,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn masquerade_write_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    cfg: &Hy2MasqueradeRuntime,
    method: &str,
    path: &str,
    authority: &str,
    req_headers: &[(String, String)],
    req_body: &mut H3ReqBodyReader<'_, R>,
    send: &mut W,
) -> std::result::Result<(), MasqWriteErr> {
    match cfg {
        Hy2MasqueradeRuntime::String {
            status_code,
            headers,
            content,
        } => {
            if let Err(H3ReqBodyErr::Malformed(e)) = req_body.discard_all().await {
                tracing::debug!("hy2 masquerade malformed request body: {e}");
                return h3_write_plain_response(send, 400, b"Bad Request\n", method == "HEAD")
                    .await;
            }
            let is_head = method == "HEAD";
            let mut out_headers = headers.clone();
            let has_cl = out_headers.iter().any(|(k, _)| k == "content-length");
            let no_body_status =
                (100..=199).contains(status_code) || *status_code == 204 || *status_code == 304;
            if !has_cl && (!no_body_status || !content.is_empty()) {
                out_headers.push(("content-length".into(), content.len().to_string()));
            }
            let body = if is_head || (no_body_status && content.is_empty()) {
                &[][..]
            } else {
                content.as_bytes()
            };
            h3_write_full_response(send, *status_code, &out_headers, body).await
        }
        #[cfg(unix)]
        Hy2MasqueradeRuntime::File(root) => {
            if let Err(H3ReqBodyErr::Malformed(e)) = req_body.discard_all().await {
                tracing::debug!("hy2 masquerade malformed request body: {e}");
                return h3_write_plain_response(send, 400, b"Bad Request\n", method == "HEAD")
                    .await;
            }
            Box::pin(masquerade_file_stream(root, method, path, req_headers, send)).await
        }
        Hy2MasqueradeRuntime::Proxy {
            target,
            rewrite_host,
        } => {
            let prefetched = match prepare_proxy_body(req_headers, req_body).await {
                Ok(p) => p,
                Err(H3ReqBodyErr::Malformed(e)) => {
                    tracing::debug!("hy2 masquerade malformed proxy request body: {e}");
                    return h3_write_plain_response(send, 400, b"Bad Request\n", method == "HEAD")
                        .await;
                }
            };
            match Box::pin(masquerade_proxy_stream(
                target,
                *rewrite_host,
                method,
                path,
                authority,
                req_headers,
                prefetched,
                req_body,
                send,
            ))
            .await
            {
                Ok(()) => Ok(()),
                Err(ProxyStreamErr::BeforeHeaders(e)) => {
                    tracing::debug!("hy2 masquerade proxy failed before headers: {e}");
                    h3_write_plain_response(send, 502, b"Bad Gateway\n", method == "HEAD").await
                }
                Err(ProxyStreamErr::AfterHeaders(e)) => {
                    tracing::debug!("hy2 masquerade proxy failed mid-stream: {e}");
                    Err(MasqWriteErr::MidStream)
                }
            }
        }
    }
}

#[derive(Debug)]
pub(crate) enum H3ReqBodyErr {
    Malformed(anyhow::Error),
}

/// Incremental streaming HTTP/3 request body reader.
/// Yields DATA (0x00) payload chunks directly without buffering the whole request body,
/// while enforcing per-chunk idle timeouts and bounded skipping of non-DATA / GREASE frames.
pub(crate) struct H3ReqBodyReader<'a, R> {
    r: &'a mut R,
    cur_data_rem: u64,
    skipped_seen: usize,
    eof: bool,
    idle_timeout: Duration,
}

impl<'a, R: AsyncRead + Unpin> H3ReqBodyReader<'a, R> {
    pub(crate) fn new(r: &'a mut R, idle_timeout: Duration) -> Self {
        Self {
            r,
            cur_data_rem: 0,
            skipped_seen: 0,
            eof: false,
            idle_timeout,
        }
    }

    pub(crate) async fn next_chunk(&mut self, buf: &mut [u8]) -> std::result::Result<usize, H3ReqBodyErr> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.eof {
                return Ok(0);
            }
            if self.cur_data_rem > 0 {
                let want = self.cur_data_rem.min(buf.len() as u64) as usize;
                let n = tokio::time::timeout(self.idle_timeout, self.r.read(&mut buf[..want]))
                    .await
                    .map_err(|_| {
                        H3ReqBodyErr::Malformed(anyhow!("h3 request body read idle timeout"))
                    })?
                    .map_err(|e| H3ReqBodyErr::Malformed(anyhow!("h3 data read: {e}")))?;
                if n == 0 {
                    return Err(H3ReqBodyErr::Malformed(anyhow!(
                        "unexpected EOF inside h3 DATA frame"
                    )));
                }
                self.cur_data_rem -= n as u64;
                return Ok(n);
            }

            let ty = tokio::time::timeout(self.idle_timeout, read_varint_opt(self.r))
                .await
                .map_err(|_| {
                    H3ReqBodyErr::Malformed(anyhow!("h3 request frame idle timeout"))
                })?
                .map_err(H3ReqBodyErr::Malformed)?;
            let Some(ty) = ty else {
                self.eof = true;
                return Ok(0);
            };
            let len = tokio::time::timeout(self.idle_timeout, read_varint(self.r))
                .await
                .map_err(|_| {
                    H3ReqBodyErr::Malformed(anyhow!("h3 request frame length idle timeout"))
                })?
                .map_err(H3ReqBodyErr::Malformed)?;
            if ty == 0x00 {
                self.cur_data_rem = len;
            } else {
                if len > MASQ_MAX_UNKNOWN_FRAME {
                    return Err(H3ReqBodyErr::Malformed(anyhow!(
                        "h3 non-data frame too large: {len}"
                    )));
                }
                let len_usize = len as usize;
                if self
                    .skipped_seen
                    .checked_add(len_usize)
                    .is_none_or(|n| n > MASQ_MAX_SKIP_BYTES)
                {
                    return Err(H3ReqBodyErr::Malformed(anyhow!(
                        "h3 skipped non-data bytes exceed cap"
                    )));
                }
                let mut scratch = vec![0u8; 16 * 1024];
                let mut rem = len_usize;
                while rem > 0 {
                    let want = rem.min(scratch.len());
                    tokio::time::timeout(self.idle_timeout, self.r.read_exact(&mut scratch[..want]))
                        .await
                        .map_err(|_| {
                            H3ReqBodyErr::Malformed(anyhow!("h3 non-data skip idle timeout"))
                        })?
                        .map_err(|e| H3ReqBodyErr::Malformed(anyhow!("h3 frame skip: {e}")))?;
                    rem -= want;
                }
                self.skipped_seen += len_usize;
            }
        }
    }

    pub(crate) async fn discard_all(&mut self) -> std::result::Result<(), H3ReqBodyErr> {
        let mut scratch = vec![0u8; 16 * 1024];
        while self.next_chunk(&mut scratch).await? > 0 {}
        Ok(())
    }

    pub(crate) async fn peek_initial(
        &mut self,
        max_peek: usize,
    ) -> std::result::Result<(Vec<u8>, bool), H3ReqBodyErr> {
        let mut out = Vec::new();
        let mut tmp = vec![0u8; 4096];
        while out.len() < max_peek {
            let want = (max_peek - out.len()).min(tmp.len());
            let n = self.next_chunk(&mut tmp[..want]).await?;
            if n == 0 {
                return Ok((out, true));
            }
            out.extend_from_slice(&tmp[..n]);
        }
        Ok((out, false))
    }
}

/// Serve one masquerade HTTP/3 request under a concurrency semaphore permit.
/// Fast-rejects with 503 Service Unavailable when all permits are busy before
/// reading the request body or touching disk/upstream.
#[allow(clippy::too_many_arguments)]
async fn serve_masquerade_h3_stream<R, W>(
    sem: &Arc<tokio::sync::Semaphore>,
    masq: &Hy2MasqueradeRuntime,
    method: &str,
    path: &str,
    authority: &str,
    headers: &[(String, String)],
    recv: &mut R,
    send: &mut W,
    masquerade_active: Option<&Arc<std::sync::atomic::AtomicBool>>,
) -> std::result::Result<(), MasqStreamErr>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Ok(_permit) = sem.clone().try_acquire_owned() else {
        let body = b"Service Unavailable\n";
        let resp_headers = vec![
            ("content-type".into(), "text/plain; charset=utf-8".into()),
            ("content-length".into(), body.len().to_string()),
            ("retry-after".into(), "1".into()),
        ];
        let send_body = if method == "HEAD" { &[][..] } else { body };
        let _ = h3_write_full_response(send, 503, &resp_headers, send_body).await;
        return Err(MasqStreamErr::Overloaded);
    };
    if let Some(flag) = masquerade_active {
        flag.store(true, Ordering::Relaxed);
    }
    let mut body_reader = H3ReqBodyReader::new(recv, MASQ_STREAM_IDLE_TIMEOUT);
    masquerade_write_response(
        masq,
        method,
        path,
        authority,
        headers,
        &mut body_reader,
        send,
    )
    .await
    .map_err(|_| MasqStreamErr::MidStream)
}

/// Per-connection server negotiation inputs (see hy2_server_negotiate).
#[derive(Clone)]
struct Hy2ServerNego {
    up_mbps: u64,
    down_mbps: u64,
    ignore_client_bandwidth: bool,
    cc: Arc<Hy2CcState>,
}

#[allow(clippy::too_many_arguments)]
async fn hy2_serve_conn(
    tag: Arc<str>,
    conn: quinn::Connection,
    passwords: Arc<Vec<String>>,
    tcp_dial: TcpDialer,
    udp_dial: UdpDialer,
    pending: Option<tokio::sync::OwnedSemaphorePermit>,
    nego: Hy2ServerNego,
    masquerade: Option<Arc<Hy2MasqueradeRuntime>>,
) {
    let authed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let masquerade_active = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let activity = ConnActivity::new();
    spawn_auth_deadline(&conn, &authed, Some(&masquerade_active), pending);
    spawn_conn_watchdog(
        tag.clone(),
        &conn,
        &authed,
        Some(&masquerade_active),
        &activity,
    );
    spawn_hy2_cc_stats_sampler("server", tag.clone(), &conn, Some(nego.cc.clone()));
    // datagram 转发: capped + idle-reaped session table, each
    // session with its own reply pump (datagram loop never blocks
    // 5s waiting for one session's reply). Pacing is handled in
    // quinn-proto's transport Pacer via Brutal::pacing_rate().
    {
        let conn = conn.clone();
        let authed = authed.clone();
        let activity = activity.clone();
        let udp_dial = udp_dial.clone();
        let sessions: ServerUdpSessions<u32> = Arc::new(Mutex::new(HashMap::new()));
        spawn_server_udp_reaper(&conn, &sessions);
        tokio::spawn(async move {
            while let Ok(dgram) = conn.read_datagram().await {
                if !authed.load(Ordering::Relaxed) {
                    continue;
                }
                let Some((sid, addr, payload)) = hy2_udp_decode(&dgram) else {
                    continue;
                };
                activity.touch();
                let reply_conn = conn.clone();
                let reply_sessions = sessions.clone();
                let reply_activity = activity.clone();
                server_udp_session(
                    &sessions,
                    sid,
                    addr.clone(),
                    payload.to_vec(),
                    &udp_dial,
                    move |reply_sess, sess_activity| {
                        crate::transport::AbortOnDrop(tokio::spawn(async move {
                            while let Ok((src, data)) = reply_sess.recv().await {
                                sess_activity.touch();
                                reply_activity.touch();
                                let out = hy2_udp_encode(sid, 0, &src, &data);
                                if reply_conn.send_datagram(bytes::Bytes::from(out)).is_err() {
                                    break;
                                }
                            }
                            server_udp_remove_if(&reply_sessions, &sid, &reply_sess).await;
                        }))
                    },
                )
                .await;
            }
            sessions.lock().await.clear();
        });
    }
    // uni streams（control 等）直接丢弃
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut uni) = conn.accept_uni().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(Ok(Some(_))) =
                        tokio::time::timeout(Duration::from_secs(900), uni.read(&mut buf)).await
                    {
                    }
                });
            }
        });
    }
    // H3 control stream + SETTINGS：声明 QPACK 动态表容量 0，
    // 要求客户端只用静态表/literal（与本端解码能力一致）
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            if let Some(mut uni) = open_uni_best_effort(&conn).await {
                let mut buf = Vec::new();
                put_varint(&mut buf, 0x00); // control stream
                let mut settings = Vec::new();
                put_varint(&mut settings, 0x01); // QPACK_MAX_TABLE_CAPACITY
                put_varint(&mut settings, 0);
                put_varint(&mut settings, 0x07); // QPACK_BLOCKED_STREAMS
                put_varint(&mut settings, 0);
                put_varint(&mut settings, 0x06); // MAX_FIELD_SECTION_SIZE
                put_varint(&mut settings, 1 << 20);
                buf.extend_from_slice(&h3_frame(0x04, &settings));
                let _ = write_all_timed(&mut uni, &buf, "uni").await;
                // 保持 control stream 打开直到连接关闭 (pending
                // forever would leak the task + connection handle).
                conn.closed().await;
                drop(uni);
            }
        });
    }
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        activity.touch();
        let passwords = passwords.clone();
        let tcp_dial = tcp_dial.clone();
        let authed = authed.clone();
        let masquerade_active = masquerade_active.clone();
        let masquerade = masquerade.clone();
        let activity = activity.clone();
        let nego = nego.clone();
        tokio::spawn(async move {
            // 首字节区分：H3 HEADERS 帧 0x01 vs hy2 TCP 请求 varint 0x401(编码 0x44 0x01)
            // Bounded head read: an authed peer opening streams and
            // never sending must not pin stream tasks.
            let first = match tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, recv.read_u8()).await {
                Ok(Ok(b)) => b,
                _ => return,
            };
            if first == 0x01 {
                // H3 请求（auth 或 masquerade）
                let len = match tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, read_varint(&mut recv))
                    .await
                {
                    Ok(Ok(len)) if len <= 1 << 20 => len,
                    _ => return,
                };
                let mut payload = Vec::with_capacity((len as usize).min(8192));
                if tokio::time::timeout(
                    QUIC_STREAM_IO_TIMEOUT,
                    (&mut recv).take(len).read_to_end(&mut payload),
                )
                .await
                .map(|r| r.is_err() || payload.len() != len as usize)
                .unwrap_or(true)
                {
                    return;
                }
                let decoded_headers = qpack_decode(&payload);
                drop(payload);
                let headers = match decoded_headers {
                    Ok(h) => h,
                    Err(e) => {
                        tracing::warn!("hy2 h3 qpack decode failed: {e}");
                        if masquerade.is_some() {
                            let _ =
                                h3_write_plain_response(&mut send, 400, b"Bad Request\n", false)
                                    .await;
                            let _ = send.finish();
                            return;
                        }
                        Vec::new()
                    }
                };
                tracing::debug!("hy2 auth/h3 headers: {headers:?}");
                let path = header_get(&headers, ":path").unwrap_or("");
                let auth = header_get(&headers, "hysteria-auth").unwrap_or("");
                let client_cc_rx = header_get(&headers, "hysteria-cc-rx")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                let decision = hy2_server_negotiate(
                    nego.up_mbps,
                    nego.down_mbps,
                    nego.ignore_client_bandwidth,
                    client_cc_rx,
                );
                // Check Hysteria2 auth first on every H3 request so normal
                // auth succeeds identically even if masquerade is configured.
                let ok = path == "/auth" && passwords.iter().any(|p| p == auth) && !decision.reject;
                if ok {
                    authed.store(true, Ordering::Relaxed);
                    // Per-connection send rate takes effect only
                    // after successful auth + negotiation.
                    nego.cc.set(decision.send_rate_bps);
                }
                if ok || masquerade.is_none() {
                    let status = if ok { "233" } else { "404" };
                    // Auth response: Hysteria-CC-RX (server receive
                    // bytes/s, 0 = unlimited, "auto" = use BBR),
                    // Hysteria-UDP, padding.
                    let resp = h3_frame(
                        0x01,
                        &qpack_encode(&[
                            (":status".into(), status.into()),
                            ("hysteria-cc-rx".into(), decision.reply_cc_rx.clone()),
                            ("hysteria-udp".into(), "true".into()),
                            ("hysteria-padding".into(), "x".repeat(64)),
                        ]),
                    );
                    let _ = write_all_timed(&mut send, &resp, "resp").await;
                    // 保持 auth stream 打开直到客户端关闭
                    let mut buf = [0u8; 1024];
                    while let Ok(Ok(Some(_))) =
                        tokio::time::timeout(Duration::from_secs(900), recv.read(&mut buf)).await
                    {
                    }
                } else if let Some(masq) = masquerade.as_ref() {
                    let _guard = StreamActivityGuard::new(&activity);
                    let method = header_get(&headers, ":method").unwrap_or("GET");
                    let authority = header_get(&headers, ":authority").unwrap_or("");
                    match serve_masquerade_h3_stream(
                        masquerade_request_semaphore(),
                        masq,
                        method,
                        path,
                        authority,
                        &headers,
                        &mut recv,
                        &mut send,
                        Some(&masquerade_active),
                    )
                    .await
                    {
                        Ok(()) => {
                            let _ = send.finish();
                        }
                        Err(MasqStreamErr::Overloaded) => {
                            let _ = recv.stop(0x0100u32.into());
                            let _ = send.finish();
                        }
                        Err(MasqStreamErr::MidStream) => {
                            let _ = send.reset(0x0102u32.into());
                        }
                    }
                }
            } else {
                // hy2 TCP 请求：已读首字节，需拼回 varint。
                // Whole head under one deadline with length caps:
                // unbounded alen/pad allocations from a peer
                // varint are an OOM/panic vector.
                let dest = match tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, async {
                    let mut head = vec![first];
                    let need = varint_len(first);
                    while head.len() < need {
                        head.push(recv.read_u8().await.map_err(|e| anyhow!("{e}"))?);
                    }
                    let (ty, _) = get_varint(&head).ok_or_else(|| anyhow!("bad varint"))?;
                    if ty != HY2_TCP_REQUEST {
                        bail!("bad hy2 tcp request type");
                    }
                    let alen = read_varint(&mut recv).await?;
                    if alen > 1024 {
                        bail!("hy2 tcp addr too long");
                    }
                    let mut abuf = vec![0u8; alen as usize];
                    recv.read_exact(&mut abuf)
                        .await
                        .map_err(|e| anyhow!("{e}"))?;
                    let pad = read_varint(&mut recv).await?;
                    if pad > 65536 {
                        bail!("hy2 tcp padding too long");
                    }
                    if pad > 0 {
                        let mut p = vec![0u8; pad as usize];
                        recv.read_exact(&mut p).await.map_err(|e| anyhow!("{e}"))?;
                    }
                    parse_host_port(&String::from_utf8_lossy(&abuf))
                })
                .await
                {
                    Ok(Ok(dest)) if authed.load(Ordering::Relaxed) => dest,
                    _ => {
                        let _ = write_all_timed(&mut send, &[1, 0, 0], "hy2 tcp resp").await;
                        return;
                    }
                };
                match tcp_dial(dest).await {
                    Ok(upstream) => {
                        let _ = write_all_timed(&mut send, &[0, 0, 0], "hy2 tcp resp").await; // status ok
                        activity.stream_started();
                        relay_bidi(send, recv, upstream).await;
                        activity.stream_ended();
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        let mut resp = vec![1u8];
                        put_varint(&mut resp, msg.len() as u64);
                        resp.extend_from_slice(msg.as_bytes());
                        resp.push(0);
                        let _ = write_all_timed(&mut send, &resp, "resp").await;
                    }
                }
            }
        });
    }
    // Connection closed (peer close, idle watchdog, auth deadline):
    // log once per connection with tag + peer + close reason + activity
    // state so production disconnects can be attributed without
    // per-packet logs.
    log_server_conn_closed(
        "hy2",
        &tag,
        &conn,
        authed.load(Ordering::Relaxed),
        &activity,
    );
    // Stream/datagram tasks drain on their own; return freed pages.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        trim_allocator();
    });
}

// ---------- TUIC v5 ----------

fn tuic_token(conn: &quinn::Connection, uuid: &[u8; 16], password: &str) -> [u8; 32] {
    // TUIC v5 规范：TLS exporter，label=UUID 字节，context=原始密码
    let mut token = [0u8; 32];
    let _ = conn.export_keying_material(&mut token, uuid, password.as_bytes());
    token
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
    conn: Mutex<Option<Arc<TuicConnState>>>,
    connecting: Mutex<()>,
    next_assoc: AtomicU16,
}

/// Everything owned by one tuic QUIC connection (see
/// Hy2ConnState): UDP routes are per-connection, never shared
/// across a reconnect.
struct TuicConnState {
    conn: quinn::Connection,
    udp_routes: UdpRoutes<u16>,
}
impl CachedConnState for TuicConnState {
    fn conn(&self) -> &quinn::Connection {
        &self.conn
    }
}

impl TuicOutbound {
    async fn connection(&self) -> Result<Arc<TuicConnState>> {
        if let Some(c) = self.conn.lock().await.as_ref() {
            if c.conn.close_reason().is_none() {
                return Ok(c.clone());
            }
        }
        let _connecting = self.connecting.lock().await;
        if let Some(c) = self.conn.lock().await.as_ref() {
            if c.conn.close_reason().is_none() {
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
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            endpoint
                .connect_with(self.client_cfg.clone(), addr, &self.sni)
                .map_err(|e| anyhow!("tuic connect: {e}"))?,
        )
        .await
        .map_err(|_| anyhow!("tuic handshake timeout"))?
        .map_err(|e| anyhow!("tuic handshake: {e}"))?;
        // Authenticate uni stream (fresh unshared conn)
        let mut uni = match open_uni_timed(&conn).await {
            Ok(u) => u,
            Err(f) => return Err(fresh_open_fail(&conn, f)),
        };
        let mut buf = vec![5u8, 0u8];
        buf.extend_from_slice(&self.uuid);
        buf.extend_from_slice(&tuic_token(&conn, &self.uuid, &self.password));
        if let Err(e) = write_all_timed(&mut uni, &buf, "tuic auth").await {
            conn.close(0u32.into(), b"tuic auth write failed");
            return Err(e);
        }
        let _ = uni.finish();
        // UDP reply dispatchers for THIS connection (uni stream
        // Packet + datagram): route by assoc id to each session's
        // own receiver; a stalled session drops its datagram
        // instead of blocking dispatch for everyone.
        let udp_routes: UdpRoutes<u16> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        {
            let conn2 = conn.clone();
            let routes = udp_routes.clone();
            tokio::spawn(async move {
                while let Ok(mut uni) = conn2.accept_uni().await {
                    let routes = routes.clone();
                    tokio::spawn(async move {
                        let mut head = [0u8; 8];
                        // Bounded head/body read: a peer that opens
                        // a uni stream and drips must not pin it.
                        let read = async {
                            uni.read_exact(&mut head).await.map_err(io::Error::other)?;
                            if head[0] != 5 || head[1] != 2 {
                                return Ok::<_, io::Error>(None);
                            }
                            let rest = uni.read_to_end(65536).await.map_err(io::Error::other)?;
                            Ok(Some(rest))
                        };
                        let rest = match tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, read).await {
                            Ok(Ok(Some(rest))) => rest,
                            _ => return,
                        };
                        let assoc = u16::from_be_bytes([head[2], head[3]]);
                        if let Some((addr, n)) = tuic_parse_addr(&rest) {
                            udp_route_dispatch(&routes, &assoc, addr, rest[n..].to_vec());
                        }
                    });
                }
            });
        }
        {
            let conn2 = conn.clone();
            let routes = udp_routes.clone();
            tokio::spawn(async move {
                while let Ok(dgram) = conn2.read_datagram().await {
                    if dgram.len() < 8 || dgram[0] != 5 || dgram[1] != 2 {
                        continue;
                    }
                    let assoc = u16::from_be_bytes([dgram[2], dgram[3]]);
                    if let Some((addr, n)) = tuic_parse_addr(&dgram[8..]) {
                        udp_route_dispatch(&routes, &assoc, addr, dgram[8 + n..].to_vec());
                    }
                }
                routes.lock().unwrap_or_else(|e| e.into_inner()).clear();
            });
        }
        let state = Arc::new(TuicConnState { conn, udp_routes });
        *self.conn.lock().await = Some(state.clone());
        Ok(state)
    }
}

struct TuicUdpSession {
    state: Arc<TuicConnState>,
    assoc: u16,
    pkt: AtomicU16,
    native: bool,
    rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
}
impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        udp_route_unregister(&self.state.udp_routes, &self.assoc);
    }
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
            self.state
                .conn
                .send_datagram(bytes::Bytes::from(buf))
                .map_err(|e| anyhow!("tuic udp send: {e}"))
        } else {
            // Shared connection: a failed packet stream must not
            // close it. If truly dead, close_reason is set and the
            // next connection() call rebuilds the cache entry.
            let mut uni = match open_uni_timed(&self.state.conn).await {
                Ok(u) => u,
                Err(f) => return Err(f.into_error()),
            };
            write_all_timed(&mut uni, &buf, "tuic udp packet").await?;
            let _ = uni.finish();
            Ok(())
        }
    }
    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow!("tuic udp closed"))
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
        let state = self.connection().await?;
        let conn = &state.conn;
        let (mut send, recv) = match open_bi_timed(conn).await {
            Ok(pair) => pair,
            Err(f) => return Err(shared_open_fail(&self.conn, conn, f).await),
        };
        let mut buf = vec![5u8, 1u8];
        tuic_write_addr(&mut buf, dest);
        if let Err(e) = write_all_timed(&mut send, &buf, "tuic connect").await {
            evict_if_dead(&self.conn, conn).await;
            return Err(e);
        }
        Ok(box_quic_state(state, send, recv))
    }
    async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let state = self.connection().await?;
        let mut attempt = 0;
        let (assoc, rx) = loop {
            let assoc = self.next_assoc.fetch_add(1, Ordering::Relaxed);
            match udp_route_register(&state.udp_routes, assoc) {
                Ok(rx) => break (assoc, rx),
                Err(e) => {
                    attempt += 1;
                    if attempt >= 1024 {
                        return Err(e);
                    }
                }
            }
        };
        Ok(Box::new(TuicUdpSession {
            state,
            assoc,
            pkt: AtomicU16::new(0),
            native: self.udp_native,
            rx: Mutex::new(rx),
        }))
    }
}

async fn tuic_serve_conn(
    tag: Arc<str>,
    conn: quinn::Connection,
    users: Arc<Vec<([u8; 16], String)>>,
    tcp_dial: TcpDialer,
    udp_dial: UdpDialer,
    pending: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let authed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let activity = ConnActivity::new();
    spawn_auth_deadline(&conn, &authed, None, pending);
    spawn_conn_watchdog(tag.clone(), &conn, &authed, None, &activity);
    let udp_sessions: ServerUdpSessions<u16> = Arc::new(Mutex::new(HashMap::new()));
    spawn_server_udp_reaper(&conn, &udp_sessions);
    // 处理一个 Packet 包并回包（uni 或 datagram 形态由 native 决定）
    async fn tuic_handle_packet(
        conn: &quinn::Connection,
        sessions: &ServerUdpSessions<u16>,
        udp_dial: &UdpDialer,
        buf: &[u8],
        native: bool,
        conn_activity: &Arc<ConnActivity>,
    ) {
        if buf.len() < 8 {
            return;
        }
        let assoc = u16::from_be_bytes([buf[2], buf[3]]);
        let Some((addr, n)) = tuic_parse_addr(&buf[8..]) else {
            return;
        };
        let payload = buf[8 + n..].to_vec();
        let reply_conn = conn.clone();
        let reply_sessions = sessions.clone();
        let reply_activity = conn_activity.clone();
        server_udp_session(
            sessions,
            assoc,
            addr.clone(),
            payload,
            udp_dial,
            move |reply_sess, sess_activity| {
                crate::transport::AbortOnDrop(tokio::spawn(async move {
                    while let Ok((src, data)) = reply_sess.recv().await {
                        sess_activity.touch();
                        reply_activity.touch();
                        let mut out = vec![5u8, 2u8];
                        out.extend_from_slice(&assoc.to_be_bytes());
                        out.extend_from_slice(&0u16.to_be_bytes());
                        out.push(1);
                        out.push(0);
                        tuic_write_addr(&mut out, &src);
                        out.extend_from_slice(&data);
                        if native {
                            if reply_conn.send_datagram(bytes::Bytes::from(out)).is_err() {
                                break;
                            }
                        } else if let Some(mut uni) = open_uni_best_effort(&reply_conn).await {
                            if write_all_timed(&mut uni, &out, "tuic udp reply")
                                .await
                                .is_err()
                            {
                                break;
                            }
                            let _ = uni.finish();
                        } else {
                            break;
                        }
                    }
                    server_udp_remove_if(&reply_sessions, &assoc, &reply_sess).await;
                }))
            },
        )
        .await;
    }
    {
        let conn = conn.clone();
        let authed = authed.clone();
        let activity = activity.clone();
        let sessions = udp_sessions.clone();
        let udp_dial = udp_dial.clone();
        tokio::spawn(async move {
            while let Ok(dgram) = conn.read_datagram().await {
                activity.touch();
                if authed.load(Ordering::Relaxed)
                    && dgram.len() >= 2
                    && dgram[0] == 5
                    && dgram[1] == 2
                {
                    tuic_handle_packet(&conn, &sessions, &udp_dial, &dgram, true, &activity).await;
                }
            }
        });
    }
    {
        let conn = conn.clone();
        let authed = authed.clone();
        let activity = activity.clone();
        let users = users.clone();
        let sessions = udp_sessions.clone();
        let udp_dial = udp_dial.clone();
        tokio::spawn(async move {
            while let Ok(mut uni) = conn.accept_uni().await {
                activity.touch();
                let conn = conn.clone();
                let authed = authed.clone();
                let users = users.clone();
                let sessions = sessions.clone();
                let udp_dial = udp_dial.clone();
                let activity = activity.clone();
                tokio::spawn(async move {
                    let mut head = [0u8; 2];
                    if tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, uni.read_exact(&mut head))
                        .await
                        .map(|r| r.is_err())
                        .unwrap_or(true)
                        || head[0] != 5
                    {
                        return;
                    }
                    match head[1] {
                        0 => {
                            // Authenticate
                            let mut rest = [0u8; 48];
                            if tokio::time::timeout(
                                QUIC_STREAM_IO_TIMEOUT,
                                uni.read_exact(&mut rest),
                            )
                            .await
                            .map(|r| r.is_err())
                            .unwrap_or(true)
                            {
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
                            let rest = match tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, async {
                                uni.read_exact(&mut h)
                                    .await
                                    .map_err(|e| io::Error::other(e.to_string()))?;
                                uni.read_to_end(65536)
                                    .await
                                    .map_err(|e| io::Error::other(e.to_string()))
                            })
                            .await
                            {
                                Ok(Ok(rest)) => rest,
                                _ => return,
                            };
                            let mut buf = vec![5u8, 2u8];
                            buf.extend_from_slice(&h);
                            buf.extend_from_slice(&rest);
                            tuic_handle_packet(&conn, &sessions, &udp_dial, &buf, false, &activity)
                                .await;
                        }
                        3 => {
                            let mut a = [0u8; 2];
                            if tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, uni.read_exact(&mut a))
                                .await
                                .map(|r| r.is_ok())
                                .unwrap_or(false)
                            {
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
        activity.touch();
        let tcp_dial = tcp_dial.clone();
        let authed = authed.clone();
        let activity = activity.clone();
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
            let dest = match tokio::time::timeout(QUIC_STREAM_IO_TIMEOUT, async {
                recv.read_exact(&mut head)
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                if head != [5, 1] {
                    return Err(anyhow!("tuic bad connect head"));
                }
                tuic_read_addr(&mut recv).await
            })
            .await
            {
                Ok(Ok(dest)) => dest,
                _ => return,
            };
            if let Ok(upstream) = tcp_dial(dest).await {
                activity.stream_started();
                relay_bidi(send, recv, upstream).await;
                activity.stream_ended();
            }
        });
    }
    log_server_conn_closed(
        "tuic",
        &tag,
        &conn,
        authed.load(Ordering::Relaxed),
        &activity,
    );
}

// ---------- MASQUE (CONNECT-UDP / connect-tcp / connect-ip) ----------
// 注：以下实现均仅经本地 loopback 自测验证，未与真实 MASQUE / Cloudflare WARP 服务器互通验证。

const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;
const CAPSULE_DATA: u64 = 0x08;
const CAPSULE_FINAL_DATA: u64 = 0x09;
const MASQUE_MAX_TCP_CAPSULE: usize = 65_536; // 单 DATA capsule 上限 64 KiB
const MASQUE_MAX_CAPSULE_LEN: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MasqueProtocol {
    /// 缺省模式：dial_tcp 走 connect-tcp，dial_udp 走 connect-udp
    Auto,
    ConnectUdp,
    ConnectTcp,
    ConnectIp,
}

fn encode_capsule(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    put_varint(&mut out, ty);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

/// 将单个 capsule 封装进 HTTP/3 DATA frame (type=0x00)
fn h3_capsule_frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    h3_frame(0x00, &encode_capsule(ty, payload))
}

/// 流式 HTTP/3 DATA frame -> Capsule 解码器（支持 capsule 跨多个 H3 DATA 帧边界，以及单 DATA 帧含多 capsule）
struct H3CapsuleReader<R> {
    r: R,
    data_rem: usize,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> H3CapsuleReader<R> {
    fn new(r: R) -> Self {
        Self {
            r,
            data_rem: 0,
            buf: Vec::new(),
        }
    }

    async fn next_capsule(&mut self) -> Result<Option<(u64, Vec<u8>)>> {
        loop {
            if let Some((ty, n1)) = get_varint(&self.buf) {
                if let Some((len, n2)) = get_varint(&self.buf[n1..]) {
                    let len = len as usize;
                    if len > MASQUE_MAX_CAPSULE_LEN {
                        bail!("masque capsule too large: {len}");
                    }
                    let total = n1 + n2 + len;
                    if self.buf.len() >= total {
                        let payload = self.buf[n1 + n2..total].to_vec();
                        self.buf.drain(..total);
                        return Ok(Some((ty, payload)));
                    }
                }
            }
            // 当前缓冲不足一个完整 capsule，从 H3 DATA 帧继续读入
            while self.data_rem == 0 {
                let Some(frame_ty) = read_varint_opt(&mut self.r).await? else {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    bail!("masque truncated capsule at stream EOF");
                };
                let frame_len = read_varint(&mut self.r).await? as usize;
                if frame_len > MASQUE_MAX_CAPSULE_LEN {
                    bail!("masque h3 frame too large: {frame_len}");
                }
                if frame_ty == 0x00 {
                    self.data_rem = frame_len;
                } else if frame_len > 0 {
                    // 非 DATA 帧（如 GREASE/扩展帧）跳过
                    let mut skip = frame_len;
                    let mut tmp = [0u8; 4096];
                    while skip > 0 {
                        let chunk = skip.min(tmp.len());
                        self.r.read_exact(&mut tmp[..chunk]).await?;
                        skip -= chunk;
                    }
                }
            }
            let to_read = self.data_rem.min(16384);
            let mut tmp = vec![0u8; to_read];
            let n = self.r.read(&mut tmp).await?;
            if n == 0 {
                bail!("masque truncated h3 DATA frame at EOF");
            }
            self.buf.extend_from_slice(&tmp[..n]);
            self.data_rem -= n;
        }
    }
}

/// RFC 9484 ADDRESS_ASSIGN (0x01) / ADDRESS_REQUEST (0x02) 条目
#[derive(Clone, Debug, PartialEq, Eq)]
struct MasqueIpAddrEntry {
    request_id: u64,
    ip: std::net::IpAddr,
    prefix_len: u8,
}

fn encode_masque_ip_entries(entries: &[MasqueIpAddrEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        put_varint(&mut out, e.request_id);
        match e.ip {
            std::net::IpAddr::V4(v4) => {
                out.push(4);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.push(e.prefix_len);
    }
    out
}

fn decode_masque_ip_entries(buf: &[u8]) -> Result<Vec<MasqueIpAddrEntry>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        let (request_id, n) =
            get_varint(&buf[pos..]).ok_or_else(|| anyhow!("masque ip entry truncated req_id"))?;
        pos += n;
        if pos >= buf.len() {
            bail!("masque ip entry truncated version");
        }
        let ver = buf[pos];
        pos += 1;
        let (ip, max_prefix) = match ver {
            4 => {
                if pos + 5 > buf.len() {
                    bail!("masque ipv4 entry truncated");
                }
                let oct: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
                pos += 4;
                (std::net::IpAddr::V4(std::net::Ipv4Addr::from(oct)), 32u8)
            }
            6 => {
                if pos + 17 > buf.len() {
                    bail!("masque ipv6 entry truncated");
                }
                let oct: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                pos += 16;
                (std::net::IpAddr::V6(std::net::Ipv6Addr::from(oct)), 128u8)
            }
            _ => bail!("masque invalid ip version: {ver}"),
        };
        let prefix_len = buf[pos];
        pos += 1;
        if prefix_len > max_prefix {
            bail!("masque invalid prefix_len {prefix_len} for ipv{ver}");
        }
        out.push(MasqueIpAddrEntry {
            request_id,
            ip,
            prefix_len,
        });
    }
    Ok(out)
}

/// RFC 9484 ROUTE_ADVERTISEMENT (0x03) 条目
#[derive(Clone, Debug, PartialEq, Eq)]
struct MasqueRouteEntry {
    start_ip: std::net::IpAddr,
    end_ip: std::net::IpAddr,
    ip_protocol: u8,
}

fn decode_masque_routes(buf: &[u8]) -> Result<Vec<MasqueRouteEntry>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < buf.len() {
        let ver = buf[pos];
        pos += 1;
        let (start_ip, end_ip) = match ver {
            4 => {
                if pos + 9 > buf.len() {
                    bail!("masque ipv4 route truncated");
                }
                let s: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
                let e: [u8; 4] = buf[pos + 4..pos + 8].try_into().unwrap();
                pos += 8;
                (
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(s)),
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(e)),
                )
            }
            6 => {
                if pos + 33 > buf.len() {
                    bail!("masque ipv6 route truncated");
                }
                let s: [u8; 16] = buf[pos..pos + 16].try_into().unwrap();
                let e: [u8; 16] = buf[pos + 16..pos + 32].try_into().unwrap();
                pos += 32;
                (
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(s)),
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(e)),
                )
            }
            _ => bail!("masque invalid route ip version: {ver}"),
        };
        let ip_protocol = buf[pos];
        pos += 1;
        out.push(MasqueRouteEntry {
            start_ip,
            end_ip,
            ip_protocol,
        });
    }
    Ok(out)
}

/// 公共 HTTP/3 MASQUE 建连 + control stream SETTINGS + extended CONNECT
async fn masque_open_connect(
    server: &Addr,
    sni: &str,
    client_cfg: &quinn::ClientConfig,
    protocol: &str,
    path: String,
) -> Result<(
    quinn::Connection,
    Option<quinn::SendStream>,
    quinn::SendStream,
    quinn::RecvStream,
    u64,
)> {
    let addr = server.resolve().await?;
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let endpoint = make_endpoint(bind, None, None)?;
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        endpoint
            .connect_with(client_cfg.clone(), addr, sni)
            .map_err(|e| anyhow!("masque connect: {e}"))?,
    )
    .await
    .map_err(|_| anyhow!("masque handshake timeout"))?
    .map_err(|e| anyhow!("masque handshake: {e}"))?;
    // 发送 H3 control stream SETTINGS：ENABLE_CONNECT_PROTOCOL(0x08)=1, H3_DATAGRAM(0x33)=1
    // 保留 uni 发送端不提前 drop，避免关闭关键 control stream
    let ctrl_uni = if let Some(mut uni) = open_uni_best_effort(&conn).await {
        let mut buf = Vec::new();
        put_varint(&mut buf, 0x00);
        let mut settings = Vec::new();
        put_varint(&mut settings, 0x08);
        put_varint(&mut settings, 1);
        put_varint(&mut settings, 0x33);
        put_varint(&mut settings, 1);
        buf.extend_from_slice(&h3_frame(0x04, &settings));
        let _ = write_all_timed(&mut uni, &buf, "uni").await;
        Some(uni)
    } else {
        None
    };
    let (mut send, mut recv) = match open_bi_timed(&conn).await {
        Ok(pair) => pair,
        Err(f) => return Err(fresh_open_fail(&conn, f)),
    };
    // RFC 9297 Section 2.1: Quarter Stream ID = client bidi stream_id / 4。
    // 先打开 uni control stream (stream id 2) 不影响 client bidi 编号（0, 4, 8, ...），
    // 此处直接按实际 bidi stream_id 计算，避免硬编码为 0。
    let quarter_stream_id = u64::from(send.id()) / 4;
    let headers = vec![
        (":method".into(), "CONNECT".into()),
        (":protocol".into(), protocol.into()),
        (":scheme".into(), "https".into()),
        (":authority".into(), sni.to_string()),
        (":path".into(), path),
        ("capsule-protocol".into(), "?1".into()),
    ];
    write_all_timed(
        &mut send,
        &h3_frame(0x01, &qpack_encode(&headers)),
        "masque connect",
    )
    .await?;
    let resp = tokio::time::timeout(Duration::from_secs(10), h3_read_headers(&mut recv))
        .await
        .map_err(|_| anyhow!("masque {protocol} timeout"))??;
    let status = header_get(&resp, ":status").unwrap_or("");
    if !status.starts_with('2') {
        bail!("masque {protocol} rejected: status {status}");
    }
    Ok((conn, ctrl_uni, send, recv, quarter_stream_id))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MasqueTcpShutdown {
    Open,
    FinalQueued,
    Finishing,
    Closed,
}

/// MASQUE connect-tcp (draft-ietf-httpbis-connect-tcp) 包装为 BoxStream。
/// 读路径：后台任务从 H3 DATA 帧流式解 capsule，DATA(0x08) 投递给读取方，FINAL_DATA(0x09) 后 EOF，未知类型跳过；
/// 写路径：直接 poll 写入 QUIC SendStream，每片 <=64KiB 封装 DATA capsule；poll_shutdown 发空 FINAL_DATA 后关闭写端。
struct MasqueTcpStream {
    send: quinn::SendStream,
    write_buf: Vec<u8>,
    write_pos: usize,
    shutdown_state: MasqueTcpShutdown,
    read_rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    _ctrl: Option<quinn::SendStream>,
    _conn: quinn::Connection,
    _read_task: crate::transport::AbortOnDrop,
}

impl MasqueTcpStream {
    fn new(
        conn: quinn::Connection,
        ctrl: Option<quinn::SendStream>,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) -> Self {
        // 16 x <=64KiB capsules queued max; read task is
        // AbortOnDrop-guarded so dropping the stream cannot leak
        // the task + connection when the peer stays silent.
        let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(16);
        let read_task = tokio::spawn(async move {
            let mut reader = H3CapsuleReader::new(recv);
            loop {
                match reader.next_capsule().await {
                    Ok(Some((CAPSULE_DATA, payload))) => {
                        if payload.len() > MASQUE_MAX_TCP_CAPSULE {
                            let _ = tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "masque DATA capsule too large",
                                )))
                                .await;
                            break;
                        }
                        if !payload.is_empty() && tx.send(Ok(payload)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some((CAPSULE_FINAL_DATA, payload))) => {
                        if payload.len() > MASQUE_MAX_TCP_CAPSULE {
                            let _ = tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "masque FINAL_DATA capsule too large",
                                )))
                                .await;
                            break;
                        }
                        if !payload.is_empty() {
                            let _ = tx.send(Ok(payload)).await;
                        }
                        // FINAL_DATA 后结束读取，tx drop 令读侧看到 EOF
                        break;
                    }
                    Ok(Some((_unknown, _))) => {
                        // 未知 capsule 类型按规范跳过
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(io::Error::other(e))).await;
                        break;
                    }
                }
            }
        });
        Self {
            send,
            write_buf: Vec::new(),
            write_pos: 0,
            shutdown_state: MasqueTcpShutdown::Open,
            read_rx: rx,
            read_buf: Vec::new(),
            read_pos: 0,
            _ctrl: ctrl,
            _conn: conn,
            _read_task: crate::transport::AbortOnDrop(read_task),
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match tokio::io::AsyncWrite::poll_write(
                Pin::new(&mut self.send),
                cx,
                &self.write_buf[self.write_pos..],
            ) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "masque connect-tcp write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for MasqueTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
            match self.read_rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    if !data.is_empty() {
                        self.read_buf = data;
                        break;
                    }
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())), // EOF
                Poll::Pending => return Poll::Pending,
            }
        }
        let avail = self.read_buf.len() - self.read_pos;
        let n = avail.min(buf.remaining());
        buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
        self.read_pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MasqueTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_state != MasqueTcpShutdown::Open {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "masque connect-tcp write closed",
            )));
        }
        // 先排空上一帧（提供自然背压，避免无限积压或死锁）
        if self.poll_drain_write_buf(cx)?.is_pending() {
            return Poll::Pending;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MASQUE_MAX_TCP_CAPSULE);
        self.write_buf = h3_capsule_frame(CAPSULE_DATA, &buf[..take]);
        self.write_pos = 0;
        // 尽力立即写出；若底层 Pending，这 take 字节已完整落入单帧缓冲，下次写/flush/shutdown 继续排空
        match self.poll_drain_write_buf(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_drain_write_buf(cx)?.is_pending() {
            return Poll::Pending;
        }
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_state == MasqueTcpShutdown::Closed {
            return Poll::Ready(Ok(()));
        }
        if self.poll_drain_write_buf(cx)?.is_pending() {
            return Poll::Pending;
        }
        if self.shutdown_state == MasqueTcpShutdown::Open {
            self.write_buf = h3_capsule_frame(CAPSULE_FINAL_DATA, &[]);
            self.write_pos = 0;
            self.shutdown_state = MasqueTcpShutdown::FinalQueued;
            if self.poll_drain_write_buf(cx)?.is_pending() {
                return Poll::Pending;
            }
        }
        if self.shutdown_state == MasqueTcpShutdown::FinalQueued {
            self.shutdown_state = MasqueTcpShutdown::Finishing;
        }
        match Pin::new(&mut self.send).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                self.shutdown_state = MasqueTcpShutdown::Closed;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

/// 解析目标地址为 SocketAddr（connect-ip 使用 tokio::net::lookup_host，优先匹配隧道本端地址族）
async fn resolve_for_tunnel(dest: &Addr, local_addrs: &[std::net::IpAddr]) -> Result<SocketAddr> {
    match dest {
        Addr::Socket(sa) => Ok(*sa),
        Addr::Domain(h, p) => {
            let has_v4 = local_addrs.iter().any(|ip| ip.is_ipv4());
            let has_v6 = local_addrs.iter().any(|ip| ip.is_ipv6());
            let mut first = None;
            for sa in tokio::net::lookup_host((h.as_str(), *p)).await? {
                if first.is_none() {
                    first = Some(sa);
                }
                if (sa.is_ipv4() && has_v4) || (sa.is_ipv6() && has_v6) {
                    return Ok(sa);
                }
            }
            first.ok_or_else(|| anyhow!("masque connect-ip dns resolve failed: {h}"))
        }
    }
}

struct MasqueIpState {
    conn: quinn::Connection,
    stack: crate::vpn::StackHandle,
    local_addrs: Vec<std::net::IpAddr>,
    quarter_stream_id: u64,
    mtu: usize,
    closed: Arc<std::sync::atomic::AtomicBool>,
}

struct MasqueIpUdpSession {
    state: Arc<MasqueIpState>,
    inner: crate::vpn::StackUdpSession,
}

#[async_trait]
impl UdpSession for MasqueIpUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        if self.state.conn.close_reason().is_some() || self.state.closed.load(Ordering::Relaxed) {
            bail!("masque connect-ip tunnel closed");
        }
        let sa = resolve_for_tunnel(dest, &self.state.local_addrs).await?;
        let ip_hdr = if sa.is_ipv6() { 40usize } else { 20usize };
        let ip_pkt_len = ip_hdr + 8 + data.len();
        if ip_pkt_len > self.state.mtu {
            bail!(
                "masque connect-ip datagram ({ip_pkt_len}B) exceeds configured mtu ({}B)",
                self.state.mtu
            );
        }
        let dgram_hdr = varint_encoded_len(self.state.quarter_stream_id) + 1; // + context_id(0)
        if let Some(max_dg) = self.state.conn.max_datagram_size() {
            if dgram_hdr + ip_pkt_len > max_dg {
                bail!(
                    "masque connect-ip datagram ({}B) exceeds QUIC max_datagram_size ({max_dg}B)",
                    dgram_hdr + ip_pkt_len
                );
            }
        }
        self.inner.send(&Addr::Socket(sa), data).await
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.inner.recv().await
    }
}

struct MasqueOutbound {
    tag: String,
    server: Addr,
    sni: String,
    client_cfg: quinn::ClientConfig,
    protocol: MasqueProtocol,
    path_template: Option<String>,
    static_addrs: Vec<(std::net::IpAddr, u8)>,
    mtu: usize,
    ip_state: Mutex<Option<Arc<MasqueIpState>>>,
}

impl MasqueOutbound {
    fn expand_path(&self, protocol: &str, dest: Option<&Addr>) -> String {
        match protocol {
            "connect-udp" => {
                let d = dest.expect("connect-udp requires dest");
                match &self.path_template {
                    Some(t) => t
                        .replace("{target_host}", &d.host())
                        .replace("{target_port}", &d.port().to_string()),
                    None => format!("/.well-known/masque/udp/{}/{}/", d.host(), d.port()),
                }
            }
            "connect-tcp" => {
                let d = dest.expect("connect-tcp requires dest");
                match &self.path_template {
                    Some(t) => t
                        .replace("{target_host}", &d.host())
                        .replace("{target_port}", &d.port().to_string()),
                    None => format!("/.well-known/masque/tcp/{}/{}/", d.host(), d.port()),
                }
            }
            "connect-ip" => match &self.path_template {
                Some(t) => t.replace("{target}", "*").replace("{ipproto}", "*"),
                None => "/.well-known/masque/ip/*/*/".to_string(),
            },
            _ => "/".to_string(),
        }
    }

    async fn dial_connect_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        // dest 为域名时 dest.host() 直接保留域名，不预解析
        let path = self.expand_path("connect-tcp", Some(dest));
        let (conn, ctrl, send, recv, _qid) = masque_open_connect(
            &self.server,
            &self.sni,
            &self.client_cfg,
            "connect-tcp",
            path,
        )
        .await?;
        Ok(Box::pin(MasqueTcpStream::new(conn, ctrl, send, recv)))
    }

    async fn dial_connect_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        let path = self.expand_path("connect-udp", Some(dest));
        let (conn, ctrl, send, mut recv, quarter_stream_id) = masque_open_connect(
            &self.server,
            &self.sni,
            &self.client_cfg,
            "connect-udp",
            path,
        )
        .await?;
        // 保持 CONNECT stream 与 H3 control stream 打开; both
        // tasks are owned by the session (AbortOnDrop) so dropping
        // it cannot leak them + the connection.
        let keepalive = tokio::spawn(async move {
            let _ctrl = ctrl;
            let _send = send;
            let mut buf = [0u8; 1024];
            while let Ok(Some(_)) = recv.read(&mut buf).await {}
        });
        let (tx, rx) = mpsc::channel::<(Addr, Vec<u8>)>(64);
        let datagram_task = {
            let conn2 = conn.clone();
            let dest = dest.clone();
            tokio::spawn(async move {
                while let Ok(dgram) = conn2.read_datagram().await {
                    // HTTP Datagram: quarter stream id varint + context id varint + payload
                    let Some((qid, n1)) = get_varint(&dgram) else {
                        continue;
                    };
                    if qid != quarter_stream_id {
                        continue;
                    }
                    let Some((ctx, n2)) = get_varint(&dgram[n1..]) else {
                        continue;
                    };
                    if ctx != 0 {
                        continue;
                    }
                    // try_send: a stalled consumer drops datagrams
                    // instead of blocking the dispatcher.
                    match tx.try_send((dest.clone(), dgram[n1 + n2..].to_vec())) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
            })
        };
        Ok(Box::new(MasqueUdpSession {
            conn,
            quarter_stream_id,
            rx: Mutex::new(rx),
            _keepalive: crate::transport::AbortOnDrop(keepalive),
            _datagram_task: crate::transport::AbortOnDrop(datagram_task),
        }))
    }

    /// 懒初始化并复用 connect-ip 隧道与 smoltcp 栈；连接断开后下次自动重建。
    async fn ip_state(&self) -> Result<Arc<MasqueIpState>> {
        let mut guard = self.ip_state.lock().await;
        if let Some(st) = guard.as_ref() {
            if st.conn.close_reason().is_none() && !st.closed.load(Ordering::Relaxed) {
                return Ok(st.clone());
            }
        }
        let path = self.expand_path("connect-ip", None);
        let (conn, ctrl, mut send, recv, quarter_stream_id) = masque_open_connect(
            &self.server,
            &self.sni,
            &self.client_cfg,
            "connect-ip",
            path,
        )
        .await?;
        // 发送 ADDRESS_REQUEST (0x02) capsule：若配置了静态 ip/ipv6 则携带告知服务端，否则用 request_id=0 请求动态地址
        let req_entries: Vec<MasqueIpAddrEntry> = if !self.static_addrs.is_empty() {
            self.static_addrs
                .iter()
                .map(|&(ip, prefix_len)| MasqueIpAddrEntry {
                    request_id: 0,
                    ip,
                    prefix_len,
                })
                .collect()
        } else {
            vec![
                MasqueIpAddrEntry {
                    request_id: 0,
                    ip: std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    prefix_len: 32,
                },
                MasqueIpAddrEntry {
                    request_id: 0,
                    ip: std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                    prefix_len: 128,
                },
            ]
        };
        write_all_timed(
            &mut send,
            &h3_capsule_frame(
                CAPSULE_ADDRESS_REQUEST,
                &encode_masque_ip_entries(&req_entries),
            ),
            "masque address request",
        )
        .await?;

        let mut cap_reader = H3CapsuleReader::new(recv);
        // 地址选择策略：静态配置优先（若配置了 ip/ipv6 直接生效，不因服务端未下发 ADDRESS_ASSIGN 阻塞 5s）；
        // 未配置静态地址时等待服务端 ADDRESS_ASSIGN（超时 5s），等不到有效地址则明确报错。
        let local_addrs: Vec<std::net::IpAddr> = if !self.static_addrs.is_empty() {
            self.static_addrs.iter().map(|(ip, _)| *ip).collect()
        } else {
            let assigned = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    match cap_reader.next_capsule().await? {
                        Some((CAPSULE_ADDRESS_ASSIGN, payload)) => {
                            let entries = decode_masque_ip_entries(&payload)?;
                            let ips: Vec<std::net::IpAddr> = entries
                                .into_iter()
                                .map(|e| e.ip)
                                .filter(|ip| !ip.is_unspecified())
                                .collect();
                            if !ips.is_empty() {
                                return Ok::<Vec<std::net::IpAddr>, anyhow::Error>(ips);
                            }
                        }
                        Some((CAPSULE_ROUTE_ADVERTISEMENT, payload)) => {
                            let _ = decode_masque_routes(&payload);
                        }
                        Some((_unknown, _)) => {}
                        None => bail!("masque connect-ip stream closed before ADDRESS_ASSIGN"),
                    }
                }
            })
            .await
            .map_err(|_| {
                anyhow!("masque connect-ip: timed out waiting for ADDRESS_ASSIGN (and no static ip/ipv6)")
            })??;
            assigned
        };

        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256); // 隧道 -> smoltcp 栈 (IP包)
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256); // smoltcp 栈 -> 隧道 (IP包)
        let stack = crate::vpn::spawn_stack(local_addrs.clone(), self.mtu, in_rx, out_tx);

        // 后台持续消费后续 capsule 并保持 CONNECT / control 流存活
        {
            let closed = closed.clone();
            tokio::spawn(async move {
                let _ctrl = ctrl;
                let _send = send;
                loop {
                    match cap_reader.next_capsule().await {
                        Ok(Some((CAPSULE_ADDRESS_ASSIGN, payload))) => {
                            let _ = decode_masque_ip_entries(&payload);
                        }
                        Ok(Some((CAPSULE_ROUTE_ADVERTISEMENT, payload))) => {
                            let _ = decode_masque_routes(&payload);
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            closed.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            });
        }
        // 后台收 HTTP Datagram -> 解出 IP 包送进 smoltcp 栈
        {
            let conn2 = conn.clone();
            let closed = closed.clone();
            tokio::spawn(async move {
                while let Ok(dgram) = conn2.read_datagram().await {
                    let Some((qid, n1)) = get_varint(&dgram) else {
                        continue;
                    };
                    if qid != quarter_stream_id {
                        continue;
                    }
                    let Some((ctx, n2)) = get_varint(&dgram[n1..]) else {
                        continue;
                    };
                    if ctx != 0 {
                        continue;
                    }
                    if in_tx.send(dgram[n1 + n2..].to_vec()).await.is_err() {
                        break;
                    }
                }
                closed.store(true, Ordering::Relaxed);
            });
        }
        // 后台从 smoltcp 栈取 IP 包 -> 封装 HTTP Datagram 发送（超 MTU/QUIC 上限不静默截断）
        {
            let conn2 = conn.clone();
            let closed = closed.clone();
            let mtu = self.mtu;
            tokio::spawn(async move {
                while let Some(pkt) = out_rx.recv().await {
                    if pkt.len() > mtu {
                        tracing::warn!(
                            "masque connect-ip: drop oversized IP packet ({}B > mtu {}B) without truncation",
                            pkt.len(),
                            mtu
                        );
                        continue;
                    }
                    let mut buf =
                        Vec::with_capacity(varint_encoded_len(quarter_stream_id) + 1 + pkt.len());
                    put_varint(&mut buf, quarter_stream_id);
                    put_varint(&mut buf, 0); // context_id = 0
                    buf.extend_from_slice(&pkt);
                    if let Some(max_dg) = conn2.max_datagram_size() {
                        if buf.len() > max_dg {
                            tracing::warn!(
                                "masque connect-ip: drop datagram ({}B > QUIC max {}B) without truncation",
                                buf.len(),
                                max_dg
                            );
                            continue;
                        }
                    }
                    match conn2.send_datagram(bytes::Bytes::from(buf)) {
                        Ok(()) => {}
                        Err(quinn::SendDatagramError::TooLarge) => {
                            tracing::warn!("masque connect-ip: send_datagram TooLarge, dropped without truncation");
                        }
                        Err(_) => {
                            closed.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            });
        }

        let state = Arc::new(MasqueIpState {
            conn,
            stack,
            local_addrs,
            quarter_stream_id,
            mtu: self.mtu,
            closed,
        });
        *guard = Some(state.clone());
        Ok(state)
    }
}

#[async_trait]
impl Outbound for MasqueOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &str {
        "masque"
    }
    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        match self.protocol {
            MasqueProtocol::ConnectUdp => {
                bail!("masque protocol=connect-udp does not support TCP")
            }
            MasqueProtocol::Auto | MasqueProtocol::ConnectTcp => self.dial_connect_tcp(dest).await,
            MasqueProtocol::ConnectIp => {
                let st = self.ip_state().await?;
                let sa = resolve_for_tunnel(dest, &st.local_addrs).await?;
                st.stack.dial_tcp(sa).await
            }
        }
    }
    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        match self.protocol {
            MasqueProtocol::ConnectTcp => {
                bail!("masque protocol=connect-tcp does not support UDP")
            }
            MasqueProtocol::Auto | MasqueProtocol::ConnectUdp => self.dial_connect_udp(dest).await,
            MasqueProtocol::ConnectIp => {
                let st = self.ip_state().await?;
                let _ = resolve_for_tunnel(dest, &st.local_addrs).await?;
                let inner = st.stack.dial_udp().await?;
                Ok(Box::new(MasqueIpUdpSession { state: st, inner }))
            }
        }
    }
}

struct MasqueUdpSession {
    conn: quinn::Connection,
    quarter_stream_id: u64,
    rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
    _keepalive: crate::transport::AbortOnDrop,
    _datagram_task: crate::transport::AbortOnDrop,
}
#[async_trait]
impl UdpSession for MasqueUdpSession {
    async fn send(&self, _dest: &Addr, data: &[u8]) -> Result<()> {
        let mut buf =
            Vec::with_capacity(varint_encoded_len(self.quarter_stream_id) + 1 + data.len());
        put_varint(&mut buf, self.quarter_stream_id);
        put_varint(&mut buf, 0);
        buf.extend_from_slice(data);
        if let Some(max_dg) = self.conn.max_datagram_size() {
            if buf.len() > max_dg {
                bail!(
                    "masque connect-udp datagram ({}B) exceeds QUIC max_datagram_size ({max_dg}B)",
                    buf.len()
                );
            }
        }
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

/// 未实现 hy2 字段 loud fail，不吞参（Clara 原则定版 2026-12-28）：
/// `brutal_debug` / `network` / `bbr_profile` 尚未实现，配置了就报错。
/// 出站端口跳跃（`server_ports` / `hop_interval` / `hop_interval_max`）
/// 已接线（outbound-only，入站非零值 loud fail）；inbound `masquerade`
/// （file/proxy/string）与 `ignore_client_bandwidth` 已按官方语义接线
/// （见 parse_hy2_masquerade、hy2_server_negotiate 与 docs/hysteria2-brutal.md）；
/// Brutal 状态机已按上游 `apernet/hysteria` / `sing-quic` 逐状态移植。
fn validate_hy2_fields(v: &Value, inbound: bool) -> Result<()> {
    if !v.is_object() {
        bail!("hysteria2 must be an object, got {v}");
    }
    // Explicit zero values ("" / [] / {}) are indistinguishable
    // from absent in upstream Go decoding and accepted, matching
    // validate's typed_is_non_default gate; any non-default value
    // for unimplemented fields loud-fails (VALIDATE-TUN-DEFAULT-PARITY-01).
    // Wrong-typed values still error. Direction-specific fields
    // (masquerade/ignore_client_bandwidth inbound-only, network
    // outbound-only) are unknown fields in the other direction
    // and rejected at any non-null value, matching validate.
    if !inbound && v.get("masquerade").is_some_and(|x| !x.is_null()) {
        bail!("hysteria2 masquerade is not a hysteria2 outbound field");
    }
    let realm = crate::hy2_realm::parse_hy2_realm(v, inbound)?;
    if inbound {
        let _ = parse_hy2_masquerade(v)?;
        let server_ports_set = match v.get("server_ports") {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Array(a)) => {
                if a.iter().any(|x| !x.is_string()) {
                    bail!("hysteria2 server_ports must be a string or array of strings");
                }
                !a.is_empty()
            }
            Some(other) => {
                bail!("hysteria2 server_ports must be a string or array of strings, got {other}");
            }
        };
        let hop_interval_set =
            core::s_strict(v, "hop_interval", "hysteria2")?.is_some_and(|s| !s.is_empty());
        let hop_interval_max_set =
            core::s_strict(v, "hop_interval_max", "hysteria2")?.is_some_and(|s| !s.is_empty());
        if server_ports_set || hop_interval_set || hop_interval_max_set {
            bail!(
                "hysteria2 port hopping (server_ports/hop_interval/hop_interval_max) is outbound-only"
            );
        }
    } else {
        let hop = parse_hy2_hop_config(v)?;
        if realm.is_some() {
            if core::s_strict(v, "server", "hysteria2")?.is_some_and(|s| !s.is_empty()) {
                bail!("hysteria2 realm conflicts with server");
            }
            if core::u16_strict(v, "server_port", "hysteria2")?.is_some_and(|p| p != 0) {
                bail!("hysteria2 realm conflicts with server_port");
            }
            if hop.is_some() {
                bail!("hysteria2 realm conflicts with server_ports");
            }
            if core::s_strict(v, "hop_interval", "hysteria2")?.is_some_and(|s| !s.is_empty()) {
                bail!("hysteria2 realm conflicts with hop_interval");
            }
            if core::s_strict(v, "hop_interval_max", "hysteria2")?.is_some_and(|s| !s.is_empty()) {
                bail!("hysteria2 realm conflicts with hop_interval_max");
            }
        }
    }
    if core::b_strict(v, "brutal_debug", "hysteria2")? {
        bail!("hysteria2 brutal_debug unsupported in this kernel");
    }
    // Wired numeric/bool/string fields: wrong JSON type or overflow
    // must not silently become 0/false on the direct build/serve path.
    core::u_strict_range(v, "up_mbps", "hysteria2", 0, HY2_MAX_MBPS)?;
    core::u_strict_range(v, "down_mbps", "hysteria2", 0, HY2_MAX_MBPS)?;
    core::b_strict(v, "ignore_client_bandwidth", "hysteria2")?;
    if !inbound
        && v.get("ignore_client_bandwidth")
            .is_some_and(|x| !x.is_null())
    {
        bail!("hysteria2 ignore_client_bandwidth is not a hysteria2 outbound field");
    }
    if inbound && v.get("network").is_some_and(|x| !x.is_null()) {
        bail!("hysteria2 network is not a hysteria2 inbound field");
    }
    if core::s_strict(v, "network", "hysteria2")?.is_some_and(|s| !s.is_empty()) {
        bail!("hysteria2 network unsupported in this kernel");
    }
    if core::s_strict(v, "bbr_profile", "hysteria2")?.is_some_and(|s| !s.is_empty()) {
        bail!("hysteria2 bbr_profile unsupported in this kernel");
    }
    if inbound && v.get("disable_chrome_parrot").is_some_and(|x| !x.is_null()) {
        bail!("hysteria2 disable_chrome_parrot is not a hysteria2 inbound field");
    }
    if !inbound {
        let _ = crate::chrome_parrot::parse_hy2_outbound_enabled(v)?;
    }
    Ok(())
}

fn parse_tuic_udp_relay_mode(v: &Value) -> Result<bool> {
    match core::s_strict(v, "udp_relay_mode", "tuic")? {
        None | Some("") | Some("quic") => Ok(false),
        Some("native") => Ok(true),
        Some(other) => bail!("tuic invalid udp_relay_mode: {other}"),
    }
}

fn parse_masque_protocol(v: &Value) -> Result<MasqueProtocol> {
    match core::s_strict(v, "protocol", "masque")? {
        None => Ok(MasqueProtocol::Auto),
        Some("connect-udp") => Ok(MasqueProtocol::ConnectUdp),
        Some("connect-tcp") => Ok(MasqueProtocol::ConnectTcp),
        Some("connect-ip") => Ok(MasqueProtocol::ConnectIp),
        Some(other) => bail!("masque invalid protocol: {other}"),
    }
}

fn parse_masque_static_addrs(v: &Value) -> Result<Vec<(std::net::IpAddr, u8)>> {
    let mut static_addrs = Vec::new();
    for key in ["ip", "ipv6"] {
        if let Some(s) = core::s_strict(v, key, "masque")? {
            let parsed =
                crate::vpn::parse_cidr(s).ok_or_else(|| anyhow!("masque invalid {key}: {s}"))?;
            static_addrs.push(parsed);
        }
    }
    Ok(static_addrs)
}

/// `validate_config` entry point (outbound): required fields and
/// enum/format value semantics via the builders' parsers
/// (server/server_port, tuic uuid + udp_relay_mode, masque protocol +
/// ip/ipv6 CIDRs, hysteria2 fields + obfs).
pub(crate) fn validate_outbound_semantics(kind: &str, v: &Value) -> Result<()> {
    match kind {
        "hysteria2" => {
            validate_hy2_fields(v, false)?;
            let realm = crate::hy2_realm::parse_hy2_realm(v, false)?;
            let hop = parse_hy2_hop_config(v)?;
            if realm.is_none() {
                let _ = parse_hy2_outbound_target(v, hop.as_ref())?;
            }
            obfs_password(v, "hysteria2")?;
            build_client_config(v, "h3", "hysteria2", false)?;
            Ok(())
        }
        "tuic" => {
            let server = core::server_addr(v)?;
            if server.port() == 0 {
                bail!("tuic server_port must be in 1..=65535, got 0");
            }
            let uuid_str =
                core::s_strict(v, "uuid", "tuic")?.ok_or_else(|| anyhow!("tuic missing uuid"))?;
            uuid::Uuid::parse_str(uuid_str).map_err(|e| anyhow!("tuic bad uuid: {e}"))?;
            parse_tuic_udp_relay_mode(v)?;
            build_client_config(v, "h3", "tuic", false)?;
            Ok(())
        }
        "masque" => {
            let server = core::server_addr(v)?;
            if server.port() == 0 {
                bail!("masque server_port must be in 1..=65535, got 0");
            }
            parse_masque_protocol(v)?;
            parse_masque_static_addrs(v)?;
            build_client_config(v, "h3", "masque", false)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn build_hy2_outbound(v: &Value, tag: String) -> Result<Hy2Outbound> {
    crate::validate::validate_outbound_schema_for("hysteria2", v, "hysteria2")?;
    validate_hy2_fields(v, false)?;
    let realm = crate::hy2_realm::parse_hy2_realm(v, false)?;
    let hop = parse_hy2_hop_config(v)?;
    let server = if realm.is_some() {
        None
    } else {
        Some(parse_hy2_outbound_target(v, hop.as_ref())?)
    };
    let sni = tls_str(v, "server_name", "hysteria2")?
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| match &realm {
            Some(r) => r.server_url.host.clone(),
            None => server.as_ref().map(|s| s.host()).unwrap_or_default(),
        });
    let password = core::s_strict(v, "password", "hysteria2")?
        .unwrap_or("")
        .to_string();
    let obfs = obfs_password(v, "hysteria2")?.map(ObfsKind::Salamander);
    let up_mbps = core::u_strict_range(v, "up_mbps", "hysteria2", 0, HY2_MAX_MBPS)?.unwrap_or(0);
    let down_mbps =
        core::u_strict_range(v, "down_mbps", "hysteria2", 0, HY2_MAX_MBPS)?.unwrap_or(0);
    let _ = core::s_strict(v, "network", "hysteria2")?;
    let chrome_parrot = crate::chrome_parrot::parse_hy2_outbound_enabled(v)?;
    let (client_cfg, cc) = client_config(v, "h3", "hysteria2")?;
    Ok(Hy2Outbound {
        tag,
        server,
        hop,
        realm,
        password,
        sni,
        client_cfg,
        chrome_parrot,
        obfs,
        up_mbps,
        down_mbps,
        cc,
        conn: Arc::new(Mutex::new(None)),
        connecting: Mutex::new(()),
        next_session: AtomicU32::new(1),
    })
}

pub fn build_outbound(v: &Value) -> Result<Option<OutboundRef>> {
    if !v.is_object() {
        return Err(anyhow!("outbound must be an object, got {v}"));
    }
    let kind = core::s_strict(v, "type", "outbound")?.unwrap_or("");
    let tag = core::s_strict(v, "tag", "outbound")?
        .unwrap_or("")
        .to_string();
    match kind {
        "hysteria2" => Ok(Some(Arc::new(build_hy2_outbound(v, tag)?))),
        "tuic" => {
            crate::validate::validate_outbound_schema_for("tuic", v, "tuic")?;
            let server = core::server_addr(v)?;
            if server.port() == 0 {
                bail!("tuic server_port must be in 1..=65535, got 0");
            }
            let sni = tls_str(v, "server_name", "tuic")?
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| server.host());
            let uuid_str =
                core::s_strict(v, "uuid", "tuic")?.ok_or_else(|| anyhow!("tuic missing uuid"))?;
            let uuid =
                uuid::Uuid::parse_str(uuid_str).map_err(|e| anyhow!("tuic bad uuid: {e}"))?;
            let password = core::s_strict(v, "password", "tuic")?
                .unwrap_or("")
                .to_string();
            let udp_native = parse_tuic_udp_relay_mode(v)?;
            Ok(Some(Arc::new(TuicOutbound {
                tag,
                server,
                uuid: *uuid.as_bytes(),
                password,
                sni,
                client_cfg: client_config(v, "h3", "tuic")?.0,
                udp_native,
                conn: Mutex::new(None),
                connecting: Mutex::new(()),
                next_assoc: AtomicU16::new(1),
            })))
        }
        "masque" => {
            crate::validate::validate_outbound_schema_for("masque", v, "masque")?;
            let server = core::server_addr(v)?;
            if server.port() == 0 {
                bail!("masque server_port must be in 1..=65535, got 0");
            }
            let sni = tls_str(v, "server_name", "masque")?
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| server.host());
            let protocol = parse_masque_protocol(v)?;
            let static_addrs = parse_masque_static_addrs(v)?;
            let mtu = core::u_strict_range(v, "mtu", "masque", 68, 65535)?.unwrap_or(1280) as usize;
            let path_template = core::s_strict(v, "path", "masque")?.map(|s| s.to_string());
            Ok(Some(Arc::new(MasqueOutbound {
                tag,
                server,
                sni,
                client_cfg: client_config(v, "h3", "masque")?.0,
                protocol,
                path_template,
                static_addrs,
                mtu,
                ip_state: Mutex::new(None),
            })))
        }
        _ => Ok(None),
    }
}

struct Hy2InboundCfg {
    listen: SocketAddr,
    passwords: Vec<String>,
    obfs: Option<ObfsKind>,
    up_mbps: u64,
    down_mbps: u64,
    ignore_client_bandwidth: bool,
    masquerade: Option<Hy2Masquerade>,
    realm: Option<crate::hy2_realm::Hy2RealmConfig>,
}

fn parse_hy2_inbound_cfg(v: &Value) -> Result<Hy2InboundCfg> {
    validate_hy2_fields(v, true)?;
    let masquerade = parse_hy2_masquerade(v)?;
    let realm = crate::hy2_realm::parse_hy2_realm(v, true)?;
    let mut passwords = Vec::new();
    for (idx, u) in core::arr_strict(v, "users", "hysteria2 inbound")?
        .into_iter()
        .enumerate()
    {
        let uctx = format!("hysteria2 inbound users[{idx}]");
        if !u.is_object() {
            return Err(anyhow!("{uctx} must be an object, got {u}"));
        }
        let _ = core::s_strict(u, "name", &uctx)?;
        if let Some(p) = core::s_strict(u, "password", &uctx)? {
            passwords.push(p.to_string());
        }
    }
    if let Some(p) = core::s_strict(v, "password", "hysteria2 inbound")? {
        passwords.push(p.to_string());
    }
    let listen = if let Some(ref r) = realm {
        let explicit_listen =
            core::s_strict(v, "listen", "hysteria2 inbound")?.filter(|s| !s.is_empty());
        let ip: std::net::IpAddr = match explicit_listen {
            Some(s) => {
                let ip: std::net::IpAddr = s.parse().map_err(|_| {
                    anyhow!("hysteria2 inbound: listen '{s}' is not a valid IP address")
                })?;
                match (r.ip_version, ip) {
                    (crate::hy2_realm::IpVersion::V6, std::net::IpAddr::V4(_)) => {
                        bail!(
                            "hysteria2 inbound: listen address '{ip}' is incompatible with realm.ip_version 6"
                        );
                    }
                    (crate::hy2_realm::IpVersion::V4, std::net::IpAddr::V6(_)) => {
                        bail!(
                            "hysteria2 inbound: listen address '{ip}' is incompatible with realm.ip_version 4"
                        );
                    }
                    _ => ip,
                }
            }
            None => match r.ip_version {
                crate::hy2_realm::IpVersion::V6 => {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                }
                crate::hy2_realm::IpVersion::V4 | crate::hy2_realm::IpVersion::Any => {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                }
            },
        };
        let port = core::u16_strict(v, "listen_port", "hysteria2 inbound")?.unwrap_or(0);
        SocketAddr::new(ip, port)
    } else {
        listen_addr(v, "hysteria2 inbound")?
    };
    let obfs = obfs_password(v, "hysteria2 inbound")?.map(ObfsKind::Salamander);
    validate_server_tls_fields(v, "h3", "hysteria2 inbound")?;
    let up_mbps =
        core::u_strict_range(v, "up_mbps", "hysteria2 inbound", 0, HY2_MAX_MBPS)?.unwrap_or(0);
    let down_mbps =
        core::u_strict_range(v, "down_mbps", "hysteria2 inbound", 0, HY2_MAX_MBPS)?.unwrap_or(0);
    let ignore_client_bandwidth =
        core::b_strict(v, "ignore_client_bandwidth", "hysteria2 inbound")?;
    Ok(Hy2InboundCfg {
        listen,
        passwords,
        obfs,
        up_mbps,
        down_mbps,
        ignore_client_bandwidth,
        masquerade,
        realm,
    })
}

struct TuicInboundCfg {
    listen: SocketAddr,
    users: Vec<([u8; 16], String)>,
}

fn parse_tuic_inbound_cfg(v: &Value) -> Result<TuicInboundCfg> {
    if !v.is_object() {
        bail!("tuic inbound must be an object, got {v}");
    }
    let mut users: Vec<([u8; 16], String)> = Vec::new();
    for (idx, u) in core::arr_strict(v, "users", "tuic inbound")?
        .into_iter()
        .enumerate()
    {
        let uctx = format!("tuic inbound users[{idx}]");
        if !u.is_object() {
            return Err(anyhow!("{uctx} must be an object, got {u}"));
        }
        let _ = core::s_strict(u, "name", &uctx)?;
        let uuid_opt = core::s_strict(u, "uuid", &uctx)?;
        let pass_opt = core::s_strict(u, "password", &uctx)?;
        if let Some(uuid_str) = uuid_opt {
            let uuid =
                uuid::Uuid::parse_str(uuid_str).map_err(|e| anyhow!("{uctx} bad uuid: {e}"))?;
            users.push((*uuid.as_bytes(), pass_opt.unwrap_or("").to_string()));
        }
    }
    let top_uuid = core::s_strict(v, "uuid", "tuic inbound")?;
    let top_pass = core::s_strict(v, "password", "tuic inbound")?;
    if let Some(uuid_str) = top_uuid {
        let uuid =
            uuid::Uuid::parse_str(uuid_str).map_err(|e| anyhow!("tuic inbound bad uuid: {e}"))?;
        users.push((*uuid.as_bytes(), top_pass.unwrap_or("").to_string()));
    }
    if core::s_strict(v, "congestion_control", "tuic inbound")?.is_some_and(|s| !s.is_empty()) {
        bail!("tuic inbound congestion_control unsupported in this kernel");
    }
    if core::s_strict(v, "auth_timeout", "tuic inbound")?.is_some_and(|s| !s.is_empty()) {
        bail!("tuic inbound auth_timeout unsupported in this kernel");
    }
    if core::s_strict(v, "heartbeat", "tuic inbound")?.is_some_and(|s| !s.is_empty()) {
        bail!("tuic inbound heartbeat unsupported in this kernel");
    }
    if core::b_strict(v, "zero_rtt_handshake", "tuic inbound")? {
        bail!("tuic inbound zero_rtt_handshake unsupported in this kernel");
    }
    let listen = listen_addr(v, "tuic inbound")?;
    validate_server_tls_fields(v, "h3", "tuic inbound")?;
    Ok(TuicInboundCfg { listen, users })
}

/// `validate_config` entry point (inbound): required fields and value
/// semantics (listen_port, tuic UUIDs, hy2 fields, server TLS) after
/// validate_inbounds has already checked unknown/unwired fields.
pub(crate) fn validate_inbound_semantics(kind: &str, v: &Value) -> Result<()> {
    match kind {
        "hysteria2" => parse_hy2_inbound_cfg(v).map(|_| ()),
        "tuic" => parse_tuic_inbound_cfg(v).map(|_| ()),
        other => Err(anyhow!("quic_proto: unsupported inbound type '{other}'")),
    }
}

pub fn validate_inbound(v: &Value) -> Result<()> {
    if !v.is_object() {
        return Err(anyhow!("quic inbound must be an object, got {v}"));
    }
    let kind = core::s_strict(v, "type", "inbound")?.unwrap_or("");
    let _ = core::s_strict(v, "tag", "inbound")?;
    match kind {
        "hysteria2" | "tuic" => {
            crate::validate::validate_inbound_schema_for(kind, v, &format!("{kind} inbound"))?;
            validate_inbound_semantics(kind, v)
        }
        other => Err(anyhow!("quic_proto: unsupported inbound type '{other}'")),
    }
}

pub async fn serve_inbound(v: Value, router: Arc<crate::route::Router>) -> Result<Option<()>> {
    if !v.is_object() {
        return Err(anyhow!("quic inbound must be an object, got {v}"));
    }
    let kind = core::s_strict(&v, "type", "inbound")?
        .unwrap_or("")
        .to_string();
    let tag = core::s_strict(&v, "tag", "inbound")?
        .unwrap_or("")
        .to_string();
    match kind.as_str() {
        "hysteria2" => {
            crate::validate::validate_inbound_schema_for("hysteria2", &v, "hysteria2 inbound")?;
            let cfg = parse_hy2_inbound_cfg(&v)?;
            // Prepare masquerade runtime before binding: on Unix, validate,
            // canonicalize once, and pin file masquerade root fd; on non-Unix,
            // reject file masquerade with a loud error (parse_hy2_masquerade
            // validates shape only so offline cross-platform config checks
            // succeed, consistent with TLS paths).
            let masquerade = cfg
                .masquerade
                .map(Hy2MasqueradeRuntime::prepare)
                .transpose()?
                .map(Arc::new);
            let base_server_cfg = server_config(&v, "h3", "hysteria2 inbound")?;
            let (endpoint, _realm_shutdown) = if let Some(realm_cfg) = cfg.realm {
                let base_sock = make_base_udp_socket(cfg.listen, None)?;
                let realm_sock = crate::hy2_realm::RealmSocket::new(base_sock);
                let endpoint = make_endpoint_from_socket(
                    realm_sock.clone(),
                    Some(base_server_cfg.clone()),
                    cfg.obfs,
                )?;
                let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                crate::hy2_realm::spawn_inbound_realm_manager(realm_cfg, realm_sock, shutdown_rx);
                (
                    endpoint,
                    Some(crate::hy2_realm::RealmShutdownGuard::new(shutdown_tx)),
                )
            } else {
                (
                    make_endpoint(cfg.listen, Some(base_server_cfg.clone()), cfg.obfs)?,
                    None,
                )
            };
            // Server point of view: up_mbps = server send rate,
            // down_mbps = server receive rate advertised as
            // Hysteria-CC-RX. Each incoming connection gets its own
            // transport config + CC state via accept_with, so
            // negotiation is truly per-connection.
            let nego_up = cfg.up_mbps;
            let nego_down = cfg.down_mbps;
            let nego_ignore = cfg.ignore_client_bandwidth;
            let inbound_cfg = v.clone();
            let inbound_tag: Arc<str> = Arc::from(tag.as_str());
            let (tcp_dial, udp_dial) = router_dialers(router, tag);
            {
                let passwords = Arc::new(cfg.passwords);
                while let Some(incoming) = endpoint.accept().await {
                    // Pending + whole-connection quotas: refuse
                    // before handshake work.
                    let Some(pending) = crate::relay::try_acquire_pending() else {
                        incoming.refuse();
                        continue;
                    };
                    let Some(conn_permit) = crate::relay::try_acquire_quic_connection() else {
                        incoming.refuse();
                        continue;
                    };
                    let inbound_tag = inbound_tag.clone();
                    let passwords = passwords.clone();
                    let tcp_dial = tcp_dial.clone();
                    let udp_dial = udp_dial.clone();
                    let masquerade = masquerade.clone();
                    let cc = Hy2CcState::new(0); // BBR until negotiated
                    let mut per_conn_cfg = base_server_cfg.clone();
                    if let Ok((tc, _)) = transport_config_for(&inbound_cfg, true, Some(cc.clone()))
                    {
                        per_conn_cfg.transport_config(Arc::new(tc));
                    }
                    let nego = Hy2ServerNego {
                        up_mbps: nego_up,
                        down_mbps: nego_down,
                        ignore_client_bandwidth: nego_ignore,
                        cc,
                    };
                    tokio::spawn(async move {
                        let _conn_permit = conn_permit;
                        if let Ok(connecting) = incoming.accept_with(Arc::new(per_conn_cfg)) {
                            if let Ok(conn) = connecting.await {
                                hy2_serve_conn(
                                    inbound_tag,
                                    conn,
                                    passwords,
                                    tcp_dial,
                                    udp_dial,
                                    Some(pending),
                                    nego,
                                    masquerade,
                                )
                                .await;
                            }
                        }
                    });
                }
            }
            Ok(Some(()))
        }
        "tuic" => {
            crate::validate::validate_inbound_schema_for("tuic", &v, "tuic inbound")?;
            let cfg = parse_tuic_inbound_cfg(&v)?;
            let endpoint = make_endpoint(
                cfg.listen,
                Some(server_config(&v, "h3", "tuic inbound")?),
                None,
            )?;
            let inbound_tag: Arc<str> = Arc::from(tag.as_str());
            let (tcp_dial, udp_dial) = router_dialers(router, tag);
            {
                let users = Arc::new(cfg.users);
                while let Some(incoming) = endpoint.accept().await {
                    let Some(pending) = crate::relay::try_acquire_pending() else {
                        incoming.refuse();
                        continue;
                    };
                    let Some(conn_permit) = crate::relay::try_acquire_quic_connection() else {
                        incoming.refuse();
                        continue;
                    };
                    let inbound_tag = inbound_tag.clone();
                    let users = users.clone();
                    let tcp_dial = tcp_dial.clone();
                    let udp_dial = udp_dial.clone();
                    tokio::spawn(async move {
                        let _conn_permit = conn_permit;
                        if let Ok(conn) = incoming.await {
                            tuic_serve_conn(
                                inbound_tag,
                                conn,
                                users,
                                tcp_dial,
                                udp_dial,
                                Some(pending),
                            )
                            .await;
                        }
                    });
                }
            }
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

    #[test]
    fn hy2_wrong_typed_fields_loud_fail() {
        // Same class as TUN-LOUD-01 on the direct build/serve path.
        for bad in [
            serde_json::json!({"brutal_debug":"true"}),
            serde_json::json!({"brutal_debug":1}),
            serde_json::json!({"brutal_debug":true}),
            serde_json::json!({"up_mbps":"100"}),
            serde_json::json!({"down_mbps":"100"}),
            serde_json::json!({"ignore_client_bandwidth":"true"}),
        ] {
            assert!(
                validate_hy2_fields(&bad, true).is_err(),
                "{bad} must be rejected"
            );
        }
        for good in [
            serde_json::json!({}),
            serde_json::json!({"brutal_debug":false,"up_mbps":100,"down_mbps":0,
                                "ignore_client_bandwidth":true}),
        ] {
            assert!(validate_hy2_fields(&good, true).is_ok(), "{good} must pass");
        }
    }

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
        async fn dial_tcp_ctx(
            &self,
            dest: &Addr,
            ctx: &crate::core::DialContext,
        ) -> Result<BoxStream> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_tcp(dest).await
        }
        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            Ok(Box::new(DirectUdp {
                sock: tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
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
    fn datagram_buffer_aggregate_bound() {
        // 512 conns x buffer must stay within 64MiB aggregate.
        assert_eq!(QUIC_DATAGRAM_RECV_BUFFER, 128 << 10);
        const {
            assert!(512 * QUIC_DATAGRAM_RECV_BUFFER <= 64 * 1024 * 1024);
        }
    }

    static HY2_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvVarGuard(&'static str);
    impl EnvVarGuard {
        fn set(key: &'static str, val: &str) -> Self {
            std::env::set_var(key, val);
            Self(key)
        }
        fn unset(key: &'static str) -> Self {
            std::env::remove_var(key);
            Self(key)
        }
    }
    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            std::env::remove_var(self.0);
        }
    }

    #[test]
    fn hy2_window_defaults_and_clamp() {
        let _lock = HY2_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _sw_guard = EnvVarGuard::unset("SINGBOX_HY2_STREAM_WINDOW");
        let _cw_guard = EnvVarGuard::unset("SINGBOX_HY2_CONN_WINDOW");

        assert_eq!(HY2_STREAM_WINDOW_DEFAULT, 8 << 20);
        assert_eq!(HY2_CONN_WINDOW_DEFAULT, 20 << 20);
        assert_eq!(HY2_STREAM_WINDOW_MAX, 8 << 20);
        assert_eq!(HY2_CONN_WINDOW_MAX, 20 << 20);
        // 2:5 比例
        assert_eq!(HY2_CONN_WINDOW_DEFAULT * 2, HY2_STREAM_WINDOW_DEFAULT * 5);

        // Unset -> defaults
        assert_eq!(
            hy2_window(
                "SINGBOX_HY2_STREAM_WINDOW",
                HY2_STREAM_WINDOW_DEFAULT,
                HY2_STREAM_WINDOW_MAX
            ),
            HY2_STREAM_WINDOW_DEFAULT
        );
        assert_eq!(
            hy2_window(
                "SINGBOX_HY2_CONN_WINDOW",
                HY2_CONN_WINDOW_DEFAULT,
                HY2_CONN_WINDOW_MAX
            ),
            HY2_CONN_WINDOW_DEFAULT
        );

        // Upper clamp (8MiB / 20MiB)
        std::env::set_var("SINGBOX_HY2_STREAM_WINDOW", "999999999");
        std::env::set_var("SINGBOX_HY2_CONN_WINDOW", "999999999");
        assert_eq!(
            hy2_window(
                "SINGBOX_HY2_STREAM_WINDOW",
                HY2_STREAM_WINDOW_DEFAULT,
                HY2_STREAM_WINDOW_MAX
            ),
            HY2_STREAM_WINDOW_MAX
        );
        assert_eq!(
            hy2_window(
                "SINGBOX_HY2_CONN_WINDOW",
                HY2_CONN_WINDOW_DEFAULT,
                HY2_CONN_WINDOW_MAX
            ),
            HY2_CONN_WINDOW_MAX
        );
        let cfg = serde_json::json!({"type": "hysteria2"});
        let (t_max, _) = transport_config_for(&cfg, false, None).unwrap();
        let dbg_max = format!("{t_max:?}");
        assert!(
            dbg_max.contains(&format!("stream_receive_window: {}", HY2_STREAM_WINDOW_MAX)),
            "expected max stream window in TransportConfig: {dbg_max}"
        );
        assert!(
            dbg_max.contains(&format!("receive_window: {}", HY2_CONN_WINDOW_MAX)),
            "expected max conn window in TransportConfig: {dbg_max}"
        );

        // Lower clamp (64KiB) and cw.max(sw) invariant in transport_config_for
        std::env::set_var("SINGBOX_HY2_STREAM_WINDOW", "1");
        std::env::set_var("SINGBOX_HY2_CONN_WINDOW", "1");
        assert_eq!(
            hy2_window(
                "SINGBOX_HY2_STREAM_WINDOW",
                HY2_STREAM_WINDOW_DEFAULT,
                HY2_STREAM_WINDOW_MAX
            ),
            64 << 10
        );
        assert_eq!(
            hy2_window(
                "SINGBOX_HY2_CONN_WINDOW",
                HY2_CONN_WINDOW_DEFAULT,
                HY2_CONN_WINDOW_MAX
            ),
            64 << 10
        );
        std::env::set_var(
            "SINGBOX_HY2_STREAM_WINDOW",
            HY2_STREAM_WINDOW_MAX.to_string(),
        );
        std::env::set_var("SINGBOX_HY2_CONN_WINDOW", (1u64 << 20).to_string());
        let (t_floor, _) = transport_config_for(&cfg, true, None).unwrap();
        let dbg_floor = format!("{t_floor:?}");
        assert!(
            dbg_floor.contains(&format!("stream_receive_window: {}", HY2_STREAM_WINDOW_MAX)),
            "expected 8MiB stream window: {dbg_floor}"
        );
        assert!(
            dbg_floor.contains(&format!("receive_window: {}", HY2_STREAM_WINDOW_MAX)),
            "conn window must not be smaller than stream window: {dbg_floor}"
        );

        // Invalid env value falls back to default
        std::env::set_var("SINGBOX_HY2_STREAM_WINDOW", "not-a-number");
        assert_eq!(
            hy2_window(
                "SINGBOX_HY2_STREAM_WINDOW",
                HY2_STREAM_WINDOW_DEFAULT,
                HY2_STREAM_WINDOW_MAX
            ),
            HY2_STREAM_WINDOW_DEFAULT
        );
    }

    #[test]
    fn quic_keep_alive_and_window_invariants() {
        let _lock = HY2_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _sw_guard = EnvVarGuard::unset("SINGBOX_HY2_STREAM_WINDOW");
        let _cw_guard = EnvVarGuard::unset("SINGBOX_HY2_CONN_WINDOW");

        assert_eq!(QUIC_KEEP_ALIVE, Duration::from_secs(10));
        assert_eq!(QUIC_MAX_IDLE, Duration::from_secs(30));
        // Upstream sing-box 1.14.11 (hy2/hysteria/tuic/quic-go) sets
        // MaxIdleTimeout=30s and KeepAlivePeriod=10s on both client and
        // server; RFC 9000 negotiates min(local, peer) <= 30s.
        assert!(QUIC_KEEP_ALIVE * 3 <= Duration::from_secs(30));
        assert!(QUIC_KEEP_ALIVE * 3 <= QUIC_MAX_IDLE);
        assert_eq!(HY2_STREAM_WINDOW_DEFAULT, 8 << 20);
        assert_eq!(HY2_CONN_WINDOW_DEFAULT, 20 << 20);
        assert_eq!(HY2_CONN_WINDOW_DEFAULT * 2, HY2_STREAM_WINDOW_DEFAULT * 5);
        const {
            assert!(HY2_STREAM_WINDOW_DEFAULT <= HY2_STREAM_WINDOW_MAX);
            assert!(HY2_CONN_WINDOW_DEFAULT <= HY2_CONN_WINDOW_MAX);
        }

        // Verify transport_config_for wires Chrome QUIC parrot defaults on
        // hysteria2 client when disable_chrome_parrot is absent/false/null
        // (Chrome 6MiB/15MiB = 6291456/15728640 windows + 30s idle + 100/103
        // streams + 1250 MTU), and keeps hy2 default 8/20MiB windows + 30s
        // idle (aligned with upstream sing-box 1.14.11) + 512/256 streams on
        // server and when disable_chrome_parrot=true (explicit env overrides
        // take precedence).
        let hy2_default = serde_json::json!({"type": "hysteria2"});
        let (t_parrot, _) = transport_config_for(&hy2_default, false, None).unwrap();
        let dbg_parrot = format!("{t_parrot:?}");
        assert!(
            dbg_parrot.contains(&format!(
                "stream_receive_window: {}",
                crate::chrome_parrot::INITIAL_STREAM_RECEIVE_WINDOW
            )),
            "hy2 client (parrot default) missing Chrome 6MiB stream window: {dbg_parrot}"
        );
        assert!(
            dbg_parrot.contains(&format!(
                "receive_window: {}",
                crate::chrome_parrot::INITIAL_CONNECTION_RECEIVE_WINDOW
            )),
            "hy2 client (parrot default) missing Chrome 15MiB conn window: {dbg_parrot}"
        );
        assert!(
            dbg_parrot.contains("max_concurrent_bidi_streams: 100"),
            "hy2 client (parrot default) missing Chrome 100 bidi streams: {dbg_parrot}"
        );
        assert!(
            dbg_parrot.contains("max_concurrent_uni_streams: 103"),
            "hy2 client (parrot default) missing Chrome 103 uni streams: {dbg_parrot}"
        );
        assert!(
            dbg_parrot.contains("initial_mtu: 1250") && dbg_parrot.contains("min_mtu: 1250"),
            "hy2 client (parrot default) missing Chrome 1250 initial/min MTU: {dbg_parrot}"
        );
        assert!(
            dbg_parrot.contains("keep_alive_interval: Some(10s)"),
            "hy2 client (parrot default) missing 10s keep_alive_interval: {dbg_parrot}"
        );
        assert!(
            dbg_parrot.contains("max_idle_timeout: Some(30000)"),
            "hy2 client (parrot default) missing Chrome 30s max_idle_timeout: {dbg_parrot}"
        );

        let hy2_disabled = serde_json::json!({"type": "hysteria2", "disable_chrome_parrot": true});
        for (label, cfg, server) in [
            ("hy2 client (parrot disabled)", &hy2_disabled, false),
            ("hy2 server", &hy2_default, true),
        ] {
            let (t, _) = transport_config_for(cfg, server, None).unwrap();
            let dbg = format!("{t:?}");
            assert!(
                dbg.contains(&format!(
                    "stream_receive_window: {}",
                    HY2_STREAM_WINDOW_DEFAULT
                )),
                "{label} missing 8MiB stream window: {dbg}"
            );
            assert!(
                dbg.contains(&format!("receive_window: {}", HY2_CONN_WINDOW_DEFAULT)),
                "{label} missing 20MiB conn window: {dbg}"
            );
            assert!(
                dbg.contains("max_concurrent_bidi_streams: 512"),
                "{label} missing 512 bidi streams: {dbg}"
            );
            assert!(
                dbg.contains("max_concurrent_uni_streams: 256"),
                "{label} missing 256 uni streams: {dbg}"
            );
            assert!(
                dbg.contains("keep_alive_interval: Some(10s)"),
                "{label} missing 10s keep_alive_interval: {dbg}"
            );
            assert!(
                dbg.contains("max_idle_timeout: Some(30000)"),
                "{label} missing 30s max_idle_timeout: {dbg}"
            );
        }

        // Shared QUIC kinds (hysteria, tuic, masque) also receive 10s keep-alive
        // and 30s max_idle_timeout aligned with upstream sing-box 1.14.11.
        for kind in ["tuic", "masque"] {
            let cfg = serde_json::json!({"type": kind});
            let (t, _) = transport_config_for(&cfg, false, None).unwrap();
            let dbg = format!("{t:?}");
            assert!(
                dbg.contains("keep_alive_interval: Some(10s)"),
                "{kind} missing 10s keep_alive_interval: {dbg}"
            );
            assert!(
                dbg.contains("max_idle_timeout: Some(30000)"),
                "{kind} missing 30s max_idle_timeout: {dbg}"
            );
            assert!(
                dbg.contains(&format!("stream_receive_window: {}", 128u32 << 10)),
                "{kind} unexpected stream window: {dbg}"
            );
            assert!(
                dbg.contains(&format!("receive_window: {}", 1u32 << 20)),
                "{kind} unexpected conn window: {dbg}"
            );
        }
    }

    #[test]
    fn hy2_cc_selection_by_bandwidth() {
        // Send rate is up_mbps from each side's own point of view
        // (inbound up = server send / client download). The old code
        // used down_mbps for the server send rate: direction bug.
        let cfg = serde_json::json!({"type":"hysteria2","up_mbps":50,"down_mbps":100});
        assert_eq!(hy2_send_mbps(&cfg).unwrap(), 50);
        let none = serde_json::json!({"type":"hysteria2"});
        assert_eq!(hy2_send_mbps(&none).unwrap(), 0);
        // Client starts at configured up_mbps; server starts BBR (0)
        // until per-connection negotiation after auth.
        let (_, cc) = transport_config_for(&cfg, false, None).unwrap();
        assert_eq!(cc.unwrap().rate(), 50_000_000);
        let (_, cc) = transport_config_for(&cfg, true, None).unwrap();
        assert_eq!(cc.unwrap().rate(), 0);
        let (_, cc) = transport_config_for(&none, false, None).unwrap();
        assert_eq!(cc.unwrap().rate(), 0); // BBR
    }

    fn brutal_at(rate_bps: u64, rtt_ms: u64, acked_pkts: u64, lost_pkts: u64) -> Brutal {
        let now = std::time::Instant::now();
        let mut b = Brutal::new(Hy2CcState::new(rate_bps), now, 1200);
        b.rtt = Some(Duration::from_millis(rtt_ms));
        b.estimator.record(now, acked_pkts, lost_pkts);
        b.ack_rate = b.estimator.ack_rate(now);
        b
    }

    #[test]
    fn brutal_cwnd_and_independent_pacing_rate_matrix() {
        use quinn::congestion::Controller as _;
        // Upstream Brutal formulas:
        //   cwnd        = max(4 * mtu, 2 * BDP * comp)
        //   pacing_rate = (rate_bps / 8) * comp  (bytes/s, decoupled from cwnd & RTT)
        // where comp = 1 / ack_rate and ack_rate is floored at 0.8 (comp <= 1.25).
        for mbps in [10u64, 50, 100] {
            for rtt_ms in [10u64, 100, 200] {
                for loss_pct in [0u64, 1, 3, 5, 10, 20, 50] {
                    let total = 10_000u64;
                    let lost = total * loss_pct / 100;
                    let b = brutal_at(mbps * 1_000_000, rtt_ms, total - lost, lost);
                    let ack_rate = (1.0 - loss_pct as f64 / 100.0).clamp(0.8, 1.0);
                    let comp = 1.0 / ack_rate;
                    assert!(comp <= 1.25 + 1e-9, "comp cap {comp}");
                    let expected_cwnd =
                        (mbps as f64 * 1e6 / 8.0 * (rtt_ms as f64 / 1000.0) * 2.0 * comp) as u64;
                    let expected_cwnd = expected_cwnd.max(4 * 1200);
                    assert!(
                        b.window().abs_diff(expected_cwnd) <= 2,
                        "{mbps}Mbps rtt{rtt_ms} loss{loss_pct}%: cwnd {} != {expected_cwnd}",
                        b.window()
                    );
                    let target_bps = mbps as f64 * 1e6 * comp;
                    let expected_pacing_bytes = (target_bps / 8.0).round() as u64;
                    assert_eq!(
                        b.pacing_rate(),
                        Some(expected_pacing_bytes),
                        "{mbps}Mbps rtt{rtt_ms} loss{loss_pct}%: pacing_rate mismatch"
                    );
                    let metrics_bps = b.metrics().pacing_rate.unwrap() as f64;
                    assert!((metrics_bps - target_bps).abs() <= target_bps * 0.001 + 1.0);
                }
            }
        }
        // Exact anchor: 100Mbps, 100ms, no loss ->
        //   cwnd        = 100e6 / 8 * 0.1 * 2 = 2_500_000 (2 * BDP)
        //   pacing_rate = 12_500_000 bytes/s (100Mbps)
        let b = brutal_at(100_000_000, 100, 0, 0);
        assert_eq!(b.window(), 2_500_000);
        assert_eq!(b.pacing_rate(), Some(12_500_000));
        assert_eq!(b.metrics().pacing_rate, Some(100_000_000));

        // 10% loss (9000 acked / 1000 lost) -> comp = 1/0.9.
        let b = brutal_at(100_000_000, 100, 9_000, 1_000);
        assert!((b.window() as f64 - 2_500_000.0 / 0.9).abs() < 2.0);
        assert!((b.pacing_rate().unwrap() as f64 - 12_500_000.0 / 0.9).abs() <= 1.0);

        // 90% loss (1000 acked / 9000 lost) -> ack_rate floored at 0.8, comp = 1.25.
        let b = brutal_at(100_000_000, 100, 1_000, 9_000);
        assert_eq!(b.window(), 3_125_000);
        assert_eq!(b.pacing_rate(), Some(15_625_000));
        assert_eq!(b.metrics().pacing_rate, Some(125_000_000));

        // Low rate*RTT floor: cwnd hits 4*mtu (4800B), yet independent
        // pacing_rate stays strictly at 1Mbps (125_000 B/s), never 48Mbps.
        let b = brutal_at(1_000_000, 1, 0, 0);
        assert_eq!(b.window(), 4 * 1200);
        assert_eq!(b.pacing_rate(), Some(125_000));
        assert_eq!(b.metrics().pacing_rate, Some(1_000_000));

        // Sub-millisecond RTT (0.15ms loopback at 100Mbps): no artificial
        // 1ms lower RTT clamp inflating cwnd to 25_000B.
        let mut b_subms = Brutal::new(Hy2CcState::new(100_000_000), std::time::Instant::now(), 1200);
        b_subms.rtt = Some(Duration::from_micros(150));
        // 12.5e6 * 0.00015 * 2 = 3750 -> floored to 4 * 1200 = 4800.
        assert_eq!(b_subms.window(), 4 * 1200);
        assert_eq!(b_subms.pacing_rate(), Some(12_500_000));

        // BBR mode (rate == 0) disables independent pacing_rate.
        let b_bbr = Brutal::new(Hy2CcState::new(0), std::time::Instant::now(), 1200);
        assert_eq!(b_bbr.pacing_rate(), None);
    }

    #[test]
    fn ack_rate_estimator_sliding_window_and_rto_noop() {
        use quinn::congestion::Controller as _;
        let t0 = std::time::Instant::now();
        let mut est = AckRateEstimator::new(t0);
        // Below minimum sample (49 < 50 packets): no compensation.
        est.record(t0, 25, 24);
        assert_eq!(est.ack_rate(t0), 1.0);
        // Crossing 50 packets with 10% loss over a full sample.
        let mut est = AckRateEstimator::new(t0);
        est.record(t0, 900, 100);
        assert!((est.ack_rate(t0) - 0.9).abs() < 1e-9);
        // Still counted 4s later, expired after the 5s window.
        assert!((est.ack_rate(t0 + Duration::from_secs(4)) - 0.9).abs() < 1e-9);
        assert_eq!(est.ack_rate(t0 + Duration::from_secs(5)), 1.0);
        assert_eq!(est.ack_rate(t0 + Duration::from_secs(6)), 1.0);
        // Fresh clean traffic after expiry: ack_rate back to 1.
        est.record(t0 + Duration::from_secs(6), 100, 0);
        assert_eq!(est.ack_rate(t0 + Duration::from_secs(6)), 1.0);
        // Ack-rate floor 0.8 at extreme loss.
        let mut est = AckRateEstimator::new(t0);
        est.record(t0, 10, 90);
        assert_eq!(est.ack_rate(t0), 0.8);

        // Upstream RTO / persistent congestion is a strict no-op:
        // must NOT reset estimator, must NOT shrink cwnd, and must still
        // account the triggering lost packets via on_lost_packets.
        let mut b = brutal_at(100_000_000, 100, 100, 900);
        assert_eq!(b.window(), 3_125_000);
        assert_eq!(b.pacing_rate(), Some(15_625_000));
        b.on_congestion_event(t0, t0, true, 12_000);
        b.on_lost_packets(t0, 10, 12_000, true);
        assert_eq!(b.window(), 3_125_000);
        assert_eq!(b.pacing_rate(), Some(15_625_000));
        assert_eq!(b.metrics().pacing_rate, Some(125_000_000));

        // Verify lost packets in a persistent-congestion event are recorded
        // (not dropped): 45 acks + 5 persistent-congestion losses = 50 pkts -> 0.9.
        let cc = Hy2CcState::new(100_000_000);
        let mut b2 = Brutal::new(cc, t0, 1200);
        for _ in 0..45 {
            b2.record_ack_packet(t0);
        }
        assert!((b2.loss_comp() - 1.0).abs() < 1e-9);
        b2.on_congestion_event(t0, t0, true, 6_000);
        b2.on_lost_packets(t0, 5, 6_000, true);
        assert!((b2.loss_comp() - 1.0 / 0.9).abs() < 1e-9);
    }

    #[test]
    fn brutal_initial_window_exact_packet_counting_and_rate_change_reset() {
        use quinn::congestion::Controller as _;
        let now = std::time::Instant::now();
        // No slow start, no 256KiB cap: initial_window() == cwnd() directly
        // under the 100ms pre-sample RTT fallback.
        let b_high = Brutal::new(Hy2CcState::new(100_000_000), now, 1200);
        // 100Mbps / 8 * 0.1s * 2 = 2_500_000
        assert_eq!(b_high.initial_window(), 2_500_000);
        let b_mid = Brutal::new(Hy2CcState::new(10_000_000), now, 1200);
        // 10Mbps / 8 * 0.1s * 2 = 250_000
        assert_eq!(b_mid.initial_window(), 250_000);
        let b_low = Brutal::new(Hy2CcState::new(100_000), now, 1200);
        // 100kbps / 8 * 0.1s * 2 = 2_500 -> floored to 4 * 1200
        assert_eq!(b_low.initial_window(), 4 * 1200);
        // BBR mode (rate 0) delegates to quinn BBR initial_window.
        let b_bbr = Brutal::new(Hy2CcState::new(0), now, 1200);
        assert_eq!(b_bbr.initial_window(), b_bbr.bbr.initial_window());

        // Exact ACK/LOSS packet counting symmetry for small packets (eliminates
        // P2-1 ceil(lost_bytes/mtu) undercounting):
        // 40 acked 200B packets + 1 batch of 10 lost 200B packets (lost_bytes=2000,
        // mtu=1200) must count as 40 acked / 10 lost = 50 total -> ack_rate = 0.8
        // (comp = 1.25). Under the old ceil(2000/1200)=2 approximation it would
        // have counted 42 < 50 packets and stayed at comp = 1.0.
        let cc = Hy2CcState::new(100_000_000);
        let mut b = Brutal::new(cc.clone(), now, 1200);
        for _ in 0..40 {
            b.record_ack_packet(now);
        }
        // 9 lost packets -> 49 total < 50 min sample -> comp still 1.0.
        b.on_lost_packets(now, 9, 1_800, false);
        assert!((b.loss_comp() - 1.0).abs() < 1e-9);
        // 1 more lost packet -> 50 total (40/50 = 0.8) -> comp = 1.25.
        b.on_lost_packets(now, 1, 200, false);
        assert!((b.loss_comp() - 1.25).abs() < 1e-9);

        // MTU update adjusts cwnd floor without altering packet counting.
        let mut b_mtu = Brutal::new(Hy2CcState::new(50_000), now, 1200);
        // 50kbps / 8 * 0.1s * 2 = 1250 -> floored to 4 * 1200 = 4800, then 4 * 600 = 2400.
        assert_eq!(b_mtu.window(), 4 * 1200);
        b_mtu.on_mtu_update(600);
        assert_eq!(b_mtu.window(), 4 * 600);
        b.on_mtu_update(600);
        cc.reset_estimator();
        // Immediate visibility even before next on_ack/on_lost_packets.
        assert!((b.loss_comp() - 1.0).abs() < 1e-9);

        // Re-populate 100 packets (80 acked + 20 lost) at mtu=600 -> comp = 1.25.
        for _ in 0..80 {
            b.record_ack_packet(now);
        }
        b.on_lost_packets(now, 20, 4_000, false);
        assert!((b.loss_comp() - 1.25).abs() < 1e-9);

        // Hy2CcState::set: same value keeps estimator; changed rate resets it.
        cc.set(100_000_000);
        assert!(
            (b.loss_comp() - 1.25).abs() < 1e-9,
            "same-rate set must not reset estimator"
        );
        cc.set(50_000_000);
        assert_eq!(cc.rate(), 50_000_000);
        assert!(
            (b.loss_comp() - 1.0).abs() < 1e-9,
            "rate change must reset estimator immediately"
        );
        assert_eq!(b.pacing_rate(), Some(6_250_000));
    }

    /// Mirrors vendored `quinn-proto` `pacing::tests::explicit_pacing_rate_ignores_window_and_zero_rtt`
    /// in the root crate so it executes offline under `cargo test --offline`, plus verifies
    /// EDT credit preservation across late wakeups, `last_pacing_rate` cache invalidation,
    /// sub-byte accumulation, and BBR (`None`/`Some(0)`) fallback.
    #[test]
    fn brutal_vendored_pacer_explicit_rate_ignores_window_and_zero_rtt() {
        let mtu = 1200u16;
        let rate = 1_200_000u64; // 1.2 MB/s (9.6 Mbps), 3ms capacity = max(3600, 2*1200) = 3600
        let huge_window = u64::from(u32::MAX) + 1000;
        let now = std::time::Instant::now();

        let mut pacer = quinn_proto::Pacer::new(Duration::from_millis(50), 100_000, mtu, now);
        // Drain full explicit capacity (3 packets) even with zero RTT and huge window.
        for _ in 0..3 {
            assert_eq!(
                pacer.delay(Duration::ZERO, mtu.into(), mtu, huge_window, Some(rate), now),
                None
            );
            assert_eq!(pacer.capacity(), 3 * u64::from(mtu));
            pacer.on_transmit(mtu);
        }

        // Bucket empty: EDT wakes as soon as the next packet (1200 B at 1.2 MB/s = 1ms) is due.
        let delay = pacer
            .delay(Duration::ZERO, mtu.into(), mtu, huge_window, Some(rate), now)
            .expect("explicit pacing_rate must pace even at zero RTT / huge window");
        assert_eq!(delay.duration_since(now), Duration::from_millis(1));

        // Sub-byte interval (0.5us at 1.2 MB/s = 0.6 B -> 0 tokens) must NOT discard
        // accumulated time; calling again at +1ms must still refill 1200 B.
        assert!(
            pacer
                .delay(
                    Duration::ZERO,
                    mtu.into(),
                    mtu,
                    huge_window,
                    Some(rate),
                    now + Duration::from_nanos(500),
                )
                .is_some()
        );
        assert_eq!(
            pacer.delay(
                Duration::ZERO,
                mtu.into(),
                mtu,
                huge_window,
                Some(rate),
                now + Duration::from_millis(1),
            ),
            None
        );
        assert_eq!(pacer.tokens(), u64::from(mtu));

        // Cache invalidation on `pacing_rate` change (even when window & mtu are unchanged):
        // 12 MB/s -> 3ms capacity = 36_000 B; dropping back clamps tokens to 3600 B.
        let fast_rate = 12_000_000u64;
        assert_eq!(
            pacer.delay(
                Duration::ZERO,
                mtu.into(),
                mtu,
                huge_window,
                Some(fast_rate),
                now + Duration::from_millis(1),
            ),
            None
        );
        assert_eq!(pacer.capacity(), 36_000);
        // Refill up to 36_000 B by advancing 4ms (12 MB/s * 4ms = 48_000 -> clamped to 36_000).
        pacer.on_transmit(mtu);
        assert_eq!(
            pacer.delay(
                Duration::ZERO,
                36_000,
                mtu,
                huge_window,
                Some(fast_rate),
                now + Duration::from_millis(5),
            ),
            None
        );
        assert_eq!(pacer.tokens(), 36_000);
        // Drop back to 1.2 MB/s -> capacity drops to 3600 and tokens clamp to 3600.
        assert_eq!(
            pacer.delay(
                Duration::ZERO,
                mtu.into(),
                mtu,
                huge_window,
                Some(rate),
                now + Duration::from_millis(5),
            ),
            None
        );
        assert_eq!(pacer.capacity(), 3 * u64::from(mtu));
        assert_eq!(pacer.tokens(), 3 * u64::from(mtu));

        // Switching back to BBR (`None` or `Some(0)`) invalidates `last_pacing_rate` and
        // restores upstream `optimal_capacity` (window * 2ms / rtt, min 10 * mtu).
        let bbr_win = 2_000_000u64;
        let bbr_rtt = Duration::from_millis(50);
        assert_eq!(
            pacer.delay(
                bbr_rtt,
                mtu.into(),
                mtu,
                bbr_win,
                Some(0),
                now + Duration::from_millis(5),
            ),
            None
        );
        assert_eq!(pacer.capacity(), 80_000);
    }

    /// Mirrors vendored `quinn-proto` `pacing::tests::explicit_pacing_rate_edt_1ms_timer_wheel_with_jitter`
    /// in the root crate so it runs under `cargo test --offline`. Simulates Tokio's 1ms timer wheel
    /// + [0, 250us] scheduling jitter across 1/5/10/20/50 Mbps x 0/5% loss (both GSO 2*mtu and
    /// single-packet 1*mtu), asserting steady-state wire rate in [0.98, 1.02]*rate and max 10ms
    /// burst <= `hy2_brutal_netem.py::compute_max_10ms_burst_limit_bytes`.
    #[test]
    fn brutal_vendored_pacer_edt_1ms_timer_wheel_with_jitter() {
        fn max_10ms_burst_limit_bytes(mbps: f64, loss_pct: f64, mtu: u16) -> u64 {
            let ack_rate = (1.0 - loss_pct / 100.0).max(0.8);
            let rate_bps_eff = (mbps * 1e6 / 8.0) / ack_rate;
            let mtu_u64 = u64::from(mtu);
            let pacer_cap = ((rate_bps_eff * 0.002) as u64).clamp(2 * mtu_u64, 256 * mtu_u64);
            (pacer_cap as f64 + rate_bps_eff * 0.010 * 1.25 + (2 * mtu_u64) as f64) as u64
        }

        fn simulate_rate(mbps: f64, loss_pct: f64, mtu: u16, use_gso: bool) {
            let ack_rate = (1.0 - loss_pct / 100.0).max(0.8);
            let rate = ((mbps * 1e6 / 8.0) / ack_rate).round() as u64;
            let t0 = std::time::Instant::now();
            let mut now = t0;
            let mut pacer = quinn_proto::Pacer::new(Duration::from_millis(50), 250_000, mtu, now);
            let sim_dur = Duration::from_secs(2);
            let warmup = Duration::from_millis(200);
            let mut rng: u64 = 0x9e37_79b9_7f4a_7c15
                ^ (rate.wrapping_mul(31))
                ^ (if use_gso { 0x55aa } else { 0xaa55 });

            let mut tx_events: Vec<(Duration, u64)> = Vec::new();
            let mut steady_bytes: u64 = 0;

            while now.duration_since(t0) < sim_dur {
                let mut untracked: u64 = 0;

                let target_wake = loop {
                    let bytes_to_send = u64::from(mtu) + untracked;
                    match pacer.delay(Duration::ZERO, bytes_to_send, mtu, 500_000, Some(rate), now)
                    {
                        None => {
                            if untracked > 0 {
                                pacer.on_transmit(mtu);
                                let rel = now.duration_since(t0);
                                if rel >= warmup {
                                    steady_bytes += u64::from(mtu);
                                    tx_events.push((rel, u64::from(mtu)));
                                }
                            }
                            if use_gso {
                                untracked = u64::from(mtu);
                            } else {
                                pacer.on_transmit(mtu);
                                let rel = now.duration_since(t0);
                                if rel >= warmup {
                                    steady_bytes += u64::from(mtu);
                                    tx_events.push((rel, u64::from(mtu)));
                                }
                                untracked = 0;
                            }
                        }
                        Some(target_wake) => {
                            if untracked > 0 {
                                pacer.on_transmit(mtu);
                                let rel = now.duration_since(t0);
                                if rel >= warmup {
                                    steady_bytes += u64::from(mtu);
                                    tx_events.push((rel, u64::from(mtu)));
                                }
                            }
                            break target_wake;
                        }
                    }
                };
                let target_rel_us = target_wake.duration_since(t0).as_micros() as u64;
                let wheel_tick_us = target_rel_us.div_ceil(1000) * 1000;
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let jitter_us = (rng >> 33) % 251; // 0..=250us
                let next_now = t0 + Duration::from_micros(wheel_tick_us + jitter_us);
                now = next_now.max(now + Duration::from_micros(1));
            }

            let steady_dur_s = (now.duration_since(t0) - warmup).as_secs_f64();
            let achieved_bps = steady_bytes as f64 / steady_dur_s;
            let ratio = achieved_bps / rate as f64;
            assert!(
                (0.98..=1.02).contains(&ratio),
                "EDT rate drift for {mbps}Mbps loss={loss_pct}% gso={use_gso}: achieved={achieved_bps:.0}B/s vs target={rate}B/s (ratio={ratio:.4})"
            );

            let burst_limit = max_10ms_burst_limit_bytes(mbps, loss_pct, mtu);
            let mut max_10ms: u64 = 0;
            let mut left = 0usize;
            let mut win_bytes: u64 = 0;
            for right in 0..tx_events.len() {
                win_bytes += tx_events[right].1;
                while tx_events[right].0.saturating_sub(tx_events[left].0)
                    > Duration::from_millis(10)
                {
                    win_bytes -= tx_events[left].1;
                    left += 1;
                }
                if win_bytes > max_10ms {
                    max_10ms = win_bytes;
                }
            }
            assert!(
                max_10ms <= burst_limit,
                "10ms burst exceeded for {mbps}Mbps loss={loss_pct}% gso={use_gso}: max_10ms={max_10ms}B > limit={burst_limit}B"
            );
        }

        let mtu = 1452u16;
        for mbps in [1.0, 5.0, 10.0, 20.0, 50.0] {
            for loss_pct in [0.0, 3.0, 5.0] {
                for use_gso in [false, true] {
                    simulate_rate(mbps, loss_pct, mtu, use_gso);
                }
            }
        }
    }

    /// Proves mathematically and empirically that `pacing_rem_num` MUST be ADDED (not subtracted)
    /// in `bytes_to_duration_ceil`: `exact_origin = origin + rem_num / rate`, so `ready_at =
    /// origin + ceil((bytes * 1e9 + rem_num) / rate)` matches exact rational `ceil(total_bytes * 1e9 / rate)`.
    #[test]
    fn brutal_vendored_pacer_exact_subnanosecond_remainder() {
        for (rate, pkt_len, count) in [
            (3u64, 1u16, 12u64),
            (6_443_299u64, 1452u16, 10_000u64), // 50 Mbps at 3% loss (1/0.97)
            (7_000_003u64, 1200u16, 10_000u64),
            (10_000_000_000u64, 1u16, 25u64),
        ] {
            let t0 = std::time::Instant::now();
            let mut now = t0;
            // Construct pacer with minimal initial capacity, drain initial burst to empty origin.
            let mut pacer =
                quinn_proto::Pacer::new(Duration::from_millis(50), 100_000, pkt_len, now);
            let mut drained: u64 = 0;
            while pacer
                .delay(Duration::ZERO, u64::from(pkt_len), pkt_len, 100_000, Some(rate), now)
                .is_none()
            {
                pacer.on_transmit(pkt_len);
                drained += u64::from(pkt_len);
                if drained > 10_000_000 {
                    break;
                }
            }
            // Wait until the first scheduled packet wakes up, then verify exact long-term rate
            // over `count` packets with zero cumulative drift (< 1 ns total error).
            let start_wake = pacer
                .delay(Duration::ZERO, u64::from(pkt_len), pkt_len, 100_000, Some(rate), now)
                .expect("bucket must be empty after draining initial burst");
            now = start_wake;
            let measure_t0 = now;
            for _ in 0..count {
                while let Some(wake) = pacer.delay(
                    Duration::ZERO,
                    u64::from(pkt_len),
                    pkt_len,
                    100_000,
                    Some(rate),
                    now,
                ) {
                    now = wake;
                }
                pacer.on_transmit(pkt_len);
            }
            // Wait for the credit of the `count`-th packet to finish draining
            let end_wake = pacer
                .delay(Duration::ZERO, u64::from(pkt_len), pkt_len, 100_000, Some(rate), now)
                .unwrap_or(now);
            let elapsed_ns = end_wake.duration_since(measure_t0).as_nanos();
            let expected_ns =
                (u128::from(count) * u128::from(pkt_len) * 1_000_000_000) / u128::from(rate);
            let diff_ns = elapsed_ns.abs_diff(expected_ns);
            // Must agree with exact rational time to within 1 packet + 2 ns (proving zero drift).
            let one_pkt_ns = (u128::from(pkt_len) * 1_000_000_000).div_ceil(u128::from(rate));
            assert!(
                diff_ns <= one_pkt_ns + 2,
                "rate={rate} pkt_len={pkt_len} count={count}: elapsed={elapsed_ns}ns vs expected={expected_ns}ns (diff={diff_ns}ns)"
            );
        }
    }

    /// P4-1 regression: concurrent `Hy2CcState::set` must never allow a reader to observe
    /// the new `rate_bps` paired with the stale `ack_rate` (e.g. 50 Mbps * 1.25 = 7_812_500 B/s).
    #[test]
    fn brutal_cc_state_concurrent_set_snapshot_is_atomic() {
        use quinn::congestion::Controller as _;
        for _ in 0..300 {
            let now = std::time::Instant::now();
            let cc = Hy2CcState::new(100_000_000);
            let mut b = Brutal::new(cc.clone(), now, 1200);
            b.rtt = Some(Duration::from_millis(100));
            b.estimator.record(now, 800, 200); // ack_rate = 0.8, comp = 1.25
            b.ack_rate = b.estimator.ack_rate(now);
            // Sanity: before rate change, 100Mbps * 1.25 -> pacing = 15_625_000 B/s, cwnd = 3_125_000.
            assert_eq!(b.pacing_rate(), Some(15_625_000));
            assert_eq!(b.window(), 3_125_000);

            let barrier = Arc::new(std::sync::Barrier::new(2));
            let writer = {
                let cc = cc.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    cc.set(50_000_000);
                })
            };
            barrier.wait();
            for _ in 0..256 {
                let p = b.pacing_rate().unwrap();
                let w = b.window();
                let m = b.metrics();
                // Valid states:
                // - Old (100Mbps, comp=1.25): pacing=15_625_000, cwnd=3_125_000, metrics=125_000_000
                // - New (50Mbps,  comp=1.00): pacing= 6_250_000, cwnd=1_250_000, metrics= 50_000_000
                // Torn state (50Mbps, comp=1.25 -> 7_812_500 / 1_562_500 / 62_500_000) is forbidden.
                assert!(
                    p == 15_625_000 || p == 6_250_000,
                    "torn pacing_rate snapshot observed: {p}"
                );
                assert!(
                    w == 3_125_000 || w == 1_250_000,
                    "torn cwnd snapshot observed: {w}"
                );
                let mp = m.pacing_rate.unwrap();
                assert!(
                    mp == 125_000_000 || mp == 50_000_000,
                    "torn metrics pacing_rate snapshot observed: {mp}"
                );
            }
            writer.join().unwrap();
            assert_eq!(b.pacing_rate(), Some(6_250_000));
            assert_eq!(b.window(), 1_250_000);
        }
    }

    /// Deterministic in-memory `quinn_proto::Endpoint` + `Connection` test verifying the full
    /// vendored `quinn-proto` wiring end-to-end without sockets or CI timing jitter:
    /// 1. `poll_transmit` queries `Brutal::pacing_rate()` and paces steady-state wire bytes
    ///    strictly within `[0.95, 1.05] * target` (5 Mbps).
    /// 2. `on_packet_acked` feeds `Brutal::on_ack` (+1 per ack-eliciting packet).
    /// 3. Dropping 10% of client->server 1-RTT data packets invokes `detect_lost_packets` ->
    ///    `Brutal::on_lost_packets` with exact packet counts, activating Brutal loss compensation
    ///    (`pacing_rate` rises toward `target / 0.9`) while keeping `cwnd >= 2 * BDP * comp`.
    /// 4. Dropping server->client ACK-only packets does NOT trigger `on_lost_packets`.
    /// 5. Path validation (`self.path.challenge.is_some()`) suppresses both `on_ack` and
    ///    `on_lost_packets` symmetrically.
    #[test]
    fn brutal_quinn_connection_wires_on_ack_on_lost_packets_and_pacing() {
        use quinn::congestion::Controller;
        use std::collections::VecDeque;
        use std::sync::atomic::AtomicU64;

        #[derive(Default)]
        struct SpyStats {
            acked: AtomicU64,
            lost_batches: AtomicU64,
            lost_pkts: AtomicU64,
            lost_bytes: AtomicU64,
            pacing_queries: AtomicU64,
            last_pacing_rate: AtomicU64,
            last_window: AtomicU64,
        }

        struct SpyBrutal {
            inner: Box<dyn Controller>,
            stats: Arc<SpyStats>,
        }
        impl Controller for SpyBrutal {
            fn on_sent(&mut self, now: std::time::Instant, bytes: u64, last_packet_number: u64) {
                self.inner.on_sent(now, bytes, last_packet_number);
            }
            fn on_ack(
                &mut self,
                now: std::time::Instant,
                sent: std::time::Instant,
                bytes: u64,
                app_limited: bool,
                rtt: &quinn_proto::RttEstimator,
            ) {
                self.stats.acked.fetch_add(1, Ordering::Relaxed);
                self.inner.on_ack(now, sent, bytes, app_limited, rtt);
            }
            fn on_end_acks(
                &mut self,
                now: std::time::Instant,
                in_flight: u64,
                app_limited: bool,
                largest_packet_num_acked: Option<u64>,
            ) {
                self.inner
                    .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
            }
            fn on_congestion_event(
                &mut self,
                now: std::time::Instant,
                sent: std::time::Instant,
                is_persistent_congestion: bool,
                lost_bytes: u64,
            ) {
                self.inner
                    .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
            }
            fn on_lost_packets(
                &mut self,
                now: std::time::Instant,
                lost_packets: u64,
                lost_bytes: u64,
                is_persistent_congestion: bool,
            ) {
                self.stats.lost_batches.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .lost_pkts
                    .fetch_add(lost_packets, Ordering::Relaxed);
                self.stats
                    .lost_bytes
                    .fetch_add(lost_bytes, Ordering::Relaxed);
                self.inner.on_lost_packets(
                    now,
                    lost_packets,
                    lost_bytes,
                    is_persistent_congestion,
                );
            }
            fn on_mtu_update(&mut self, new_mtu: u16) {
                self.inner.on_mtu_update(new_mtu);
            }
            fn window(&self) -> u64 {
                let w = self.inner.window();
                self.stats.last_window.store(w, Ordering::Relaxed);
                w
            }
            fn pacing_rate(&self) -> Option<u64> {
                let r = self.inner.pacing_rate();
                self.stats.pacing_queries.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .last_pacing_rate
                    .store(r.unwrap_or(0), Ordering::Relaxed);
                r
            }
            fn metrics(&self) -> quinn::congestion::ControllerMetrics {
                self.inner.metrics()
            }
            fn clone_box(&self) -> Box<dyn Controller> {
                Box::new(Self {
                    inner: self.inner.clone_box(),
                    stats: self.stats.clone(),
                })
            }
            fn initial_window(&self) -> u64 {
                self.inner.initial_window()
            }
            fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
                self
            }
        }

        struct SpyBrutalFactory {
            cc: Arc<Hy2CcState>,
            stats: Arc<SpyStats>,
        }
        impl quinn::congestion::ControllerFactory for SpyBrutalFactory {
            fn build(
                self: Arc<Self>,
                now: std::time::Instant,
                current_mtu: u16,
            ) -> Box<dyn Controller> {
                Box::new(SpyBrutal {
                    inner: Arc::new(BrutalConfig {
                        cc: self.cc.clone(),
                    })
                    .build(now, current_mtu),
                    stats: self.stats.clone(),
                })
            }
        }

        // Build deterministic rustls server & client configs (ring provider, self-signed cert).
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            certified.key_pair.serialize_der().into(),
        );
        let provider = Arc::new(crate::tls_util::ring_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_tls.alpn_protocols = vec![b"h3".to_vec()];

        let target_bps = 5_000_000u64; // 5 Mbps -> 625_000 B/s
        let target_bytes_per_sec = target_bps / 8;
        let cli_stats = Arc::new(SpyStats::default());
        let srv_stats = Arc::new(SpyStats::default());

        let mut cli_tc = quinn_proto::TransportConfig::default();
        cli_tc.congestion_controller_factory(Arc::new(SpyBrutalFactory {
            cc: Hy2CcState::new(target_bps),
            stats: cli_stats.clone(),
        }));
        cli_tc.mtu_discovery_config(None);

        let mut srv_tc = quinn_proto::TransportConfig::default();
        srv_tc.congestion_controller_factory(Arc::new(SpyBrutalFactory {
            cc: Hy2CcState::new(target_bps),
            stats: srv_stats.clone(),
        }));
        srv_tc.mtu_discovery_config(None);
        // Large receive windows so the server does not emit MAX_DATA / MAX_STREAM_DATA
        // ack-eliciting control frames during Phase 1's pure ACK-only drop check.
        srv_tc.receive_window(quinn_proto::VarInt::from_u32(10 * 1024 * 1024));
        srv_tc.stream_receive_window(quinn_proto::VarInt::from_u32(10 * 1024 * 1024));

        let mut cli_cfg = quinn_proto::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls).unwrap(),
        ));
        cli_cfg.transport_config(Arc::new(cli_tc));

        let mut srv_cfg = quinn_proto::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        srv_cfg.transport_config(Arc::new(srv_tc));

        let mut cli_ep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            None,
            false,
            Some([1u8; 32]),
        );
        let mut srv_ep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            Some(Arc::new(srv_cfg)),
            false,
            Some([2u8; 32]),
        );

        let cli_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let cli_addr_migrated: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let srv_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let mut now = std::time::Instant::now();
        let one_way = Duration::from_millis(20); // 40ms RTT

        let (cli_h, mut cli_conn) = cli_ep
            .connect(now, cli_cfg, srv_addr, "localhost")
            .unwrap();
        let mut srv_pair: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)> = None;
        let mut queue: VecDeque<(std::time::Instant, bool, SocketAddr, Vec<u8>)> = VecDeque::new();
        let mut srv_recv_streams: Vec<quinn_proto::StreamId> = Vec::new();
        let mut cli_recv_streams: Vec<quinn_proto::StreamId> = Vec::new();

        struct LinkPolicy {
            c2s_drop_every: u64,
            c2s_large_seen: u64,
            c2s_dropped_ack_eliciting: u64,
            s2c_drop_small_budget: u64,
            s2c_drop_all: bool,
            cli_src: SocketAddr,
            c2s_wire_bytes: u64,
            c2s_first_send: Option<std::time::Instant>,
            c2s_last_send: Option<std::time::Instant>,
            record_c2s_wire: bool,
        }
        let mut policy = LinkPolicy {
            c2s_drop_every: 0,
            c2s_large_seen: 0,
            c2s_dropped_ack_eliciting: 0,
            s2c_drop_small_budget: 0,
            s2c_drop_all: false,
            cli_src: cli_addr,
            c2s_wire_bytes: 0,
            c2s_first_send: None,
            c2s_last_send: None,
            record_c2s_wire: false,
        };

        let step = |now: &mut std::time::Instant,
                        cli_ep: &mut quinn_proto::Endpoint,
                        cli_conn: &mut quinn_proto::Connection,
                        srv_ep: &mut quinn_proto::Endpoint,
                        srv_pair: &mut Option<(
                            quinn_proto::ConnectionHandle,
                            quinn_proto::Connection,
                        )>,
                        queue: &mut VecDeque<(std::time::Instant, bool, SocketAddr, Vec<u8>)>,
                        srv_recv_streams: &mut Vec<quinn_proto::StreamId>,
                        cli_recv_streams: &mut Vec<quinn_proto::StreamId>,
                        policy: &mut LinkPolicy| -> usize {
            let mut srv_bytes_read = 0usize;
            // 1. Drain outbound transmits from client and server at `now`.
            let mut buf = Vec::new();
            while let Some(t) = cli_conn.poll_transmit(*now, 1, &mut buf) {
                let pkt = buf[..t.size].to_vec();
                buf.clear();
                if policy.record_c2s_wire {
                    policy.c2s_wire_bytes += pkt.len() as u64;
                    if policy.c2s_first_send.is_none() {
                        policy.c2s_first_send = Some(*now);
                    }
                    policy.c2s_last_send = Some(*now);
                }
                let mut drop_it = false;
                if policy.c2s_drop_every > 0 && pkt.len() > 200 {
                    policy.c2s_large_seen += 1;
                    if policy.c2s_large_seen % policy.c2s_drop_every == 0 {
                        drop_it = true;
                        policy.c2s_dropped_ack_eliciting += 1;
                    }
                }
                if !drop_it {
                    queue.push_back((*now + one_way, true, policy.cli_src, pkt));
                }
            }
            if let Some((_, ref mut srv_conn)) = srv_pair {
                while {
                    let f_before = srv_conn.stats().frame_tx;
                    if let Some(t) = srv_conn.poll_transmit(*now, 1, &mut buf) {
                        let pkt = buf[..t.size].to_vec();
                        buf.clear();
                        let f_after = srv_conn.stats().frame_tx;
                        let is_pure_ack = f_after.acks > f_before.acks
                            && f_after.ping == f_before.ping
                            && f_after.stream == f_before.stream
                            && f_after.crypto == f_before.crypto
                            && f_after.handshake_done == f_before.handshake_done
                            && f_after.max_data == f_before.max_data
                            && f_after.max_stream_data == f_before.max_stream_data
                            && f_after.max_streams_bidi == f_before.max_streams_bidi
                            && f_after.max_streams_uni == f_before.max_streams_uni
                            && f_after.new_connection_id == f_before.new_connection_id
                            && f_after.new_token == f_before.new_token
                            && f_after.path_challenge == f_before.path_challenge
                            && f_after.path_response == f_before.path_response
                            && f_after.ack_frequency == f_before.ack_frequency
                            && f_after.immediate_ack == f_before.immediate_ack
                            && f_after.reset_stream == f_before.reset_stream
                            && f_after.stop_sending == f_before.stop_sending
                            && f_after.datagram == f_before.datagram
                            && f_after.retire_connection_id == f_before.retire_connection_id
                            && f_after.connection_close == f_before.connection_close;
                        let mut drop_it = policy.s2c_drop_all;
                        if !drop_it && policy.s2c_drop_small_budget > 0 && is_pure_ack {
                            policy.s2c_drop_small_budget -= 1;
                            drop_it = true;
                        }
                        if !drop_it {
                            queue.push_back((*now + one_way, false, srv_addr, pkt));
                        }
                        true
                    } else {
                        false
                    }
                } {}
            }

            // 2. Drain endpoint events.
            while let Some(ev) = cli_conn.poll_endpoint_events() {
                if let Some(ce) = cli_ep.handle_event(cli_h, ev) {
                    cli_conn.handle_event(ce);
                }
            }
            if let Some((srv_h, ref mut srv_conn)) = srv_pair {
                while let Some(ev) = srv_conn.poll_endpoint_events() {
                    if let Some(ce) = srv_ep.handle_event(*srv_h, ev) {
                        srv_conn.handle_event(ce);
                    }
                }
            }

            // 3. Advance clock to the earliest pending delivery or timer.
            let mut next_t = queue.front().map(|x| x.0);
            if let Some(t) = cli_conn.poll_timeout() {
                next_t = Some(next_t.map_or(t, |cur| cur.min(t)));
            }
            if let Some((_, ref mut srv_conn)) = srv_pair {
                if let Some(t) = srv_conn.poll_timeout() {
                    next_t = Some(next_t.map_or(t, |cur| cur.min(t)));
                }
            }
            if let Some(t) = next_t {
                if t > *now {
                    *now = t;
                }
            }

            // 4. Fire timers.
            if cli_conn.poll_timeout().is_some_and(|t| t <= *now) {
                cli_conn.handle_timeout(*now);
            }
            if let Some((_, ref mut srv_conn)) = srv_pair {
                if srv_conn.poll_timeout().is_some_and(|t| t <= *now) {
                    srv_conn.handle_timeout(*now);
                }
            }

            // 5. Deliver due packets.
            let mut resp_buf = Vec::new();
            while queue.front().is_some_and(|x| x.0 <= *now) {
                let (_, c2s, src, pkt) = queue.pop_front().unwrap();
                if c2s {
                    resp_buf.clear();
                    if let Some(ev) = srv_ep.handle(
                        *now,
                        src,
                        None,
                        None,
                        bytes::BytesMut::from(pkt.as_slice()),
                        &mut resp_buf,
                    ) {
                        match ev {
                            quinn_proto::DatagramEvent::NewConnection(inc) => {
                                let pair = srv_ep.accept(inc, *now, &mut resp_buf, None).unwrap();
                                *srv_pair = Some(pair);
                            }
                            quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                                if let Some((_, ref mut srv_conn)) = srv_pair {
                                    srv_conn.handle_event(ce);
                                }
                            }
                            quinn_proto::DatagramEvent::Response(_) => {}
                        }
                    }
                } else {
                    resp_buf.clear();
                    if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = cli_ep.handle(
                        *now,
                        src,
                        None,
                        None,
                        bytes::BytesMut::from(pkt.as_slice()),
                        &mut resp_buf,
                    ) {
                        cli_conn.handle_event(ce);
                    }
                }
            }

            // 6. Drain connection events and stream reads.
            while cli_conn.poll().is_some() {}
            while let Some(sid) = cli_conn.streams().accept(quinn_proto::Dir::Uni) {
                cli_recv_streams.push(sid);
            }
            for &sid in cli_recv_streams.iter() {
                if let Ok(mut chunks) = cli_conn.recv_stream(sid).read(true) {
                    while let Ok(Some(_)) = chunks.next(usize::MAX) {}
                    let _ = chunks.finalize();
                }
            }
            if let Some((_, ref mut srv_conn)) = srv_pair {
                while srv_conn.poll().is_some() {}
                while let Some(sid) = srv_conn.streams().accept(quinn_proto::Dir::Uni) {
                    srv_recv_streams.push(sid);
                }
                for &sid in srv_recv_streams.iter() {
                    if let Ok(mut chunks) = srv_conn.recv_stream(sid).read(true) {
                        while let Ok(Some(c)) = chunks.next(usize::MAX) {
                            srv_bytes_read += c.bytes.len();
                        }
                        let _ = chunks.finalize();
                    }
                }
            }
            srv_bytes_read
        };

        // Complete handshake.
        for _ in 0..200 {
            step(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_recv_streams,
                &mut cli_recv_streams,
                &mut policy,
            );
            if !cli_conn.is_handshaking()
                && srv_pair
                    .as_ref()
                    .is_some_and(|(_, s)| !s.is_handshaking())
            {
                break;
            }
        }
        assert!(!cli_conn.is_handshaking(), "handshake failed to complete");
        // Drain post-handshake HANDSHAKE_DONE / NEW_CONNECTION_ID control packets before
        // Phase 1 so server->client packets during Phase 1 are pure ACK-only packets.
        for _ in 0..40 {
            step(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_recv_streams,
                &mut cli_recv_streams,
                &mut policy,
            );
            if queue.is_empty() {
                break;
            }
        }

        // Phase 1: 0% loss, 256 KiB @ 5 Mbps; also drop 5 server->client ACK-only packets
        // to verify ACK-only losses never trigger `on_lost_packets` on the server.
        let payload = vec![0xabu8; 256 * 1024];
        let s1 = cli_conn.streams().open(quinn_proto::Dir::Uni).unwrap();
        let mut written = 0usize;
        let mut received = 0usize;
        policy.record_c2s_wire = true;
        policy.s2c_drop_small_budget = 5;
        for _ in 0..5000 {
            if written < payload.len() {
                if let Ok(n) = cli_conn.send_stream(s1).write(&payload[written..]) {
                    written += n;
                    if written == payload.len() {
                        let _ = cli_conn.send_stream(s1).finish();
                    }
                }
            }
            received += step(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_recv_streams,
                &mut cli_recv_streams,
                &mut policy,
            );
            if received >= payload.len() && queue.is_empty() {
                break;
            }
        }
        assert_eq!(received, payload.len(), "Phase 1 transfer incomplete");
        assert!(
            cli_stats.acked.load(Ordering::Relaxed) >= 150,
            "Connection::on_packet_acked must invoke Brutal::on_ack"
        );
        assert_eq!(cli_stats.lost_pkts.load(Ordering::Relaxed), 0);
        assert!(cli_stats.pacing_queries.load(Ordering::Relaxed) > 0);
        assert_eq!(
            cli_stats.last_pacing_rate.load(Ordering::Relaxed),
            target_bytes_per_sec
        );
        // Verify ACK-only drops did NOT trigger server `on_lost_packets`.
        // Send a server ping so client ACKs a higher PN and forces `detect_lost_packets`
        // to mark the 5 dropped ACK-only packets as lost in `stats().path.lost_packets`.
        assert_eq!(
            policy.s2c_drop_small_budget, 0,
            "expected to drop 5 pure server->client ACK-only packets"
        );
        if let Some((_, ref mut srv_conn)) = srv_pair {
            srv_conn.ping();
        }
        for _ in 0..20 {
            step(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_recv_streams,
                &mut cli_recv_streams,
                &mut policy,
            );
            if queue.is_empty() {
                break;
            }
        }
        assert!(
            srv_pair.as_ref().unwrap().1.stats().path.lost_packets >= 5,
            "detect_lost_packets must have detected the 5 dropped ACK-only packets (got {})",
            srv_pair.as_ref().unwrap().1.stats().path.lost_packets
        );
        assert_eq!(
            srv_stats.lost_pkts.load(Ordering::Relaxed),
            0,
            "dropped ACK-only packets must not invoke on_lost_packets"
        );
        // Verify deterministic wire pacing rate is tightly within [0.95, 1.05] * target.
        let dur = policy
            .c2s_last_send
            .unwrap()
            .duration_since(policy.c2s_first_send.unwrap())
            .as_secs_f64();
        let measured_bps = policy.c2s_wire_bytes as f64 / dur;
        let ratio = measured_bps / target_bytes_per_sec as f64;
        assert!(
            (0.95..=1.05).contains(&ratio),
            "deterministic wire pacing ratio {ratio:.4} outside [0.95, 1.05] (measured={measured_bps:.0} B/s, target={target_bytes_per_sec} B/s)"
        );

        // Phase 2: 10% client->server data packet loss -> verify real `detect_lost_packets`
        // invokes `Brutal::on_lost_packets` and activates Brutal loss compensation.
        policy.record_c2s_wire = false;
        policy.c2s_drop_every = 10;
        let s2 = cli_conn.streams().open(quinn_proto::Dir::Uni).unwrap();
        let mut written2 = 0usize;
        let mut received2 = 0usize;
        for _ in 0..8000 {
            if written2 < payload.len() {
                if let Ok(n) = cli_conn.send_stream(s2).write(&payload[written2..]) {
                    written2 += n;
                    if written2 == payload.len() {
                        let _ = cli_conn.send_stream(s2).finish();
                    }
                }
            }
            received2 += step(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_recv_streams,
                &mut cli_recv_streams,
                &mut policy,
            );
            if received2 >= payload.len() && queue.is_empty() {
                break;
            }
        }
        assert_eq!(received2, payload.len(), "Phase 2 transfer incomplete");
        assert!(
            cli_stats.lost_batches.load(Ordering::Relaxed) > 0,
            "detect_lost_packets must invoke Brutal::on_lost_packets"
        );
        assert!(
            policy.c2s_dropped_ack_eliciting >= 15,
            "expected >=15 dropped c2s data packets in Phase 2, got {}",
            policy.c2s_dropped_ack_eliciting
        );
        assert_eq!(
            cli_stats.lost_pkts.load(Ordering::Relaxed),
            policy.c2s_dropped_ack_eliciting,
            "Brutal::on_lost_packets must match exact dropped ack-eliciting packet count"
        );
        assert_eq!(
            cli_conn.stats().path.lost_packets,
            policy.c2s_dropped_ack_eliciting,
            "quinn-proto path.lost_packets must match exact dropped packet count"
        );
        let comp_pacing = cli_stats.last_pacing_rate.load(Ordering::Relaxed);
        let max_comp_pacing = (target_bytes_per_sec as f64 * 1.25).round() as u64;
        assert!(
            comp_pacing > target_bytes_per_sec && comp_pacing <= max_comp_pacing,
            "expected loss-compensated pacing_rate in ({target_bytes_per_sec}, {max_comp_pacing}], got {comp_pacing}"
        );
        // cwnd must stay >= 2 * BDP (50_000 B at 5Mbps * 40ms) and never collapse on loss.
        assert!(
            cli_stats.last_window.load(Ordering::Relaxed) >= 45_000,
            "Brutal cwnd collapsed on packet loss: {}",
            cli_stats.last_window.load(Ordering::Relaxed)
        );

        // Phase 3: P3-2 symmetry guard (`self.path.challenge.is_none()` +
        // `info.path_generation == self.path.generation()`).
        // Server sends 6 data packets on old path (gen 0); drop packet #1 and let #2..#6 reach
        // client so client generates an ACK triggering packet-threshold loss detection for #1.
        // Hold that client ACK packet, deliver a newer packet from `cli_addr_migrated` first so
        // server migrates to gen 1 (`path.challenge.is_some()`), then deliver the older held ACK.
        // `detect_lost_packets` MUST run (`stats().path.lost_packets` increments) while BOTH
        // `srv_stats.acked` and `srv_stats.lost_pkts` stay frozen.
        let ss = srv_pair
            .as_mut()
            .unwrap()
            .1
            .streams()
            .open(quinn_proto::Dir::Uni)
            .unwrap();
        let _ = srv_pair
            .as_mut()
            .unwrap()
            .1
            .send_stream(ss)
            .write(&[0x42u8; 8 * 1024]);
        let _ = srv_pair.as_mut().unwrap().1.send_stream(ss).finish();

        // Collect server's outbound packets on gen 0: drop the first data packet, deliver the rest.
        let mut dropped_first_s2c = false;
        let mut s2c_delivered = 0usize;
        let mut held_c2s_acks: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut buf = Vec::new();
        for _ in 0..80 {
            if let Some((_, ref mut srv_conn)) = srv_pair {
                while let Some(t) = srv_conn.poll_transmit(now, 1, &mut buf) {
                    let pkt = buf[..t.size].to_vec();
                    buf.clear();
                    if !dropped_first_s2c && pkt.len() > 200 {
                        dropped_first_s2c = true;
                        continue;
                    }
                    queue.push_back((now + one_way, false, srv_addr, pkt));
                }
            }
            // Intercept client's ACK replies (hold them until after migration).
            while let Some(t) = cli_conn.poll_transmit(now, 1, &mut buf) {
                let pkt = buf[..t.size].to_vec();
                buf.clear();
                held_c2s_acks.push((cli_addr, pkt));
            }
            if queue.is_empty() && !held_c2s_acks.is_empty() && s2c_delivered >= 5 {
                break;
            }
            let mut next_t = queue.front().map(|x| x.0);
            if let Some(t) = cli_conn.poll_timeout() {
                next_t = Some(next_t.map_or(t, |cur| cur.min(t)));
            }
            if let Some((_, ref mut srv_conn)) = srv_pair {
                if let Some(t) = srv_conn.poll_timeout() {
                    next_t = Some(next_t.map_or(t, |cur| cur.min(t)));
                }
            }
            if let Some(t) = next_t {
                if t > now {
                    now = t;
                }
            }
            if cli_conn.poll_timeout().is_some_and(|t| t <= now) {
                cli_conn.handle_timeout(now);
            }
            if let Some((_, ref mut srv_conn)) = srv_pair {
                if srv_conn.poll_timeout().is_some_and(|t| t <= now) {
                    srv_conn.handle_timeout(now);
                }
            }
            let mut resp_buf = Vec::new();
            while queue.front().is_some_and(|x| x.0 <= now) {
                let (_, c2s, src, pkt) = queue.pop_front().unwrap();
                if !c2s {
                    s2c_delivered += 1;
                    resp_buf.clear();
                    if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = cli_ep.handle(
                        now,
                        src,
                        None,
                        None,
                        bytes::BytesMut::from(pkt.as_slice()),
                        &mut resp_buf,
                    ) {
                        cli_conn.handle_event(ce);
                    }
                }
            }
            while cli_conn.poll().is_some() {}
        }
        assert!(dropped_first_s2c, "expected to drop first gen-0 server data packet");
        assert!(
            s2c_delivered >= 5,
            "expected >=5 gen-0 server data packets delivered to client to trigger packet-threshold loss detection, got {s2c_delivered}"
        );
        assert!(
            !held_c2s_acks.is_empty(),
            "expected client ACK replies to hold across path migration"
        );

        // Now client sends a newer packet from `cli_addr_migrated` -> server migrates to gen 1
        // with `self.path.challenge = Some(...)`. Drive the virtual clock properly across
        // client pacing timers and link propagation (`one_way`) so `poll_transmit` never relies
        // on zero-delay coincidence.
        let s3 = cli_conn.streams().open(quinn_proto::Dir::Uni).unwrap();
        let _ = cli_conn.send_stream(s3).write(b"migrate-to-gen-1");
        let _ = cli_conn.send_stream(s3).finish();
        let mut resp_buf = Vec::new();
        let mut migration_pkts: Vec<(std::time::Instant, Vec<u8>)> = Vec::new();
        for _ in 0..40 {
            while let Some(t) = cli_conn.poll_transmit(now, 1, &mut buf) {
                let pkt = buf[..t.size].to_vec();
                buf.clear();
                migration_pkts.push((now + one_way, pkt));
            }
            if !migration_pkts.is_empty() {
                break;
            }
            if let Some(t) = cli_conn.poll_timeout() {
                if t > now {
                    now = t;
                }
                cli_conn.handle_timeout(now);
            } else {
                now += Duration::from_millis(1);
            }
        }
        assert!(
            !migration_pkts.is_empty(),
            "client must emit migration packet after advancing virtual clock"
        );
        let path_challenges_before = srv_pair
            .as_ref()
            .unwrap()
            .1
            .stats()
            .frame_tx
            .path_challenge;
        let mut delivered_migration = false;
        for (deliver_at, pkt) in migration_pkts {
            if deliver_at > now {
                now = deliver_at;
            }
            resp_buf.clear();
            if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = srv_ep.handle(
                now,
                cli_addr_migrated,
                None,
                None,
                bytes::BytesMut::from(pkt.as_slice()),
                &mut resp_buf,
            ) {
                srv_pair.as_mut().unwrap().1.handle_event(ce);
                delivered_migration = true;
            }
        }
        assert!(delivered_migration, "migration packet must be delivered to server");
        // Poll server transmit (advancing virtual clock if paced) to emit PATH_CHALLENGE,
        // proving the server actually migrated to gen 1 and holds an active path challenge
        // (we intentionally do NOT deliver PATH_CHALLENGE back to the client so validation stays active).
        let mut srv_emitted_challenge = false;
        for _ in 0..20 {
            if let Some((_, ref mut srv_conn)) = srv_pair {
                while let Some(t) = srv_conn.poll_transmit(now, 1, &mut buf) {
                    let _ = &buf[..t.size];
                    buf.clear();
                }
                if srv_conn.stats().frame_tx.path_challenge > path_challenges_before {
                    srv_emitted_challenge = true;
                    break;
                }
                if let Some(t) = srv_conn.poll_timeout() {
                    if t > now {
                        now = t;
                    }
                    srv_conn.handle_timeout(now);
                } else {
                    now += Duration::from_millis(1);
                }
            }
        }
        assert!(
            srv_emitted_challenge,
            "server must emit PATH_CHALLENGE after migration (proving active path validation on gen 1)"
        );

        let srv_acked_before = srv_stats.acked.load(Ordering::Relaxed);
        let srv_lost_before = srv_stats.lost_pkts.load(Ordering::Relaxed);
        let srv_path_lost_stat_before = srv_pair.as_ref().unwrap().1.stats().path.lost_packets;

        // Advance virtual clock slightly and deliver the held older ACKs (gen-0 packets) while
        // server is on gen 1 & actively validating.
        now += Duration::from_millis(1);
        for (src, pkt) in held_c2s_acks {
            resp_buf.clear();
            if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) = srv_ep.handle(
                now,
                src,
                None,
                None,
                bytes::BytesMut::from(pkt.as_slice()),
                &mut resp_buf,
            ) {
                srv_pair.as_mut().unwrap().1.handle_event(ce);
            }
        }
        let srv_path_lost_stat_after = srv_pair.as_ref().unwrap().1.stats().path.lost_packets;
        assert!(
            srv_path_lost_stat_after > srv_path_lost_stat_before,
            "detect_lost_packets must actually fire for the dropped gen-0 packet (before={srv_path_lost_stat_before}, after={srv_path_lost_stat_after})"
        );
        assert_eq!(
            srv_stats.acked.load(Ordering::Relaxed),
            srv_acked_before,
            "on_ack must be suppressed for old-generation / validating path packets"
        );
        assert_eq!(
            srv_stats.lost_pkts.load(Ordering::Relaxed),
            srv_lost_before,
            "on_lost_packets must be suppressed symmetrically with on_ack for old-generation / validating path packets"
        );
    }

    /// Independent golden-vector differential test against upstream `apernet/hysteria`
    /// (`core/internal/congestion/brutal/brutal.go` + `common/pacer.go`, spec §1.2).
    ///
    /// Every expected value below is computed independently from the upstream formulas
    /// (NOT generated by this implementation):
    /// - `pktInfoSlotCount = 5` (circular 1s slots indexed by `sec % 5`, valid iff `sec - slot_sec < 5`)
    /// - `minSampleCount = 50` (when `acked + lost < 50`, `ackRate = 1.0`)
    /// - `minAckRate = 0.8` (`ackRate = clamp(acked / (acked + lost), 0.8, 1.0)`, `comp = 1.0 / ackRate`)
    /// - `cwnd = max(4 * mtu, floor((bps / 8) * min(rtt, 10s) * 2 / ackRate))`
    /// - `pacing_rate = max(1, round((bps / 8) / ackRate))` bytes/s
    /// - `metrics.pacing_rate = round(bps / ackRate)` bits/s
    /// - `OnRetransmissionTimeout` / persistent congestion = no-op (lost packets still counted)
    /// - Rate change resets `pktInfoSlots` & `ackRate = 1.0`; same rate preserves window; `rate == 0` -> BBR.
    #[test]
    fn brutal_upstream_formula_golden_vectors() {
        use quinn::congestion::Controller as _;

        // ---- Sequence 1: 80 Mbps (10_000_000 B/s), 100ms RTT, mtu=1200 ----
        // Base 2*BDP = 10_000_000 * 0.1 * 2 = 2_000_000 B.
        // Tests 50-pkt threshold, 0.8 floor, RTO no-op, slot wrap (sec % 5), and 5s expiry.
        let t0 = std::time::Instant::now();
        let cc1 = Hy2CcState::new(80_000_000);
        let mut b1 = Brutal::new(cc1, t0, 1200);
        b1.rtt = Some(Duration::from_millis(100));

        #[derive(Clone, Copy)]
        struct Seq1Step {
            label: &'static str,
            sec: u64,
            add_ack: u64,
            add_lost: u64,
            rto_persistent: bool,
            exp_ack_rate: f64,
            exp_cwnd: u64,
            exp_pacing_bps_bytes: u64,
            exp_metrics_bps: u64,
        }
        let seq1: &[Seq1Step] = &[
            // S0: init (0/0 < 50) -> ack_rate=1.0
            Seq1Step {
                label: "S0_init",
                sec: 0,
                add_ack: 0,
                add_lost: 0,
                rto_persistent: false,
                exp_ack_rate: 1.0,
                exp_cwnd: 2_000_000,
                exp_pacing_bps_bytes: 10_000_000,
                exp_metrics_bps: 80_000_000,
            },
            // S1: t=0s, 30 ack + 19 lost = 49 < 50 -> ack_rate=1.0
            Seq1Step {
                label: "S1_below_min_sample_49",
                sec: 0,
                add_ack: 30,
                add_lost: 19,
                rto_persistent: false,
                exp_ack_rate: 1.0,
                exp_cwnd: 2_000_000,
                exp_pacing_bps_bytes: 10_000_000,
                exp_metrics_bps: 80_000_000,
            },
            // S2: t=0s, +1 lost -> 30/50 = 0.6 -> floored to 0.8 (comp=1.25)
            // cwnd = 2_000_000 * 1.25 = 2_500_000; pacing = 10_000_000 * 1.25 = 12_500_000
            Seq1Step {
                label: "S2_cross_50_floor_0.8",
                sec: 0,
                add_ack: 0,
                add_lost: 1,
                rto_persistent: false,
                exp_ack_rate: 0.8,
                exp_cwnd: 2_500_000,
                exp_pacing_bps_bytes: 12_500_000,
                exp_metrics_bps: 100_000_000,
            },
            // S3: t=1s, +50 ack -> window (80, 20) = 80/100 = 0.8 (comp=1.25)
            Seq1Step {
                label: "S3_t1_exact_0.8",
                sec: 1,
                add_ack: 50,
                add_lost: 0,
                rto_persistent: false,
                exp_ack_rate: 0.8,
                exp_cwnd: 2_500_000,
                exp_pacing_bps_bytes: 12_500_000,
                exp_metrics_bps: 100_000_000,
            },
            // S4: t=2s, +100 ack -> window (180, 20) = 0.9 (comp=10/9)
            // cwnd = floor(2_000_000 / 0.9) = 2_222_222; pacing = round(10_000_000 / 0.9) = 11_111_111
            Seq1Step {
                label: "S4_t2_ack_rate_0.9",
                sec: 2,
                add_ack: 100,
                add_lost: 0,
                rto_persistent: false,
                exp_ack_rate: 0.9,
                exp_cwnd: 2_222_222,
                exp_pacing_bps_bytes: 11_111_111,
                exp_metrics_bps: 88_888_889,
            },
            // S5: t=3s, RTO / persistent congestion + 50 lost -> RTO is no-op, losses counted:
            // window (180, 70) = 180/250 = 0.72 -> floored to 0.8 (comp=1.25)
            Seq1Step {
                label: "S5_t3_rto_noop_with_50_lost",
                sec: 3,
                add_ack: 0,
                add_lost: 50,
                rto_persistent: true,
                exp_ack_rate: 0.8,
                exp_cwnd: 2_500_000,
                exp_pacing_bps_bytes: 12_500_000,
                exp_metrics_bps: 100_000_000,
            },
            // S6: t=4s, +250 ack -> window (430, 70) = 430/500 = 0.86
            // cwnd = floor(2_000_000 / 0.86) = 2_325_581; pacing = round(10_000_000 / 0.86) = 11_627_907
            Seq1Step {
                label: "S6_t4_ack_rate_0.86",
                sec: 4,
                add_ack: 250,
                add_lost: 0,
                rto_persistent: false,
                exp_ack_rate: 0.86,
                exp_cwnd: 2_325_581,
                exp_pacing_bps_bytes: 11_627_907,
                exp_metrics_bps: 93_023_256,
            },
            // S7: t=5s, slot 5%5=0 overwrites t=0 (30,20) with (20,0):
            // window = t1(50,0)+t2(100,0)+t3(0,50)+t4(250,0)+t5(20,0) = (420, 50) -> 420/470 = 42/47
            // cwnd = floor(2_000_000 * 47/42) = 2_238_095; pacing = round(10_000_000 * 47/42) = 11_190_476
            Seq1Step {
                label: "S7_t5_slot0_wrap_42_over_47",
                sec: 5,
                add_ack: 20,
                add_lost: 0,
                rto_persistent: false,
                exp_ack_rate: 42.0 / 47.0,
                exp_cwnd: 2_238_095,
                exp_pacing_bps_bytes: 11_190_476,
                exp_metrics_bps: 89_523_810,
            },
            // S8: t=8s, t=1,2,3 expired (8 - slot_sec >= 5); active: t4(250,0)+t5(20,0)+t8(30,0) = (300, 0) -> 1.0
            Seq1Step {
                label: "S8_t8_loss_expired_back_to_1.0",
                sec: 8,
                add_ack: 30,
                add_lost: 0,
                rto_persistent: false,
                exp_ack_rate: 1.0,
                exp_cwnd: 2_000_000,
                exp_pacing_bps_bytes: 10_000_000,
                exp_metrics_bps: 80_000_000,
            },
            // S9: t=13s, all prior slots expired; +10 ack +10 lost = 20 < 50 -> stays 1.0
            Seq1Step {
                label: "S9_t13_all_expired_below_50",
                sec: 13,
                add_ack: 10,
                add_lost: 10,
                rto_persistent: false,
                exp_ack_rate: 1.0,
                exp_cwnd: 2_000_000,
                exp_pacing_bps_bytes: 10_000_000,
                exp_metrics_bps: 80_000_000,
            },
        ];

        for st in seq1 {
            let now = t0 + Duration::from_secs(st.sec);
            for _ in 0..st.add_ack {
                b1.record_ack_packet(now);
            }
            if st.rto_persistent {
                b1.on_congestion_event(now, now, true, st.add_lost * 1200);
            }
            if st.add_lost > 0 {
                b1.on_lost_packets(now, st.add_lost, st.add_lost * 1200, st.rto_persistent);
            }
            let got_comp = b1.loss_comp();
            let got_ack_rate = 1.0 / got_comp;
            assert!(
                (got_ack_rate - st.exp_ack_rate).abs() < 1e-12,
                "{}: ack_rate got {got_ack_rate} expected {}",
                st.label,
                st.exp_ack_rate
            );
            assert!(
                (got_comp - 1.0 / st.exp_ack_rate).abs() < 1e-12,
                "{}: comp got {got_comp} expected {}",
                st.label,
                1.0 / st.exp_ack_rate
            );
            assert_eq!(b1.window(), st.exp_cwnd, "{}: cwnd mismatch", st.label);
            assert_eq!(
                b1.pacing_rate(),
                Some(st.exp_pacing_bps_bytes),
                "{}: pacing_rate mismatch",
                st.label
            );
            assert_eq!(
                b1.metrics().pacing_rate,
                Some(st.exp_metrics_bps),
                "{}: metrics.pacing_rate mismatch",
                st.label
            );
        }

        // ---- Sequence 2: 16 Mbps (2_000_000 B/s), dynamic RTT (direct b2.rtt injection) + MTU ----
        // Note: `quinn_proto::RttEstimator::new` is `pub(crate)`, so this unit-level golden
        // sequence injects RTT directly via `b2.rtt = Some(rtt_dur)` (end-to-end
        // `Controller::on_ack` RTT wiring is covered by
        // `brutal_quinn_connection_wires_on_ack_on_lost_packets_and_pacing`).
        // Each RTT transition injects 9 ack + 1 lost (maintaining exact ack_rate = 0.9:
        // 90/100 -> 99/110 -> 108/120 -> 117/130 -> 126/140 -> 135/150), verifying that
        // cwnd tracks RTT/MTU while independent pacing_rate stays invariant at round(2e6/0.9)=2_222_222.
        let cc2 = Hy2CcState::new(16_000_000);
        let mut b2 = Brutal::new(cc2, t0, 1200);
        // S0: pre-sample RTT fallback = 100ms, 90 ack + 10 lost -> ack_rate = 0.9
        // cwnd = floor(2_000_000 * 0.1 * 2 / 0.9) = 444_444
        for _ in 0..90 {
            b2.record_ack_packet(t0);
        }
        b2.on_lost_packets(t0, 10, 12_000, false);
        assert!((1.0 / b2.loss_comp() - 0.9).abs() < 1e-12);
        assert_eq!(b2.window(), 444_444);
        assert_eq!(b2.pacing_rate(), Some(2_222_222));
        assert_eq!(b2.metrics().pacing_rate, Some(17_777_778));

        let seq2_rtt_mtu: &[(&str, Duration, Option<u16>, u64)] = &[
            // S1: 40ms RTT -> floor(2e6 * 0.04 * 2 / 0.9) = 177_777
            ("S1_rtt_40ms", Duration::from_millis(40), None, 177_777),
            // S2: 250ms RTT -> floor(2e6 * 0.25 * 2 / 0.9) = 1_111_111
            ("S2_rtt_250ms", Duration::from_millis(250), None, 1_111_111),
            // S3: 0.5ms RTT -> floor(2e6 * 0.0005 * 2 / 0.9) = 2222 < 4*1200 -> 4800
            ("S3_rtt_0.5ms_floor_1200", Duration::from_micros(500), None, 4_800),
            // S4: 0.5ms RTT, MTU=1452 -> 4*1452 = 5808
            ("S4_rtt_0.5ms_mtu_1452", Duration::from_micros(500), Some(1452), 5_808),
            // S5: 15s RTT -> clamped to BRUTAL_MAX_RTT=10s -> floor(2e6 * 10 * 2 / 0.9) = 44_444_444
            ("S5_rtt_15s_cap_10s", Duration::from_secs(15), None, 44_444_444),
        ];
        for &(label, rtt_dur, mtu_opt, exp_cwnd) in seq2_rtt_mtu {
            if let Some(m) = mtu_opt {
                b2.on_mtu_update(m);
            }
            b2.rtt = Some(rtt_dur);
            for _ in 0..9 {
                b2.record_ack_packet(t0);
            }
            b2.on_lost_packets(t0, 1, 1200, false);
            assert!((1.0 / b2.loss_comp() - 0.9).abs() < 1e-12, "{label}: ack_rate drifted");
            assert_eq!(b2.window(), exp_cwnd, "{label}: cwnd mismatch");
            assert_eq!(b2.pacing_rate(), Some(2_222_222), "{label}: pacing_rate must stay decoupled from RTT/MTU");
            assert_eq!(b2.metrics().pacing_rate, Some(17_777_778), "{label}: metrics.pacing_rate mismatch");
        }

        // ---- Sequence 3: rate negotiation changes (preserve / reset / BBR fallback / recovery) ----
        // Fixed 50ms RTT, mtu=1200.
        let cc3 = Hy2CcState::new(100_000_000);
        let mut b3 = Brutal::new(cc3.clone(), t0, 1200);
        b3.rtt = Some(Duration::from_millis(50));
        // S0: 100Mbps, 80 ack + 20 lost -> ack_rate=0.8, comp=1.25
        // cwnd = 12_500_000 * 0.05 * 2 * 1.25 = 1_562_500; pacing = 15_625_000
        for _ in 0..80 {
            b3.record_ack_packet(t0);
        }
        b3.on_lost_packets(t0, 20, 24_000, false);
        assert_eq!(b3.window(), 1_562_500);
        assert_eq!(b3.pacing_rate(), Some(15_625_000));
        assert_eq!(b3.metrics().pacing_rate, Some(125_000_000));

        // S1: set(100Mbps) same rate -> preserves comp=1.25
        cc3.set(100_000_000);
        assert!((b3.loss_comp() - 1.25).abs() < 1e-12);
        assert_eq!(b3.window(), 1_562_500);
        assert_eq!(b3.pacing_rate(), Some(15_625_000));

        // S2: set(40Mbps) rate change -> resets ack_rate=1.0, comp=1.0 immediately
        // cwnd = 5_000_000 * 0.05 * 2 * 1.0 = 500_000; pacing = 5_000_000
        cc3.set(40_000_000);
        assert!((b3.loss_comp() - 1.0).abs() < 1e-12);
        assert_eq!(b3.window(), 500_000);
        assert_eq!(b3.pacing_rate(), Some(5_000_000));
        assert_eq!(b3.metrics().pacing_rate, Some(40_000_000));

        // S3: t=1s, 45 ack + 5 lost = 50 -> ack_rate=0.9, comp=10/9
        // cwnd = floor(500_000 * 10/9) = 555_555; pacing = round(5_000_000 * 10/9) = 5_555_556
        let t1 = t0 + Duration::from_secs(1);
        for _ in 0..45 {
            b3.record_ack_packet(t1);
        }
        b3.on_lost_packets(t1, 5, 6_000, false);
        assert!((1.0 / b3.loss_comp() - 0.9).abs() < 1e-12);
        assert_eq!(b3.window(), 555_555);
        assert_eq!(b3.pacing_rate(), Some(5_555_556));
        assert_eq!(b3.metrics().pacing_rate, Some(44_444_444));

        // S4: set(0) -> BBR fallback disables explicit pacing_rate
        cc3.set(0);
        assert_eq!(b3.pacing_rate(), None);
        assert_eq!(b3.window(), b3.bbr.window());

        // S5: t=2s, set(20Mbps) -> back to Brutal with fresh ack_rate=1.0
        // cwnd = 2_500_000 * 0.05 * 2 = 250_000; pacing = 2_500_000
        cc3.set(20_000_000);
        assert!((b3.loss_comp() - 1.0).abs() < 1e-12);
        assert_eq!(b3.window(), 250_000);
        assert_eq!(b3.pacing_rate(), Some(2_500_000));
        assert_eq!(b3.metrics().pacing_rate, Some(20_000_000));
    }

    /// Per-packet-number exact loss accounting test through real `quinn_proto::Connection`:
    /// constructs a known 10-packet drop set of exact 1-RTT packet numbers (including
    /// consecutive runs and small ~200B payloads where `ceil(lost_bytes / mtu)` would
    /// undercount), drops ONLY those exact PNs, and verifies:
    /// 1. All 10 target PNs are emitted and dropped.
    /// 2. `Brutal::on_lost_packets` receives exact `lost_packets == 10` (matching `path.lost_packets`).
    /// 3. `lost_bytes` equals the exact sum of the 10 dropped PNs' wire sizes, and
    ///    `ceil(lost_bytes / 1200) < 10` (proving exact PN counting beats byte approximation).
    /// 4. Resulting `Brutal::pacing_rate()` matches `round((bps / 8) / clamp(acked / (acked + 10), 0.8, 1.0))`.
    #[test]
    fn brutal_exact_packet_number_loss_accounting() {
        use quinn::congestion::Controller;
        use std::collections::{BTreeMap, BTreeSet, VecDeque};
        use std::sync::atomic::AtomicU64;

        #[derive(Default)]
        struct PnSpyStats {
            sent_pns: std::sync::Mutex<Vec<(u64, u64)>>,
            acked: AtomicU64,
            lost_pkts: AtomicU64,
            lost_bytes: AtomicU64,
            last_pacing_rate: AtomicU64,
        }
        struct PnSpyBrutal {
            inner: Box<dyn Controller>,
            stats: Arc<PnSpyStats>,
        }
        impl Controller for PnSpyBrutal {
            fn on_sent(&mut self, now: std::time::Instant, bytes: u64, last_packet_number: u64) {
                self.stats
                    .sent_pns
                    .lock()
                    .unwrap()
                    .push((last_packet_number, bytes));
                self.inner.on_sent(now, bytes, last_packet_number);
            }
            fn on_ack(
                &mut self,
                now: std::time::Instant,
                sent: std::time::Instant,
                bytes: u64,
                app_limited: bool,
                rtt: &quinn_proto::RttEstimator,
            ) {
                self.stats.acked.fetch_add(1, Ordering::Relaxed);
                self.inner.on_ack(now, sent, bytes, app_limited, rtt);
            }
            fn on_end_acks(
                &mut self,
                now: std::time::Instant,
                in_flight: u64,
                app_limited: bool,
                largest_packet_num_acked: Option<u64>,
            ) {
                self.inner
                    .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
            }
            fn on_congestion_event(
                &mut self,
                now: std::time::Instant,
                sent: std::time::Instant,
                is_persistent_congestion: bool,
                lost_bytes: u64,
            ) {
                self.inner
                    .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
            }
            fn on_lost_packets(
                &mut self,
                now: std::time::Instant,
                lost_packets: u64,
                lost_bytes: u64,
                is_persistent_congestion: bool,
            ) {
                self.stats
                    .lost_pkts
                    .fetch_add(lost_packets, Ordering::Relaxed);
                self.stats
                    .lost_bytes
                    .fetch_add(lost_bytes, Ordering::Relaxed);
                self.inner
                    .on_lost_packets(now, lost_packets, lost_bytes, is_persistent_congestion);
            }
            fn on_mtu_update(&mut self, new_mtu: u16) {
                self.inner.on_mtu_update(new_mtu);
            }
            fn window(&self) -> u64 {
                self.inner.window()
            }
            fn pacing_rate(&self) -> Option<u64> {
                let r = self.inner.pacing_rate();
                self.stats
                    .last_pacing_rate
                    .store(r.unwrap_or(0), Ordering::Relaxed);
                r
            }
            fn metrics(&self) -> quinn::congestion::ControllerMetrics {
                self.inner.metrics()
            }
            fn clone_box(&self) -> Box<dyn Controller> {
                Box::new(Self {
                    inner: self.inner.clone_box(),
                    stats: self.stats.clone(),
                })
            }
            fn initial_window(&self) -> u64 {
                self.inner.initial_window()
            }
            fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
                self
            }
        }
        struct PnSpyFactory {
            cc: Arc<Hy2CcState>,
            stats: Arc<PnSpyStats>,
        }
        impl quinn::congestion::ControllerFactory for PnSpyFactory {
            fn build(
                self: Arc<Self>,
                now: std::time::Instant,
                current_mtu: u16,
            ) -> Box<dyn Controller> {
                Box::new(PnSpyBrutal {
                    inner: Arc::new(BrutalConfig {
                        cc: self.cc.clone(),
                    })
                    .build(now, current_mtu),
                    stats: self.stats.clone(),
                })
            }
        }

        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            certified.key_pair.serialize_der().into(),
        );
        let provider = Arc::new(crate::tls_util::ring_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_tls.alpn_protocols = vec![b"h3".to_vec()];

        let target_bps = 10_000_000u64; // 10 Mbps -> 1_250_000 B/s
        let cli_stats = Arc::new(PnSpyStats::default());
        let mut cli_tc = quinn_proto::TransportConfig::default();
        cli_tc.congestion_controller_factory(Arc::new(PnSpyFactory {
            cc: Hy2CcState::new(target_bps),
            stats: cli_stats.clone(),
        }));
        cli_tc.mtu_discovery_config(None);

        let mut srv_tc = quinn_proto::TransportConfig::default();
        srv_tc.mtu_discovery_config(None);

        let mut cli_cfg = quinn_proto::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls).unwrap(),
        ));
        cli_cfg.transport_config(Arc::new(cli_tc));
        let mut srv_cfg = quinn_proto::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        srv_cfg.transport_config(Arc::new(srv_tc));

        let mut cli_ep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            None,
            false,
            Some([3u8; 32]),
        );
        let mut srv_ep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            Some(Arc::new(srv_cfg)),
            false,
            Some([4u8; 32]),
        );
        let cli_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let srv_addr: SocketAddr = "127.0.0.1:4443".parse().unwrap();
        let mut now = std::time::Instant::now();
        let one_way = Duration::from_millis(20);

        let (cli_h, mut cli_conn) = cli_ep.connect(now, cli_cfg, srv_addr, "localhost").unwrap();
        let mut srv_pair: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)> = None;
        let mut queue: VecDeque<(std::time::Instant, bool, Vec<u8>)> = VecDeque::new();
        let mut srv_streams: Vec<quinn_proto::StreamId> = Vec::new();

        // Helper to deliver queued packets due at `now` and pump events/reads.
        let pump = |now: &mut std::time::Instant,
                        cli_ep: &mut quinn_proto::Endpoint,
                        cli_conn: &mut quinn_proto::Connection,
                        srv_ep: &mut quinn_proto::Endpoint,
                        srv_pair: &mut Option<(
                            quinn_proto::ConnectionHandle,
                            quinn_proto::Connection,
                        )>,
                        queue: &mut VecDeque<(std::time::Instant, bool, Vec<u8>)>,
                        srv_streams: &mut Vec<quinn_proto::StreamId>,
                        drop_pns: &BTreeSet<u64>,
                        dropped_pns: &mut BTreeMap<u64, u64>,
                        advance_clock: bool|
         -> usize {
            let mut srv_read = 0usize;
            let mut buf = Vec::new();
            while {
                let sent_before = cli_stats.sent_pns.lock().unwrap().len();
                if let Some(t) = cli_conn.poll_transmit(*now, 1, &mut buf) {
                    let pkt = buf[..t.size].to_vec();
                    buf.clear();
                    let new_sent: Vec<(u64, u64)> = {
                        let guard = cli_stats.sent_pns.lock().unwrap();
                        guard[sent_before..].to_vec()
                    };
                    let mut drop_it = false;
                    if new_sent.len() == 1 {
                        let (pn, bytes) = new_sent[0];
                        if drop_pns.contains(&pn) && !dropped_pns.contains_key(&pn) {
                            dropped_pns.insert(pn, bytes);
                            drop_it = true;
                        }
                    }
                    if !drop_it {
                        queue.push_back((*now + one_way, true, pkt));
                    }
                    true
                } else {
                    false
                }
            } {}
            if let Some((_, ref mut srv_conn)) = srv_pair {
                while let Some(t) = srv_conn.poll_transmit(*now, 1, &mut buf) {
                    let pkt = buf[..t.size].to_vec();
                    buf.clear();
                    queue.push_back((*now + one_way, false, pkt));
                }
            }
            while let Some(ev) = cli_conn.poll_endpoint_events() {
                if let Some(ce) = cli_ep.handle_event(cli_h, ev) {
                    cli_conn.handle_event(ce);
                }
            }
            if let Some((srv_h, ref mut srv_conn)) = srv_pair {
                while let Some(ev) = srv_conn.poll_endpoint_events() {
                    if let Some(ce) = srv_ep.handle_event(*srv_h, ev) {
                        srv_conn.handle_event(ce);
                    }
                }
            }
            if advance_clock {
                let mut next_t = queue.front().map(|x| x.0);
                if let Some(t) = cli_conn.poll_timeout() {
                    next_t = Some(next_t.map_or(t, |cur| cur.min(t)));
                }
                if let Some((_, ref mut srv_conn)) = srv_pair {
                    if let Some(t) = srv_conn.poll_timeout() {
                        next_t = Some(next_t.map_or(t, |cur| cur.min(t)));
                    }
                }
                if let Some(t) = next_t {
                    if t > *now {
                        *now = t;
                    }
                }
            }
            if cli_conn.poll_timeout().is_some_and(|t| t <= *now) {
                cli_conn.handle_timeout(*now);
            }
            if let Some((_, ref mut srv_conn)) = srv_pair {
                if srv_conn.poll_timeout().is_some_and(|t| t <= *now) {
                    srv_conn.handle_timeout(*now);
                }
            }
            let mut resp = Vec::new();
            while queue.front().is_some_and(|x| x.0 <= *now) {
                let (_, c2s, pkt) = queue.pop_front().unwrap();
                resp.clear();
                if c2s {
                    if let Some(ev) = srv_ep.handle(
                        *now,
                        cli_addr,
                        None,
                        None,
                        bytes::BytesMut::from(pkt.as_slice()),
                        &mut resp,
                    ) {
                        match ev {
                            quinn_proto::DatagramEvent::NewConnection(inc) => {
                                *srv_pair = Some(srv_ep.accept(inc, *now, &mut resp, None).unwrap());
                            }
                            quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                                if let Some((_, ref mut srv_conn)) = srv_pair {
                                    srv_conn.handle_event(ce);
                                }
                            }
                            quinn_proto::DatagramEvent::Response(_) => {}
                        }
                    }
                } else if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ce)) =
                    cli_ep.handle(
                        *now,
                        srv_addr,
                        None,
                        None,
                        bytes::BytesMut::from(pkt.as_slice()),
                        &mut resp,
                    )
                {
                    cli_conn.handle_event(ce);
                }
            }
            while cli_conn.poll().is_some() {}
            if let Some((_, ref mut srv_conn)) = srv_pair {
                while srv_conn.poll().is_some() {}
                while let Some(sid) = srv_conn.streams().accept(quinn_proto::Dir::Uni) {
                    srv_streams.push(sid);
                }
                for &sid in srv_streams.iter() {
                    if let Ok(mut chunks) = srv_conn.recv_stream(sid).read(true) {
                        while let Ok(Some(c)) = chunks.next(usize::MAX) {
                            srv_read += c.bytes.len();
                        }
                        let _ = chunks.finalize();
                    }
                }
            }
            srv_read
        };

        let empty_drops = BTreeSet::new();
        let mut dropped_pns: BTreeMap<u64, u64> = BTreeMap::new();
        for _ in 0..200 {
            pump(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_streams,
                &empty_drops,
                &mut dropped_pns,
                true,
            );
            if !cli_conn.is_handshaking()
                && srv_pair
                    .as_ref()
                    .is_some_and(|(_, s)| !s.is_handshaking())
            {
                break;
            }
        }
        assert!(!cli_conn.is_handshaking());
        for _ in 0..40 {
            pump(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_streams,
                &empty_drops,
                &mut dropped_pns,
                true,
            );
            if queue.is_empty() {
                break;
            }
        }

        // Send 1 warmup 1-RTT small packet so we know the exact current 1-RTT packet number base.
        let s = cli_conn.streams().open(quinn_proto::Dir::Uni).unwrap();
        let chunk = [0x77u8; 180];
        let mut total_written = 0usize;
        let mut total_read = 0usize;
        total_written += cli_conn.send_stream(s).write(&chunk).unwrap();
        total_read += pump(
            &mut now,
            &mut cli_ep,
            &mut cli_conn,
            &mut srv_ep,
            &mut srv_pair,
            &mut queue,
            &mut srv_streams,
            &empty_drops,
            &mut dropped_pns,
            false,
        );
        let base_pn = cli_stats
            .sent_pns
            .lock()
            .unwrap()
            .last()
            .expect("warmup 1-RTT packet must record PN")
            .0;

        // Exact 10-PN drop set (includes consecutive runs +2,+3, +11,+12,+13, +25,+26).
        let target_drop_pns: BTreeSet<u64> = [2, 3, 7, 11, 12, 13, 19, 25, 26, 30]
            .into_iter()
            .map(|off| base_pn + off)
            .collect();
        let lost_pkts_before = cli_stats.lost_pkts.load(Ordering::Relaxed);
        let lost_bytes_before = cli_stats.lost_bytes.load(Ordering::Relaxed);
        let path_lost_before = cli_conn.stats().path.lost_packets;

        // Emit 70 distinct small (~180B payload -> ~220B wire) 1-RTT packets spaced by 2ms
        // so each write becomes its own small packet rather than coalescing to 1200B.
        for i in 0..70 {
            total_written += cli_conn.send_stream(s).write(&chunk).unwrap();
            if i == 69 {
                let _ = cli_conn.send_stream(s).finish();
            }
            now += Duration::from_millis(2);
            total_read += pump(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_streams,
                &target_drop_pns,
                &mut dropped_pns,
                false,
            );
        }
        // Drain retransmissions and ACKs until every byte arrives and all packets settle.
        for _ in 0..500 {
            total_read += pump(
                &mut now,
                &mut cli_ep,
                &mut cli_conn,
                &mut srv_ep,
                &mut srv_pair,
                &mut queue,
                &mut srv_streams,
                &target_drop_pns,
                &mut dropped_pns,
                true,
            );
            if total_read >= total_written && queue.is_empty() {
                break;
            }
        }
        assert_eq!(total_read, total_written, "all bytes must be delivered after retransmit");

        // 1. Every target PN was emitted and dropped once.
        let actually_dropped_set: BTreeSet<u64> = dropped_pns.keys().copied().collect();
        assert_eq!(
            actually_dropped_set, target_drop_pns,
            "dropped PN set mismatch"
        );
        // 2. Exact lost packet count == 10 in both Brutal::on_lost_packets and quinn-proto stats.
        let exact_lost_pkts = cli_stats.lost_pkts.load(Ordering::Relaxed) - lost_pkts_before;
        let exact_path_lost = cli_conn.stats().path.lost_packets - path_lost_before;
        assert_eq!(
            exact_lost_pkts,
            target_drop_pns.len() as u64,
            "Brutal::on_lost_packets must count exact 10 dropped PNs"
        );
        assert_eq!(
            exact_path_lost,
            target_drop_pns.len() as u64,
            "quinn-proto path.lost_packets must match exact 10 dropped PNs"
        );
        // 3. Exact lost bytes == exact sum of the 10 dropped PNs' sizes, AND proves byte-based
        // ceil(lost_bytes / 1200) would have severely undercounted (< 10).
        let expected_lost_bytes: u64 = dropped_pns.values().sum();
        let exact_lost_bytes = cli_stats.lost_bytes.load(Ordering::Relaxed) - lost_bytes_before;
        assert_eq!(
            exact_lost_bytes, expected_lost_bytes,
            "Brutal::on_lost_packets lost_bytes must match exact sum of dropped PNs"
        );
        let old_approx_pkts = exact_lost_bytes.div_ceil(1200);
        assert!(
            old_approx_pkts < target_drop_pns.len() as u64,
            "test must exercise small packets where ceil(lost_bytes/1200) ({old_approx_pkts}) < exact 10"
        );
        // 4. Exact Brutal loss-compensated pacing_rate from exact (acked, lost=10).
        let total_acked = cli_stats.acked.load(Ordering::Relaxed);
        let total_lost = cli_stats.lost_pkts.load(Ordering::Relaxed);
        assert!(
            total_acked + total_lost >= 50,
            "expected >=50 samples in 5s window, got acked={total_acked} lost={total_lost}"
        );
        let exp_ack_rate = (total_acked as f64 / (total_acked + total_lost) as f64).clamp(0.8, 1.0);
        let exp_pacing = ((target_bps as f64 / 8.0) / exp_ack_rate).round() as u64;
        // Trigger one final pacing_rate read after the last ACK/loss settled.
        cli_conn.ping();
        let _ = pump(
            &mut now,
            &mut cli_ep,
            &mut cli_conn,
            &mut srv_ep,
            &mut srv_pair,
            &mut queue,
            &mut srv_streams,
            &empty_drops,
            &mut dropped_pns,
            false,
        );
        let got_pacing = cli_stats.last_pacing_rate.load(Ordering::Relaxed);
        assert!(
            got_pacing.abs_diff(exp_pacing) <= 1,
            "Brutal pacing_rate ({got_pacing} B/s) must match exact formula ({exp_pacing} B/s) for acked={total_acked} lost={total_lost}"
        );
    }

    #[test]
    fn hy2_server_negotiation_table() {
        // (up, down, ignore, client_cc_rx_bytes) -> (reply, rate, reject)
        let cases: &[(u64, u64, bool, u64, &str, u64, bool)] = &[
            // client wants 100Mbps down, server uncapped, down unset
            (0, 0, false, 12_500_000, "0", 100_000_000, false),
            // server up caps at 50Mbps; down advertised as bytes/s
            (50, 20, false, 12_500_000, "2500000", 50_000_000, false),
            // client rate below server cap wins
            (50, 20, false, 1_250_000, "2500000", 10_000_000, false),
            // client CC-RX 0 -> BBR both ways ("auto")
            (50, 20, false, 0, "auto", 0, false),
            (0, 0, false, 0, "auto", 0, false),
            // ignore + down unset -> force BBR even with client rate
            (50, 0, true, 12_500_000, "auto", 0, false),
            (0, 0, true, 12_500_000, "auto", 0, false),
            (0, 0, true, 0, "auto", 0, false),
            // ignore + down set -> deny BBR clients, others normal
            (50, 20, true, 0, "2500000", 0, true),
            (50, 20, true, 12_500_000, "2500000", 50_000_000, false),
        ];
        for &(up, down, ignore, rx, reply, rate, reject) in cases {
            let d = hy2_server_negotiate(up, down, ignore, rx);
            assert_eq!(
                (d.reply_cc_rx.as_str(), d.send_rate_bps, d.reject),
                (reply, rate, reject),
                "up={up} down={down} ignore={ignore} rx={rx}"
            );
        }
    }

    #[test]
    fn hy2_client_negotiation_table() {
        assert_eq!(hy2_client_negotiate(0, Some("auto")), 0);
        assert_eq!(hy2_client_negotiate(0, Some("12500000")), 0); // no local bw: BBR
        assert_eq!(hy2_client_negotiate(50, Some("auto")), 0); // forced BBR
        assert_eq!(hy2_client_negotiate(50, Some("2500000")), 20_000_000);
        assert_eq!(hy2_client_negotiate(50, Some("12500000")), 50_000_000);
        assert_eq!(hy2_client_negotiate(50, Some("0")), 50_000_000); // unlimited
        assert_eq!(hy2_client_negotiate(50, None), 50_000_000);
        assert_eq!(hy2_client_negotiate(50, Some("garbage")), 50_000_000);
    }

    #[test]
    fn hy2_stream_semaphore_fast_fails_at_cap() {
        assert_eq!(HY2_MAX_TCP_STREAMS_PER_CONN, 511);
        let sem = Arc::new(tokio::sync::Semaphore::new(2));
        let _p1 = try_acquire_hy2_stream(&sem).unwrap();
        let p2 = try_acquire_hy2_stream(&sem).unwrap();
        let t0 = std::time::Instant::now();
        let err = try_acquire_hy2_stream(&sem).unwrap_err().to_string();
        assert!(err.contains("stream limit"), "unexpected error: {err}");
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "cap failure must be fast, not the 10s credit timeout"
        );
        drop(p2);
        assert!(try_acquire_hy2_stream(&sem).is_ok());
    }

    #[test]
    fn hy2_idle_close_predicate() {
        let limit = Duration::from_secs(60);
        assert!(idle_close_due(0, Duration::from_secs(61), limit));
        assert!(!idle_close_due(1, Duration::from_secs(3600), limit));
        assert!(!idle_close_due(0, Duration::from_secs(59), limit));
    }

    /// HY2-02: both interleavings of dial-claim vs reaper-close.
    /// Claim first -> reaper aborts and the gate stays usable.
    /// Reaper first -> claim fails cleanly (dial redials fresh)
    /// instead of the connection closing under a claimed dial.
    #[test]
    fn hy2_idle_gate_claim_vs_close_interleavings() {
        // Claim wins.
        let gate = Hy2IdleGate::default();
        assert!(gate.try_claim());
        assert!(!gate.try_begin_close(), "claimed conn must not close");
        // Aborted close cleared `closing`: further claims still work.
        assert!(gate.try_claim());
        gate.release();
        gate.release();
        assert_eq!(gate.active(), 0);
        // Now idle and unclaimed: close begins, later claims fail
        // and do not leak the active count.
        assert!(gate.try_begin_close());
        assert!(!gate.try_claim());
        assert_eq!(gate.active(), 0);
        // A second begin_close is a no-op failure.
        assert!(!gate.try_begin_close());

        // Reaper wins from the start.
        let gate = Hy2IdleGate::default();
        assert!(gate.try_begin_close());
        assert!(!gate.try_claim());
        assert_eq!(gate.active(), 0);
    }

    /// HY2-02 concurrent invariant: racing claims against
    /// try_begin_close never yields both a successful close and a
    /// successful claim on the same gate.
    #[test]
    fn hy2_idle_gate_concurrent_claim_never_coexists_with_close() {
        for _ in 0..200 {
            let gate = Arc::new(Hy2IdleGate::default());
            let barrier = Arc::new(std::sync::Barrier::new(9));
            let mut handles = Vec::new();
            for _ in 0..8 {
                let gate = gate.clone();
                let barrier = barrier.clone();
                handles.push(std::thread::spawn(move || {
                    barrier.wait();
                    gate.try_claim()
                }));
            }
            let reaper = {
                let gate = gate.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    gate.try_begin_close()
                })
            };
            let claims = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|claimed| *claimed)
                .count();
            let closed = reaper.join().unwrap();
            assert!(
                !(closed && claims > 0),
                "close succeeded while {claims} claims held the gate"
            );
            if closed {
                assert_eq!(gate.active(), 0);
            }
        }
    }

    /// Process-wide lock serializing wall-clock loopback pacing tests so default
    /// multi-threaded `cargo test` runs do not contend for loopback UDP/CPU timers
    /// and artificially depress measured throughput below the strict lower bounds.
    static HY2_LOOPBACK_PACING_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn hy2_loopback_pacing_does_not_overshoot_low_rate() {
        let _pacing_lock = HY2_LOOPBACK_PACING_LOCK.lock().await;
        // Regression: cfg 1/5/10Mbps on zero-delay loopback all ran
        // ~33Mbps (cwnd floor dominated). Pace the client upload at
        // 2 Mbps (`up_mbps=2` matched by server `down_mbps=2`, with
        // fast 20 Mbps echo return so debug-build CPU/single-thread
        // runtime scheduling does not stack two equal-rate directions).
        // Ideal payload time for 256 KiB @ 2 Mbps = 1048.6 ms (~1092 ms
        // wire with ~4% QUIC/AEAD framing -> ~1.92 Mbps max steady-state
        // goodput).
        let target_mbps = 2.0_f64;
        // Upper bound (STRICT, enforced on every attempt and never retried):
        // <= 1.10 * target (2.20 Mbps, elapsed >= 953 ms) catches any 1.25x
        // coupled-pacer overshoot or floor-regime leak (previously 550 ms / 1.53x).
        // Lower bound (load-tolerant):
        // >= 0.55 * target (1.10 Mbps, elapsed <= 1907 ms) leaves ~800 ms of
        // scheduler/CPU preemption headroom in debug builds under default parallel
        // `cargo test` (where 0.80x / 1311 ms left only ~210 ms and flaked at
        // 1.37-1.39 s), while still ruling out transport stalls / severe starvation.
        // At most one retry is allowed strictly for under-run spikes (never for
        // overshoot). Exact wire pacing within [0.95, 1.05] * target is enforced
        // deterministically under a virtual clock in
        // `brutal_quinn_connection_wires_on_ack_on_lost_packets_and_pacing`.
        let max_mbps = target_mbps * 1.10;
        let min_mbps = target_mbps * 0.55;
        let mut best: Option<(Duration, f64)> = None;

        for attempt in 0..2 {
            let (tcp_echo, _udp_echo) = echo_servers().await;
            let port = free_udp_port();
            let server_task = tokio::spawn(serve_inbound(
                serde_json::json!({"type":"hysteria2","tag":"hy2-pace-in","listen":"127.0.0.1",
                    "listen_port":port,"password":"secret","up_mbps":20,"down_mbps":2,
                    "obfs":{"type":"salamander","password":"obfs-pw"}}),
                test_router(),
            ));
            tokio::time::sleep(Duration::from_millis(200)).await;
            let client = build_outbound(&serde_json::json!({"type":"hysteria2","tag":"hy2-pace-out",
                "server":"127.0.0.1","server_port":port,"password":"secret",
                "up_mbps":2,"down_mbps":20,
                "tls":{"insecure":true,"server_name":"localhost"},
                "obfs":{"type":"salamander","password":"obfs-pw"}}))
            .unwrap()
            .unwrap();
            let stream = tokio::time::timeout(
                Duration::from_secs(10),
                client.dial_tcp(&Addr::Socket(tcp_echo)),
            )
            .await
            .unwrap()
            .unwrap();
            let size = 256 * 1024;
            let data = vec![0x5au8; size];
            let t0 = std::time::Instant::now();
            let (mut rd, mut wr) = tokio::io::split(stream);
            let writer = tokio::spawn(async move {
                wr.write_all(&data).await.unwrap();
                wr.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_secs(20), rd.read_to_end(&mut got))
                .await
                .unwrap()
                .unwrap();
            writer.await.unwrap();
            let elapsed = t0.elapsed();
            server_task.abort();
            assert_eq!(got.len(), size);
            let mbps = got.len() as f64 * 8.0 / elapsed.as_secs_f64() / 1e6;

            assert!(
                mbps <= max_mbps,
                "attempt {}: 256KiB at cfg 2Mbps took {elapsed:?} ({mbps:.2}Mbps > {max_mbps:.2}Mbps): pacing overshoot (>1.10x target)",
                attempt + 1
            );

            if best.is_none_or(|(_, best_mbps)| mbps > best_mbps) {
                best = Some((elapsed, mbps));
            }
            if mbps >= min_mbps {
                break;
            }
        }

        let (best_elapsed, best_mbps) =
            best.expect("hy2_brutal_loopback_pacing must record at least one attempt");
        assert!(
            best_mbps >= min_mbps,
            "256KiB at cfg 2Mbps best of 2 attempts took {best_elapsed:?} ({best_mbps:.2}Mbps < {min_mbps:.2}Mbps): pacing under-run (<0.55x target)"
        );
    }

    /// Regression after removing application-layer `Hy2RateLimiter`: verifies that
    /// Hysteria2 UDP datagrams (`dial_udp` -> `Hy2UdpSession::send` -> QUIC DATAGRAM)
    /// are paced strictly by `quinn-proto`'s transport `Pacer` (`Brutal::pacing_rate()`).
    #[tokio::test]
    async fn hy2_udp_datagram_loopback_pacing() {
        let _pacing_lock = HY2_LOOPBACK_PACING_LOCK.lock().await;
        const COUNT: u32 = 240;
        const PAYLOAD_LEN: usize = 1000;
        let target_mbps = 2.0_f64;
        // Bounds rationale (debug build / shared-host scheduler jitter, synced with
        // `hy2_brutal_loopback_pacing` from 05c6e2c):
        // - Upper bound (STRICT, enforced on every attempt and never retried):
        //   <= 1.10 * target (2.20 Mbps) catches unpaced datagram blast (>50 Mbps on
        //   loopback without Hy2RateLimiter) and 1.25x coupled-pacer overshoot.
        // - Arrival span (STRICT, enforced on every attempt and never retried):
        //   >= 750ms proves real over-the-wire spacing rather than an unpaced burst.
        // - Lower bound (load-tolerant):
        //   >= 0.55 * target (1.10 Mbps) accounts for ~6% per-datagram
        //   hy2+QUIC+salamander framing overhead (~1.89 Mbps payload ceiling) plus
        //   debug-build parallel `cargo test` scheduler preemption while ruling out
        //   transport stalls / severe starvation. At most one retry is allowed
        //   strictly for under-run spikes (never for overshoot).
        let max_mbps = target_mbps * 1.10;
        let min_mbps = target_mbps * 0.55;
        let mut best: Option<(u32, Duration, Duration, f64)> = None;

        for attempt in 0..2 {
            // Dedicated local UDP sink measuring delivered payload bytes and elapsed span
            // without adding a second return-path pacing leg.
            let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sink_addr = sink.local_addr().unwrap();

            let port = free_udp_port();
            let server_task = tokio::spawn(serve_inbound(
                serde_json::json!({
                    "type": "hysteria2",
                    "tag": "hy2-udp-pace-in",
                    "listen": "127.0.0.1",
                    "listen_port": port,
                    "password": "secret",
                    "up_mbps": 20,
                    "down_mbps": 2,
                    "obfs": {"type": "salamander", "password": "udp-pace-obfs"}
                }),
                test_router(),
            ));
            tokio::time::sleep(Duration::from_millis(200)).await;

            let client = build_outbound(&serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-udp-pace-out",
                "server": "127.0.0.1",
                "server_port": port,
                "password": "secret",
                "up_mbps": 2,
                "down_mbps": 20,
                "tls": {"insecure": true, "server_name": "localhost"},
                "obfs": {"type": "salamander", "password": "udp-pace-obfs"}
            }))
            .unwrap()
            .unwrap();

            let dest = Addr::Socket(sink_addr);
            let udp_sess = tokio::time::timeout(Duration::from_secs(10), client.dial_udp(&dest))
                .await
                .unwrap()
                .unwrap();

            // Warmup datagram: ensures QUIC handshake, H3 auth (negotiating 2 Mbps Brutal),
            // and server-side UDP session dial all complete before the pacing timer starts.
            let warmup = b"WARM";
            udp_sess.send(&dest, warmup).await.unwrap();
            let mut recv_buf = vec![0u8; 2048];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(5), sink.recv_from(&mut recv_buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&recv_buf[..n], warmup);

            // Send 240 datagrams x 1000B payload = 240_000 B (~254 KiB wire incl. ~5.8%
            // hy2 UDP header + QUIC DATAGRAM/short-header/AEAD + salamander obfs).
            // Fits comfortably within quinn-proto's 1 MiB `datagram_send_buffer_size` so
            // zero datagrams are evicted on enqueue, while transport Pacer meters them at
            // 2 Mbps (250_000 B/s -> ~1.02s elapsed, ~1.89 Mbps theoretical payload ceiling).
            let rx_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                let mut received = 0u32;
                let mut first_rx: Option<std::time::Instant> = None;
                let mut last_rx = std::time::Instant::now();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                while received < COUNT {
                    let remaining =
                        deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    // After receiving packets, if idle for 300ms assume tail complete.
                    let wait = if received > 0 {
                        remaining.min(Duration::from_millis(300))
                    } else {
                        remaining
                    };
                    match tokio::time::timeout(wait, sink.recv_from(&mut buf)).await {
                        Ok(Ok((len, _))) if len == PAYLOAD_LEN => {
                            let now = std::time::Instant::now();
                            if first_rx.is_none() {
                                first_rx = Some(now);
                            }
                            last_rx = now;
                            received += 1;
                        }
                        Ok(Ok(_)) => continue,
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
                (received, first_rx, last_rx)
            });

            let t0 = std::time::Instant::now();
            for seq in 0..COUNT {
                let mut pkt = vec![0x6du8; PAYLOAD_LEN];
                pkt[0..4].copy_from_slice(&seq.to_be_bytes());
                udp_sess.send(&dest, &pkt).await.unwrap();
            }

            let (received, first_rx, last_rx) = rx_task.await.unwrap();
            server_task.abort();

            assert!(
                received >= 230,
                "attempt {}: expected >=230/{COUNT} paced UDP datagrams delivered on loopback, got {received}",
                attempt + 1
            );
            // Measure from send start `t0` to last received datagram `last_rx` (also sanity-check
            // receiver arrival span `last_rx - first_rx` to prove pacing is real over-the-wire
            // spacing and not merely delayed startup).
            let elapsed = last_rx.duration_since(t0);
            let arrival_span = last_rx.duration_since(first_rx.unwrap());
            let payload_bytes = received as f64 * PAYLOAD_LEN as f64;
            let mbps = payload_bytes * 8.0 / elapsed.as_secs_f64() / 1e6;

            assert!(
                mbps <= max_mbps,
                "attempt {}: hy2 UDP datagrams ({received}x{PAYLOAD_LEN}B) at cfg 2Mbps took {elapsed:?} (span={arrival_span:?}, {mbps:.2}Mbps > {max_mbps:.2}Mbps): datagram pacing overshoot (>1.10x target)",
                attempt + 1
            );
            assert!(
                arrival_span >= Duration::from_millis(750),
                "attempt {}: hy2 UDP datagram arrival span {arrival_span:?} too short (<750ms): packets arrived as an unpaced burst",
                attempt + 1
            );

            if best.is_none_or(|(_, _, _, best_mbps)| mbps > best_mbps) {
                best = Some((received, elapsed, arrival_span, mbps));
            }
            if mbps >= min_mbps {
                break;
            }
        }

        let (best_received, best_elapsed, best_span, best_mbps) =
            best.expect("hy2_udp_datagram_loopback_pacing must record at least one attempt");
        assert!(
            best_mbps >= min_mbps,
            "hy2 UDP datagrams ({best_received}x{PAYLOAD_LEN}B) at cfg 2Mbps best of 2 attempts took {best_elapsed:?} (span={best_span:?}, {best_mbps:.2}Mbps < {min_mbps:.2}Mbps): datagram pacing under-run (<0.55x target)"
        );
    }

    static HY2_CC_STATS_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn brutal_cc_stats_env_var_parsing() {
        let _lock = HY2_CC_STATS_ENV_LOCK.lock().await;
        let _unset = EnvVarGuard::unset(HY2_CC_STATS_ENV);
        assert!(hy2_cc_stats_path_from_env().is_none());

        let _empty = EnvVarGuard::set(HY2_CC_STATS_ENV, "   ");
        assert!(hy2_cc_stats_path_from_env().is_none());

        let _set = EnvVarGuard::set(HY2_CC_STATS_ENV, " /tmp/hy2-cc-stats.jsonl ");
        assert_eq!(
            hy2_cc_stats_path_from_env().as_deref(),
            Some(std::path::Path::new("/tmp/hy2-cc-stats.jsonl"))
        );
    }

    #[tokio::test]
    async fn brutal_cc_stats_exports_real_controller_cwnd() {
        let _lock = HY2_CC_STATS_ENV_LOCK.lock().await;
        let stats_path = std::env::temp_dir().join(format!(
            "singbox-hy2-cc-stats-test-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&stats_path);
        let _env_guard = EnvVarGuard::set(HY2_CC_STATS_ENV, stats_path.to_str().unwrap());

        let (tcp_echo, _udp_echo) = echo_servers().await;
        let port = free_udp_port();
        tokio::spawn(serve_inbound(
            serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-stats-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "password": "secret",
                "up_mbps": 200,
                "down_mbps": 50,
                "obfs": {"type": "salamander", "password": "stats-obfs-pw"}
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        let client = build_outbound(&serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-stats-out",
            "server": "127.0.0.1",
            "server_port": port,
            "password": "secret",
            "up_mbps": 50,
            "down_mbps": 200,
            "tls": {"insecure": true, "server_name": "localhost"},
            "obfs": {"type": "salamander", "password": "stats-obfs-pw"}
        }))
        .unwrap()
        .unwrap();

        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();

        // Transfer data across >= 350ms so both server and client 100ms samplers emit multiple post-auth ticks.
        let payload = vec![0x3cu8; 64 * 1024];
        for _ in 0..4 {
            stream.write_all(&payload).await.unwrap();
            let mut buf = vec![0u8; payload.len()];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, payload);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(stream);
        tokio::time::sleep(Duration::from_millis(150)).await;

        let raw = std::fs::read_to_string(&stats_path).expect("cc stats jsonl written");
        let _ = std::fs::remove_file(&stats_path);
        let rows: Vec<serde_json::Value> = raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid jsonl row"))
            .collect();

        let srv_rows: Vec<&serde_json::Value> = rows
            .iter()
            .filter(|r| r["role"] == "server" && r["tag"] == "hy2-stats-in" && r["rate_bps"] == 200_000_000)
            .collect();
        let cli_rows: Vec<&serde_json::Value> = rows
            .iter()
            .filter(|r| r["role"] == "client" && r["tag"] == "hy2-stats-out" && r["rate_bps"] == 50_000_000)
            .collect();

        assert!(
            srv_rows.len() >= 2,
            "expected >=2 server controller stats samples, got {} (all rows={})",
            srv_rows.len(),
            rows.len()
        );
        assert!(
            cli_rows.len() >= 2,
            "expected >=2 client controller stats samples, got {} (all rows={})",
            cli_rows.len(),
            rows.len()
        );
        for row in srv_rows.iter().chain(cli_rows.iter()) {
            let mtu = row["mtu"].as_u64().unwrap();
            let cwnd = row["cwnd_bytes"].as_u64().unwrap();
            let rtt_ms = row["rtt_ms"].as_f64().unwrap();
            assert!(mtu >= 1200, "unexpected mtu: {mtu}");
            assert!(cwnd >= 4 * mtu, "cwnd {cwnd} below 4*mtu floor ({})", 4 * mtu);
            assert!(rtt_ms >= 0.0 && rtt_ms.is_finite(), "invalid rtt_ms: {rtt_ms}");
            assert!(row["ts"].as_f64().unwrap() > 1_700_000_000.0);
        }
    }

    #[tokio::test]
    async fn server_udp_send_queue_ordered_and_nonblocking() {
        struct SlowSession {
            released: Arc<std::sync::atomic::AtomicBool>,
            recorded: Arc<Mutex<Vec<Vec<u8>>>>,
        }
        #[async_trait]
        impl UdpSession for SlowSession {
            async fn send(&self, _dest: &Addr, data: &[u8]) -> Result<()> {
                while !self.released.load(Ordering::Relaxed) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                self.recorded.lock().await.push(data.to_vec());
                Ok(())
            }
            async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
                std::future::pending().await
            }
        }
        let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let dialer: UdpDialer = {
            let released = released.clone();
            let recorded = recorded.clone();
            Arc::new(move |_addr| {
                let released = released.clone();
                let recorded = recorded.clone();
                Box::pin(async move {
                    Ok(Box::new(SlowSession { released, recorded }) as Box<dyn UdpSession>)
                })
            })
        };
        let sessions: ServerUdpSessions<u32> = Arc::new(Mutex::new(HashMap::new()));
        let dest = Addr::Domain("example.com".into(), 53);
        // Enqueueing must return promptly even though the upstream
        // send is wedged (datagram loop never blocks inline).
        for i in 1..=3u8 {
            tokio::time::timeout(
                Duration::from_millis(500),
                server_udp_session(&sessions, 7u32, dest.clone(), vec![i], &dialer, |_, _| {
                    crate::transport::AbortOnDrop(tokio::spawn(async {}))
                }),
            )
            .await
            .expect("enqueue blocked on slow upstream send");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(recorded.lock().await.is_empty());
        released.store(true, Ordering::Relaxed);
        for _ in 0..40 {
            if recorded.lock().await.len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            *recorded.lock().await,
            vec![vec![1u8], vec![2u8], vec![3u8]],
            "queued datagrams reordered"
        );
    }

    #[tokio::test]
    async fn server_udp_dead_pump_removes_entry_even_before_install() {
        // Placeholder (sess still None) must be removable by
        // activity identity: the send pump can die before the
        // dial task installs `sess`, and a sess-ptr check would
        // leave a permanently black-holed entry.
        let sessions: ServerUdpSessions<u32> = Arc::new(Mutex::new(HashMap::new()));
        let activity = crate::relay::UdpActivity::new();
        let (send_tx, _send_rx) = mpsc::channel(crate::relay::UDP_SEND_QUEUE_CAP);
        sessions.lock().await.insert(
            9u32,
            ServerUdpEntry {
                sess: None,
                activity: activity.clone(),
                send_tx,
                queued: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                _send_task: None,
                _reply_task: None,
                _permit: crate::relay::try_acquire_udp_session().unwrap(),
            },
        );
        // A different entry's activity must not remove it.
        server_udp_remove_if_activity(&sessions, &9u32, &crate::relay::UdpActivity::new()).await;
        assert!(sessions.lock().await.contains_key(&9u32));
        server_udp_remove_if_activity(&sessions, &9u32, &activity).await;
        assert!(!sessions.lock().await.contains_key(&9u32));

        // End to end: a session whose send fails immediately
        // must not leave an entry behind, whichever of pump
        // removal / dial install wins the lock race.
        struct FailSession;
        #[async_trait]
        impl UdpSession for FailSession {
            async fn send(&self, _dest: &Addr, _data: &[u8]) -> Result<()> {
                anyhow::bail!("send failed")
            }
            async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
                std::future::pending().await
            }
        }
        let dialer: UdpDialer =
            Arc::new(|_addr| Box::pin(async { Ok(Box::new(FailSession) as Box<dyn UdpSession>) }));
        let sessions: ServerUdpSessions<u32> = Arc::new(Mutex::new(HashMap::new()));
        server_udp_session(
            &sessions,
            7u32,
            Addr::Domain("example.com".into(), 53),
            vec![1],
            &dialer,
            |_, _| crate::transport::AbortOnDrop(tokio::spawn(async {})),
        )
        .await;
        for _ in 0..40 {
            if sessions.lock().await.is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("dead send pump left a black-holed entry installed");
    }

    #[test]
    fn qpack_and_varint_roundtrip() {
        let headers = vec![
            (":method".to_string(), "POST".to_string()),
            ("hysteria-auth".to_string(), "secret".to_string()),
        ];
        let enc = qpack_encode(&headers);
        assert_eq!(qpack_decode(&enc).unwrap(), headers);
        // Huffman 编码的真实客户端向量（RFC 7541: "www.example.com"）
        let huff: Vec<u8> = vec![
            0x00, 0x00, 0x50, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
            0xf4, 0xff,
        ];
        assert_eq!(
            qpack_decode(&huff).unwrap(),
            vec![(":authority".to_string(), "www.example.com".to_string())]
        );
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
        tokio::spawn(serve_inbound(
            serde_json::json!({"type":"hysteria2","tag":"hy2-in","listen":"127.0.0.1",
                "listen_port":port,"password":"secret",
                "obfs":{"type":"salamander","password":"obfs-pw"}}),
            test_router(),
        ));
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
        tokio::spawn(serve_inbound(
            serde_json::json!({"type":"tuic","tag":"tuic-in","listen":"127.0.0.1",
                "listen_port":port,"users":[{"uuid":uuid,"password":"secret"}]}),
            test_router(),
        ));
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

    /// 最小 loopback MASQUE 测试服务端：支持 connect-tcp / connect-udp / connect-ip
    async fn spawn_mock_masque_server(
        tcp_echo: SocketAddr,
        udp_echo: SocketAddr,
        seen_paths: Arc<Mutex<Vec<String>>>,
    ) -> u16 {
        let port = free_udp_port();
        let endpoint = make_endpoint(
            SocketAddr::from(([127, 0, 0, 1], port)),
            Some(server_config(&serde_json::json!({}), "h3", "test").unwrap()),
            None,
        )
        .unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let seen_paths = seen_paths.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    // 消费客户端 uni control stream
                    {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            while let Ok(mut uni) = conn.accept_uni().await {
                                tokio::spawn(async move {
                                    let mut buf = [0u8; 4096];
                                    while let Ok(Some(_)) = uni.read(&mut buf).await {}
                                });
                            }
                        });
                    }
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let conn = conn.clone();
                        let seen_paths = seen_paths.clone();
                        tokio::spawn(async move {
                            let Ok(headers) = h3_read_headers(&mut recv).await else {
                                return;
                            };
                            let method = header_get(&headers, ":method").unwrap_or("");
                            let proto = header_get(&headers, ":protocol").unwrap_or("");
                            let path = header_get(&headers, ":path").unwrap_or("").to_string();
                            seen_paths.lock().await.push(path.clone());
                            if method != "CONNECT" {
                                let resp = h3_frame(
                                    0x01,
                                    &qpack_encode(&[(":status".into(), "405".into())]),
                                );
                                let _ = write_all_timed(&mut send, &resp, "resp").await;
                                return;
                            }
                            let qid = u64::from(send.id()) / 4;
                            let ok_resp = h3_frame(
                                0x01,
                                &qpack_encode(&[
                                    (":status".into(), "200".into()),
                                    ("capsule-protocol".into(), "?1".into()),
                                ]),
                            );
                            match proto {
                                "connect-tcp" => {
                                    // 解析 /.well-known/masque/tcp/{host}/{port}/，若为域名桩则转给 tcp_echo
                                    let target = path
                                        .trim_matches('/')
                                        .rsplit('/')
                                        .take(2)
                                        .collect::<Vec<_>>();
                                    let dest = if target.len() == 2 {
                                        let p = target[0].parse::<u16>().unwrap_or(tcp_echo.port());
                                        if let Ok(ip) = target[1].parse::<std::net::IpAddr>() {
                                            SocketAddr::new(ip, p)
                                        } else {
                                            tcp_echo
                                        }
                                    } else {
                                        tcp_echo
                                    };
                                    let Ok(up) = tokio::net::TcpStream::connect(dest).await else {
                                        return;
                                    };
                                    if send.write_all(&ok_resp).await.is_err() {
                                        return;
                                    }
                                    // 注入一条未知 capsule (0x2a) 测试客户端跳过未知类型
                                    let _ =
                                        send.write_all(&h3_capsule_frame(0x2a, b"ignored")).await;
                                    let (mut up_r, mut up_w) = tokio::io::split(up);
                                    let up_task = tokio::spawn(async move {
                                        let mut cap_r = H3CapsuleReader::new(recv);
                                        while let Ok(Some((ty, payload))) =
                                            cap_r.next_capsule().await
                                        {
                                            match ty {
                                                CAPSULE_DATA => {
                                                    if !payload.is_empty()
                                                        && up_w.write_all(&payload).await.is_err()
                                                    {
                                                        break;
                                                    }
                                                }
                                                CAPSULE_FINAL_DATA => {
                                                    if !payload.is_empty() {
                                                        let _ = up_w.write_all(&payload).await;
                                                    }
                                                    let _ = up_w.shutdown().await;
                                                    break;
                                                }
                                                _ => {}
                                            }
                                        }
                                    });
                                    let mut buf = vec![0u8; 16384];
                                    loop {
                                        match up_r.read(&mut buf).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                // 故意将单个 DATA capsule 拆到两帧 H3 DATA 中发送，验证跨帧流式解析
                                                let cap = encode_capsule(CAPSULE_DATA, &buf[..n]);
                                                let split = (cap.len() / 2).max(1);
                                                let _ = send
                                                    .write_all(&h3_frame(0x00, &cap[..split]))
                                                    .await;
                                                if split < cap.len() {
                                                    let _ = send
                                                        .write_all(&h3_frame(0x00, &cap[split..]))
                                                        .await;
                                                }
                                            }
                                        }
                                    }
                                    let _ = send
                                        .write_all(&h3_capsule_frame(CAPSULE_FINAL_DATA, &[]))
                                        .await;
                                    let _ = send.finish();
                                    let _ = up_task.await;
                                }
                                "connect-udp" => {
                                    if send.write_all(&ok_resp).await.is_err() {
                                        return;
                                    }
                                    let udp = DirectOutbound
                                        .dial_udp(&Addr::Socket(udp_echo))
                                        .await
                                        .unwrap();
                                    let conn_dg = conn.clone();
                                    let dg_task = tokio::spawn(async move {
                                        while let Ok(dgram) = conn_dg.read_datagram().await {
                                            let Some((got_qid, n1)) = get_varint(&dgram) else {
                                                continue;
                                            };
                                            if got_qid != qid {
                                                continue;
                                            }
                                            let Some((ctx, n2)) = get_varint(&dgram[n1..]) else {
                                                continue;
                                            };
                                            if ctx != 0 {
                                                continue;
                                            }
                                            if udp
                                                .send(&Addr::Socket(udp_echo), &dgram[n1 + n2..])
                                                .await
                                                .is_ok()
                                            {
                                                if let Ok(Ok((_, reply))) = tokio::time::timeout(
                                                    Duration::from_secs(5),
                                                    udp.recv(),
                                                )
                                                .await
                                                {
                                                    let mut out = Vec::new();
                                                    put_varint(&mut out, qid);
                                                    put_varint(&mut out, 0);
                                                    out.extend_from_slice(&reply);
                                                    let _ = conn_dg
                                                        .send_datagram(bytes::Bytes::from(out));
                                                }
                                            }
                                        }
                                    });
                                    let _send = send;
                                    let mut buf = [0u8; 1024];
                                    while let Ok(Some(_)) = recv.read(&mut buf).await {}
                                    dg_task.abort();
                                }
                                "connect-ip" => {
                                    if send.write_all(&ok_resp).await.is_err() {
                                        return;
                                    }
                                    // 下发 ADDRESS_ASSIGN: 10.99.0.2/32 + ROUTE_ADVERTISEMENT: 0.0.0.0-255.255.255.255
                                    let assign = encode_masque_ip_entries(&[MasqueIpAddrEntry {
                                        request_id: 0,
                                        ip: "10.99.0.2".parse().unwrap(),
                                        prefix_len: 32,
                                    }]);
                                    let _ = send
                                        .write_all(&h3_capsule_frame(
                                            CAPSULE_ADDRESS_ASSIGN,
                                            &assign,
                                        ))
                                        .await;
                                    let mut route = vec![4u8];
                                    route.extend_from_slice(&[0, 0, 0, 0]);
                                    route.extend_from_slice(&[255, 255, 255, 255]);
                                    route.push(0); // all protocols
                                    let _ = send
                                        .write_all(&h3_capsule_frame(
                                            CAPSULE_ROUTE_ADVERTISEMENT,
                                            &route,
                                        ))
                                        .await;

                                    // 服务端侧复用 vpn::spawn_stack（本端 10.99.0.1），同时提供 UDP:9090 与 TCP:8080 echo
                                    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
                                    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
                                    let srv_stack = crate::vpn::spawn_stack(
                                        vec!["10.99.0.1".parse().unwrap()],
                                        1280,
                                        in_rx,
                                        out_tx,
                                    );
                                    // UDP:9090 echo
                                    let udp_srv = srv_stack.bind_udp(9090).await.unwrap();
                                    tokio::spawn(async move {
                                        while let Ok((src, data)) = udp_srv.recv().await {
                                            let _ = udp_srv.send(&src, &data).await;
                                        }
                                    });
                                    // TCP:8080 echo
                                    let mut tcp_rx = srv_stack.listen_tcp(8080).await.unwrap();
                                    tokio::spawn(async move {
                                        while let Some(s) = tcp_rx.recv().await {
                                            tokio::spawn(async move {
                                                let (mut r, mut w) = tokio::io::split(s);
                                                let _ = tokio::io::copy(&mut r, &mut w).await;
                                                let _ = w.shutdown().await;
                                            });
                                        }
                                    });
                                    // QUIC datagram -> 服务端 smoltcp 栈
                                    let conn_rx = conn.clone();
                                    let rx_task = tokio::spawn(async move {
                                        while let Ok(dgram) = conn_rx.read_datagram().await {
                                            let Some((got_qid, n1)) = get_varint(&dgram) else {
                                                continue;
                                            };
                                            if got_qid != qid {
                                                continue;
                                            }
                                            let Some((ctx, n2)) = get_varint(&dgram[n1..]) else {
                                                continue;
                                            };
                                            if ctx != 0 {
                                                continue;
                                            }
                                            if in_tx.send(dgram[n1 + n2..].to_vec()).await.is_err()
                                            {
                                                break;
                                            }
                                        }
                                    });
                                    // 服务端 smoltcp 栈 -> QUIC datagram
                                    let conn_tx = conn.clone();
                                    let tx_task = tokio::spawn(async move {
                                        while let Some(pkt) = out_rx.recv().await {
                                            let mut out = Vec::with_capacity(8 + pkt.len());
                                            put_varint(&mut out, qid);
                                            put_varint(&mut out, 0);
                                            out.extend_from_slice(&pkt);
                                            if conn_tx
                                                .send_datagram(bytes::Bytes::from(out))
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    });
                                    // 持续读客户端发来的 capsule（如 ADDRESS_REQUEST）直到流关闭
                                    let _send = send;
                                    let mut cap_r = H3CapsuleReader::new(recv);
                                    while let Ok(Some(_)) = cap_r.next_capsule().await {}
                                    rx_task.abort();
                                    tx_task.abort();
                                }
                                _ => {
                                    let resp = h3_frame(
                                        0x01,
                                        &qpack_encode(&[(":status".into(), "400".into())]),
                                    );
                                    let _ = write_all_timed(&mut send, &resp, "resp").await;
                                }
                            }
                        });
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn masque_config_validation() {
        // 非法 protocol 在 build 时报错
        assert!(build_outbound(&serde_json::json!({
            "type": "masque", "tag": "m-bad",
            "server": "127.0.0.1", "server_port": 443,
            "protocol": "connect-invalid"
        }))
        .is_err());

        // 非法静态 ip 在 build 时报错
        assert!(build_outbound(&serde_json::json!({
            "type": "masque", "tag": "m-bad-ip",
            "server": "127.0.0.1", "server_port": 443,
            "protocol": "connect-ip", "ip": "not-an-ip"
        }))
        .is_err());

        // protocol=connect-udp 时 dial_tcp 直接报错（不联网）
        let udp_only = build_outbound(&serde_json::json!({
            "type": "masque", "tag": "m-udp",
            "server": "127.0.0.1", "server_port": 1,
            "protocol": "connect-udp",
            "tls": {"insecure": true}
        }))
        .unwrap()
        .unwrap();
        assert!(udp_only
            .dial_tcp(&Addr::Socket("127.0.0.1:80".parse().unwrap()))
            .await
            .is_err());

        // protocol=connect-tcp 时 dial_udp 直接报错（不联网）
        let tcp_only = build_outbound(&serde_json::json!({
            "type": "masque", "tag": "m-tcp",
            "server": "127.0.0.1", "server_port": 1,
            "protocol": "connect-tcp",
            "tls": {"insecure": true}
        }))
        .unwrap()
        .unwrap();
        assert!(tcp_only
            .dial_udp(&Addr::Socket("127.0.0.1:53".parse().unwrap()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn masque_capsule_streaming_and_ip_codecs() {
        // 将两条 capsule 拆跨 3 个 H3 DATA 帧，中间夹一个未知 H3 帧 (type 0x21)
        let mut raw_caps = encode_capsule(CAPSULE_DATA, b"hello ");
        raw_caps.extend_from_slice(&encode_capsule(CAPSULE_FINAL_DATA, b"world"));
        let mut wire = Vec::new();
        wire.extend_from_slice(&h3_frame(0x00, &raw_caps[..3]));
        wire.extend_from_slice(&h3_frame(0x21, b"grease"));
        wire.extend_from_slice(&h3_frame(0x00, &raw_caps[3..9]));
        wire.extend_from_slice(&h3_frame(0x00, &raw_caps[9..]));

        let mut reader = H3CapsuleReader::new(std::io::Cursor::new(wire));
        assert_eq!(
            reader.next_capsule().await.unwrap(),
            Some((CAPSULE_DATA, b"hello ".to_vec()))
        );
        assert_eq!(
            reader.next_capsule().await.unwrap(),
            Some((CAPSULE_FINAL_DATA, b"world".to_vec()))
        );
        assert_eq!(reader.next_capsule().await.unwrap(), None);

        // ADDRESS_ASSIGN/ADDRESS_REQUEST 编解码往返
        let entries = vec![
            MasqueIpAddrEntry {
                request_id: 0,
                ip: "10.99.0.2".parse().unwrap(),
                prefix_len: 32,
            },
            MasqueIpAddrEntry {
                request_id: 7,
                ip: "fd00::2".parse().unwrap(),
                prefix_len: 128,
            },
        ];
        let enc = encode_masque_ip_entries(&entries);
        assert_eq!(decode_masque_ip_entries(&enc).unwrap(), entries);
    }

    #[tokio::test]
    async fn masque_connect_tcp_loopback_echo_and_half_close() {
        let (tcp_echo, udp_echo) = echo_servers().await;
        let seen_paths = Arc::new(Mutex::new(Vec::new()));
        let port = spawn_mock_masque_server(tcp_echo, udp_echo, seen_paths.clone()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // 缺省 protocol：dial_tcp 走 connect-tcp
        let client = build_outbound(&serde_json::json!({
            "type": "masque", "tag": "m-auto",
            "server": "127.0.0.1", "server_port": port,
            "tls": {"insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();

        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();

        stream.write_all(b"hello masque-tcp").await.unwrap();
        let mut buf = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello masque-tcp");

        // 大 payload (>64KiB) 验证自动分片为多 DATA capsule 且完整回显
        let big: Vec<u8> = (0..80_000).map(|i| (i % 251) as u8).collect();
        stream.write_all(&big).await.unwrap();
        // 半关闭：发送 FINAL_DATA，服务端转发关闭后回发 FINAL_DATA，read_to_end 应不挂死且收全数据
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, big);

        // 域名目标不预解析，:path 应直接带原始域名
        let mut domain_stream = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Domain("echo.example.test".into(), tcp_echo.port())),
        )
        .await
        .unwrap()
        .unwrap();
        domain_stream.write_all(b"domain-ok").await.unwrap();
        domain_stream.shutdown().await.unwrap();
        let mut dom_echo = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            domain_stream.read_to_end(&mut dom_echo),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(dom_echo, b"domain-ok");
        let paths = seen_paths.lock().await;
        assert!(
            paths.iter().any(|p| p.contains("/echo.example.test/")),
            "expected domain in :path, got {paths:?}"
        );
    }

    #[tokio::test]
    async fn masque_connect_udp_loopback_echo() {
        let (tcp_echo, udp_echo) = echo_servers().await;
        let seen_paths = Arc::new(Mutex::new(Vec::new()));
        let port = spawn_mock_masque_server(tcp_echo, udp_echo, seen_paths).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let client = build_outbound(&serde_json::json!({
            "type": "masque", "tag": "m-udp",
            "server": "127.0.0.1", "server_port": port,
            "protocol": "connect-udp",
            "tls": {"insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();

        let udp = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_udp(&Addr::Socket(udp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        udp.send(&Addr::Socket(udp_echo), b"hello masque-udp")
            .await
            .unwrap();
        let (_src, data) = tokio::time::timeout(Duration::from_secs(5), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"hello masque-udp");
    }

    #[tokio::test]
    async fn masque_connect_ip_loopback_udp_and_tcp() {
        let (tcp_echo, udp_echo) = echo_servers().await;
        let seen_paths = Arc::new(Mutex::new(Vec::new()));
        let port = spawn_mock_masque_server(tcp_echo, udp_echo, seen_paths.clone()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let client = build_outbound(&serde_json::json!({
            "type": "masque", "tag": "m-ip",
            "server": "127.0.0.1", "server_port": port,
            "protocol": "connect-ip",
            "mtu": 1280,
            "tls": {"insecure": true, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();

        // UDP echo over connect-ip（服务端经 ADDRESS_ASSIGN 分配 10.99.0.2/32，服务端栈在 10.99.0.1:9090 回显）
        let udp_target = Addr::Socket("10.99.0.1:9090".parse().unwrap());
        let udp = tokio::time::timeout(Duration::from_secs(10), client.dial_udp(&udp_target))
            .await
            .unwrap()
            .unwrap();
        udp.send(&udp_target, b"hello masque-ip-udp").await.unwrap();
        let (src, data) = tokio::time::timeout(Duration::from_secs(5), udp.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, udp_target);
        assert_eq!(data, b"hello masque-ip-udp");

        // 超 MTU 的 datagram 应明确报错而不静默截断
        let oversized = vec![0x55u8; 1300];
        assert!(udp.send(&udp_target, &oversized).await.is_err());

        // 同一个 MasqueOutbound 复用同一条 connect-ip 连接+栈跑 TCP echo (10.99.0.1:8080)
        let tcp_target = Addr::Socket("10.99.0.1:8080".parse().unwrap());
        let mut tcp = tokio::time::timeout(Duration::from_secs(10), client.dial_tcp(&tcp_target))
            .await
            .unwrap()
            .unwrap();
        tcp.write_all(b"hello masque-ip-tcp").await.unwrap();
        let mut buf = [0u8; 19];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello masque-ip-tcp");

        // 验证只建立了一次 connect-ip CONNECT（第二次 dial 复用了连接与栈）
        let paths = seen_paths.lock().await;
        assert_eq!(
            paths.len(),
            1,
            "connect-ip should be reused, paths={paths:?}"
        );
        assert_eq!(paths[0], "/.well-known/masque/ip/*/*/");
    }

    #[test]
    fn hy2_tcp_response_head_parsing() {
        // status=0, msg_len=0, pad_len=2, padding, then body
        assert_eq!(
            parse_hy2_tcp_response(&[0, 0, 2, b'p', b'p', b'h', b'i']).unwrap(),
            Some(5)
        );
        // incomplete heads need more bytes
        assert_eq!(parse_hy2_tcp_response(&[]).unwrap(), None);
        assert_eq!(parse_hy2_tcp_response(&[0]).unwrap(), None);
        assert_eq!(parse_hy2_tcp_response(&[0, 0, 2, b'p']).unwrap(), None);
        // refusal surfaces the server message
        let err = parse_hy2_tcp_response(&[1, 3, b'n', b'o', b'!', 0]).unwrap_err();
        assert!(err.to_string().contains("no!"));
    }
    #[test]
    fn conn_activity_watchdog_reap_rules() {
        let activity = ConnActivity::new();
        // Fresh activity: not reaped even if authed and idle limit 0
        // is not used; use a limit already exceeded by backdating.
        activity.last_ms.store(0, Ordering::Relaxed);
        assert!(
            !activity.should_reap(false, Duration::ZERO),
            "unauthenticated conn is the auth deadline's job"
        );
        assert!(
            activity.should_reap(true, Duration::ZERO),
            "authed, no streams, idle past limit must reap"
        );
        activity.stream_started();
        assert_eq!(activity.active_streams(), 1);
        assert!(
            !activity.should_reap(true, Duration::ZERO),
            "active stream must never be watchdog-reaped"
        );
        activity.stream_ended();
        assert_eq!(activity.active_streams(), 0);
        assert!(activity.idle_for() < Duration::from_secs(5));
        assert!(
            !activity.should_reap(true, Duration::from_secs(900)),
            "stream end refreshes activity"
        );
    }

    #[test]
    fn quic_disconnect_diag_log_format() {
        let peer_v4: SocketAddr = "198.51.100.10:54321".parse().unwrap();
        let peer_v6: SocketAddr = "[2001:db8::1]:44321".parse().unwrap();
        let reason = quinn::ConnectionError::TimedOut;
        let timing = QuicDiagTiming {
            negotiated_idle_timeout_ms: Some(30_000),
            last_rx_ms: Some(30_012),
            timer_lateness_ms: 12,
        };
        let timing_none = QuicDiagTiming {
            negotiated_idle_timeout_ms: None,
            last_rx_ms: None,
            timer_lateness_ms: 0,
        };

        let hy2_line = format_server_conn_closed_msg(
            "hy2",
            "hy2-hk2",
            peer_v4,
            Some(&reason),
            true,
            0,
            33,
            timing,
        );
        assert_eq!(
            hy2_line,
            "hy2 server conn closed: tag=hy2-hk2 peer=198.51.100.10:54321 reason=Some(TimedOut) authed=true active_streams=0 idle_secs=33 negotiated_idle_timeout_ms=30000 last_rx_ms=30012 timer_lateness_ms=12"
        );

        let tuic_line = format_server_conn_closed_msg(
            "tuic",
            "tuic-hk2",
            peer_v6,
            Some(&reason),
            true,
            2,
            5,
            timing,
        );
        assert_eq!(
            tuic_line,
            "tuic server conn closed: tag=tuic-hk2 peer=[2001:db8::1]:44321 reason=Some(TimedOut) authed=true active_streams=2 idle_secs=5 negotiated_idle_timeout_ms=30000 last_rx_ms=30012 timer_lateness_ms=12"
        );

        let untagged_line = format_server_conn_closed_msg(
            "hysteria",
            "",
            peer_v4,
            None,
            false,
            0,
            10,
            timing_none,
        );
        assert_eq!(
            untagged_line,
            "hysteria server conn closed: tag=- peer=198.51.100.10:54321 reason=None authed=false active_streams=0 idle_secs=10 negotiated_idle_timeout_ms=none last_rx_ms=none timer_lateness_ms=0"
        );

        let watchdog_line =
            format_conn_watchdog_reap_msg("hy2-hk2", peer_v4, 900, 0, timing);
        assert_eq!(
            watchdog_line,
            "quic server conn watchdog reaping idle conn: tag=hy2-hk2 peer=198.51.100.10:54321 idle_secs=900 active_streams=0 negotiated_idle_timeout_ms=30000 last_rx_ms=30012 timer_lateness_ms=12"
        );
        assert_eq!(
            format_conn_watchdog_reap_msg("", peer_v6, 901, 0, timing_none),
            "quic server conn watchdog reaping idle conn: tag=- peer=[2001:db8::1]:44321 idle_secs=901 active_streams=0 negotiated_idle_timeout_ms=none last_rx_ms=none timer_lateness_ms=0"
        );

        let reaper_line = format_hy2_idle_reaper_msg("hy2-out", peer_v4, 60, timing);
        assert_eq!(
            reaper_line,
            "hy2 client idle reaper closing cached conn: tag=hy2-out peer=198.51.100.10:54321 idle_secs=60 negotiated_idle_timeout_ms=30000 last_rx_ms=30012 timer_lateness_ms=12"
        );
        assert_eq!(
            format_hy2_idle_reaper_msg("", peer_v6, 61, timing_none),
            "hy2 client idle reaper closing cached conn: tag=- peer=[2001:db8::1]:44321 idle_secs=61 negotiated_idle_timeout_ms=none last_rx_ms=none timer_lateness_ms=0"
        );
    }

    #[tokio::test]
    async fn quic_disconnect_diag_log_emits_tag_and_peer_on_real_conn() {
        struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);
        impl io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let srv_cfg_json = serde_json::json!({"type": "hysteria2", "tag": "hy2-diag-in"});
        let cli_cfg_json = serde_json::json!({
            "type": "hysteria2",
            "tls": {"insecure": true, "server_name": "localhost"}
        });
        let srv_cfg = server_config(&srv_cfg_json, "h3", "test hy2").unwrap();
        let (cli_cfg, _) = client_config(&cli_cfg_json, "h3", "test hy2").unwrap();

        let srv_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), Some(srv_cfg), None).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();
        let cli_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), None, None).unwrap();
        let cli_addr = cli_ep.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.unwrap();
            incoming.await.unwrap()
        });
        let cli_conn = cli_ep
            .connect_with(cli_cfg, srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let srv_conn = accept_task.await.unwrap();

        cli_conn.close(0u32.into(), b"peer bye");
        let _ = srv_conn.closed().await;

        let activity = ConnActivity::new();
        let info_buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let info_writer = info_buf.clone();
        let info_sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || SharedBuf(info_writer.clone()))
            .finish();
        tracing::subscriber::with_default(info_sub, || {
            log_server_conn_closed("hy2", "hy2-diag-in", &srv_conn, true, &activity);
            log_server_conn_closed("tuic", "tuic-unauthed", &srv_conn, false, &activity);
        });
        let info_out = String::from_utf8(info_buf.lock().unwrap().clone()).unwrap();
        assert!(
            info_out.contains(&format!(
                "hy2 server conn closed: tag=hy2-diag-in peer={cli_addr} reason=Some("
            )) && info_out.contains("negotiated_idle_timeout_ms=30000")
                && info_out.contains("last_rx_ms=")
                && !info_out.contains("last_rx_ms=none")
                && info_out.contains("timer_lateness_ms="),
            "expected hy2 info disconnect log with tag+peer+timing, got: {info_out}"
        );
        assert!(
            !info_out.contains("tuic-unauthed"),
            "unauthenticated close must not log at INFO: {info_out}"
        );

        let debug_buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let debug_writer = debug_buf.clone();
        let debug_sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || SharedBuf(debug_writer.clone()))
            .finish();
        tracing::subscriber::with_default(debug_sub, || {
            log_server_conn_closed("tuic", "tuic-diag-in", &srv_conn, false, &activity);
        });
        let debug_out = String::from_utf8(debug_buf.lock().unwrap().clone()).unwrap();
        assert!(
            debug_out.contains(&format!(
                "tuic server conn closed: tag=tuic-diag-in peer={cli_addr} reason=Some("
            )) && debug_out.contains("authed=false")
                && debug_out.contains("negotiated_idle_timeout_ms=30000")
                && debug_out.contains("last_rx_ms=")
                && debug_out.contains("timer_lateness_ms="),
            "expected tuic debug disconnect log with tag+peer+timing, got: {debug_out}"
        );
    }

    #[tokio::test]
    async fn hy2_diag_log_captures_negotiated_min_idle_last_rx_and_idle_timeout_lateness() {
        struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);
        impl io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // Server advertises 2000ms idle, client advertises 350ms idle (no keep-alive):
        // RFC 9000 negotiates min(2000ms, 350ms) = 350ms on both ends.
        let srv_cfg_json = serde_json::json!({"type": "hysteria2", "tag": "hy2-idle-in"});
        let cli_cfg_json = serde_json::json!({
            "type": "hysteria2",
            "tls": {"insecure": true, "server_name": "localhost"}
        });
        let mut srv_cfg = server_config(&srv_cfg_json, "h3", "test hy2 idle").unwrap();
        let mut srv_tc = quinn::TransportConfig::default();
        srv_tc.keep_alive_interval(None);
        srv_tc.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_millis(2000)).unwrap(),
        ));
        srv_cfg.transport_config(Arc::new(srv_tc));

        let (mut cli_cfg, _) = client_config(&cli_cfg_json, "h3", "test hy2 idle").unwrap();
        let mut cli_tc = quinn::TransportConfig::default();
        cli_tc.keep_alive_interval(None);
        cli_tc.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_millis(350)).unwrap(),
        ));
        cli_cfg.transport_config(Arc::new(cli_tc));

        let srv_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), Some(srv_cfg), None).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();
        let cli_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), None, None).unwrap();

        let accept_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.unwrap();
            incoming.await.unwrap()
        });
        let _cli_conn = cli_ep
            .connect_with(cli_cfg, srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let srv_conn = accept_task.await.unwrap();

        // Wait for negotiated 350ms QUIC idle timeout to fire.
        let reason = tokio::time::timeout(Duration::from_secs(5), srv_conn.closed())
            .await
            .expect("server conn should time out on negotiated 350ms idle");
        assert!(
            matches!(reason, quinn::ConnectionError::TimedOut),
            "expected TimedOut, got: {reason:?}"
        );

        let stats = srv_conn.stats();
        assert_eq!(
            stats.negotiated_idle_timeout,
            Some(Duration::from_millis(350))
        );
        assert!(stats.last_rx.is_some(), "last_rx must be recorded");
        assert!(
            stats.idle_timer_lateness.is_some(),
            "idle_timer_lateness must be recorded when Timer::Idle fires"
        );
        let timing = QuicDiagTiming::from_conn(&srv_conn);
        assert_eq!(timing.negotiated_idle_timeout_ms, Some(350));
        assert!(
            timing.last_rx_ms.unwrap_or(0) >= 300,
            "last_rx_ms should reflect >= ~350ms silence, got {:?}",
            timing.last_rx_ms
        );

        let activity = ConnActivity::new();
        let buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || SharedBuf(w.clone()))
            .finish();
        tracing::subscriber::with_default(sub, || {
            log_server_conn_closed("hy2", "hy2-idle-in", &srv_conn, true, &activity);
        });
        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            out.contains("reason=Some(TimedOut)")
                && out.contains("negotiated_idle_timeout_ms=350")
                && out.contains("last_rx_ms=")
                && !out.contains("last_rx_ms=none")
                && out.contains("timer_lateness_ms="),
            "unexpected disconnect log output: {out}"
        );
    }

    #[test]
    fn hy2_quinn_proto_stats_exact_negotiated_idle_last_rx_and_timer_lateness() {
        // Deterministic in-memory quinn_proto test verifying:
        // 1. negotiated_idle_timeout == min(local=60s, peer=30s) == 30s on both sides
        // 2. last_rx tracks the exact Instant of the last authenticated QUIC packet
        // 3. Delayed Timer::Idle fire records exact timer_lateness == now - scheduled
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
        let provider = Arc::new(crate::tls_util::ring_provider());
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_tls.alpn_protocols = vec![b"h3".to_vec()];

        let mut cli_tc = quinn_proto::TransportConfig::default();
        cli_tc.keep_alive_interval(None);
        cli_tc.max_idle_timeout(Some(
            quinn_proto::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
        ));
        let mut srv_tc = quinn_proto::TransportConfig::default();
        srv_tc.keep_alive_interval(None);
        srv_tc.max_idle_timeout(Some(
            quinn_proto::IdleTimeout::try_from(Duration::from_secs(60)).unwrap(),
        ));

        let mut cli_cfg = quinn_proto::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls).unwrap(),
        ));
        cli_cfg.transport_config(Arc::new(cli_tc));
        let mut srv_cfg = quinn_proto::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        srv_cfg.transport_config(Arc::new(srv_tc));

        let mut cli_ep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            None,
            false,
            Some([11u8; 32]),
        );
        let mut srv_ep = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            Some(Arc::new(srv_cfg)),
            false,
            Some([22u8; 32]),
        );
        let cli_addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let srv_addr: SocketAddr = "127.0.0.1:4443".parse().unwrap();
        let t0 = std::time::Instant::now();
        let mut now = t0;
        let (_cli_h, mut cli_conn) = cli_ep
            .connect(now, cli_cfg, srv_addr, "localhost")
            .unwrap();
        let mut srv_pair: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)> = None;
        let mut tx_buf = Vec::new();
        let mut resp_buf = Vec::new();

        // Drive handshake to completion.
        for _ in 0..32 {
            let mut progressed = false;
            tx_buf.clear();
            while let Some(tx) = cli_conn.poll_transmit(now, 1, &mut tx_buf) {
                progressed = true;
                let pkt = bytes::BytesMut::from(&tx_buf[..tx.size]);
                tx_buf.clear();
                resp_buf.clear();
                match srv_ep.handle(now, cli_addr, None, None, pkt, &mut resp_buf) {
                    Some(quinn_proto::DatagramEvent::NewConnection(inc)) => {
                        let (h, c) = srv_ep.accept(inc, now, &mut resp_buf, None).unwrap();
                        srv_pair = Some((h, c));
                    }
                    Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ev)) => {
                        if let Some((_, ref mut sc)) = srv_pair {
                            sc.handle_event(ev);
                        }
                    }
                    _ => {}
                }
            }
            if let Some((sh, ref mut sc)) = srv_pair {
                while let Some(ev) = sc.poll_endpoint_events() {
                    if let Some(ce) = srv_ep.handle_event(sh, ev) {
                        sc.handle_event(ce);
                    }
                }
                tx_buf.clear();
                while let Some(tx) = sc.poll_transmit(now, 1, &mut tx_buf) {
                    progressed = true;
                    let pkt = bytes::BytesMut::from(&tx_buf[..tx.size]);
                    tx_buf.clear();
                    resp_buf.clear();
                    if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ev)) =
                        cli_ep.handle(now, srv_addr, None, None, pkt, &mut resp_buf)
                    {
                        cli_conn.handle_event(ev);
                    }
                }
            }
            while let Some(_) = cli_conn.poll() {}
            if let Some((_, ref mut sc)) = srv_pair {
                while let Some(_) = sc.poll() {}
            }
            now += Duration::from_millis(5);
            if !progressed {
                break;
            }
        }

        let (_, mut srv_conn) = srv_pair.expect("server must accept handshake");
        let cli_stats = cli_conn.stats();
        let srv_stats = srv_conn.stats();
        assert_eq!(cli_stats.negotiated_idle_timeout, Some(Duration::from_secs(30)));
        assert_eq!(srv_stats.negotiated_idle_timeout, Some(Duration::from_secs(30)));
        assert!(cli_stats.last_rx.is_some());
        let srv_last_rx = srv_stats.last_rx.expect("server last_rx recorded");
        assert!(srv_last_rx >= t0 && srv_last_rx <= now);
        assert_eq!(srv_stats.idle_timer_lateness, None);

        // Drain any non-idle timers (e.g. MaxAckDelay / KeyDiscard) on time, then fire
        // Timer::Idle 250ms late to simulate vCPU/runtime stall.
        let mut fired_timed_out = false;
        let lateness = Duration::from_millis(250);
        let mut fire_at = now;
        for _ in 0..16 {
            let Some(due) = srv_conn.poll_timeout() else {
                break;
            };
            // The idle timer is scheduled >= 29s after srv_last_rx.
            if due.saturating_duration_since(srv_last_rx) >= Duration::from_secs(29) {
                fire_at = due + lateness;
                srv_conn.handle_timeout(fire_at);
                while let Some(ev) = srv_conn.poll() {
                    if matches!(
                        ev,
                        quinn_proto::Event::ConnectionLost {
                            reason: quinn_proto::ConnectionError::TimedOut
                        }
                    ) {
                        fired_timed_out = true;
                    }
                }
                break;
            } else {
                srv_conn.handle_timeout(due);
                while let Some(_) = srv_conn.poll() {}
            }
        }
        assert!(fired_timed_out, "server must close with TimedOut when idle timer fires");

        let after = srv_conn.stats();
        assert_eq!(after.idle_timer_lateness, Some(lateness));
        assert!(after.max_timer_lateness >= lateness);
        let timing = QuicDiagTiming::from_stats(&after, fire_at);
        assert_eq!(timing.negotiated_idle_timeout_ms, Some(30_000));
        assert_eq!(timing.timer_lateness_ms, 250);
        assert!(
            timing.last_rx_ms.unwrap_or(0) >= 30_250,
            "last_rx_ms should be >= 30250ms, got {:?}",
            timing.last_rx_ms
        );
    }

    #[tokio::test]
    async fn hy2_default_server_and_non_parrot_client_negotiate_30s_idle_timeout() {
        // Verify default production hy2 server + non-parrot hy2 client both
        // advertise 30s (matching upstream sing-box 1.14.11) and negotiate
        // min(30s, 30s) = 30s; and against a 60s peer, server caps at min(30s, 60s) = 30s.
        let srv_cfg_json = serde_json::json!({"type": "hysteria2", "tag": "hy2-30s-in"});
        let cli_non_parrot_json = serde_json::json!({
            "type": "hysteria2",
            "disable_chrome_parrot": true,
            "tls": {"insecure": true, "server_name": "localhost"}
        });
        let srv_cfg = server_config(&srv_cfg_json, "h3", "test hy2 30s").unwrap();
        let (cli_cfg, _) = client_config(&cli_non_parrot_json, "h3", "test hy2 30s").unwrap();

        let srv_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), Some(srv_cfg), None).unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();
        let cli_ep = make_endpoint("127.0.0.1:0".parse().unwrap(), None, None).unwrap();

        let accept_task = tokio::spawn(async move {
            let inc1 = srv_ep.accept().await.unwrap().await.unwrap();
            let inc2 = srv_ep.accept().await.unwrap().await.unwrap();
            (inc1, inc2)
        });

        // Conn 1: default server (30s) + non-parrot client (30s) -> negotiated 30s.
        let cli_conn1 = cli_ep
            .connect_with(cli_cfg, srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        // Conn 2: default server (30s) + 60s peer -> RFC 9000 min(30s, 60s) = 30s.
        let (mut cli_cfg60, _) =
            client_config(&cli_non_parrot_json, "h3", "test hy2 60s peer").unwrap();
        let mut tc60 = quinn::TransportConfig::default();
        tc60.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(60)).unwrap(),
        ));
        cli_cfg60.transport_config(Arc::new(tc60));
        let cli_conn2 = cli_ep
            .connect_with(cli_cfg60, srv_addr, "localhost")
            .unwrap()
            .await
            .unwrap();

        let (srv_conn1, srv_conn2) = accept_task.await.unwrap();
        assert_eq!(
            cli_conn1.stats().negotiated_idle_timeout,
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            srv_conn1.stats().negotiated_idle_timeout,
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            cli_conn2.stats().negotiated_idle_timeout,
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            srv_conn2.stats().negotiated_idle_timeout,
            Some(Duration::from_secs(30))
        );
        cli_conn1.close(0u32.into(), b"done");
        cli_conn2.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn hy2_long_idle_stream_survives_and_transfers() {
        let (tcp_echo, _udp_echo) = echo_servers().await;
        let port = free_udp_port();
        tokio::spawn(serve_inbound(
            serde_json::json!({"type":"hysteria2","tag":"hy2-long-in","listen":"127.0.0.1",
                "listen_port":port,"password":"secret",
                "obfs":{"type":"salamander","password":"obfs-pw"}}),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Accelerate client idle-close to 1s (tick 250ms) across client
        // creation + initial connection establishment, then clean up
        // immediately so parallel tests are unaffected.
        let (client, mut s1) = {
            let _env_guard = EnvVarGuard::set("SINGBOX_HY2_CLIENT_IDLE_SECS", "1");
            let client =
                build_outbound(&serde_json::json!({"type":"hysteria2","tag":"hy2-long-out",
                "server":"127.0.0.1","server_port":port,"password":"secret",
                "tls":{"insecure":true,"server_name":"localhost"},
                "obfs":{"type":"salamander","password":"obfs-pw"}}))
                .unwrap()
                .unwrap();
            let s1 = tokio::time::timeout(
                Duration::from_secs(10),
                client.dial_tcp(&Addr::Socket(tcp_echo)),
            )
            .await
            .unwrap()
            .unwrap();
            (client, s1)
        };

        s1.write_all(b"before-idle").await.unwrap();
        let mut probe = [0u8; 11];
        tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut probe))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&probe, b"before-idle");

        // Hold open stream completely silent for 3.5s (>> 1s client
        // idle-close limit and ~14 reaper ticks); the activity guard
        // must keep the shared connection and stream alive.
        tokio::time::sleep(Duration::from_millis(3500)).await;

        s1.write_all(b"after-idle!").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut probe))
            .await
            .expect("open stream died during silent idle")
            .unwrap();
        assert_eq!(&probe, b"after-idle!");

        // Transfer 4MiB over the same stream after idle to exercise
        // the 8MiB stream / 20MiB conn flow-control windows.
        // Split read/write concurrently so echo backpressure cannot stall.
        const TRANSFER_BYTES: usize = 4 * 1024 * 1024;
        let payload: Vec<u8> = (0..TRANSFER_BYTES)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8)
            .collect();
        let (mut r1, mut w1) = tokio::io::split(s1);
        let write_fut = async {
            w1.write_all(&payload).await?;
            w1.flush().await
        };
        let read_fut = async {
            let mut got = vec![0u8; TRANSFER_BYTES];
            r1.read_exact(&mut got).await?;
            Ok::<Vec<u8>, io::Error>(got)
        };
        let ((), echoed) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::try_join!(write_fut, read_fut)
        })
        .await
        .expect("4MiB post-idle transfer timed out")
        .expect("4MiB post-idle transfer failed");
        assert_eq!(echoed, payload);

        // Open a second stream on the surviving shared connection.
        let mut s2 = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s2.write_all(b"second-stream").await.unwrap();
        let mut buf2 = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(5), s2.read_exact(&mut buf2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf2, b"second-stream");
    }

    #[tokio::test]
    async fn hy2_single_stream_failure_keeps_shared_connection() {
        let (tcp_echo, _udp_echo) = echo_servers().await;
        let port = free_udp_port();
        tokio::spawn(serve_inbound(
            serde_json::json!({"type":"hysteria2","tag":"hy2-in2","listen":"127.0.0.1",
                "listen_port":port,"password":"secret",
                "obfs":{"type":"salamander","password":"obfs-pw"}}),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let client = build_outbound(&serde_json::json!({"type":"hysteria2","tag":"hy2-out2",
            "server":"127.0.0.1","server_port":port,"password":"secret",
            "tls":{"insecure":true,"server_name":"localhost"},
            "obfs":{"type":"salamander","password":"obfs-pw"}}))
        .unwrap()
        .unwrap();
        // Stream 1: established and held open.
        let mut s1 = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s1.write_all(b"one").await.unwrap();
        let mut buf = [0u8; 3];
        tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"one");
        // Stream 2: dest refused server-side. This single-stream
        // failure must not close the shared QUIC connection.
        let refused: SocketAddr = "127.0.0.1:1".parse().unwrap();
        if let Ok(mut s2) = client.dial_tcp(&Addr::Socket(refused)).await {
            let mut b = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_secs(5), s2.read(&mut b)).await;
        }
        // Stream 1 still works, and a fresh stream 3 works on the
        // same cached connection.
        s1.write_all(b"two").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut buf))
            .await
            .expect("sibling stream killed by single-stream failure")
            .unwrap();
        assert_eq!(&buf, b"two");
        let mut s3 = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s3.write_all(b"three").await.unwrap();
        let mut buf5 = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(5), s3.read_exact(&mut buf5))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf5, b"three");
    }

    #[tokio::test]
    async fn udp_routes_isolated_per_connection_and_session() {
        // Two connections (route tables), same session id on both:
        // dispatch on one must never deliver to the other, and
        // sessions on one connection get only their own packets.
        let routes_a: UdpRoutes<u32> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let routes_b: UdpRoutes<u32> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut a1 = udp_route_register(&routes_a, 1).unwrap();
        let mut a2 = udp_route_register(&routes_a, 2).unwrap();
        let mut b1 = udp_route_register(&routes_b, 1).unwrap();
        let addr = Addr::Socket("127.0.0.1:53".parse().unwrap());
        udp_route_dispatch(&routes_a, &1, addr.clone(), b"for-a1".to_vec());
        udp_route_dispatch(&routes_a, &2, addr.clone(), b"for-a2".to_vec());
        udp_route_dispatch(&routes_b, &1, addr.clone(), b"for-b1".to_vec());
        assert_eq!(a1.recv().await.unwrap().1, b"for-a1");
        assert_eq!(a2.recv().await.unwrap().1, b"for-a2");
        assert_eq!(b1.recv().await.unwrap().1, b"for-b1");
        // Unregister (session drop) frees the slot; dispatch to a
        // dead id is dropped, not delivered elsewhere.
        udp_route_unregister(&routes_a, &1);
        udp_route_dispatch(&routes_a, &1, addr, b"dead".to_vec());
        assert!(a1.try_recv().is_err());
    }

    #[test]
    fn udp_route_duplicate_id_rejected_not_overwritten() {
        let routes: UdpRoutes<u16> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut first = udp_route_register(&routes, 7).unwrap();
        // Wrap-around collision: second registration must fail and
        // the live session must keep receiving its own packets.
        assert!(udp_route_register(&routes, 7).is_err());
        let addr = Addr::Socket("127.0.0.1:53".parse().unwrap());
        udp_route_dispatch(&routes, &7, addr, b"mine".to_vec());
        assert_eq!(first.try_recv().unwrap().1, b"mine");
    }

    #[test]
    fn hy2_malformed_lengths_do_not_panic() {
        // alen varint = u64::MAX: checked_add must reject, not wrap.
        let mut buf = vec![0u8; 8];
        put_varint(&mut buf, u64::MAX);
        assert!(hy2_udp_decode(&buf).is_none());
        // msg_len / pad_len overflow in TCP response head.
        // Varint max is 2^62-1: huge but non-overflowing lengths
        // report incomplete (caller caps head buffer), never panic.
        let mut head = vec![0u8];
        put_varint(&mut head, u64::MAX);
        assert_eq!(parse_hy2_tcp_response(&head).unwrap(), None);
        let mut head = vec![0u8, 0];
        put_varint(&mut head, u64::MAX);
        assert_eq!(parse_hy2_tcp_response(&head).unwrap(), None);
    }

    #[test]
    fn udp_route_cap_enforced() {
        let routes: UdpRoutes<u32> = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut held = Vec::new();
        for i in 0..QUIC_MAX_UDP_SESSIONS as u32 {
            held.push(udp_route_register(&routes, i).unwrap());
        }
        assert!(udp_route_register(&routes, 9999).is_err());
    }

    #[test]
    fn quic_client_config_validates_and_warns_utls() {
        let valid = serde_json::json!({
            "tls": {
                "enabled": true,
                "insecure": true,
                "utls": {"enabled": true, "fingerprint": "chrome"}
            }
        });
        assert!(client_config(&valid, "h3", "test").is_ok());

        let invalid = serde_json::json!({
            "tls": {
                "enabled": true,
                "insecure": true,
                "utls": {"enabled": true, "fingerprint": "bogus-quic-fp"}
            }
        });
        let err = client_config(&invalid, "h3", "test")
            .unwrap_err()
            .to_string();
        assert_eq!(err, "unknown uTLS fingerprint: bogus-quic-fp");
    }

    #[test]
    fn quic_strict_config_validation_sweep() {
        // listen_addr: listen wrong type, listen_port narrowing wrap (65537 -> 1)
        for bad_port in [
            serde_json::json!(65537),
            serde_json::json!(65536),
            serde_json::json!("443"),
            serde_json::json!(""),
            serde_json::json!(false),
        ] {
            let err = listen_addr(
                &serde_json::json!({"listen": "127.0.0.1", "listen_port": bad_port}),
                "hysteria2 inbound",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("listen_port"), "got: {err}");
        }
        for bad_listen in [
            serde_json::json!(false),
            serde_json::json!(0),
            serde_json::json!([]),
        ] {
            let err = listen_addr(
                &serde_json::json!({"listen": bad_listen, "listen_port": 443}),
                "hysteria2 inbound",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("listen"), "got: {err}");
        }

        // tls object & tls.insecure / tls.alpn / tls.server_name
        for bad_tls in [
            serde_json::json!([]),
            serde_json::json!(false),
            serde_json::json!("yes"),
        ] {
            let err = client_config(&serde_json::json!({"tls": bad_tls}), "h3", "hysteria2")
                .expect_err("non-object tls must fail")
                .to_string();
            assert!(err.contains("tls"), "got: {err}");
        }
        for bad_insec in [
            serde_json::json!("true"),
            serde_json::json!(0),
            serde_json::json!([]),
        ] {
            let err = client_config(
                &serde_json::json!({"tls": {"insecure": bad_insec}}),
                "h3",
                "hysteria2",
            )
            .expect_err("bad insecure must fail")
            .to_string();
            assert!(err.contains("insecure"), "got: {err}");
        }
        for bad_alpn in [
            serde_json::json!(123),
            serde_json::json!(false),
            serde_json::json!([123]),
        ] {
            let err = alpn_list(
                &serde_json::json!({"tls": {"alpn": bad_alpn}}),
                "h3",
                "hysteria2",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("alpn"), "got: {err}");
        }

        // obfs: non-object, bad type, unknown type, bad password
        for bad_obfs in [
            serde_json::json!([]),
            serde_json::json!(false),
            serde_json::json!("salamander"),
        ] {
            let err = obfs_password(&serde_json::json!({"obfs": bad_obfs}), "hysteria2")
                .unwrap_err()
                .to_string();
            assert!(err.contains("obfs"), "got: {err}");
        }
        assert!(obfs_password(&serde_json::json!({"obfs": {"type": 123}}), "hysteria2").is_err());
        assert!(obfs_password(
            &serde_json::json!({"obfs": {"type": "salamander", "password": false}}),
            "hysteria2"
        )
        .is_err());
        assert!(obfs_password(
            &serde_json::json!({"obfs": {"type": "unknown"}}),
            "hysteria2"
        )
        .is_err());

        // hy2 outbound & inbound: up_mbps / down_mbps overflow + wrong types + users[]
        let hy2_out = serde_json::json!({
            "type": "hysteria2", "tag": "h",
            "server": "127.0.0.1", "server_port": 443,
            "password": "pw", "tls": {"enabled": true}
        });
        assert!(build_outbound(&hy2_out).is_ok());
        for (field, val) in [
            ("password", serde_json::json!(false)),
            ("up_mbps", serde_json::json!(HY2_MAX_MBPS + 1)),
            ("down_mbps", serde_json::json!(HY2_MAX_MBPS + 1)),
            ("up_mbps", serde_json::json!("")),
            ("server_port", serde_json::json!(0)),
            ("server_port", serde_json::json!(65537)),
        ] {
            let mut v = hy2_out.clone();
            v[field] = val;
            let err = build_outbound(&v)
                .err()
                .unwrap_or_else(|| panic!("hy2 outbound {field} must fail"))
                .to_string();
            assert!(err.contains(field), "hy2 {field}: {err}");
        }

        let hy2_in = serde_json::json!({
            "type": "hysteria2", "tag": "hi",
            "listen": "127.0.0.1", "listen_port": 443,
            "users": [{"password": "pw"}]
        });
        assert!(parse_hy2_inbound_cfg(&hy2_in).is_ok());
        for (field, val) in [
            ("users", serde_json::json!({})),
            ("users", serde_json::json!(["not-obj"])),
            ("users", serde_json::json!([{"password": 123}])),
            ("ignore_client_bandwidth", serde_json::json!(0)),
            ("listen_port", serde_json::json!(65537)),
        ] {
            let mut v = hy2_in.clone();
            v[field] = val;
            assert!(
                parse_hy2_inbound_cfg(&v).is_err(),
                "hy2 inbound {field} must fail"
            );
        }

        // TUIC outbound & inbound
        let tuic_out = serde_json::json!({
            "type": "tuic", "tag": "t",
            "server": "127.0.0.1", "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "password": "pw", "udp_relay_mode": "native"
        });
        assert!(build_outbound(&tuic_out).is_ok());
        for (field, val) in [
            ("uuid", serde_json::json!(123)),
            ("password", serde_json::json!(false)),
            ("udp_relay_mode", serde_json::json!(false)),
            ("udp_relay_mode", serde_json::json!("bogus")),
            ("server_port", serde_json::json!(0)),
        ] {
            let mut v = tuic_out.clone();
            v[field] = val;
            let err = build_outbound(&v)
                .err()
                .unwrap_or_else(|| panic!("tuic {field} must fail"))
                .to_string();
            assert!(err.contains(field), "tuic {field}: {err}");
        }

        let tuic_in = serde_json::json!({
            "type": "tuic", "tag": "ti",
            "listen": "127.0.0.1", "listen_port": 443,
            "users": [{"uuid": "00000000-0000-0000-0000-000000000001", "password": "pw"}]
        });
        assert!(parse_tuic_inbound_cfg(&tuic_in).is_ok());
        for (field, val) in [
            ("users", serde_json::json!({})),
            ("users", serde_json::json!(["not-obj"])),
            ("users", serde_json::json!([{"uuid": 123}])),
            ("users", serde_json::json!([{"password": false}])),
            ("listen_port", serde_json::json!(65537)),
        ] {
            let mut v = tuic_in.clone();
            v[field] = val;
            assert!(
                parse_tuic_inbound_cfg(&v).is_err(),
                "tuic inbound {field} must fail"
            );
        }

        // MASQUE outbound: protocol, mtu wrap/range, ip/ipv6/path
        let masque_out = serde_json::json!({
            "type": "masque", "tag": "m",
            "server": "127.0.0.1", "server_port": 443,
            "protocol": "connect-udp", "mtu": 1280
        });
        assert!(build_outbound(&masque_out).is_ok());
        for (field, val) in [
            ("protocol", serde_json::json!(false)),
            ("mtu", serde_json::json!(4294968796u64)),
            ("mtu", serde_json::json!(65536)),
            ("mtu", serde_json::json!(67)),
            ("mtu", serde_json::json!("")),
            ("ip", serde_json::json!(123)),
            ("ipv6", serde_json::json!(false)),
            ("path", serde_json::json!(0)),
        ] {
            let mut v = masque_out.clone();
            v[field] = val;
            let err = build_outbound(&v)
                .err()
                .unwrap_or_else(|| panic!("masque {field} must fail"))
                .to_string();
            assert!(err.contains(field), "masque {field}: {err}");
        }
    }

    #[test]
    fn hy2_obfs_password_requires_type() {
        // Password present (non-null) with missing/null/empty type must error.
        for bad_obfs in [
            serde_json::json!({"password": "secret"}),
            serde_json::json!({"type": null, "password": "secret"}),
            serde_json::json!({"type": "", "password": "secret"}),
            serde_json::json!({"password": ""}),
            serde_json::json!({"type": "", "password": ""}),
        ] {
            let err = obfs_password(&serde_json::json!({"obfs": bad_obfs}), "hysteria2")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("hysteria2 obfs")
                    && err.contains("obfs.type")
                    && err.contains("salamander"),
                "unexpected error for {bad_obfs}: {err}"
            );
        }

        // Empty / null-only obfs returns Ok(None).
        for empty_obfs in [
            serde_json::json!({}),
            serde_json::json!({"type": null}),
            serde_json::json!({"password": null}),
            serde_json::json!({"type": null, "password": null}),
            serde_json::json!({"type": ""}),
        ] {
            assert_eq!(
                obfs_password(&serde_json::json!({"obfs": empty_obfs}), "hysteria2").unwrap(),
                None,
                "expected None for {empty_obfs}"
            );
        }

        // Salamander requires a non-empty password (missing, null, and "" all fail consistently).
        for bad_sal in [
            serde_json::json!({"type": "salamander"}),
            serde_json::json!({"type": "salamander", "password": null}),
            serde_json::json!({"type": "salamander", "password": ""}),
        ] {
            let err = obfs_password(&serde_json::json!({"obfs": bad_sal}), "hysteria2")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("hysteria2 obfs")
                    && err.contains("missing obfs password")
                    && err.contains("salamander"),
                "unexpected error for {bad_sal}: {err}"
            );
        }

        // Salamander + non-empty password returns Ok(Some(bytes)).
        assert_eq!(
            obfs_password(
                &serde_json::json!({"obfs": {"type": "salamander", "password": "secret"}}),
                "hysteria2"
            )
            .unwrap(),
            Some(b"secret".to_vec())
        );

        // Unsupported type errors.
        let err = obfs_password(
            &serde_json::json!({"obfs": {"type": "unknown", "password": "secret"}}),
            "hysteria2",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unsupported obfs type"), "got: {err}");

        // Direct build paths (build_outbound & parse_hy2_inbound_cfg) match validate.
        let hy2_out = serde_json::json!({
            "type": "hysteria2", "tag": "h",
            "server": "127.0.0.1", "server_port": 443,
            "password": "pw", "tls": {"enabled": true}
        });
        let hy2_in = serde_json::json!({
            "type": "hysteria2", "tag": "hi",
            "listen": "127.0.0.1", "listen_port": 443,
            "users": [{"password": "pw"}]
        });

        for (obfs, expect_ok) in [
            (serde_json::json!({"password": "secret"}), false),
            (serde_json::json!({"type": "", "password": "secret"}), false),
            (serde_json::json!({}), true),
            (serde_json::json!({"type": "salamander"}), false),
            (
                serde_json::json!({"type": "salamander", "password": null}),
                false,
            ),
            (
                serde_json::json!({"type": "salamander", "password": ""}),
                false,
            ),
            (
                serde_json::json!({"type": "salamander", "password": "secret"}),
                true,
            ),
            (serde_json::json!({"type": "unknown"}), false),
        ] {
            let mut out_v = hy2_out.clone();
            out_v["obfs"] = obfs.clone();
            assert_eq!(
                build_outbound(&out_v).is_ok(),
                expect_ok,
                "build_outbound obfs={obfs}"
            );
            assert_eq!(
                validate_outbound_semantics("hysteria2", &out_v).is_ok(),
                expect_ok,
                "validate_outbound_semantics obfs={obfs}"
            );

            let mut in_v = hy2_in.clone();
            in_v["obfs"] = obfs.clone();
            assert_eq!(
                parse_hy2_inbound_cfg(&in_v).is_ok(),
                expect_ok,
                "parse_hy2_inbound_cfg obfs={obfs}"
            );
            assert_eq!(
                validate_inbound(&in_v).is_ok(),
                expect_ok,
                "validate_inbound obfs={obfs}"
            );
        }
    }

    #[test]
    fn hy2_obfs_unknown_fields_rejected() {
        // Unknown fields (both non-null and null) must be rejected, mirroring validate_obfs.
        let bad_cases = [
            serde_json::json!({"type": "salamander", "password": "secret", "extra": 1}),
            serde_json::json!({"type": "salamander", "password": "secret", "extra": null}),
            serde_json::json!({"type": "salamander", "extra": "foo"}),
            serde_json::json!({"extra": 1}),
            serde_json::json!({"extra": null}),
        ];
        for bad_obfs in &bad_cases {
            let err = obfs_password(&serde_json::json!({"obfs": bad_obfs}), "hysteria2")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("unknown field") && err.contains("extra"),
                "unexpected error for {bad_obfs}: {err}"
            );
        }

        // Direct builder paths (build_outbound & parse_hy2_inbound_cfg) must also reject.
        let hy2_out = serde_json::json!({
            "type": "hysteria2", "tag": "h",
            "server": "127.0.0.1", "server_port": 443,
            "password": "pw", "tls": {"enabled": true}
        });
        let hy2_in = serde_json::json!({
            "type": "hysteria2", "tag": "hi",
            "listen": "127.0.0.1", "listen_port": 443,
            "users": [{"password": "pw"}]
        });
        for bad_obfs in &bad_cases {
            let mut out_v = hy2_out.clone();
            out_v["obfs"] = bad_obfs.clone();
            let err = build_outbound(&out_v)
                .err()
                .unwrap_or_else(|| panic!("build_outbound must reject obfs={bad_obfs}"))
                .to_string();
            assert!(
                err.contains("unknown field") && err.contains("extra"),
                "build_outbound obfs={bad_obfs}: {err}"
            );

            let mut in_v = hy2_in.clone();
            in_v["obfs"] = bad_obfs.clone();
            let err = parse_hy2_inbound_cfg(&in_v)
                .err()
                .unwrap_or_else(|| panic!("parse_hy2_inbound_cfg must reject obfs={bad_obfs}"))
                .to_string();
            assert!(
                err.contains("unknown field") && err.contains("extra"),
                "parse_hy2_inbound_cfg obfs={bad_obfs}: {err}"
            );
        }

        // Valid salamander obfs without extra fields remains accepted.
        let ok_obfs = serde_json::json!({"type": "salamander", "password": "secret"});
        let mut out_v = hy2_out;
        out_v["obfs"] = ok_obfs.clone();
        assert!(build_outbound(&out_v).is_ok());
        let mut in_v = hy2_in;
        in_v["obfs"] = ok_obfs;
        assert!(parse_hy2_inbound_cfg(&in_v).is_ok());
    }

    #[test]
    fn quic_client_config_custom_ca_inline_path_and_errors() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();

        let ca_path =
            std::env::temp_dir().join(format!("singbox_quic_client_ca_{}.pem", std::process::id()));
        std::fs::write(&ca_path, &cert_pem).unwrap();
        let ca_path_str = ca_path.to_str().unwrap().to_string();

        // Valid inline PEM and certificate_path build cleanly across hy2/tuic/masque.
        for kind in ["hysteria2", "tuic", "masque"] {
            let inline_v = serde_json::json!({
                "type": kind,
                "tls": {
                    "enabled": true,
                    "insecure": false,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            });
            assert!(
                client_config(&inline_v, "h3", kind).is_ok(),
                "{kind} inline custom CA should build"
            );

            let path_v = serde_json::json!({
                "type": kind,
                "tls": {
                    "enabled": true,
                    "insecure": false,
                    "server_name": "localhost",
                    "certificate_path": ca_path_str
                }
            });
            assert!(
                client_config(&path_v, "h3", kind).is_ok(),
                "{kind} certificate_path custom CA should build"
            );
        }
        let _ = std::fs::remove_file(&ca_path);

        // Invalid inline PEM must error for both insecure=false and insecure=true.
        for insecure in [false, true] {
            for bad_pem in [
                "not a valid pem",
                "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----",
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
                "-----BEGIN CERTIFICATE-----\nMIIB",
            ] {
                let v = serde_json::json!({
                    "type": "hysteria2",
                    "tls": {
                        "enabled": true,
                        "insecure": insecure,
                        "certificate": bad_pem
                    }
                });
                assert!(
                    client_config(&v, "h3", "hysteria2").is_err(),
                    "invalid PEM must error (insecure={insecure}): {bad_pem:?}"
                );
            }

            // Missing certificate_path must error.
            let missing_v = serde_json::json!({
                "type": "hysteria2",
                "tls": {
                    "enabled": true,
                    "insecure": insecure,
                    "certificate_path": "/nonexistent/singbox-quic-missing-ca.pem"
                }
            });
            let err = client_config(&missing_v, "h3", "hysteria2")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("certificate_path"),
                "expected certificate_path error (insecure={insecure}), got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn hysteria2_custom_ca_loopback_verification() {
        let (tcp_echo, _udp_echo) = echo_servers().await;
        let port = free_udp_port();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();

        tokio::spawn(serve_inbound(
            serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-ca-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "password": "secret",
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Without custom CA and insecure=false, verification must fail.
        let untrusted = build_outbound(&serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-untrusted",
            "server": "127.0.0.1",
            "server_port": port,
            "password": "secret",
            "tls": {"enabled": true, "insecure": false, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                untrusted.dial_tcp(&Addr::Socket(tcp_echo)),
            )
            .await
            .unwrap()
            .is_err(),
            "hy2 without custom CA must fail cert verification"
        );

        // With inline custom CA and insecure=false, handshake + echo succeeds.
        let inline_client = build_outbound(&serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-inline-ca",
            "server": "127.0.0.1",
            "server_port": port,
            "password": "secret",
            "tls": {
                "enabled": true,
                "insecure": false,
                "server_name": "localhost",
                "certificate": cert_pem
            }
        }))
        .unwrap()
        .unwrap();
        let mut s1 = tokio::time::timeout(
            Duration::from_secs(10),
            inline_client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s1.write_all(b"hy2-inline-ca").await.unwrap();
        let mut buf1 = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut buf1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf1, b"hy2-inline-ca");

        // With certificate_path file and insecure=false, handshake + echo succeeds.
        let ca_path = std::env::temp_dir().join(format!(
            "singbox_hy2_loopback_ca_{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, &cert_pem).unwrap();
        let path_client = build_outbound(&serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-path-ca",
            "server": "127.0.0.1",
            "server_port": port,
            "password": "secret",
            "tls": {
                "enabled": true,
                "insecure": false,
                "server_name": "localhost",
                "certificate_path": ca_path.to_str().unwrap()
            }
        }))
        .unwrap()
        .unwrap();
        let _ = std::fs::remove_file(&ca_path);
        let mut s2 = tokio::time::timeout(
            Duration::from_secs(10),
            path_client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s2.write_all(b"hy2-path-ca").await.unwrap();
        let mut buf2 = [0u8; 11];
        tokio::time::timeout(Duration::from_secs(5), s2.read_exact(&mut buf2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf2, b"hy2-path-ca");
    }

    #[tokio::test]
    async fn tuic_custom_ca_loopback_verification() {
        let (tcp_echo, _udp_echo) = echo_servers().await;
        let port = free_udp_port();
        let uuid = "123e4567-e89b-12d3-a456-426614174000";
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();

        tokio::spawn(serve_inbound(
            serde_json::json!({
                "type": "tuic",
                "tag": "tuic-ca-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "users": [{"uuid": uuid, "password": "secret"}],
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        let untrusted = build_outbound(&serde_json::json!({
            "type": "tuic",
            "tag": "tuic-untrusted",
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "password": "secret",
            "tls": {"enabled": true, "insecure": false, "server_name": "localhost"}
        }))
        .unwrap()
        .unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                untrusted.dial_tcp(&Addr::Socket(tcp_echo)),
            )
            .await
            .unwrap()
            .is_err(),
            "tuic without custom CA must fail cert verification"
        );

        let trusted = build_outbound(&serde_json::json!({
            "type": "tuic",
            "tag": "tuic-inline-ca",
            "server": "127.0.0.1",
            "server_port": port,
            "uuid": uuid,
            "password": "secret",
            "tls": {
                "enabled": true,
                "insecure": false,
                "server_name": "localhost",
                "certificate": cert_pem
            }
        }))
        .unwrap()
        .unwrap();
        let mut s = tokio::time::timeout(
            Duration::from_secs(10),
            trusted.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s.write_all(b"tuic-ca-ok").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"tuic-ca-ok");
    }

    #[test]
    fn hy2_masquerade_parse_valid_and_invalid() {
        // Absent / null / "" / {} are unconfigured defaults.
        for empty in [
            serde_json::json!({}),
            serde_json::json!({"masquerade": null}),
            serde_json::json!({"masquerade": ""}),
            serde_json::json!({"masquerade": {}}),
        ] {
            assert_eq!(parse_hy2_masquerade(&empty).unwrap(), None, "case {empty}");
            assert!(validate_hy2_fields(&empty, true).is_ok());
        }

        // Outbound rejects any non-null masquerade (even "" / {}).
        for out_bad in [
            serde_json::json!({"masquerade": ""}),
            serde_json::json!({"masquerade": {}}),
            serde_json::json!({"masquerade": "https://example.com"}),
            serde_json::json!({"masquerade": 1}),
        ] {
            assert!(
                validate_hy2_fields(&out_bad, false).is_err(),
                "outbound must reject {out_bad}"
            );
        }

        // String URL forms.
        assert_eq!(
            parse_hy2_masquerade(&serde_json::json!({"masquerade": "file:///var/www"})).unwrap(),
            Some(Hy2Masquerade::File {
                directory: std::path::PathBuf::from("/var/www")
            })
        );
        assert_eq!(
            parse_hy2_masquerade(
                &serde_json::json!({"masquerade": "file://localhost/var/www%20site"})
            )
            .unwrap(),
            Some(Hy2Masquerade::File {
                directory: std::path::PathBuf::from("/var/www site")
            })
        );
        let proxy_v6 = parse_hy2_masquerade(
            &serde_json::json!({"masquerade": "https://[::1]:8443/sub?a=1#frag"}),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            proxy_v6,
            Hy2Masquerade::Proxy {
                target: Hy2ProxyTarget {
                    https: true,
                    host: "::1".into(),
                    port: 8443,
                    authority: "[::1]:8443".into(),
                    base_path: "/sub".into(),
                    base_query: Some("a=1".into()),
                },
                rewrite_host: false,
            }
        );
        let proxy_default_port =
            parse_hy2_masquerade(&serde_json::json!({"masquerade": "http://example.com:80"}))
                .unwrap()
                .unwrap();
        assert_eq!(
            proxy_default_port,
            Hy2Masquerade::Proxy {
                target: Hy2ProxyTarget {
                    https: false,
                    host: "example.com".into(),
                    port: 80,
                    authority: "example.com".into(),
                    base_path: String::new(),
                    base_query: None,
                },
                rewrite_host: false,
            }
        );

        // Object forms.
        let obj_str = parse_hy2_masquerade(&serde_json::json!({
            "masquerade": {
                "type": "string",
                "status_code": 418,
                "headers": {
                    "Content-Type": "text/html",
                    "X-Multi": ["one", "two"]
                },
                "content": "teapot"
            }
        }))
        .unwrap()
        .unwrap();
        match obj_str {
            Hy2Masquerade::String {
                status_code,
                headers,
                content,
            } => {
                assert_eq!(status_code, 418);
                assert_eq!(content, "teapot");
                assert!(headers.contains(&("content-type".into(), "text/html".into())));
                assert!(headers.contains(&("x-multi".into(), "one".into())));
                assert!(headers.contains(&("x-multi".into(), "two".into())));
            }
            other => panic!("expected String, got {other:?}"),
        }
        // Empty content allowed; default status_code = 200.
        assert_eq!(
            parse_hy2_masquerade(&serde_json::json!({
                "masquerade": {"type": "string", "content": ""}
            }))
            .unwrap(),
            Some(Hy2Masquerade::String {
                status_code: 200,
                headers: Vec::new(),
                content: String::new(),
            })
        );
        // Object proxy with rewrite_host.
        assert!(matches!(
            parse_hy2_masquerade(&serde_json::json!({
                "masquerade": {
                    "type": "proxy",
                    "url": "https://example.com",
                    "rewrite_host": true
                }
            }))
            .unwrap(),
            Some(Hy2Masquerade::Proxy {
                rewrite_host: true,
                ..
            })
        ));

        // Invalid forms must loud-fail.
        for bad in [
            serde_json::json!(123),
            serde_json::json!(true),
            serde_json::json!([]),
            serde_json::json!("ftp://example.com"),
            serde_json::json!("ws://example.com"),
            serde_json::json!("example.com"),
            serde_json::json!("file://"),
            serde_json::json!("file://localhost"),
            serde_json::json!("file://remote.host/var/www"),
            serde_json::json!("file:///var/www?a=1"),
            serde_json::json!("file:///var/www#frag"),
            serde_json::json!("file:///bad%ZZ"),
            serde_json::json!("http://"),
            serde_json::json!("http:///path"),
            serde_json::json!("http://:80/"),
            serde_json::json!("http://example.com:0/"),
            serde_json::json!("http://[not-v6]/"),
            serde_json::json!("http://[127.0.0.1]/"),
            serde_json::json!("http://::1:8080/"),
            serde_json::json!("http://user:pass@example.com/"),
            serde_json::json!("http://example.com/bad path"),
            serde_json::json!({"directory": "/var/www"}),
            serde_json::json!({"type": ""}),
            serde_json::json!({"type": 1}),
            serde_json::json!({"type": "unknown"}),
            serde_json::json!({"type": "file"}),
            serde_json::json!({"type": "file", "directory": ""}),
            serde_json::json!({"type": "file", "directory": 123}),
            serde_json::json!({"type": "file", "directory": "/var/www", "extra": 1}),
            serde_json::json!({"type": "file", "directory": "/var/www", "extra": null}),
            serde_json::json!({"type": "proxy"}),
            serde_json::json!({"type": "proxy", "url": ""}),
            serde_json::json!({"type": "proxy", "url": "file:///var/www"}),
            serde_json::json!({"type": "proxy", "url": "https://example.com", "rewrite_host": "true"}),
            serde_json::json!({"type": "proxy", "url": "https://example.com", "extra": false}),
            serde_json::json!({"type": "string"}),
            serde_json::json!({"type": "string", "content": null}),
            serde_json::json!({"type": "string", "content": 123}),
            serde_json::json!({"type": "string", "status_code": 0, "content": "x"}),
            serde_json::json!({"type": "string", "status_code": 99, "content": "x"}),
            serde_json::json!({"type": "string", "status_code": 600, "content": "x"}),
            serde_json::json!({"type": "string", "status_code": "200", "content": "x"}),
            serde_json::json!({"type": "string", "headers": "bad", "content": "x"}),
            serde_json::json!({"type": "string", "headers": {":status": "200"}, "content": "x"}),
            serde_json::json!({"type": "string", "headers": {"Bad Name": "v"}, "content": "x"}),
            serde_json::json!({"type": "string", "headers": {"X-Bad": "a\r\nb"}, "content": "x"}),
            serde_json::json!({"type": "string", "headers": {"X-Bad": 123}, "content": "x"}),
            serde_json::json!({"type": "string", "headers": {"X-Bad": ["ok", 1]}, "content": "x"}),
            serde_json::json!({"type": "string", "content": "x", "extra": null}),
        ] {
            let v = serde_json::json!({"masquerade": bad});
            assert!(
                parse_hy2_masquerade(&v).is_err(),
                "invalid masquerade must be rejected: {v}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hy2_masquerade_serve_inbound_missing_file_dir_fails_loud() {
        let missing = std::env::temp_dir().join(format!(
            "hy2-masq-missing-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let cfg = serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-missing-dir",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "password": "secret",
            "masquerade": {"type": "file", "directory": missing.to_string_lossy()}
        });
        // Config validation passes (shape only); serve_inbound fails loud before binding.
        assert!(validate_inbound(&cfg).is_ok());
        let err = serve_inbound(cfg, test_router())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("masquerade file directory"),
            "unexpected error: {err}"
        );

        // Regular file (not a directory) also fails loud in serve_inbound.
        let tmp_file = std::env::temp_dir().join(format!(
            "hy2-masq-notdir-{}-{}.txt",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&tmp_file, b"hi").unwrap();
        let cfg_file = serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-notdir",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "password": "secret",
            "masquerade": format!("file://{}", tmp_file.to_string_lossy())
        });
        let err2 = serve_inbound(cfg_file, test_router())
            .await
            .unwrap_err()
            .to_string();
        let _ = std::fs::remove_file(&tmp_file);
        assert!(
            err2.contains("is not a directory"),
            "unexpected error: {err2}"
        );
    }

    async fn decode_h3_response(wire: &[u8]) -> MasqueradeResponse {
        let mut cur = io::Cursor::new(wire);
        let raw_headers = h3_read_headers(&mut cur).await.expect("decode H3 HEADERS");
        let status: u16 = header_get(&raw_headers, ":status")
            .expect("missing :status header")
            .parse()
            .expect("valid :status");
        let headers: Vec<(String, String)> = raw_headers
            .into_iter()
            .filter(|(k, _)| k != ":status")
            .collect();
        let mut body = Vec::new();
        while let Some(ty) = read_varint_opt(&mut cur).await.expect("frame type") {
            let len = read_varint(&mut cur).await.expect("frame len") as usize;
            let mut chunk = vec![0u8; len];
            cur.read_exact(&mut chunk).await.expect("frame payload");
            assert_ne!(ty, 0x01, "unexpected second HEADERS frame in H3 response");
            if ty == 0x00 {
                body.extend_from_slice(&chunk);
            }
        }
        MasqueradeResponse {
            status,
            headers,
            body,
        }
    }

    async fn masquerade_respond(
        cfg: &Hy2MasqueradeRuntime,
        method: &str,
        path: &str,
        authority: &str,
        req_headers: &[(String, String)],
        req_body: &[u8],
    ) -> MasqueradeResponse {
        let mut wire_body = Vec::new();
        if !req_body.is_empty() {
            wire_body.extend_from_slice(&h3_frame(0x00, req_body));
        }
        let mut cur = io::Cursor::new(wire_body);
        let mut reader = H3ReqBodyReader::new(&mut cur, MASQ_STREAM_IDLE_TIMEOUT);
        let mut out = Vec::new();
        masquerade_write_response(
            cfg,
            method,
            path,
            authority,
            req_headers,
            &mut reader,
            &mut out,
        )
        .await
        .expect("masquerade_write_response succeeded");
        decode_h3_response(&out).await
    }

    #[tokio::test]
    async fn hy2_masquerade_string_handler() {
        let cfg = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::String {
            status_code: 403,
            headers: vec![
                ("content-type".into(), "text/html; charset=utf-8".into()),
                ("x-server".into(), "nginx".into()),
            ],
            content: "<h1>Forbidden</h1>".into(),
        })
        .unwrap();
        let resp = masquerade_respond(&cfg, "GET", "/anything?k=1", "example.com", &[], &[]).await;
        assert_eq!(resp.status, 403);
        assert_eq!(resp.body, b"<h1>Forbidden</h1>");
        assert_eq!(
            header_get(&resp.headers, "content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(header_get(&resp.headers, "x-server"), Some("nginx"));
        assert_eq!(header_get(&resp.headers, "content-length"), Some("18"));

        // HEAD keeps content-length but suppresses body.
        let head = masquerade_respond(&cfg, "HEAD", "/", "example.com", &[], &[]).await;
        assert_eq!(head.status, 403);
        assert!(head.body.is_empty());
        assert_eq!(header_get(&head.headers, "content-length"), Some("18"));
    }

    #[cfg(not(unix))]
    #[tokio::test]
    async fn hy2_masquerade_file_rejected_on_non_unix() {
        let dir = std::env::temp_dir().join(format!(
            "hy2-masq-nonunix-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Offline shape validation still accepts valid file masquerade config.
        let cfg_obj = serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-nonunix-file",
            "listen": "127.0.0.1",
            "listen_port": 0,
            "password": "secret",
            "masquerade": {"type": "file", "directory": dir.to_string_lossy()}
        });
        assert!(validate_inbound(&cfg_obj).is_ok());

        // Runtime prepare and serve_inbound reject file masquerade loudly.
        let prep_err = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::File {
            directory: dir.clone(),
        })
        .unwrap_err()
        .to_string();
        assert!(
            prep_err.contains("not supported on non-Unix"),
            "unexpected prepare error: {prep_err}"
        );

        let serve_err = serve_inbound(cfg_obj, test_router())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            serve_err.contains("not supported on non-Unix"),
            "unexpected serve_inbound error: {serve_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hy2_masquerade_file_handler() {
        let root = std::env::temp_dir().join(format!(
            "hy2-masq-file-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let outside = std::env::temp_dir().join(format!(
            "hy2-masq-outside-{}-{}.txt",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("empty_dir")).unwrap();
        std::fs::write(root.join("index.html"), b"<html>root</html>").unwrap();
        std::fs::write(root.join("style.css"), b"body{}").unwrap();
        std::fs::write(root.join("app.js"), b"console.log(1)").unwrap();
        std::fs::write(root.join("data.json"), b"{\"ok\":true}").unwrap();
        std::fs::write(root.join("hello world.txt"), b"spaced").unwrap();
        std::fs::write(root.join("blob.unknown"), b"\x00\x01\x02").unwrap();
        std::fs::write(root.join("sub/index.html"), b"<html>sub</html>").unwrap();
        std::fs::write(&outside, b"top-secret").unwrap();
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&outside, root.join("escape.txt"));

        let cfg = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::File {
            directory: root.clone(),
        })
        .unwrap();

        // Directory -> index.html.
        let r = masquerade_respond(&cfg, "GET", "/", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"<html>root</html>");
        assert_eq!(
            header_get(&r.headers, "content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(header_get(&r.headers, "content-length"), Some("17"));

        // Subdir without trailing slash -> 301 redirect (aligned with Go http.FileServer).
        let r = masquerade_respond(&cfg, "GET", "/sub", "example.com", &[], &[]).await;
        assert_eq!(r.status, 301);
        assert_eq!(header_get(&r.headers, "location"), Some("sub/"));

        // Subdir with trailing slash -> index.html.
        let r = masquerade_respond(&cfg, "GET", "/sub/", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"<html>sub</html>");

        // Directory without index.html -> HTML directory listing (aligned with Go http.FileServer).
        std::fs::create_dir_all(root.join("empty_dir/nested")).unwrap();
        std::fs::write(root.join("empty_dir/a<b&c.txt"), b"x").unwrap();
        std::fs::write(root.join("empty_dir/z.txt"), b"z").unwrap();
        let r = masquerade_respond(&cfg, "GET", "/empty_dir", "example.com", &[], &[]).await;
        assert_eq!(r.status, 301);
        assert_eq!(header_get(&r.headers, "location"), Some("empty_dir/"));
        let r = masquerade_respond(&cfg, "GET", "/empty_dir/", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert_eq!(
            header_get(&r.headers, "content-type"),
            Some("text/html; charset=utf-8")
        );
        let listing = String::from_utf8(r.body.clone()).unwrap();
        assert!(listing.contains("<!doctype html>"));
        assert!(listing.contains("<a href=\"a%3Cb%26c.txt\">a&lt;b&amp;c.txt</a>"));
        assert!(listing.contains("<a href=\"nested/\">nested/</a>"));
        assert!(listing.contains("<a href=\"z.txt\">z.txt</a>"));
        let pos_a = listing.find("a&lt;b&amp;c.txt").unwrap();
        let pos_n = listing.find("nested/").unwrap();
        let pos_z = listing.find("z.txt").unwrap();
        assert!(pos_a < pos_n && pos_n < pos_z, "dir listing must be sorted");
        let r_head = masquerade_respond(&cfg, "HEAD", "/empty_dir/", "example.com", &[], &[]).await;
        assert_eq!(r_head.status, 200);
        assert!(r_head.body.is_empty());
        assert_eq!(
            header_get(&r_head.headers, "content-length"),
            Some(listing.len().to_string().as_str())
        );

        // Content types + query stripping + URL decoding.
        let r = masquerade_respond(&cfg, "GET", "/style.css?v=42", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert_eq!(
            header_get(&r.headers, "content-type"),
            Some("text/css; charset=utf-8")
        );
        assert_eq!(r.body, b"body{}");

        let r = masquerade_respond(&cfg, "GET", "/app.js", "example.com", &[], &[]).await;
        assert_eq!(
            header_get(&r.headers, "content-type"),
            Some("application/javascript; charset=utf-8")
        );
        let r = masquerade_respond(&cfg, "GET", "/data.json", "example.com", &[], &[]).await;
        assert_eq!(
            header_get(&r.headers, "content-type"),
            Some("application/json; charset=utf-8")
        );
        let r =
            masquerade_respond(&cfg, "GET", "/hello%20world.txt", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"spaced");
        assert_eq!(
            header_get(&r.headers, "content-type"),
            Some("text/plain; charset=utf-8")
        );
        let r = masquerade_respond(&cfg, "GET", "/blob.unknown", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert_eq!(
            header_get(&r.headers, "content-type"),
            Some("application/octet-stream")
        );

        // HEAD returns headers only.
        let r = masquerade_respond(&cfg, "HEAD", "/style.css", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert!(r.body.is_empty());
        assert_eq!(header_get(&r.headers, "content-length"), Some("6"));

        // Missing file -> 404.
        let r = masquerade_respond(&cfg, "GET", "/nope.html", "example.com", &[], &[]).await;
        assert_eq!(r.status, 404);

        // Non-GET/HEAD -> 405.
        let r = masquerade_respond(&cfg, "POST", "/index.html", "example.com", &[], &[]).await;
        assert_eq!(r.status, 405);
        assert_eq!(header_get(&r.headers, "allow"), Some("GET, HEAD"));

        // Path traversal attempts -> 403.
        for bad_path in [
            "/../etc/passwd",
            "/%2e%2e/etc/passwd",
            "/sub/../../etc/passwd",
            "/sub/%2e%2e/%2e%2e/secret",
        ] {
            let r = masquerade_respond(&cfg, "GET", bad_path, "example.com", &[], &[]).await;
            assert!(
                r.status == 403 || r.status == 404,
                "traversal {bad_path} got {}",
                r.status
            );
            assert_ne!(r.status, 200);
        }

        // Symlink escaping root -> 403.
        #[cfg(unix)]
        {
            let r = masquerade_respond(&cfg, "GET", "/escape.txt", "example.com", &[], &[]).await;
            assert_eq!(r.status, 403);
        }

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&outside);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hy2_masquerade_file_streams_over_64mib_and_range_304() {
        use std::io::{Seek, Write};
        use tokio::io::AsyncWriteExt;

        let root = std::env::temp_dir().join(format!(
            "hy2-masq-big-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let big_size: u64 = 70 * 1024 * 1024; // 70 MiB (> old 64 MiB cap)
        let big_path = root.join("large.bin");
        {
            let mut f = std::fs::File::create(&big_path).unwrap();
            f.set_len(big_size).unwrap();
            f.seek(io::SeekFrom::Start(0)).unwrap();
            f.write_all(b"HEAD-MARKER-0123").unwrap();
            f.seek(io::SeekFrom::Start(35 * 1024 * 1024)).unwrap();
            f.write_all(b"MID-MARKER-45678").unwrap();
            f.seek(io::SeekFrom::Start(big_size - 16)).unwrap();
            f.write_all(b"TAIL-MARKER-9ABC").unwrap();
            f.flush().unwrap();
        }
        let cfg = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::File {
            directory: root.clone(),
        })
        .unwrap();
        let Hy2MasqueradeRuntime::File(pinned) = &cfg else {
            unreachable!();
        };

        // 1) Stream full 70 MiB through a bounded duplex channel (constant memory, no 70 MiB Vec).
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let pinned_cl = pinned.clone();
        let producer = tokio::spawn(async move {
            let res = masquerade_file_stream(&pinned_cl, "GET", "/large.bin", &[], &mut tx).await;
            let _ = tx.shutdown().await;
            res
        });

        // Parse H3 HEADERS frame + stream all DATA frames verifying total length & markers.
        let hty = read_varint(&mut rx).await.unwrap();
        assert_eq!(hty, 0x01);
        let hlen = read_varint(&mut rx).await.unwrap() as usize;
        let mut hbuf = vec![0u8; hlen];
        rx.read_exact(&mut hbuf).await.unwrap();
        let headers = qpack_decode(&hbuf).unwrap();
        assert_eq!(header_get(&headers, ":status"), Some("200"));
        assert_eq!(
            header_get(&headers, "content-length"),
            Some(big_size.to_string().as_str())
        );
        assert_eq!(header_get(&headers, "accept-ranges"), Some("bytes"));
        let last_mod = header_get(&headers, "last-modified")
            .expect("last-modified header present")
            .to_string();

        let mut total_body: u64 = 0;
        let mut head_capture = Vec::new();
        let mut tail_capture = Vec::new();
        let mut scratch = vec![0u8; 32 * 1024];
        while let Some(ty) = read_varint_opt(&mut rx).await.unwrap() {
            let len = read_varint(&mut rx).await.unwrap();
            let mut rem = len;
            while rem > 0 {
                let want = (rem as usize).min(scratch.len());
                rx.read_exact(&mut scratch[..want]).await.unwrap();
                if ty == 0x00 {
                    if head_capture.len() < 16 {
                        let need = 16 - head_capture.len();
                        head_capture.extend_from_slice(&scratch[..want.min(need)]);
                    }
                    let chunk_end = total_body + want as u64;
                    if chunk_end > big_size - 16 {
                        let start_off = if total_body < big_size - 16 {
                            (big_size - 16 - total_body) as usize
                        } else {
                            0
                        };
                        tail_capture.extend_from_slice(&scratch[start_off..want]);
                    }
                    total_body += want as u64;
                }
                rem -= want as u64;
            }
        }
        assert!(producer.await.unwrap().is_ok());
        assert_eq!(total_body, big_size);
        assert_eq!(head_capture.as_slice(), b"HEAD-MARKER-0123");
        assert_eq!(tail_capture.as_slice(), b"TAIL-MARKER-9ABC");

        // 2) Range: bytes=0-15 -> 206 Partial Content.
        let r206 = masquerade_respond(
            &cfg,
            "GET",
            "/large.bin",
            "example.com",
            &[("range".into(), "bytes=0-15".into())],
            &[],
        )
        .await;
        assert_eq!(r206.status, 206);
        assert_eq!(r206.body, b"HEAD-MARKER-0123");
        assert_eq!(
            header_get(&r206.headers, "content-range"),
            Some(format!("bytes 0-15/{big_size}").as_str())
        );
        assert_eq!(header_get(&r206.headers, "content-length"), Some("16"));

        // 3) Suffix range: bytes=-16 -> 206 with tail marker.
        let rsuf = masquerade_respond(
            &cfg,
            "GET",
            "/large.bin",
            "example.com",
            &[("range".into(), "bytes=-16".into())],
            &[],
        )
        .await;
        assert_eq!(rsuf.status, 206);
        assert_eq!(rsuf.body, b"TAIL-MARKER-9ABC");
        assert_eq!(
            header_get(&rsuf.headers, "content-range"),
            Some(format!("bytes {}-{}/{big_size}", big_size - 16, big_size - 1).as_str())
        );

        // 4) Unsatisfiable ranges -> 416 (both start >= size and inverted start > end).
        let r416 = masquerade_respond(
            &cfg,
            "GET",
            "/large.bin",
            "example.com",
            &[("range".into(), format!("bytes={big_size}-"))],
            &[],
        )
        .await;
        assert_eq!(r416.status, 416);
        assert_eq!(
            header_get(&r416.headers, "content-range"),
            Some(format!("bytes */{big_size}").as_str())
        );
        let r416_inv = masquerade_respond(
            &cfg,
            "GET",
            "/large.bin",
            "example.com",
            &[("range".into(), "bytes=200-100".into())],
            &[],
        )
        .await;
        assert_eq!(r416_inv.status, 416);
        assert_eq!(
            header_get(&r416_inv.headers, "content-range"),
            Some(format!("bytes */{big_size}").as_str())
        );

        // 4b) Non-ASCII Range header crossing byte offset 6 must NEVER panic.
        assert_eq!(parse_single_byte_range("中文bytes=0-1", 100), SingleByteRange::Ignore);
        assert_eq!(parse_single_byte_range("byteé=0-1", 100), SingleByteRange::Ignore);
        assert_eq!(parse_single_byte_range("😀=0-1", 100), SingleByteRange::Ignore);
        assert_eq!(parse_single_byte_range("bytes=20-10", 100), SingleByteRange::Unsatisfiable);

        // 4c) HTTP-date overflow bounds & RFC 9110 §5.6.7 50-year rule for RFC 850.
        assert_eq!(parse_http_date("Sun, 06 Nov 9999999999999999 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov -9999999999 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 10000 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sunday, 06-Nov-999 08:49:37 GMT"), None);
        // At now_year=2026: 76 -> 2076 (<= +50y), 77 -> 1977 (> +50y), 94 -> 1994.
        let t_2076 = parse_http_date_with_now_year("Sunday, 06-Nov-76 08:49:37 GMT", 2026).unwrap();
        assert_eq!(format_http_date(t_2076).as_deref(), Some("Fri, 06 Nov 2076 08:49:37 GMT"));
        let t_1977 = parse_http_date_with_now_year("Sunday, 06-Nov-77 08:49:37 GMT", 2026).unwrap();
        assert_eq!(format_http_date(t_1977).as_deref(), Some("Sun, 06 Nov 1977 08:49:37 GMT"));
        let t_1994 = parse_http_date_with_now_year("Sunday, 06-Nov-94 08:49:37 GMT", 2026).unwrap();
        assert_eq!(format_http_date(t_1994).as_deref(), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
        // Century wraparound: at now_year=2095, 05 -> 2105.
        let t_2105 = parse_http_date_with_now_year("Sunday, 06-Nov-05 08:49:37 GMT", 2095).unwrap();
        assert_eq!(format_http_date(t_2105).as_deref(), Some("Fri, 06 Nov 2105 08:49:37 GMT"));

        // 5) If-Modified-Since matching Last-Modified -> 304; older date -> 200.
        let r304 = masquerade_respond(
            &cfg,
            "GET",
            "/large.bin",
            "example.com",
            &[("if-modified-since".into(), last_mod.clone())],
            &[],
        )
        .await;
        assert_eq!(r304.status, 304);
        assert!(r304.body.is_empty());
        assert_eq!(
            header_get(&r304.headers, "last-modified"),
            Some(last_mod.as_str())
        );

        // Verify HTTP-date roundtrip & older date does NOT trigger 304 (use HEAD to avoid reading 70 MiB into Vec).
        let parsed_lm = parse_http_date(&last_mod).expect("parse IMF-fixdate");
        assert_eq!(format_http_date(parsed_lm).as_deref(), Some(last_mod.as_str()));
        let old_date = format_http_date(parsed_lm - 3600).unwrap();
        let r200_old = masquerade_respond(
            &cfg,
            "HEAD",
            "/large.bin",
            "example.com",
            &[("if-modified-since".into(), old_date)],
            &[],
        )
        .await;
        assert_eq!(r200_old.status, 200);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hy2_masquerade_idle_timeout_allows_slow_progress_and_kills_stall() {
        use tokio::io::AsyncWriteExt;

        // 1) Slow steady progress (4 chunks spaced 50ms apart = 200ms total > 120ms idle timeout) SUCCEEDS.
        let (mut src_w, mut src_r) = tokio::io::duplex(4096);
        let feeder = tokio::spawn(async move {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                src_w.write_all(b"abcd").await.unwrap();
            }
            let _ = src_w.shutdown().await;
        });
        let mut out = Vec::new();
        let ok = stream_reader_to_h3_with_idle_timeout(
            &mut src_r,
            16,
            &mut out,
            Duration::from_millis(120),
        )
        .await;
        feeder.await.unwrap();
        assert!(ok.is_ok(), "steady slow progress within per-chunk idle timeout must succeed");

        // 2) Stall longer than idle timeout (250ms > 100ms) MUST fail mid-stream.
        let (mut src_w2, mut src_r2) = tokio::io::duplex(4096);
        let staller = tokio::spawn(async move {
            let _ = src_w2.write_all(b"abcd").await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = src_w2.write_all(b"efgh").await;
        });
        let mut out2 = Vec::new();
        let err = stream_reader_to_h3_with_idle_timeout(
            &mut src_r2,
            8,
            &mut out2,
            Duration::from_millis(100),
        )
        .await;
        staller.abort();
        assert!(
            err.is_err(),
            "completely stalled stream must fail after per-chunk idle timeout"
        );
    }

    #[tokio::test]
    async fn hy2_masquerade_proxy_handler_loopback() {
        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("skipping proxy loopback test (TCP bind failed: {e})");
                return;
            }
        };
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end;
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            head_end = i;
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut lines = head.split("\r\n");
                    let req_line = lines.next().unwrap_or("").to_string();
                    let mut cl = 0usize;
                    let mut seen_host = String::new();
                    let mut seen_custom = String::new();
                    let mut seen_proxy_hdr = false;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vt = v.trim();
                            if kl == "content-length" {
                                cl = vt.parse().unwrap_or(0);
                            } else if kl == "host" {
                                seen_host = vt.to_string();
                            } else if kl == "x-client" {
                                seen_custom = vt.to_string();
                            } else if kl == "proxy-authorization" || kl == "keep-alive" {
                                seen_proxy_hdr = true;
                            }
                        }
                    }
                    let mut body = buf[head_end + 4..].to_vec();
                    while body.len() < cl {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(cl);

                    if req_line.contains("/chunked") {
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Transfer-Encoding: chunked\r\n",
                            "Connection: keep-alive\r\n",
                            "X-Upstream: yes\r\n",
                            "\r\n",
                            "5;ext=1\r\nhello\r\n",
                            "6\r\n world\r\n",
                            "0\r\nX-Trailer: drop\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req_line.contains("/eof") {
                        let resp = "HTTP/1.1 200 OK\r\nX-Mode: eof\r\n\r\neof-body";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    } else if req_line.starts_with("HEAD ") {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 99\r\nX-Head: 1\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let payload = format!(
                            "req={req_line}|host={seen_host}|x={seen_custom}|hop={seen_proxy_hdr}|body={}",
                            String::from_utf8_lossy(&body)
                        );
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nKeep-Alive: timeout=5\r\nX-Echo: ok\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let target = parse_http_proxy_url(&format!("http://{addr}/base?a=1")).unwrap();
        // rewrite_host = false preserves incoming :authority, drops hop-by-hop headers.
        let cfg_preserve = Hy2MasqueradeRuntime::Proxy {
            target: target.clone(),
            rewrite_host: false,
        };
        let req_headers = vec![
            (":method".into(), "POST".into()),
            (":scheme".into(), "https".into()),
            ("x-client".into(), "hi".into()),
            ("proxy-authorization".into(), "Basic abc".into()),
            ("keep-alive".into(), "timeout=5".into()),
        ];
        let resp = masquerade_respond(
            &cfg_preserve,
            "POST",
            "/echo?b=2",
            "original.example.com",
            &req_headers,
            b"payload-123",
        )
        .await;
        assert_eq!(resp.status, 201);
        assert_eq!(
            String::from_utf8_lossy(&resp.body),
            "req=POST /base/echo?a=1&b=2 HTTP/1.1|host=original.example.com|x=hi|hop=false|body=payload-123"
        );
        assert_eq!(header_get(&resp.headers, "x-echo"), Some("ok"));
        assert!(header_get(&resp.headers, "keep-alive").is_none());

        // rewrite_host = true rewrites Host to target authority.
        let cfg_rewrite = Hy2MasqueradeRuntime::Proxy {
            target: target.clone(),
            rewrite_host: true,
        };
        let resp = masquerade_respond(
            &cfg_rewrite,
            "GET",
            "/check",
            "original.example.com",
            &[],
            &[],
        )
        .await;
        assert_eq!(resp.status, 201);
        assert!(
            String::from_utf8_lossy(&resp.body).contains(&format!("|host={addr}|")),
            "expected rewritten host {addr}, got {}",
            String::from_utf8_lossy(&resp.body)
        );

        // Chunked response streamed: decoded body, transfer-encoding & connection stripped,
        // and no buffered content-length fabricated ahead of streaming.
        let resp = masquerade_respond(
            &cfg_rewrite,
            "GET",
            "/chunked",
            "original.example.com",
            &[],
            &[],
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
        assert!(header_get(&resp.headers, "content-length").is_none());
        assert!(header_get(&resp.headers, "transfer-encoding").is_none());
        assert!(header_get(&resp.headers, "connection").is_none());
        assert_eq!(header_get(&resp.headers, "x-upstream"), Some("yes"));

        // Connection-close / EOF body streamed without buffering.
        let resp = masquerade_respond(
            &cfg_rewrite,
            "GET",
            "/eof",
            "original.example.com",
            &[],
            &[],
        )
        .await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"eof-body");
        assert!(header_get(&resp.headers, "content-length").is_none());

        // HEAD preserves Content-Length with empty body.
        let resp = masquerade_respond(
            &cfg_rewrite,
            "HEAD",
            "/head",
            "original.example.com",
            &[],
            &[],
        )
        .await;
        assert_eq!(resp.status, 200);
        assert!(resp.body.is_empty());
        assert_eq!(header_get(&resp.headers, "content-length"), Some("99"));

        server.abort();

        // Unreachable upstream -> 502 Bad Gateway.
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_cfg = Hy2MasqueradeRuntime::Proxy {
            target: parse_http_proxy_url(&format!("http://{dead_addr}")).unwrap(),
            rewrite_host: true,
        };
        let resp = masquerade_respond(&dead_cfg, "GET", "/", "example.com", &[], &[]).await;
        assert_eq!(resp.status, 502);
    }

    #[tokio::test]
    async fn hy2_masquerade_h3_request_frames_and_bounds() {
        // Stream DATA + skip GREASE/unknown frame via H3ReqBodyReader.
        let mut wire = Vec::new();
        wire.extend_from_slice(&h3_frame(0x00, b"hello "));
        wire.extend_from_slice(&h3_frame(0x21, b"ignored-grease"));
        wire.extend_from_slice(&h3_frame(0x00, b"world"));
        let mut cur = io::Cursor::new(wire.clone());
        let mut r = H3ReqBodyReader::new(&mut cur, MASQ_STREAM_IDLE_TIMEOUT);
        let mut collected = Vec::new();
        let mut buf = [0u8; 4];
        loop {
            let n = r.next_chunk(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&buf[..n]);
        }
        assert_eq!(collected, b"hello world");

        // Discard mode drains without buffering.
        let mut cur2 = io::Cursor::new(wire);
        let mut r2 = H3ReqBodyReader::new(&mut cur2, MASQ_STREAM_IDLE_TIMEOUT);
        r2.discard_all().await.unwrap();

        // Streaming > 2 MiB DATA frame succeeds without artificial 2 MiB cap.
        let big_len = 3 * 1024 * 1024u64;
        let mut hdr = Vec::new();
        put_varint(&mut hdr, 0x00);
        put_varint(&mut hdr, big_len);
        let mut big_wire = Vec::with_capacity(hdr.len() + big_len as usize);
        big_wire.extend_from_slice(&hdr);
        big_wire.resize(hdr.len() + big_len as usize, b'x');
        let mut cur3 = io::Cursor::new(big_wire);
        let mut r3 = H3ReqBodyReader::new(&mut cur3, MASQ_STREAM_IDLE_TIMEOUT);
        let mut total = 0u64;
        let mut scratch = [0u8; 16 * 1024];
        loop {
            let n = r3.next_chunk(&mut scratch).await.unwrap();
            if n == 0 {
                break;
            }
            total += n as u64;
        }
        assert_eq!(total, big_len);

        // Oversized unknown frame -> Malformed.
        let mut bad_frame = Vec::new();
        put_varint(&mut bad_frame, 0x21);
        put_varint(&mut bad_frame, MASQ_MAX_UNKNOWN_FRAME + 1);
        let mut cur4 = io::Cursor::new(bad_frame);
        let mut r4 = H3ReqBodyReader::new(&mut cur4, MASQ_STREAM_IDLE_TIMEOUT);
        assert!(matches!(
            r4.next_chunk(&mut scratch).await,
            Err(H3ReqBodyErr::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn hy2_masquerade_proxy_h1_streams_over_2mib_req_and_64mib_resp() {
        use tokio::io::AsyncWriteExt;

        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("skipping proxy H1 large-stream test (TCP bind failed: {e})");
                return;
            }
        };
        let addr = listener.local_addr().unwrap();
        let req_total: u64 = 4 * 1024 * 1024; // 4 MiB (> old 2 MiB cap)
        let resp_total: u64 = 70 * 1024 * 1024; // 70 MiB (> old 64 MiB cap)

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 16 * 1024];
            let head_end;
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    head_end = i;
                    break;
                }
            }
            let head_str = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let lower = head_str.to_ascii_lowercase();
            assert!(
                lower.contains("transfer-encoding: chunked"),
                "expected chunked streaming upload, got headers:\n{head_str}"
            );
            assert!(
                !lower.contains("content-length:"),
                "must never emit both Content-Length and Transfer-Encoding:\n{head_str}"
            );

            // Decode chunked request body streamingly.
            let mut rest = buf[head_end + 4..].to_vec();
            let mut pos = 0usize;
            let mut received: u64 = 0;
            let mut xor_acc: u8 = 0;
            loop {
                while !rest[pos..].windows(2).any(|w| w == b"\r\n") {
                    let n = sock.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    rest.extend_from_slice(&tmp[..n]);
                }
                let crlf = rest[pos..].windows(2).position(|w| w == b"\r\n").unwrap();
                let sz_str = std::str::from_utf8(&rest[pos..pos + crlf]).unwrap().trim();
                let chunk_sz = usize::from_str_radix(sz_str, 16).unwrap();
                pos += crlf + 2;
                if chunk_sz == 0 {
                    break;
                }
                while rest.len() - pos < chunk_sz + 2 {
                    let n = sock.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    rest.extend_from_slice(&tmp[..n]);
                }
                for &b in &rest[pos..pos + chunk_sz] {
                    xor_acc ^= b;
                }
                received += chunk_sz as u64;
                pos += chunk_sz + 2;
                if pos > 32 * 1024 {
                    rest.drain(..pos);
                    pos = 0;
                }
            }

            // Stream 70 MiB response back with Content-Length.
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {resp_total}\r\nX-Recv-Bytes: {received}\r\nX-Recv-Xor: {xor_acc}\r\n\r\n"
            );
            sock.write_all(resp_head.as_bytes()).await.unwrap();
            let chunk = vec![0x5au8; 64 * 1024];
            let mut rem = resp_total;
            while rem > 0 {
                let want = (rem as usize).min(chunk.len());
                sock.write_all(&chunk[..want]).await.unwrap();
                rem -= want as u64;
            }
            let _ = sock.shutdown().await;
        });

        // Feed 4 MiB H3 DATA frames over bounded duplex (constant memory) and read 70 MiB H3 response.
        let (mut req_tx, mut req_rx) = tokio::io::duplex(64 * 1024);
        let (mut resp_tx, mut resp_rx) = tokio::io::duplex(64 * 1024);

        let req_feeder = tokio::spawn(async move {
            let mut hdr = Vec::new();
            put_varint(&mut hdr, 0x00);
            put_varint(&mut hdr, req_total);
            req_tx.write_all(&hdr).await.unwrap();
            let block = vec![0xa5u8; 32 * 1024];
            let mut rem = req_total;
            while rem > 0 {
                let want = (rem as usize).min(block.len());
                req_tx.write_all(&block[..want]).await.unwrap();
                rem -= want as u64;
            }
            let _ = req_tx.shutdown().await;
        });

        let cfg = Hy2MasqueradeRuntime::Proxy {
            target: parse_http_proxy_url(&format!("http://{addr}")).unwrap(),
            rewrite_host: true,
        };
        let proxy_task = tokio::spawn(async move {
            let mut body_reader = H3ReqBodyReader::new(&mut req_rx, MASQ_STREAM_IDLE_TIMEOUT);
            let res = masquerade_write_response(
                &cfg,
                "POST",
                "/upload",
                "example.com",
                &[],
                &mut body_reader,
                &mut resp_tx,
            )
            .await;
            let _ = resp_tx.shutdown().await;
            res
        });

        let hty = read_varint(&mut resp_rx).await.unwrap();
        assert_eq!(hty, 0x01);
        let hlen = read_varint(&mut resp_rx).await.unwrap() as usize;
        let mut hbuf = vec![0u8; hlen];
        resp_rx.read_exact(&mut hbuf).await.unwrap();
        let headers = qpack_decode(&hbuf).unwrap();
        assert_eq!(header_get(&headers, ":status"), Some("200"));
        assert_eq!(
            header_get(&headers, "x-recv-bytes"),
            Some(req_total.to_string().as_str())
        );
        assert_eq!(header_get(&headers, "x-recv-xor"), Some("0")); // even count of 0xa5 -> xor 0

        let mut got_resp: u64 = 0;
        let mut scratch = vec![0u8; 32 * 1024];
        while let Some(ty) = read_varint_opt(&mut resp_rx).await.unwrap() {
            let len = read_varint(&mut resp_rx).await.unwrap();
            let mut rem = len;
            while rem > 0 {
                let want = (rem as usize).min(scratch.len());
                resp_rx.read_exact(&mut scratch[..want]).await.unwrap();
                if ty == 0x00 {
                    assert!(scratch[..want].iter().all(|&b| b == 0x5a));
                    got_resp += want as u64;
                }
                rem -= want as u64;
            }
        }
        req_feeder.await.unwrap();
        assert!(proxy_task.await.unwrap().is_ok());
        server.await.unwrap();
        assert_eq!(got_resp, resp_total);
    }

    #[tokio::test]
    async fn hy2_masquerade_proxy_https_alpn_h2_and_h1_fallback() {
        use tokio::io::AsyncWriteExt;

        // Verify production HTTPS client config advertises ALPN ["h2", "http/1.1"].
        let prod_tls = crate::hy2_masq_h2::masquerade_https_client_config().unwrap();
        assert_eq!(
            prod_tls.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        // Self-signed test cert for localhost + 127.0.0.1.
        let rc = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let cert_der = rc.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rc.key_pair.serialize_der().into(),
        );

        let mut test_roots = rustls::RootCertStore::empty();
        test_roots.add(cert_der.clone()).unwrap();
        let mut test_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            crate::tls_util::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(test_roots)
        .with_no_client_auth();
        test_client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let test_client_cfg = Arc::new(test_client_cfg);

        // ---- Part 1: Pure H2 TLS upstream (verifies ALPN h2, pooling/reuse, >2MiB POST, >64MiB resp) ----
        let mut h2_srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            crate::tls_util::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
        .unwrap();
        h2_srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let h2_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(h2_srv_cfg));
        let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let h2_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h2_accepts_srv = h2_accepts.clone();

        let h2_server = tokio::spawn(async move {
            while let Ok((tcp, _)) = h2_listener.accept().await {
                h2_accepts_srv.fetch_add(1, Ordering::SeqCst);
                let acceptor = h2_acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let path = req.uri().path().to_string();
                            let auth = req
                                .uri()
                                .authority()
                                .map(|a| a.as_str().to_string())
                                .unwrap_or_default();
                            let mut body = req.into_body();
                            let mut recv_bytes: u64 = 0;
                            while let Some(Ok(chunk)) = body.data().await {
                                recv_bytes += chunk.len() as u64;
                                let _ = body.flow_control().release_capacity(chunk.len());
                            }
                            if path == "/big" {
                                let resp_total: u64 = 70 * 1024 * 1024;
                                let resp = http::Response::builder()
                                    .status(200)
                                    .header("x-proto", "h2")
                                    .header("x-authority", &auth)
                                    .header("x-recv-bytes", recv_bytes.to_string())
                                    .header("content-length", resp_total.to_string())
                                    .body(())
                                    .unwrap();
                                let mut send = respond.send_response(resp, false).unwrap();
                                let chunk = bytes::Bytes::from(vec![0x3cu8; 16 * 1024]);
                                let mut rem = resp_total;
                                while rem > 0 {
                                    let want = (rem as usize).min(chunk.len());
                                    send.reserve_capacity(want);
                                    let avail = std::future::poll_fn(|cx| send.poll_capacity(cx))
                                        .await
                                        .unwrap()
                                        .unwrap();
                                    let take = avail.min(want);
                                    send.send_data(chunk.slice(..take), false).unwrap();
                                    rem -= take as u64;
                                }
                                send.send_data(bytes::Bytes::new(), true).unwrap();
                            } else {
                                let payload = format!("h2-ok|auth={auth}|recv={recv_bytes}");
                                let resp = http::Response::builder()
                                    .status(200)
                                    .header("x-proto", "h2")
                                    .header("content-length", payload.len().to_string())
                                    .body(())
                                    .unwrap();
                                let mut send = respond.send_response(resp, false).unwrap();
                                send.send_data(bytes::Bytes::from(payload), true).unwrap();
                            }
                        });
                    }
                });
            }
        });

        let pool = crate::hy2_masq_h2::MasqH2Pool::new();
        let h2_target =
            parse_http_proxy_url(&format!("https://localhost:{}", h2_addr.port())).unwrap();
        // Map target host to 127.0.0.1 for reliable local connect while keeping SNI "127.0.0.1" (in cert SAN).
        let h2_target = Hy2ProxyTarget {
            host: "127.0.0.1".into(),
            authority: format!("127.0.0.1:{}", h2_addr.port()),
            ..h2_target
        };

        // Request 1: 4 MiB POST + 70 MiB H2 response streamed over bounded duplexes.
        let req_total: u64 = 4 * 1024 * 1024;
        let resp_total: u64 = 70 * 1024 * 1024;
        let (mut req_tx, mut req_rx) = tokio::io::duplex(64 * 1024);
        let (mut resp_tx, mut resp_rx) = tokio::io::duplex(64 * 1024);
        let feeder = tokio::spawn(async move {
            let mut hdr = Vec::new();
            put_varint(&mut hdr, 0x00);
            put_varint(&mut hdr, req_total);
            req_tx.write_all(&hdr).await.unwrap();
            let block = vec![0x77u8; 32 * 1024];
            let mut rem = req_total;
            while rem > 0 {
                let want = (rem as usize).min(block.len());
                req_tx.write_all(&block[..want]).await.unwrap();
                rem -= want as u64;
            }
            let _ = req_tx.shutdown().await;
        });

        let pool_arc = Arc::new(pool);
        let pool_r1 = pool_arc.clone();
        let tls_r1 = test_client_cfg.clone();
        let target_r1 = h2_target.clone();
        let req_headers_r1 = vec![("content-length".into(), req_total.to_string())];
        let p1 = tokio::spawn(async move {
            let mut body_reader = H3ReqBodyReader::new(&mut req_rx, MASQ_STREAM_IDLE_TIMEOUT);
            let prefetched = prepare_proxy_body(&req_headers_r1, &mut body_reader)
                .await
                .unwrap();
            let res = crate::hy2_masq_h2::proxy_https_dual_stack(
                &pool_r1,
                tls_r1,
                &target_r1,
                false,
                "POST",
                "/big",
                "orig.example.com",
                &req_headers_r1,
                prefetched,
                &mut body_reader,
                &mut resp_tx,
                MASQ_STREAM_IDLE_TIMEOUT,
            )
            .await;
            let _ = resp_tx.shutdown().await;
            res
        });

        let hty = read_varint(&mut resp_rx).await.unwrap();
        assert_eq!(hty, 0x01);
        let hlen = read_varint(&mut resp_rx).await.unwrap() as usize;
        let mut hbuf = vec![0u8; hlen];
        resp_rx.read_exact(&mut hbuf).await.unwrap();
        let headers = qpack_decode(&hbuf).unwrap();
        assert_eq!(header_get(&headers, ":status"), Some("200"));
        assert_eq!(header_get(&headers, "x-proto"), Some("h2"));
        assert_eq!(header_get(&headers, "x-authority"), Some("orig.example.com"));
        assert_eq!(
            header_get(&headers, "x-recv-bytes"),
            Some(req_total.to_string().as_str())
        );

        let mut got_resp: u64 = 0;
        let mut scratch = vec![0u8; 32 * 1024];
        while let Some(ty) = read_varint_opt(&mut resp_rx).await.unwrap() {
            let len = read_varint(&mut resp_rx).await.unwrap();
            let mut rem = len;
            while rem > 0 {
                let want = (rem as usize).min(scratch.len());
                resp_rx.read_exact(&mut scratch[..want]).await.unwrap();
                if ty == 0x00 {
                    assert!(scratch[..want].iter().all(|&b| b == 0x3c));
                    got_resp += want as u64;
                }
                rem -= want as u64;
            }
        }
        feeder.await.unwrap();
        assert!(p1.await.unwrap().is_ok());
        assert_eq!(got_resp, resp_total);

        // Request 2 on the same pool: MUST reuse the existing H2 connection (accepts stays 1) & test rewrite_host=true.
        let mut empty_cur = io::Cursor::new(Vec::<u8>::new());
        let mut empty_reader = H3ReqBodyReader::new(&mut empty_cur, MASQ_STREAM_IDLE_TIMEOUT);
        let prefetched2 = prepare_proxy_body(&[], &mut empty_reader).await.unwrap();
        let mut out2 = Vec::new();
        assert!(
            crate::hy2_masq_h2::proxy_https_dual_stack(
                &pool_arc,
                test_client_cfg.clone(),
                &h2_target,
                true,
                "GET",
                "/reuse",
                "orig.example.com",
                &[],
                prefetched2,
                &mut empty_reader,
                &mut out2,
                MASQ_STREAM_IDLE_TIMEOUT,
            )
            .await
            .is_ok()
        );
        let r2 = decode_h3_response(&out2).await;
        assert_eq!(r2.status, 200);
        assert_eq!(header_get(&r2.headers, "x-proto"), Some("h2"));
        assert_eq!(
            String::from_utf8_lossy(&r2.body),
            format!("h2-ok|auth=127.0.0.1:{}|recv=0", h2_addr.port())
        );
        assert_eq!(
            h2_accepts.load(Ordering::SeqCst),
            1,
            "second H2 request must reuse pooled connection"
        );
        assert_eq!(pool_arc.live_conn_count("127.0.0.1", h2_addr.port()), 1);
        h2_server.abort();

        // ---- Part 2: Pure HTTP/1.1 TLS upstream (verifies automatic ALPN fallback to streaming H1.1) ----
        let mut h1_srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            crate::tls_util::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        h1_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let h1_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(h1_srv_cfg));
        let h1_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h1_addr = h1_listener.local_addr().unwrap();

        let h1_server = tokio::spawn(async move {
            let (tcp, _) = h1_listener.accept().await.unwrap();
            let mut tls = h1_acceptor.accept(tcp).await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nX-Proto: h1\r\n\r\nh1-tls-ok!";
            tls.write_all(resp.as_bytes()).await.unwrap();
            let _ = tls.shutdown().await;
        });

        let h1_target = Hy2ProxyTarget {
            https: true,
            host: "127.0.0.1".into(),
            port: h1_addr.port(),
            authority: format!("127.0.0.1:{}", h1_addr.port()),
            base_path: String::new(),
            base_query: None,
        };
        let mut cur_h1 = io::Cursor::new(Vec::<u8>::new());
        let mut reader_h1 = H3ReqBodyReader::new(&mut cur_h1, MASQ_STREAM_IDLE_TIMEOUT);
        let prefetched_h1 = prepare_proxy_body(&[], &mut reader_h1).await.unwrap();
        let mut out_h1 = Vec::new();
        assert!(
            crate::hy2_masq_h2::proxy_https_dual_stack(
                &pool_arc,
                test_client_cfg,
                &h1_target,
                true,
                "GET",
                "/fallback",
                "orig.example.com",
                &[],
                prefetched_h1,
                &mut reader_h1,
                &mut out_h1,
                MASQ_STREAM_IDLE_TIMEOUT,
            )
            .await
            .is_ok()
        );
        h1_server.await.unwrap();
        let r_h1 = decode_h3_response(&out_h1).await;
        assert_eq!(r_h1.status, 200);
        assert_eq!(header_get(&r_h1.headers, "x-proto"), Some("h1"));
        assert_eq!(r_h1.body, b"h1-tls-ok!");
    }

    #[test]
    fn hy2_masquerade_concurrency_env_override_and_clamp() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = ENV_LOCK.lock().unwrap();
        let _unset = EnvVarGuard::unset(MASQ_MAX_CONCURRENT_ENV);
        assert_eq!(masquerade_max_concurrent_from_env(), 128);

        {
            let _set = EnvVarGuard::set(MASQ_MAX_CONCURRENT_ENV, "64");
            assert_eq!(masquerade_max_concurrent_from_env(), 64);
        }
        {
            let _hi = EnvVarGuard::set(MASQ_MAX_CONCURRENT_ENV, "9999");
            assert_eq!(masquerade_max_concurrent_from_env(), 512);
        }
        {
            let _bad = EnvVarGuard::set(MASQ_MAX_CONCURRENT_ENV, "0");
            assert_eq!(masquerade_max_concurrent_from_env(), 128);
        }
    }

    #[tokio::test]
    async fn hy2_masquerade_concurrency_permit_exhaustion_fast_503() {
        let sem = Arc::new(tokio::sync::Semaphore::new(2));
        let cfg = Hy2MasqueradeRuntime::String {
            status_code: 200,
            headers: vec![("content-type".into(), "text/plain".into())],
            content: "ok".into(),
        };

        // 1. Occupy all permits via two in-flight requests stalled on reading their request bodies.
        let (w1, mut r1) = tokio::io::duplex(64);
        let (w2, mut r2) = tokio::io::duplex(64);
        let active_inflight = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let t1 = {
            let sem = sem.clone();
            let cfg = cfg.clone();
            let flag = active_inflight.clone();
            tokio::spawn(async move {
                let mut out = Vec::new();
                let res = serve_masquerade_h3_stream(
                    &sem,
                    &cfg,
                    "POST",
                    "/slow1",
                    "example.com",
                    &[],
                    &mut r1,
                    &mut out,
                    Some(&flag),
                )
                .await;
                (res, out)
            })
        };
        let t2 = {
            let sem = sem.clone();
            let cfg = cfg.clone();
            let flag = active_inflight.clone();
            tokio::spawn(async move {
                let mut out = Vec::new();
                let res = serve_masquerade_h3_stream(
                    &sem,
                    &cfg,
                    "POST",
                    "/slow2",
                    "example.com",
                    &[],
                    &mut r2,
                    &mut out,
                    Some(&flag),
                )
                .await;
                (res, out)
            })
        };

        // Wait until both permits are acquired by the two in-flight tasks.
        tokio::time::timeout(Duration::from_secs(2), async {
            while sem.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both permits acquired");

        // 2. Excess request with an open/stalled recv stream must fail fast with 503
        //    WITHOUT waiting for request body EOF and without flipping masquerade_active.
        let (_stalled_writer, mut stalled_recv) = tokio::io::duplex(64);
        let mut out_503 = Vec::new();
        let rejected_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let err = tokio::time::timeout(
            Duration::from_millis(250),
            serve_masquerade_h3_stream(
                &sem,
                &cfg,
                "POST",
                "/excess",
                "example.com",
                &[],
                &mut stalled_recv,
                &mut out_503,
                Some(&rejected_flag),
            ),
        )
        .await
        .expect("503 rejection must be fast even with stalled body")
        .unwrap_err();
        assert_eq!(err, MasqStreamErr::Overloaded);
        assert!(
            !rejected_flag.load(Ordering::Relaxed),
            "rejected request must not mark connection masquerade_active"
        );
        let resp_503 = decode_h3_response(&out_503).await;
        assert_eq!(resp_503.status, 503);
        assert_eq!(header_get(&resp_503.headers, "retry-after"), Some("1"));
        assert_eq!(resp_503.body, b"Service Unavailable\n");
        assert_eq!(header_get(&resp_503.headers, "content-length"), Some("20"));

        // HEAD when overloaded returns 503 with content-length but empty body.
        let (_stalled_writer_head, mut stalled_recv_head) = tokio::io::duplex(64);
        let mut out_head_503 = Vec::new();
        let head_err = tokio::time::timeout(
            Duration::from_millis(250),
            serve_masquerade_h3_stream(
                &sem,
                &cfg,
                "HEAD",
                "/excess",
                "example.com",
                &[],
                &mut stalled_recv_head,
                &mut out_head_503,
                None,
            ),
        )
        .await
        .expect("HEAD 503 rejection must be fast")
        .unwrap_err();
        assert_eq!(head_err, MasqStreamErr::Overloaded);
        let resp_head_503 = decode_h3_response(&out_head_503).await;
        assert_eq!(resp_head_503.status, 503);
        assert!(resp_head_503.body.is_empty());
        assert_eq!(
            header_get(&resp_head_503.headers, "content-length"),
            Some("20")
        );

        // 3. Finish the two in-flight requests so permits are released, then verify recovery.
        drop(w1);
        drop(w2);
        let (r1_res, r1_out) = t1.await.unwrap();
        let (r2_res, r2_out) = t2.await.unwrap();
        assert!(r1_res.is_ok());
        assert!(r2_res.is_ok());
        assert_eq!(decode_h3_response(&r1_out).await.status, 200);
        assert_eq!(decode_h3_response(&r2_out).await.status, 200);
        assert_eq!(sem.available_permits(), 2);

        let mut empty_recv = io::Cursor::new(Vec::<u8>::new());
        let mut out_ok = Vec::new();
        let ok_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        serve_masquerade_h3_stream(
            &sem,
            &cfg,
            "GET",
            "/recovered",
            "example.com",
            &[],
            &mut empty_recv,
            &mut out_ok,
            Some(&ok_flag),
        )
        .await
        .expect("request succeeds after permits freed");
        assert!(ok_flag.load(Ordering::Relaxed));
        let resp_ok = decode_h3_response(&out_ok).await;
        assert_eq!(resp_ok.status, 200);
        assert_eq!(resp_ok.body, b"ok");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hy2_masquerade_file_symlink_escape_blocked() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "hy2-masq-sym-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let root = base.join("root");
        let root_link = base.join("root_link");
        let outside_dir = base.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(root.join("sub_symidx")).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let outside_secret = outside_dir.join("secret.txt");
        let outside_index = outside_dir.join("index.html");
        std::fs::write(&outside_secret, b"OUTSIDE-SECRET").unwrap();
        std::fs::write(&outside_index, b"OUTSIDE-INDEX").unwrap();

        // Legitimate files inside root (including >16KiB multi-chunk payload).
        let multi_chunk = vec![b'Z'; MASQ_H3_DATA_CHUNK * 2 + 123];
        std::fs::write(root.join("index.html"), b"ROOT-OK").unwrap();
        std::fs::write(root.join("sub/nested.txt"), &multi_chunk).unwrap();

        // Symlinked root itself (operator-configured dir symlink) -> allowed to open root.
        symlink(&root, &root_link).unwrap();
        // 1. Direct file symlink escaping root.
        symlink(&outside_secret, root.join("escape_file.txt")).unwrap();
        // 2. Intermediate/trailing directory symlink escaping root.
        symlink(&outside_dir, root.join("escape_dir")).unwrap();
        // 3. Symlinked index.html inside a real subdir.
        symlink(&outside_index, root.join("sub_symidx/index.html")).unwrap();
        // 4. Same-root internal symlink (also rejected by O_NOFOLLOW to prevent TOCTOU swap).
        symlink(root.join("index.html"), root.join("internal_link.html")).unwrap();

        let cfg = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::File {
            directory: root.clone(),
        })
        .unwrap();

        for blocked_path in [
            "/escape_file.txt",
            "/escape_dir/secret.txt",
            "/escape_dir",
            "/escape_dir/",
            "/sub_symidx",
            "/sub_symidx/",
            "/internal_link.html",
        ] {
            let r = masquerade_respond(&cfg, "GET", blocked_path, "example.com", &[], &[]).await;
            assert_eq!(
                r.status, 403,
                "symlink path {blocked_path} must be blocked with 403, got {}",
                r.status
            );
            assert!(
                !String::from_utf8_lossy(&r.body).contains("OUTSIDE"),
                "secret leaked on {blocked_path}"
            );
        }

        // Regular file used as directory prefix returns 404 (not 403).
        let r_notdir = masquerade_respond(
            &cfg,
            "GET",
            "/index.html/child.txt",
            "example.com",
            &[],
            &[],
        )
        .await;
        assert_eq!(r_notdir.status, 404);

        // Real nested multi-chunk file streams cleanly.
        let r = masquerade_respond(&cfg, "GET", "/sub/nested.txt", "example.com", &[], &[]).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, multi_chunk);
        assert_eq!(
            header_get(&r.headers, "content-length"),
            Some(multi_chunk.len().to_string().as_str())
        );

        // Configured root directory being a symlink at startup resolves once and
        // pins the target dir fd, while symlinks inside it stay blocked.
        let cfg_via_root_link = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::File {
            directory: root_link.clone(),
        })
        .unwrap();
        let r_ok =
            masquerade_respond(&cfg_via_root_link, "GET", "/", "example.com", &[], &[]).await;
        assert_eq!(r_ok.status, 200);
        assert_eq!(r_ok.body, b"ROOT-OK");
        let r_blk = masquerade_respond(
            &cfg_via_root_link,
            "GET",
            "/escape_dir/secret.txt",
            "example.com",
            &[],
            &[],
        )
        .await;
        assert_eq!(r_blk.status, 403);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hy2_masquerade_file_root_swap_after_startup_pinned() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "hy2-masq-swap-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let root_real = base.join("root_real");
        let root_moved = base.join("root_moved");
        let root_a = base.join("root_a");
        let root_link = base.join("root_link");
        let outside = base.join("outside");
        std::fs::create_dir_all(root_real.join("sub")).unwrap();
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        std::fs::write(root_real.join("index.html"), b"PINNED-REAL").unwrap();
        std::fs::write(root_real.join("sub/page.txt"), b"PINNED-SUB").unwrap();
        std::fs::write(root_a.join("index.html"), b"PINNED-SYMLINK-TARGET").unwrap();
        std::fs::write(outside.join("index.html"), b"OUTSIDE-INDEX").unwrap();
        std::fs::write(outside.join("secret.txt"), b"OUTSIDE-SECRET").unwrap();
        symlink(&root_a, &root_link).unwrap();

        // 1. Configured real directory pinned at startup; swapping the path to a
        //    symlink pointing to `outside` afterwards must NOT change served root.
        let cfg_real = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::File {
            directory: root_real.clone(),
        })
        .unwrap();
        std::fs::rename(&root_real, &root_moved).unwrap();
        symlink(&outside, &root_real).unwrap();

        let r_idx = masquerade_respond(&cfg_real, "GET", "/", "example.com", &[], &[]).await;
        assert_eq!(r_idx.status, 200);
        assert_eq!(r_idx.body, b"PINNED-REAL");
        let r_sub =
            masquerade_respond(&cfg_real, "GET", "/sub/page.txt", "example.com", &[], &[]).await;
        assert_eq!(r_sub.status, 200);
        assert_eq!(r_sub.body, b"PINNED-SUB");
        let r_sec =
            masquerade_respond(&cfg_real, "GET", "/secret.txt", "example.com", &[], &[]).await;
        assert_eq!(r_sec.status, 404);
        assert!(!String::from_utf8_lossy(&r_sec.body).contains("OUTSIDE"));

        // 2. Configured symlink root resolved once at startup; retargeting the
        //    symlink to `outside` afterwards must NOT change served root.
        let cfg_link = Hy2MasqueradeRuntime::prepare(Hy2Masquerade::File {
            directory: root_link.clone(),
        })
        .unwrap();
        let r_before = masquerade_respond(&cfg_link, "GET", "/", "example.com", &[], &[]).await;
        assert_eq!(r_before.status, 200);
        assert_eq!(r_before.body, b"PINNED-SYMLINK-TARGET");

        std::fs::remove_file(&root_link).unwrap();
        symlink(&outside, &root_link).unwrap();

        let r_after = masquerade_respond(&cfg_link, "GET", "/", "example.com", &[], &[]).await;
        assert_eq!(r_after.status, 200);
        assert_eq!(r_after.body, b"PINNED-SYMLINK-TARGET");
        let r_after_sec =
            masquerade_respond(&cfg_link, "GET", "/secret.txt", "example.com", &[], &[]).await;
        assert_eq!(r_after_sec.status, 404);
        assert!(!String::from_utf8_lossy(&r_after_sec.body).contains("OUTSIDE"));

        // 3. End-to-end serve_inbound check: pin root_link at startup, then swap
        //    root_link -> outside and verify an H3 masquerade request still gets
        //    the startup-pinned root_a content.
        std::fs::remove_file(&root_link).unwrap();
        symlink(&root_a, &root_link).unwrap();
        let port = free_udp_port();
        let server_task = tokio::spawn(serve_inbound(
            serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-masq-swap-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "password": "right-secret",
                "obfs": {"type": "salamander", "password": "obfs-pw"},
                "masquerade": {
                    "type": "file",
                    "directory": root_link.to_string_lossy()
                }
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Swap the configured symlink root after serve_inbound has started.
        std::fs::remove_file(&root_link).unwrap();
        symlink(&outside, &root_link).unwrap();

        let client_cfg = client_config(
            &serde_json::json!({
                "type": "hysteria2",
                "tls": {"insecure": true, "server_name": "localhost"}
            }),
            "h3",
            "hysteria2",
        )
        .unwrap()
        .0;
        if let Ok(ep) = make_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Some(ObfsKind::Salamander(b"obfs-pw".to_vec())),
        ) {
            if let Ok(Ok(conn)) = tokio::time::timeout(
                Duration::from_secs(10),
                ep.connect_with(
                    client_cfg,
                    SocketAddr::from(([127, 0, 0, 1], port)),
                    "localhost",
                )
                .unwrap(),
            )
            .await
            {
                let (mut send, mut recv) =
                    tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
                        .await
                        .unwrap()
                        .unwrap();
                let req = h3_frame(
                    0x01,
                    &qpack_encode(&[
                        (":method".into(), "GET".into()),
                        (":scheme".into(), "https".into()),
                        (":authority".into(), "localhost".into()),
                        (":path".into(), "/".into()),
                    ]),
                );
                send.write_all(&req).await.unwrap();
                send.finish().unwrap();
                let resp_headers =
                    tokio::time::timeout(Duration::from_secs(5), h3_read_headers(&mut recv))
                        .await
                        .unwrap()
                        .unwrap();
                let mut body = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), async {
                    while let Ok(Some(ty)) = read_varint_opt(&mut recv).await {
                        let len = read_varint(&mut recv).await.unwrap() as usize;
                        let mut chunk = vec![0u8; len];
                        recv.read_exact(&mut chunk).await.unwrap();
                        if ty == 0x00 {
                            body.extend_from_slice(&chunk);
                        }
                    }
                })
                .await
                .unwrap();
                assert_eq!(header_get(&resp_headers, ":status"), Some("200"));
                assert_eq!(body, b"PINNED-SYMLINK-TARGET");

                // Also verify /secret.txt from the swapped `outside` dir is NOT served.
                let (mut send2, mut recv2) =
                    tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
                        .await
                        .unwrap()
                        .unwrap();
                let req2 = h3_frame(
                    0x01,
                    &qpack_encode(&[
                        (":method".into(), "GET".into()),
                        (":scheme".into(), "https".into()),
                        (":authority".into(), "localhost".into()),
                        (":path".into(), "/secret.txt".into()),
                    ]),
                );
                send2.write_all(&req2).await.unwrap();
                send2.finish().unwrap();
                let resp_headers2 =
                    tokio::time::timeout(Duration::from_secs(5), h3_read_headers(&mut recv2))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(header_get(&resp_headers2, ":status"), Some("404"));
                conn.close(0u32.into(), b"done");
            }
        }
        server_task.abort();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn hy2_masquerade_loopback_quic_integration() {
        let (tcp_echo, _udp_echo) = echo_servers().await;
        let port = free_udp_port();
        let server_task = tokio::spawn(serve_inbound(
            serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-masq-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "password": "right-secret",
                "obfs": {"type": "salamander", "password": "obfs-pw"},
                "masquerade": {
                    "type": "string",
                    "status_code": 418,
                    "headers": {"X-Fake": "nginx", "Content-Type": "text/plain"},
                    "content": "hello masquerade"
                }
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 1. Raw H3 client: plain GET and wrong-password /auth both get masquerade response.
        let client_cfg = match client_config(
            &serde_json::json!({
                "type": "hysteria2",
                "tls": {"insecure": true, "server_name": "localhost"}
            }),
            "h3",
            "hysteria2",
        ) {
            Ok((c, _)) => c,
            Err(e) => {
                server_task.abort();
                panic!("client_config: {e}");
            }
        };
        let ep = match make_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Some(ObfsKind::Salamander(b"obfs-pw".to_vec())),
        ) {
            Ok(ep) => ep,
            Err(e) => {
                server_task.abort();
                eprintln!("skipping hy2 masquerade QUIC test (UDP bind failed: {e})");
                return;
            }
        };
        let conn = match tokio::time::timeout(
            Duration::from_secs(10),
            ep.connect_with(
                client_cfg,
                SocketAddr::from(([127, 0, 0, 1], port)),
                "localhost",
            )
            .unwrap(),
        )
        .await
        {
            Ok(Ok(c)) => c,
            other => {
                server_task.abort();
                eprintln!("skipping hy2 masquerade QUIC test (QUIC connect failed: {other:?})");
                return;
            }
        };

        // Helper to send one H3 request and read HEADERS + DATA frames.
        async fn h3_roundtrip(
            conn: &quinn::Connection,
            req_headers: &[(String, String)],
        ) -> (Vec<(String, String)>, Vec<u8>) {
            let (mut send, mut recv) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
                .await
                .unwrap()
                .unwrap();
            let frame = h3_frame(0x01, &qpack_encode(req_headers));
            send.write_all(&frame).await.unwrap();
            send.finish().unwrap();
            let resp_headers =
                tokio::time::timeout(Duration::from_secs(5), h3_read_headers(&mut recv))
                    .await
                    .unwrap()
                    .unwrap();
            let mut body = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), async {
                while let Ok(Some(ty)) = read_varint_opt(&mut recv).await {
                    let len = read_varint(&mut recv).await.unwrap() as usize;
                    let mut chunk = vec![0u8; len];
                    recv.read_exact(&mut chunk).await.unwrap();
                    if ty == 0x00 {
                        body.extend_from_slice(&chunk);
                    }
                }
            })
            .await
            .unwrap();
            (resp_headers, body)
        }

        // Plain GET / -> masquerade 418.
        let (h1, b1) = h3_roundtrip(
            &conn,
            &[
                (":method".into(), "GET".into()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "localhost".into()),
                (":path".into(), "/index.html".into()),
            ],
        )
        .await;
        assert_eq!(header_get(&h1, ":status"), Some("418"));
        assert_eq!(header_get(&h1, "x-fake"), Some("nginx"));
        assert_eq!(header_get(&h1, "hysteria-udp"), None);
        assert_eq!(b1, b"hello masquerade");

        // Wrong-password /auth on the same connection -> still masquerade 418.
        let (h2, b2) = h3_roundtrip(
            &conn,
            &[
                (":method".into(), "POST".into()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "localhost".into()),
                (":path".into(), "/auth".into()),
                ("hysteria-auth".into(), "wrong-secret".into()),
            ],
        )
        .await;
        assert_eq!(header_get(&h2, ":status"), Some("418"));
        assert_eq!(b2, b"hello masquerade");

        // Unauthenticated hy2 TCP request on this masquerade-active conn must still be rejected.
        let (mut tcp_s, mut tcp_r) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
            .await
            .unwrap()
            .unwrap();
        let mut hy2_req = Vec::new();
        put_varint(&mut hy2_req, HY2_TCP_REQUEST);
        let addr_s = tcp_echo.to_string();
        put_varint(&mut hy2_req, addr_s.len() as u64);
        hy2_req.extend_from_slice(addr_s.as_bytes());
        put_varint(&mut hy2_req, 0);
        tcp_s.write_all(&hy2_req).await.unwrap();
        let mut status_byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), tcp_r.read_exact(&mut status_byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            status_byte[0], 1,
            "unauthed hy2 TCP stream must be rejected"
        );
        conn.close(0u32.into(), b"done");

        // 2. Normal hy2 client with right password still authenticates (233) and relays TCP.
        let client = build_outbound(&serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-masq-out",
            "server": "127.0.0.1",
            "server_port": port,
            "password": "right-secret",
            "tls": {"insecure": true, "server_name": "localhost"},
            "obfs": {"type": "salamander", "password": "obfs-pw"}
        }))
        .unwrap()
        .unwrap();
        let mut s = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s.write_all(b"masquerade-auth-ok").await.unwrap();
        let mut got = [0u8; 18];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"masquerade-auth-ok");

        server_task.abort();
    }

    #[test]
    fn hy2_port_hopping_parse_and_validation() {
        // String form + colon + dash + single port + overlap/adjacent merge.
        let cfg = parse_hy2_hop_config(&serde_json::json!({
            "server_ports": "2080:3000"
        }))
        .unwrap()
        .unwrap();
        assert_eq!(cfg.ranges, vec![(2080, 3000)]);
        assert_eq!(cfg.total_ports, 921);
        assert_eq!(cfg.interval, Duration::from_secs(30));
        assert_eq!(cfg.interval_max, None);

        let cfg = parse_hy2_hop_config(&serde_json::json!({
            "server_ports": ["2085-2100", "443", "2080:2090", "2101:2105"],
            "hop_interval": "5s",
            "hop_interval_max": "10s"
        }))
        .unwrap()
        .unwrap();
        assert_eq!(cfg.ranges, vec![(443, 443), (2080, 2105)]);
        assert_eq!(cfg.total_ports, 27);
        assert_eq!(cfg.interval, Duration::from_secs(5));
        assert_eq!(cfg.interval_max, Some(Duration::from_secs(10)));
        for _ in 0..100 {
            let p = cfg.pick_port(Some(443));
            assert!(cfg.contains(p));
            assert_ne!(p, 443);
            let d = cfg.next_delay();
            assert!(d >= Duration::from_secs(5) && d <= Duration::from_secs(10));
        }

        // Single port set does not loop or panic when current == only port.
        let single = parse_hy2_hop_config(&serde_json::json!({
            "server_ports": ["443"]
        }))
        .unwrap()
        .unwrap();
        assert_eq!(single.total_ports, 1);
        assert_eq!(single.pick_port(Some(443)), 443);

        // Exact 5s boundary for both interval and max is accepted.
        let exact_min = parse_hy2_hop_config(&serde_json::json!({
            "server_ports": ["443"],
            "hop_interval": "5s",
            "hop_interval_max": "5s"
        }))
        .unwrap()
        .unwrap();
        assert_eq!(exact_min.interval, Duration::from_secs(5));
        assert_eq!(exact_min.interval_max, Some(Duration::from_secs(5)));

        // Only hop_interval_max set -> interval defaults to 30s.
        let max_only = parse_hy2_hop_config(&serde_json::json!({
            "server_ports": ["443"],
            "hop_interval_max": "45s"
        }))
        .unwrap()
        .unwrap();
        assert_eq!(max_only.interval, Duration::from_secs(30));
        assert_eq!(max_only.interval_max, Some(Duration::from_secs(45)));

        // Without server_ports: valid hop_interval / hop_interval_max parse to None.
        assert_eq!(
            parse_hy2_hop_config(&serde_json::json!({
                "hop_interval": "15s",
                "hop_interval_max": "30s"
            }))
            .unwrap(),
            None
        );
        assert_eq!(
            parse_hy2_hop_config(&serde_json::json!({
                "server_ports": "",
                "hop_interval": "",
                "hop_interval_max": ""
            }))
            .unwrap(),
            None
        );
        assert_eq!(
            parse_hy2_hop_config(&serde_json::json!({"server_ports": []})).unwrap(),
            None
        );

        // Invalid server_ports: all must fail loudly with field name.
        for bad in [
            serde_json::json!({"server_ports": "0"}),
            serde_json::json!({"server_ports": "65536"}),
            serde_json::json!({"server_ports": "0:100"}),
            serde_json::json!({"server_ports": "100:65536"}),
            serde_json::json!({"server_ports": "3000:2080"}),
            serde_json::json!({"server_ports": "444-443"}),
            serde_json::json!({"server_ports": ["443", ""]}),
            serde_json::json!({"server_ports": [""]}),
            serde_json::json!({"server_ports": "100:"}),
            serde_json::json!({"server_ports": ":100"}),
            serde_json::json!({"server_ports": "100:200:300"}),
            serde_json::json!({"server_ports": "100:200-300"}),
            serde_json::json!({"server_ports": "abc"}),
            serde_json::json!({"server_ports": " 443 "}),
            serde_json::json!({"server_ports": 443}),
            serde_json::json!({"server_ports": [443]}),
            serde_json::json!({"server_ports": true}),
            serde_json::json!({"server_ports": {}}),
        ] {
            let err = parse_hy2_hop_config(&bad).unwrap_err().to_string();
            assert!(
                err.contains("server_ports"),
                "expected field name in error for {bad}, got: {err}"
            );
        }

        // Invalid hop_interval / hop_interval_max (including < 5s upstream floor).
        for (bad, expect_field) in [
            (serde_json::json!({"hop_interval": "0s"}), "hop_interval"),
            (serde_json::json!({"hop_interval": "99ms"}), "hop_interval"),
            (serde_json::json!({"hop_interval": "100ms"}), "hop_interval"),
            (serde_json::json!({"hop_interval": "4.9s"}), "hop_interval"),
            (serde_json::json!({"hop_interval": "4999ms"}), "hop_interval"),
            (serde_json::json!({"hop_interval": "-5s"}), "hop_interval"),
            (serde_json::json!({"hop_interval": "bogus"}), "hop_interval"),
            (serde_json::json!({"hop_interval": 30}), "hop_interval"),
            (
                serde_json::json!({"hop_interval_max": "0s"}),
                "hop_interval_max",
            ),
            (
                serde_json::json!({"hop_interval_max": "100ms"}),
                "hop_interval_max",
            ),
            (
                serde_json::json!({"hop_interval_max": "4.9s"}),
                "hop_interval_max",
            ),
            (
                serde_json::json!({"hop_interval_max": "bogus"}),
                "hop_interval_max",
            ),
            // max < default 30s when interval omitted
            (
                serde_json::json!({"hop_interval_max": "29s"}),
                "hop_interval_max",
            ),
            // raw max < raw interval (both >= 5s)
            (
                serde_json::json!({"hop_interval": "8s", "hop_interval_max": "6s"}),
                "hop_interval_max",
            ),
            // max < interval with server_ports
            (
                serde_json::json!({"server_ports": ["443"], "hop_interval": "20s", "hop_interval_max": "10s"}),
                "hop_interval_max",
            ),
        ] {
            let err = parse_hy2_hop_config(&bad).unwrap_err().to_string();
            assert!(
                err.contains(expect_field),
                "expected '{expect_field}' in error for {bad}, got: {err}"
            );
        }

        // Outbound target resolution with vs without server_ports.
        let with_ports = serde_json::json!({
            "type": "hysteria2", "tag": "hy2", "server": "127.0.0.1",
            "server_ports": ["2080:3000"], "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}
        });
        assert!(validate_outbound_semantics("hysteria2", &with_ports).is_ok());
        assert!(build_outbound(&with_ports).is_ok());

        let mut with_zero_port = with_ports.clone();
        with_zero_port["server_port"] = serde_json::json!(0);
        assert!(validate_outbound_semantics("hysteria2", &with_zero_port).is_ok());
        assert!(build_outbound(&with_zero_port).is_ok());

        let mut with_bad_port_type = with_ports.clone();
        with_bad_port_type["server_port"] = serde_json::json!("443");
        assert!(validate_outbound_semantics("hysteria2", &with_bad_port_type).is_err());
        assert!(build_outbound(&with_bad_port_type).is_err());

        let no_ports = serde_json::json!({
            "type": "hysteria2", "tag": "hy2", "server": "127.0.0.1",
            "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}
        });
        assert!(validate_outbound_semantics("hysteria2", &no_ports).is_err());
        assert!(build_outbound(&no_ports).is_err());

        // Inbound: zero values ok, non-empty rejected.
        assert!(validate_hy2_fields(
            &serde_json::json!({"server_ports": "", "hop_interval": "", "hop_interval_max": ""}),
            true
        )
        .is_ok());
        assert!(validate_hy2_fields(&serde_json::json!({"server_ports": []}), true).is_ok());
        for bad_in in [
            serde_json::json!({"server_ports": ["443"]}),
            serde_json::json!({"hop_interval": "30s"}),
            serde_json::json!({"hop_interval_max": "60s"}),
        ] {
            assert!(validate_hy2_fields(&bad_in, true).is_err(), "{bad_in}");
        }
    }

    #[test]
    fn hy2_hop_socket_rewrites_send_and_recv_ports() {
        use quinn::AsyncUdpSocket as _;

        #[derive(Debug)]
        struct DummyPoller;
        impl quinn::UdpPoller for DummyPoller {
            fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        #[derive(Debug)]
        struct FakeInner {
            sent: std::sync::Mutex<Vec<SocketAddr>>,
            recv_queue: std::sync::Mutex<std::collections::VecDeque<(SocketAddr, Vec<u8>)>>,
            local: SocketAddr,
        }
        impl quinn::AsyncUdpSocket for FakeInner {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
                Box::pin(DummyPoller)
            }
            fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
                self.sent.lock().unwrap().push(transmit.destination);
                Ok(())
            }
            fn poll_recv(
                &self,
                _cx: &mut Context,
                bufs: &mut [IoSliceMut<'_>],
                meta: &mut [quinn::udp::RecvMeta],
            ) -> Poll<io::Result<usize>> {
                let mut q = self.recv_queue.lock().unwrap();
                let mut n = 0;
                while n < bufs.len() {
                    let Some((addr, payload)) = q.pop_front() else {
                        break;
                    };
                    let len = payload.len().min(bufs[n].len());
                    bufs[n][..len].copy_from_slice(&payload[..len]);
                    meta[n] = quinn::udp::RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    n += 1;
                }
                if n > 0 {
                    Poll::Ready(Ok(n))
                } else {
                    Poll::Pending
                }
            }
            fn local_addr(&self) -> io::Result<SocketAddr> {
                Ok(self.local)
            }
            fn may_fragment(&self) -> bool {
                false
            }
            fn max_transmit_segments(&self) -> usize {
                7
            }
            fn max_receive_segments(&self) -> usize {
                11
            }
        }

        let local: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let initial_peer: SocketAddr = "127.0.0.1:20001".parse().unwrap();
        let inner = Arc::new(FakeInner {
            sent: std::sync::Mutex::new(Vec::new()),
            recv_queue: std::sync::Mutex::new(std::collections::VecDeque::from([
                ("127.0.0.1:20003".parse().unwrap(), b"from-hopped".to_vec()),
                ("127.0.0.2:20003".parse().unwrap(), b"other-ip".to_vec()),
            ])),
            local,
        });
        // Direct construction with short 25ms interval (bypasses 5s config clamp).
        let cfg = Hy2HopConfig::from_ranges(
            vec![(20001, 20001), (20002, 20004)],
            Duration::from_millis(25),
            None,
        );
        let hop = Arc::new(HopSocket::new(inner.clone(), cfg.clone(), initial_peer));

        // Forwarding checks.
        assert_eq!(hop.local_addr().unwrap(), local);
        assert!(!hop.may_fragment());
        assert_eq!(hop.max_transmit_segments(), 7);
        assert_eq!(hop.max_receive_segments(), 11);
        let _poller = hop.clone().create_io_poller();

        let tx = quinn::udp::Transmit {
            destination: initial_peer,
            ecn: None,
            contents: b"hello",
            segment_size: None,
            src_ip: None,
        };
        // Initial send before hop interval stays on initial_peer port.
        hop.try_send(&tx).unwrap();
        assert_eq!(inner.sent.lock().unwrap()[0], initial_peer);

        // Sleep past hop interval multiple times; each hop must change port and stay in set.
        let mut prev_port = initial_peer.port();
        for _ in 0..4 {
            std::thread::sleep(Duration::from_millis(35));
            hop.try_send(&tx).unwrap();
            let dst = *inner.sent.lock().unwrap().last().unwrap();
            assert_eq!(dst.ip(), initial_peer.ip());
            assert!(cfg.contains(dst.port()), "port {} out of range", dst.port());
            assert_ne!(
                dst.port(),
                prev_port,
                "hop should switch away from current port {prev_port}"
            );
            prev_port = dst.port();
        }

        // poll_recv rewrites same-IP hopped source port back to initial_peer.port(),
        // and leaves a different IP untouched.
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut b0 = [0u8; 64];
        let mut b1 = [0u8; 64];
        let mut bufs = [IoSliceMut::new(&mut b0), IoSliceMut::new(&mut b1)];
        let mut meta = [quinn::udp::RecvMeta::default(); 2];
        match hop.poll_recv(&mut cx, &mut bufs, &mut meta) {
            Poll::Ready(Ok(2)) => {
                assert_eq!(meta[0].addr, initial_peer);
                assert_eq!(&b0[..meta[0].len], b"from-hopped");
                assert_eq!(
                    meta[1].addr,
                    "127.0.0.2:20003".parse::<SocketAddr>().unwrap()
                );
                assert_eq!(&b1[..meta[1].len], b"other-ip");
            }
            other => panic!("unexpected poll_recv result: {other:?}"),
        }
    }

    #[test]
    fn hy2_hop_interval_5s_upstream_floor_boundaries() {
        // Upstream sing-box 1.14.11 (`sing-quic/hysteria.NewHopConn`) rejects any
        // hop_interval < 5s with "hop interval must be at least 5 seconds".
        // Verify 0s, 99ms, 100ms, 1s, 4.9s, 4900ms, 4999ms (and negative "-1s")
        // are rejected in parse, validation, and outbound construction.
        for bad in ["0s", "99ms", "100ms", "1s", "4.9s", "4900ms", "4999ms"] {
            let cfg = serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-bad-hop",
                "server": "127.0.0.1",
                "server_ports": ["20001:20004"],
                "hop_interval": bad,
                "password": "pw",
                "tls": {"enabled": true, "server_name": "example.com", "insecure": true}
            });
            let err = parse_hy2_hop_config(&cfg).unwrap_err().to_string();
            assert!(
                err.contains("hop_interval") && err.contains("5s"),
                "expected hop_interval 5s floor error for {bad}, got: {err}"
            );
            assert!(
                validate_outbound_semantics("hysteria2", &cfg).is_err(),
                "validate_outbound_semantics must reject hop_interval={bad}"
            );
            assert!(
                build_outbound(&cfg).is_err(),
                "build_outbound must reject hop_interval={bad}"
            );

            // Also reject hop_interval_max < 5s (even when hop_interval is valid 5s).
            let cfg_max = serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-bad-hop-max",
                "server": "127.0.0.1",
                "server_ports": ["20001:20004"],
                "hop_interval": "5s",
                "hop_interval_max": bad,
                "password": "pw",
                "tls": {"enabled": true, "server_name": "example.com", "insecure": true}
            });
            let err_max = parse_hy2_hop_config(&cfg_max).unwrap_err().to_string();
            assert!(
                err_max.contains("hop_interval_max") && err_max.contains("5s"),
                "expected hop_interval_max 5s floor error for {bad}, got: {err_max}"
            );
            assert!(validate_outbound_semantics("hysteria2", &cfg_max).is_err());
        }
        // Negative duration fails duration parsing cleanly.
        let neg_cfg = serde_json::json!({
            "type": "hysteria2",
            "tag": "hy2-neg-hop",
            "server": "127.0.0.1",
            "server_ports": ["20001:20004"],
            "hop_interval": "-1s",
            "password": "pw",
            "tls": {"enabled": true, "server_name": "example.com", "insecure": true}
        });
        assert!(parse_hy2_hop_config(&neg_cfg).is_err());
        assert!(validate_outbound_semantics("hysteria2", &neg_cfg).is_err());
        assert!(build_outbound(&neg_cfg).is_err());

        // Exact 5s boundary (5s / 5000ms) and above are accepted verbatim without clamping.
        for (spec, expected) in [
            ("5s", Duration::from_secs(5)),
            ("5000ms", Duration::from_secs(5)),
            ("5001ms", Duration::from_millis(5001)),
            ("30s", Duration::from_secs(30)),
        ] {
            let cfg_json = serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-ok-hop",
                "server": "127.0.0.1",
                "server_ports": ["20001:20004"],
                "hop_interval": spec,
                "password": "pw",
                "tls": {"enabled": true, "server_name": "example.com", "insecure": true}
            });
            let cfg = parse_hy2_hop_config(&cfg_json).unwrap().unwrap();
            assert_eq!(cfg.interval, expected, "interval {spec} must be preserved");
            assert!(validate_outbound_semantics("hysteria2", &cfg_json).is_ok());
            assert!(build_outbound(&cfg_json).is_ok());
        }
    }

    #[tokio::test]
    async fn fallback_udp_socket_lru_ttl_and_active_peer_protection() {
        assert_eq!(HY2_HOP_FALLBACK_MAX_PEERS, 16);
        assert_eq!(
            hy2_hop_fallback_idle_ttl(Duration::from_secs(1)),
            Duration::from_secs(10)
        );
        assert_eq!(
            hy2_hop_fallback_idle_ttl(Duration::from_secs(15)),
            Duration::from_secs(30)
        );
        assert_eq!(
            hy2_hop_fallback_idle_ttl(Duration::from_secs(45)),
            Duration::from_secs(60)
        );

        let std_sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let local_addr = std_sock.local_addr().unwrap();
        let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into()).unwrap();
        let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock).unwrap());
        let fb = FallbackUdpSocket::new(
            io,
            udp_state,
            local_addr,
            tokio::runtime::Handle::current(),
            Some(HY2_HOP_FALLBACK_MAX_PEERS),
            Some(Duration::from_secs(10)),
            true,
        );

        // 1. Insert 16 distinct peers (hits exact 16-slot cap).
        let mut addrs: Vec<SocketAddr> = Vec::new();
        for i in 0..HY2_HOP_FALLBACK_MAX_PEERS {
            let addr: SocketAddr = format!("127.0.0.1:{}", 30000 + i).parse().unwrap();
            fb.get_or_create_peer(addr).unwrap();
            addrs.push(addr);
        }
        assert_eq!(fb.peers.lock().unwrap().map.len(), HY2_HOP_FALLBACK_MAX_PEERS);

        // 2. Protect addrs[0] as active_peer and mark addrs[1] as blocked_peer.
        //    Inserting a 17th peer must evict addrs[1] (next-oldest) while keeping
        //    addrs[0], and must clear blocked_peer cleanly without deadlock.
        let sock_1 = {
            let mut st = fb.peers.lock().unwrap();
            st.active_peer = Some(addrs[0]);
            st.map.get(&addrs[1]).unwrap().sock.clone()
        };
        *fb.blocked_peer.lock().unwrap() = Some(sock_1);

        let peer_17: SocketAddr = "127.0.0.1:30100".parse().unwrap();
        fb.get_or_create_peer(peer_17).unwrap();
        {
            let st = fb.peers.lock().unwrap();
            assert_eq!(st.map.len(), HY2_HOP_FALLBACK_MAX_PEERS);
            assert_eq!(st.active_peer, Some(peer_17));
            assert!(
                st.map.contains_key(&addrs[0]),
                "active peer must be protected from LRU eviction"
            );
            assert!(
                !st.map.contains_key(&addrs[1]),
                "oldest non-active peer must be evicted"
            );
            assert!(st.map.contains_key(&peer_17));
        }
        assert!(
            fb.blocked_peer.lock().unwrap().is_none(),
            "evicted blocked_peer must be cleared"
        );

        // 3. TTL eviction: backdate addrs[2] (expired, no rx) and addrs[3]
        //    (old last_tx, but fresh last_rx) plus active addrs[0] (also old).
        //    Only addrs[2] should be evicted by TTL on the next peer creation.
        let now = std::time::Instant::now();
        let expired_ts = now.checked_sub(Duration::from_secs(20)).unwrap();
        {
            let mut st = fb.peers.lock().unwrap();
            st.active_peer = Some(addrs[0]);
            st.map.get_mut(&addrs[0]).unwrap().last_tx = expired_ts;
            st.map.get_mut(&addrs[2]).unwrap().last_tx = expired_ts;
            let e3 = st.map.get_mut(&addrs[3]).unwrap();
            e3.last_tx = expired_ts;
            e3.last_rx = Some(now);
        }
        let peer_18: SocketAddr = "127.0.0.1:30101".parse().unwrap();
        fb.get_or_create_peer(peer_18).unwrap();
        {
            let st = fb.peers.lock().unwrap();
            assert!(
                st.map.contains_key(&addrs[0]),
                "active peer must be protected from TTL eviction"
            );
            assert!(
                !st.map.contains_key(&addrs[2]),
                "TTL-expired idle peer must be evicted"
            );
            assert!(
                st.map.contains_key(&addrs[3]),
                "peer with fresh last_rx must not be TTL-evicted"
            );
            assert!(st.map.contains_key(&peer_18));
        }
    }

    #[tokio::test]
    async fn fallback_udp_socket_concurrent_active_peer_protection() {
        use quinn::AsyncUdpSocket as _;

        let std_sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let local_addr = std_sock.local_addr().unwrap();
        let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into()).unwrap();
        let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock).unwrap());
        let fb = Arc::new(FallbackUdpSocket::new(
            io,
            udp_state,
            local_addr,
            tokio::runtime::Handle::current(),
            Some(HY2_HOP_FALLBACK_MAX_PEERS),
            None,
            true,
        ));

        let mut base_addrs: Vec<SocketAddr> = Vec::new();
        for i in 0..HY2_HOP_FALLBACK_MAX_PEERS {
            let addr: SocketAddr = format!("127.0.0.1:{}", 31000 + i).parse().unwrap();
            fb.get_or_create_peer(addr).unwrap();
            base_addrs.push(addr);
        }

        // Two threads concurrently alternate destination selection (via try_send)
        // and trigger 17th+ peer insertions (evictions). Because active_peer and
        // peers share a single mutex, the live active_peer must never be evicted
        // and no deadlock can occur.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let fb_a = fb.clone();
        let fb_b = fb.clone();
        let bar_a = barrier.clone();
        let bar_b = barrier.clone();
        let addrs_a = base_addrs.clone();

        let t1 = std::thread::spawn(move || {
            bar_a.wait();
            for iter in 0..160usize {
                let dest = addrs_a[iter % addrs_a.len()];
                let tx = quinn::udp::Transmit {
                    destination: dest,
                    ecn: None,
                    contents: b"x",
                    segment_size: None,
                    src_ip: None,
                };
                let _ = fb_a.try_send(&tx);
                let st = fb_a.peers.lock().unwrap();
                assert!(st.map.len() <= HY2_HOP_FALLBACK_MAX_PEERS);
                if let Some(act) = st.active_peer {
                    assert!(
                        st.map.contains_key(&act),
                        "active peer {act} was evicted concurrently on iter {iter}"
                    );
                }
            }
        });

        let t2 = std::thread::spawn(move || {
            bar_b.wait();
            for iter in 0..160usize {
                let new_peer: SocketAddr = format!("127.0.0.1:{}", 32000 + iter).parse().unwrap();
                fb_b.get_or_create_peer(new_peer).unwrap();
                let st = fb_b.peers.lock().unwrap();
                assert!(st.map.len() <= HY2_HOP_FALLBACK_MAX_PEERS);
                if let Some(act) = st.active_peer {
                    assert!(
                        st.map.contains_key(&act),
                        "active peer {act} missing after 17th-peer eviction on iter {iter}"
                    );
                }
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
    }

    #[tokio::test]
    async fn fallback_udp_socket_lru_reaccess_and_seq_tie_break() {
        let std_sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let local_addr = std_sock.local_addr().unwrap();
        let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into()).unwrap();
        let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock).unwrap());
        let fb = FallbackUdpSocket::new(
            io,
            udp_state,
            local_addr,
            tokio::runtime::Handle::current(),
            Some(HY2_HOP_FALLBACK_MAX_PEERS),
            None,
            true,
        );

        let mut addrs: Vec<SocketAddr> = Vec::new();
        for i in 0..HY2_HOP_FALLBACK_MAX_PEERS {
            let addr: SocketAddr = format!("127.0.0.1:{}", 33000 + i).parse().unwrap();
            fb.get_or_create_peer(addr).unwrap();
            addrs.push(addr);
        }

        // 1. Tie-break on identical timestamp: pin all 16 entries to the same
        //    last_tx Instant while keeping strictly ascending `seq` (addrs[0]
        //    lowest). Protect addrs[15] so LRU must evict addrs[0] by `seq`.
        let base_ts = std::time::Instant::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap();
        {
            let mut st = fb.peers.lock().unwrap();
            for (i, addr) in addrs.iter().enumerate() {
                let e = st.map.get_mut(addr).unwrap();
                e.last_tx = base_ts;
                e.last_rx = None;
                e.seq = i as u64;
            }
            st.active_peer = Some(addrs[15]);
        }
        let peer_17: SocketAddr = "127.0.0.1:33100".parse().unwrap();
        fb.get_or_create_peer(peer_17).unwrap();
        {
            let st = fb.peers.lock().unwrap();
            assert!(
                !st.map.contains_key(&addrs[0]),
                "seq tie-break must evict smallest seq (addrs[0]) at equal timestamp"
            );
            assert!(st.map.contains_key(&addrs[1]));
            assert!(st.map.contains_key(&peer_17));
        }

        // 2. Re-access the current oldest peer (addrs[1]) so its LRU recency
        //    is refreshed, then move active_peer away to addrs[15]. Inserting
        //    peer_18 must keep addrs[1] and evict the next-oldest (addrs[2]).
        fb.get_or_create_peer(addrs[1]).unwrap();
        {
            let mut st = fb.peers.lock().unwrap();
            st.active_peer = Some(addrs[15]);
        }
        let peer_18: SocketAddr = "127.0.0.1:33101".parse().unwrap();
        fb.get_or_create_peer(peer_18).unwrap();
        {
            let st = fb.peers.lock().unwrap();
            assert!(
                st.map.contains_key(&addrs[1]),
                "re-accessed oldest peer (addrs[1]) must not be evicted"
            );
            assert!(
                !st.map.contains_key(&addrs[2]),
                "next-oldest peer (addrs[2]) must be evicted after addrs[1] refresh"
            );
        }

        // 3. Re-accessing addrs[3] also breaks same-timestamp ties via higher seq:
        //    reset addrs[3] and addrs[4] back to the same old timestamp while
        //    preserving addrs[3]'s newer seq; inserting peer_19 must evict addrs[4].
        fb.get_or_create_peer(addrs[3]).unwrap();
        {
            let mut st = fb.peers.lock().unwrap();
            let seq3 = st.map.get(&addrs[3]).unwrap().seq;
            let seq4 = st.map.get(&addrs[4]).unwrap().seq;
            assert!(seq3 > seq4, "re-access must assign a strictly higher seq");
            let tie_ts = base_ts.checked_sub(Duration::from_secs(1)).unwrap();
            st.map.get_mut(&addrs[3]).unwrap().last_tx = tie_ts;
            st.map.get_mut(&addrs[4]).unwrap().last_tx = tie_ts;
            st.active_peer = Some(addrs[15]);
        }
        let peer_19: SocketAddr = "127.0.0.1:33102".parse().unwrap();
        fb.get_or_create_peer(peer_19).unwrap();
        {
            let st = fb.peers.lock().unwrap();
            assert!(
                st.map.contains_key(&addrs[3]),
                "higher-seq peer (addrs[3]) must survive tie-break"
            );
            assert!(
                !st.map.contains_key(&addrs[4]),
                "lower-seq peer (addrs[4]) must be evicted on tie-break"
            );
        }
    }

    #[tokio::test]
    async fn fallback_udp_socket_ttl_refreshed_by_real_poll_recv() {
        use quinn::AsyncUdpSocket as _;

        // Bind two real loopback UDP responder sockets.
        let resp_a_std = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let resp_a_addr = resp_a_std.local_addr().unwrap();
        let resp_b_std = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let resp_b_addr = resp_b_std.local_addr().unwrap();

        let std_sock = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let local_addr = std_sock.local_addr().unwrap();
        let udp_state = quinn::udp::UdpSocketState::new((&std_sock).into()).unwrap();
        let io = Arc::new(tokio::net::UdpSocket::from_std(std_sock).unwrap());
        let fb = FallbackUdpSocket::new(
            io,
            udp_state,
            local_addr,
            tokio::runtime::Handle::current(),
            Some(HY2_HOP_FALLBACK_MAX_PEERS),
            Some(Duration::from_secs(10)),
            true,
        );

        // Connect resp_a to fb.local_addr() so sending works even in EPERM sandboxes.
        resp_a_std.connect(local_addr).unwrap();
        let resp_a = tokio::net::UdpSocket::from_std(resp_a_std).unwrap();
        let _resp_b = tokio::net::UdpSocket::from_std(resp_b_std).unwrap();

        // Register both peers in FallbackUdpSocket, then backdate both past TTL.
        fb.get_or_create_peer(resp_a_addr).unwrap();
        fb.get_or_create_peer(resp_b_addr).unwrap();
        let expired_ts = std::time::Instant::now()
            .checked_sub(Duration::from_secs(20))
            .unwrap();
        {
            let mut st = fb.peers.lock().unwrap();
            st.active_peer = None;
            st.map.get_mut(&resp_a_addr).unwrap().last_tx = expired_ts;
            st.map.get_mut(&resp_a_addr).unwrap().last_rx = None;
            st.map.get_mut(&resp_b_addr).unwrap().last_tx = expired_ts;
            st.map.get_mut(&resp_b_addr).unwrap().last_rx = None;
        }

        // Send a real loopback UDP datagram from resp_a and receive it through
        // FallbackUdpSocket::poll_recv so last_rx is updated by the real rx path.
        resp_a.send(b"ttl-refresh-ping").await.unwrap();
        let mut recv_buf = [0u8; 64];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let n = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                let mut bufs = [IoSliceMut::new(&mut recv_buf)];
                fb.poll_recv(cx, &mut bufs, &mut meta)
            }),
        )
        .await
        .expect("timed out waiting for loopback UDP packet via poll_recv")
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(meta[0].addr, resp_a_addr);
        assert_eq!(&recv_buf[..meta[0].len], b"ttl-refresh-ping");

        {
            let st = fb.peers.lock().unwrap();
            assert!(
                st.map.get(&resp_a_addr).unwrap().last_rx.is_some(),
                "real poll_recv must update last_rx on resp_a"
            );
            assert!(st.map.get(&resp_b_addr).unwrap().last_rx.is_none());
        }

        // Trigger TTL eviction via a new peer insertion: resp_a must survive
        // thanks to its real poll_recv last_rx update, while resp_b is evicted.
        let peer_new: SocketAddr = "127.0.0.1:33200".parse().unwrap();
        fb.get_or_create_peer(peer_new).unwrap();
        {
            let st = fb.peers.lock().unwrap();
            assert!(
                st.map.contains_key(&resp_a_addr),
                "peer refreshed by real poll_recv must survive TTL eviction"
            );
            assert!(
                !st.map.contains_key(&resp_b_addr),
                "stale peer without rx must be evicted by TTL"
            );
            assert!(st.map.contains_key(&peer_new));
        }
    }

    #[tokio::test]
    async fn hy2_port_hopping_loopback_integration() {
        use std::sync::atomic::AtomicUsize;

        let (tcp_echo, _udp_echo) = echo_servers().await;
        let server_port = free_udp_port();
        let server_addr = SocketAddr::from(([127, 0, 0, 1], server_port));

        let server_task = tokio::spawn(serve_inbound(
            serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-hop-in",
                "listen": "127.0.0.1",
                "listen_port": server_port,
                "password": "secret",
                "obfs": {"type": "salamander", "password": "obfs-pw"}
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Userspace UDP forwarder simulating DNAT/REDIRECT on a second port:
        // forwards client <-> server_addr and counts forwarded packets.
        // Uses bind_reuse_udp + connected peer fallback when send_to gets EPERM.
        // On Linux, once a connected reply socket is bound to `fwd_addr` for
        // `client_addr`, its 4-tuple shadows the unconnected `fwd_in` socket
        // for subsequent client->forwarder datagrams, so we must also pump
        // inbound packets from that connected socket to `fwd_up`.
        struct ReplyPeer {
            addr: SocketAddr,
            sock: Arc<tokio::net::UdpSocket>,
            rx_task: tokio::task::JoinHandle<()>,
        }
        impl Drop for ReplyPeer {
            fn drop(&mut self) {
                self.rx_task.abort();
            }
        }

        let fwd_std = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let fwd_addr = fwd_std.local_addr().unwrap();
        let fwd_port = fwd_addr.port();
        let fwd_in = Arc::new(tokio::net::UdpSocket::from_std(fwd_std).unwrap());
        let fwd_up_std = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), Some(server_addr)).unwrap();
        let fwd_up = Arc::new(tokio::net::UdpSocket::from_std(fwd_up_std).unwrap());
        let fwd_count = Arc::new(AtomicUsize::new(0));
        let last_client: Arc<std::sync::Mutex<Option<SocketAddr>>> =
            Arc::new(std::sync::Mutex::new(None));

        let fwd_c2s = {
            let fwd_in = fwd_in.clone();
            let fwd_up = fwd_up.clone();
            let fwd_count = fwd_count.clone();
            let last_client = last_client.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, src)) = fwd_in.recv_from(&mut buf).await {
                    *last_client.lock().unwrap() = Some(src);
                    fwd_count.fetch_add(1, Ordering::Relaxed);
                    let _ = fwd_up.send(&buf[..n]).await;
                }
            })
        };
        let fwd_s2c = {
            let fwd_in = fwd_in.clone();
            let fwd_up = fwd_up.clone();
            let fwd_count = fwd_count.clone();
            let last_client = last_client.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut reply_peer: Option<ReplyPeer> = None;
                while let Ok(n) = fwd_up.recv(&mut buf).await {
                    let Some(client_addr) = *last_client.lock().unwrap() else {
                        continue;
                    };
                    if let Err(e) = fwd_in.send_to(&buf[..n], client_addr).await {
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            let need_new = !matches!(
                                reply_peer.as_ref(),
                                Some(peer) if peer.addr == client_addr
                            );
                            if need_new {
                                let Ok(st) = bind_reuse_udp(fwd_addr, Some(client_addr)) else {
                                    continue;
                                };
                                let Ok(s) = tokio::net::UdpSocket::from_std(st) else {
                                    continue;
                                };
                                let sock = Arc::new(s);
                                let rx_sock = sock.clone();
                                let rx_up = fwd_up.clone();
                                let rx_count = fwd_count.clone();
                                let rx_task = tokio::spawn(async move {
                                    let mut rbuf = vec![0u8; 65536];
                                    while let Ok(rn) = rx_sock.recv(&mut rbuf).await {
                                        rx_count.fetch_add(1, Ordering::Relaxed);
                                        let _ = rx_up.send(&rbuf[..rn]).await;
                                    }
                                });
                                reply_peer = Some(ReplyPeer {
                                    addr: client_addr,
                                    sock,
                                    rx_task,
                                });
                            }
                            if let Some(peer) = reply_peer.as_ref() {
                                let _ = peer.sock.send(&buf[..n]).await;
                            }
                        }
                    }
                }
            })
        };

        // Build hy2 outbound via normal parser (omitting server_port), then
        // shorten hop interval in test to observe hops quickly.
        let mut hy2 = build_hy2_outbound(
            &serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-hop-out",
                "server": "127.0.0.1",
                "server_ports": [server_port.to_string(), fwd_port.to_string()],
                "hop_interval": "5s",
                "password": "secret",
                "tls": {"insecure": true, "server_name": "localhost"},
                "obfs": {"type": "salamander", "password": "obfs-pw"}
            }),
            "hy2-hop-out".into(),
        )
        .unwrap();
        hy2.hop.as_mut().unwrap().interval = Duration::from_millis(120);
        let client: OutboundRef = Arc::new(hy2);

        // Stream 1: echo before hop.
        let mut s1 = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s1.write_all(b"before-hop").await.unwrap();
        let mut buf = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"before-hop");

        // Trigger multiple hops over time and verify echo stays alive across hops.
        for round in 0..4u8 {
            tokio::time::sleep(Duration::from_millis(160)).await;
            let msg = format!("hop-round-{round}");
            s1.write_all(msg.as_bytes()).await.unwrap();
            let mut resp = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(5), s1.read_exact(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resp, msg.as_bytes());
        }

        // Fresh stream 2 after hops on the same connection also works.
        let mut s2 = tokio::time::timeout(
            Duration::from_secs(10),
            client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .unwrap();
        s2.write_all(b"after-hop-s2").await.unwrap();
        let mut buf2 = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), s2.read_exact(&mut buf2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf2, b"after-hop-s2");

        assert!(
            fwd_count.load(Ordering::Relaxed) > 0,
            "expected UDP forwarder on second port to receive hopped packets"
        );

        fwd_c2s.abort();
        fwd_s2c.abort();
        server_task.abort();
    }

    #[test]
    fn hy2_realm_outbound_sni_defaults_to_server_url_host() {
        let ob_default = build_hy2_outbound(
            &serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-realm-sni",
                "password": "secret",
                "realm": {
                    "server_url": "https://realm.example.com:8443/sub",
                    "realm_id": "demo",
                    "stun_servers": ["127.0.0.1:3478"]
                },
                "tls": {"insecure": true}
            }),
            "hy2-realm-sni".into(),
        )
        .unwrap();
        assert_eq!(ob_default.sni, "realm.example.com");

        let ob_explicit = build_hy2_outbound(
            &serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-realm-sni-explicit",
                "password": "secret",
                "realm": {
                    "server_url": "https://realm.example.com:8443",
                    "realm_id": "demo",
                    "stun_servers": ["127.0.0.1:3478"]
                },
                "tls": {"insecure": true, "server_name": "custom.sni.test"}
            }),
            "hy2-realm-sni-explicit".into(),
        )
        .unwrap();
        assert_eq!(ob_explicit.sni, "custom.sni.test");
    }

    /// End-to-end loopback integration test for Hysteria2 Realm:
    /// fake STUN UDP server + fake rendezvous HTTP/SSE server (with path prefix)
    /// + real hy2 inbound with realm + real hy2 outbound with realm.
    /// Verifies:
    /// 1. Full flow (plain and with salamander obfs):
    ///    STUN -> register -> SSE -> connect -> punch event -> fresh STUN ->
    ///    connects/{nonce} -> UDP hole-punch -> QUIC handshake on same UDP socket ->
    ///    TCP echo + UDP echo.
    /// 2. Negative: unregistered realm -> 404 realm_not_found error surfaced.
    /// 3. Negative: wrong token -> 401 invalid_token error surfaced.
    #[tokio::test]
    async fn hy2_realm_loopback_tcp_udp_and_obfs_integration() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Spawn fake RFC 5389 STUN server on loopback (EPERM-safe reply socket).
        let stun_std = bind_reuse_udp("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let stun_addr = stun_std.local_addr().unwrap();
        let stun_sock = Arc::new(tokio::net::UdpSocket::from_std(stun_std).unwrap());
        let stun_hits = Arc::new(AtomicUsize::new(0));
        let stun_task = {
            let stun_sock = stun_sock.clone();
            let stun_hits = stun_hits.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1500];
                while let Ok((n, src)) = stun_sock.recv_from(&mut buf).await {
                    if n < 20 || buf[0..2] != [0x00, 0x01] || buf[4..8] != [0x21, 0x12, 0xA4, 0x42]
                    {
                        continue;
                    }
                    stun_hits.fetch_add(1, AtomicOrdering::Relaxed);
                    let mut resp = Vec::with_capacity(32);
                    resp.extend_from_slice(&0x0101u16.to_be_bytes());
                    resp.extend_from_slice(&12u16.to_be_bytes());
                    resp.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
                    resp.extend_from_slice(&buf[8..20]);
                    resp.extend_from_slice(&0x0020u16.to_be_bytes());
                    resp.extend_from_slice(&8u16.to_be_bytes());
                    resp.push(0);
                    resp.push(0x01);
                    let SocketAddr::V4(v4) = src else { continue };
                    resp.extend_from_slice(&(v4.port() ^ 0x2112).to_be_bytes());
                    let octs = v4.ip().octets();
                    let cookie = [0x21u8, 0x12, 0xA4, 0x42];
                    for i in 0..4 {
                        resp.push(octs[i] ^ cookie[i]);
                    }
                    if let Err(e) = stun_sock.send_to(&resp, src).await {
                        if e.kind() == io::ErrorKind::PermissionDenied {
                            if let Ok(std_reply) = bind_reuse_udp(stun_addr, Some(src)) {
                                let _ = std_reply.send(&resp);
                            }
                        }
                    }
                }
            })
        };

        // 2. Spawn fake rendezvous HTTP/SSE server implementing /prefix/v1/{id}...
        struct FakeSession {
            session_id: String,
            addresses: Vec<String>,
            sse_tx: tokio::sync::mpsc::UnboundedSender<(String, String)>,
            sse_rx: Option<tokio::sync::mpsc::UnboundedReceiver<(String, String)>>,
            pending: HashMap<String, tokio::sync::oneshot::Sender<Vec<String>>>,
        }
        struct FakeRendezvousState {
            token: String,
            prefix: String,
            realms: HashMap<String, FakeSession>,
            connects_delivered: usize,
            next_sid: u64,
        }

        let rdv_state = Arc::new(tokio::sync::Mutex::new(FakeRendezvousState {
            token: "test-realm-token".into(),
            prefix: "/custom/prefix".into(),
            realms: HashMap::new(),
            connects_delivered: 0,
            next_sid: 1,
        }));
        let rdv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rdv_addr = rdv_listener.local_addr().unwrap();

        async fn write_json_resp(
            s: &mut tokio::net::TcpStream,
            status: u16,
            reason: &str,
            body: Option<serde_json::Value>,
        ) {
            if let Some(val) = body {
                let b = serde_json::to_vec(&val).unwrap();
                let hdr = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    b.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&b).await;
            } else {
                let hdr = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(hdr.as_bytes()).await;
            }
            let _ = s.flush().await;
        }

        let rdv_task = {
            let state = rdv_state.clone();
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = rdv_listener.accept().await {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(2048);
                        let mut tmp = [0u8; 1024];
                        let header_end = loop {
                            let Ok(n) = stream.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        };
                        let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let mut lines = head_str.split("\r\n");
                        let req_line = lines.next().unwrap_or("");
                        let mut parts = req_line.split_whitespace();
                        let method = parts.next().unwrap_or("").to_string();
                        let path = parts.next().unwrap_or("").to_string();
                        let mut auth = String::new();
                        let mut content_len = 0usize;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("authorization") {
                                    auth = v.trim().to_string();
                                } else if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        let mut body = buf[header_end + 4..].to_vec();
                        while body.len() < content_len {
                            let Ok(n) = stream.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                break;
                            }
                            body.extend_from_slice(&tmp[..n]);
                        }
                        body.truncate(content_len);
                        let bearer = auth.strip_prefix("Bearer ").unwrap_or("").to_string();

                        let (expected_token, prefix) = {
                            let st = state.lock().await;
                            (st.token.clone(), st.prefix.clone())
                        };
                        let Some(rest) = path.strip_prefix(&format!("{prefix}/v1/")) else {
                            write_json_resp(
                                &mut stream,
                                404,
                                "Not Found",
                                Some(serde_json::json!({"error":"not_found","message":"unknown path"})),
                            )
                            .await;
                            return;
                        };
                        let segs: Vec<&str> = rest.split('/').collect();
                        let realm_id = segs[0].to_string();

                        match (method.as_str(), segs.as_slice()) {
                            // POST /v1/{id} -> register
                            ("POST", [_]) => {
                                if bearer != expected_token {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid realm token"})),
                                    )
                                    .await;
                                    return;
                                }
                                let req: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap_or_default();
                                let addrs: Vec<String> = req["addresses"]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|v| v.as_str().map(String::from))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let mut st = state.lock().await;
                                if st.realms.contains_key(&realm_id) {
                                    write_json_resp(
                                        &mut stream,
                                        409,
                                        "Conflict",
                                        Some(serde_json::json!({"error":"realm_taken","message":"realm already registered"})),
                                    )
                                    .await;
                                    return;
                                }
                                let sid = format!("sess-{}", st.next_sid);
                                st.next_sid += 1;
                                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                                st.realms.insert(
                                    realm_id,
                                    FakeSession {
                                        session_id: sid.clone(),
                                        addresses: addrs,
                                        sse_tx: tx,
                                        sse_rx: Some(rx),
                                        pending: HashMap::new(),
                                    },
                                );
                                drop(st);
                                write_json_resp(
                                    &mut stream,
                                    200,
                                    "OK",
                                    Some(serde_json::json!({"session_id": sid, "ttl": 60})),
                                )
                                .await;
                            }
                            // GET /v1/{id}/events -> SSE chunked stream
                            ("GET", [_, "events"]) => {
                                let rx_opt = {
                                    let mut st = state.lock().await;
                                    match st.realms.get_mut(&realm_id) {
                                        Some(s) if s.session_id == bearer => s.sse_rx.take(),
                                        _ => None,
                                    }
                                };
                                let Some(mut rx) = rx_opt else {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid session token"})),
                                    )
                                    .await;
                                    return;
                                };
                                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n";
                                if stream.write_all(hdr.as_bytes()).await.is_err() {
                                    return;
                                }
                                let _ = stream.flush().await;
                                while let Some((kind, data)) = rx.recv().await {
                                    let payload = format!("event: {kind}\ndata: {data}\n\n");
                                    let chunk = format!("{:x}\r\n{}\r\n", payload.len(), payload);
                                    if stream.write_all(chunk.as_bytes()).await.is_err() {
                                        break;
                                    }
                                    let _ = stream.flush().await;
                                }
                            }
                            // POST /v1/{id}/heartbeat
                            ("POST", [_, "heartbeat"]) => {
                                let mut st = state.lock().await;
                                let Some(sess) = st.realms.get_mut(&realm_id) else {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid session token"})),
                                    )
                                    .await;
                                    return;
                                };
                                if sess.session_id != bearer {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid session token"})),
                                    )
                                    .await;
                                    return;
                                }
                                let _ = sess
                                    .sse_tx
                                    .send(("heartbeat_ack".into(), r#"{"ttl":60}"#.into()));
                                drop(st);
                                write_json_resp(
                                    &mut stream,
                                    200,
                                    "OK",
                                    Some(serde_json::json!({"ttl": 60})),
                                )
                                .await;
                            }
                            // DELETE /v1/{id}
                            ("DELETE", [_]) => {
                                let mut st = state.lock().await;
                                let ok = st
                                    .realms
                                    .get(&realm_id)
                                    .is_some_and(|s| s.session_id == bearer);
                                if !ok {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid session token"})),
                                    )
                                    .await;
                                    return;
                                }
                                st.realms.remove(&realm_id);
                                drop(st);
                                write_json_resp(&mut stream, 204, "No Content", None).await;
                            }
                            // POST /v1/{id}/connect
                            ("POST", [_, "connect"]) => {
                                if bearer != expected_token {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid realm token"})),
                                    )
                                    .await;
                                    return;
                                }
                                let req: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap_or_default();
                                let nonce = req["nonce"].as_str().unwrap_or("").to_string();
                                let obfs = req["obfs"].as_str().unwrap_or("").to_string();
                                let client_addrs: Vec<String> = req["addresses"]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|v| v.as_str().map(String::from))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let (wait_rx, fallback_addrs) = {
                                    let mut st = state.lock().await;
                                    let Some(sess) = st.realms.get_mut(&realm_id) else {
                                        write_json_resp(
                                            &mut stream,
                                            404,
                                            "Not Found",
                                            Some(serde_json::json!({"error":"realm_not_found","message":"realm not registered"})),
                                        )
                                        .await;
                                        return;
                                    };
                                    let (tx, rx) = tokio::sync::oneshot::channel();
                                    sess.pending.insert(nonce.clone(), tx);
                                    let ev_json = serde_json::json!({
                                        "addresses": client_addrs,
                                        "nonce": nonce,
                                        "obfs": obfs,
                                    })
                                    .to_string();
                                    let _ = sess.sse_tx.send(("punch".into(), ev_json));
                                    (rx, sess.addresses.clone())
                                };
                                let server_addrs =
                                    match tokio::time::timeout(Duration::from_secs(5), wait_rx)
                                        .await
                                    {
                                        Ok(Ok(fresh)) if !fresh.is_empty() => fresh,
                                        _ => fallback_addrs,
                                    };
                                write_json_resp(
                                    &mut stream,
                                    200,
                                    "OK",
                                    Some(serde_json::json!({
                                        "addresses": server_addrs,
                                        "nonce": nonce,
                                        "obfs": obfs,
                                    })),
                                )
                                .await;
                            }
                            // POST /v1/{id}/connects/{nonce}
                            ("POST", [_, "connects", nonce]) => {
                                let req: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap_or_default();
                                let addrs: Vec<String> = req["addresses"]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|v| v.as_str().map(String::from))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let mut st = state.lock().await;
                                let Some(sess) = st.realms.get_mut(&realm_id) else {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid session token"})),
                                    )
                                    .await;
                                    return;
                                };
                                if sess.session_id != bearer {
                                    write_json_resp(
                                        &mut stream,
                                        401,
                                        "Unauthorized",
                                        Some(serde_json::json!({"error":"invalid_token","message":"invalid session token"})),
                                    )
                                    .await;
                                    return;
                                }
                                if let Some(tx) = sess.pending.remove(*nonce) {
                                    let _ = tx.send(addrs);
                                    st.connects_delivered += 1;
                                    drop(st);
                                    write_json_resp(&mut stream, 204, "No Content", None).await;
                                } else {
                                    drop(st);
                                    write_json_resp(
                                        &mut stream,
                                        404,
                                        "Not Found",
                                        Some(serde_json::json!({"error":"attempt_not_found","message":"no pending attempt"})),
                                    )
                                    .await;
                                }
                            }
                            _ => {
                                write_json_resp(
                                    &mut stream,
                                    404,
                                    "Not Found",
                                    Some(serde_json::json!({"error":"not_found","message":"unknown route"})),
                                )
                                .await;
                            }
                        }
                    });
                }
            })
        };

        let (tcp_echo, udp_echo) = echo_servers().await;
        let server_url = format!("http://{rdv_addr}/custom/prefix");

        // 3. Test both plain and salamander-obfs realm tunnels end-to-end.
        for (realm_id, obfs_val) in [
            ("realm-plain", serde_json::Value::Null),
            (
                "realm-obfs",
                serde_json::json!({"type": "salamander", "password": "realm-salamander-pw"}),
            ),
        ] {
            let mut in_cfg = serde_json::json!({
                "type": "hysteria2",
                "tag": format!("hy2-in-{realm_id}"),
                "listen": "127.0.0.1",
                "listen_port": 0,
                "password": "secret",
                "realm": {
                    "server_url": server_url,
                    "token": "test-realm-token",
                    "realm_id": realm_id,
                    "stun_servers": [stun_addr.to_string()],
                    "ip_version": 4
                }
            });
            if !obfs_val.is_null() {
                in_cfg["obfs"] = obfs_val.clone();
            }
            let server_task = tokio::spawn(serve_inbound(in_cfg, test_router()));

            // Wait until the inbound has registered AND opened its SSE stream.
            let registered = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    {
                        let st = rdv_state.lock().await;
                        if let Some(sess) = st.realms.get(realm_id) {
                            if sess.sse_rx.is_none() {
                                return;
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await;
            assert!(
                registered.is_ok(),
                "inbound {realm_id} did not register and open SSE in time"
            );

            let mut out_cfg = serde_json::json!({
                "type": "hysteria2",
                "tag": format!("hy2-out-{realm_id}"),
                "password": "secret",
                "realm": {
                    "server_url": server_url,
                    "token": "test-realm-token",
                    "realm_id": realm_id,
                    "stun_servers": [stun_addr.to_string()],
                    "ip_version": 4
                },
                "tls": {"insecure": true, "server_name": "localhost"}
            });
            if !obfs_val.is_null() {
                out_cfg["obfs"] = obfs_val.clone();
            }
            let client: OutboundRef =
                Arc::new(build_hy2_outbound(&out_cfg, format!("hy2-out-{realm_id}")).unwrap());

            // TCP echo through the realm-punched hy2 QUIC tunnel.
            let mut tcp_s = tokio::time::timeout(
                Duration::from_secs(10),
                client.dial_tcp(&Addr::Socket(tcp_echo)),
            )
            .await
            .unwrap()
            .expect("realm dial_tcp");
            let payload = format!("hello-{realm_id}");
            tcp_s.write_all(payload.as_bytes()).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(5), tcp_s.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, payload.as_bytes());

            // UDP echo through the same realm-punched hy2 QUIC tunnel.
            let udp_s = tokio::time::timeout(
                Duration::from_secs(5),
                client.dial_udp(&Addr::Socket(udp_echo)),
            )
            .await
            .unwrap()
            .expect("realm dial_udp");
            let udp_msg = format!("udp-{realm_id}");
            udp_s
                .send(&Addr::Socket(udp_echo), udp_msg.as_bytes())
                .await
                .unwrap();
            let (_, udp_got) = tokio::time::timeout(Duration::from_secs(5), udp_s.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(udp_got, udp_msg.as_bytes());

            server_task.abort();
        }

        // Verify fresh-STUN connects/{nonce} delivery actually happened for both runs.
        {
            let st = rdv_state.lock().await;
            assert!(
                st.connects_delivered >= 2,
                "expected connects/{{nonce}} deliveries >= 2, got {}",
                st.connects_delivered
            );
        }
        assert!(
            stun_hits.load(AtomicOrdering::Relaxed) >= 4,
            "expected STUN hits for server+client+fresh-STUN"
        );

        // 4. Negative test: connect to unregistered realm -> 404 realm_not_found.
        let unreg_client: OutboundRef = Arc::new(
            build_hy2_outbound(
                &serde_json::json!({
                    "type": "hysteria2",
                    "tag": "hy2-out-unreg",
                    "password": "secret",
                    "realm": {
                        "server_url": server_url,
                        "token": "test-realm-token",
                        "realm_id": "no-such-realm",
                        "stun_servers": [stun_addr.to_string()],
                        "ip_version": 4
                    },
                    "tls": {"insecure": true}
                }),
                "hy2-out-unreg".into(),
            )
            .unwrap(),
        );
        let err_unreg = tokio::time::timeout(
            Duration::from_secs(8),
            unreg_client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .err()
        .expect("unregistered realm must error");
        let err_unreg_msg = format!("{err_unreg:#}");
        assert!(
            err_unreg_msg.contains("404") && err_unreg_msg.contains("realm_not_found"),
            "unexpected unregistered realm error: {err_unreg_msg}"
        );

        // 5. Negative test: wrong token -> 401 invalid_token.
        let bad_tok_client: OutboundRef = Arc::new(
            build_hy2_outbound(
                &serde_json::json!({
                    "type": "hysteria2",
                    "tag": "hy2-out-bad-tok",
                    "password": "secret",
                    "realm": {
                        "server_url": server_url,
                        "token": "wrong-token",
                        "realm_id": "realm-plain",
                        "stun_servers": [stun_addr.to_string()],
                        "ip_version": 4
                    },
                    "tls": {"insecure": true}
                }),
                "hy2-out-bad-tok".into(),
            )
            .unwrap(),
        );
        let err_tok = tokio::time::timeout(
            Duration::from_secs(8),
            bad_tok_client.dial_tcp(&Addr::Socket(tcp_echo)),
        )
        .await
        .unwrap()
        .err()
        .expect("wrong token must error");
        let err_tok_msg = format!("{err_tok:#}");
        assert!(
            err_tok_msg.contains("401") && err_tok_msg.contains("invalid_token"),
            "unexpected wrong token error: {err_tok_msg}"
        );

        stun_task.abort();
        rdv_task.abort();
    }

    #[test]
    fn hy2_chrome_parrot_config_env_and_validation() {
        let _lock = HY2_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _sw_guard = EnvVarGuard::unset("SINGBOX_HY2_STREAM_WINDOW");
        let _cw_guard = EnvVarGuard::unset("SINGBOX_HY2_CONN_WINDOW");

        // Outbound accepts absent, null, false (parrot ON) and true (parrot OFF).
        for cfg in [
            serde_json::json!({"type": "hysteria2", "tls": {"insecure": true}}),
            serde_json::json!({"type": "hysteria2", "disable_chrome_parrot": null, "tls": {"insecure": true}}),
            serde_json::json!({"type": "hysteria2", "disable_chrome_parrot": false, "tls": {"insecure": true}}),
            serde_json::json!({"type": "hysteria2", "disable_chrome_parrot": true, "tls": {"insecure": true}}),
        ] {
            assert!(
                validate_hy2_fields(&cfg, false).is_ok(),
                "outbound validate_hy2_fields must accept {cfg}"
            );
            assert!(
                build_client_config(&cfg, "h3", "hysteria2", false).is_ok(),
                "build_client_config must accept {cfg}"
            );
        }

        // Non-bool outbound value must loud-fail.
        let bad_out = serde_json::json!({
            "type": "hysteria2",
            "disable_chrome_parrot": "false",
            "tls": {"insecure": true}
        });
        assert!(validate_hy2_fields(&bad_out, false).is_err());
        assert!(build_client_config(&bad_out, "h3", "hysteria2", false).is_err());

        // Inbound disable_chrome_parrot must still loud-fail.
        for val in [serde_json::json!(true), serde_json::json!(false)] {
            let err = validate_hy2_fields(
                &serde_json::json!({"type": "hysteria2", "disable_chrome_parrot": val}),
                true,
            )
            .expect_err("inbound disable_chrome_parrot must fail")
            .to_string();
            assert!(err.contains("disable_chrome_parrot"), "got: {err}");
        }

        // Explicit env window overrides take precedence even when Chrome parrot is ON,
        // while keeping Chrome idle/streams/MTU.
        let _sw_override = EnvVarGuard::set("SINGBOX_HY2_STREAM_WINDOW", "8388608");
        let _cw_override = EnvVarGuard::set("SINGBOX_HY2_CONN_WINDOW", "20971520");
        let cfg = serde_json::json!({"type": "hysteria2", "disable_chrome_parrot": false});
        let (t, _) = transport_config_for(&cfg, false, None).unwrap();
        let dbg = format!("{t:?}");
        assert!(
            dbg.contains("stream_receive_window: 8388608")
                && dbg.contains("receive_window: 20971520"),
            "env window override must win over Chrome windows: {dbg}"
        );
        assert!(
            dbg.contains("max_idle_timeout: Some(30000)")
                && dbg.contains("max_concurrent_bidi_streams: 100")
                && dbg.contains("max_concurrent_uni_streams: 103")
                && dbg.contains("initial_mtu: 1250")
                && dbg.contains("min_mtu: 1250"),
            "Chrome non-window transport params must stay active: {dbg}"
        );
    }

    #[tokio::test]
    async fn hy2_chrome_parrot_loopback_handshake() {
        let (tcp_echo, _udp_echo) = echo_servers().await;
        let port = free_udp_port();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();

        let server_task = tokio::spawn(serve_inbound(
            serde_json::json!({
                "type": "hysteria2",
                "tag": "hy2-parrot-in",
                "listen": "127.0.0.1",
                "listen_port": port,
                "password": "parrot-secret",
                "tls": {
                    "enabled": true,
                    "server_name": "localhost",
                    "certificate": cert_pem,
                    "key": key_pem
                }
            }),
            test_router(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        for (label, extra, payload) in [
            ("default_on", None, b"parrot-default!!"),
            ("explicit_on", Some(false), b"parrot-explicit!"),
            ("disabled", Some(true), b"parrot-disabled!"),
        ] {
            let mut out_cfg = serde_json::json!({
                "type": "hysteria2",
                "tag": format!("hy2-parrot-{label}"),
                "server": "127.0.0.1",
                "server_port": port,
                "password": "parrot-secret",
                "tls": {
                    "enabled": true,
                    "insecure": false,
                    "server_name": "localhost",
                    "certificate": cert_pem
                }
            });
            if let Some(disabled) = extra {
                out_cfg["disable_chrome_parrot"] = serde_json::json!(disabled);
            }
            let ob = build_outbound(&out_cfg).unwrap().unwrap();
            let mut s = tokio::time::timeout(
                Duration::from_secs(10),
                ob.dial_tcp(&Addr::Socket(tcp_echo)),
            )
            .await
            .unwrap_or_else(|_| panic!("{label}: dial_tcp timed out"))
            .unwrap_or_else(|e| panic!("{label}: dial_tcp failed: {e}"));
            s.write_all(payload).await.unwrap();
            let mut got = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got.as_slice(), payload, "{label}: echo mismatch");
        }

        server_task.abort();
    }
}

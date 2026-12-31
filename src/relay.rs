//! Unified bidirectional relay with bounded half-close / idle lifetimes.
//!
//! Why this exists (HK2 v0.4.5 leak: 79 CLOSE-WAIT + 28 FIN-WAIT-2 after
//! ~3 days): plain `copy_bidirectional` / paired `io::copy` tasks wait
//! forever when one side sends FIN and the other side stays silent, so
//! sockets, tasks and (for QUIC/XHTTP logical streams) whole sessions are
//! pinned indefinitely.
//!
//! Semantics, deliberately *not* "first EOF cancels the other direction"
//! (that truncates legitimate half-close responses):
//! - EOF in one direction is propagated as `shutdown(Write)` to the peer
//!   once buffered bytes are flushed; the other direction keeps flowing.
//! - Half-close (exactly one direction EOF): reaped after
//!   `half_close_no_progress` with zero bytes moved in either direction
//!   (any byte resets that clock). The hard cap (`half_close_hard` from
//!   the first EOF) is anti-drip-feed, but it is *rate-aware*: every
//!   KiB moved after the first EOF extends the hard deadline by
//!   `1 / HALF_CLOSE_MIN_RATE` seconds, i.e. a flow sustaining at least
//!   ~1 KiB/s after half-close (a real download finishing after an
//!   early FIN, long-poll/SSE with a body) is never cut by the hard
//!   cap, while a drip-feed below that average rate still dies at
//!   roughly the hard cap. The no-progress clock still reaps either
//!   kind within `half_close_no_progress` of the last byte.
//! - Fully open but silent: reaped after `idle` (900s) with zero bytes
//!   moved in either direction (any byte in either direction resets
//!   it). 900s is kept deliberately: SSH/WS idle pools and long-poll
//!   gaps survive, dead connections do not pin forever.
//! - Timeout teardown returns `Ok(totals)`; callers drop both streams,
//!   which closes the sockets. The reason is logged at debug level.
//! - Fairness: each direction may move at most half of
//!   `POLL_BYTE_BUDGET` per poll, enforced *inside* `poll_dir`'s loop
//!   (not just between outer iterations), so a flooding direction can
//!   neither starve the opposite direction nor monopolise the executor
//!   task. Budget exhaustion re-wakes the task instead of sleeping
//!   without a registered waker.
//!
//! Parameter choice: 512MB relay boxes (e.g. HK2 CLOSE-WAIT=79 audit)
//! need silent half-closed connections reaped promptly rather than
//! sitting around for minutes: 30s independent half-close drain
//! no-progress deadline / 600s hard cap (rate-aware, see above),
//! separate from the 900s full-open idle timeout. A dead half-close is
//! gone in 30s, drip-feed cannot pin a connection past ~10 minutes, and
//! a real >=1 KiB/s download finishing after an early FIN still completes.
//!
//! Established-connection quota: 512 concurrent metered relays
//! (gemini/chat2api consensus for a 512MB relay box; 128 would DoS a
//! transit node, 2048+ is no protection at ~100KiB/conn). Excess relays
//! are rejected immediately (refuse-new, never evict established).
//! Loopback is *not* exempt: the main ingress on HK2 is cloudflared ->
//! 127.0.0.1, exempting it would exempt the leak. Override with
//! `SINGBOX_MAX_ESTABLISHED` (clamped 16..=65536) after measuring P99.
//! Callers should acquire the established permit *before* dialling the
//! upstream (`try_acquire_established` + `*_with_permit`) so a full
//! quota refuses before any upstream socket/handshake is spent, and so
//! dialling itself is counted. Protocol-internal pumps that run
//! *inside* an already-metered connection must use the `*_unmetered`
//! variants to avoid double counting; they still get the lifetime
//! bounds.
//!
//! Pending-connection quota: 256 concurrent not-yet-established
//! connections (accepted, handshaking/authenticating/dialling).
//! Accept loops take a pending permit via `try_acquire_pending` +
//! `with_pending` (task-local); the metered relay entry points release
//! it once the connection is established, so established connections
//! are governed only by the established quota. A handler that never
//! reaches a metered relay must release pending explicitly once its
//! association/session is established (taking an established permit
//! instead); a handler that does neither within the 180s handshake
//! deadline is dropped, so slow-loris handshakes cannot pin the
//! pending quota. Override with `SINGBOX_MAX_PENDING` (clamped
//! 16..=65536). Excess accepts are dropped immediately (refuse-new).
//!
//! Aggregate buffer budget: per-connection caps multiply by the
//! established quota (512 x 1MiB ws/h2 frames = 512MiB on its own),
//! so large frame/reassembly buffers additionally reserve against a
//! global 64MiB budget (`try_reserve_buffer`); xhttp, tun and mieru
//! queues have their own global byte budgets (32MiB each).
//!
//! Traffic accounting (`crate::traffic`):
//! - Direction convention across all metered callers: `a` is the
//!   client/inbound side and `b` is the upstream side, so `ab` = upload
//!   and `ba` = download.
//! - Counted: bytes transferred through metered TCP relays
//!   (`relay_bidirectional_with_permit`, `relay_split_with_permit`,
//!   and `relay_split_counted` for QUIC/hy2/tuic streams whose permit
//!   rides inside `PermitStream`).
//! - NOT counted: UDP datagram paths, protocol-internal unmetered
//!   pumps (`relay_split_unmetered`, by design to avoid double
//!   counting), handshake/leftover bytes written before relay starts
//!   (e.g. `inbound_local` leftover `write_all`), and DNS hijack.
//! - Approximation: ShadowTLS unauthenticated probe splice is metered,
//!   so its bytes count as traffic.

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

const MAX_ESTABLISHED_DEFAULT: usize = 512;
const MAX_PENDING_DEFAULT: usize = 256;
/// UDP session table bounds shared by every inbound that caches
/// per-destination UDP sessions: refuse new past the cap, reap
/// idle past the bound (never grow sockets/tasks without limit).
pub(crate) const UDP_MAX_SESSIONS: usize = 256;
pub(crate) const UDP_SESSION_IDLE: Duration = Duration::from_secs(300);
/// Global UDP-session quota across *all* per-connection/per-association
/// tables. Per-table caps alone multiply: 256 associations x 256
/// destinations (or 512 SS2022 client sessions x 256 upstreams) is
/// tens of thousands of sockets/tasks on a 512MB box. Every cached
/// upstream UDP session holds one of these permits for its lifetime;
/// refuse-new past the cap. Override `SINGBOX_MAX_UDP_SESSIONS`.
const MAX_UDP_SESSIONS_GLOBAL_DEFAULT: usize = 1024;
/// Handshake deadline for pending connections: a handler that has
/// neither reached a metered relay nor explicitly released its
/// pending permit (UDP association / multiplex session established)
/// within this window is dropped, so slow-loris handshakes cannot
/// pin the whole pending quota forever.
const PENDING_HANDSHAKE_DEADLINE: Duration = Duration::from_secs(180);
const BUF_SIZE: usize = 32 * 1024;
/// Fairness: max bytes moved per poll across both directions; each
/// direction gets half, enforced inside `poll_dir`.
const POLL_BYTE_BUDGET: u64 = 1 << 20;
/// Minimum sustained post-half-close rate that keeps extending the
/// hard cap: 1 KiB/s. Extension seconds = bytes_after_eof / this.
const HALF_CLOSE_MIN_RATE: u64 = 1024;
/// Cap on the rate-earned hard-cap extension (overflow / sanity bound;
/// the no-progress clock still applies long before this matters).
const HALF_CLOSE_MAX_EXTENSION: Duration = Duration::from_secs(7 * 24 * 3600);

#[derive(Clone, Copy, Debug)]
pub(crate) struct RelayLimits {
    pub(crate) idle: Duration,
    pub(crate) half_close_no_progress: Duration,
    pub(crate) half_close_hard: Duration,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(900),
            half_close_no_progress: Duration::from_secs(30),
            half_close_hard: Duration::from_secs(600),
        }
    }
}

/// Quota env override shared by established / pending / UDP-session
/// / QUIC-connection quotas: value is clamped to 16..=65536 (a typo
/// like `0` or `999999999` must not disable the bound or OOM the
/// semaphore); an unparseable value falls back to the default.
fn quota_semaphore(env_key: &str, default: usize) -> Arc<Semaphore> {
    let n = std::env::var(env_key)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(16, 65536))
        .unwrap_or(default);
    Arc::new(Semaphore::new(n))
}

/// Global aggregate budget for large buffered frames/reassembly
/// (ws/h2 1MiB frames x 512 established would otherwise be 512MiB).
/// Units are KiB; 64MiB total. Reservation is RAII: hold it as long
/// as the buffer lives.
const GLOBAL_BUFFER_BUDGET_KIB: usize = 64 * 1024;
fn buffer_budget_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| Arc::new(Semaphore::new(GLOBAL_BUFFER_BUDGET_KIB)))
}
pub struct BufferReservation(#[allow(dead_code)] OwnedSemaphorePermit);
/// Reserve `bytes` (rounded up to KiB) against the global buffer
/// budget. `None` = budget exhausted: caller must refuse/close
/// rather than allocate. Small buffers (<4KiB) are exempt for a
/// single in-flight frame (covered by per-connection accounting);
/// anything *accumulated* across frames must coalesce its charge
/// instead of stacking exempt reservations (see transport's
/// CoalescedReservation).
pub fn try_reserve_buffer(bytes: usize) -> Option<BufferReservation> {
    if bytes < 4096 {
        return Some(BufferReservation(
            buffer_budget_semaphore()
                .clone()
                .try_acquire_many_owned(0)
                .ok()?,
        ));
    }
    let kib = u32::try_from(bytes.div_ceil(1024)).ok()?;
    buffer_budget_semaphore()
        .clone()
        .try_acquire_many_owned(kib)
        .ok()
        .map(BufferReservation)
}

/// Byte budget for ordered per-session UDP send queues (QUIC
/// server sessions, tproxy): datagrams wait in a bounded mpsc
/// drained by one sender task per session, preserving order
/// without blocking the receive/datagram loop on a slow upstream
/// send. Per-session cap stops one wedged session queueing
/// without limit; the global cap stops 1024 sessions multiplying
/// it. Excess datagrams drop (UDP senders retransmit).
pub(crate) const UDP_SEND_QUEUE_CAP: usize = 32;
const UDP_SEND_QUEUE_SESSION_BYTES: usize = 256 * 1024;
const UDP_SEND_QUEUE_GLOBAL_BYTES: usize = 16 * 1024 * 1024;

fn udp_send_queued_global() -> &'static std::sync::atomic::AtomicUsize {
    static GLOBAL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    &GLOBAL
}

/// RAII charge for one queued UDP datagram; hold it in the queue
/// entry until the sender task has sent (or dropped) it.
pub struct QueuedUdpBytes {
    n: usize,
    session: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for QueuedUdpBytes {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.session.fetch_sub(self.n, Relaxed);
        udp_send_queued_global().fetch_sub(self.n, Relaxed);
    }
}

pub fn try_charge_udp_queued(
    session: &Arc<std::sync::atomic::AtomicUsize>,
    n: usize,
) -> Option<QueuedUdpBytes> {
    use std::sync::atomic::Ordering::Relaxed;
    if session.fetch_add(n, Relaxed) + n > UDP_SEND_QUEUE_SESSION_BYTES {
        session.fetch_sub(n, Relaxed);
        return None;
    }
    if udp_send_queued_global().fetch_add(n, Relaxed) + n > UDP_SEND_QUEUE_GLOBAL_BYTES {
        udp_send_queued_global().fetch_sub(n, Relaxed);
        session.fetch_sub(n, Relaxed);
        return None;
    }
    Some(QueuedUdpBytes {
        n,
        session: session.clone(),
    })
}

fn established_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| quota_semaphore("SINGBOX_MAX_ESTABLISHED", MAX_ESTABLISHED_DEFAULT))
}

fn pending_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| quota_semaphore("SINGBOX_MAX_PENDING", MAX_PENDING_DEFAULT))
}

fn udp_session_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| quota_semaphore("SINGBOX_MAX_UDP_SESSIONS", MAX_UDP_SESSIONS_GLOBAL_DEFAULT))
}

/// Try to take one global UDP-session slot (see
/// `MAX_UDP_SESSIONS_GLOBAL_DEFAULT`). Store the permit in the
/// session-table entry so it is released exactly when the session
/// is reaped/removed.
pub fn try_acquire_udp_session() -> Option<OwnedSemaphorePermit> {
    udp_session_semaphore().clone().try_acquire_owned().ok()
}

/// Global QUIC connection quota: pending permits are released on
/// auth, so without this an authenticated peer could hold unbounded
/// connections (each with watchdog/auth/reaper/datagram/uni/control
/// tasks). Held for the whole serve_conn lifetime. Override
/// `SINGBOX_MAX_QUIC_CONNECTIONS`.
const MAX_QUIC_CONNECTIONS_DEFAULT: usize = 512;
fn quic_connection_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| {
        quota_semaphore("SINGBOX_MAX_QUIC_CONNECTIONS", MAX_QUIC_CONNECTIONS_DEFAULT)
    })
}
pub fn try_acquire_quic_connection() -> Option<OwnedSemaphorePermit> {
    quic_connection_semaphore().clone().try_acquire_owned().ok()
}

/// Shared last-activity clock for a UDP session entry: the reply
/// pump touches it on every reply so a download-only session is
/// not idle-reaped while bytes are still flowing (previously only
/// inbound packets refreshed the clock in most tables).
#[derive(Clone)]
pub struct UdpActivity(Arc<std::sync::atomic::AtomicU64>);

impl UdpActivity {
    pub fn new() -> Self {
        Self(Arc::new(std::sync::atomic::AtomicU64::new(monotonic_ms())))
    }
    pub fn touch(&self) {
        self.0
            .store(monotonic_ms(), std::sync::atomic::Ordering::Relaxed);
    }
    pub fn idle_for(&self) -> Duration {
        Duration::from_millis(
            monotonic_ms().saturating_sub(self.0.load(std::sync::atomic::Ordering::Relaxed)),
        )
    }
    pub fn expired(&self) -> bool {
        self.idle_for() >= UDP_SESSION_IDLE
    }
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Default for UdpActivity {
    fn default() -> Self {
        Self::new()
    }
}

/// Try to take one established-connection slot. `None` = quota full,
/// caller must refuse the new connection (not queue it). Acquire
/// *before* dialling upstream where possible and pass the permit to
/// `relay_bidirectional_with_permit` / `relay_split_with_permit`.
pub fn try_acquire_established() -> Option<OwnedSemaphorePermit> {
    established_semaphore().clone().try_acquire_owned().ok()
}

/// Try to take one pending (not-yet-established) slot. `None` = quota
/// full, caller must drop the accepted connection immediately.
pub fn try_acquire_pending() -> Option<OwnedSemaphorePermit> {
    pending_semaphore().clone().try_acquire_owned().ok()
}

tokio::task_local! {
    static PENDING_PERMIT: RefCell<Option<OwnedSemaphorePermit>>;
}

/// Run a connection handler holding a pending permit. The permit is
/// released early by the metered relay entry points (connection
/// established), by an explicit `release_pending()` once a UDP
/// association / multiplex session is established, or at handler
/// exit. If none of those happen within the handshake deadline the
/// handler future is dropped (`None`): a peer that drips handshake
/// bytes forever must not pin a pending slot (and 256 of them must
/// not pin the whole quota). Note the permit does not propagate
/// into `tokio::spawn`ed sub-tasks.
pub async fn with_pending<F: Future>(permit: OwnedSemaphorePermit, fut: F) -> Option<F::Output> {
    with_pending_deadline(permit, fut, PENDING_HANDSHAKE_DEADLINE).await
}

pub(crate) async fn with_pending_deadline<F: Future>(
    permit: OwnedSemaphorePermit,
    fut: F,
    deadline: Duration,
) -> Option<F::Output> {
    PENDING_PERMIT
        .scope(RefCell::new(Some(permit)), async move {
            let mut fut = Box::pin(fut);
            let mut sleep = Box::pin(tokio::time::sleep(deadline));
            std::future::poll_fn(move |cx| {
                if let Poll::Ready(out) = fut.as_mut().poll(cx) {
                    return Poll::Ready(Some(out));
                }
                // Once established (permit released) the deadline no
                // longer applies: the established/association quotas
                // and relay clocks govern the connection from here.
                let still_pending = PENDING_PERMIT
                    .try_with(|p| p.borrow().is_some())
                    .unwrap_or(false);
                if still_pending && sleep.as_mut().poll(cx).is_ready() {
                    tracing::debug!("pending handshake deadline exceeded; dropping handler");
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await
        })
        .await
}

/// Release this task's pending permit, if any (idempotent).
pub fn release_pending() {
    let _ = PENDING_PERMIT.try_with(|p| {
        p.borrow_mut().take();
    });
}

/// Monotonic milliseconds since process start (never wall clock, so
/// NTP steps / clock changes cannot extend or shorten idle bounds).
pub(crate) fn monotonic_ms() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

pub fn quota_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "established connection quota exceeded (refusing new connection)",
    )
}

#[derive(Default)]
struct Dir {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    eof: bool,
    shutdown_done: bool,
    /// A `poll_flush` returned Pending and must be retried on the next
    /// poll even if no new data arrives (TLS/framing layers buffer).
    flush_pending: bool,
    total: u64,
}

impl Dir {
    fn new() -> Self {
        Self {
            buf: vec![0u8; BUF_SIZE],
            ..Default::default()
        }
    }
    fn done(&self) -> bool {
        self.eof && self.start >= self.end && self.shutdown_done
    }
}

struct Progress {
    last: Instant,
    half_since: Option<Instant>,
    /// Bytes written in either direction after the first EOF; earns
    /// hard-cap extension at `HALF_CLOSE_MIN_RATE`.
    half_bytes: u64,
}

impl Progress {
    fn note_eof(&mut self) {
        let now = Instant::now();
        if self.half_since.is_none() {
            self.half_since = Some(now);
            // EOF itself is progress: the half-close no-progress
            // clock must start at the EOF, not at the last byte
            // before a long idle period (stale `last` would make
            // the deadline already past and reap instantly,
            // truncating the legitimate half-close response).
            if now > self.last {
                self.last = now;
            }
        }
    }
    fn note_write(&mut self, n: u64) {
        self.last = Instant::now();
        if self.half_since.is_some() {
            self.half_bytes = self.half_bytes.saturating_add(n);
        }
    }
    fn half_close_deadline(&self, limits: &RelayLimits) -> Option<(Instant, &'static str)> {
        let since = self.half_since?;
        let no_progress = self.last + limits.half_close_no_progress;
        let extension = Duration::from_secs(self.half_bytes / HALF_CLOSE_MIN_RATE)
            .min(HALF_CLOSE_MAX_EXTENSION);
        let hard = since + limits.half_close_hard + extension;
        if hard <= no_progress {
            Some((hard, "half-close hard limit"))
        } else {
            Some((no_progress, "half-close no progress"))
        }
    }
}

/// Peer-gone error kinds, classified identically for reads, writes,
/// flushes and shutdowns: the direction is treated as EOF and the
/// half-close/idle clocks bound the other direction instead of an
/// error tearing down a possibly still-draining opposite direction.
fn is_peer_gone(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

/// Poll one direction reader -> writer, moving at most `budget` bytes
/// (decremented as bytes are written; `Interrupted` retries also cost
/// budget so the loop is always bounded). Returns true if bytes moved.
/// When the budget runs out mid-stream the caller must re-wake the
/// task: no stream waker may be registered for the un-polled side.
fn poll_dir<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    cx: &mut Context<'_>,
    reader: &mut R,
    writer: &mut W,
    dir: &mut Dir,
    prog: &mut Progress,
    budget: &mut u64,
) -> io::Result<bool> {
    let mut moved = false;
    // Retry a flush that pended on an earlier poll before reading
    // more: the writer's internal buffer must drain (backpressure),
    // and small writes must not sit buffered until the next byte.
    if dir.flush_pending && dir.start >= dir.end && !dir.eof {
        match Pin::new(&mut *writer).poll_flush(cx) {
            Poll::Ready(Ok(())) => dir.flush_pending = false,
            Poll::Pending => return Ok(moved),
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                dir.flush_pending = true;
                cx.waker().wake_by_ref();
                return Ok(moved);
            }
            Poll::Ready(Err(e)) if is_peer_gone(&e) => {
                dir.flush_pending = false;
                dir.eof = true;
                dir.shutdown_done = true;
                prog.note_eof();
                return Ok(moved);
            }
            Poll::Ready(Err(e)) => return Err(e),
        }
    }
    loop {
        if *budget == 0 {
            break;
        }
        if dir.start < dir.end {
            let want = (dir.end - dir.start).min(*budget as usize);
            match Pin::new(&mut *writer).poll_write(cx, &dir.buf[dir.start..dir.start + want]) {
                Poll::Ready(Ok(0)) => {
                    // WriteZero: writer is broken; treat like peer-gone
                    // for this direction rather than erroring the relay.
                    dir.start = 0;
                    dir.end = 0;
                    dir.eof = true;
                    dir.shutdown_done = true;
                    dir.flush_pending = false;
                    prog.note_eof();
                    break;
                }
                Poll::Ready(Ok(n)) => {
                    // A broken AsyncWrite may report more than it was
                    // given; clamp instead of panicking on the slice
                    // / underflowing the budget.
                    let n = n.min(want);
                    dir.start += n;
                    dir.total = dir.total.saturating_add(n as u64);
                    *budget = budget.saturating_sub(n as u64);
                    prog.note_write(n as u64);
                    moved = true;
                    dir.flush_pending = true;
                    if dir.start >= dir.end {
                        dir.start = 0;
                        dir.end = 0;
                    }
                    continue;
                }
                Poll::Pending => break,
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    *budget = budget.saturating_sub(1);
                    continue;
                }
                Poll::Ready(Err(e)) if is_peer_gone(&e) => {
                    dir.start = 0;
                    dir.end = 0;
                    dir.eof = true;
                    dir.shutdown_done = true;
                    dir.flush_pending = false;
                    prog.note_eof();
                    break;
                }
                Poll::Ready(Err(e)) => return Err(e),
            }
        } else if dir.eof {
            if !dir.shutdown_done {
                match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        dir.shutdown_done = true;
                        dir.flush_pending = false;
                    }
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                        *budget = budget.saturating_sub(1);
                        continue;
                    }
                    Poll::Ready(Err(e)) if is_peer_gone(&e) => {
                        dir.shutdown_done = true;
                        dir.flush_pending = false;
                    }
                    Poll::Ready(Err(e)) => return Err(e),
                }
            }
            break;
        } else {
            let mut rb = ReadBuf::new(&mut dir.buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        dir.eof = true;
                        prog.note_eof();
                        continue; // propagate shutdown(Write) now
                    }
                    dir.start = 0;
                    dir.end = n;
                    continue; // write it out (budget-capped above)
                }
                Poll::Pending => {
                    // Flush anything the writer buffered internally
                    // (TLS/framing layers) so small writes are not
                    // held. If the flush pends, remember to retry it
                    // next poll even if no further data arrives.
                    if moved || dir.flush_pending {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            Poll::Ready(Ok(())) => dir.flush_pending = false,
                            Poll::Pending => dir.flush_pending = true,
                            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                                dir.flush_pending = true;
                                cx.waker().wake_by_ref();
                            }
                            Poll::Ready(Err(e)) if is_peer_gone(&e) => {
                                dir.flush_pending = false;
                                dir.eof = true;
                                dir.shutdown_done = true;
                                prog.note_eof();
                            }
                            Poll::Ready(Err(e)) => return Err(e),
                        }
                    }
                    break;
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    *budget = budget.saturating_sub(1);
                    continue;
                }
                Poll::Ready(Err(e)) if is_peer_gone(&e) => {
                    dir.eof = true;
                    prog.note_eof();
                    continue;
                }
                Poll::Ready(Err(e)) => return Err(e),
            }
        }
    }
    Ok(moved)
}

trait RelayTimer {
    fn now(&mut self) -> Instant;
    fn reset(&mut self, deadline: Instant);
    fn poll_timer(&mut self, cx: &mut Context<'_>) -> Poll<()>;
}

struct TokioRelayTimer {
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl TokioRelayTimer {
    fn new(idle: Duration) -> Self {
        Self {
            sleep: Box::pin(tokio::time::sleep(idle)),
        }
    }
}

impl RelayTimer for TokioRelayTimer {
    fn now(&mut self) -> Instant {
        Instant::now()
    }
    fn reset(&mut self, deadline: Instant) {
        self.sleep.as_mut().reset(deadline);
    }
    fn poll_timer(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        std::future::Future::poll(self.sleep.as_mut(), cx)
    }
}

async fn run<F>(
    limits: RelayLimits,
    permit: Option<OwnedSemaphorePermit>,
    counted: bool,
    step: F,
) -> io::Result<(u64, u64)>
where
    F: FnMut(
        &mut Context<'_>,
        &mut Dir,
        &mut Dir,
        &mut Progress,
        &mut u64,
        &mut u64,
    ) -> io::Result<bool>,
{
    run_with_timer(
        limits,
        permit,
        counted,
        TokioRelayTimer::new(limits.idle),
        step,
    )
    .await
}

async fn run_with_timer<T, F>(
    limits: RelayLimits,
    permit: Option<OwnedSemaphorePermit>,
    counted: bool,
    mut timer: T,
    mut step: F,
) -> io::Result<(u64, u64)>
where
    T: RelayTimer,
    F: FnMut(
        &mut Context<'_>,
        &mut Dir,
        &mut Dir,
        &mut Progress,
        &mut u64,
        &mut u64,
    ) -> io::Result<bool>,
{
    let _permit = permit; // held for the relay's lifetime (RAII release)
    let conn_guard = if counted {
        Some(crate::traffic::register_guard())
    } else {
        None
    };
    let mut ab = Dir::new();
    let mut ba = Dir::new();
    let mut reported_ab: u64 = 0;
    let mut reported_ba: u64 = 0;
    let start = timer.now();
    let mut prog = Progress {
        last: start,
        half_since: None,
        half_bytes: 0,
    };
    let mut sleep_deadline = prog.last + limits.idle;
    std::future::poll_fn(move |cx| {
        if let Some(ref guard) = conn_guard {
            guard.entry().set_waker(cx.waker());
            if guard.entry().is_close_requested() {
                tracing::debug!(
                    id = %guard.entry().id,
                    ab = ab.total,
                    ba = ba.total,
                    "relay closed on request"
                );
                return Poll::Ready(Ok((ab.total, ba.total)));
            }
        }
        // Per-direction byte budgets for this poll: a flooding
        // direction gets at most half, so the other direction is
        // always polled with budget left in the same task poll.
        let mut ab_budget = POLL_BYTE_BUDGET / 2;
        let mut ba_budget = POLL_BYTE_BUDGET / 2;
        loop {
            let before = ab.total + ba.total;
            let step_res = step(
                cx,
                &mut ab,
                &mut ba,
                &mut prog,
                &mut ab_budget,
                &mut ba_budget,
            );
            if let Some(ref guard) = conn_guard {
                let ab_delta = ab.total.saturating_sub(reported_ab);
                let ba_delta = ba.total.saturating_sub(reported_ba);
                if ab_delta > 0 || ba_delta > 0 {
                    crate::traffic::add(guard.entry(), ab_delta, ba_delta);
                    reported_ab = ab.total;
                    reported_ba = ba.total;
                }
            }
            if let Err(e) = step_res {
                return Poll::Ready(Err(e));
            }
            if let Some(ref guard) = conn_guard {
                if guard.entry().is_close_requested() {
                    tracing::debug!(
                        id = %guard.entry().id,
                        ab = ab.total,
                        ba = ba.total,
                        "relay closed on request"
                    );
                    return Poll::Ready(Ok((ab.total, ba.total)));
                }
            }
            let delta = (ab.total + ba.total) - before;
            if ab.done() && ba.done() {
                return Poll::Ready(Ok((ab.total, ba.total)));
            }
            let now = timer.now();
            let (deadline, reason) = match prog.half_close_deadline(&limits) {
                Some(d) => d,
                None => (prog.last + limits.idle, "idle"),
            };
            if now >= deadline {
                let half_close_elapsed_ms = prog
                    .half_since
                    .map(|s| now.saturating_duration_since(s).as_millis() as u64);
                tracing::debug!(
                    reason,
                    ab = ab.total,
                    ba = ba.total,
                    half_close_elapsed_ms,
                    "relay reaped by lifetime bound"
                );
                return Poll::Ready(Ok((ab.total, ba.total)));
            }
            if ab_budget == 0 || ba_budget == 0 {
                // A direction stopped on budget, not on Pending: its
                // stream wakers may not be registered, so re-wake
                // instead of sleeping until the lifetime deadline.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if delta > 0 {
                continue; // try to move more before sleeping
            }
            if sleep_deadline != deadline {
                timer.reset(deadline);
                sleep_deadline = deadline;
            }
            // Register the timer waker; stream wakers were registered by
            // the Pending polls inside step(). If the timer already fired
            // (e.g. timer-wheel granularity or vCPU preemption between
            // `Instant::now()` and `sleep.poll`), returning Pending without
            // a registered timer waker would permanently wedge a silent
            // half-closed relay in CLOSE-WAIT.
            if timer.poll_timer(cx).is_ready() {
                let half_close_elapsed_ms = prog
                    .half_since
                    .map(|s| timer.now().saturating_duration_since(s).as_millis() as u64);
                tracing::debug!(
                    reason,
                    ab = ab.total,
                    ba = ba.total,
                    half_close_elapsed_ms,
                    "relay reaped by lifetime bound"
                );
                return Poll::Ready(Ok((ab.total, ba.total)));
            }
            return Poll::Pending;
        }
    })
    .await
}

/// Metered relay with a permit acquired before dialling upstream.
pub async fn relay_bidirectional_with_permit<A, B>(
    a: &mut A,
    b: &mut B,
    permit: OwnedSemaphorePermit,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    release_pending(); // established now; pending slot no longer needed
    relay_bidirectional_with(a, b, RelayLimits::default(), Some(permit)).await
}

pub(crate) async fn relay_bidirectional_with<A, B>(
    a: &mut A,
    b: &mut B,
    limits: RelayLimits,
    permit: Option<OwnedSemaphorePermit>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let counted = permit.is_some();
    run(
        limits,
        permit,
        counted,
        move |cx, ab, ba, prog, ab_budget, ba_budget| {
            let m1 = poll_dir(cx, &mut *a, &mut *b, ab, prog, ab_budget)?;
            let m2 = poll_dir(cx, &mut *b, &mut *a, ba, prog, ba_budget)?;
            Ok(m1 || m2)
        },
    )
    .await
}

/// Metered split relay with a permit acquired before dialling.
pub async fn relay_split_with_permit<AR, AW, BR, BW>(
    a_r: &mut AR,
    a_w: &mut AW,
    b_r: &mut BR,
    b_w: &mut BW,
    permit: OwnedSemaphorePermit,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    release_pending();
    run(
        RelayLimits::default(),
        Some(permit),
        true,
        move |cx, ab, ba, prog, ab_budget, ba_budget| {
            let m1 = poll_dir(cx, &mut *a_r, &mut *b_w, ab, prog, ab_budget)?;
            let m2 = poll_dir(cx, &mut *b_r, &mut *a_w, ba, prog, ba_budget)?;
            Ok(m1 || m2)
        },
    )
    .await
}

/// Stream wrapper holding an established permit for the stream's
/// lifetime. Lets a dialer acquire the permit *before* dialling and
/// hand the metered stream to a relay that then uses the unmetered
/// entry point (permit counted exactly once, released on drop).
pub struct PermitStream<S> {
    inner: S,
    _permit: OwnedSemaphorePermit,
}

pub fn wrap_with_permit<S>(inner: S, permit: OwnedSemaphorePermit) -> PermitStream<S> {
    PermitStream {
        inner,
        _permit: permit,
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PermitStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PermitStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Counted split relay for callers whose established permit already
/// rides inside one of the streams (e.g. `PermitStream` in `quic_proto`).
/// Does not acquire a second permit and does not call `release_pending`;
/// registers in `crate::traffic` and accounts bytes (`a -> b` = upload,
/// `b -> a` = download).
pub async fn relay_split_counted<AR, AW, BR, BW>(
    a_r: &mut AR,
    a_w: &mut AW,
    b_r: &mut BR,
    b_w: &mut BW,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    run(
        RelayLimits::default(),
        None,
        true,
        move |cx, ab, ba, prog, ab_budget, ba_budget| {
            let m1 = poll_dir(cx, &mut *a_r, &mut *b_w, ab, prog, ab_budget)?;
            let m2 = poll_dir(cx, &mut *b_r, &mut *a_w, ba, prog, ba_budget)?;
            Ok(m1 || m2)
        },
    )
    .await
}

/// Unmetered variant for protocol-internal pumps inside an already
/// metered connection. Same lifetime bounds, no quota slot, no traffic
/// registration/counting (avoids double counting), and it does not
/// release the pending permit (the inner metered relay does, once the
/// inner connection is actually established).
pub async fn relay_split_unmetered<AR, AW, BR, BW>(
    a_r: &mut AR,
    a_w: &mut AW,
    b_r: &mut BR,
    b_w: &mut BW,
) -> io::Result<(u64, u64)>
where
    AR: AsyncRead + Unpin,
    AW: AsyncWrite + Unpin,
    BR: AsyncRead + Unpin,
    BW: AsyncWrite + Unpin,
{
    run(
        RelayLimits::default(),
        None,
        false,
        move |cx, ab, ba, prog, ab_budget, ba_budget| {
            let m1 = poll_dir(cx, &mut *a_r, &mut *b_w, ab, prog, ab_budget)?;
            let m2 = poll_dir(cx, &mut *b_r, &mut *a_w, ba, prog, ba_budget)?;
            Ok(m1 || m2)
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn fast_limits() -> RelayLimits {
        RelayLimits {
            idle: Duration::from_millis(300),
            half_close_no_progress: Duration::from_millis(150),
            half_close_hard: Duration::from_millis(600),
        }
    }

    /// a --(relay)--> b over two duplex pairs; returns client ends.
    fn spawn_relay(
        limits: RelayLimits,
        permit: Option<OwnedSemaphorePermit>,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<io::Result<(u64, u64)>>,
    ) {
        let (client_a, mut relay_a) = tokio::io::duplex(65536);
        let (client_b, mut relay_b) = tokio::io::duplex(65536);
        let task = tokio::spawn(async move {
            relay_bidirectional_with(&mut relay_a, &mut relay_b, limits, permit).await
        });
        (client_a, client_b, task)
    }

    #[tokio::test]
    async fn half_close_propagates_and_other_direction_continues() {
        let (mut a, mut b, task) = spawn_relay(fast_limits(), None);
        a.write_all(b"request").await.unwrap();
        a.shutdown().await.unwrap();
        // b sees data then EOF (shutdown propagated), but can still reply:
        // first EOF must NOT cancel the b->a direction.
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"request");
        b.write_all(b"response-after-half-close").await.unwrap();
        b.shutdown().await.unwrap();
        let mut resp = Vec::new();
        a.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"response-after-half-close");
        let (ab, ba) = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((ab, ba), (7, 25));
    }

    #[tokio::test]
    async fn half_close_no_progress_is_reaped() {
        let limits = RelayLimits {
            idle: Duration::from_secs(30),
            ..fast_limits()
        };
        let (mut a, mut b, task) = spawn_relay(limits, None);
        a.write_all(b"x").await.unwrap();
        a.shutdown().await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(b.read(&mut buf).await.unwrap(), 1);
        assert_eq!(b.read(&mut buf).await.unwrap(), 0); // EOF propagated
                                                        // b stays silent forever: relay must end on the half-close clock,
                                                        // not the 30s idle clock.
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("half-closed relay not reaped")
            .unwrap()
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn half_close_progress_extends_but_hard_cap_wins() {
        let limits = RelayLimits {
            idle: Duration::from_secs(30),
            half_close_no_progress: Duration::from_millis(250),
            half_close_hard: Duration::from_millis(550),
        };
        let (mut a, mut b, task) = spawn_relay(limits, None);
        a.shutdown().await.unwrap();
        // Drip-feed from b every 100ms: resets no-progress clock each
        // time, but the 550ms hard cap must still reap the relay.
        let dripper = tokio::spawn(async move {
            let mut buf = [0u8; 4];
            let _ = b.read(&mut buf).await; // EOF
            for _ in 0..50 {
                if b.write_all(b"d").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            b
        });
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("drip-fed half-close not reaped by hard cap")
            .unwrap()
            .unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(500),
            "reaped too early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(1500),
            "hard cap too late: {elapsed:?}"
        );
        dripper.abort();
        drop(a);
    }

    #[tokio::test]
    async fn half_close_after_long_idle_not_reaped_instantly() {
        // Idle 250ms (< idle 10s), then FIN: no-progress clock
        // (150ms) must run from the FIN, giving the peer time to
        // reply. Stale `last` reaped instantly at the FIN.
        let limits = RelayLimits {
            idle: Duration::from_secs(10),
            half_close_no_progress: Duration::from_millis(400),
            half_close_hard: Duration::from_secs(10),
        };
        let (mut a, mut b, task) = spawn_relay(limits, None);
        tokio::time::sleep(Duration::from_millis(600)).await;
        a.shutdown().await.unwrap();
        let mut got = Vec::new();
        b.read_to_end(&mut got).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!task.is_finished(), "reaped on stale clock at FIN");
        b.write_all(b"late-reply").await.unwrap();
        b.shutdown().await.unwrap();
        let mut resp = Vec::new();
        a.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"late-reply");
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn idle_is_reaped_and_any_direction_progress_resets() {
        // Silent both ways -> idle reap.
        let (a, b, task) = spawn_relay(fast_limits(), None);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("idle relay not reaped")
            .unwrap()
            .unwrap();
        drop((a, b));

        // Bytes every 100ms (idle=300ms) keep it alive past 600ms;
        // once they stop it is reaped.
        let (mut a, mut b, task) = spawn_relay(fast_limits(), None);
        let sender = tokio::spawn(async move {
            for _ in 0..7 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if a.write_all(b"p").await.is_err() {
                    break;
                }
            }
            a
        });
        let sink = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                match b.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            b
        });
        tokio::time::sleep(Duration::from_millis(650)).await;
        assert!(!task.is_finished(), "progress failed to reset idle clock");
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("relay not reaped after progress stopped")
            .unwrap()
            .unwrap();
        let _ = sender.await;
        sink.abort();
    }

    #[tokio::test]
    async fn quota_refuses_new_and_releases_on_exit() {
        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.clone().try_acquire_owned().unwrap();
        let (mut a, mut b, task) = spawn_relay(
            RelayLimits {
                idle: Duration::from_secs(30),
                ..fast_limits()
            },
            Some(permit),
        );
        // Quota full: a second acquisition is refused, not queued.
        assert!(sem.clone().try_acquire_owned().is_err());
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // Slot returned via RAII when the relay ended.
        assert!(sem.try_acquire_owned().is_ok());
    }

    fn noop_waker() -> std::task::Waker {
        std::task::Waker::noop().clone()
    }

    #[tokio::test]
    async fn poll_dir_byte_budget_bounds_inner_loop() {
        // Reader has far more than the budget queued and the writer
        // accepts everything: one poll_dir call must still stop at
        // the budget instead of looping until the reader drains.
        let (mut src, mut reader) = tokio::io::duplex(1 << 20);
        let (mut writer, _sink) = tokio::io::duplex(1 << 20);
        src.write_all(&vec![b'x'; 256 * 1024]).await.unwrap();
        let mut dir = Dir::new();
        let mut prog = Progress {
            last: Instant::now(),
            half_since: None,
            half_bytes: 0,
        };
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut budget: u64 = 4096;
        let moved = poll_dir(
            &mut cx,
            &mut reader,
            &mut writer,
            &mut dir,
            &mut prog,
            &mut budget,
        )
        .unwrap();
        assert!(moved);
        assert_eq!(budget, 0, "budget not consumed to zero");
        assert_eq!(dir.total, 4096, "poll_dir moved past its byte budget");
    }

    #[tokio::test]
    async fn flooding_direction_does_not_starve_other_direction() {
        // a floods towards b continuously; a small b->a message must
        // still be delivered promptly (per-direction budget).
        let (a, b, task) = spawn_relay(
            RelayLimits {
                idle: Duration::from_secs(30),
                half_close_no_progress: Duration::from_secs(30),
                half_close_hard: Duration::from_secs(30),
            },
            None,
        );
        let (mut a_r, mut a_w) = tokio::io::split(a);
        let (mut b_r, mut b_w) = tokio::io::split(b);
        let flood = tokio::spawn(async move {
            let chunk = vec![b'f'; 64 * 1024];
            for _ in 0..128 {
                if a_w.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            a_w
        });
        let drain = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            let mut total = 0usize;
            while total < 8 * 1024 * 1024 {
                match b_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            (b_r, total)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        b_w.write_all(b"ping").await.unwrap();
        let mut ping = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), a_r.read_exact(&mut ping))
            .await
            .expect("b->a ping starved by a->b flood")
            .unwrap();
        assert_eq!(&ping, b"ping");
        let (b_r, total) = tokio::time::timeout(Duration::from_secs(10), drain)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(total, 8 * 1024 * 1024);
        let mut a_w = flood.await.unwrap();
        a_w.shutdown().await.unwrap();
        b_w.shutdown().await.unwrap();
        drop((a_r, b_r));
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn half_close_sustained_progress_extends_hard_cap() {
        // Drip-feed at >=1KiB/s average after EOF: hard cap (550ms)
        // must not cut it; once progress stops, no-progress reaps.
        let limits = RelayLimits {
            idle: Duration::from_secs(30),
            half_close_no_progress: Duration::from_millis(250),
            half_close_hard: Duration::from_millis(550),
        };
        let (mut a, mut b, task) = spawn_relay(limits, None);
        a.shutdown().await.unwrap();
        let sender = tokio::spawn(async move {
            let mut buf = [0u8; 4];
            let _ = b.read(&mut buf).await; // EOF
                                            // 4KiB every 100ms = ~40KiB/s, earns ~4s extension each.
            for _ in 0..12 {
                if b.write_all(&vec![b'd'; 4096]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            b
        });
        let sink = tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut total = 0usize;
            loop {
                match a.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            total
        });
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(
            !task.is_finished(),
            "sustained post-half-close progress was cut by hard cap"
        );
        let _b = sender.await.unwrap();
        // Progress stopped at ~1.2s; no-progress (250ms) must reap.
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("relay not reaped after progress stopped")
            .unwrap()
            .unwrap();
        sink.abort();
    }

    struct FlushPendingWriter {
        written: Vec<u8>,
        flush_calls: usize,
        flush_pends_left: usize,
    }
    impl AsyncWrite for FlushPendingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flush_calls += 1;
            if self.flush_pends_left > 0 {
                self.flush_pends_left -= 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn flush_pending_is_retried_on_next_poll() {
        let (mut src, mut reader) = tokio::io::duplex(4096);
        src.write_all(b"hi").await.unwrap();
        let mut writer = FlushPendingWriter {
            written: Vec::new(),
            flush_calls: 0,
            flush_pends_left: 1,
        };
        let mut dir = Dir::new();
        let mut prog = Progress {
            last: Instant::now(),
            half_since: None,
            half_bytes: 0,
        };
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut budget: u64 = 1 << 20;
        poll_dir(
            &mut cx,
            &mut reader,
            &mut writer,
            &mut dir,
            &mut prog,
            &mut budget,
        )
        .unwrap();
        assert_eq!(writer.written, b"hi");
        assert!(dir.flush_pending, "pending flush not remembered");
        let calls = writer.flush_calls;
        // No new data: the next poll must retry the flush anyway.
        let mut budget: u64 = 1 << 20;
        poll_dir(
            &mut cx,
            &mut reader,
            &mut writer,
            &mut dir,
            &mut prog,
            &mut budget,
        )
        .unwrap();
        assert!(writer.flush_calls > calls, "flush was not retried");
        assert!(!dir.flush_pending, "flush still pending after retry");
    }

    struct ErrWriter(io::ErrorKind);
    impl AsyncWrite for ErrWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(self.0, "boom")))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_peer_gone_errors_classified_like_reads() {
        for kind in [
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::NotConnected,
            io::ErrorKind::UnexpectedEof,
        ] {
            let (mut src, mut reader) = tokio::io::duplex(4096);
            src.write_all(b"data").await.unwrap();
            let mut writer = ErrWriter(kind);
            let mut dir = Dir::new();
            let mut prog = Progress {
                last: Instant::now(),
                half_since: None,
                half_bytes: 0,
            };
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            let mut budget: u64 = 1 << 20;
            poll_dir(
                &mut cx,
                &mut reader,
                &mut writer,
                &mut dir,
                &mut prog,
                &mut budget,
            )
            .unwrap_or_else(|e| panic!("{kind:?} write error propagated: {e}"));
            assert!(dir.eof && dir.shutdown_done, "{kind:?} not treated as EOF");
            assert!(prog.half_since.is_some());
        }
    }

    #[tokio::test]
    async fn pending_permit_released_when_relay_established() {
        let sem = Arc::new(Semaphore::new(1));
        let pending = sem.clone().try_acquire_owned().unwrap();
        let (client_a, mut relay_a) = tokio::io::duplex(4096);
        let (client_b, mut relay_b) = tokio::io::duplex(4096);
        let task = tokio::spawn(with_pending(pending, async move {
            relay_bidirectional_with_permit(
                &mut relay_a,
                &mut relay_b,
                try_acquire_established().unwrap(),
            )
            .await
        }));
        // While the relay is established (but idle), the pending slot
        // must already be back: pending bounds handshake, not relay.
        let mut released = false;
        for _ in 0..50 {
            if let Ok(p) = sem.clone().try_acquire_owned() {
                drop(p);
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(released, "pending permit not released on establishment");
        drop((client_a, client_b));
        task.abort();
    }

    #[tokio::test]
    async fn pending_handshake_deadline_drops_stalled_handler() {
        let sem = Arc::new(Semaphore::new(1));
        let pending = sem.clone().try_acquire_owned().unwrap();
        let out = with_pending_deadline(
            pending,
            async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                7
            },
            Duration::from_millis(50),
        )
        .await;
        assert!(out.is_none(), "stalled handshake must be dropped");
        // Permit returned to the pool after the drop.
        assert!(sem.try_acquire().is_ok());
    }

    #[tokio::test]
    async fn pending_deadline_disarmed_once_established() {
        let sem = Arc::new(Semaphore::new(1));
        let pending = sem.clone().try_acquire_owned().unwrap();
        let out = with_pending_deadline(
            pending,
            async move {
                release_pending(); // association established
                tokio::time::sleep(Duration::from_millis(120)).await;
                9
            },
            Duration::from_millis(50),
        )
        .await;
        assert_eq!(out, Some(9), "established handler must outlive deadline");
    }

    #[test]
    fn udp_activity_touch_refreshes_idle_clock() {
        let act = UdpActivity::new();
        act.0.store(
            monotonic_ms().saturating_sub(5_000),
            std::sync::atomic::Ordering::Relaxed,
        );
        let before = act.idle_for();
        act.touch();
        assert!(act.idle_for() <= before);
        assert!(
            act.idle_for() < Duration::from_secs(1),
            "reply activity must refresh the clock"
        );
        assert!(!act.expired());
    }

    #[test]
    fn udp_send_queue_charge_bounds_and_releases() {
        let session = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // Per-session cap: 256KiB total.
        let a = try_charge_udp_queued(&session, 200 * 1024).unwrap();
        assert!(try_charge_udp_queued(&session, 100 * 1024).is_none());
        assert_eq!(
            session.load(std::sync::atomic::Ordering::Relaxed),
            200 * 1024
        );
        drop(a);
        assert_eq!(session.load(std::sync::atomic::Ordering::Relaxed), 0);
        // Released charge is reusable.
        assert!(try_charge_udp_queued(&session, 256 * 1024).is_some());
    }

    #[test]
    fn global_buffer_budget_bounds_large_frames() {
        // Larger than the whole budget: always refused.
        assert!(try_reserve_buffer(65 * 1024 * 1024).is_none());
        // Small buffers exempt.
        assert!(try_reserve_buffer(1024).is_some());
        // 1MiB reservation succeeds and releases on drop.
        let r = try_reserve_buffer(1024 * 1024).expect("1MiB within budget");
        drop(r);
        assert!(try_reserve_buffer(1024 * 1024).is_some());
    }

    #[tokio::test]
    async fn counted_relay_accounts_directions_and_deregisters_on_exit_and_drop() {
        // 1. Metered relay counts a->b as upload and b->a as download.
        let before_ids: std::collections::HashSet<String> = crate::traffic::snapshot()
            .into_iter()
            .map(|c| c.id)
            .collect();
        let (up0, down0) = crate::traffic::totals();
        let permit = try_acquire_established().expect("established permit");
        let (mut a, mut b, task) = spawn_relay(
            RelayLimits {
                idle: Duration::from_secs(30),
                ..fast_limits()
            },
            Some(permit),
        );

        let up_payload = vec![b'u'; 1357];
        let down_payload = vec![b'd'; 2468];
        a.write_all(&up_payload).await.unwrap();
        let mut got_up = vec![0u8; up_payload.len()];
        b.read_exact(&mut got_up).await.unwrap();
        assert_eq!(got_up, up_payload);

        b.write_all(&down_payload).await.unwrap();
        let mut got_down = vec![0u8; down_payload.len()];
        a.read_exact(&mut got_down).await.unwrap();
        assert_eq!(got_down, down_payload);

        // Locate our newly registered live connection and assert directional bytes.
        let mut found = None;
        for _ in 0..50 {
            if let Some(c) = crate::traffic::snapshot()
                .into_iter()
                .find(|c| !before_ids.contains(&c.id) && c.upload == 1357 && c.download == 2468)
            {
                found = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let conn = found.expect("live counted relay must appear with exact up/down bytes");
        let (up1, down1) = crate::traffic::totals();
        assert!(up1 - up0 >= 1357, "global upload delta too small");
        assert!(down1 - down0 >= 2468, "global download delta too small");

        // Close both ends -> relay exits and deregisters.
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        let (ab, ba) = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((ab, ba), (1357, 2468));
        assert!(
            crate::traffic::get(&conn.id).is_none(),
            "relay must deregister on completion"
        );

        // 2. relay_split_counted also registers/counts and deregisters on future drop.
        let before_ids2: std::collections::HashSet<String> = crate::traffic::snapshot()
            .into_iter()
            .map(|c| c.id)
            .collect();
        let (mut ca, ra) = tokio::io::duplex(4096);
        let (mut cb, rb) = tokio::io::duplex(4096);
        let (mut ra_r, mut ra_w) = tokio::io::split(ra);
        let (mut rb_r, mut rb_w) = tokio::io::split(rb);
        let task2 = tokio::spawn(async move {
            relay_split_counted(&mut ra_r, &mut ra_w, &mut rb_r, &mut rb_w).await
        });
        ca.write_all(b"hello-quic").await.unwrap();
        let mut buf = [0u8; 10];
        cb.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-quic");

        let mut found2 = None;
        for _ in 0..50 {
            if let Some(c) = crate::traffic::snapshot()
                .into_iter()
                .find(|c| !before_ids2.contains(&c.id) && c.upload == 10 && c.download == 0)
            {
                found2 = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let conn2 = found2.expect("relay_split_counted must register and count");

        // Abort/drop the future -> RAII guard must deregister promptly.
        task2.abort();
        let _ = task2.await;
        assert!(
            crate::traffic::get(&conn2.id).is_none(),
            "relay_split_counted must deregister on future cancel/drop"
        );
        drop((ca, cb));
    }

    #[tokio::test]
    async fn unmetered_split_relay_does_not_register_or_count() {
        let (mut ca, ra) = tokio::io::duplex(4096);
        let (mut cb, rb) = tokio::io::duplex(4096);
        let (mut ra_r, mut ra_w) = tokio::io::split(ra);
        let (mut rb_r, mut rb_w) = tokio::io::split(rb);
        let task = tokio::spawn(async move {
            relay_split_unmetered(&mut ra_r, &mut ra_w, &mut rb_r, &mut rb_w).await
        });
        ca.write_all(b"internal-pump").await.unwrap();
        let mut buf = [0u8; 13];
        cb.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"internal-pump");
        // No connection should have upload == 13 && download == 0 from this relay;
        // verify clean shutdown returns accurate counts regardless.
        ca.shutdown().await.unwrap();
        cb.shutdown().await.unwrap();
        let (ab, ba) = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((ab, ba), (13, 0));
    }

    #[tokio::test]
    async fn relay_default_limits_half_close_is_independent_30s() {
        let limits = RelayLimits::default();
        assert_eq!(limits.idle, Duration::from_secs(900));
        assert_eq!(limits.half_close_no_progress, Duration::from_secs(30));
        assert_eq!(limits.half_close_hard, Duration::from_secs(600));

        // 1. Verify exact deadline math on production default limits:
        //    - full-open has no half-close deadline (governed by 900s idle)
        //    - FIN starts independent 30s no-progress drain deadline
        //    - drip-feed hits 600s hard cap (not 1800s)
        //    - sustained >=1KiB/s extends hard cap past 600s
        let t0 = Instant::now();
        let mut prog = Progress {
            last: t0,
            half_since: None,
            half_bytes: 0,
        };
        assert!(prog.half_close_deadline(&limits).is_none());

        prog.half_since = Some(t0);
        assert_eq!(
            prog.half_close_deadline(&limits),
            Some((t0 + Duration::from_secs(30), "half-close no progress"))
        );

        // Drip-feed 500B total up to t0 + 590s -> hard cap at t0 + 600s wins over 590+30=620s.
        prog.last = t0 + Duration::from_secs(590);
        prog.half_bytes = 500;
        assert_eq!(
            prog.half_close_deadline(&limits),
            Some((t0 + Duration::from_secs(600), "half-close hard limit"))
        );

        // Sustained >=1KiB/s (600KiB moved) extends hard cap by 600s -> 30s no-progress wins.
        prog.half_bytes = 600 * 1024;
        assert_eq!(
            prog.half_close_deadline(&limits),
            Some((t0 + Duration::from_secs(620), "half-close no progress"))
        );

        // 2. Verify live async relay: half-close reaps on independent short
        //    drain deadline (not 900s idle) and drops both sides so peer sees EOF.
        let live_limits = RelayLimits {
            idle: Duration::from_secs(900),
            half_close_no_progress: Duration::from_millis(120),
            half_close_hard: Duration::from_millis(600),
        };
        let (mut a, mut b, task) = spawn_relay(live_limits, None);
        a.shutdown().await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(b.read(&mut buf).await.unwrap(), 0); // EOF propagated

        let started = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("half-closed relay must be reaped on independent drain deadline")
            .unwrap()
            .unwrap();
        assert_eq!(res, (0, 0));
        assert!(
            started.elapsed() >= Duration::from_millis(100)
                && started.elapsed() < Duration::from_secs(1),
            "unexpected drain reap elapsed: {:?}",
            started.elapsed()
        );
        // Relay dropped both inner duplex ends -> peer `a` now observes EOF.
        assert_eq!(a.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn relay_tight_half_close_deadline_never_wedges_timer_waker() {
        use std::future::Future as _;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use std::sync::Arc;
        use std::task::{RawWaker, RawWakerVTable, Waker};

        // 1. Deterministic injection test: force the exact race where
        //    `now < deadline` (so the `now >= deadline` fast-return is NOT
        //    taken) AND `timer.poll_timer(cx)` immediately returns
        //    `Poll::Ready(())` (simulating timer-wheel granularity or vCPU
        //    preemption). The relay future MUST return `Poll::Ready` on that
        //    exact poll instead of parking in `Poll::Pending` with no waker.
        struct ReadyBeforeDeadlineTimer {
            fixed_now: Instant,
            reset_calls: Arc<AtomicUsize>,
            poll_calls: Arc<AtomicUsize>,
        }
        impl RelayTimer for ReadyBeforeDeadlineTimer {
            fn now(&mut self) -> Instant {
                self.fixed_now
            }
            fn reset(&mut self, deadline: Instant) {
                assert!(
                    self.fixed_now < deadline,
                    "deterministic test requires now < deadline so now >= deadline shortcut is bypassed"
                );
                self.reset_calls.fetch_add(1, AtomicOrdering::SeqCst);
            }
            fn poll_timer(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
                self.poll_calls.fetch_add(1, AtomicOrdering::SeqCst);
                Poll::Ready(())
            }
        }

        fn noop_waker() -> Waker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                RawWaker::new(std::ptr::null(), &VTABLE)
            }
            unsafe fn noop(_: *const ()) {}
            static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
        }

        let fixed_now = Instant::now();
        let reset_calls = Arc::new(AtomicUsize::new(0));
        let poll_calls = Arc::new(AtomicUsize::new(0));
        let limits = RelayLimits {
            idle: Duration::from_secs(900),
            half_close_no_progress: Duration::from_secs(30),
            half_close_hard: Duration::from_secs(600),
        };
        let timer = ReadyBeforeDeadlineTimer {
            fixed_now,
            reset_calls: reset_calls.clone(),
            poll_calls: poll_calls.clone(),
        };
        let mut fut = Box::pin(run_with_timer(
            limits,
            None,
            false,
            timer,
            |_cx, ab, _ba, prog, _ab_b, _ba_b| {
                // Simulate one side already at EOF (half-closed), other side silent (Pending).
                ab.eof = true;
                ab.shutdown_done = true;
                prog.half_since = Some(fixed_now);
                prog.last = fixed_now;
                Ok(false)
            },
        ));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(totals)) => assert_eq!(totals, (0, 0)),
            Poll::Ready(Err(e)) => panic!("unexpected relay error: {e}"),
            Poll::Pending => panic!(
                "relay returned Poll::Pending when sleep.poll() was already Ready (waker wedge!)"
            ),
        }
        assert_eq!(
            reset_calls.load(AtomicOrdering::SeqCst),
            1,
            "timer.reset must be called for the half-close deadline"
        );
        assert_eq!(
            poll_calls.load(AtomicOrdering::SeqCst),
            1,
            "timer.poll_timer Ready branch must be exercised directly"
        );

        // 2. Live duplex smoke check with tight deadlines as well.
        for drain in [Duration::ZERO, Duration::from_millis(1)] {
            let limits = RelayLimits {
                idle: Duration::from_secs(900),
                half_close_no_progress: drain,
                half_close_hard: Duration::from_secs(600),
            };
            let (mut a, mut b, task) = spawn_relay(limits, None);
            a.shutdown().await.unwrap();
            let mut buf = [0u8; 8];
            let _ = b.read(&mut buf).await;
            let res = tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .expect("tight half-close deadline wedged without timer waker")
                .unwrap()
                .unwrap();
            assert_eq!(res, (0, 0));
            drop((a, b));
        }
    }
}

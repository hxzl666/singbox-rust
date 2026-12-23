/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire format, and state machine semantics are derived from
 * Psiphon Inc.'s `psiphon-tunnel-core` (commit 515c9365b86dda204e0759e870f2ba6690e043f4),
 * which is licensed under the GNU General Public License v3.0 or later.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Per-instance Psiphon outbound sessions (SPIKE_OUTBOUND.md §3, §7).
//!
//! Each [`Instance`] owns:
//!
//! * its own `ServerEntry`,
//! * its own observable state machine ([`InstanceState`]),
//! * its own reconnect task ([`Instance::start_reconnect`]),
//! * at most one shared live [`InstanceSession`].
//!
//! Instances share no mutable state, so multiple `type: psiphon` outbounds
//! (one per tag) map 1:1 to independent tunnel sessions (SPIKE_OUTBOUND §3).
//!
//! Dialing is routed through the injectable [`TcpDialer`] trait returning an
//! abstract [`BoxStream`] (`AsyncRead + AsyncWrite + Send + Unpin + 'static`),
//! not a concrete `TcpStream`, so the Concord layer can plug in `Egress::dial`
//! / `SocketFactory` / detour streams (SPIKE_OUTBOUND §1.1, §1.3, §4.3).
//!
//! Full session flow ([`Instance::connect_session`]):
//! `validate_ossh` + host-key precheck -> TCP dial -> OSSH preamble/key stream
//! -> `russh` host-key pinning + JSON password auth -> `psiphon-handshake`
//! global request -> [`InstanceSession`] usable for `direct-tcpip` channels.
//! [`Instance::dial_tcp`] remains a transport-only primitive and does not mark
//! the tunnel as `Connected`.

use crate::config::{OutboundConfig, Protocol};
use crate::ossh::{ClientConfig, ObfuscatedSshStream, ObfuscatorError};
use crate::russh_adapter::{
    AdapterError, HandshakeParams, HandshakeResponse, HostKeyPolicy, NegotiatedInfo,
    PsiphonSshConfig, PsiphonSshSession, SshPasswordPayload, CLIENT_CAPABILITY_SERVER_REQUESTS,
};
use crate::server_entry::ServerEntry;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Observable lifecycle state of a single instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceState {
    /// Not connected, no dial in flight.
    Idle,
    /// Transport dial in progress, or transport-only [`Instance::dial_tcp`]
    /// completed without a full session.
    Connecting,
    /// Full session established: OSSH + SSH auth + `psiphon-handshake` done.
    Handshaking,
    /// Connected tunnel session active (only set after `psiphon-handshake` success).
    Connected,
    /// Waiting before the next reconnect attempt.
    Backoff,
    /// Stopped; no further reconnect attempts, terminal state.
    Stopped,
}

/// Abstract bidirectional byte stream used by [`TcpDialer`] / [`Instance::dial_tcp`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

/// Type-erased stream matching Concord's `BoxStream` contract
/// (`AsyncRead + AsyncWrite + Send + Unpin + 'static`).
pub type BoxStream = Box<dyn AsyncStream>;

impl std::fmt::Debug for dyn AsyncStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("dyn AsyncStream")
    }
}

/// Boxed future returned by [`TcpDialer::dial_tcp`].
pub type TcpDialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send + 'a>>;

/// Injectable TCP dialer. Implementations must route the connection through
/// the host's egress layer (Concord `Egress` / `SocketFactory`) in production.
pub trait TcpDialer: Send + Sync {
    /// Dial `dst` and return a connected abstract stream.
    fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> TcpDialFuture<'a>;
}

/// Shared cancellation flag used to break a stream out of any pending SSH
/// read/write inside `russh::client::connect_stream`. The stream wrapper holds
/// a clone; the caller invokes [`Self::cancel`] on stop/timeout to wake pending
/// I/O with `ConnectionAborted`, so any russh session task that took ownership
/// of the stream terminates and drops the underlying transport.
#[derive(Default)]
struct CancelSignal {
    cancelled: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl CancelSignal {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Some(waker) = self
            .waker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            waker.wake();
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn register(&self, cx: &Context<'_>) -> bool {
        *self.waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(cx.waker().clone());
        self.is_cancelled()
    }
}

fn cancelled_io_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "SSH connect was cancelled",
    )
}

/// Transport wrapper that turns cancellation into an I/O error so a silently
/// hanging peer or KEX cannot leave a `russh` session task reading forever.
struct CancellableStream<S> {
    inner: S,
    cancel: Arc<CancelSignal>,
}

impl<S> CancellableStream<S> {
    fn new(inner: S, cancel: Arc<CancelSignal>) -> Self {
        Self { inner, cancel }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CancellableStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cancel.is_cancelled() {
            return Poll::Ready(Err(cancelled_io_error()));
        }
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if poll.is_pending() {
            if this.cancel.register(cx) {
                return Poll::Ready(Err(cancelled_io_error()));
            }
        } else if this.cancel.is_cancelled() {
            return Poll::Ready(Err(cancelled_io_error()));
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CancellableStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.cancel.is_cancelled() {
            return Poll::Ready(Err(cancelled_io_error()));
        }
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if poll.is_pending() {
            if this.cancel.register(cx) {
                return Poll::Ready(Err(cancelled_io_error()));
            }
        } else if this.cancel.is_cancelled() {
            return Poll::Ready(Err(cancelled_io_error()));
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cancel.is_cancelled() {
            return Poll::Ready(Err(cancelled_io_error()));
        }
        let poll = Pin::new(&mut this.inner).poll_flush(cx);
        if poll.is_pending() {
            if this.cancel.register(cx) {
                return Poll::Ready(Err(cancelled_io_error()));
            }
        } else if this.cancel.is_cancelled() {
            return Poll::Ready(Err(cancelled_io_error()));
        }
        poll
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cancel.is_cancelled() {
            return Poll::Ready(Err(cancelled_io_error()));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Errors produced by [`Instance::connect_session`] / [`InstanceSession`].
///
/// `Debug`/`Display` output never includes the OSSH keyword, SSH password,
/// JSON password payload, or raw `sshHostKey` value.
#[derive(Debug, Error)]
pub enum SessionError {
    /// Invalid or incomplete configuration/entry detected before dialing
    /// (e.g., missing propagation/sponsor id, invalid host key, missing fields).
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Transport dial / I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// OSSH preamble/stream error.
    #[error("OSSH error: {0}")]
    Ossh(#[from] ObfuscatorError),

    /// SSH connection, host-key pinning, or authentication error.
    #[error("SSH error: {0}")]
    Ssh(#[from] AdapterError),

    /// `psiphon-handshake` global request failed or returned invalid payload.
    #[error("psiphon-handshake failed: {0}")]
    Handshake(String),

    /// The instance was stopped (or generation superseded) during the operation.
    #[error("instance is stopped")]
    Stopped,

    /// [`Instance::reset_sessions`] / [`Instance::link_changed`] bumped the
    /// session generation while the operation was in flight, so the result was
    /// discarded instead of being cached or published as `Connected`.
    #[error("instance sessions were reset")]
    Reset,

    /// Local operation timeout (`dial_timeout`) elapsed.
    #[error("operation timed out")]
    Timeout,
}

impl SessionError {
    /// Permanent errors must not be retried forever by the reconnect loop:
    /// configuration/host-key format errors, an SSH host-key pin mismatch
    /// (`russh::Error::UnknownKey` from `check_server_key` returning false),
    /// and explicit SSH password-auth rejection.
    pub fn is_permanent(&self) -> bool {
        matches!(self, SessionError::InvalidConfig(_))
            || matches!(
                self,
                SessionError::Ssh(AdapterError::AuthRejected { .. })
                    | SessionError::Ssh(AdapterError::Ssh(russh::Error::UnknownKey))
            )
    }

    /// Convert into an `io::Error` for [`Instance::open_direct_tcpip`].
    fn into_io(self) -> io::Error {
        match self {
            SessionError::InvalidConfig(msg) => io::Error::new(io::ErrorKind::InvalidInput, msg),
            SessionError::Io(err) => err,
            SessionError::Stopped => {
                io::Error::new(io::ErrorKind::BrokenPipe, "instance is stopped")
            }
            SessionError::Reset => {
                io::Error::new(io::ErrorKind::BrokenPipe, "instance sessions were reset")
            }
            SessionError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "operation timed out"),
            other => io::Error::other(other.to_string()),
        }
    }
}

/// Reconnect backoff parameters. Local client policy, not a Psiphon protocol
/// parameter; values are placeholders.
/// TODO(unverified): tune against desired behavior; no upstream value claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub multiplier: u32,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
            multiplier: 2,
        }
    }
}

impl ReconnectPolicy {
    /// Next backoff delay, capped at `max_backoff`. `multiplier` of 0 or 1
    /// leaves the delay unchanged.
    pub fn next(&self, current: Duration) -> Duration {
        let factor = self.multiplier.max(1);
        current.saturating_mul(factor).min(self.max_backoff)
    }
}

/// Default local transport/connect stage timeout (not a Psiphon protocol constant).
const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Local timeout for each SSH/handshake stage (bounds hung servers; local policy).
const DEFAULT_HANDSHAKE_STAGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Units used by `client_build_rev` in `psiphon-handshake` (verified against
/// `psiphond`: requires hex digits; upstream commit id is the accepted stand-in).
const CLIENT_BUILD_REV: &str = "515c9365";
/// Local policy upper bound for SSH `disconnect` calls made while holding the
/// connect gate (or in best-effort background cleanup). Protocol-level cleanup
/// is abandoned after this delay so a dead/misbehaving peer cannot hold the
/// gate/future indefinitely. Not a Psiphon protocol parameter.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Local bound for waiting on an aborted `russh` connect task and its stream
/// teardown after stop/timeout.
const ABORT_WAIT_TIMEOUT: Duration = Duration::from_millis(100);

/// A live, handshaked Psiphon SSH session usable for `direct-tcpip` channels.
///
/// Created only by [`Instance::connect_session`] / [`Instance::open_direct_tcpip`]
/// after OSSH preamble, SSH auth, and `psiphon-handshake` all succeeded.
pub struct InstanceSession {
    ssh: Arc<PsiphonSshSession>,
    handshake: HandshakeResponse,
    closed: AtomicBool,
}

impl InstanceSession {
    /// Response parsed from the `psiphon-handshake` global request.
    pub fn handshake_response(&self) -> &HandshakeResponse {
        &self.handshake
    }

    /// Algorithms negotiated during SSH KEX.
    pub fn negotiated_algorithms(&self) -> Option<NegotiatedInfo> {
        self.ssh.negotiated_algorithms()
    }

    /// Whether the SSH session or this wrapper has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.ssh.is_closed()
    }

    /// Open a `direct-tcpip` channel to `host:port` and return its byte stream.
    pub async fn open_direct_tcpip(&self, host: &str, port: u16) -> io::Result<BoxStream> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "session is closed",
            ));
        }
        let stream = self
            .ssh
            .open_direct_tcpip(host, port, "127.0.0.1", 0)
            .await
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok(Box::new(stream) as BoxStream)
    }

    /// Send SSH disconnect and mark the session closed.
    pub async fn disconnect(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        self.ssh
            .disconnect()
            .await
            .map_err(|err| io::Error::other(err.to_string()))
    }

    /// Mark closed and spawn a best-effort disconnect if a Tokio runtime is available.
    fn begin_disconnect(&self) {
        self.closed.store(true, Ordering::SeqCst);
        let ssh = Arc::clone(&self.ssh);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = tokio::time::timeout(DISCONNECT_TIMEOUT, ssh.disconnect()).await;
            });
        }
    }
}

impl std::fmt::Debug for InstanceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceSession")
            .field("closed", &self.is_closed())
            .field("handshake", &self.handshake)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct TaskState {
    generation: u64,
    handle: Option<JoinHandle<()>>,
    stopped: bool,
}

/// Shared inner state. The reconnect task only holds a `Weak<Inner>`; the
/// public `Instance` handle owns the only strong reference and its `Drop`
/// calls `stop()`, so dropping the last external `Arc<Instance>` aborts the
/// task without an `Arc` cycle.
struct Inner {
    entry: Arc<ServerEntry>,
    protocols: Vec<Protocol>,
    policy: ReconnectPolicy,
    dial_timeout: Duration,
    propagation_channel_id: Option<String>,
    sponsor_id: Option<String>,
    state: Mutex<InstanceState>,
    state_tx: watch::Sender<InstanceState>,
    task: Mutex<TaskState>,
    dial_gate: tokio::sync::Mutex<()>,
    connect_gate: tokio::sync::Mutex<()>,
    session: Mutex<Option<Arc<InstanceSession>>>,
    last_error: Mutex<Option<String>>,
    /// Upper bound (millis) applied to SSH disconnect cleanup. Stored atomically
    /// so tests can inject a shorter value; production uses `DISCONNECT_TIMEOUT`.
    disconnect_timeout_ms: AtomicU64,
    #[cfg(test)]
    test_preferred_none: AtomicBool,
    /// Test hook: makes cleanup disconnect hang, to prove the connect gate is
    /// released by the bounded timeout.
    #[cfg(test)]
    test_disconnect_hangs: AtomicBool,
}

impl Inner {
    fn state(&self) -> InstanceState {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_state(&self, new_state: InstanceState) {
        let mut current = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // `Stopped` is terminal for this instance; never overwrite it.
        if *current == InstanceState::Stopped && new_state != InstanceState::Stopped {
            return;
        }
        if *current == new_state {
            return;
        }
        *current = new_state;
        let _ = self.state_tx.send(new_state);
    }

    fn set_state_for(&self, generation: Option<u64>, new_state: InstanceState) {
        if !self.is_active_generation(generation) {
            return;
        }
        self.set_state(new_state);
    }

    fn is_active_generation(&self, generation: Option<u64>) -> bool {
        let task = self.task.lock().unwrap_or_else(|e| e.into_inner());
        if task.stopped {
            return false;
        }
        match generation {
            Some(gen) => task.generation == gen,
            None => true,
        }
    }

    fn current_generation(&self) -> u64 {
        self.task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }

    /// Error describing why an operation lost its generation: `Stopped` if the
    /// instance was stopped, otherwise `Reset` (reset_sessions/link_changed or
    /// a superseding reconnect generation).
    fn inactive_error(&self, _generation: Option<u64>) -> SessionError {
        let task = self.task.lock().unwrap_or_else(|e| e.into_inner());
        if task.stopped {
            SessionError::Stopped
        } else {
            SessionError::Reset
        }
    }

    fn disconnect_timeout(&self) -> Duration {
        Duration::from_millis(self.disconnect_timeout_ms.load(Ordering::Relaxed))
    }

    /// Resolve the dial endpoint using the first configured protocol (falling
    /// back to OSSH when the protocol list is empty).
    fn dial_endpoint(&self) -> Result<SocketAddr, crate::server_entry::ServerEntryError> {
        let protocol = self.protocols.first().copied().unwrap_or(Protocol::Ossh);
        let port = self
            .entry
            .dial_port(protocol)
            .ok_or(crate::server_entry::ServerEntryError::MissingDialPort(
                protocol,
            ))?;
        Ok(SocketAddr::new(self.entry.ip_address, port))
    }

    /// Bounded SSH disconnect used for cleanup paths that hold the connect gate.
    /// A hung peer cannot block the gate longer than `disconnect_timeout()`.
    async fn bounded_disconnect(&self, ssh: &PsiphonSshSession) {
        let fut = async {
            #[cfg(test)]
            if self.test_disconnect_hangs.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            let _ = ssh.disconnect().await;
        };
        let _ = tokio::time::timeout(self.disconnect_timeout(), fut).await;
    }

    #[cfg(test)]
    fn set_test_disconnect_timeout(&self, timeout: Duration) {
        self.disconnect_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::SeqCst);
    }

    #[cfg(test)]
    fn set_test_disconnect_hangs(&self, hangs: bool) {
        self.test_disconnect_hangs.store(hangs, Ordering::SeqCst);
    }

    fn record_error(&self, err: &SessionError) {
        let mut slot = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(err.to_string());
    }

    fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn cached_live_session_for(&self, generation: Option<u64>) -> Option<Arc<InstanceSession>> {
        if !self.is_active_generation(generation) {
            return None;
        }
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|session| !session.is_closed())
            .map(Arc::clone)
    }

    fn cached_live_session(&self) -> Option<Arc<InstanceSession>> {
        self.cached_live_session_for(None)
    }

    /// Atomically store `session` if the instance is still active for
    /// `generation`; returns false when stopped/superseded.
    fn store_session(
        &self,
        generation: Option<u64>,
        session: &Arc<InstanceSession>,
    ) -> bool {
        let mut slot = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_active_generation(generation) {
            return false;
        }
        *slot = Some(Arc::clone(session));
        true
    }

    fn take_session(&self) -> Option<Arc<InstanceSession>> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn remove_session_if_same(&self, target: &Arc<InstanceSession>) -> bool {
        let mut slot = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let matches = slot
            .as_ref()
            .map(|current| Arc::ptr_eq(current, target))
            .unwrap_or(false);
        if matches {
            slot.take();
        }
        matches
    }

    fn stop(&self) {
        let handle = {
            let mut task = self.task.lock().unwrap_or_else(|e| e.into_inner());
            task.stopped = true;
            task.generation = task.generation.wrapping_add(1);
            task.handle.take()
        };
        if let Some(handle) = handle {
            handle.abort();
        }
        if let Some(session) = self.take_session() {
            session.begin_disconnect();
        }
        self.set_state(InstanceState::Stopped);
    }

    /// Resolves the entry, validates OSSH fields + host key + required config
    /// ids **before** any dial, returning all values needed for the session.
    fn precheck_session(&self) -> Result<SessionPrecheck, SessionError> {
        let protocol = self.protocols.first().copied().unwrap_or(Protocol::Ossh);
        let endpoint = self.dial_endpoint().map_err(|_| {
            SessionError::InvalidConfig("entry has no usable dial endpoint".into())
        })?;
        self.entry.validate_protocol(protocol).map_err(|err| {
            SessionError::InvalidConfig(format!(
                "server entry failed {protocol} validation: {err}"
            ))
        })?;
        let host_key_b64 = self
            .entry
            .ssh_host_key
            .as_deref()
            .ok_or_else(|| SessionError::InvalidConfig("missing sshHostKey".into()))?;
        let host_key_policy = HostKeyPolicy::from_psiphon_base64(host_key_b64).map_err(|_| {
            SessionError::InvalidConfig("sshHostKey is not a valid SSH wire public key".into())
        })?;
        let keyword = self
            .entry
            .ssh_obfuscated_key
            .clone()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| SessionError::InvalidConfig("missing sshObfuscatedKey".into()))?;
        let username = self
            .entry
            .ssh_username
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| SessionError::InvalidConfig("missing sshUsername".into()))?;
        let password = self
            .entry
            .ssh_password
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| SessionError::InvalidConfig("missing sshPassword".into()))?;
        let propagation_channel_id = self
            .propagation_channel_id
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                SessionError::InvalidConfig(
                    "propagation_channel_id is required for psiphon-handshake".into(),
                )
            })?;
        let sponsor_id = self
            .sponsor_id
            .clone()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                SessionError::InvalidConfig("sponsor_id is required for psiphon-handshake".into())
            })?;
        Ok(SessionPrecheck {
            endpoint,
            host_key_policy,
            keyword,
            username,
            password,
            propagation_channel_id,
            sponsor_id,
        })
    }

    /// Waits for `fut` with timeout and `Stopped` cancellation.
    async fn await_with_stop<F: Future>(
        &self,
        generation: Option<u64>,
        timeout: Duration,
        fut: F,
    ) -> Result<F::Output, SessionError> {
        if !self.is_active_generation(generation) {
            return Err(self.inactive_error(generation));
        }
        let mut state_rx = self.state_tx.subscribe();
        let mut fut = Box::pin(fut);
        let sleep = tokio::time::sleep(timeout);
        tokio::pin!(sleep);
        loop {
            if !self.is_active_generation(generation) {
                return Err(self.inactive_error(generation));
            }
            if *state_rx.borrow() == InstanceState::Stopped {
                return Err(SessionError::Stopped);
            }
            tokio::select! {
                _ = &mut sleep => return Err(SessionError::Timeout),
                out = &mut fut => return Ok(out),
                changed = state_rx.changed() => {
                    if changed.is_err() || *state_rx.borrow() == InstanceState::Stopped {
                        return Err(SessionError::Stopped);
                    }
                }
            }
        }
    }

    async fn dial_transport(
        &self,
        dialer: &dyn TcpDialer,
        endpoint: SocketAddr,
        generation: Option<u64>,
    ) -> Result<BoxStream, SessionError> {
        let dial_future = dialer.dial_tcp(endpoint);
        let outcome = self
            .await_with_stop(generation, self.dial_timeout, dial_future)
            .await?;
        match outcome {
            Ok(stream) => {
                if !self.is_active_generation(generation) {
                    drop(stream);
                    return Err(self.inactive_error(generation));
                }
                Ok(stream)
            }
            Err(err) => Err(SessionError::Io(err)),
        }
    }

    async fn connect_session(
        &self,
        dialer: &dyn TcpDialer,
        generation: Option<u64>,
    ) -> Result<Arc<InstanceSession>, SessionError> {
        // Pin public (`None`) callers to the current generation so a concurrent
        // reset_sessions()/link_changed() invalidates this in-flight attempt.
        let generation = Some(match generation {
            Some(gen) => gen,
            None => self.current_generation(),
        });
        if !self.is_active_generation(generation) {
            return Err(self.inactive_error(generation));
        }
        // Precheck before taking the gate (and before any dial): invalid
        // config/host key fails fast and permanently, returning to Idle.
        let precheck = match self.precheck_session() {
            Ok(precheck) => precheck,
            Err(err) => {
                self.record_error(&err);
                self.set_state_for(generation, InstanceState::Idle);
                return Err(err);
            }
        };
        if let Some(existing) = self.cached_live_session_for(generation) {
            // P1-4: keep the observable state truthful when returning a cached live session.
            self.set_state_for(generation, InstanceState::Connected);
            return Ok(existing);
        }

        let result = self.connect_session_gated(dialer, generation, precheck).await;
        if let Err(ref err) = result {
            if !matches!(err, SessionError::Stopped | SessionError::Reset) {
                self.record_error(err);
            }
            self.set_state_for(generation, InstanceState::Idle);
        }
        result
    }

    async fn connect_session_gated(
        &self,
        dialer: &dyn TcpDialer,
        generation: Option<u64>,
        precheck: SessionPrecheck,
    ) -> Result<Arc<InstanceSession>, SessionError> {
        let _gate = self.connect_gate.lock().await;
        if !self.is_active_generation(generation) {
            return Err(self.inactive_error(generation));
        }
        if let Some(existing) = self.cached_live_session_for(generation) {
            self.set_state_for(generation, InstanceState::Connected);
            return Ok(existing);
        }

        self.set_state_for(generation, InstanceState::Connecting);
        let dial_start = Instant::now();
        let stream = self
            .dial_transport(dialer, precheck.endpoint, generation)
            .await?;
        let dial_duration_ms = dial_start.elapsed().as_millis().to_string();

        if !self.is_active_generation(generation) {
            drop(stream);
            return Err(self.inactive_error(generation));
        }
        self.set_state_for(generation, InstanceState::Handshaking);

        // OSSH obfuscation with a fresh random obfuscator seed per attempt.
        let ossh = ObfuscatedSshStream::new_client(
            stream,
            ClientConfig::new(precheck.keyword.clone()),
        )?;

        // Password auth JSON payload: new random 16-byte hex SessionId every
        // connection, client capability "server-requests", configured sponsor id.
        let mut session_id = [0u8; 16];
        getrandom::fill(&mut session_id).map_err(|e| {
            SessionError::Ossh(ObfuscatorError::Rng(e.to_string()))
        })?;
        let payload = SshPasswordPayload {
            session_id: Some(hex::encode(session_id)),
            ssh_password: Some(precheck.password.clone()),
            client_capabilities: vec![CLIENT_CAPABILITY_SERVER_REQUESTS.to_string()],
            sponsor_id: Some(precheck.sponsor_id.clone()),
        };
        #[allow(unused_mut)]
        let mut ssh_cfg = PsiphonSshConfig::new(
            precheck.username.clone(),
            payload,
            precheck.host_key_policy.clone(),
        );
        #[cfg(test)]
        if self.test_preferred_none.load(Ordering::SeqCst) {
            ssh_cfg.preferred = Some(russh::Preferred {
                kex: std::borrow::Cow::Borrowed(&[russh::kex::NONE]),
                cipher: std::borrow::Cow::Borrowed(&[russh::cipher::NONE]),
                mac: std::borrow::Cow::Borrowed(&[russh::mac::NONE]),
                compression: std::borrow::Cow::Borrowed(&[russh::compression::NONE]),
                ..russh::Preferred::DEFAULT
            });
        }

        // P1-1: `russh::client::connect_stream` spawns an internal session task
        // before returning a Handle. Dropping the connect future on stop/timeout
        // would orphan that task and its socket, so run it in an abortable task
        // over a cancellable stream wrapper, then abort + bounded-wait on
        // cancellation to guarantee the peer connection is closed.
        let stage_timeout = self.dial_timeout.min(DEFAULT_HANDSHAKE_STAGE_TIMEOUT);
        let cancel = Arc::new(CancelSignal::default());
        let cancellable = CancellableStream::new(ossh, Arc::clone(&cancel));
        let mut ssh_connect_task = tokio::spawn(async move {
            PsiphonSshSession::connect_over_stream(cancellable, ssh_cfg).await
        });
        let connect_wait = self
            .await_with_stop(generation, stage_timeout, async {
                (&mut ssh_connect_task).await
            })
            .await;
        let ssh_connect = match connect_wait {
            Ok(Ok(joined)) => joined,
            Ok(Err(join_err)) => {
                cancel.cancel();
                return Err(SessionError::Io(io::Error::other(format!(
                    "SSH connect task failed: {join_err}"
                ))));
            }
            Err(err) => {
                cancel.cancel();
                ssh_connect_task.abort();
                let _ = tokio::time::timeout(ABORT_WAIT_TIMEOUT, &mut ssh_connect_task).await;
                let deadline = Instant::now() + ABORT_WAIT_TIMEOUT;
                while Arc::strong_count(&cancel) > 1 && Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                return Err(err);
            }
        };
        let ssh_session = match ssh_connect {
            Ok(session) => session,
            Err(err) => return Err(SessionError::Ssh(err)),
        };
        if !self.is_active_generation(generation) {
            self.bounded_disconnect(&ssh_session).await;
            return Err(self.inactive_error(generation));
        }

        let params = HandshakeParams {
            propagation_channel_id: precheck.propagation_channel_id.clone(),
            sponsor_id: precheck.sponsor_id.clone(),
            client_version: "1".to_string(),
            client_platform: std::env::consts::OS.to_string(),
            client_features: Vec::new(),
            client_build_rev: CLIENT_BUILD_REV.to_string(),
            network_type: "WIFI".to_string(),
            relay_protocol: self
                .protocols
                .first()
                .map(|p| p.as_str())
                .unwrap_or("OSSH")
                .to_string(),
            dial_duration: dial_duration_ms,
            candidate_number: "1".to_string(),
            padding: String::new(),
            pad_response: String::new(),
            authorizations: Vec::new(),
            extra: BTreeMap::new(),
        };
        let handshake_result = self
            .await_with_stop(
                generation,
                self.dial_timeout.min(DEFAULT_HANDSHAKE_STAGE_TIMEOUT),
                ssh_session.psiphon_handshake(&params),
            )
            .await;
        let handshake = match handshake_result {
            Ok(Ok(response)) => response,
            Ok(Err(err)) => {
                self.bounded_disconnect(&ssh_session).await;
                return Err(SessionError::Handshake(err.to_string()));
            }
            Err(err) => {
                // Stop/timeout/reset cancelled the handshake: still attempt a
                // bounded graceful disconnect (P2-3) instead of bypassing cleanup.
                self.bounded_disconnect(&ssh_session).await;
                return Err(err);
            }
        };
        if !self.is_active_generation(generation) {
            self.bounded_disconnect(&ssh_session).await;
            return Err(self.inactive_error(generation));
        }

        let session = Arc::new(InstanceSession {
            ssh: Arc::new(ssh_session),
            handshake,
            closed: AtomicBool::new(false),
        });
        if !self.store_session(generation, &session) {
            session.begin_disconnect();
            return Err(self.inactive_error(generation));
        }
        self.set_state_for(generation, InstanceState::Connected);
        if !self.is_active_generation(generation) {
            self.remove_session_if_same(&session);
            session.begin_disconnect();
            return Err(self.inactive_error(generation));
        }
        Ok(session)
    }

    async fn dial_inner(
        &self,
        dialer: &dyn TcpDialer,
        generation: Option<u64>,
    ) -> io::Result<BoxStream> {
        if !self.is_active_generation(generation) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "instance is stopped",
            ));
        }
        let endpoint = self
            .dial_endpoint()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let protocol = self.protocols.first().copied().unwrap_or(Protocol::Ossh);
        self.entry
            .validate_protocol(protocol)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        // Serialize dials (single-flight gate): concurrent callers cannot overwrite
        // each other's state transitions.
        let _gate = self.dial_gate.lock().await;
        if !self.is_active_generation(generation) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "instance is stopped",
            ));
        }

        // P1-4: transport-only dial_tcp shares the state machine with full
        // sessions, so it must never downgrade a live session's Connected state.
        let live_before = self.cached_live_session_for(generation).is_some();
        if !live_before {
            self.set_state_for(generation, InstanceState::Connecting);
        }
        let result = match self
            .dial_transport(dialer, endpoint, generation)
            .await
        {
            Ok(stream) => Ok(stream),
            Err(SessionError::Io(err)) => Err(err),
            Err(SessionError::Stopped) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "instance stopped during dial",
            )),
            Err(SessionError::Reset) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "instance sessions were reset",
            )),
            Err(SessionError::Timeout) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, "dial timed out"))
            }
            Err(other) => Err(io::Error::other(other.to_string())),
        };

        match result {
            Ok(stream) => {
                // Stop may have raced with the completed dial: never hand a
                // live stream to a stopped instance.
                if !self.is_active_generation(generation) {
                    drop(stream);
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "instance stopped during dial",
                    ));
                }
                if self.cached_live_session_for(generation).is_some() {
                    self.set_state_for(generation, InstanceState::Connected);
                } else {
                    // Transport-only primitive: leave state as `Connecting`;
                    // `Connected` is reserved for a full session.
                    self.set_state_for(generation, InstanceState::Connecting);
                }
                Ok(stream)
            }
            Err(err) => {
                if self.cached_live_session_for(generation).is_some() {
                    self.set_state_for(generation, InstanceState::Connected);
                } else {
                    self.set_state_for(generation, InstanceState::Idle);
                }
                Err(err)
            }
        }
    }
}

struct SessionPrecheck {
    endpoint: SocketAddr,
    host_key_policy: HostKeyPolicy,
    keyword: String,
    username: String,
    password: String,
    propagation_channel_id: String,
    sponsor_id: String,
}

/// One independent Psiphon outbound instance.
pub struct Instance {
    /// Outbound tag (from config); unique per instance by config layer.
    pub tag: String,
    /// Egress region from config, if any.
    pub egress_region: Option<String>,
    /// Protocols from config, in order.
    pub protocols: Vec<Protocol>,
    /// Psiphon propagation channel id from config, if any.
    pub propagation_channel_id: Option<String>,
    /// Psiphon sponsor id from config, if any.
    pub sponsor_id: Option<String>,
    inner: Arc<Inner>,
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.inner.stop();
    }
}

impl Instance {
    /// Build an instance from its config and decoded `ServerEntry`.
    ///
    /// Does not dial or spawn anything (build must stay lazy,
    /// SPIKE_OUTBOUND §3). If `tag` is empty, falls back to the entry's
    /// resolved tag or `"psiphon"`.
    pub fn new(config: &OutboundConfig, entry: ServerEntry) -> Self {
        Self::with_policy(config, entry, ReconnectPolicy::default())
    }

    /// Same as [`Self::new`] with an explicit reconnect policy.
    pub fn with_policy(
        config: &OutboundConfig,
        entry: ServerEntry,
        policy: ReconnectPolicy,
    ) -> Self {
        Self::with_policy_and_timeout(config, entry, policy, DEFAULT_DIAL_TIMEOUT)
    }

    /// Same as [`Self::with_policy`] with an explicit transport/connect stage timeout.
    pub fn with_policy_and_timeout(
        config: &OutboundConfig,
        entry: ServerEntry,
        policy: ReconnectPolicy,
        dial_timeout: Duration,
    ) -> Self {
        let tag = if config.tag.is_empty() {
            entry
                .resolved_tag()
                .unwrap_or_else(|| "psiphon".to_string())
        } else {
            config.tag.clone()
        };
        let (state_tx, _state_rx) = watch::channel(InstanceState::Idle);
        let inner = Arc::new(Inner {
            entry: Arc::new(entry),
            protocols: config.protocols.clone(),
            policy,
            dial_timeout,
            propagation_channel_id: config.propagation_channel_id.clone(),
            sponsor_id: config.sponsor_id.clone(),
            state: Mutex::new(InstanceState::Idle),
            state_tx,
            task: Mutex::new(TaskState::default()),
            dial_gate: tokio::sync::Mutex::new(()),
            connect_gate: tokio::sync::Mutex::new(()),
            session: Mutex::new(None),
            last_error: Mutex::new(None),
            disconnect_timeout_ms: AtomicU64::new(DISCONNECT_TIMEOUT.as_millis() as u64),
            #[cfg(test)]
            test_preferred_none: AtomicBool::new(false),
            #[cfg(test)]
            test_disconnect_hangs: AtomicBool::new(false),
        });
        Self {
            tag,
            egress_region: config.egress_region.clone(),
            protocols: config.protocols.clone(),
            propagation_channel_id: config.propagation_channel_id.clone(),
            sponsor_id: config.sponsor_id.clone(),
            inner,
        }
    }

    /// The entry owned exclusively by this instance.
    pub fn entry(&self) -> Arc<ServerEntry> {
        Arc::clone(&self.inner.entry)
    }

    /// Current state snapshot.
    pub fn state(&self) -> InstanceState {
        self.inner.state()
    }

    /// Subscribe to state changes.
    pub fn subscribe(&self) -> watch::Receiver<InstanceState> {
        self.inner.state_tx.subscribe()
    }

    /// Last session error recorded by connect/reconnect attempts, if any.
    pub fn last_error(&self) -> Option<String> {
        self.inner.last_error()
    }

    /// Exit identity for `OutboundInfo.addr` (SPIKE_OUTBOUND §7.2).
    ///
    /// Shape: `psiphon://<region>/<protocols>/<tag>`, matching
    /// [`OutboundConfig::exit_identity`].
    pub fn exit_identity(&self) -> String {
        let region = self.egress_region.as_deref().unwrap_or("unspecified");
        let protocols: Vec<&str> = self.protocols.iter().map(|p| p.as_str()).collect();
        format!("psiphon://{}/{}/{}", region, protocols.join(","), self.tag)
    }

    /// Dial the instance's `ipAddress:sshObfuscatedPort` through `dialer`,
    /// returning an abstract [`BoxStream`].
    ///
    /// This is the transport-only primitive: it performs `validate_ossh` and a
    /// single TCP dial bounded by `dial_timeout`, cancelled immediately by
    /// `stop()`. Success leaves the instance in [`InstanceState::Connecting`]
    /// (not `Connected`); use [`Self::connect_session`] for a full tunnel.
    pub async fn dial_tcp(&self, dialer: &dyn TcpDialer) -> io::Result<BoxStream> {
        self.inner.dial_inner(dialer, None).await
    }

    /// Establish (or reuse) the full Psiphon session:
    /// `validate_ossh` + hostkey precheck (before dial) -> TCP dial ->
    /// `ObfuscatedSshStream::new_client` (fresh random seeds) ->
    /// `PsiphonSshSession::connect_over_stream` (pinned host key, JSON password
    /// payload with fresh SessionId + `server-requests` + sponsor id) ->
    /// `psiphon-handshake` (config propagation/sponsor; version `"1"`, platform
    /// `std::env::consts::OS`, build rev `"515c9365"`, `WIFI`, `OSSH`, measured
    /// dial duration, candidate `"1"`).
    ///
    /// Single-flight: concurrent callers share one dial and receive the same
    /// `Arc<InstanceSession>`; a live cached session is returned directly; a
    /// closed session triggers a rebuild on the next call. `Connected` is only
    /// set after `psiphon-handshake` succeeds; failures return to `Idle` (the
    /// reconnect loop uses `Backoff`) and leave no cached session.
    ///
    /// `stop()` cancels an in-flight dial/handshake promptly and a stopped
    /// instance never returns `Ok`.
    pub async fn connect_session(
        &self,
        dialer: &dyn TcpDialer,
    ) -> Result<Arc<InstanceSession>, SessionError> {
        self.inner.connect_session(dialer, None).await
    }

    /// Convenience entry: open a `direct-tcpip` stream to `host:port`.
    ///
    /// Reuses the live cached session when present, otherwise establishes one
    /// via [`Self::connect_session`] first. Does not hold the connect gate
    /// while opening the channel.
    pub async fn open_direct_tcpip(
        &self,
        dialer: &dyn TcpDialer,
        host: &str,
        port: u16,
    ) -> io::Result<BoxStream> {
        let session = match self.inner.cached_live_session() {
            Some(session) => session,
            None => self
                .connect_session(dialer)
                .await
                .map_err(SessionError::into_io)?,
        };
        match session.open_direct_tcpip(host, port).await {
            Ok(stream) => Ok(stream),
            Err(err) => {
                if session.is_closed() {
                    self.inner.remove_session_if_same(&session);
                    let fresh = self
                        .connect_session(dialer)
                        .await
                        .map_err(SessionError::into_io)?;
                    return fresh.open_direct_tcpip(host, port).await;
                }
                Err(err)
            }
        }
    }

    /// Clear and disconnect the cached session, returning state to `Idle`
    /// unless the instance is terminally `Stopped`.
    ///
    /// Also bumps the session generation (P1-3) so any connect/handshake still
    /// in flight is invalidated: when it completes it will neither cache the
    /// session nor publish `Connected`, and returns [`SessionError::Reset`].
    pub fn reset_sessions(&self) {
        {
            let mut task = self.inner.task.lock().unwrap_or_else(|e| e.into_inner());
            if !task.stopped {
                task.generation = task.generation.wrapping_add(1);
            }
        }
        if let Some(session) = self.inner.take_session() {
            session.begin_disconnect();
        }
        if self.inner.state() != InstanceState::Stopped {
            self.inner.set_state(InstanceState::Idle);
        }
    }

    /// Recovery hook for link-change events: equivalent to [`Self::reset_sessions`]
    /// (clear cached session, return to `Idle`; `Stopped` is never resurrected).
    pub fn link_changed(&self) {
        self.reset_sessions();
    }

    /// Start the reconnect loop. Returns immediately; the task handle is kept
    /// inside the instance and is aborted by [`Self::stop`] or `Drop`.
    ///
    /// The background task only holds a `Weak` reference to the shared inner
    /// state, so it never forms an `Arc` cycle that would prevent `Drop`.
    ///
    /// Each iteration runs the full [`Self::connect_session`] flow, holds the
    /// session until it closes or the instance stops, then reconnects with
    /// backoff reset after a successful handshake. Permanent errors
    /// ([`SessionError::InvalidConfig`]) stop retrying, record
    /// [`Self::last_error`], and return to `Idle`.
    pub fn start_reconnect(self: &Arc<Self>, dialer: Arc<dyn TcpDialer>) {
        // Hold the task lock across the stopped check, old-handle abort, spawn
        // and handle store so concurrent start_reconnect / stop calls cannot
        // lose a handle or resurrect a stopped instance.
        let mut task = self.inner.task.lock().unwrap_or_else(|e| e.into_inner());
        if task.stopped {
            return;
        }
        if let Some(old) = task.handle.take() {
            old.abort();
        }
        task.generation = task.generation.wrapping_add(1);
        let generation = task.generation;
        let weak: Weak<Inner> = Arc::downgrade(&self.inner);

        let handle = tokio::spawn(async move {
            let Some(inner) = weak.upgrade() else {
                return;
            };
            let initial_backoff = inner.policy.initial_backoff;
            drop(inner);
            let mut backoff = initial_backoff;
            loop {
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                if !inner.is_active_generation(Some(generation)) {
                    break;
                }
                match inner.connect_session(dialer.as_ref(), Some(generation)).await {
                    Ok(session) => {
                        backoff = initial_backoff;
                        // Hold the session until it closes or the instance stops.
                        let mut state_rx = inner.state_tx.subscribe();
                        loop {
                            if !inner.is_active_generation(Some(generation)) {
                                break;
                            }
                            if session.is_closed() {
                                break;
                            }
                            if *state_rx.borrow() == InstanceState::Stopped {
                                break;
                            }
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                                changed = state_rx.changed() => {
                                    if changed.is_err()
                                        || *state_rx.borrow() == InstanceState::Stopped
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        if !inner.is_active_generation(Some(generation)) {
                            break;
                        }
                        inner.remove_session_if_same(&session);
                        session.begin_disconnect();
                        inner.set_state_for(Some(generation), InstanceState::Idle);
                        let mut state_rx = inner.state_tx.subscribe();
                        if sleep_or_stopped(initial_backoff, &mut state_rx).await {
                            break;
                        }
                    }
                    Err(err) => {
                        if !inner.is_active_generation(Some(generation)) {
                            break;
                        }
                        if err.is_permanent() {
                            inner.record_error(&err);
                            inner.set_state_for(Some(generation), InstanceState::Idle);
                            break;
                        }
                        inner.set_state_for(Some(generation), InstanceState::Backoff);
                        let delay = backoff;
                        backoff = inner.policy.next(backoff);
                        let mut state_rx = inner.state_tx.subscribe();
                        if sleep_or_stopped(delay, &mut state_rx).await {
                            break;
                        }
                    }
                }
            }
        });
        task.handle = Some(handle);
    }

    /// Stop the instance: set state to `Stopped`, abort the reconnect task,
    /// cancel any in-flight connect, and clear/disconnect the live session.
    pub fn stop(&self) {
        self.inner.stop();
    }

    /// Whether a reconnect task is currently registered and still running.
    pub fn is_reconnect_running(&self) -> bool {
        self.inner
            .task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .handle
            .as_ref()
            .map(|h| !h.is_finished())
            .unwrap_or(false)
    }

    #[cfg(test)]
    fn set_test_preferred_none(&self) {
        self.inner.test_preferred_none.store(true, Ordering::SeqCst);
    }
}

/// Sleep for `delay`, returning `true` early if the instance becomes `Stopped`.
async fn sleep_or_stopped(delay: Duration, state_rx: &mut watch::Receiver<InstanceState>) -> bool {
    if *state_rx.borrow() == InstanceState::Stopped {
        return true;
    }
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = &mut sleep => return *state_rx.borrow() == InstanceState::Stopped,
            changed = state_rx.changed() => {
                if changed.is_err() {
                    return true;
                }
                if *state_rx.borrow() == InstanceState::Stopped {
                    return true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OutboundConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TEST_HOST_KEY: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIDvRSqtvhrCwd1IRMFR6WdMOXk15olm56h8xogFThWWn";
    const TEST_PROPAGATION: &str = "24BCA4EE20BEB92C";
    const TEST_SPONSOR: &str = "721AE60D76700F5A";

    fn test_entry(port: u16) -> ServerEntry {
        ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":{port},"sshObfuscatedKey":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","sshUsername":"u","sshPassword":"p","sshHostKey":"{TEST_HOST_KEY}","capabilities":["ssh-api-requests","OSSH"]}}"#
        ))
        .unwrap()
    }

    fn test_config(tag: &str, region: Option<&str>) -> OutboundConfig {
        let region_part = region
            .map(|r| format!(r#","egress_region":"{r}""#))
            .unwrap_or_default();
        OutboundConfig::from_json_str(&format!(
            r#"{{"type":"psiphon","tag":"{tag}","propagation_channel_id":"{TEST_PROPAGATION}","sponsor_id":"{TEST_SPONSOR}"{region_part}}}"#
        ))
        .unwrap()
    }

    fn test_config_without_ids(tag: &str) -> OutboundConfig {
        OutboundConfig::from_json_str(&format!(r#"{{"type":"psiphon","tag":"{tag}"}}"#)).unwrap()
    }

    #[derive(Default)]
    struct RecordingDialer {
        target: Mutex<Option<SocketAddr>>,
        calls: AtomicUsize,
        fail: bool,
    }

    impl TcpDialer for RecordingDialer {
        fn dial_tcp<'a>(&'a self, dst: SocketAddr) -> TcpDialFuture<'a> {
            Box::pin(async move {
                *self.target.lock().unwrap() = Some(dst);
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "mock failure",
                    ))
                } else {
                    let stream = tokio::net::TcpStream::connect(dst).await?;
                    Ok(Box::new(stream) as BoxStream)
                }
            })
        }
    }

    struct PendingDialer;

    impl TcpDialer for PendingDialer {
        fn dial_tcp<'a>(&'a self, _dst: SocketAddr) -> TcpDialFuture<'a> {
            Box::pin(async move {
                std::future::pending::<()>().await;
                unreachable!()
            })
        }
    }

    #[tokio::test]
    async fn dial_tcp_dials_entry_endpoint_through_injected_dialer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            socket.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            socket.write_all(b"pong").await.unwrap();
        });

        let inst = Instance::new(&test_config("psi-a", Some("US")), test_entry(addr.port()));
        assert_eq!(inst.state(), InstanceState::Idle);

        let dialer = RecordingDialer::default();
        let mut stream = inst.dial_tcp(&dialer).await.unwrap();
        assert_eq!(*dialer.target.lock().unwrap(), Some(addr));
        // Transport-only success: `Connected` is reserved for a full session.
        assert_eq!(inst.state(), InstanceState::Connecting);

        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        accept.await.unwrap();
    }

    #[tokio::test]
    async fn dial_tcp_failure_returns_to_idle() {
        let inst = Instance::new(&test_config("psi-a", None), test_entry(12345));
        let dialer = RecordingDialer {
            fail: true,
            ..Default::default()
        };
        let err = inst.dial_tcp(&dialer).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(inst.state(), InstanceState::Idle);
        assert_eq!(
            *dialer.target.lock().unwrap(),
            Some("127.0.0.1:12345".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn dial_tcp_rejects_incomplete_entry() {
        let entry = ServerEntry::from_json_str(r#"{"ipAddress":"127.0.0.1"}"#).unwrap();
        let inst = Instance::new(&test_config("psi-a", None), entry);
        let dialer = RecordingDialer::default();
        let err = inst.dial_tcp(&dialer).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(inst.state(), InstanceState::Idle);
    }

    #[tokio::test]
    async fn dial_tcp_applies_timeout() {
        let policy = ReconnectPolicy::default();
        let inst = Instance::with_policy_and_timeout(
            &test_config("psi-timeout", None),
            test_entry(12345),
            policy,
            Duration::from_millis(20),
        );
        let err = inst.dial_tcp(&PendingDialer).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(inst.state(), InstanceState::Idle);
    }

    #[tokio::test]
    async fn dial_tcp_stop_during_dial_does_not_return_ok() {
        struct GatedDialer {
            started: Arc<tokio::sync::Notify>,
            release: Arc<tokio::sync::Notify>,
        }
        impl TcpDialer for GatedDialer {
            fn dial_tcp<'a>(&'a self, _dst: SocketAddr) -> TcpDialFuture<'a> {
                Box::pin(async move {
                    let (client, _server) = tokio::io::duplex(64);
                    self.started.notify_one();
                    self.release.notified().await;
                    Ok(Box::new(client) as BoxStream)
                })
            }
        }

        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let dialer = GatedDialer {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        };
        let inst = Arc::new(Instance::new(
            &test_config("psi-stop-race", None),
            test_entry(12345),
        ));
        let dial_inst = Arc::clone(&inst);
        let dial_task = tokio::spawn(async move { dial_inst.dial_tcp(&dialer).await });

        started.notified().await;
        inst.stop();
        // stop() must cancel the pending dial immediately without waiting for
        // the dialer's release notification or the full dial timeout.
        let err = tokio::time::timeout(Duration::from_millis(200), dial_task)
            .await
            .expect("stop must cancel pending dial promptly")
            .unwrap()
            .expect_err("stopped dial must fail");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(inst.state(), InstanceState::Stopped);
        release.notify_one();
    }

    #[tokio::test]
    async fn dial_tcp_concurrent_calls_are_serialized() {
        struct ConcurrencyDialer {
            active: AtomicUsize,
            max_active: AtomicUsize,
            calls: AtomicUsize,
        }
        impl TcpDialer for ConcurrencyDialer {
            fn dial_tcp<'a>(&'a self, _dst: SocketAddr) -> TcpDialFuture<'a> {
                Box::pin(async move {
                    let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_active.fetch_max(now, Ordering::SeqCst);
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    self.active.fetch_sub(1, Ordering::SeqCst);
                    let (client, _server) = tokio::io::duplex(64);
                    Ok(Box::new(client) as BoxStream)
                })
            }
        }

        let inst = Arc::new(Instance::new(
            &test_config("psi-singleflight", None),
            test_entry(12345),
        ));
        let dialer = Arc::new(ConcurrencyDialer {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
        });
        let a = {
            let inst = Arc::clone(&inst);
            let dialer = Arc::clone(&dialer);
            tokio::spawn(async move { inst.dial_tcp(dialer.as_ref()).await })
        };
        let b = {
            let inst = Arc::clone(&inst);
            let dialer = Arc::clone(&dialer);
            tokio::spawn(async move { inst.dial_tcp(dialer.as_ref()).await })
        };
        a.await.unwrap().unwrap();
        b.await.unwrap().unwrap();
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 2);
        assert_eq!(dialer.max_active.load(Ordering::SeqCst), 1);
        assert_eq!(inst.state(), InstanceState::Connecting);
    }

    #[test]
    fn instances_are_independent() {
        let a = Instance::new(&test_config("psi-a", Some("US")), test_entry(1001));
        let b = Instance::new(&test_config("psi-b", Some("DE")), test_entry(2002));
        assert_ne!(a.tag, b.tag);
        assert_eq!(a.entry().ossh_endpoint().unwrap().port(), 1001);
        assert_eq!(b.entry().ossh_endpoint().unwrap().port(), 2002);
        a.inner.set_state(InstanceState::Connecting);
        assert_eq!(a.state(), InstanceState::Connecting);
        assert_eq!(b.state(), InstanceState::Idle);
        assert_eq!(a.exit_identity(), "psiphon://US/OSSH/psi-a");
        assert_eq!(b.exit_identity(), "psiphon://DE/OSSH/psi-b");
    }

    #[tokio::test]
    async fn dial_tcp_uses_configured_protocol_port() {
        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":1111,"tlsOSSHPort":2222,"sshObfuscatedKey":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","meekObfuscatedKey":"meek-obfs-key","sshUsername":"u","sshPassword":"p","sshHostKey":"{TEST_HOST_KEY}","capabilities":["ssh-api-requests","OSSH","TLS"]}}"#
        ))
        .unwrap();
        let cfg = OutboundConfig::from_json_str(&format!(
            r#"{{"type":"psiphon","tag":"psi-tls","protocols":["TLS-OSSH"],"propagation_channel_id":"{TEST_PROPAGATION}","sponsor_id":"{TEST_SPONSOR}"}}"#
        ))
        .unwrap();
        let inst = Instance::new(&cfg, entry);
        let dialer = RecordingDialer {
            fail: true,
            ..Default::default()
        };
        let _ = inst.dial_tcp(&dialer).await;
        assert_eq!(
            *dialer.target.lock().unwrap(),
            Some("127.0.0.1:2222".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn two_instances_independent_one_stopped_one_alive() {
        let a = Arc::new(Instance::with_policy(
            &test_config("psi-alive", Some("US")),
            test_entry(1001),
            ReconnectPolicy {
                initial_backoff: Duration::from_millis(2),
                max_backoff: Duration::from_millis(5),
                multiplier: 2,
            },
        ));
        let b = Arc::new(Instance::with_policy(
            &test_config("psi-stopped", Some("DE")),
            test_entry(2002),
            ReconnectPolicy {
                initial_backoff: Duration::from_millis(2),
                max_backoff: Duration::from_millis(5),
                multiplier: 2,
            },
        ));
        let dialer_a = Arc::new(RecordingDialer {
            fail: true,
            ..Default::default()
        });
        let dialer_b = Arc::new(RecordingDialer {
            fail: true,
            ..Default::default()
        });

        a.start_reconnect(dialer_a.clone());
        b.start_reconnect(dialer_b.clone());
        b.stop();

        assert_eq!(b.state(), InstanceState::Stopped);
        assert!(!b.is_reconnect_running());
        let b_calls = dialer_b.calls.load(Ordering::SeqCst);

        for _ in 0..200 {
            if dialer_a.calls.load(Ordering::SeqCst) >= 2
                && matches!(a.state(), InstanceState::Backoff | InstanceState::Idle)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(dialer_a.calls.load(Ordering::SeqCst) >= 2);
        assert_ne!(a.state(), InstanceState::Stopped);
        assert!(a.is_reconnect_running());
        assert_eq!(dialer_b.calls.load(Ordering::SeqCst), b_calls);
        assert_eq!(a.tag, "psi-alive");
        assert_eq!(b.tag, "psi-stopped");
        assert_eq!(a.egress_region.as_deref(), Some("US"));
        assert_eq!(b.egress_region.as_deref(), Some("DE"));
        assert_ne!(
            a.entry().ossh_endpoint().unwrap(),
            b.entry().ossh_endpoint().unwrap()
        );

        a.stop();
        assert_eq!(a.state(), InstanceState::Stopped);
    }

    #[test]
    fn reconnect_policy_backs_off_and_caps() {
        let p = ReconnectPolicy {
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(250),
            multiplier: 2,
        };
        let d1 = p.next(Duration::from_millis(100));
        assert_eq!(d1, Duration::from_millis(200));
        let d2 = p.next(d1);
        assert_eq!(d2, Duration::from_millis(250));
        let d3 = p.next(d2);
        assert_eq!(d3, Duration::from_millis(250));
    }

    #[tokio::test]
    async fn reconnect_task_retries_with_backoff_and_stops() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let entry = test_entry(port);
        let policy = ReconnectPolicy {
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(10),
            multiplier: 2,
        };
        let inst = Arc::new(Instance::with_policy(
            &test_config("psi-retry", None),
            entry,
            policy,
        ));
        let dialer = Arc::new(RecordingDialer {
            fail: true,
            ..Default::default()
        });
        inst.start_reconnect(dialer.clone());
        assert!(inst.is_reconnect_running());

        let mut observed_backoff = false;
        for _ in 0..200 {
            if dialer.calls.load(Ordering::SeqCst) >= 2
                && inst.state() == InstanceState::Backoff
            {
                observed_backoff = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(dialer.calls.load(Ordering::SeqCst) >= 2);
        assert!(observed_backoff, "state was {:?}", inst.state());

        inst.stop();
        assert_eq!(inst.state(), InstanceState::Stopped);
        assert!(!inst.is_reconnect_running());

        let calls_after_stop = dialer.calls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(dialer.calls.load(Ordering::SeqCst), calls_after_stop);
    }

    #[tokio::test]
    async fn drop_releases_instance_and_stops_reconnect_task() {
        let inst = Arc::new(Instance::with_policy(
            &test_config("psi-drop", None),
            test_entry(12345),
            ReconnectPolicy {
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(5),
                multiplier: 2,
            },
        ));
        let weak = Arc::downgrade(&inst);
        let dialer = Arc::new(RecordingDialer {
            fail: true,
            ..Default::default()
        });
        inst.start_reconnect(dialer.clone());

        for _ in 0..200 {
            if dialer.calls.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(dialer.calls.load(Ordering::SeqCst) >= 1);

        drop(inst);
        let mut released = false;
        for _ in 0..200 {
            if weak.upgrade().is_none() {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(released, "Instance must be dropped while reconnect task exists");

        let calls_after_drop = dialer.calls.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(dialer.calls.load(Ordering::SeqCst), calls_after_drop);
    }

    #[tokio::test]
    async fn concurrent_start_and_stop_are_race_safe() {
        for _ in 0..20 {
            let inst = Arc::new(Instance::with_policy(
                &test_config("psi-race", None),
                test_entry(12345),
                ReconnectPolicy {
                    initial_backoff: Duration::from_millis(1),
                    max_backoff: Duration::from_millis(2),
                    multiplier: 2,
                },
            ));
            let dialer = Arc::new(RecordingDialer {
                fail: true,
                ..Default::default()
            });
            let a = {
                let inst = Arc::clone(&inst);
                let dialer = Arc::clone(&dialer);
                tokio::spawn(async move { inst.start_reconnect(dialer) })
            };
            let b = {
                let inst = Arc::clone(&inst);
                let dialer = Arc::clone(&dialer);
                tokio::spawn(async move { inst.start_reconnect(dialer) })
            };
            let stopper = {
                let inst = Arc::clone(&inst);
                tokio::spawn(async move { inst.stop() })
            };
            let _ = tokio::join!(a, b, stopper);
            inst.stop();
            assert_eq!(inst.state(), InstanceState::Stopped);
            assert!(!inst.is_reconnect_running());
            let calls = dialer.calls.load(Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert_eq!(dialer.calls.load(Ordering::SeqCst), calls);
        }
    }

    #[tokio::test]
    async fn dial_tcp_after_stop_fails() {
        let inst = Instance::new(&test_config("psi-a", None), test_entry(9999));
        inst.stop();
        let dialer = RecordingDialer::default();
        let err = inst.dial_tcp(&dialer).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(inst.state(), InstanceState::Stopped);
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn state_subscription_sees_transitions() {
        let inst = Instance::new(&test_config("psi-a", None), test_entry(9999));
        let mut rx = inst.subscribe();
        assert_eq!(*rx.borrow_and_update(), InstanceState::Idle);
        let dialer = RecordingDialer {
            fail: true,
            ..Default::default()
        };
        let _ = inst.dial_tcp(&dialer).await;
        rx.changed().await.unwrap();
        assert!(matches!(
            *rx.borrow(),
            InstanceState::Idle | InstanceState::Connecting
        ));
    }

    // -----------------------------------------------------------------------
    // Session wiring tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn connect_session_prechecks_config_and_hostkey_before_dial() {
        // Missing propagation/sponsor ids -> InvalidConfig, no dial.
        let inst = Instance::new(&test_config_without_ids("psi-no-ids"), test_entry(12345));
        let dialer = RecordingDialer::default();
        let err = inst.connect_session(&dialer).await.unwrap_err();
        assert!(matches!(err, SessionError::InvalidConfig(_)));
        assert!(err.is_permanent());
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(inst.state(), InstanceState::Idle);

        // Base64-valid but not an SSH wire public key -> InvalidConfig before dial.
        let bad_entry = ServerEntry::from_json_str(
            r#"{"ipAddress":"127.0.0.1","sshObfuscatedPort":12345,"sshObfuscatedKey":"aabb","sshUsername":"u","sshPassword":"p","sshHostKey":"AAAAAAAAAAAAAAAAAAAAAA==","capabilities":["OSSH","ssh-api-requests"]}"#,
        )
        .unwrap();
        let inst = Instance::new(&test_config("psi-bad-hostkey", None), bad_entry);
        let dialer = RecordingDialer::default();
        let err = inst.connect_session(&dialer).await.unwrap_err();
        assert!(matches!(err, SessionError::InvalidConfig(_)));
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 0);
        assert_eq!(inst.state(), InstanceState::Idle);
        let text = format!("{err:?} {err}");
        assert!(!text.contains("AAAAAAAAAAAAAAAAAAAAAA=="));
        assert!(!text.contains("00112233445566778899aabbccddeeff"));
        assert!(!text.contains("\"p\""));
    }

    #[tokio::test]
    async fn connect_session_stop_during_handshake_cancels_promptly() {
        // A peer that accepts TCP and speaks nothing: OSSH -> russh connect
        // blocks waiting for server banner; stop() must cancel immediately.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _accept = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            // Hold the socket open without sending anything.
            std::future::pending::<()>().await;
        });
        let inst = Arc::new(Instance::with_policy_and_timeout(
            &test_config("psi-handshake-stop", None),
            test_entry(port),
            ReconnectPolicy::default(),
            Duration::from_secs(10),
        ));
        let dialer = Arc::new(RecordingDialer::default());
        let inst_for_task = Arc::clone(&inst);
        let dialer_for_task = Arc::clone(&dialer);
        let task = tokio::spawn(async move {
            inst_for_task
                .connect_session(dialer_for_task.as_ref())
                .await
        });
        // Wait until the dial happened and connect is in handshake/SSH wait.
        for _ in 0..200 {
            if dialer.calls.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(inst.state(), InstanceState::Handshaking);
        inst.stop();
        let result = tokio::time::timeout(Duration::from_millis(300), task)
            .await
            .expect("stop must cancel pending handshake promptly")
            .unwrap();
        assert!(matches!(result, Err(SessionError::Stopped)));
        assert_eq!(inst.state(), InstanceState::Stopped);
        assert!(inst.inner.take_session().is_none());
    }

    #[tokio::test]
    async fn connect_session_stop_closes_silent_peer_and_reaps_ssh_connect_task() {
        // P1-1: accept TCP, never send an SSH banner. stop() must return promptly
        // and the peer must observe the client connection closing (EOF/reset),
        // proving the spawned russh connect task + stream were reaped.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sock_tx, sock_rx) = tokio::sync::oneshot::channel();
        let accept_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let _ = sock_tx.send(sock);
        });
        let inst = Arc::new(Instance::with_policy_and_timeout(
            &test_config("psi-silent-stop", None),
            test_entry(port),
            ReconnectPolicy::default(),
            Duration::from_secs(10),
        ));
        let dialer = Arc::new(RecordingDialer::default());
        let inst_for_task = Arc::clone(&inst);
        let dialer_for_task = Arc::clone(&dialer);
        let task = tokio::spawn(async move {
            inst_for_task
                .connect_session(dialer_for_task.as_ref())
                .await
        });
        for _ in 0..500 {
            if dialer.calls.load(Ordering::SeqCst) >= 1
                && inst.state() == InstanceState::Handshaking
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(inst.state(), InstanceState::Handshaking);
        tokio::time::sleep(Duration::from_millis(20)).await;
        inst.stop();
        let result = tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("stop must cancel pending SSH connect promptly")
            .unwrap();
        assert!(matches!(result, Err(SessionError::Stopped)));
        assert_eq!(inst.state(), InstanceState::Stopped);

        accept_task.await.unwrap();
        let mut peer = sock_rx.await.unwrap();
        let mut buf = [0u8; 1024];
        let mut closed = false;
        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(100), peer.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    closed = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                Ok(Err(_)) => {
                    closed = true;
                    break;
                }
                Err(_) => break,
            }
        }
        assert!(closed, "silent peer must observe EOF/close after stop");
    }

    #[tokio::test]
    async fn connect_gate_releases_when_cleanup_disconnect_hangs() {
        // P1-2: inject a hanging disconnect inside the gate's cleanup path with a
        // short timeout; the first connect must finish by abandoning disconnect,
        // and a follow-up connect must acquire the gate (no deadlock).
        use crate::ossh::{ObfuscatedSshStream as OsshStream, ServerConfig};
        use russh::keys::ssh_key::{Algorithm, PrivateKey};

        let keyword = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key_b64 = {
            use russh::keys::PublicKeyBase64;
            host_key.public_key().public_key_base64()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received_auth: Arc<Mutex<Vec<SshPasswordPayload>>> = Arc::new(Mutex::new(Vec::new()));
        let auth_clone = Arc::clone(&received_auth);
        let keyword_owned = keyword.to_owned();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let keyword = keyword_owned.clone();
                let host_key = host_key.clone();
                let auth = Arc::clone(&auth_clone);
                tokio::spawn(async move {
                    let ossh = match OsshStream::accept_server(
                        tcp,
                        ServerConfig::new(keyword),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let mut cfg = russh::server::Config {
                        server_id: russh::SshId::Standard(std::borrow::Cow::Borrowed(
                            "SSH-2.0-Psiphon",
                        )),
                        auth_rejection_time: Duration::from_millis(10),
                        inactivity_timeout: Some(Duration::from_secs(30)),
                        ..Default::default()
                    };
                    cfg.keys.push(host_key);
                    let handler = RejectingMockSshServer {
                        expected_user: "u".to_owned(),
                        expected_password: "p".to_owned(),
                        received_auth: auth,
                    };
                    if let Ok(running) =
                        russh::server::run_stream(Arc::new(cfg), ossh, handler).await
                    {
                        let _ = running.await;
                    }
                });
            }
        });
        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":{port},"sshObfuscatedKey":"{keyword}","sshUsername":"u","sshPassword":"p","sshHostKey":"{host_key_b64}","capabilities":["ssh-api-requests","OSSH"]}}"#
        ))
        .unwrap();
        let inst = Arc::new(Instance::with_policy_and_timeout(
            &test_config("psi-hung-disconnect", None),
            entry,
            ReconnectPolicy::default(),
            Duration::from_secs(5),
        ));
        inst.inner.set_test_disconnect_timeout(Duration::from_millis(50));
        inst.inner.set_test_disconnect_hangs(true);
        let dialer = Arc::new(RecordingDialer::default());

        let first = tokio::time::timeout(
            Duration::from_secs(3),
            inst.connect_session(dialer.as_ref()),
        )
        .await
        .expect("first connect must not hang on cleanup disconnect")
        .unwrap_err();
        assert!(matches!(first, SessionError::Handshake(_)), "{first:?}");
        assert_eq!(inst.state(), InstanceState::Idle);
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 1);

        let second = tokio::time::timeout(
            Duration::from_secs(3),
            inst.connect_session(dialer.as_ref()),
        )
        .await
        .expect("second connect must acquire the released gate without deadlock")
        .unwrap_err();
        assert!(matches!(second, SessionError::Handshake(_)), "{second:?}");
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 2);

        inst.inner.set_test_disconnect_hangs(false);
        inst.stop();
        server_task.abort();
    }

    #[test]
    fn permanent_errors_include_hostkey_mismatch_and_auth_rejection() {
        assert!(SessionError::InvalidConfig("x".into()).is_permanent());
        assert!(SessionError::Ssh(AdapterError::AuthRejected {
            partial_success: false
        })
        .is_permanent());
        assert!(SessionError::Ssh(AdapterError::Ssh(russh::Error::UnknownKey)).is_permanent());
        // Transient/other SSH errors are still retryable.
        assert!(!SessionError::Ssh(AdapterError::Ssh(russh::Error::Disconnect)).is_permanent());
        assert!(!SessionError::Ssh(AdapterError::Ssh(russh::Error::ConnectionTimeout))
            .is_permanent());
        assert!(!SessionError::Handshake("denied".into()).is_permanent());
        assert!(!SessionError::Stopped.is_permanent());
        assert!(!SessionError::Reset.is_permanent());
    }

    #[tokio::test]
    async fn start_reconnect_stops_on_auth_rejected_and_hostkey_mismatch() {
        use crate::ossh::{ObfuscatedSshStream as OsshStream, ServerConfig};
        use russh::keys::ssh_key::{Algorithm, PrivateKey};

        let keyword = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key_b64 = {
            use russh::keys::PublicKeyBase64;
            host_key.public_key().public_key_base64()
        };
        let wrong_host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let wrong_host_key_b64 = {
            use russh::keys::PublicKeyBase64;
            wrong_host_key.public_key().public_key_base64()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received_auth: Arc<Mutex<Vec<SshPasswordPayload>>> = Arc::new(Mutex::new(Vec::new()));
        let auth_clone = Arc::clone(&received_auth);
        let keyword_owned = keyword.to_owned();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let keyword = keyword_owned.clone();
                let host_key = host_key.clone();
                let auth = Arc::clone(&auth_clone);
                tokio::spawn(async move {
                    let ossh = match OsshStream::accept_server(
                        tcp,
                        ServerConfig::new(keyword),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let mut cfg = russh::server::Config {
                        server_id: russh::SshId::Standard(std::borrow::Cow::Borrowed(
                            "SSH-2.0-Psiphon",
                        )),
                        auth_rejection_time: Duration::from_millis(10),
                        inactivity_timeout: Some(Duration::from_secs(30)),
                        ..Default::default()
                    };
                    cfg.keys.push(host_key);
                    let handler = RejectingMockSshServer {
                        expected_user: "u".to_owned(),
                        expected_password: "server-expects-other-password".to_owned(),
                        received_auth: auth,
                    };
                    if let Ok(running) =
                        russh::server::run_stream(Arc::new(cfg), ossh, handler).await
                    {
                        let _ = running.await;
                    }
                });
            }
        });

        let make_entry = |host_key_b64: &str| {
            ServerEntry::from_json_str(&format!(
                r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":{port},"sshObfuscatedKey":"{keyword}","sshUsername":"u","sshPassword":"p","sshHostKey":"{host_key_b64}","capabilities":["ssh-api-requests","OSSH"]}}"#
            ))
            .unwrap()
        };
        let fast_policy = ReconnectPolicy {
            initial_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
            multiplier: 2,
        };

        // (a) Host-key pin matches, password rejected -> permanent, loop stops.
        let inst_a = Arc::new(Instance::with_policy(
            &test_config("psi-auth-rejected", None),
            make_entry(&host_key_b64),
            fast_policy,
        ));
        let dialer_a = Arc::new(RecordingDialer::default());
        inst_a.start_reconnect(dialer_a.clone());
        for _ in 0..400 {
            if !inst_a.is_reconnect_running() && inst_a.state() == InstanceState::Idle {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!inst_a.is_reconnect_running());
        assert_eq!(inst_a.state(), InstanceState::Idle);
        assert_eq!(dialer_a.calls.load(Ordering::SeqCst), 1);
        let last_a = inst_a.last_error().expect("auth error recorded");
        assert!(
            last_a.contains("authentication rejected"),
            "last_error={last_a}"
        );

        // (b) Host-key pin mismatch -> permanent, loop stops.
        let inst_b = Arc::new(Instance::with_policy(
            &test_config("psi-hostkey-mismatch", None),
            make_entry(&wrong_host_key_b64),
            fast_policy,
        ));
        let dialer_b = Arc::new(RecordingDialer::default());
        inst_b.start_reconnect(dialer_b.clone());
        for _ in 0..400 {
            if !inst_b.is_reconnect_running() && inst_b.state() == InstanceState::Idle {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!inst_b.is_reconnect_running());
        assert_eq!(inst_b.state(), InstanceState::Idle);
        assert_eq!(dialer_b.calls.load(Ordering::SeqCst), 1);
        let last_b = inst_b.last_error().expect("hostkey error recorded");
        assert!(
            last_b.contains("Unknown server key"),
            "last_error={last_b}"
        );

        inst_a.stop();
        inst_b.stop();
        server_task.abort();
    }

    #[tokio::test]
    async fn start_reconnect_stops_on_permanent_config_error() {
        let inst = Arc::new(Instance::with_policy(
            &test_config_without_ids("psi-permanent"),
            test_entry(12345),
            ReconnectPolicy {
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(2),
                multiplier: 2,
            },
        ));
        let dialer = Arc::new(RecordingDialer::default());
        inst.start_reconnect(dialer.clone());
        for _ in 0..200 {
            if !inst.is_reconnect_running() && inst.state() == InstanceState::Idle {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(!inst.is_reconnect_running());
        assert_eq!(inst.state(), InstanceState::Idle);
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 0);
        let last = inst.last_error().expect("permanent error recorded");
        assert!(last.contains("invalid configuration"));
    }

    #[tokio::test]
    async fn reset_sessions_during_handshake_invalidates_in_flight_generation() {
        use russh::keys::ssh_key::{Algorithm, PrivateKey};
        use russh::keys::PublicKeyBase64;

        let keyword = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key_b64 = host_key.public_key().public_key_base64();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let records: Arc<Mutex<Vec<MockAccepted>>> = Arc::new(Mutex::new(Vec::new()));
        let reached = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let keyword_owned = keyword.to_owned();
        let records_clone = Arc::clone(&records);
        let reached_clone = Arc::clone(&reached);
        let release_clone = Arc::clone(&release);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let keyword = keyword_owned.clone();
                let records = Arc::clone(&records_clone);
                let reached = Arc::clone(&reached_clone);
                let release = Arc::clone(&release_clone);
                tokio::spawn(async move {
                    serve_none_kex_mock(
                        tcp,
                        keyword,
                        records,
                        Some((reached, release)),
                    )
                    .await;
                });
            }
        });
        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":{port},"sshObfuscatedKey":"{keyword}","sshUsername":"u","sshPassword":"p","sshHostKey":"{host_key_b64}","capabilities":["ssh-api-requests","OSSH"]}}"#
        ))
        .unwrap();
        let inst = Arc::new(Instance::with_policy_and_timeout(
            &test_config("psi-reset-inflight", None),
            entry,
            ReconnectPolicy::default(),
            Duration::from_secs(5),
        ));
        inst.set_test_preferred_none();
        let dialer = Arc::new(RecordingDialer::default());
        let inst_for_task = Arc::clone(&inst);
        let dialer_for_task = Arc::clone(&dialer);
        let task = tokio::spawn(async move {
            inst_for_task
                .connect_session(dialer_for_task.as_ref())
                .await
        });

        tokio::time::timeout(Duration::from_secs(2), reached.notified())
            .await
            .expect("mock server must reach psiphon-handshake");
        // Handshake is pending; reset must invalidate this in-flight generation.
        inst.reset_sessions();
        assert_eq!(inst.state(), InstanceState::Idle);
        release.notify_one();

        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("connect must complete after reset")
            .unwrap();
        assert!(
            matches!(result, Err(SessionError::Reset)),
            "expected Reset, got {:?}",
            result.map(|_| "Ok(session)")
        );
        assert_ne!(inst.state(), InstanceState::Connected);
        assert_eq!(inst.state(), InstanceState::Idle);
        assert!(inst.inner.take_session().is_none());

        inst.stop();
        server_task.abort();
    }

    #[tokio::test]
    async fn reset_sessions_and_link_changed_do_not_resurrect_stopped() {
        let inst = Instance::new(&test_config("psi-reset", None), test_entry(9999));
        inst.inner.set_state(InstanceState::Connected);
        inst.reset_sessions();
        assert_eq!(inst.state(), InstanceState::Idle);
        inst.inner.set_state(InstanceState::Connected);
        inst.link_changed();
        assert_eq!(inst.state(), InstanceState::Idle);
        inst.stop();
        assert_eq!(inst.state(), InstanceState::Stopped);
        inst.reset_sessions();
        inst.link_changed();
        assert_eq!(inst.state(), InstanceState::Stopped);
    }

    // -----------------------------------------------------------------------
    // Mock russh-server integration: OSSH + JSON auth reached, handshake
    // rejected by russh's default global-request handling.
    // -----------------------------------------------------------------------

    struct RejectingMockSshServer {
        expected_user: String,
        expected_password: String,
        received_auth: Arc<Mutex<Vec<SshPasswordPayload>>>,
    }

    impl russh::server::Handler for RejectingMockSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<russh::server::Auth, Self::Error> {
            if user != self.expected_user {
                return Ok(russh::server::Auth::reject());
            }
            let Ok(payload) = serde_json::from_str::<SshPasswordPayload>(password) else {
                return Ok(russh::server::Auth::reject());
            };
            let ok = payload.ssh_password.as_deref() == Some(self.expected_password.as_str())
                && payload
                    .client_capabilities
                    .iter()
                    .any(|c| c == CLIENT_CAPABILITY_SERVER_REQUESTS);
            if let Ok(mut guard) = self.received_auth.lock() {
                guard.push(payload);
            }
            if ok {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::reject())
            }
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            _host: &str,
            _port: u32,
            _origin: &str,
            _origin_port: u32,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
            Ok(())
        }
    }

    #[tokio::test]
    async fn instance_chain_reaches_auth_and_handshake_rejection_not_connected() {
        use crate::ossh::{ObfuscatedSshStream as OsshStream, ServerConfig};
        use russh::keys::ssh_key::{Algorithm, PrivateKey};

        let keyword = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key_b64 = {
            use russh::keys::PublicKeyBase64;
            host_key.public_key().public_key_base64()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let received_auth: Arc<Mutex<Vec<SshPasswordPayload>>> = Arc::new(Mutex::new(Vec::new()));
        let auth_clone = Arc::clone(&received_auth);
        let keyword_owned = keyword.to_owned();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let keyword = keyword_owned.clone();
                let host_key = host_key.clone();
                let auth = Arc::clone(&auth_clone);
                tokio::spawn(async move {
                    let ossh = match OsshStream::accept_server(
                        tcp,
                        ServerConfig::new(keyword),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let mut cfg = russh::server::Config {
                        server_id: russh::SshId::Standard(std::borrow::Cow::Borrowed(
                            "SSH-2.0-Psiphon",
                        )),
                        auth_rejection_time: Duration::from_millis(10),
                        inactivity_timeout: Some(Duration::from_secs(30)),
                        ..Default::default()
                    };
                    cfg.keys.push(host_key);
                    let handler = RejectingMockSshServer {
                        expected_user: "u".to_owned(),
                        expected_password: "p".to_owned(),
                        received_auth: auth,
                    };
                    if let Ok(running) =
                        russh::server::run_stream(Arc::new(cfg), ossh, handler).await
                    {
                        let _ = running.await;
                    }
                });
            }
        });

        // Fix entry port after bind by constructing final entry.
        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":{port},"sshObfuscatedKey":"{keyword}","sshUsername":"u","sshPassword":"p","sshHostKey":"{host_key_b64}","capabilities":["ssh-api-requests","OSSH"]}}"#
        ))
        .unwrap();
        let inst = Instance::new(&test_config("psi-mock", None), entry);
        let dialer = RecordingDialer::default();
        let err = inst
            .connect_session(&dialer)
            .await
            .expect_err("handshake rejected by mock russh server");
        assert!(
            matches!(err, SessionError::Handshake(_)),
            "expected Handshake error, got {err:?}"
        );
        assert_ne!(inst.state(), InstanceState::Connected);
        assert_eq!(inst.state(), InstanceState::Idle);
        assert!(inst.inner.take_session().is_none());

        // Server observed the JSON password payload with SessionId/sponsor/capability.
        for _ in 0..100 {
            if !received_auth.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let auth = received_auth.lock().unwrap().clone();
        assert_eq!(auth.len(), 1);
        let payload = &auth[0];
        assert_eq!(payload.session_id.as_deref().map(str::len), Some(32));
        assert_eq!(payload.ssh_password.as_deref(), Some("p"));
        assert_eq!(payload.sponsor_id.as_deref(), Some(TEST_SPONSOR));
        assert_eq!(
            payload.client_capabilities,
            vec![CLIENT_CAPABILITY_SERVER_REQUESTS.to_string()]
        );

        // No cached session: a second connect_session dials again.
        let _ = inst.connect_session(&dialer).await;
        assert!(dialer.calls.load(Ordering::SeqCst) >= 2);
        assert_ne!(inst.state(), InstanceState::Connected);

        inst.stop();
        server_task.abort();
    }

    // -----------------------------------------------------------------------
    // Raw "none"-KEX mock server: full connect_session success, single-flight
    // session sharing, direct-tcpip echo, stop/disconnect handling.
    // -----------------------------------------------------------------------

    use russh::keys::ssh_encoding::{Decode, Decoder, Encode};

    #[derive(Clone)]
    struct MockAccepted {
        auth: SshPasswordPayload,
        handshake: HandshakeParams,
    }

    async fn mock_read_line<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            let mut b = [0u8; 1];
            reader.read_exact(&mut b).await?;
            line.push(b[0]);
            if line.ends_with(b"\r\n") {
                return Ok(line);
            }
        }
    }

    async fn mock_read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
        let mut len = [0u8; 4];
        reader.read_exact(&mut len).await?;
        let pkt_len = u32::from_be_bytes(len) as usize;
        if !(2..=256 * 1024).contains(&pkt_len) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad packet len"));
        }
        let mut body = vec![0u8; pkt_len];
        reader.read_exact(&mut body).await?;
        let pad = body[0] as usize;
        if pad + 1 > pkt_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad padding"));
        }
        Ok(body[1..pkt_len - pad].to_vec())
    }

    async fn mock_write_packet<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
        let mut pad = 8 - ((5 + payload.len()) % 8);
        if pad < 4 {
            pad += 8;
        }
        let pkt_len = 1 + payload.len() + pad;
        let mut frame = Vec::with_capacity(4 + pkt_len);
        frame.extend_from_slice(&(pkt_len as u32).to_be_bytes());
        frame.push(pad as u8);
        frame.extend_from_slice(payload);
        frame.resize(frame.len() + pad, 0);
        writer.write_all(&frame).await?;
        writer.flush().await
    }

    fn mock_none_kexinit() -> Vec<u8> {
        let mut pkt = Vec::new();
        20u8.encode(&mut pkt).unwrap();
        pkt.extend_from_slice(&[0u8; 16]);
        "none".encode(&mut pkt).unwrap();
        "ssh-ed25519".encode(&mut pkt).unwrap();
        "none".encode(&mut pkt).unwrap();
        "none".encode(&mut pkt).unwrap();
        "none".encode(&mut pkt).unwrap();
        "none".encode(&mut pkt).unwrap();
        "none".encode(&mut pkt).unwrap();
        "none".encode(&mut pkt).unwrap();
        "".encode(&mut pkt).unwrap();
        "".encode(&mut pkt).unwrap();
        0u8.encode(&mut pkt).unwrap();
        0u32.encode(&mut pkt).unwrap();
        pkt
    }

    async fn serve_none_kex_mock(
        tcp: tokio::net::TcpStream,
        keyword: String,
        records: Arc<Mutex<Vec<MockAccepted>>>,
        handshake_gate: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    ) {
        let mut server_cfg = crate::ossh::ServerConfig::new(keyword);
        server_cfg.enable_kex_extra_padding = false;
        let mut ossh = match ObfuscatedSshStream::accept_server(tcp, server_cfg).await {
            Ok(s) => s,
            Err(_) => return,
        };
        if mock_read_line(&mut ossh).await.is_err() {
            return;
        }
        if ossh.write_all(b"SSH-2.0-Psiphon\r\n").await.is_err() {
            return;
        }
        let _ = ossh.flush().await;
        let kex = match mock_read_packet(&mut ossh).await {
            Ok(p) => p,
            Err(_) => return,
        };
        if kex.first() != Some(&20) {
            return;
        }
        if mock_write_packet(&mut ossh, &mock_none_kexinit()).await.is_err() {
            return;
        }
        let nk = match mock_read_packet(&mut ossh).await {
            Ok(p) => p,
            Err(_) => return,
        };
        if nk != vec![21u8] {
            return;
        }
        let svc = match mock_read_packet(&mut ossh).await {
            Ok(p) => p,
            Err(_) => return,
        };
        if svc.first() != Some(&5) {
            return;
        }
        let mut accept = vec![6u8];
        "ssh-userauth".encode(&mut accept).unwrap();
        if mock_write_packet(&mut ossh, &accept).await.is_err() {
            return;
        }
        let auth_req = match mock_read_packet(&mut ossh).await {
            Ok(p) => p,
            Err(_) => return,
        };
        if auth_req.first() != Some(&50) {
            return;
        }
        let mut dec = Decoder::new(&auth_req[1..]).unwrap();
        let _user = String::decode(&mut dec).unwrap();
        let _service = String::decode(&mut dec).unwrap();
        let _method = String::decode(&mut dec).unwrap();
        let _change = u8::decode(&mut dec).unwrap();
        let password = String::decode(&mut dec).unwrap();
        let Ok(auth_payload) = serde_json::from_str::<SshPasswordPayload>(&password) else {
            return;
        };
        if mock_write_packet(&mut ossh, &[52u8]).await.is_err() {
            return;
        }
        let g_req = match mock_read_packet(&mut ossh).await {
            Ok(p) => p,
            Err(_) => return,
        };
        if g_req.first() != Some(&80) {
            return;
        }
        let mut dec = Decoder::new(&g_req[1..]).unwrap();
        let req_name = String::decode(&mut dec).unwrap();
        let want_reply = u8::decode(&mut dec).unwrap();
        if req_name != "psiphon-handshake" || want_reply != 1 {
            return;
        }
        let consumed = g_req.len() - 1 - dec.remaining_len();
        let verbatim_json = &g_req[1 + consumed..];
        let Ok(hs_params) = serde_json::from_slice::<HandshakeParams>(verbatim_json) else {
            return;
        };
        if let Ok(mut guard) = records.lock() {
            guard.push(MockAccepted {
                auth: auth_payload,
                handshake: hs_params,
            });
        }
        if let Some((reached, release)) = handshake_gate {
            reached.notify_one();
            release.notified().await;
        }
        let resp = HandshakeResponse {
            homepages: vec!["https://example.org/".to_owned()],
            client_region: Some("US".to_owned()),
            ..Default::default()
        };
        let mut reply = vec![81u8];
        reply.extend_from_slice(&serde_json::to_vec(&resp).unwrap());
        if mock_write_packet(&mut ossh, &reply).await.is_err() {
            return;
        }

        // Minimal channel plane: accept direct-tcpip and echo CHANNEL_DATA.
        let mut client_channel: u32 = 0;
        loop {
            let pkt = match mock_read_packet(&mut ossh).await {
                Ok(p) => p,
                Err(_) => break,
            };
            if pkt.is_empty() {
                continue;
            }
            match pkt[0] {
                1 => break, // SSH_MSG_DISCONNECT
                90 => {
                    // CHANNEL_OPEN
                    let mut d = Decoder::new(&pkt[1..]).unwrap();
                    let chan_type = String::decode(&mut d).unwrap();
                    let sender = u32::decode(&mut d).unwrap();
                    let _window = u32::decode(&mut d).unwrap();
                    let _max_packet = u32::decode(&mut d).unwrap();
                    let _host = String::decode(&mut d).unwrap();
                    let _port = u32::decode(&mut d).unwrap();
                    let _origin = String::decode(&mut d).unwrap();
                    let _origin_port = u32::decode(&mut d).unwrap();
                    if chan_type != "direct-tcpip" {
                        continue;
                    }
                    client_channel = sender;
                    let mut open_conf = vec![91u8];
                    sender.encode(&mut open_conf).unwrap();
                    0u32.encode(&mut open_conf).unwrap();
                    65536u32.encode(&mut open_conf).unwrap();
                    32768u32.encode(&mut open_conf).unwrap();
                    if mock_write_packet(&mut ossh, &open_conf).await.is_err() {
                        break;
                    }
                }
                94 => {
                    // CHANNEL_DATA: echo the data string back to the client channel.
                    let mut d = Decoder::new(&pkt[1..]).unwrap();
                    let _recipient = u32::decode(&mut d).unwrap();
                    let data = String::decode(&mut d).unwrap();
                    let mut echo = vec![94u8];
                    client_channel.encode(&mut echo).unwrap();
                    data.as_str().encode(&mut echo).unwrap();
                    if mock_write_packet(&mut ossh, &echo).await.is_err() {
                        break;
                    }
                }
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn instance_connect_session_success_singleflight_and_direct_tcpip_echo() {
        use russh::keys::ssh_key::{Algorithm, PrivateKey};
        use russh::keys::PublicKeyBase64;

        let keyword = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key_b64 = host_key.public_key().public_key_base64();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let records: Arc<Mutex<Vec<MockAccepted>>> = Arc::new(Mutex::new(Vec::new()));
        let keyword_owned = keyword.to_owned();
        let records_clone = Arc::clone(&records);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let keyword = keyword_owned.clone();
                let records = Arc::clone(&records_clone);
                tokio::spawn(async move {
                    serve_none_kex_mock(tcp, keyword, records, None).await;
                });
            }
        });

        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":{port},"sshObfuscatedKey":"{keyword}","sshUsername":"u","sshPassword":"p","sshHostKey":"{host_key_b64}","capabilities":["ssh-api-requests","OSSH"]}}"#
        ))
        .unwrap();
        let inst = Arc::new(Instance::with_policy_and_timeout(
            &test_config("psi-success", Some("US")),
            entry,
            ReconnectPolicy::default(),
            Duration::from_secs(5),
        ));
        inst.set_test_preferred_none();
        let dialer = Arc::new(RecordingDialer::default());

        // Concurrent connect_session calls share one dial and one Arc session.
        let inst_a = Arc::clone(&inst);
        let dialer_a = Arc::clone(&dialer);
        let task_a = tokio::spawn(async move { inst_a.connect_session(dialer_a.as_ref()).await });
        let inst_b = Arc::clone(&inst);
        let dialer_b = Arc::clone(&dialer);
        let task_b = tokio::spawn(async move { inst_b.connect_session(dialer_b.as_ref()).await });
        let session_a = task_a.await.unwrap().expect("session A");
        let session_b = task_b.await.unwrap().expect("session B");
        assert!(Arc::ptr_eq(&session_a, &session_b));
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 1);
        assert_eq!(inst.state(), InstanceState::Connected);
        assert!(!session_a.is_closed());
        assert_eq!(
            session_a.handshake_response().homepages,
            vec!["https://example.org/".to_owned()]
        );
        assert_eq!(
            session_a.handshake_response().client_region.as_deref(),
            Some("US")
        );
        let neg = session_a.negotiated_algorithms().expect("negotiated info");
        assert_eq!(neg.kex, "none");
        assert_eq!(neg.client_cipher, "none");

        // Existing live session is reused without dialing again.
        let session_c = inst.connect_session(dialer.as_ref()).await.unwrap();
        assert!(Arc::ptr_eq(&session_a, &session_c));
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 1);

        // P1-4: dial_tcp must not downgrade a live Connected session state on
        // failure or success.
        let failing_dialer = RecordingDialer {
            fail: true,
            ..Default::default()
        };
        assert!(inst.dial_tcp(&failing_dialer).await.is_err());
        assert_eq!(inst.state(), InstanceState::Connected);
        let transport_dialer = RecordingDialer::default();
        let transport_stream = inst.dial_tcp(&transport_dialer).await.unwrap();
        assert_eq!(inst.state(), InstanceState::Connected);
        drop(transport_stream);
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 1);

        // connect_session cached fast path restores Connected even if the
        // observable state was perturbed while the session stayed alive.
        inst.inner.set_state(InstanceState::Idle);
        let cached_again = inst.connect_session(dialer.as_ref()).await.unwrap();
        assert!(Arc::ptr_eq(&session_a, &cached_again));
        assert_eq!(inst.state(), InstanceState::Connected);
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 1);

        // Verify server-observed auth payload and handshake params.
        for _ in 0..200 {
            if !records.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let accepted = records.lock().unwrap().clone();
        assert_eq!(accepted.len(), 1);
        let auth = &accepted[0].auth;
        let session_id = auth.session_id.as_deref().expect("SessionId present");
        assert_eq!(session_id.len(), 32);
        assert!(session_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(auth.ssh_password.as_deref(), Some("p"));
        assert_eq!(auth.sponsor_id.as_deref(), Some(TEST_SPONSOR));
        assert_eq!(
            auth.client_capabilities,
            vec![CLIENT_CAPABILITY_SERVER_REQUESTS.to_string()]
        );
        let hs = &accepted[0].handshake;
        assert_eq!(hs.propagation_channel_id, TEST_PROPAGATION);
        assert_eq!(hs.sponsor_id, TEST_SPONSOR);
        assert_eq!(hs.client_version, "1");
        assert_eq!(hs.client_platform, std::env::consts::OS);
        assert_eq!(hs.client_build_rev, "515c9365");
        assert_eq!(hs.network_type, "WIFI");
        assert_eq!(hs.relay_protocol, "OSSH");
        assert_eq!(hs.candidate_number, "1");
        assert!(hs.dial_duration.parse::<u64>().is_ok());
        assert!(hs.client_features.is_empty());
        assert!(hs.authorizations.is_empty());

        // Convenience open_direct_tcpip reuses the live session and echoes.
        let mut stream = inst
            .open_direct_tcpip(dialer.as_ref(), "127.0.0.1", 12345)
            .await
            .expect("direct-tcpip via Instance::open_direct_tcpip");
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 1);
        let marker = b"INSTANCE-DIRECT-TCPIP-ECHO-MARKER";
        stream.write_all(marker).await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = vec![0u8; marker.len()];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut echoed))
            .await
            .expect("echo read timeout")
            .unwrap();
        assert_eq!(&echoed, marker);
        let _ = stream.shutdown().await;

        // InstanceSession::open_direct_tcpip directly also works.
        let mut stream2 = session_a
            .open_direct_tcpip("127.0.0.1", 12346)
            .await
            .expect("direct-tcpip via InstanceSession");
        stream2.write_all(b"SESSION-DIRECT-ECHO").await.unwrap();
        stream2.flush().await.unwrap();
        let mut echoed2 = vec![0u8; b"SESSION-DIRECT-ECHO".len()];
        tokio::time::timeout(Duration::from_secs(2), stream2.read_exact(&mut echoed2))
            .await
            .expect("echo2 read timeout")
            .unwrap();
        assert_eq!(&echoed2, b"SESSION-DIRECT-ECHO");
        let _ = stream2.shutdown().await;

        // Closed session triggers a rebuild on the next connect_session.
        session_a.disconnect().await.unwrap();
        assert!(session_a.is_closed());
        let session_d = inst.connect_session(dialer.as_ref()).await.unwrap();
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 2);
        assert!(!Arc::ptr_eq(&session_a, &session_d));
        assert_eq!(inst.state(), InstanceState::Connected);

        // stop() clears and marks the cached session closed, terminal Stopped.
        inst.stop();
        assert_eq!(inst.state(), InstanceState::Stopped);
        assert!(session_d.is_closed());
        assert!(inst.inner.take_session().is_none());
        assert!(matches!(
            inst.connect_session(dialer.as_ref()).await,
            Err(SessionError::Stopped)
        ));
        server_task.abort();
    }


    #[tokio::test]
    async fn start_reconnect_uses_full_connect_session_and_rebuilds_after_close() {
        use russh::keys::ssh_key::{Algorithm, PrivateKey};
        use russh::keys::PublicKeyBase64;

        let keyword = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key_b64 = host_key.public_key().public_key_base64();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let records: Arc<Mutex<Vec<MockAccepted>>> = Arc::new(Mutex::new(Vec::new()));
        let keyword_owned = keyword.to_owned();
        let records_clone = Arc::clone(&records);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let keyword = keyword_owned.clone();
                let records = Arc::clone(&records_clone);
                tokio::spawn(async move {
                    serve_none_kex_mock(tcp, keyword, records, None).await;
                });
            }
        });

        let entry = ServerEntry::from_json_str(&format!(
            r#"{{"ipAddress":"127.0.0.1","sshObfuscatedPort":{port},"sshObfuscatedKey":"{keyword}","sshUsername":"u","sshPassword":"p","sshHostKey":"{host_key_b64}","capabilities":["ssh-api-requests","OSSH"]}}"#
        ))
        .unwrap();
        let inst = Arc::new(Instance::with_policy_and_timeout(
            &test_config("psi-reconnect-success", Some("US")),
            entry,
            ReconnectPolicy {
                initial_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(20),
                multiplier: 2,
            },
            Duration::from_secs(5),
        ));
        inst.set_test_preferred_none();
        let dialer = Arc::new(RecordingDialer::default());
        inst.start_reconnect(dialer.clone());

        for _ in 0..400 {
            if inst.state() == InstanceState::Connected
                && dialer.calls.load(Ordering::SeqCst) == 1
                && inst.inner.cached_live_session().is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(inst.state(), InstanceState::Connected);
        assert_eq!(dialer.calls.load(Ordering::SeqCst), 1);
        let first = inst.inner.cached_live_session().expect("live cached session");

        first.disconnect().await.unwrap();
        assert!(first.is_closed());

        for _ in 0..400 {
            if dialer.calls.load(Ordering::SeqCst) >= 2
                && inst.state() == InstanceState::Connected
                && inst
                    .inner
                    .cached_live_session()
                    .map(|s| !Arc::ptr_eq(&s, &first))
                    .unwrap_or(false)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(dialer.calls.load(Ordering::SeqCst) >= 2);
        assert_eq!(inst.state(), InstanceState::Connected);
        let second = inst.inner.cached_live_session().expect("rebuilt session");
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(!second.is_closed());

        inst.stop();
        assert_eq!(inst.state(), InstanceState::Stopped);
        assert!(!inst.is_reconnect_running());
        assert!(second.is_closed());
        assert!(inst.inner.take_session().is_none());
        server_task.abort();
    }

}

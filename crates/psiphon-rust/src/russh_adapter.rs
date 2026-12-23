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

//! `russh` 0.66.2 adapter skeleton for Psiphon SSH / OSSH tunneling.
//!
//! All `russh` APIs referenced here are verified directly against `russh` 0.66.2 source:
//! - `russh::client::connect_stream` (`src/client/mod.rs:1224`)
//! - `russh::client::Handle::authenticate_password` (`src/client/mod.rs:344`)
//! - `russh::client::Handle::send_global_request` (`src/client/mod.rs:1157`)
//! - `russh::client::Handle::channel_open_direct_tcpip` (`src/client/mod.rs:913`)
//! - `russh::Channel::into_stream` -> `russh::ChannelStream<russh::client::Msg>` (`src/channels/mod.rs:640`)
//! - `russh::ChannelOpenFailure::Other { code, reason }` (`src/lib_inner.rs:413`)

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{PublicKeyOrCertificate, parse_public_key_base64};
use russh::{
    Channel, ChannelId, ChannelOpenFailure, ChannelStream, Disconnect, Preferred, SshId, client,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

/// Psiphon SSH global request names (`psiphon/common/protocol/protocol.go:76-88`).
pub const GLOBAL_REQ_HANDSHAKE: &str = "psiphon-handshake";
pub const GLOBAL_REQ_CONNECTED: &str = "psiphon-connected";
pub const GLOBAL_REQ_STATUS: &str = "psiphon-status";
pub const GLOBAL_REQ_OSL: &str = "psiphon-osl";
pub const GLOBAL_REQ_ALERT: &str = "psiphon-alert";

/// Client capability advertised in `SshPasswordPayload::client_capabilities` when the client
/// wants to receive server-initiated global requests (`psiphon-osl` / `psiphon-alert`).
pub const CLIENT_CAPABILITY_SERVER_REQUESTS: &str = "server-requests";

/// Standard RFC 4254 TCP forwarding channel type (natively supported by `russh`).
pub const CHANNEL_TYPE_DIRECT_TCPIP: &str = "direct-tcpip";

/// Psiphon custom outbound channel types (NOT supported by upstream `russh` 0.66.2 without
/// exposing `channel_open_custom`).
pub const CHANNEL_TYPE_DIRECT_TCPIP_NO_SPLIT_TUNNEL: &str =
    "direct-tcpip-no-split-tunnel@psiphon.ca";
pub const CHANNEL_TYPE_TUN: &str = "tun@psiphon.ca";
pub const CHANNEL_TYPE_RANDOM: &str = "random@psiphon.ca";

/// Psiphon `SSH_MSG_CHANNEL_OPEN_FAILURE` reason code for split-tunnel rejection
/// (`psiphon/common/protocol/protocol.go:110`).
pub const SPLIT_TUNNEL_REJECTION_CODE: u32 = 0xFE00_0000;

/// Errors produced by [`PsiphonSshSession`].
#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("russh error: {0}")]
    Ssh(#[from] russh::Error),

    #[error("russh key error: {0}")]
    Key(#[from] russh::keys::Error),

    #[error("ssh-key error: {0}")]
    SshKey(#[from] russh::keys::ssh_key::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("SSH password authentication rejected (partial_success={partial_success})")]
    AuthRejected { partial_success: bool },

    #[error("direct-tcpip rejected by Psiphon split-tunnel rule (code=0x{code:08x})")]
    SplitTunnelRejected { code: u32 },

    #[error("Psiphon SSH global request `{name}` denied by server")]
    ApiRequestDenied { name: String },

    #[error("Psiphon SSH global request `{name}` returned empty response payload")]
    EmptyApiResponse { name: String },

    #[error("unsupported russh 0.66.2 extension: {0}")]
    UnsupportedExtension(&'static str),
}

/// Psiphon SSH password payload serialized as JSON into the SSH `password` auth field
/// (`psiphon/common/protocol/protocol.go:992-997`).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshPasswordPayload {
    #[serde(rename = "SessionId", skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,

    #[serde(rename = "SshPassword", skip_serializing_if = "Option::is_none")]
    pub ssh_password: Option<String>,

    #[serde(
        rename = "ClientCapabilities",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub client_capabilities: Vec<String>,

    #[serde(rename = "SponsorId", skip_serializing_if = "Option::is_none")]
    pub sponsor_id: Option<String>,
}

impl std::fmt::Debug for SshPasswordPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshPasswordPayload")
            .field(
                "session_id",
                &self
                    .session_id
                    .as_ref()
                    .map(|v| format!("<redacted len={}>", v.len())),
            )
            .field("ssh_password", &"<redacted>")
            .field("client_capabilities", &self.client_capabilities)
            .field(
                "sponsor_id",
                &self
                    .sponsor_id
                    .as_ref()
                    .map(|v| format!("<redacted len={}>", v.len())),
            )
            .finish()
    }
}

/// Legacy JSON payload for the `psiphon-handshake` SSH global request
/// (`psiphon/serverApi.go:92-411`, `SPIKE_PROTOCOL.md` §3.4).
#[derive(Clone, Serialize, Deserialize)]
pub struct HandshakeParams {
    pub propagation_channel_id: String,
    pub sponsor_id: String,
    pub client_version: String,
    pub client_platform: String,
    pub client_features: Vec<String>,
    pub client_build_rev: String,
    pub network_type: String,
    pub relay_protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dial_duration: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub candidate_number: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub padding: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pad_response: String,
    pub authorizations: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl std::fmt::Debug for HandshakeParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeParams")
            .field(
                "propagation_channel_id",
                &format_args!("<redacted len={}>", self.propagation_channel_id.len()),
            )
            .field(
                "sponsor_id",
                &format_args!("<redacted len={}>", self.sponsor_id.len()),
            )
            .field("client_version", &self.client_version)
            .field("client_platform", &self.client_platform)
            .field("client_features", &self.client_features)
            .field("client_build_rev", &self.client_build_rev)
            .field("network_type", &self.network_type)
            .field("relay_protocol", &self.relay_protocol)
            .field("dial_duration", &self.dial_duration)
            .field("candidate_number", &self.candidate_number)
            .field("padding", &format_args!("<redacted len={}>", self.padding.len()))
            .field(
                "pad_response",
                &format_args!("<redacted len={}>", self.pad_response.len()),
            )
            .field(
                "authorizations",
                &format_args!("<redacted count={}>", self.authorizations.len()),
            )
            .field(
                "extra",
                &format_args!("<redacted keys={}>", self.extra.len()),
            )
            .finish()
    }
}

/// JSON response payload returned inside `SSH_MSG_REQUEST_SUCCESS` for `psiphon-handshake`
/// (`psiphon/common/protocol/protocol.go:959-975`, `SPIKE_PROTOCOL.md` §3.5).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandshakeResponse {
    #[serde(default)]
    pub homepages: Vec<String>,
    #[serde(default)]
    pub upgrade_client_version: Option<String>,
    #[serde(default)]
    pub encoded_server_list: Vec<String>,
    #[serde(default)]
    pub client_region: Option<String>,
    #[serde(default)]
    pub client_address: Option<String>,
    #[serde(default)]
    pub server_timestamp: Option<String>,
    #[serde(default)]
    pub active_authorization_ids: Vec<String>,
    #[serde(default)]
    pub tactics_payload: Option<serde_json::Value>,
    #[serde(default)]
    pub tactics_payload_compression: Option<i64>,
    #[serde(default)]
    pub upstream_bytes_per_second: Option<i64>,
    #[serde(default)]
    pub downstream_bytes_per_second: Option<i64>,
    #[serde(default)]
    pub steering_ip: Option<String>,
    #[serde(default)]
    pub padding: Option<String>,
}

/// Server host-key verification policy.
#[derive(Clone)]
pub enum HostKeyPolicy {
    /// Byte-exact SSH wire public key pinning, matching Psiphon's `ServerEntry.sshHostKey`
    /// check (`psiphon/tunnel.go:1190-1216`). Rejects SSH certificates.
    PinnedWireBytes(Vec<u8>),
    /// Accepts any server host key. For tests/debugging only.
    AcceptAnyInsecure,
}

impl std::fmt::Debug for HostKeyPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PinnedWireBytes(bytes) => {
                write!(f, "PinnedWireBytes(<redacted len={}>)", bytes.len())
            }
            Self::AcceptAnyInsecure => write!(f, "AcceptAnyInsecure"),
        }
    }
}

impl HostKeyPolicy {
    /// Parse a Psiphon `ServerEntry.sshHostKey` (base64-encoded SSH wire public key blob).
    pub fn from_psiphon_base64(ssh_host_key_b64: &str) -> Result<Self, AdapterError> {
        let key = parse_public_key_base64(ssh_host_key_b64)?;
        Ok(Self::PinnedWireBytes(key.to_bytes()?))
    }

    fn verify(&self, peer: &PublicKeyOrCertificate) -> Result<bool, russh::Error> {
        match self {
            Self::AcceptAnyInsecure => Ok(true),
            Self::PinnedWireBytes(expected) => match peer {
                PublicKeyOrCertificate::Certificate(_) => Ok(false),
                PublicKeyOrCertificate::PublicKey { key, .. } => {
                    let wire = key.to_bytes()?;
                    Ok(constant_time_eq(&wire, expected))
                }
            },
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Negotiated algorithm summary captured in [`client::Handler::kex_done`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedInfo {
    pub kex: String,
    pub host_key: String,
    pub client_cipher: String,
    pub server_cipher: String,
    pub client_mac: String,
    pub server_mac: String,
    pub strict_kex: bool,
}

/// Diagnostics recorded asynchronously by [`PsiphonClientHandler`].
#[derive(Debug, Default)]
pub struct SessionDiagnostics {
    pub negotiated: Option<NegotiatedInfo>,
    pub last_channel_open_failure: Option<(ChannelId, ChannelOpenFailure, String)>,
}

/// `russh::client::Handler` implementation for Psiphon SSH sessions.
pub struct PsiphonClientHandler {
    host_key_policy: HostKeyPolicy,
    diagnostics: Arc<Mutex<SessionDiagnostics>>,
}

impl client::Handler for PsiphonClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        self.host_key_policy.verify(server_public_key)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut diag) = self.diagnostics.lock() {
            diag.negotiated = Some(NegotiatedInfo {
                kex: names.kex.as_ref().to_owned(),
                host_key: names.key.as_str().to_owned(),
                client_cipher: names.client_cipher.as_ref().to_owned(),
                server_cipher: names.server_cipher.as_ref().to_owned(),
                client_mac: names.client_mac.as_ref().to_owned(),
                server_mac: names.server_mac.as_ref().to_owned(),
                strict_kex: names.strict_kex(),
            });
        }
        Ok(())
    }

    async fn channel_open_failure(
        &mut self,
        channel: ChannelId,
        reason: ChannelOpenFailure,
        description: &str,
        _language: &str,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut diag) = self.diagnostics.lock() {
            diag.last_channel_open_failure = Some((channel, reason, description.to_owned()));
        }
        Ok(())
    }
}

/// Configuration for establishing a [`PsiphonSshSession`] over any custom async stream.
///
/// Note: `russh::SshId` does not implement `Clone` in `russh 0.66.2`, so this config
/// deliberately does not derive `Clone`.
pub struct PsiphonSshConfig {
    pub client_id: SshId,
    pub host_key_policy: HostKeyPolicy,
    pub username: String,
    pub password_payload: SshPasswordPayload,
    pub preferred: Option<Preferred>,
    pub inactivity_timeout: Option<Duration>,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_max: usize,
    pub window_size: u32,
    pub maximum_packet_size: u32,
}

impl std::fmt::Debug for PsiphonSshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PsiphonSshConfig")
            .field("client_id", &self.client_id)
            .field("host_key_policy", &self.host_key_policy)
            .field("username", &"<redacted>")
            .field("password_payload", &self.password_payload)
            .field("preferred", &self.preferred)
            .field("inactivity_timeout", &self.inactivity_timeout)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_max", &self.keepalive_max)
            .field("window_size", &self.window_size)
            .field("maximum_packet_size", &self.maximum_packet_size)
            .finish()
    }
}

impl PsiphonSshConfig {
    /// Construct a default config for a Psiphon server entry.
    pub fn new(
        username: impl Into<String>,
        password_payload: SshPasswordPayload,
        host_key_policy: HostKeyPolicy,
    ) -> Self {
        Self {
            client_id: SshId::Standard(Cow::Borrowed("SSH-2.0-Psiphon")),
            host_key_policy,
            username: username.into(),
            password_payload,
            preferred: None,
            inactivity_timeout: Some(Duration::from_secs(120)),
            keepalive_interval: None,
            keepalive_max: 3,
            window_size: 2 * 1024 * 1024,
            maximum_packet_size: 32 * 1024,
        }
    }

    fn into_russh_config(self) -> (Arc<client::Config>, HostKeyPolicy, String, SshPasswordPayload) {
        let mut cfg = client::Config {
            client_id: self.client_id,
            inactivity_timeout: self.inactivity_timeout,
            keepalive_interval: self.keepalive_interval,
            keepalive_max: self.keepalive_max,
            window_size: self.window_size,
            maximum_packet_size: self.maximum_packet_size,
            ..Default::default()
        };
        if let Some(preferred) = self.preferred {
            cfg.preferred = preferred;
        }
        (
            Arc::new(cfg),
            self.host_key_policy,
            self.username,
            self.password_payload,
        )
    }
}

/// Active authenticated SSH session adapted for Psiphon's control (global requests) and data
/// (`direct-tcpip` channels) planes.
pub struct PsiphonSshSession {
    handle: client::Handle<PsiphonClientHandler>,
    diagnostics: Arc<Mutex<SessionDiagnostics>>,
    /// Serializes outbound SSH global requests (`SPIKE_PROTOCOL.md` §3.2: Psiphon allows only
    /// one in-flight global request per connection).
    global_req_lock: tokio::sync::Mutex<()>,
}

impl PsiphonSshSession {
    /// Connect SSH over an arbitrary custom stream (e.g., `ObfuscatedSshStream<S>`, Concord
    /// `BoxStream`, or `tokio::io::DuplexStream`) and authenticate with Psiphon's JSON password
    /// payload.
    ///
    /// Note on OSSH pre-banner padding (`SPIKE_PROTOCOL.md` §2.5):
    /// `russh`'s `SshRead::read_ssh_id` enforces `SSH_ID_MAX_LINE_LEN = 255` and
    /// `SSH_ID_MAX_PRE_BANNER_LINES = 20`. The underlying OSSH stream wrapper MUST strip
    /// non-`SSH-` server identification padding lines (up to 512 bytes each, 8192 bytes total)
    /// before exposing bytes to `russh`, exactly as Go Psiphon's `obfuscatedSshConn.go` does.
    pub async fn connect_over_stream<S>(
        stream: S,
        config: PsiphonSshConfig,
    ) -> Result<Self, AdapterError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (russh_cfg, host_key_policy, username, password_payload) = config.into_russh_config();
        let diagnostics = Arc::new(Mutex::new(SessionDiagnostics::default()));
        let handler = PsiphonClientHandler {
            host_key_policy,
            diagnostics: Arc::clone(&diagnostics),
        };

        let mut handle = client::connect_stream(russh_cfg, stream, handler).await?;
        let password_json = serde_json::to_string(&password_payload)?;
        let auth_result = handle
            .authenticate_password(username, password_json)
            .await?;

        match auth_result {
            client::AuthResult::Success => Ok(Self {
                handle,
                diagnostics,
                global_req_lock: tokio::sync::Mutex::new(()),
            }),
            client::AuthResult::Failure {
                partial_success, ..
            } => Err(AdapterError::AuthRejected { partial_success }),
        }
    }

    /// Send a raw Psiphon SSH global request (`SSH_MSG_GLOBAL_REQUEST`).
    ///
    /// `russh 0.66.2`'s `Handle::send_global_request` appends `payload` verbatim after
    /// `name` and `want_reply`, and returns the raw `SSH_MSG_REQUEST_SUCCESS` response bytes.
    pub async fn send_api_request(
        &self,
        name: &str,
        payload: &[u8],
        want_reply: bool,
    ) -> Result<Option<Vec<u8>>, AdapterError> {
        let _guard = self.global_req_lock.lock().await;
        match self
            .handle
            .send_global_request(name, payload, want_reply)
            .await
        {
            Ok(Some(bytes)) => Ok(Some(bytes.as_ref().to_vec())),
            Ok(None) => Ok(None),
            Err(russh::Error::RequestDenied) => Err(AdapterError::ApiRequestDenied {
                name: name.to_owned(),
            }),
            Err(e) => Err(AdapterError::Ssh(e)),
        }
    }

    /// Execute the Psiphon `psiphon-handshake` SSH global request using legacy JSON framing.
    pub async fn psiphon_handshake(
        &self,
        params: &HandshakeParams,
    ) -> Result<HandshakeResponse, AdapterError> {
        let req_bytes = serde_json::to_vec(params)?;
        let resp_bytes = self
            .send_api_request(GLOBAL_REQ_HANDSHAKE, &req_bytes, true)
            .await?
            .ok_or_else(|| AdapterError::EmptyApiResponse {
                name: GLOBAL_REQ_HANDSHAKE.to_owned(),
            })?;
        let parsed: HandshakeResponse = serde_json::from_slice(&resp_bytes)?;
        Ok(parsed)
    }

    /// Open a standard `direct-tcpip` channel and return the raw [`Channel`].
    ///
    /// Maps Psiphon's split-tunnel rejection code (`0xFE000000`) to
    /// [`AdapterError::SplitTunnelRejected`].
    pub async fn open_direct_tcpip_channel(
        &self,
        host: &str,
        port: u16,
        originator_addr: &str,
        originator_port: u16,
    ) -> Result<Channel<client::Msg>, AdapterError> {
        self.handle
            .channel_open_direct_tcpip(
                host,
                u32::from(port),
                originator_addr,
                u32::from(originator_port),
            )
            .await
            .map_err(|err| match err {
                russh::Error::ChannelOpenFailure(ChannelOpenFailure::Other { code, .. })
                    if code == SPLIT_TUNNEL_REJECTION_CODE =>
                {
                    AdapterError::SplitTunnelRejected { code }
                }
                other => AdapterError::Ssh(other),
            })
    }

    /// Open a `direct-tcpip` channel and convert it directly into an `AsyncRead + AsyncWrite`
    /// [`ChannelStream`] (ready to wrap into Concord's `BoxStream`).
    pub async fn open_direct_tcpip(
        &self,
        host: &str,
        port: u16,
        originator_addr: &str,
        originator_port: u16,
    ) -> Result<ChannelStream<client::Msg>, AdapterError> {
        let channel = self
            .open_direct_tcpip_channel(host, port, originator_addr, originator_port)
            .await?;
        Ok(channel.into_stream())
    }

    /// Extension boundary placeholder for Psiphon custom outbound channel types
    /// (`direct-tcpip-no-split-tunnel@psiphon.ca`, `tun@psiphon.ca`, `random@psiphon.ca`).
    ///
    /// Upstream `russh 0.66.2` keeps `client::Session::channel_open_generic` private and only
    /// exposes `session`, `x11`, `direct-tcpip`, and `direct-streamlocal@openssh.com`.
    pub async fn open_custom_channel(
        &self,
        _channel_type: &str,
        _extra_data: &[u8],
    ) -> Result<Channel<client::Msg>, AdapterError> {
        Err(AdapterError::UnsupportedExtension(
            "client::Handle::channel_open_custom is not exposed in upstream russh 0.66.2",
        ))
    }

    /// Extension boundary placeholder for custom `SSH_MSG_CHANNEL_REQUEST` messages.
    ///
    /// Upstream `russh 0.66.2` only supports fixed RFC 4254 / OpenSSH channel requests
    /// (`pty-req`, `shell`, `exec`, `signal`, `subsystem`, `x11-req`, `env`, `window-change`,
    /// `auth-agent-req@openssh.com`). Note: Psiphon does NOT require custom channel requests
    /// because Psiphon API requests travel over `SSH_MSG_GLOBAL_REQUEST`.
    pub async fn send_custom_channel_request(
        &self,
        _channel: &Channel<client::Msg>,
        _request_type: &str,
        _want_reply: bool,
        _payload: &[u8],
    ) -> Result<(), AdapterError> {
        Err(AdapterError::UnsupportedExtension(
            "custom SSH_MSG_CHANNEL_REQUEST is not exposed in upstream russh 0.66.2",
        ))
    }

    /// Inspect algorithms negotiated during KEX.
    pub fn negotiated_algorithms(&self) -> Option<NegotiatedInfo> {
        self.diagnostics.lock().ok()?.negotiated.clone()
    }

    /// Inspect the most recent channel open failure recorded by the handler.
    pub fn last_channel_open_failure(&self) -> Option<(ChannelId, ChannelOpenFailure, String)> {
        self.diagnostics
            .lock()
            .ok()?
            .last_channel_open_failure
            .clone()
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    pub async fn disconnect(&self) -> Result<(), AdapterError> {
        self.handle
            .disconnect(Disconnect::ByApplication, "closed", "en")
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use russh::keys::ssh_encoding::{Decode, Decoder, Encode};
    use russh::keys::ssh_key::{Algorithm, PrivateKey};
    use russh::keys::PublicKeyBase64;
    use russh::server::{self, Auth, Handler as ServerHandler};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};

    use super::*;

    type DirectTcpipCalls = Arc<Mutex<Vec<(String, u32, String, u32)>>>;

    /// Custom `AsyncRead + AsyncWrite` wrapper mimicking an OSSH obfuscated transport layer:
    /// wraps a `DuplexStream` and counts bytes passing through both directions.
    struct CountingCustomStream {
        inner: DuplexStream,
        bytes_read: Arc<AtomicUsize>,
        bytes_written: Arc<AtomicUsize>,
    }

    impl CountingCustomStream {
        fn new(inner: DuplexStream) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
            let r = Arc::new(AtomicUsize::new(0));
            let w = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    inner,
                    bytes_read: Arc::clone(&r),
                    bytes_written: Arc::clone(&w),
                },
                r,
                w,
            )
        }
    }

    impl AsyncRead for CountingCustomStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &poll {
                self.bytes_read
                    .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
            }
            poll
        }
    }

    impl AsyncWrite for CountingCustomStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &poll {
                self.bytes_written.fetch_add(*n, Ordering::Relaxed);
            }
            poll
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Mock in-process `russh::server` verifying Psiphon JSON password auth, `direct-tcpip`
    /// echo forwarding, and Psiphon `0xFE000000` split-tunnel channel rejection.
    struct MockSshServer {
        expected_user: String,
        expected_password: String,
        split_tunnel_host: String,
        received_auth_payload: Arc<Mutex<Option<SshPasswordPayload>>>,
        received_direct_tcpip: DirectTcpipCalls,
    }

    impl ServerHandler for MockSshServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<Auth, Self::Error> {
            if user != self.expected_user {
                return Ok(Auth::reject());
            }
            let Ok(payload) = serde_json::from_str::<SshPasswordPayload>(password) else {
                return Ok(Auth::reject());
            };
            let ok = payload.ssh_password.as_deref() == Some(self.expected_password.as_str());
            if let Ok(mut guard) = self.received_auth_payload.lock() {
                *guard = Some(payload);
            }
            if ok {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<server::Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            originator_address: &str,
            originator_port: u32,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            if let Ok(mut guard) = self.received_direct_tcpip.lock() {
                guard.push((
                    host_to_connect.to_owned(),
                    port_to_connect,
                    originator_address.to_owned(),
                    originator_port,
                ));
            }
            if host_to_connect == self.split_tunnel_host {
                reply
                    .reject(ChannelOpenFailure::Other {
                        code: SPLIT_TUNNEL_REJECTION_CODE,
                        reason: "split tunnel".to_owned(),
                    })
                    .await;
                return Ok(());
            }

            reply.accept().await;
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = stream.shutdown().await;
            });
            Ok(())
        }
    }

    fn spawn_mock_russh_server<S>(
        server_stream: S,
        host_key: PrivateKey,
    ) -> (
        Arc<Mutex<Option<SshPasswordPayload>>>,
        DirectTcpipCalls,
    )
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut cfg = server::Config {
            server_id: SshId::Standard(Cow::Borrowed("SSH-2.0-Psiphon")),
            auth_rejection_time: Duration::from_millis(10),
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        };
        cfg.keys.push(host_key);

        let received_auth = Arc::new(Mutex::new(None));
        let received_tcpip = Arc::new(Mutex::new(Vec::new()));
        let handler = MockSshServer {
            expected_user: "psiphon_deadbeef01020304".to_owned(),
            expected_password: "secret-hex-password".to_owned(),
            split_tunnel_host: "split.local".to_owned(),
            received_auth_payload: Arc::clone(&received_auth),
            received_direct_tcpip: Arc::clone(&received_tcpip),
        };

        tokio::spawn(async move {
            if let Ok(running) = server::run_stream(Arc::new(cfg), server_stream, handler).await {
                let _ = running.await;
            }
        });

        (received_auth, received_tcpip)
    }

    fn sample_password_payload(secret: &str) -> SshPasswordPayload {
        SshPasswordPayload {
            session_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
            ssh_password: Some(secret.to_owned()),
            client_capabilities: vec![],
            sponsor_id: Some("721AE60D76700F5A".to_owned()),
        }
    }

    fn sample_handshake_params() -> HandshakeParams {
        HandshakeParams {
            propagation_channel_id: "24BCA4EE20BEB92C".to_owned(),
            sponsor_id: "721AE60D76700F5A".to_owned(),
            client_version: "1".to_owned(),
            client_platform: "linux".to_owned(),
            client_features: vec![],
            client_build_rev: "spike".to_owned(),
            network_type: "WIFI".to_owned(),
            relay_protocol: "OSSH".to_owned(),
            dial_duration: "100".to_owned(),
            candidate_number: "1".to_owned(),
            padding: String::new(),
            pad_response: String::new(),
            authorizations: vec![],
            extra: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn custom_stream_connect_hostkey_pin_auth_and_direct_tcpip_echo() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key_b64 = host_key.public_key().public_key_base64();
        let policy = HostKeyPolicy::from_psiphon_base64(&host_key_b64).unwrap();

        let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);
        let (received_auth, received_tcpip) = spawn_mock_russh_server(server_duplex, host_key);
        let (custom_stream, bytes_read, bytes_written) = CountingCustomStream::new(client_duplex);

        let cfg = PsiphonSshConfig::new(
            "psiphon_deadbeef01020304",
            sample_password_payload("secret-hex-password"),
            policy,
        );
        let session = PsiphonSshSession::connect_over_stream(custom_stream, cfg)
            .await
            .expect("connect_over_stream should succeed");

        // Verify custom stream actually carried SSH traffic and negotiated AEAD cipher.
        assert!(bytes_read.load(Ordering::Relaxed) > 0);
        assert!(bytes_written.load(Ordering::Relaxed) > 0);
        let neg = session.negotiated_algorithms().expect("kex_done fired");
        assert_eq!(neg.client_cipher, "chacha20-poly1305@openssh.com");
        assert_eq!(neg.server_cipher, "chacha20-poly1305@openssh.com");

        // Verify server received the exact Psiphon JSON password payload.
        let auth = received_auth.lock().unwrap().clone().unwrap();
        assert_eq!(
            auth.session_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(auth.sponsor_id.as_deref(), Some("721AE60D76700F5A"));

        // Verify direct-tcpip -> ChannelStream bidirectional echo.
        let mut tunnel_stream = session
            .open_direct_tcpip("example.com", 443, "127.0.0.1", 54321)
            .await
            .expect("direct-tcpip channel should open");
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        tunnel_stream.write_all(payload).await.unwrap();
        tunnel_stream.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        tunnel_stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
        tunnel_stream.shutdown().await.unwrap();

        let opened = received_tcpip.lock().unwrap().clone();
        assert_eq!(
            opened,
            vec![("example.com".to_owned(), 443, "127.0.0.1".to_owned(), 54321)]
        );

        // Verify Psiphon split-tunnel rejection code 0xFE000000 is preserved end-to-end.
        let split_err = session
            .open_direct_tcpip("split.local", 80, "127.0.0.1", 54322)
            .await
            .err()
            .expect("split-tunnel host should be rejected");
        assert!(matches!(
            split_err,
            AdapterError::SplitTunnelRejected {
                code: SPLIT_TUNNEL_REJECTION_CODE
            }
        ));

        // Verify russh::server's default global-request rejection surfaces as ApiRequestDenied,
        // and want_reply=false returns Ok(None) without desynchronizing the session.
        let denied = session
            .send_api_request(GLOBAL_REQ_HANDSHAKE, b"{}", true)
            .await;
        assert!(matches!(
            denied,
            Err(AdapterError::ApiRequestDenied { ref name }) if name == GLOBAL_REQ_HANDSHAKE
        ));
        let fire_and_forget = session
            .send_api_request(GLOBAL_REQ_STATUS, b"{}", false)
            .await
            .unwrap();
        assert!(fire_and_forget.is_none());

        session.disconnect().await.unwrap();
    }

    #[test]
    fn password_payload_debug_redacts_password() {
        let mut payload = sample_password_payload("super-secret-password");
        payload.session_id = Some("SESSION-SECRET-ID".to_string());
        payload.sponsor_id = Some("SPONSOR-SECRET-ID".to_string());
        let text = format!("{payload:?}");
        assert!(!text.contains("super-secret-password"));
        assert!(!text.contains("SESSION-SECRET-ID"), "{text}");
        assert!(!text.contains("SPONSOR-SECRET-ID"), "{text}");
        assert!(text.contains("<redacted>"));
    }

    #[test]
    fn handshake_params_and_hostkey_debug_redact_client_ids() {
        let params = HandshakeParams {
            propagation_channel_id: "PROP-SECRET-ID".to_string(),
            sponsor_id: "SPONSOR-SECRET-ID".to_string(),
            client_version: "1".to_string(),
            client_platform: "linux".to_string(),
            client_features: Vec::new(),
            client_build_rev: "515c9365".to_string(),
            network_type: "WIFI".to_string(),
            relay_protocol: "OSSH".to_string(),
            dial_duration: String::new(),
            candidate_number: String::new(),
            padding: "PADDING-SECRET".to_string(),
            pad_response: String::new(),
            authorizations: vec!["AUTH-SECRET".to_string()],
            extra: Default::default(),
        };
        let text = format!("{params:?}");
        for secret in ["PROP-SECRET-ID", "SPONSOR-SECRET-ID", "PADDING-SECRET", "AUTH-SECRET"] {
            assert!(!text.contains(secret), "{text}");
        }
        let policy = HostKeyPolicy::PinnedWireBytes(vec![0xAB; 32]);
        assert!(!format!("{policy:?}").contains("171"));
    }

    #[tokio::test]
    async fn ossh_stream_russh_connect_and_direct_tcpip_echo() {
        use crate::ossh::{ClientConfig, ObfuscatedSshStream, ServerConfig};

        let keyword = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let policy =
            HostKeyPolicy::from_psiphon_base64(&host_key.public_key().public_key_base64()).unwrap();

        let received_auth = Arc::new(Mutex::new(None));
        let received_tcpip = Arc::new(Mutex::new(Vec::new()));
        let (client_duplex, server_duplex) = tokio::io::duplex(256 * 1024);

        let auth_for_handler = Arc::clone(&received_auth);
        let tcpip_for_handler = Arc::clone(&received_tcpip);
        let server_task = tokio::spawn(async move {
            let ossh_server =
                ObfuscatedSshStream::accept_server(server_duplex, ServerConfig::new(keyword))
                    .await
                    .expect("server OSSH preamble should be accepted");
            let mut cfg = server::Config {
                server_id: SshId::Standard(Cow::Borrowed("SSH-2.0-Psiphon")),
                auth_rejection_time: Duration::from_millis(10),
                inactivity_timeout: Some(Duration::from_secs(30)),
                ..Default::default()
            };
            cfg.keys.push(host_key);
            let handler = MockSshServer {
                expected_user: "psiphon_deadbeef01020304".to_owned(),
                expected_password: "secret-hex-password".to_owned(),
                split_tunnel_host: "split.local".to_owned(),
                received_auth_payload: auth_for_handler,
                received_direct_tcpip: tcpip_for_handler,
            };
            if let Ok(running) = server::run_stream(Arc::new(cfg), ossh_server, handler).await {
                let _ = running.await;
            }
        });

        let ossh_client = ObfuscatedSshStream::new_client(
            client_duplex,
            ClientConfig::new(keyword.to_owned()),
        )
        .expect("client OSSH stream should initialize");
        let cfg = PsiphonSshConfig::new(
            "psiphon_deadbeef01020304",
            sample_password_payload("secret-hex-password"),
            policy,
        );
        let session = PsiphonSshSession::connect_over_stream(ossh_client, cfg)
            .await
            .expect("russh connect_stream should succeed over OSSH stream");

        let auth = received_auth.lock().unwrap().clone().unwrap();
        assert_eq!(auth.ssh_password.as_deref(), Some("secret-hex-password"));

        let mut tunnel = session
            .open_direct_tcpip("example.com", 443, "127.0.0.1", 54321)
            .await
            .expect("direct-tcpip over OSSH should open");
        let payload = b"OSSH+russh integration echo payload";
        tunnel.write_all(payload).await.unwrap();
        tunnel.flush().await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        tunnel.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);
        let opened = received_tcpip.lock().unwrap().clone();
        assert_eq!(
            opened,
            vec![("example.com".to_owned(), 443, "127.0.0.1".to_owned(), 54321)]
        );
        session.disconnect().await.unwrap();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn host_key_mismatch_rejects_connection() {
        let server_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let wrong_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let wrong_policy =
            HostKeyPolicy::from_psiphon_base64(&wrong_key.public_key().public_key_base64())
                .unwrap();

        let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);
        let _ = spawn_mock_russh_server(server_duplex, server_key);

        let cfg = PsiphonSshConfig::new(
            "psiphon_deadbeef01020304",
            sample_password_payload("secret-hex-password"),
            wrong_policy,
        );
        let err = PsiphonSshSession::connect_over_stream(client_duplex, cfg)
            .await
            .err()
            .expect("wrong host key must fail");
        assert!(matches!(err, AdapterError::Ssh(russh::Error::UnknownKey)));
    }

    #[tokio::test]
    async fn wrong_password_returns_auth_rejected() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let policy =
            HostKeyPolicy::from_psiphon_base64(&host_key.public_key().public_key_base64()).unwrap();

        let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);
        let _ = spawn_mock_russh_server(server_duplex, host_key);

        let cfg = PsiphonSshConfig::new(
            "psiphon_deadbeef01020304",
            sample_password_payload("wrong-password"),
            policy,
        );
        let err = PsiphonSshSession::connect_over_stream(client_duplex, cfg)
            .await
            .err()
            .expect("wrong password must fail");
        assert!(matches!(err, AdapterError::AuthRejected { .. }));
    }

    #[tokio::test]
    async fn unsupported_russh_extensions_return_explicit_error() {
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let policy =
            HostKeyPolicy::from_psiphon_base64(&host_key.public_key().public_key_base64()).unwrap();

        let (client_duplex, server_duplex) = tokio::io::duplex(64 * 1024);
        let _ = spawn_mock_russh_server(server_duplex, host_key);

        let cfg = PsiphonSshConfig::new(
            "psiphon_deadbeef01020304",
            sample_password_payload("secret-hex-password"),
            policy,
        );
        let session = PsiphonSshSession::connect_over_stream(client_duplex, cfg)
            .await
            .unwrap();

        assert!(matches!(
            session
                .open_custom_channel(CHANNEL_TYPE_TUN, b"")
                .await
                .unwrap_err(),
            AdapterError::UnsupportedExtension(_)
        ));

        let ch = session
            .open_direct_tcpip_channel("example.com", 80, "127.0.0.1", 1234)
            .await
            .unwrap();
        assert!(matches!(
            session
                .send_custom_channel_request(&ch, "custom@psiphon.ca", true, b"{}")
                .await
                .unwrap_err(),
            AdapterError::UnsupportedExtension(_)
        ));
        session.disconnect().await.unwrap();
    }

    // --- Raw cleartext SSH packet helpers for testing `SSH_MSG_GLOBAL_REQUEST` response
    // payload (which `russh::server` does not expose a handler for), server->client global
    // requests, and non-8-byte-aligned KEX padding (Psiphon OSSH KEX extra padding). ---

    async fn read_clear_packet(stream: &mut DuplexStream) -> Vec<u8> {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.unwrap();
        let pkt_len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; pkt_len];
        stream.read_exact(&mut body).await.unwrap();
        let pad_len = body[0] as usize;
        body[1..pkt_len - pad_len].to_vec()
    }

    async fn write_clear_packet(stream: &mut DuplexStream, payload: &[u8], extra_unaligned_pad: u8) {
        let base_pad = 8 - ((5 + payload.len()) % 8);
        let base_pad = if base_pad < 4 { base_pad + 8 } else { base_pad };
        let pad_len = base_pad + extra_unaligned_pad as usize;
        assert!(pad_len <= 255);
        let pkt_len = 1 + payload.len() + pad_len;
        let mut frame = Vec::with_capacity(4 + pkt_len);
        frame.extend_from_slice(&(pkt_len as u32).to_be_bytes());
        frame.push(pad_len as u8);
        frame.extend_from_slice(payload);
        frame.resize(frame.len() + pad_len, 0xAA);
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
    }

    fn build_none_kexinit() -> Vec<u8> {
        let mut pkt = Vec::new();
        20u8.encode(&mut pkt).unwrap(); // SSH_MSG_KEXINIT
        pkt.extend_from_slice(&[0u8; 16]); // cookie
        "none".encode(&mut pkt).unwrap(); // kex_algorithms
        "ssh-ed25519".encode(&mut pkt).unwrap(); // server_host_key_algorithms
        "none".encode(&mut pkt).unwrap(); // encryption_algorithms_client_to_server
        "none".encode(&mut pkt).unwrap(); // encryption_algorithms_server_to_client
        "none".encode(&mut pkt).unwrap(); // mac_algorithms_client_to_server
        "none".encode(&mut pkt).unwrap(); // mac_algorithms_server_to_client
        "none".encode(&mut pkt).unwrap(); // compression_algorithms_client_to_server
        "none".encode(&mut pkt).unwrap(); // compression_algorithms_server_to_client
        "".encode(&mut pkt).unwrap(); // languages_c2s
        "".encode(&mut pkt).unwrap(); // languages_s2c
        0u8.encode(&mut pkt).unwrap(); // first_kex_packet_follows
        0u32.encode(&mut pkt).unwrap(); // reserved
        pkt
    }

    /// End-to-end wire test proving three Psiphon-critical behaviors of `russh 0.66.2`:
    /// 1. Non-8-byte-aligned KEX packets (Psiphon OSSH extra KEX padding) are accepted.
    /// 2. `send_global_request("psiphon-handshake", json, true)` sends verbatim JSON bytes
    ///    and parses the JSON `HandshakeResponse` returned inside `SSH_MSG_REQUEST_SUCCESS`.
    /// 3. Server-initiated `SSH_MSG_GLOBAL_REQUEST("psiphon-osl", want_reply=1)` receives an
    ///    automatic `SSH_MSG_REQUEST_FAILURE` from `russh` without stalling subsequent requests.
    #[tokio::test]
    async fn psiphon_handshake_global_request_roundtrip_and_unaligned_kex_padding() {
        let (client_stream, mut peer) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            // 1. Exchange SSH version banners (plus 2 small RFC 4253 pre-banner lines).
            peer.write_all(b"pre-banner-1\r\npre-banner-2\r\nSSH-2.0-Psiphon\r\n")
                .await
                .unwrap();
            peer.flush().await.unwrap();
            let mut client_id = Vec::new();
            let mut byte = [0u8; 1];
            while !client_id.ends_with(b"\r\n") {
                peer.read_exact(&mut byte).await.unwrap();
                client_id.push(byte[0]);
            }
            assert_eq!(client_id, b"SSH-2.0-Psiphon\r\n");

            // 2. KEX with `none` + intentionally unaligned extra padding (+3 bytes) simulating
            //    Psiphon OSSH KEX extra padding (`SPIKE_PROTOCOL.md` §2.4).
            let client_kexinit = read_clear_packet(&mut peer).await;
            assert_eq!(client_kexinit[0], 20); // KEXINIT
            let server_kexinit = build_none_kexinit();
            write_clear_packet(&mut peer, &server_kexinit, 3).await;

            // `none` KEX skips DH: russh's client completes KEX immediately when it receives
            // the server KEXINIT above, sends its own NEWKEYS, and enters the encrypted state.
            // Sending a server NEWKEYS afterwards is rejected as an unexpected message by
            // russh 0.66.2's `WaitingAuthServiceRequest` state, so the mock server must not
            // emit one.
            let client_newkeys = read_clear_packet(&mut peer).await;
            assert_eq!(client_newkeys, vec![21]); // NEWKEYS

            // 3. Service request + password auth.
            let svc_req = read_clear_packet(&mut peer).await;
            assert_eq!(svc_req[0], 5); // SERVICE_REQUEST
            let mut svc_acc = vec![6u8]; // SERVICE_ACCEPT
            "ssh-userauth".encode(&mut svc_acc).unwrap();
            write_clear_packet(&mut peer, &svc_acc, 0).await;

            let auth_req = read_clear_packet(&mut peer).await;
            assert_eq!(auth_req[0], 50); // USERAUTH_REQUEST
            write_clear_packet(&mut peer, &[52], 0).await; // USERAUTH_SUCCESS

            // 4. Receive `psiphon-handshake` global request and verify verbatim JSON payload.
            let g_req = read_clear_packet(&mut peer).await;
            assert_eq!(g_req[0], 80); // SSH_MSG_GLOBAL_REQUEST
            let mut dec = Decoder::new(&g_req[1..]).unwrap();
            let req_name = String::decode(&mut dec).unwrap();
            let want_reply = u8::decode(&mut dec).unwrap();
            assert_eq!(req_name, GLOBAL_REQ_HANDSHAKE);
            assert_eq!(want_reply, 1);
            // Remaining bytes after want_reply MUST be verbatim JSON (no extra SSH string len).
            let consumed = g_req.len() - 1 - dec.remaining_len();
            let verbatim_json = &g_req[1 + consumed..];
            let parsed_req: HandshakeParams = serde_json::from_slice(verbatim_json).unwrap();
            assert_eq!(parsed_req.relay_protocol, "OSSH");
            assert_eq!(parsed_req.sponsor_id, "721AE60D76700F5A");
            assert_eq!(parsed_req.dial_duration, "100");
            assert_eq!(parsed_req.candidate_number, "1");
            let raw_req: serde_json::Value = serde_json::from_slice(verbatim_json).unwrap();
            assert_eq!(raw_req["dial_duration"], "100");
            assert_eq!(raw_req["candidate_number"], "1");
            assert!(raw_req.get("padding").is_none());

            // Reply with SSH_MSG_REQUEST_SUCCESS + verbatim JSON HandshakeResponse.
            let resp = HandshakeResponse {
                homepages: vec!["https://example.org".to_owned()],
                client_region: Some("US".to_owned()),
                client_address: Some("203.0.113.10".to_owned()),
                server_timestamp: Some("2026-12-22T18:55:00Z".to_owned()),
                upstream_bytes_per_second: Some(1_000_000),
                downstream_bytes_per_second: Some(5_000_000),
                ..Default::default()
            };
            let mut reply_pkt = vec![81u8]; // SSH_MSG_REQUEST_SUCCESS
            reply_pkt.extend_from_slice(&serde_json::to_vec(&resp).unwrap());
            write_clear_packet(&mut peer, &reply_pkt, 0).await;

            // 5. Server sends unsolicited `psiphon-osl` global request (want_reply=1).
            //    Verify russh replies SSH_MSG_REQUEST_FAILURE (82) cleanly without hanging.
            let mut srv_req = vec![80u8]; // SSH_MSG_GLOBAL_REQUEST
            GLOBAL_REQ_OSL.encode(&mut srv_req).unwrap();
            1u8.encode(&mut srv_req).unwrap();
            srv_req.extend_from_slice(br#"{"osl":"test"}"#);
            write_clear_packet(&mut peer, &srv_req, 0).await;

            let client_reply = read_clear_packet(&mut peer).await;
            assert_eq!(client_reply, vec![82]); // SSH_MSG_REQUEST_FAILURE

            // 6. Verify session remains healthy for a second client global request (`psiphon-connected`).
            let g_req2 = read_clear_packet(&mut peer).await;
            assert_eq!(g_req2[0], 80);
            let mut dec2 = Decoder::new(&g_req2[1..]).unwrap();
            assert_eq!(String::decode(&mut dec2).unwrap(), GLOBAL_REQ_CONNECTED);
            assert_eq!(u8::decode(&mut dec2).unwrap(), 1);
            let mut reply_pkt2 = vec![81u8];
            reply_pkt2.extend_from_slice(br#"{"ok":true}"#);
            write_clear_packet(&mut peer, &reply_pkt2, 0).await;
        });

        let mut cfg = PsiphonSshConfig::new(
            "psiphon_0011223344556677",
            sample_password_payload("pw"),
            HostKeyPolicy::AcceptAnyInsecure,
        );
        cfg.preferred = Some(Preferred {
            kex: Cow::Borrowed(&[russh::kex::NONE]),
            cipher: Cow::Borrowed(&[russh::cipher::NONE]),
            mac: Cow::Borrowed(&[russh::mac::NONE]),
            compression: Cow::Borrowed(&[russh::compression::NONE]),
            ..Preferred::DEFAULT
        });

        let session = PsiphonSshSession::connect_over_stream(client_stream, cfg)
            .await
            .expect("none-kex custom stream connect should succeed");

        let hs = session
            .psiphon_handshake(&sample_handshake_params())
            .await
            .expect("psiphon-handshake should parse HandshakeResponse JSON");
        assert_eq!(hs.homepages, vec!["https://example.org".to_owned()]);
        assert_eq!(hs.client_region.as_deref(), Some("US"));
        assert_eq!(hs.downstream_bytes_per_second, Some(5_000_000));

        // Follow-up request after server's unsolicited `psiphon-osl` global request.
        let connected_resp = session
            .send_api_request(GLOBAL_REQ_CONNECTED, br#"{"bytes":123}"#, true)
            .await
            .expect("session should stay alive after unsolicited server global request")
            .unwrap();
        assert_eq!(connected_resp, br#"{"ok":true}"#);

        server_task.await.unwrap();
    }
}

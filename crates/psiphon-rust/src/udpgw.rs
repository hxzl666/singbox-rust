/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire format, and session semantics are derived from
 * Psiphon Inc.'s `psiphon-tunnel-core` (GPL-3.0), specifically
 * `psiphon/server/udp.go` and `psiphon/common/protocol/protocol.go`, and
 * client flow-management conventions from `hiddify-sing-box`
 * (`protocol/psiphon/h_udp.go`, GPL-3.0).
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

//! Psiphon `udpgw` (badvpn UDP gateway over SSH `direct-tcpip`) protocol.
//!
//! # Wire Format
//!
//! Verified against `psiphon/server/udp.go` (`readUdpgwMessage`,
//! `writeUdpgwPreamble`):
//!
//! ```text
//! +----------------+----------+----------------+--------------------+------------------+
//! | size (u16 LE)  | flags u8 | conn_id u16 LE | addr (0 / 6 / 18B) | payload (0..32K) |
//! +----------------+----------+----------------+--------------------+------------------+
//! ```
//!
//! - `size` (little-endian `u16`): byte length of the frame *following* the
//!   2-byte `size` field (`flags` + `conn_id` + optional address + payload).
//! - `flags` (`u8`): bitmask of [`UDPGW_FLAG_KEEPALIVE`] (`0x01`),
//!   [`UDPGW_FLAG_REBIND`] (`0x02`), [`UDPGW_FLAG_DNS`] (`0x04`),
//!   [`UDPGW_FLAG_IPV6`] (`0x08`).
//! - `conn_id` (little-endian `u16`): multiplexed UDP flow identifier.
//! - Address (omitted when [`UDPGW_FLAG_KEEPALIVE`] is set):
//!   - IPv4 (`FLAG_IPV6 == 0`): 4-byte IPv4 + 2-byte port (**big-endian**).
//!   - IPv6 (`FLAG_IPV6 == 1`): 16-byte IPv6 + 2-byte port (**big-endian**).
//! - Payload: `0..=32768` bytes ([`UDPGW_MAX_PAYLOAD_SIZE`]).
//!
//! # Implementation Status
//!
//! - **Real implementation**: binary frame encode/decode, streaming incremental
//!   decoder, keepalive detection & tracker, `conn_id` session table with
//!   reuse/rebind/idle-expiration/LRU eviction, MTU truncation/rejection/chunk
//!   policy, QUIC port-443 filter helper, and multiplexer over an injectable
//!   [`UdpgwChannel`] trait.
//! - **Stub / Unverified**: [`SshUdpgwChannelStub`] (real SSH `direct-tcpip`
//!   channel to [`DEFAULT_UDPGW_INTERCEPT_ADDR`] = `"127.0.0.1:7300"` over a
//!   live `psiphon-rust` SSH session is not wired or live-tested here).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

/// Default SSH `direct-tcpip` destination intercepted by `psiphond` as the
/// udpgw multiplexing channel.
///
/// Source: `psiphon/common/protocol/protocol.go` (`DEFAULT_UDPGW_INTERCEPT_ADDRESS`).
pub const DEFAULT_UDPGW_INTERCEPT_ADDR: &str = "127.0.0.1:7300";

/// Default intercepted host for SSH `direct-tcpip` udpgw channel opening.
pub const DEFAULT_UDPGW_INTERCEPT_HOST: &str = "127.0.0.1";

/// Default intercepted port for SSH `direct-tcpip` udpgw channel opening.
pub const DEFAULT_UDPGW_INTERCEPT_PORT: u16 = 7300;

/// Keepalive control frame flag (`1 << 0`).
///
/// Source: `psiphon/server/udp.go` (`udpgwProtocolFlagKeepalive`).
pub const UDPGW_FLAG_KEEPALIVE: u8 = 1 << 0;

/// Discard any existing UDP socket bound to `conn_id` before sending (`1 << 1`).
///
/// Source: `psiphon/server/udp.go` (`udpgwProtocolFlagRebind`).
pub const UDPGW_FLAG_REBIND: u8 = 1 << 1;

/// Request transparent server-side DNS resolver forwarding (`1 << 2`).
///
/// Source: `psiphon/server/udp.go` (`udpgwProtocolFlagDNS`).
pub const UDPGW_FLAG_DNS: u8 = 1 << 2;

/// Address field carries 16-byte IPv6 instead of 4-byte IPv4 (`1 << 3`).
///
/// Source: `psiphon/server/udp.go` (`udpgwProtocolFlagIPv6`).
pub const UDPGW_FLAG_IPV6: u8 = 1 << 3;

/// Mask of all flags defined by Psiphon's udpgw implementation.
pub const UDPGW_KNOWN_FLAGS_MASK: u8 =
    UDPGW_FLAG_KEEPALIVE | UDPGW_FLAG_REBIND | UDPGW_FLAG_DNS | UDPGW_FLAG_IPV6;

/// Size of the fixed header inside the length-prefixed body: `flags(1) + conn_id(2)`.
pub const UDPGW_HEADER_SIZE: usize = 3;

/// Total preamble size including the 2-byte length prefix for IPv4 frames:
/// `2 (size) + 1 (flags) + 2 (conn_id) + 4 (ipv4) + 2 (port) = 11`.
pub const UDPGW_IPV4_PREAMBLE_SIZE: usize = 11;

/// Total preamble size including the 2-byte length prefix for IPv6 frames:
/// `2 (size) + 1 (flags) + 2 (conn_id) + 16 (ipv6) + 2 (port) = 23`.
pub const UDPGW_IPV6_PREAMBLE_SIZE: usize = 23;

/// Maximum preamble size on the wire (IPv6).
///
/// Source: `psiphon/server/udp.go` (`udpgwProtocolMaxPreambleSize`).
pub const UDPGW_MAX_PREAMBLE_SIZE: usize = 23;

/// Maximum UDP payload size permitted in a single udpgw message.
///
/// Source: `psiphon/server/udp.go` (`udpgwProtocolMaxPayloadSize`).
pub const UDPGW_MAX_PAYLOAD_SIZE: usize = 32_768;

/// Maximum total udpgw message size on the wire (`23 + 32768 = 32791`).
///
/// Source: `psiphon/server/udp.go` (`udpgwProtocolMaxMessageSize`).
pub const UDPGW_MAX_MESSAGE_SIZE: usize = UDPGW_MAX_PREAMBLE_SIZE + UDPGW_MAX_PAYLOAD_SIZE;

/// Maximum `size` field value accepted on the wire (`UDPGW_MAX_MESSAGE_SIZE - 2`).
pub const UDPGW_MAX_WIRE_BODY_SIZE: usize = UDPGW_MAX_MESSAGE_SIZE - 2;

/// Default client-side flow idle timeout (Hiddify `h_udp.go`: `flowIdleTimeout = 2m`).
/// Note: Psiphon server drops idle UDP port forwards after ~30s and recreates on demand.
pub const DEFAULT_CLIENT_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Errors produced by udpgw framing, session management, or channel operations.
#[derive(Debug, PartialEq, Eq)]
pub enum UdpgwError {
    /// Wire `size` field is smaller than the minimum required for the frame kind.
    InvalidMessageSize { size: u16, min: u16, max: u16 },
    /// Input buffer ended before the complete frame was available.
    TruncatedFrame { needed: usize, available: usize },
    /// Payload exceeds the protocol or configured MTU limit.
    PayloadTooLarge { len: usize, max: usize },
    /// MTU policy was configured with an invalid limit (`0` or `> UDPGW_MAX_PAYLOAD_SIZE`).
    InvalidMtuLimit(usize),
    /// Session table configuration is invalid (e.g. `max_sessions == 0`).
    InvalidSessionConfig(&'static str),
    /// QUIC (UDP port 443) traffic rejected by policy.
    QuicNotSupported(SocketAddr),
    /// Referenced `conn_id` is not registered in the session table.
    UnknownConnId(u16),
    /// Underlying channel returned an I/O error.
    ChannelIo { kind: io::ErrorKind, message: String },
    /// Channel reached clean EOF.
    ChannelClosed,
    /// Unimplemented live SSH channel stub.
    UnimplementedStub(&'static str),
}

impl fmt::Display for UdpgwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UdpgwError::InvalidMessageSize { size, min, max } => {
                write!(f, "invalid udpgw message size {size} (expected {min}..={max})")
            }
            UdpgwError::TruncatedFrame { needed, available } => {
                write!(f, "truncated udpgw frame: need {needed} bytes, have {available}")
            }
            UdpgwError::PayloadTooLarge { len, max } => {
                write!(f, "udpgw payload length {len} exceeds maximum {max}")
            }
            UdpgwError::InvalidMtuLimit(limit) => {
                write!(f, "invalid udpgw MTU payload limit: {limit}")
            }
            UdpgwError::InvalidSessionConfig(msg) => {
                write!(f, "invalid udpgw session table config: {msg}")
            }
            UdpgwError::QuicNotSupported(addr) => {
                write!(f, "QUIC over udpgw is rejected by policy for {addr}")
            }
            UdpgwError::UnknownConnId(id) => write!(f, "unknown udpgw conn_id {id}"),
            UdpgwError::ChannelIo { kind, message } => {
                write!(f, "udpgw channel I/O error ({kind:?}): {message}")
            }
            UdpgwError::ChannelClosed => write!(f, "udpgw channel closed"),
            UdpgwError::UnimplementedStub(msg) => write!(f, "unimplemented stub: {msg}"),
        }
    }
}

impl std::error::Error for UdpgwError {}

impl From<io::Error> for UdpgwError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            UdpgwError::ChannelClosed
        } else {
            UdpgwError::ChannelIo {
                kind: err.kind(),
                message: err.to_string(),
            }
        }
    }
}

/// Decoded udpgw flags byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpgwFlags(pub u8);

impl UdpgwFlags {
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_keepalive(self) -> bool {
        (self.0 & UDPGW_FLAG_KEEPALIVE) != 0
    }

    pub const fn is_rebind(self) -> bool {
        (self.0 & UDPGW_FLAG_REBIND) != 0
    }

    pub const fn is_dns(self) -> bool {
        (self.0 & UDPGW_FLAG_DNS) != 0
    }

    pub const fn is_ipv6(self) -> bool {
        (self.0 & UDPGW_FLAG_IPV6) != 0
    }

    /// Returns any bits set outside [`UDPGW_KNOWN_FLAGS_MASK`].
    pub const fn unknown_bits(self) -> u8 {
        self.0 & !UDPGW_KNOWN_FLAGS_MASK
    }
}

/// A non-keepalive udpgw UDP datagram frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpgwPacket {
    /// Multiplexed connection ID (u16 LE on the wire).
    pub conn_id: u16,
    /// Remote UDP endpoint (IPv4 or IPv6 + port in BE on the wire).
    pub remote_addr: SocketAddr,
    /// `UDPGW_FLAG_REBIND`: instruct the server to close any prior socket on `conn_id`.
    pub discard_existing_conn: bool,
    /// `UDPGW_FLAG_DNS`: request server-side transparent DNS forwarding.
    pub forward_dns: bool,
    /// Raw UDP datagram payload (`0..=UDPGW_MAX_PAYLOAD_SIZE`).
    pub payload: Vec<u8>,
}

impl UdpgwPacket {
    /// Construct the wire flags byte for this packet.
    pub fn flags(&self) -> UdpgwFlags {
        let mut bits = 0u8;
        if self.discard_existing_conn {
            bits |= UDPGW_FLAG_REBIND;
        }
        if self.forward_dns {
            bits |= UDPGW_FLAG_DNS;
        }
        if self.remote_addr.is_ipv6() {
            bits |= UDPGW_FLAG_IPV6;
        }
        UdpgwFlags(bits)
    }

    /// Preamble length in bytes including the 2-byte `size` prefix.
    pub fn preamble_size(&self) -> usize {
        if self.remote_addr.is_ipv6() {
            UDPGW_IPV6_PREAMBLE_SIZE
        } else {
            UDPGW_IPV4_PREAMBLE_SIZE
        }
    }
}

/// Any valid udpgw protocol frame (control keepalive or UDP datagram).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpgwFrame {
    /// Keepalive message (`UDPGW_FLAG_KEEPALIVE` set). Upstream server ignores
    /// keepalives and reads the next message without touching port forwards.
    Keepalive {
        conn_id: u16,
        /// Additional flag bits preserved if present (always includes `UDPGW_FLAG_KEEPALIVE`).
        flags: UdpgwFlags,
        /// Any trailing payload bytes carried inside the keepalive body (usually empty).
        trailing: Vec<u8>,
    },
    /// Data packet carrying a remote IPv4/IPv6 endpoint and UDP payload.
    Data(UdpgwPacket),
}

impl UdpgwFrame {
    /// Create a canonical 5-byte keepalive frame (`size = 3`, `flags = 0x01`, `conn_id`).
    pub fn keepalive(conn_id: u16) -> Self {
        UdpgwFrame::Keepalive {
            conn_id,
            flags: UdpgwFlags(UDPGW_FLAG_KEEPALIVE),
            trailing: Vec::new(),
        }
    }

    /// Returns `true` if this frame is a udpgw keepalive.
    pub fn is_keepalive(&self) -> bool {
        matches!(self, UdpgwFrame::Keepalive { .. })
    }

    /// Returns the frame's `conn_id`.
    pub fn conn_id(&self) -> u16 {
        match self {
            UdpgwFrame::Keepalive { conn_id, .. } => *conn_id,
            UdpgwFrame::Data(pkt) => pkt.conn_id,
        }
    }

    /// Encode this frame into its exact udpgw wire representation.
    pub fn encode(&self) -> Result<Vec<u8>, UdpgwError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Append this frame's wire representation into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), UdpgwError> {
        match self {
            UdpgwFrame::Keepalive {
                conn_id,
                flags,
                trailing,
            } => {
                let body_len = UDPGW_HEADER_SIZE + trailing.len();
                if body_len > UDPGW_MAX_WIRE_BODY_SIZE {
                    return Err(UdpgwError::PayloadTooLarge {
                        len: trailing.len(),
                        max: UDPGW_MAX_WIRE_BODY_SIZE - UDPGW_HEADER_SIZE,
                    });
                }
                let wire_flags = flags.bits() | UDPGW_FLAG_KEEPALIVE;
                out.reserve(2 + body_len);
                out.extend_from_slice(&(body_len as u16).to_le_bytes());
                out.push(wire_flags);
                out.extend_from_slice(&conn_id.to_le_bytes());
                out.extend_from_slice(trailing);
                Ok(())
            }
            UdpgwFrame::Data(pkt) => {
                if pkt.payload.len() > UDPGW_MAX_PAYLOAD_SIZE {
                    return Err(UdpgwError::PayloadTooLarge {
                        len: pkt.payload.len(),
                        max: UDPGW_MAX_PAYLOAD_SIZE,
                    });
                }
                let preamble = pkt.preamble_size();
                let body_len = (preamble - 2) + pkt.payload.len();
                out.reserve(2 + body_len);
                out.extend_from_slice(&(body_len as u16).to_le_bytes());
                out.push(pkt.flags().bits());
                out.extend_from_slice(&pkt.conn_id.to_le_bytes());
                match pkt.remote_addr {
                    SocketAddr::V4(v4) => {
                        out.extend_from_slice(&v4.ip().octets());
                        out.extend_from_slice(&v4.port().to_be_bytes());
                    }
                    SocketAddr::V6(v6) => {
                        out.extend_from_slice(&v6.ip().octets());
                        out.extend_from_slice(&v6.port().to_be_bytes());
                    }
                }
                out.extend_from_slice(&pkt.payload);
                Ok(())
            }
        }
    }

    /// Decode a single udpgw frame from the prefix of `buf`, returning
    /// `(frame, bytes_consumed)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), UdpgwError> {
        if buf.len() < 2 {
            return Err(UdpgwError::TruncatedFrame {
                needed: 2,
                available: buf.len(),
            });
        }
        let size = u16::from_le_bytes([buf[0], buf[1]]);
        if (size as usize) < UDPGW_HEADER_SIZE || (size as usize) > UDPGW_MAX_WIRE_BODY_SIZE {
            return Err(UdpgwError::InvalidMessageSize {
                size,
                min: UDPGW_HEADER_SIZE as u16,
                max: UDPGW_MAX_WIRE_BODY_SIZE as u16,
            });
        }
        let total = 2 + size as usize;
        if buf.len() < total {
            return Err(UdpgwError::TruncatedFrame {
                needed: total,
                available: buf.len(),
            });
        }
        let body = &buf[2..total];
        let flags = UdpgwFlags(body[0]);
        let conn_id = u16::from_le_bytes([body[1], body[2]]);

        if flags.is_keepalive() {
            return Ok((
                UdpgwFrame::Keepalive {
                    conn_id,
                    flags,
                    trailing: body[3..].to_vec(),
                },
                total,
            ));
        }

        let (remote_addr, payload_offset) = if flags.is_ipv6() {
            let min_size = (UDPGW_IPV6_PREAMBLE_SIZE - 2) as u16; // 21
            if size < min_size {
                return Err(UdpgwError::InvalidMessageSize {
                    size,
                    min: min_size,
                    max: UDPGW_MAX_WIRE_BODY_SIZE as u16,
                });
            }
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&body[3..19]);
            let port = u16::from_be_bytes([body[19], body[20]]);
            (
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip_bytes), port, 0, 0)),
                21usize,
            )
        } else {
            let min_size = (UDPGW_IPV4_PREAMBLE_SIZE - 2) as u16; // 9
            if size < min_size {
                return Err(UdpgwError::InvalidMessageSize {
                    size,
                    min: min_size,
                    max: (UDPGW_IPV4_PREAMBLE_SIZE - 2 + UDPGW_MAX_PAYLOAD_SIZE) as u16,
                });
            }
            let ip = Ipv4Addr::new(body[3], body[4], body[5], body[6]);
            let port = u16::from_be_bytes([body[7], body[8]]);
            (SocketAddr::V4(SocketAddrV4::new(ip, port)), 9usize)
        };

        let payload = &body[payload_offset..];
        if payload.len() > UDPGW_MAX_PAYLOAD_SIZE {
            return Err(UdpgwError::PayloadTooLarge {
                len: payload.len(),
                max: UDPGW_MAX_PAYLOAD_SIZE,
            });
        }

        Ok((
            UdpgwFrame::Data(UdpgwPacket {
                conn_id,
                remote_addr,
                discard_existing_conn: flags.is_rebind(),
                forward_dns: flags.is_dns(),
                payload: payload.to_vec(),
            }),
            total,
        ))
    }
}

/// Incremental byte-stream decoder for udpgw frames arriving over an SSH
/// `direct-tcpip` stream in arbitrary chunk sizes.
#[derive(Debug, Default)]
pub struct UdpgwStreamDecoder {
    buf: Vec<u8>,
    keepalives_seen: u64,
}

impl UdpgwStreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed newly read bytes from the SSH channel into the decoder buffer.
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Number of buffered bytes not yet consumed.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Count of keepalive frames encountered so far.
    pub fn keepalives_seen(&self) -> u64 {
        self.keepalives_seen
    }

    /// Attempt to decode the next frame (including keepalives).
    /// Returns `Ok(None)` when more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<UdpgwFrame>, UdpgwError> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        match UdpgwFrame::decode(&self.buf) {
            Ok((frame, consumed)) => {
                self.buf.drain(..consumed);
                if frame.is_keepalive() {
                    self.keepalives_seen += 1;
                }
                Ok(Some(frame))
            }
            Err(UdpgwError::TruncatedFrame { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Attempt to decode the next non-keepalive data packet, skipping any
    /// keepalive frames in between (matching `psiphon/server/udp.go:556-560`).
    pub fn next_data_packet(&mut self) -> Result<Option<UdpgwPacket>, UdpgwError> {
        loop {
            match self.next_frame()? {
                None => return Ok(None),
                Some(UdpgwFrame::Keepalive { .. }) => continue,
                Some(UdpgwFrame::Data(pkt)) => return Ok(Some(pkt)),
            }
        }
    }
}

/// Read a single udpgw frame from a synchronous reader.
pub fn read_udpgw_frame<R: io::Read>(reader: &mut R) -> Result<UdpgwFrame, UdpgwError> {
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            return Err(UdpgwError::ChannelClosed);
        }
        Err(err) => return Err(err.into()),
    }
    let size = u16::from_le_bytes(len_buf);
    if (size as usize) < UDPGW_HEADER_SIZE || (size as usize) > UDPGW_MAX_WIRE_BODY_SIZE {
        return Err(UdpgwError::InvalidMessageSize {
            size,
            min: UDPGW_HEADER_SIZE as u16,
            max: UDPGW_MAX_WIRE_BODY_SIZE as u16,
        });
    }
    let mut frame_buf = vec![0u8; 2 + size as usize];
    frame_buf[0..2].copy_from_slice(&len_buf);
    reader.read_exact(&mut frame_buf[2..])?;
    let (frame, _) = UdpgwFrame::decode(&frame_buf)?;
    Ok(frame)
}

/// Policy for handling UDP payloads exceeding a configured MTU / max payload limit.
///
/// Note on UDP semantics: arbitrary remote UDP endpoints do not reassemble
/// application-split datagrams, so [`MtuPolicy::Reject`] is the safest default.
/// [`MtuPolicy::Truncate`] mirrors socket-buffer truncation, and
/// [`MtuPolicy::Chunk`] is provided for callers that explicitly frame split
/// chunks above UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtuPolicy {
    /// Reject payloads larger than `max_payload` with [`UdpgwError::PayloadTooLarge`].
    Reject { max_payload: usize },
    /// Truncate payloads larger than `max_payload` to `max_payload` bytes.
    Truncate { max_payload: usize },
    /// Split payloads larger than `max_payload` into sequential chunks of at
    /// most `max_payload` bytes each.
    Chunk { max_payload: usize },
}

impl Default for MtuPolicy {
    fn default() -> Self {
        MtuPolicy::Reject {
            max_payload: UDPGW_MAX_PAYLOAD_SIZE,
        }
    }
}

impl MtuPolicy {
    /// Compute the maximum UDP payload bytes for a given IPv4/IPv6 path MTU
    /// (subtracting 20B IPv4 or 40B IPv6 header + 8B UDP header, capped at
    /// [`UDPGW_MAX_PAYLOAD_SIZE`]).
    pub fn max_payload_for_mtu(path_mtu: usize, is_ipv6: bool) -> Result<usize, UdpgwError> {
        let overhead = if is_ipv6 { 48 } else { 28 };
        if path_mtu <= overhead {
            return Err(UdpgwError::InvalidMtuLimit(path_mtu));
        }
        Ok((path_mtu - overhead).min(UDPGW_MAX_PAYLOAD_SIZE))
    }

    pub fn max_payload(self) -> usize {
        match self {
            MtuPolicy::Reject { max_payload }
            | MtuPolicy::Truncate { max_payload }
            | MtuPolicy::Chunk { max_payload } => max_payload,
        }
    }

    pub fn validate(self) -> Result<(), UdpgwError> {
        let max = self.max_payload();
        if max == 0 || max > UDPGW_MAX_PAYLOAD_SIZE {
            return Err(UdpgwError::InvalidMtuLimit(max));
        }
        Ok(())
    }
}

/// Outcome of applying an [`MtuPolicy`] to an outbound datagram payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtuOutcome {
    /// One or more payload slices to send (empty payload yields one empty vec).
    pub payloads: Vec<Vec<u8>>,
    /// `true` if bytes were discarded due to [`MtuPolicy::Truncate`].
    pub truncated: bool,
    /// `true` if payload was split into multiple chunks via [`MtuPolicy::Chunk`].
    pub fragmented: bool,
}

/// Apply `policy` to `payload`, validating the limit first.
pub fn apply_mtu_policy(payload: &[u8], policy: MtuPolicy) -> Result<MtuOutcome, UdpgwError> {
    policy.validate()?;
    let max = policy.max_payload();
    if payload.len() <= max {
        return Ok(MtuOutcome {
            payloads: vec![payload.to_vec()],
            truncated: false,
            fragmented: false,
        });
    }
    match policy {
        MtuPolicy::Reject { .. } => Err(UdpgwError::PayloadTooLarge {
            len: payload.len(),
            max,
        }),
        MtuPolicy::Truncate { .. } => Ok(MtuOutcome {
            payloads: vec![payload[..max].to_vec()],
            truncated: true,
            fragmented: false,
        }),
        MtuPolicy::Chunk { .. } => {
            let payloads = payload.chunks(max).map(|c| c.to_vec()).collect();
            Ok(MtuOutcome {
                payloads,
                truncated: false,
                fragmented: true,
            })
        }
    }
}

/// Returns `true` if `addr` targets UDP port 443 (QUIC).
///
/// Matches Hiddify's policy (`protocol/psiphon/h_udp.go`): QUIC over udpgw
/// suffers TCP-over-TCP degradation, so clients commonly reject/drop UDP/443 to
/// let browsers fall back to TCP through the SSH tunnel.
pub fn is_quic_destination(addr: SocketAddr) -> bool {
    addr.port() == 443
}

/// Keepalive scheduling and liveness判定 (judgment) tracker for a udpgw channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepaliveTracker {
    interval_ms: u64,
    stale_timeout_ms: u64,
    last_tx_ms: u64,
    last_rx_ms: u64,
    keepalives_sent: u64,
    keepalives_received: u64,
}

impl KeepaliveTracker {
    pub fn new(interval: Duration, stale_timeout: Duration, now_ms: u64) -> Self {
        Self {
            interval_ms: interval.as_millis() as u64,
            stale_timeout_ms: stale_timeout.as_millis() as u64,
            last_tx_ms: now_ms,
            last_rx_ms: now_ms,
            keepalives_sent: 0,
            keepalives_received: 0,
        }
    }

    /// Record any outbound traffic (data or keepalive).
    pub fn record_tx(&mut self, now_ms: u64, is_keepalive: bool) {
        self.last_tx_ms = now_ms;
        if is_keepalive {
            self.keepalives_sent += 1;
        }
    }

    /// Record any inbound traffic (data or keepalive).
    pub fn record_rx(&mut self, now_ms: u64, is_keepalive: bool) {
        self.last_rx_ms = now_ms;
        if is_keepalive {
            self.keepalives_received += 1;
        }
    }

    /// Returns `true` when enough time has elapsed since the last transmit to
    /// emit a keepalive frame.
    pub fn should_send_keepalive(&self, now_ms: u64) -> bool {
        self.interval_ms > 0 && now_ms.saturating_sub(self.last_tx_ms) >= self.interval_ms
    }

    /// Returns `true` if no inbound frame has been seen within `stale_timeout`.
    pub fn is_stale(&self, now_ms: u64) -> bool {
        self.stale_timeout_ms > 0
            && now_ms.saturating_sub(self.last_rx_ms) >= self.stale_timeout_ms
    }

    pub fn keepalives_sent(&self) -> u64 {
        self.keepalives_sent
    }

    pub fn keepalives_received(&self) -> u64 {
        self.keepalives_received
    }
}

/// Configuration for [`UdpgwSessionTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTableConfig {
    /// Maximum concurrent `conn_id` entries before LRU eviction (1..=65535).
    pub max_sessions: usize,
    /// Idle duration after which a session is eligible for expiration.
    pub idle_timeout: Duration,
    /// Whether to reject UDP port 443 (QUIC) flows.
    pub reject_quic: bool,
}

impl Default for SessionTableConfig {
    fn default() -> Self {
        Self {
            max_sessions: 1024,
            idle_timeout: DEFAULT_CLIENT_FLOW_IDLE_TIMEOUT,
            reject_quic: false,
        }
    }
}

/// Metadata tracked for an active udpgw `conn_id` flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpgwSession {
    pub conn_id: u16,
    pub remote_addr: SocketAddr,
    pub forward_dns: bool,
    pub created_ms: u64,
    pub last_active_ms: u64,
    pub packets_up: u64,
    pub bytes_up: u64,
    pub packets_down: u64,
    pub bytes_down: u64,
}

/// Allocation decision returned by [`UdpgwSessionTable::acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAcquire {
    pub conn_id: u16,
    /// `true` if `UDPGW_FLAG_REBIND` should be set (the `conn_id` was recycled
    /// from an evicted session or explicitly rebound to a new destination).
    pub needs_rebind: bool,
    /// `true` if an existing matching session was reused.
    pub reused: bool,
}

/// Session table managing `conn_id` allocation, destination reuse, explicit
/// rebinding, idle expiration, and LRU eviction.
#[derive(Debug)]
pub struct UdpgwSessionTable {
    config: SessionTableConfig,
    next_conn_id: u16,
    sessions: HashMap<u16, UdpgwSession>,
    by_target: HashMap<(SocketAddr, bool), u16>,
    /// Monotonic sequence counter for deterministic LRU tie-breaking when
    /// multiple sessions share the same `last_active_ms`.
    access_seq: u64,
    lru_order: HashMap<u16, u64>,
}

impl UdpgwSessionTable {
    pub fn new(config: SessionTableConfig) -> Result<Self, UdpgwError> {
        if config.max_sessions == 0 || config.max_sessions > u16::MAX as usize {
            return Err(UdpgwError::InvalidSessionConfig(
                "max_sessions must be in 1..=65535",
            ));
        }
        Ok(Self {
            config,
            next_conn_id: 1,
            sessions: HashMap::new(),
            by_target: HashMap::new(),
            access_seq: 0,
            lru_order: HashMap::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub fn get(&self, conn_id: u16) -> Option<&UdpgwSession> {
        self.sessions.get(&conn_id)
    }

    fn bump_lru(&mut self, conn_id: u16) {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.lru_order.insert(conn_id, self.access_seq);
    }

    /// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4
    /// (matching Go `Addr.Unmap()` in `h_udp.go`).
    fn normalize_addr(addr: SocketAddr) -> SocketAddr {
        match addr {
            SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    SocketAddr::new(IpAddr::V4(v4), v6.port())
                } else {
                    addr
                }
            }
            v4 => v4,
        }
    }

    /// Acquire a `conn_id` for `(remote_addr, forward_dns)` at timestamp `now_ms`.
    ///
    /// 1. Rejects UDP/443 if `reject_quic` is enabled.
    /// 2. Reuses an existing non-expired session for the same target.
    /// 3. Otherwise reaps idle sessions, allocates a fresh `conn_id` (or
    ///    evicts the LRU entry and sets `needs_rebind = true` if at capacity).
    pub fn acquire(
        &mut self,
        remote_addr: SocketAddr,
        forward_dns: bool,
        now_ms: u64,
    ) -> Result<SessionAcquire, UdpgwError> {
        let remote_addr = Self::normalize_addr(remote_addr);
        if self.config.reject_quic && is_quic_destination(remote_addr) {
            return Err(UdpgwError::QuicNotSupported(remote_addr));
        }

        let idle_ms = self.config.idle_timeout.as_millis() as u64;
        if let Some(&conn_id) = self.by_target.get(&(remote_addr, forward_dns)) {
            let expired = self
                .sessions
                .get(&conn_id)
                .map(|s| idle_ms > 0 && now_ms.saturating_sub(s.last_active_ms) >= idle_ms)
                .unwrap_or(true);
            if !expired {
                if let Some(s) = self.sessions.get_mut(&conn_id) {
                    s.last_active_ms = now_ms;
                }
                self.bump_lru(conn_id);
                return Ok(SessionAcquire {
                    conn_id,
                    needs_rebind: false,
                    reused: true,
                });
            }
            // Expired entry for the same target: recycle its conn_id with rebind.
            self.remove(conn_id);
            self.insert_session(conn_id, remote_addr, forward_dns, now_ms);
            return Ok(SessionAcquire {
                conn_id,
                needs_rebind: true,
                reused: false,
            });
        }

        // Reap expired sessions before checking capacity.
        self.expire_idle(now_ms);

        let (conn_id, needs_rebind) = if self.sessions.len() >= self.config.max_sessions {
            let victim = self
                .find_lru_conn_id()
                .expect("non-empty session table must have LRU entry");
            self.remove(victim);
            (victim, true)
        } else {
            (self.allocate_free_id(), false)
        };

        self.insert_session(conn_id, remote_addr, forward_dns, now_ms);
        Ok(SessionAcquire {
            conn_id,
            needs_rebind,
            reused: false,
        })
    }

    /// Explicitly rebind an existing `conn_id` to a new destination (the caller
    /// must set `UDPGW_FLAG_REBIND` on the next packet).
    pub fn rebind(
        &mut self,
        conn_id: u16,
        new_remote_addr: SocketAddr,
        forward_dns: bool,
        now_ms: u64,
    ) -> Result<(), UdpgwError> {
        let new_remote_addr = Self::normalize_addr(new_remote_addr);
        if self.config.reject_quic && is_quic_destination(new_remote_addr) {
            return Err(UdpgwError::QuicNotSupported(new_remote_addr));
        }
        let old = self
            .sessions
            .remove(&conn_id)
            .ok_or(UdpgwError::UnknownConnId(conn_id))?;
        self.by_target.remove(&(old.remote_addr, old.forward_dns));
        // If another conn_id currently points to the new target, detach its reverse map.
        if let Some(&other_id) = self.by_target.get(&(new_remote_addr, forward_dns)) {
            if other_id != conn_id {
                self.sessions.remove(&other_id);
                self.lru_order.remove(&other_id);
            }
        }
        self.insert_session(conn_id, new_remote_addr, forward_dns, now_ms);
        Ok(())
    }

    /// Record an upstream datagram sent on `conn_id`.
    pub fn record_upstream(
        &mut self,
        conn_id: u16,
        bytes: usize,
        now_ms: u64,
    ) -> Result<(), UdpgwError> {
        let session = self
            .sessions
            .get_mut(&conn_id)
            .ok_or(UdpgwError::UnknownConnId(conn_id))?;
        session.last_active_ms = now_ms;
        session.packets_up += 1;
        session.bytes_up += bytes as u64;
        self.bump_lru(conn_id);
        Ok(())
    }

    /// Record a downstream datagram received on `conn_id`, verifying that the
    /// remote address matches the active binding (prevents stale in-flight
    /// packets after a rebind, as noted in `psiphon/server/udp.go:177-182`).
    pub fn record_downstream(
        &mut self,
        conn_id: u16,
        remote_addr: SocketAddr,
        bytes: usize,
        now_ms: u64,
    ) -> Result<bool, UdpgwError> {
        let remote_addr = Self::normalize_addr(remote_addr);
        let session = self
            .sessions
            .get_mut(&conn_id)
            .ok_or(UdpgwError::UnknownConnId(conn_id))?;
        if session.remote_addr != remote_addr {
            return Ok(false);
        }
        session.last_active_ms = now_ms;
        session.packets_down += 1;
        session.bytes_down += bytes as u64;
        self.bump_lru(conn_id);
        Ok(true)
    }

    /// Remove and return a session by `conn_id`.
    pub fn remove(&mut self, conn_id: u16) -> Option<UdpgwSession> {
        let removed = self.sessions.remove(&conn_id)?;
        self.by_target
            .remove(&(removed.remote_addr, removed.forward_dns));
        self.lru_order.remove(&conn_id);
        Some(removed)
    }

    /// Expire all sessions idle for at least `idle_timeout`, returning their
    /// evicted `conn_id`s in sorted order.
    pub fn expire_idle(&mut self, now_ms: u64) -> Vec<u16> {
        let idle_ms = self.config.idle_timeout.as_millis() as u64;
        if idle_ms == 0 {
            return Vec::new();
        }
        let mut expired: Vec<u16> = self
            .sessions
            .values()
            .filter(|s| now_ms.saturating_sub(s.last_active_ms) >= idle_ms)
            .map(|s| s.conn_id)
            .collect();
        expired.sort_unstable();
        for &id in &expired {
            self.remove(id);
        }
        expired
    }

    fn insert_session(
        &mut self,
        conn_id: u16,
        remote_addr: SocketAddr,
        forward_dns: bool,
        now_ms: u64,
    ) {
        let session = UdpgwSession {
            conn_id,
            remote_addr,
            forward_dns,
            created_ms: now_ms,
            last_active_ms: now_ms,
            packets_up: 0,
            bytes_up: 0,
            packets_down: 0,
            bytes_down: 0,
        };
        self.sessions.insert(conn_id, session);
        self.by_target.insert((remote_addr, forward_dns), conn_id);
        self.bump_lru(conn_id);
    }

    fn allocate_free_id(&mut self) -> u16 {
        loop {
            let candidate = self.next_conn_id;
            self.next_conn_id = self.next_conn_id.wrapping_add(1);
            if self.next_conn_id == 0 {
                // Skip 0 as a convenience (0 is often used for keepalives).
                self.next_conn_id = 1;
            }
            if !self.sessions.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn find_lru_conn_id(&self) -> Option<u16> {
        self.sessions
            .values()
            .min_by_key(|s| {
                let seq = self.lru_order.get(&s.conn_id).copied().unwrap_or(0);
                (s.last_active_ms, seq, s.conn_id)
            })
            .map(|s| s.conn_id)
    }
}

/// Injectable byte-stream channel representing the SSH `direct-tcpip` channel
/// to [`DEFAULT_UDPGW_INTERCEPT_ADDR`] (`127.0.0.1:7300`).
pub trait UdpgwChannel: Send {
    /// Read available bytes from the channel (`0` indicates clean EOF).
    fn read_bytes(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Write all bytes to the channel.
    fn write_all_bytes(&mut self, buf: &[u8]) -> io::Result<()>;
    /// Close the channel.
    fn close(&mut self) -> io::Result<()>;
}

/// Client-side udpgw multiplexer combining [`UdpgwSessionTable`],
/// [`MtuPolicy`], [`KeepaliveTracker`], [`UdpgwStreamDecoder`], and an
/// injectable [`UdpgwChannel`].
pub struct UdpgwMultiplexer<C: UdpgwChannel> {
    channel: C,
    sessions: UdpgwSessionTable,
    mtu_policy: MtuPolicy,
    keepalive: KeepaliveTracker,
    decoder: UdpgwStreamDecoder,
}

impl<C: UdpgwChannel> UdpgwMultiplexer<C> {
    pub fn new(
        channel: C,
        session_cfg: SessionTableConfig,
        mtu_policy: MtuPolicy,
        keepalive_interval: Duration,
        keepalive_stale_timeout: Duration,
        now_ms: u64,
    ) -> Result<Self, UdpgwError> {
        mtu_policy.validate()?;
        let sessions = UdpgwSessionTable::new(session_cfg)?;
        Ok(Self {
            channel,
            sessions,
            mtu_policy,
            keepalive: KeepaliveTracker::new(keepalive_interval, keepalive_stale_timeout, now_ms),
            decoder: UdpgwStreamDecoder::new(),
        })
    }

    pub fn sessions(&self) -> &UdpgwSessionTable {
        &self.sessions
    }

    pub fn keepalive(&self) -> &KeepaliveTracker {
        &self.keepalive
    }

    pub fn channel_mut(&mut self) -> &mut C {
        &mut self.channel
    }

    /// Encode and send a UDP datagram to `remote_addr` through the udpgw
    /// channel, allocating/reusing a `conn_id` and applying [`MtuPolicy`].
    pub fn send_datagram(
        &mut self,
        remote_addr: SocketAddr,
        forward_dns: bool,
        payload: &[u8],
        now_ms: u64,
    ) -> Result<(u16, MtuOutcome), UdpgwError> {
        let outcome = apply_mtu_policy(payload, self.mtu_policy)?;
        let acq = self.sessions.acquire(remote_addr, forward_dns, now_ms)?;
        let mut first = true;
        for chunk in &outcome.payloads {
            let frame = UdpgwFrame::Data(UdpgwPacket {
                conn_id: acq.conn_id,
                remote_addr: UdpgwSessionTable::normalize_addr(remote_addr),
                discard_existing_conn: first && acq.needs_rebind,
                forward_dns,
                payload: chunk.clone(),
            });
            first = false;
            let wire = frame.encode()?;
            self.channel.write_all_bytes(&wire)?;
            self.sessions
                .record_upstream(acq.conn_id, chunk.len(), now_ms)?;
            self.keepalive.record_tx(now_ms, false);
        }
        Ok((acq.conn_id, outcome))
    }

    /// Emit a keepalive frame if the keepalive interval has elapsed.
    /// Returns `Ok(true)` if a keepalive was sent.
    pub fn maybe_send_keepalive(&mut self, now_ms: u64) -> Result<bool, UdpgwError> {
        if !self.keepalive.should_send_keepalive(now_ms) {
            return Ok(false);
        }
        let wire = UdpgwFrame::keepalive(0).encode()?;
        self.channel.write_all_bytes(&wire)?;
        self.keepalive.record_tx(now_ms, true);
        Ok(true)
    }

    /// Read from the underlying channel until a downstream UDP packet arrives
    /// (keepalives are absorbed and tracked; mismatched stale-rebind packets
    /// are dropped cleanly).
    pub fn recv_datagram(&mut self, now_ms: u64) -> Result<UdpgwPacket, UdpgwError> {
        let mut read_buf = [0u8; 4096];
        loop {
            while let Some(frame) = self.decoder.next_frame()? {
                match frame {
                    UdpgwFrame::Keepalive { .. } => {
                        self.keepalive.record_rx(now_ms, true);
                    }
                    UdpgwFrame::Data(pkt) => {
                        self.keepalive.record_rx(now_ms, false);
                        match self.sessions.record_downstream(
                            pkt.conn_id,
                            pkt.remote_addr,
                            pkt.payload.len(),
                            now_ms,
                        ) {
                            Ok(true) => return Ok(pkt),
                            Ok(false) | Err(UdpgwError::UnknownConnId(_)) => {
                                // Drop stale response for an evicted/rebound conn_id.
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            let n = self.channel.read_bytes(&mut read_buf)?;
            if n == 0 {
                return Err(UdpgwError::ChannelClosed);
            }
            self.decoder.push(&read_buf[..n]);
        }
    }

    /// Reap idle sessions and return their `conn_id`s.
    pub fn expire_idle(&mut self, now_ms: u64) -> Vec<u16> {
        self.sessions.expire_idle(now_ms)
    }

    /// Close the underlying udpgw channel.
    pub fn close(&mut self) -> Result<(), UdpgwError> {
        self.channel.close()?;
        Ok(())
    }
}

/// **STUB / UNVERIFIED**: Placeholder for wiring [`UdpgwChannel`] to a live
/// Psiphon SSH `direct-tcpip` channel (`127.0.0.1:7300`).
///
/// In production integration with `psiphon-rust`, an async adapter opens
/// `InstanceSession::open_direct_tcpip("127.0.0.1", 7300)` after
/// `psiphon-handshake` succeeds and bridges its `BoxStream` to udpgw framing.
/// This struct intentionally returns [`UdpgwError::UnimplementedStub`] /
/// `io::ErrorKind::Unsupported` so it can never be mistaken for a verified live
/// SSH channel.
#[derive(Debug, Clone)]
pub struct SshUdpgwChannelStub {
    pub intercept_host: String,
    pub intercept_port: u16,
}

impl Default for SshUdpgwChannelStub {
    fn default() -> Self {
        Self {
            intercept_host: DEFAULT_UDPGW_INTERCEPT_HOST.to_string(),
            intercept_port: DEFAULT_UDPGW_INTERCEPT_PORT,
        }
    }
}

impl SshUdpgwChannelStub {
    /// Attempt to open a live SSH udpgw channel (STUB / UNVERIFIED).
    pub fn connect_unverified(&self) -> Result<(), UdpgwError> {
        Err(UdpgwError::UnimplementedStub(
            "real SSH direct-tcpip udpgw channel to 127.0.0.1:7300 is not wired (unverified)",
        ))
    }
}

impl UdpgwChannel for SshUdpgwChannelStub {
    fn read_bytes(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SshUdpgwChannelStub: real SSH channel not implemented (unverified)",
        ))
    }

    fn write_all_bytes(&mut self, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SshUdpgwChannelStub: real SSH channel not implemented (unverified)",
        ))
    }

    fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// In-memory test channel implementing [`UdpgwChannel`] with independent
/// outbound capture and chunked inbound delivery queues.
#[derive(Debug, Default)]
pub struct MemoryUdpgwChannel {
    pub written: Vec<u8>,
    pub inbound_chunks: VecDeque<Vec<u8>>,
    pub closed: bool,
}

impl MemoryUdpgwChannel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue_inbound(&mut self, bytes: Vec<u8>) {
        self.inbound_chunks.push_back(bytes);
    }
}

impl UdpgwChannel for MemoryUdpgwChannel {
    fn read_bytes(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.closed {
            return Ok(0);
        }
        let Some(front) = self.inbound_chunks.front_mut() else {
            return Ok(0);
        };
        let n = buf.len().min(front.len());
        buf[..n].copy_from_slice(&front[..n]);
        front.drain(..n);
        if front.is_empty() {
            self.inbound_chunks.pop_front();
        }
        Ok(n)
    }

    fn write_all_bytes(&mut self, buf: &[u8]) -> io::Result<()> {
        if self.closed {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"));
        }
        self.written.extend_from_slice(buf);
        Ok(())
    }

    fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn ipv4_frame_wire_layout_and_roundtrip() {
        let pkt = UdpgwPacket {
            conn_id: 0x1234,
            remote_addr: "8.8.8.8:53".parse().unwrap(),
            discard_existing_conn: true,
            forward_dns: true,
            payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        let frame = UdpgwFrame::Data(pkt.clone());
        let wire = frame.encode().unwrap();

        // Expected layout:
        // [0..2]: size = 9 + 4 = 13 = 0x000D (LE -> [0x0D, 0x00])
        // [2]:    flags = REBIND(0x02) | DNS(0x04) = 0x06
        // [3..5]: conn_id = 0x1234 (LE -> [0x34, 0x12])
        // [5..9]: IPv4 = [8, 8, 8, 8]
        // [9..11]: port = 53 = 0x0035 (BE -> [0x00, 0x35])
        // [11..15]: payload
        assert_eq!(
            wire,
            vec![
                0x0D, 0x00, // size LE
                0x06, // flags
                0x34, 0x12, // conn_id LE
                8, 8, 8, 8, // IPv4
                0x00, 0x35, // port BE
                0xDE, 0xAD, 0xBE, 0xEF,
            ]
        );

        let (decoded, consumed) = UdpgwFrame::decode(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, UdpgwFrame::Data(pkt));
    }

    #[test]
    fn ipv6_frame_wire_layout_and_roundtrip() {
        let addr: SocketAddr = "[2001:4860:4860::8888]:5353".parse().unwrap();
        let pkt = UdpgwPacket {
            conn_id: 0x0042,
            remote_addr: addr,
            discard_existing_conn: false,
            forward_dns: false,
            payload: b"hello-v6".to_vec(),
        };
        let wire = UdpgwFrame::Data(pkt.clone()).encode().unwrap();
        // size = 21 + 8 = 29 (LE)
        assert_eq!(&wire[0..2], &29u16.to_le_bytes());
        assert_eq!(wire[2], UDPGW_FLAG_IPV6);
        assert_eq!(&wire[3..5], &0x0042u16.to_le_bytes());
        assert_eq!(&wire[21..23], &5353u16.to_be_bytes());

        let (decoded, consumed) = UdpgwFrame::decode(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, UdpgwFrame::Data(pkt));
    }

    #[test]
    fn keepalive_frame_roundtrip_and_detection() {
        let ka = UdpgwFrame::keepalive(7);
        assert!(ka.is_keepalive());
        assert_eq!(ka.conn_id(), 7);
        let wire = ka.encode().unwrap();
        assert_eq!(wire, vec![0x03, 0x00, UDPGW_FLAG_KEEPALIVE, 0x07, 0x00]);
        let (decoded, consumed) = UdpgwFrame::decode(&wire).unwrap();
        assert_eq!(consumed, 5);
        assert!(decoded.is_keepalive());
        assert_eq!(decoded, ka);
    }

    #[test]
    fn max_payload_boundary_succeeds_and_oversize_fails() {
        let max_pkt = UdpgwPacket {
            conn_id: 1,
            remote_addr: "[::1]:9999".parse().unwrap(),
            discard_existing_conn: false,
            forward_dns: false,
            payload: vec![0xAB; UDPGW_MAX_PAYLOAD_SIZE],
        };
        let wire = UdpgwFrame::Data(max_pkt.clone()).encode().unwrap();
        assert_eq!(wire.len(), UDPGW_MAX_MESSAGE_SIZE);
        let (decoded, consumed) = UdpgwFrame::decode(&wire).unwrap();
        assert_eq!(consumed, UDPGW_MAX_MESSAGE_SIZE);
        assert_eq!(decoded, UdpgwFrame::Data(max_pkt));

        // Oversized by 1 byte must be rejected on encode.
        let over_pkt = UdpgwPacket {
            conn_id: 1,
            remote_addr: "1.1.1.1:53".parse().unwrap(),
            discard_existing_conn: false,
            forward_dns: false,
            payload: vec![0u8; UDPGW_MAX_PAYLOAD_SIZE + 1],
        };
        assert_eq!(
            UdpgwFrame::Data(over_pkt).encode().unwrap_err(),
            UdpgwError::PayloadTooLarge {
                len: UDPGW_MAX_PAYLOAD_SIZE + 1,
                max: UDPGW_MAX_PAYLOAD_SIZE,
            }
        );

        // Oversized IPv4 payload disguised inside a valid u16 size (e.g. 9 + 32769 = 32778 <= 32789)
        // must still be rejected on decode!
        let mut craft = vec![0u8; 2 + 9 + UDPGW_MAX_PAYLOAD_SIZE + 1];
        let crafted_size = (9 + UDPGW_MAX_PAYLOAD_SIZE + 1) as u16;
        craft[0..2].copy_from_slice(&crafted_size.to_le_bytes());
        craft[2] = 0; // IPv4
        assert_eq!(
            UdpgwFrame::decode(&craft).unwrap_err(),
            UdpgwError::PayloadTooLarge {
                len: UDPGW_MAX_PAYLOAD_SIZE + 1,
                max: UDPGW_MAX_PAYLOAD_SIZE,
            }
        );
    }

    #[test]
    fn decode_rejects_malformed_sizes_and_truncations() {
        // Empty / 1-byte buffer
        assert!(matches!(
            UdpgwFrame::decode(&[0x03]),
            Err(UdpgwError::TruncatedFrame {
                needed: 2,
                available: 1
            })
        ));
        // size < 3
        assert!(matches!(
            UdpgwFrame::decode(&[0x02, 0x00, 0x00, 0x00]),
            Err(UdpgwError::InvalidMessageSize { size: 2, .. })
        ));
        // size > UDPGW_MAX_WIRE_BODY_SIZE
        let too_big = (UDPGW_MAX_WIRE_BODY_SIZE as u16 + 1).to_le_bytes();
        assert!(matches!(
            UdpgwFrame::decode(&too_big),
            Err(UdpgwError::InvalidMessageSize { .. })
        ));
        // IPv4 frame with size = 8 (< 9)
        let bad_v4 = [8u8, 0, 0, 1, 0, 1, 2, 3, 4, 0];
        assert!(matches!(
            UdpgwFrame::decode(&bad_v4),
            Err(UdpgwError::InvalidMessageSize {
                size: 8,
                min: 9,
                ..
            })
        ));
        // IPv6 frame with size = 20 (< 21)
        let mut bad_v6 = vec![0u8; 22];
        bad_v6[0..2].copy_from_slice(&20u16.to_le_bytes());
        bad_v6[2] = UDPGW_FLAG_IPV6;
        assert!(matches!(
            UdpgwFrame::decode(&bad_v6),
            Err(UdpgwError::InvalidMessageSize {
                size: 20,
                min: 21,
                ..
            })
        ));
        // Truncated body
        let trunc = [9u8, 0, 0, 1, 0, 8, 8];
        assert!(matches!(
            UdpgwFrame::decode(&trunc),
            Err(UdpgwError::TruncatedFrame {
                needed: 11,
                available: 7
            })
        ));
    }

    #[test]
    fn stream_decoder_handles_byte_by_byte_and_skips_keepalives() {
        let mut wire = Vec::new();
        UdpgwFrame::keepalive(0).encode_into(&mut wire).unwrap();
        let pkt = UdpgwPacket {
            conn_id: 9,
            remote_addr: "9.9.9.9:53".parse().unwrap(),
            discard_existing_conn: false,
            forward_dns: true,
            payload: b"dns-query".to_vec(),
        };
        UdpgwFrame::Data(pkt.clone()).encode_into(&mut wire).unwrap();
        UdpgwFrame::keepalive(9).encode_into(&mut wire).unwrap();

        let mut dec = UdpgwStreamDecoder::new();
        let mut received = Vec::new();
        for &byte in &wire {
            dec.push(&[byte]);
            if let Some(p) = dec.next_data_packet().unwrap() {
                received.push(p);
            }
        }
        assert_eq!(received, vec![pkt]);
        assert_eq!(dec.keepalives_seen(), 2);
        assert_eq!(dec.buffered_len(), 0);
    }

    #[test]
    fn read_udpgw_frame_handles_eof() {
        let ka = UdpgwFrame::keepalive(3).encode().unwrap();
        let mut cur = Cursor::new(ka);
        assert_eq!(read_udpgw_frame(&mut cur).unwrap(), UdpgwFrame::keepalive(3));
        assert_eq!(read_udpgw_frame(&mut cur).unwrap_err(), UdpgwError::ChannelClosed);
    }

    #[test]
    fn session_table_allocates_reuses_rebinds_and_expires_lru() {
        let cfg = SessionTableConfig {
            max_sessions: 2,
            idle_timeout: Duration::from_secs(60),
            reject_quic: true,
        };
        let mut table = UdpgwSessionTable::new(cfg).unwrap();

        let a1: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let a2: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let a3: SocketAddr = "9.9.9.9:53".parse().unwrap();
        let quic: SocketAddr = "1.1.1.1:443".parse().unwrap();

        // QUIC rejected by policy
        assert_eq!(
            table.acquire(quic, false, 1_000).unwrap_err(),
            UdpgwError::QuicNotSupported(quic)
        );

        // Allocate first two sessions
        let s1 = table.acquire(a1, true, 1_000).unwrap();
        assert_eq!(s1.conn_id, 1);
        assert!(!s1.reused && !s1.needs_rebind);

        let s2 = table.acquire(a2, false, 2_000).unwrap();
        assert_eq!(s2.conn_id, 2);

        // Reuse s1 (also verify IPv4-mapped IPv6 normalizes to IPv4)
        let mapped_a1: SocketAddr = "[::ffff:1.1.1.1]:53".parse().unwrap();
        let s1_again = table.acquire(mapped_a1, true, 3_000).unwrap();
        assert_eq!(s1_again.conn_id, 1);
        assert!(s1_again.reused && !s1_again.needs_rebind);

        // Table is full (max=2). s2 is LRU (last_active=2000 < s1's 3000), so s2 is evicted & rebound.
        let s3 = table.acquire(a3, false, 4_000).unwrap();
        assert_eq!(s3.conn_id, 2);
        assert!(s3.needs_rebind && !s3.reused);
        assert_eq!(table.len(), 2);

        // Explicit rebind of conn_id 1
        table.rebind(1, a2, false, 5_000).unwrap();
        assert_eq!(table.get(1).unwrap().remote_addr, a2);

        // Downstream address mismatch rejected cleanly (returns Ok(false))
        assert!(!table.record_downstream(1, a1, 10, 5_500).unwrap());
        assert!(table.record_downstream(1, a2, 10, 5_500).unwrap());

        // Idle expiration after 60_000ms
        let evicted = table.expire_idle(66_000);
        assert_eq!(evicted, vec![1, 2]);
        assert!(table.is_empty());
    }

    #[test]
    fn mtu_policies_and_path_mtu_calculation() {
        assert_eq!(MtuPolicy::max_payload_for_mtu(1500, false).unwrap(), 1472);
        assert_eq!(MtuPolicy::max_payload_for_mtu(1500, true).unwrap(), 1452);
        assert!(MtuPolicy::max_payload_for_mtu(28, false).is_err());

        let data = vec![0x5Au8; 10];
        // Reject
        assert_eq!(
            apply_mtu_policy(&data, MtuPolicy::Reject { max_payload: 6 }).unwrap_err(),
            UdpgwError::PayloadTooLarge { len: 10, max: 6 }
        );
        // Truncate
        let trunc = apply_mtu_policy(&data, MtuPolicy::Truncate { max_payload: 6 }).unwrap();
        assert!(trunc.truncated && !trunc.fragmented);
        assert_eq!(trunc.payloads, vec![vec![0x5Au8; 6]]);
        // Chunk
        let chunked = apply_mtu_policy(&data, MtuPolicy::Chunk { max_payload: 4 }).unwrap();
        assert!(!chunked.truncated && chunked.fragmented);
        assert_eq!(chunked.payloads.len(), 3);
        assert_eq!(chunked.payloads[0].len(), 4);
        assert_eq!(chunked.payloads[1].len(), 4);
        assert_eq!(chunked.payloads[2].len(), 2);
    }

    #[test]
    fn multiplexer_end_to_end_over_memory_channel_and_keepalive() {
        let ch = MemoryUdpgwChannel::new();
        let mut mux = UdpgwMultiplexer::new(
            ch,
            SessionTableConfig::default(),
            MtuPolicy::Truncate { max_payload: 8 },
            Duration::from_secs(15),
            Duration::from_secs(45),
            1_000,
        )
        .unwrap();

        let dst: SocketAddr = "8.8.4.4:53".parse().unwrap();
        let (cid, outcome) = mux
            .send_datagram(dst, true, b"0123456789", 1_000)
            .unwrap();
        assert_eq!(cid, 1);
        assert!(outcome.truncated);

        // Verify keepalive scheduling
        assert!(!mux.maybe_send_keepalive(10_000).unwrap());
        assert!(mux.maybe_send_keepalive(16_000).unwrap());
        assert_eq!(mux.keepalive().keepalives_sent(), 1);

        // Verify outbound stream contains the truncated data frame + keepalive
        let written = mux.channel_mut().written.clone();
        let mut dec = UdpgwStreamDecoder::new();
        dec.push(&written);
        let f1 = dec.next_frame().unwrap().unwrap();
        let f2 = dec.next_frame().unwrap().unwrap();
        assert_eq!(
            f1,
            UdpgwFrame::Data(UdpgwPacket {
                conn_id: 1,
                remote_addr: dst,
                discard_existing_conn: false,
                forward_dns: true,
                payload: b"01234567".to_vec(),
            })
        );
        assert!(f2.is_keepalive());

        // Enqueue inbound keepalive + mismatched stale packet + valid response split across chunks
        let mut inbound = Vec::new();
        UdpgwFrame::keepalive(0).encode_into(&mut inbound).unwrap();
        UdpgwFrame::Data(UdpgwPacket {
            conn_id: 1,
            remote_addr: "1.2.3.4:53".parse().unwrap(), // stale/wrong addr -> dropped
            discard_existing_conn: false,
            forward_dns: false,
            payload: b"stale".to_vec(),
        })
        .encode_into(&mut inbound)
        .unwrap();
        let reply = UdpgwPacket {
            conn_id: 1,
            remote_addr: dst,
            discard_existing_conn: false,
            forward_dns: false,
            payload: b"answer".to_vec(),
        };
        UdpgwFrame::Data(reply.clone())
            .encode_into(&mut inbound)
            .unwrap();
        // Split inbound into tiny 3-byte chunks
        for chunk in inbound.chunks(3) {
            mux.channel_mut().enqueue_inbound(chunk.to_vec());
        }

        let got = mux.recv_datagram(20_000).unwrap();
        assert_eq!(got, reply);
        assert_eq!(mux.keepalive().keepalives_received(), 1);
        assert!(!mux.keepalive().is_stale(60_000));
        assert!(mux.keepalive().is_stale(65_000));
    }

    #[test]
    fn ssh_channel_stub_explicitly_reports_unimplemented() {
        let mut stub = SshUdpgwChannelStub::default();
        assert_eq!(stub.intercept_host, "127.0.0.1");
        assert_eq!(stub.intercept_port, 7300);
        assert!(matches!(
            stub.connect_unverified(),
            Err(UdpgwError::UnimplementedStub(_))
        ));
        let mut buf = [0u8; 16];
        assert_eq!(
            stub.read_bytes(&mut buf).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            stub.write_all_bytes(b"x").unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn flags_unknown_bits_and_invalid_session_config() {
        let f = UdpgwFlags::new(UDPGW_FLAG_DNS | UDPGW_FLAG_IPV6 | 0x80);
        assert!(f.is_dns() && f.is_ipv6() && !f.is_keepalive() && !f.is_rebind());
        assert_eq!(f.unknown_bits(), 0x80);

        let bad_cfg = SessionTableConfig {
            max_sessions: 0,
            ..Default::default()
        };
        assert!(matches!(
            UdpgwSessionTable::new(bad_cfg),
            Err(UdpgwError::InvalidSessionConfig(_))
        ));
        assert!(MtuPolicy::Reject { max_payload: 0 }.validate().is_err());
        assert!(MtuPolicy::Reject {
            max_payload: UDPGW_MAX_PAYLOAD_SIZE + 1
        }
        .validate()
        .is_err());
    }
}

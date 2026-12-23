/*
 * Copyright (c) 2026 Psiphon-Rust contributors
 *
 * Protocol constants, wire formats, cryptographic derivations, and state-machine
 * semantics in this file are derived from Psiphon Inc.'s `psiphon-tunnel-core`
 * (`psiphon/common/inproxy/`, GPL-3.0-or-later) via clean-room specification analysis.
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

//! Psiphon in-proxy protocol skeleton.
//!
//! ## Implementation Status
//! - **Real implementation**:
//!   - Wire constants, `Id` / `ObfuscationSecret` codecs, HKDF-SHA256 secret
//!     derivation, AES-256-GCM session packet obfuscation (`obfuscation.go`).
//!   - CBOR integer-keyed codecs + record preamble framing (`[version=1][type][uvarint len]`)
//!     for `ProxyAnnounceRequest/Response`, `ClientOfferRequest/Response`,
//!     `ProxyAnswerRequest/Response`, `ClientRelayedPacketRequest/Response`,
//!     `SessionPacket`, and `SessionRoundTrip` (`records.go`, `api.go`, `session.go`).
//!   - WebRTC signaling encapsulation & SDP validation/filtering: RFC 8839
//!     candidate parsing, `raddr`/`rport` scrubbing (`0.0.0.0`/`::` port `9`),
//!     bogon/private/IPv6 filtering, and compartment validation (`webrtc.go`, `api.go`).
//!   - Proxy and client role session state machines (`ProxySession`, `ClientSession`)
//!     with strict transition checks and `MustUpgrade > Limited > NoMatch` precedence.
//!   - NAT traversal compatibility/preference matrix (`nat.go`), deterministic
//!     `PairingMatcher` (`matcher.go`), `InproxyTimeouts`, and per-kind exponential
//!     `AnnounceBackoff` (`proxy.go`).
//! - **Stubs (explicitly injected / not real network transport)**:
//!   - [`WebRtcDataChannel`] trait: real ICE/STUN/DTLS/SCTP WebRTC data channels
//!     and media streams are **STUBBED**; unit tests use [`FakeWebRtcChannel`].
//!   - Broker Noise IK/NK session transport (`session.go`) and STUN/UPnP NAT
//!     discovery (`discovery.go`, `portmapper.go`) are **STUBBED / NOT IMPLEMENTED**.
//! - **Unverified**:
//!   - Never tested against a real Psiphon broker, real pion/webrtc peer, or real network.

use crate::cbor::{
    self, decode_uvarint, decode_varint, encode_uvarint, encode_varint, CborError, CborValue,
    IntMapEncoder,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2_10::Sha256;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Upstream protocol constants (psiphon/common/inproxy/{api,records,proxy,
// brokerClient,webrtc,obfuscation,session}.go)
// ---------------------------------------------------------------------------

/// Protocol version 1: initial in-proxy protocol (WebRTC DataChannel).
pub const PROTOCOL_VERSION_1: i32 = 1;
/// Protocol version 2: adds WebRTC media streams support.
pub const PROTOCOL_VERSION_2: i32 = 2;
/// Latest supported in-proxy protocol version.
pub const LATEST_PROTOCOL_VERSION: i32 = PROTOCOL_VERSION_2;
pub const MIN_PROXY_PROTOCOL_VERSION: i32 = PROTOCOL_VERSION_1;
pub const MIN_CLIENT_PROTOCOL_VERSION: i32 = PROTOCOL_VERSION_1;

/// Maximum compartment IDs in a client request (`api.go:MaxCompartmentIDs`).
pub const MAX_COMPARTMENT_IDS: usize = 10;
/// Maximum personal compartment IDs in a proxy announcement (`api.go:771`).
pub const MAX_PROXY_PERSONAL_COMPARTMENT_IDS: usize = 1;

/// Sanity bounds from `api.go:536-541`.
pub const MAX_ICE_CANDIDATE_TYPES: usize = 10;
pub const MAX_PORT_MAPPING_TYPES: usize = 10;
pub const MAX_PADDED_MESSAGES: i32 = 100;
pub const MAX_PADDING_SIZE: i32 = 16_384;
pub const MAX_DECOY_MESSAGES: i32 = 100;
pub const MAX_DECOY_SIZE: i32 = 16_384;

/// Record framing constants (`records.go:29-50`).
pub const RECORD_VERSION: u8 = 1;
pub const MAX_RECORD_DATA_LEN: usize = 0xffff;

/// Session packet obfuscation constants (`obfuscation.go:34-38, 118-126`).
pub const OBFUSCATION_SESSION_PACKET_NONCE_SIZE: usize = 12;
pub const OBFUSCATION_ANTI_REPLAY_PERIOD_SECS: i64 = 600; // 10 minutes
/// Note: upstream spells "intiator" (sic) in `obfuscation.go:121`.
pub const CONTEXT_INITIATOR_TO_RESPONDER: &str = "in-proxy-session-packet-intiator-to-responder";
pub const CONTEXT_RESPONDER_TO_INITIATOR: &str = "in-proxy-session-packet-responder-to-initiator";
pub const CONTEXT_DTLS_FINGERPRINT_OFFER: &str = "in-proxy-DTLS-fingerprint-offer";
pub const CONTEXT_DTLS_FINGERPRINT_ANSWER: &str = "in-proxy-DTLS-fingerprint-answer";

/// Session protocol metadata (`session.go:56-58`).
pub const SESSION_PROTOCOL_NAME: &str = "psiphon-inproxy-session";
pub const SESSION_PROTOCOL_VERSION_1: u32 = 1;

/// Record type tags matching `records.go:31-48`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RecordType {
    SessionPacket = 1,
    SessionRoundTrip = 2,
    ApiProxyAnnounceRequest = 3,
    ApiProxyAnnounceResponse = 4,
    ApiProxyAnswerRequest = 5,
    ApiProxyAnswerResponse = 6,
    ApiClientOfferRequest = 7,
    ApiClientOfferResponse = 8,
    ApiClientRelayedPacketRequest = 9,
    ApiClientRelayedPacketResponse = 10,
    ApiBrokerServerReport = 11,
    ApiServerProxyQualityRequest = 12,
    ApiServerProxyQualityResponse = 13,
    ApiClientDslRequest = 14,
    ApiClientDslResponse = 15,
}

impl RecordType {
    pub fn from_u8(v: u8) -> Result<Self, InproxyError> {
        match v {
            1 => Ok(Self::SessionPacket),
            2 => Ok(Self::SessionRoundTrip),
            3 => Ok(Self::ApiProxyAnnounceRequest),
            4 => Ok(Self::ApiProxyAnnounceResponse),
            5 => Ok(Self::ApiProxyAnswerRequest),
            6 => Ok(Self::ApiProxyAnswerResponse),
            7 => Ok(Self::ApiClientOfferRequest),
            8 => Ok(Self::ApiClientOfferResponse),
            9 => Ok(Self::ApiClientRelayedPacketRequest),
            10 => Ok(Self::ApiClientRelayedPacketResponse),
            11 => Ok(Self::ApiBrokerServerReport),
            12 => Ok(Self::ApiServerProxyQualityRequest),
            13 => Ok(Self::ApiServerProxyQualityResponse),
            14 => Ok(Self::ApiClientDslRequest),
            15 => Ok(Self::ApiClientDslResponse),
            other => Err(InproxyError::InvalidRecordType(other)),
        }
    }
}

/// Errors produced by in-proxy codecs, signaling validation, obfuscation, and state machines.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum InproxyError {
    #[error("CBOR codec error: {0}")]
    Cbor(#[from] CborError),
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(String),
    #[error("invalid 32-byte identifier length: got {0}")]
    InvalidIdLength(usize),
    #[error("invalid record preamble length")]
    InvalidRecordPreambleLength,
    #[error("invalid record version: expected {RECORD_VERSION}, got {0}")]
    InvalidRecordVersion(u8),
    #[error("invalid record type: {0}")]
    InvalidRecordType(u8),
    #[error("unexpected record type: expected {expected:?}, got {actual:?}")]
    UnexpectedRecordType {
        expected: RecordType,
        actual: RecordType,
    },
    #[error("record payload exceeds max length {MAX_RECORD_DATA_LEN}: {0}")]
    RecordTooLarge(usize),
    #[error("record data length mismatch: header={declared}, actual={actual}")]
    RecordLengthMismatch { declared: usize, actual: usize },
    #[error("invalid protocol version: {0}")]
    InvalidProtocolVersion(i32),
    #[error("invalid network protocol value: {0}")]
    InvalidNetworkProtocol(i32),
    #[error("invalid NAT type value: {0}")]
    InvalidNatType(i32),
    #[error("invalid port mapping type value: {0}")]
    InvalidPortMappingType(i32),
    #[error("invalid ICE candidate type value: {0}")]
    InvalidIceCandidateType(i32),
    #[error("invalid SDP type value: {0}")]
    InvalidSdpType(i32),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("SDP error: {0}")]
    InvalidSdp(String),
    #[error("obfuscation error: {0}")]
    Obfuscation(String),
    #[error("replay detected or timestamp out of window: {0}")]
    ReplayAnomaly(String),
    #[error("invalid state transition from {from:?} on {event}")]
    InvalidStateTransition { from: String, event: &'static str },
    #[error("broker signaled must-upgrade")]
    MustUpgrade,
    #[error("broker signaled rate-limited / rejected")]
    Limited,
    #[error("broker returned no match")]
    NoMatch,
    #[error("stub WebRTC channel error: {0}")]
    Channel(String),
}

// ---------------------------------------------------------------------------
// 32-byte IDs & ObfuscationSecret
// ---------------------------------------------------------------------------

/// 32-byte identifier for connections, compartments, proxies, and round trips (`api.go:ID`).
#[derive(Clone, Copy, Default)]
pub struct Id(pub [u8; 32]);

impl Id {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_base64(s: &str) -> Result<Self, InproxyError> {
        let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(s)
            .map_err(|e| InproxyError::InvalidBase64(e.to_string()))?;
        Self::from_slice(&bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, InproxyError> {
        if slice.len() != 32 {
            return Err(InproxyError::InvalidIdLength(slice.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(self.0)
    }

    pub fn is_zero(&self) -> bool {
        self.ct_eq(&Self::ZERO).into()
    }

    pub fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for Id {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for Id {}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({})", self.to_base64())
    }
}

/// Returns whether two slices share at least one `Id` using constant-time element comparison.
pub fn have_common_ids(a: &[Id], b: &[Id]) -> bool {
    for x in a {
        for y in b {
            if bool::from(x.ct_eq(y)) {
                return true;
            }
        }
    }
    false
}

/// 32-byte shared obfuscation secret (`obfuscation.go:ObfuscationSecret`).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct ObfuscationSecret(pub [u8; 32]);

impl ObfuscationSecret {
    pub fn from_base64(s: &str) -> Result<Self, InproxyError> {
        let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(s)
            .map_err(|e| InproxyError::InvalidBase64(e.to_string()))?;
        if bytes.len() != 32 {
            return Err(InproxyError::InvalidIdLength(bytes.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(self.0)
    }

    pub fn is_zero(&self) -> bool {
        bool::from(self.0.ct_eq(&[0u8; 32]))
    }
}

impl fmt::Debug for ObfuscationSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObfuscationSecret(<redacted>)")
    }
}

/// HKDF-SHA256 (RFC 5869 extract with zero salt + expand 32 bytes) matching
/// `golang.org/x/crypto/hkdf.New(sha256.New, secret, nil, []byte(context))`
/// (`obfuscation.go:93-106`).
pub fn derive_obfuscation_secret(root: &ObfuscationSecret, context: &str) -> ObfuscationSecret {
    // HKDF-Extract with nil salt uses HashLen (32) zero bytes as HMAC key.
    let mut extract =
        <Hmac<Sha256> as Mac>::new_from_slice(&[0u8; 32]).expect("HMAC accepts 32-byte key");
    extract.update(&root.0);
    let prk = extract.finalize().into_bytes();

    // HKDF-Expand single block T(1) = HMAC(PRK, info || 0x01).
    let mut expand =
        <Hmac<Sha256> as Mac>::new_from_slice(&prk).expect("HMAC accepts 32-byte PRK");
    expand.update(context.as_bytes());
    expand.update(&[0x01]);
    let okm = expand.finalize().into_bytes();

    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    ObfuscationSecret(out)
}

/// Derive `(send_secret, recv_secret)` for session packet obfuscation (`obfuscation.go:114-156`).
pub fn derive_session_packet_secrets(
    root: &ObfuscationSecret,
    is_initiator: bool,
) -> (ObfuscationSecret, ObfuscationSecret) {
    let i2r = derive_obfuscation_secret(root, CONTEXT_INITIATOR_TO_RESPONDER);
    let r2i = derive_obfuscation_secret(root, CONTEXT_RESPONDER_TO_INITIATOR);
    if is_initiator {
        (i2r, r2i)
    } else {
        (r2i, i2r)
    }
}

/// Replay tracker for responder-side session packet obfuscation.
/// Note: upstream uses rotating Bloom filters (`obfuscation.go:341-405`);
/// this clean-room skeleton uses an exact nonce set with time-window checks.
#[derive(Debug, Default)]
pub struct ReplayTracker {
    seen_nonces: HashSet<[u8; OBFUSCATION_SESSION_PACKET_NONCE_SIZE]>,
}

impl ReplayTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains(&self, nonce: &[u8; OBFUSCATION_SESSION_PACKET_NONCE_SIZE]) -> bool {
        self.seen_nonces.contains(nonce)
    }

    pub fn insert(&mut self, nonce: [u8; OBFUSCATION_SESSION_PACKET_NONCE_SIZE]) {
        self.seen_nonces.insert(nonce);
    }
}

/// Obfuscate a session packet with AES-256-GCM matching `obfuscation.go:169-214`.
///
/// Format: `[12-byte nonce] || AES-256-GCM(key, nonce, [varint timestamp if initiator][uvarint pad_len][zero padding][packet])`.
/// Caller supplies `nonce`, `timestamp_unix_secs` (used when `is_initiator`), and `padding_len`
/// so tests remain deterministic.
pub fn obfuscate_session_packet(
    secret: &ObfuscationSecret,
    is_initiator: bool,
    nonce_bytes: [u8; OBFUSCATION_SESSION_PACKET_NONCE_SIZE],
    timestamp_unix_secs: i64,
    padding_len: usize,
    packet: &[u8],
) -> Result<Vec<u8>, InproxyError> {
    let mut plaintext = Vec::with_capacity(16 + padding_len + packet.len());
    if is_initiator {
        encode_varint(timestamp_unix_secs, &mut plaintext);
    }
    encode_uvarint(padding_len as u64, &mut plaintext);
    plaintext.resize(plaintext.len() + padding_len, 0u8);
    plaintext.extend_from_slice(packet);

    let cipher = Aes256Gcm::new_from_slice(&secret.0)
        .map_err(|e| InproxyError::Obfuscation(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| InproxyError::Obfuscation(e.to_string()))?;

    let mut out = Vec::with_capacity(OBFUSCATION_SESSION_PACKET_NONCE_SIZE + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Deobfuscate a session packet matching `obfuscation.go:240-339`.
///
/// When `is_initiator == false` (responder side), `replay_tracker` must be `Some`
/// and `now_unix_secs` validates the embedded timestamp within
/// `+/- OBFUSCATION_ANTI_REPLAY_PERIOD_SECS / 2` (5 minutes).
pub fn deobfuscate_session_packet(
    secret: &ObfuscationSecret,
    is_initiator: bool,
    mut replay_tracker: Option<&mut ReplayTracker>,
    now_unix_secs: i64,
    obfuscated_packet: &[u8],
) -> Result<Vec<u8>, InproxyError> {
    if is_initiator == replay_tracker.is_some() {
        return Err(InproxyError::Obfuscation(
            "responder requires replay tracker; initiator must omit it".into(),
        ));
    }
    if obfuscated_packet.len() < OBFUSCATION_SESSION_PACKET_NONCE_SIZE {
        return Err(InproxyError::ReplayAnomaly("packet shorter than nonce".into()));
    }

    let mut nonce_arr = [0u8; OBFUSCATION_SESSION_PACKET_NONCE_SIZE];
    nonce_arr.copy_from_slice(&obfuscated_packet[..OBFUSCATION_SESSION_PACKET_NONCE_SIZE]);

    if let Some(tracker) = replay_tracker.as_deref() {
        if tracker.contains(&nonce_arr) {
            return Err(InproxyError::ReplayAnomaly("replayed nonce".into()));
        }
    }

    let cipher = Aes256Gcm::new_from_slice(&secret.0)
        .map_err(|e| InproxyError::Obfuscation(e.to_string()))?;
    let nonce = Nonce::from_slice(&nonce_arr);
    let plaintext = cipher
        .decrypt(nonce, &obfuscated_packet[OBFUSCATION_SESSION_PACKET_NONCE_SIZE..])
        .map_err(|_| InproxyError::Obfuscation("AES-GCM authentication failed".into()))?;

    let mut offset = 0usize;
    let mut timestamp = 0i64;
    if replay_tracker.is_some() {
        let (ts, n) = decode_varint(&plaintext[offset..])
            .map_err(|_| InproxyError::ReplayAnomaly("invalid timestamp varint".into()))?;
        if ts == 0 {
            return Err(InproxyError::ReplayAnomaly("zero timestamp".into()));
        }
        timestamp = ts;
        offset += n;
    }

    let (pad_len_u64, n) = decode_uvarint(&plaintext[offset..])
        .map_err(|_| InproxyError::ReplayAnomaly("invalid padding length varint".into()))?;
    offset += n;
    let pad_len = usize::try_from(pad_len_u64)
        .map_err(|_| InproxyError::ReplayAnomaly("padding length overflow".into()))?;
    if pad_len > plaintext.len().saturating_sub(offset) {
        return Err(InproxyError::ReplayAnomaly("padding exceeds payload".into()));
    }
    offset += pad_len;

    if let Some(tracker) = replay_tracker.as_deref_mut() {
        let half_window = OBFUSCATION_ANTI_REPLAY_PERIOD_SECS / 2;
        let earliest = timestamp.saturating_sub(half_window);
        let latest = timestamp.saturating_add(half_window);
        if latest < now_unix_secs {
            return Err(InproxyError::ReplayAnomaly("timestamp behind window".into()));
        }
        if earliest > now_unix_secs {
            return Err(InproxyError::ReplayAnomaly("timestamp ahead of window".into()));
        }
        tracker.insert(nonce_arr);
    }

    Ok(plaintext[offset..].to_vec())
}

// ---------------------------------------------------------------------------
// Network, NAT, PortMapping, ICE candidate types (api.go, nat.go)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum NetworkType {
    #[default]
    Unknown = 0,
    WiFi = 1,
    Mobile = 2,
    Wired = 3,
    Vpn = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum NetworkProtocol {
    #[default]
    Tcp = 0,
    Udp = 1,
}

impl NetworkProtocol {
    pub fn from_i32(v: i32) -> Result<Self, InproxyError> {
        match v {
            0 => Ok(Self::Tcp),
            1 => Ok(Self::Udp),
            other => Err(InproxyError::InvalidNetworkProtocol(other)),
        }
    }

    pub fn is_stream(self) -> bool {
        matches!(self, Self::Tcp)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum NatMapping {
    #[default]
    Unknown = 0,
    EndpointIndependent = 1,
    AddressDependent = 2,
    AddressPortDependent = 3,
}

impl NatMapping {
    pub fn from_i32(v: i32) -> Result<Self, InproxyError> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::EndpointIndependent),
            2 => Ok(Self::AddressDependent),
            3 => Ok(Self::AddressPortDependent),
            other => Err(InproxyError::InvalidNatType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum NatFiltering {
    #[default]
    Unknown = 0,
    EndpointIndependent = 1,
    AddressDependent = 2,
    AddressPortDependent = 3,
}

impl NatFiltering {
    pub fn from_i32(v: i32) -> Result<Self, InproxyError> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::EndpointIndependent),
            2 => Ok(Self::AddressDependent),
            3 => Ok(Self::AddressPortDependent),
            other => Err(InproxyError::InvalidNatType(other)),
        }
    }
}

/// Bit-packed NAT type: `(mapping << 2) | filtering` (`nat.go:79-85`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NatType(pub i32);

impl NatType {
    pub const UNKNOWN: Self = Self::new(NatMapping::Unknown, NatFiltering::Unknown);
    pub const PORT_MAPPING: Self = Self::new(
        NatMapping::EndpointIndependent,
        NatFiltering::EndpointIndependent,
    );
    pub const MOBILE_NETWORK: Self = Self::new(
        NatMapping::AddressPortDependent,
        NatFiltering::AddressPortDependent,
    );
    pub const FULL_CONE: Self = Self::PORT_MAPPING;
    pub const RESTRICTED_CONE: Self = Self::new(
        NatMapping::EndpointIndependent,
        NatFiltering::AddressDependent,
    );
    pub const PORT_RESTRICTED_CONE: Self = Self::new(
        NatMapping::EndpointIndependent,
        NatFiltering::AddressPortDependent,
    );
    pub const SYMMETRIC: Self = Self::MOBILE_NETWORK;

    pub const fn new(mapping: NatMapping, filtering: NatFiltering) -> Self {
        Self(((mapping as i32) << 2) | (filtering as i32))
    }

    pub fn from_raw(raw: i32) -> Result<Self, InproxyError> {
        if !(0..=15).contains(&raw) {
            return Err(InproxyError::InvalidNatType(raw));
        }
        let _ = NatMapping::from_i32(raw >> 2)?;
        let _ = NatFiltering::from_i32(raw & 0x3)?;
        Ok(Self(raw))
    }

    pub fn mapping(self) -> Result<NatMapping, InproxyError> {
        NatMapping::from_i32(self.0 >> 2)
    }

    pub fn filtering(self) -> Result<NatFiltering, InproxyError> {
        NatFiltering::from_i32(self.0 & 0x3)
    }

    pub fn is_valid(self) -> bool {
        Self::from_raw(self.0).is_ok()
    }

    pub fn traversal(self) -> NatTraversal {
        match (self.mapping(), self.filtering()) {
            (Ok(NatMapping::EndpointIndependent), Ok(f))
                if f != NatFiltering::AddressPortDependent =>
            {
                NatTraversal::Unlimited
            }
            (Ok(NatMapping::EndpointIndependent), Ok(NatFiltering::AddressPortDependent)) => {
                NatTraversal::PartiallyLimited
            }
            _ => NatTraversal::StrictlyLimited,
        }
    }

    pub fn compatible(self, other: Self) -> bool {
        self.traversal().compatible(other.traversal())
    }

    pub fn is_preferred_match(self, other: Self) -> bool {
        self.traversal().is_preferred_match(other.traversal())
    }
}

/// NAT traversal potential (`nat.go:166-226`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatTraversal {
    Unlimited = 0,
    PartiallyLimited = 1,
    StrictlyLimited = 2,
}

impl NatTraversal {
    pub fn compatible(self, other: Self) -> bool {
        match self {
            Self::Unlimited => true,
            Self::PartiallyLimited => other != Self::StrictlyLimited,
            Self::StrictlyLimited => other == Self::Unlimited,
        }
    }

    pub fn is_preferred_match(self, other: Self) -> bool {
        match self {
            Self::Unlimited => other == Self::StrictlyLimited,
            Self::PartiallyLimited => {
                other == Self::Unlimited || other == Self::PartiallyLimited
            }
            Self::StrictlyLimited => other == Self::Unlimited,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum PortMappingType {
    None = 0,
    UPnP = 1,
    Pmp = 2,
    Pcp = 3,
}

impl PortMappingType {
    pub fn from_i32(v: i32) -> Result<Self, InproxyError> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::UPnP),
            2 => Ok(Self::Pmp),
            3 => Ok(Self::Pcp),
            other => Err(InproxyError::InvalidPortMappingType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum IceCandidateType {
    Unknown = 0,
    Host = 1,
    PortMapping = 2,
    ServerReflexive = 3,
    PeerReflexive = 4,
}

impl IceCandidateType {
    pub fn from_i32(v: i32) -> Result<Self, InproxyError> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Host),
            2 => Ok(Self::PortMapping),
            3 => Ok(Self::ServerReflexive),
            4 => Ok(Self::PeerReflexive),
            other => Err(InproxyError::InvalidIceCandidateType(other)),
        }
    }
}

/// Negotiate in-proxy protocol version (`api.go:75-100`).
///
/// Selects the highest mutually supported version, i.e. the minimum of
/// `proxy_version`, `client_version`, and [`LATEST_PROTOCOL_VERSION`], rejecting
/// versions below the minimum or media-stream requests below v2.
pub fn negotiate_protocol_version(
    proxy_version: i32,
    client_version: i32,
    use_media_streams: bool,
) -> Option<i32> {
    if proxy_version < MIN_PROXY_PROTOCOL_VERSION || client_version < MIN_CLIENT_PROTOCOL_VERSION {
        return None;
    }
    let selected = proxy_version
        .min(client_version)
        .min(LATEST_PROTOCOL_VERSION);
    if use_media_streams && selected < PROTOCOL_VERSION_2 {
        return None;
    }
    Some(selected)
}

// ---------------------------------------------------------------------------
// Wire API Structures + CBOR & Record Preamble Framing
// ---------------------------------------------------------------------------

/// WebRTC SDP type discriminant matching `pion/webrtc.SDPType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum SdpType {
    #[default]
    Unknown = 0,
    Offer = 1,
    Pranswer = 2,
    Answer = 3,
    Rollback = 4,
}

impl SdpType {
    pub fn from_i32(v: i32) -> Result<Self, InproxyError> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Offer),
            2 => Ok(Self::Pranswer),
            3 => Ok(Self::Answer),
            4 => Ok(Self::Rollback),
            other => Err(InproxyError::InvalidSdpType(other)),
        }
    }
}

/// `WebRTCSessionDescription` (`api.go:271-274`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WebRtcSessionDescription {
    pub sdp_type: SdpType,
    pub sdp: String,
}

impl WebRtcSessionDescription {
    pub fn is_empty(&self) -> bool {
        self.sdp_type == SdpType::Unknown && self.sdp.is_empty()
    }

    fn to_cbor(&self) -> CborValue {
        let mut m = IntMapEncoder::new();
        m.insert_i32_if_nonzero(1, self.sdp_type as i32);
        m.insert_text_if_nonempty(2, &self.sdp);
        m.finish()
    }

    fn from_cbor(v: CborValue) -> Result<Self, InproxyError> {
        let mut m = v.into_int_map()?;
        let sdp_type = match m.remove(&1) {
            Some(v) => SdpType::from_i32(v.as_i32()?)?,
            None => SdpType::Unknown,
        };
        let sdp = match m.remove(&2) {
            Some(v) => v.as_text()?.to_owned(),
            None => String::new(),
        };
        Ok(Self { sdp_type, sdp })
    }
}

/// `TrafficShapingParameters` (`api.go:349-359`, validation `api.go:899-930`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrafficShapingParameters {
    pub min_padded_messages: i32,
    pub max_padded_messages: i32,
    pub min_padding_size: i32,
    pub max_padding_size: i32,
    pub min_decoy_messages: i32,
    pub max_decoy_messages: i32,
    pub min_decoy_size: i32,
    pub max_decoy_size: i32,
    pub decoy_message_probability: f64,
}

impl TrafficShapingParameters {
    pub fn validate(&self) -> Result<(), InproxyError> {
        if self.min_padded_messages < 0
            || self.min_padded_messages > self.max_padded_messages
            || self.max_padded_messages > MAX_PADDED_MESSAGES
        {
            return Err(InproxyError::Validation("invalid padded messages".into()));
        }
        if self.min_padding_size < 0
            || self.min_padding_size > self.max_padding_size
            || self.max_padding_size > MAX_PADDING_SIZE
        {
            return Err(InproxyError::Validation("invalid padding size".into()));
        }
        if self.min_decoy_messages < 0
            || self.min_decoy_messages > self.max_decoy_messages
            || self.max_decoy_messages > MAX_DECOY_MESSAGES
        {
            return Err(InproxyError::Validation("invalid decoy messages".into()));
        }
        if self.min_decoy_size < 0
            || self.min_decoy_size > self.max_decoy_size
            || self.max_decoy_size > MAX_DECOY_SIZE
        {
            return Err(InproxyError::Validation("invalid decoy size".into()));
        }
        if self.decoy_message_probability.is_nan()
            || !(0.0..=1.0).contains(&self.decoy_message_probability)
        {
            return Err(InproxyError::Validation(
                "invalid decoy message probability".into(),
            ));
        }
        Ok(())
    }

    fn to_cbor(&self) -> CborValue {
        let mut m = IntMapEncoder::new();
        m.insert_i32_if_nonzero(1, self.min_padded_messages);
        m.insert_i32_if_nonzero(2, self.max_padded_messages);
        m.insert_i32_if_nonzero(3, self.min_padding_size);
        m.insert_i32_if_nonzero(4, self.max_padding_size);
        m.insert_i32_if_nonzero(5, self.min_decoy_messages);
        m.insert_i32_if_nonzero(6, self.max_decoy_messages);
        m.insert_i32_if_nonzero(7, self.min_decoy_size);
        m.insert_i32_if_nonzero(8, self.max_decoy_size);
        if self.decoy_message_probability != 0.0 {
            m.insert(9, CborValue::Float(self.decoy_message_probability));
        }
        m.finish()
    }

    fn from_cbor(v: CborValue) -> Result<Self, InproxyError> {
        let mut m = v.into_int_map()?;
        Ok(Self {
            min_padded_messages: opt_i32(&mut m, 1)?,
            max_padded_messages: opt_i32(&mut m, 2)?,
            min_padding_size: opt_i32(&mut m, 3)?,
            max_padding_size: opt_i32(&mut m, 4)?,
            min_decoy_messages: opt_i32(&mut m, 5)?,
            max_decoy_messages: opt_i32(&mut m, 6)?,
            min_decoy_size: opt_i32(&mut m, 7)?,
            max_decoy_size: opt_i32(&mut m, 8)?,
            decoy_message_probability: match m.remove(&9) {
                Some(v) => v.as_f64()?,
                None => 0.0,
            },
        })
    }
}

/// `ProxyMetrics` (`api.go:220-233`). Note key `5` is intentionally absent upstream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyMetrics {
    pub base_api_parameters: Vec<u8>,
    pub protocol_version: i32,
    pub nat_type: NatType,
    pub port_mapping_types: Vec<PortMappingType>,
    pub max_common_clients: i32,
    pub connecting_clients: i32,
    pub connected_clients: i32,
    pub limit_upstream_bytes_per_second: i64,
    pub limit_downstream_bytes_per_second: i64,
    pub peak_upstream_bytes_per_second: i64,
    pub peak_downstream_bytes_per_second: i64,
    pub max_personal_clients: i32,
}

impl ProxyMetrics {
    pub fn validate(&self) -> Result<(), InproxyError> {
        if self.protocol_version < PROTOCOL_VERSION_1
            || self.protocol_version > LATEST_PROTOCOL_VERSION
        {
            return Err(InproxyError::InvalidProtocolVersion(self.protocol_version));
        }
        if !self.nat_type.is_valid() {
            return Err(InproxyError::InvalidNatType(self.nat_type.0));
        }
        if self.port_mapping_types.len() > MAX_PORT_MAPPING_TYPES {
            return Err(InproxyError::Validation(
                "too many port mapping types".into(),
            ));
        }
        Ok(())
    }

    fn to_cbor(&self) -> CborValue {
        let mut m = IntMapEncoder::new();
        m.insert_bytes_if_nonempty(1, &self.base_api_parameters);
        m.insert_i32_if_nonzero(2, self.protocol_version);
        m.insert_i32_if_nonzero(3, self.nat_type.0);
        if !self.port_mapping_types.is_empty() {
            m.insert(
                4,
                CborValue::Array(
                    self.port_mapping_types
                        .iter()
                        .map(|t| CborValue::from_i64(*t as i64))
                        .collect(),
                ),
            );
        }
        m.insert_i32_if_nonzero(6, self.max_common_clients);
        m.insert_i32_if_nonzero(7, self.connecting_clients);
        m.insert_i32_if_nonzero(8, self.connected_clients);
        m.insert_i64_if_nonzero(9, self.limit_upstream_bytes_per_second);
        m.insert_i64_if_nonzero(10, self.limit_downstream_bytes_per_second);
        m.insert_i64_if_nonzero(11, self.peak_upstream_bytes_per_second);
        m.insert_i64_if_nonzero(12, self.peak_downstream_bytes_per_second);
        m.insert_i32_if_nonzero(13, self.max_personal_clients);
        m.finish()
    }

    fn from_cbor(v: CborValue) -> Result<Self, InproxyError> {
        let mut m = v.into_int_map()?;
        Ok(Self {
            base_api_parameters: opt_bytes(&mut m, 1)?,
            protocol_version: opt_i32(&mut m, 2)?,
            nat_type: NatType::from_raw(opt_i32(&mut m, 3)?)?,
            port_mapping_types: opt_port_mapping_types(&mut m, 4)?,
            max_common_clients: opt_i32(&mut m, 6)?,
            connecting_clients: opt_i32(&mut m, 7)?,
            connected_clients: opt_i32(&mut m, 8)?,
            limit_upstream_bytes_per_second: opt_i64(&mut m, 9)?,
            limit_downstream_bytes_per_second: opt_i64(&mut m, 10)?,
            peak_upstream_bytes_per_second: opt_i64(&mut m, 11)?,
            peak_downstream_bytes_per_second: opt_i64(&mut m, 12)?,
            max_personal_clients: opt_i32(&mut m, 13)?,
        })
    }
}

/// `ClientMetrics` (`api.go:238-243`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientMetrics {
    pub base_api_parameters: Vec<u8>,
    pub protocol_version: i32,
    pub nat_type: NatType,
    pub port_mapping_types: Vec<PortMappingType>,
}

impl ClientMetrics {
    pub fn validate(&self) -> Result<(), InproxyError> {
        if self.protocol_version < PROTOCOL_VERSION_1
            || self.protocol_version > LATEST_PROTOCOL_VERSION
        {
            return Err(InproxyError::InvalidProtocolVersion(self.protocol_version));
        }
        if !self.nat_type.is_valid() {
            return Err(InproxyError::InvalidNatType(self.nat_type.0));
        }
        if self.port_mapping_types.len() > MAX_PORT_MAPPING_TYPES {
            return Err(InproxyError::Validation(
                "too many port mapping types".into(),
            ));
        }
        Ok(())
    }

    fn to_cbor(&self) -> CborValue {
        let mut m = IntMapEncoder::new();
        m.insert_bytes_if_nonempty(1, &self.base_api_parameters);
        m.insert_i32_if_nonzero(2, self.protocol_version);
        m.insert_i32_if_nonzero(3, self.nat_type.0);
        if !self.port_mapping_types.is_empty() {
            m.insert(
                4,
                CborValue::Array(
                    self.port_mapping_types
                        .iter()
                        .map(|t| CborValue::from_i64(*t as i64))
                        .collect(),
                ),
            );
        }
        m.finish()
    }

    fn from_cbor(v: CborValue) -> Result<Self, InproxyError> {
        let mut m = v.into_int_map()?;
        Ok(Self {
            base_api_parameters: opt_bytes(&mut m, 1)?,
            protocol_version: opt_i32(&mut m, 2)?,
            nat_type: NatType::from_raw(opt_i32(&mut m, 3)?)?,
            port_mapping_types: opt_port_mapping_types(&mut m, 4)?,
        })
    }
}

/// `ProxyAnnounceRequest` (`api.go:262-267`, record type 3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyAnnounceRequest {
    pub personal_compartment_ids: Vec<Id>,
    pub metrics: Option<ProxyMetrics>,
    pub check_tactics: bool,
    pub pre_check_tactics: bool,
}

impl ProxyAnnounceRequest {
    pub fn validate(&self) -> Result<(), InproxyError> {
        if self.personal_compartment_ids.len() > MAX_PROXY_PERSONAL_COMPARTMENT_IDS {
            return Err(InproxyError::Validation(format!(
                "proxy announcement allows at most {MAX_PROXY_PERSONAL_COMPARTMENT_IDS} personal compartment ID"
            )));
        }
        let metrics = self
            .metrics
            .as_ref()
            .ok_or_else(|| InproxyError::Validation("missing proxy metrics".into()))?;
        metrics.validate()
    }

    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        if !self.personal_compartment_ids.is_empty() {
            m.insert(1, ids_to_cbor(&self.personal_compartment_ids));
        }
        if let Some(metrics) = &self.metrics {
            m.insert(2, metrics.to_cbor());
        }
        m.insert_bool_if_true(3, self.check_tactics);
        m.insert_bool_if_true(4, self.pre_check_tactics);
        encode_record(RecordType::ApiProxyAnnounceRequest, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiProxyAnnounceRequest, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            personal_compartment_ids: opt_ids(&mut m, 1)?,
            metrics: match m.remove(&2) {
                Some(v) => Some(ProxyMetrics::from_cbor(v)?),
                None => None,
            },
            check_tactics: opt_bool(&mut m, 3)?,
            pre_check_tactics: opt_bool(&mut m, 4)?,
        })
    }
}

/// `ProxyAnnounceResponse` (`api.go:296-311`, record type 4). Note key `1` is unused upstream.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProxyAnnounceResponse {
    pub tactics_payload: Vec<u8>,
    pub limited: bool,
    pub no_match: bool,
    pub connection_id: Id,
    pub selected_protocol_version: i32,
    pub client_offer_sdp: WebRtcSessionDescription,
    pub client_root_obfuscation_secret: ObfuscationSecret,
    pub do_dtls_randomization: bool,
    pub traffic_shaping_parameters: Option<TrafficShapingParameters>,
    pub network_protocol: NetworkProtocol,
    pub destination_address: String,
    pub must_upgrade: bool,
    pub use_media_streams: bool,
    pub client_region: String,
}

impl ProxyAnnounceResponse {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        m.insert_bytes_if_nonempty(2, &self.tactics_payload);
        m.insert_bool_if_true(3, self.limited);
        m.insert_bool_if_true(4, self.no_match);
        if !self.connection_id.is_zero() {
            m.insert(5, CborValue::Bytes(self.connection_id.0.to_vec()));
        }
        m.insert_i32_if_nonzero(6, self.selected_protocol_version);
        if !self.client_offer_sdp.is_empty() {
            m.insert(7, self.client_offer_sdp.to_cbor());
        }
        if !self.client_root_obfuscation_secret.is_zero() {
            m.insert(
                8,
                CborValue::Bytes(self.client_root_obfuscation_secret.0.to_vec()),
            );
        }
        m.insert_bool_if_true(9, self.do_dtls_randomization);
        if let Some(ts) = &self.traffic_shaping_parameters {
            m.insert(10, ts.to_cbor());
        }
        m.insert_i32_if_nonzero(11, self.network_protocol as i32);
        m.insert_text_if_nonempty(12, &self.destination_address);
        m.insert_bool_if_true(13, self.must_upgrade);
        m.insert_bool_if_true(14, self.use_media_streams);
        m.insert_text_if_nonempty(15, &self.client_region);
        encode_record(RecordType::ApiProxyAnnounceResponse, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiProxyAnnounceResponse, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            tactics_payload: opt_bytes(&mut m, 2)?,
            limited: opt_bool(&mut m, 3)?,
            no_match: opt_bool(&mut m, 4)?,
            connection_id: opt_id(&mut m, 5)?,
            selected_protocol_version: opt_i32(&mut m, 6)?,
            client_offer_sdp: match m.remove(&7) {
                Some(v) => WebRtcSessionDescription::from_cbor(v)?,
                None => WebRtcSessionDescription::default(),
            },
            client_root_obfuscation_secret: opt_secret(&mut m, 8)?,
            do_dtls_randomization: opt_bool(&mut m, 9)?,
            traffic_shaping_parameters: match m.remove(&10) {
                Some(v) => Some(TrafficShapingParameters::from_cbor(v)?),
                None => None,
            },
            network_protocol: NetworkProtocol::from_i32(opt_i32(&mut m, 11)?)?,
            destination_address: opt_text(&mut m, 12)?,
            must_upgrade: opt_bool(&mut m, 13)?,
            use_media_streams: opt_bool(&mut m, 14)?,
            client_region: opt_text(&mut m, 15)?,
        })
    }
}

/// `ClientOfferRequest` (`api.go:331-344`, record type 7).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ClientOfferRequest {
    pub metrics: Option<ClientMetrics>,
    pub common_compartment_ids: Vec<Id>,
    pub personal_compartment_ids: Vec<Id>,
    pub client_offer_sdp: WebRtcSessionDescription,
    pub ice_candidate_types: Vec<IceCandidateType>,
    pub client_root_obfuscation_secret: ObfuscationSecret,
    pub do_dtls_randomization: bool,
    pub traffic_shaping_parameters: Option<TrafficShapingParameters>,
    pub packed_destination_server_entry: Vec<u8>,
    pub network_protocol: NetworkProtocol,
    pub destination_address: String,
    pub use_media_streams: bool,
}

impl ClientOfferRequest {
    pub fn validate(&self) -> Result<(), InproxyError> {
        let metrics = self
            .metrics
            .as_ref()
            .ok_or_else(|| InproxyError::Validation("missing client metrics".into()))?;
        metrics.validate()?;
        if self.use_media_streams && metrics.protocol_version < PROTOCOL_VERSION_2 {
            return Err(InproxyError::InvalidProtocolVersion(metrics.protocol_version));
        }
        if self.common_compartment_ids.len() > MAX_COMPARTMENT_IDS
            || self.personal_compartment_ids.len() > MAX_COMPARTMENT_IDS
        {
            return Err(InproxyError::Validation(
                "compartment ID list exceeds maximum length".into(),
            ));
        }
        if !self.common_compartment_ids.is_empty() && !self.personal_compartment_ids.is_empty() {
            return Err(InproxyError::Validation(
                "cannot specify both common and personal compartment IDs".into(),
            ));
        }
        if self.common_compartment_ids.is_empty() && self.personal_compartment_ids.is_empty() {
            return Err(InproxyError::Validation(
                "at least one compartment ID is required".into(),
            ));
        }
        if self.ice_candidate_types.len() > MAX_ICE_CANDIDATE_TYPES {
            return Err(InproxyError::Validation(
                "too many ICE candidate types".into(),
            ));
        }
        if let Some(ts) = &self.traffic_shaping_parameters {
            ts.validate()?;
        }
        if self.destination_address.is_empty() {
            return Err(InproxyError::Validation(
                "missing destination address".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        if let Some(metrics) = &self.metrics {
            m.insert(1, metrics.to_cbor());
        }
        if !self.common_compartment_ids.is_empty() {
            m.insert(2, ids_to_cbor(&self.common_compartment_ids));
        }
        if !self.personal_compartment_ids.is_empty() {
            m.insert(3, ids_to_cbor(&self.personal_compartment_ids));
        }
        if !self.client_offer_sdp.is_empty() {
            m.insert(4, self.client_offer_sdp.to_cbor());
        }
        if !self.ice_candidate_types.is_empty() {
            m.insert(
                5,
                CborValue::Array(
                    self.ice_candidate_types
                        .iter()
                        .map(|t| CborValue::from_i64(*t as i64))
                        .collect(),
                ),
            );
        }
        if !self.client_root_obfuscation_secret.is_zero() {
            m.insert(
                6,
                CborValue::Bytes(self.client_root_obfuscation_secret.0.to_vec()),
            );
        }
        m.insert_bool_if_true(7, self.do_dtls_randomization);
        if let Some(ts) = &self.traffic_shaping_parameters {
            m.insert(8, ts.to_cbor());
        }
        m.insert_bytes_if_nonempty(9, &self.packed_destination_server_entry);
        m.insert_i32_if_nonzero(10, self.network_protocol as i32);
        m.insert_text_if_nonempty(11, &self.destination_address);
        m.insert_bool_if_true(12, self.use_media_streams);
        encode_record(RecordType::ApiClientOfferRequest, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiClientOfferRequest, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            metrics: match m.remove(&1) {
                Some(v) => Some(ClientMetrics::from_cbor(v)?),
                None => None,
            },
            common_compartment_ids: opt_ids(&mut m, 2)?,
            personal_compartment_ids: opt_ids(&mut m, 3)?,
            client_offer_sdp: match m.remove(&4) {
                Some(v) => WebRtcSessionDescription::from_cbor(v)?,
                None => WebRtcSessionDescription::default(),
            },
            ice_candidate_types: opt_ice_candidate_types(&mut m, 5)?,
            client_root_obfuscation_secret: opt_secret(&mut m, 6)?,
            do_dtls_randomization: opt_bool(&mut m, 7)?,
            traffic_shaping_parameters: match m.remove(&8) {
                Some(v) => Some(TrafficShapingParameters::from_cbor(v)?),
                None => None,
            },
            packed_destination_server_entry: opt_bytes(&mut m, 9)?,
            network_protocol: NetworkProtocol::from_i32(opt_i32(&mut m, 10)?)?,
            destination_address: opt_text(&mut m, 11)?,
            use_media_streams: opt_bool(&mut m, 12)?,
        })
    }
}

/// `ClientOfferResponse` (`api.go:378-386`, record type 8).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientOfferResponse {
    pub limited: bool,
    pub no_match: bool,
    pub connection_id: Id,
    pub selected_protocol_version: i32,
    pub proxy_answer_sdp: WebRtcSessionDescription,
    pub relay_packet_to_server: Vec<u8>,
    pub must_upgrade: bool,
}

impl ClientOfferResponse {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        m.insert_bool_if_true(1, self.limited);
        m.insert_bool_if_true(2, self.no_match);
        if !self.connection_id.is_zero() {
            m.insert(3, CborValue::Bytes(self.connection_id.0.to_vec()));
        }
        m.insert_i32_if_nonzero(4, self.selected_protocol_version);
        if !self.proxy_answer_sdp.is_empty() {
            m.insert(5, self.proxy_answer_sdp.to_cbor());
        }
        m.insert_bytes_if_nonempty(6, &self.relay_packet_to_server);
        m.insert_bool_if_true(7, self.must_upgrade);
        encode_record(RecordType::ApiClientOfferResponse, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiClientOfferResponse, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            limited: opt_bool(&mut m, 1)?,
            no_match: opt_bool(&mut m, 2)?,
            connection_id: opt_id(&mut m, 3)?,
            selected_protocol_version: opt_i32(&mut m, 4)?,
            proxy_answer_sdp: match m.remove(&5) {
                Some(v) => WebRtcSessionDescription::from_cbor(v)?,
                None => WebRtcSessionDescription::default(),
            },
            relay_packet_to_server: opt_bytes(&mut m, 6)?,
            must_upgrade: opt_bool(&mut m, 7)?,
        })
    }
}

/// `ProxyAnswerRequest` (`api.go:398-408`, record type 5). Note key `2` was deprecated upstream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyAnswerRequest {
    pub connection_id: Id,
    pub proxy_answer_sdp: WebRtcSessionDescription,
    pub ice_candidate_types: Vec<IceCandidateType>,
    pub answer_error: String,
    pub proxy_dtls_fingerprint: String,
}

impl ProxyAnswerRequest {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        if !self.connection_id.is_zero() {
            m.insert(1, CborValue::Bytes(self.connection_id.0.to_vec()));
        }
        if !self.proxy_answer_sdp.is_empty() {
            m.insert(3, self.proxy_answer_sdp.to_cbor());
        }
        if !self.ice_candidate_types.is_empty() {
            m.insert(
                4,
                CborValue::Array(
                    self.ice_candidate_types
                        .iter()
                        .map(|t| CborValue::from_i64(*t as i64))
                        .collect(),
                ),
            );
        }
        m.insert_text_if_nonempty(5, &self.answer_error);
        m.insert_text_if_nonempty(6, &self.proxy_dtls_fingerprint);
        encode_record(RecordType::ApiProxyAnswerRequest, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiProxyAnswerRequest, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            connection_id: opt_id(&mut m, 1)?,
            proxy_answer_sdp: match m.remove(&3) {
                Some(v) => WebRtcSessionDescription::from_cbor(v)?,
                None => WebRtcSessionDescription::default(),
            },
            ice_candidate_types: opt_ice_candidate_types(&mut m, 4)?,
            answer_error: opt_text(&mut m, 5)?,
            proxy_dtls_fingerprint: opt_text(&mut m, 6)?,
        })
    }
}

/// `ProxyAnswerResponse` (`api.go:413-415`, record type 6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyAnswerResponse {
    pub no_awaiting_client: bool,
}

impl ProxyAnswerResponse {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        m.insert_bool_if_true(1, self.no_awaiting_client);
        encode_record(RecordType::ApiProxyAnswerResponse, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiProxyAnswerResponse, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            no_awaiting_client: opt_bool(&mut m, 1)?,
        })
    }
}

/// `ClientRelayedPacketRequest` (`api.go:426-429`, record type 9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientRelayedPacketRequest {
    pub connection_id: Id,
    pub packet_from_server: Vec<u8>,
}

impl ClientRelayedPacketRequest {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        if !self.connection_id.is_zero() {
            m.insert(1, CborValue::Bytes(self.connection_id.0.to_vec()));
        }
        m.insert_bytes_if_nonempty(2, &self.packet_from_server);
        encode_record(RecordType::ApiClientRelayedPacketRequest, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiClientRelayedPacketRequest, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            connection_id: opt_id(&mut m, 1)?,
            packet_from_server: opt_bytes(&mut m, 2)?,
        })
    }
}

/// `ClientRelayedPacketResponse` (`api.go:434-436`, record type 10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientRelayedPacketResponse {
    pub packet_to_server: Vec<u8>,
}

impl ClientRelayedPacketResponse {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        m.insert_bytes_if_nonempty(1, &self.packet_to_server);
        encode_record(RecordType::ApiClientRelayedPacketResponse, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::ApiClientRelayedPacketResponse, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            packet_to_server: opt_bytes(&mut m, 1)?,
        })
    }
}

/// `SessionPacket` (`session.go:70-75`, record type 1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionPacket {
    pub session_id: Id,
    pub nonce: u64,
    pub payload: Vec<u8>,
    pub reset_session_token: Vec<u8>,
}

impl SessionPacket {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        if !self.session_id.is_zero() {
            m.insert(1, CborValue::Bytes(self.session_id.0.to_vec()));
        }
        m.insert_u64_if_nonzero(2, self.nonce);
        m.insert_bytes_if_nonempty(3, &self.payload);
        m.insert_bytes_if_nonempty(4, &self.reset_session_token);
        encode_record(RecordType::SessionPacket, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::SessionPacket, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            session_id: opt_id(&mut m, 1)?,
            nonce: match m.remove(&2) {
                Some(v) => v.as_u64()?,
                None => 0,
            },
            payload: opt_bytes(&mut m, 3)?,
            reset_session_token: opt_bytes(&mut m, 4)?,
        })
    }
}

/// `SessionRoundTrip` (`session.go:80-83`, record type 2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionRoundTrip {
    pub round_trip_id: Id,
    pub payload: Vec<u8>,
}

impl SessionRoundTrip {
    pub fn encode(&self) -> Result<Vec<u8>, InproxyError> {
        let mut m = IntMapEncoder::new();
        if !self.round_trip_id.is_zero() {
            m.insert(1, CborValue::Bytes(self.round_trip_id.0.to_vec()));
        }
        m.insert_bytes_if_nonempty(2, &self.payload);
        encode_record(RecordType::SessionRoundTrip, &m.encode())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, InproxyError> {
        let body = decode_record(RecordType::SessionRoundTrip, payload)?;
        let mut m = cbor::decode(body)?.into_int_map()?;
        Ok(Self {
            round_trip_id: opt_id(&mut m, 1)?,
            payload: opt_bytes(&mut m, 2)?,
        })
    }
}

// Record preamble helpers (`records.go:80-174`).

pub fn encode_record(record_type: RecordType, body: &[u8]) -> Result<Vec<u8>, InproxyError> {
    if body.len() > MAX_RECORD_DATA_LEN {
        return Err(InproxyError::RecordTooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(2 + 4 + body.len());
    out.push(RECORD_VERSION);
    out.push(record_type as u8);
    encode_uvarint(body.len() as u64, &mut out);
    out.extend_from_slice(body);
    Ok(out)
}

pub fn peek_record_type(payload: &[u8]) -> Result<RecordType, InproxyError> {
    if payload.len() < 2 {
        return Err(InproxyError::InvalidRecordPreambleLength);
    }
    if payload[0] != RECORD_VERSION {
        return Err(InproxyError::InvalidRecordVersion(payload[0]));
    }
    RecordType::from_u8(payload[1])
}

pub fn decode_record(
    expected: RecordType,
    payload: &[u8],
) -> Result<&[u8], InproxyError> {
    let actual = peek_record_type(payload)?;
    if actual != expected {
        return Err(InproxyError::UnexpectedRecordType { expected, actual });
    }
    let (declared_u64, n) = decode_uvarint(&payload[2..])?;
    let declared = usize::try_from(declared_u64)
        .map_err(|_| InproxyError::RecordTooLarge(usize::MAX))?;
    let body = &payload[2 + n..];
    if body.len() != declared {
        return Err(InproxyError::RecordLengthMismatch {
            declared,
            actual: body.len(),
        });
    }
    Ok(body)
}

// CBOR map extraction helpers

fn opt_bool(m: &mut BTreeMap<u64, CborValue>, key: u64) -> Result<bool, InproxyError> {
    Ok(match m.remove(&key) {
        Some(v) => v.as_bool()?,
        None => false,
    })
}

fn opt_i32(m: &mut BTreeMap<u64, CborValue>, key: u64) -> Result<i32, InproxyError> {
    Ok(match m.remove(&key) {
        Some(v) => v.as_i32()?,
        None => 0,
    })
}

fn opt_i64(m: &mut BTreeMap<u64, CborValue>, key: u64) -> Result<i64, InproxyError> {
    Ok(match m.remove(&key) {
        Some(v) => v.as_i64()?,
        None => 0,
    })
}

fn opt_bytes(m: &mut BTreeMap<u64, CborValue>, key: u64) -> Result<Vec<u8>, InproxyError> {
    Ok(match m.remove(&key) {
        Some(v) => v.as_bytes()?.to_vec(),
        None => Vec::new(),
    })
}

fn opt_text(m: &mut BTreeMap<u64, CborValue>, key: u64) -> Result<String, InproxyError> {
    Ok(match m.remove(&key) {
        Some(v) => v.as_text()?.to_owned(),
        None => String::new(),
    })
}

fn opt_id(m: &mut BTreeMap<u64, CborValue>, key: u64) -> Result<Id, InproxyError> {
    match m.remove(&key) {
        Some(v) => Id::from_slice(v.as_bytes()?),
        None => Ok(Id::ZERO),
    }
}

fn opt_secret(
    m: &mut BTreeMap<u64, CborValue>,
    key: u64,
) -> Result<ObfuscationSecret, InproxyError> {
    match m.remove(&key) {
        Some(v) => {
            let b = v.as_bytes()?;
            if b.len() != 32 {
                return Err(InproxyError::InvalidIdLength(b.len()));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(b);
            Ok(ObfuscationSecret(arr))
        }
        None => Ok(ObfuscationSecret([0u8; 32])),
    }
}

fn ids_to_cbor(ids: &[Id]) -> CborValue {
    CborValue::Array(ids.iter().map(|id| CborValue::Bytes(id.0.to_vec())).collect())
}

fn opt_ids(m: &mut BTreeMap<u64, CborValue>, key: u64) -> Result<Vec<Id>, InproxyError> {
    let Some(v) = m.remove(&key) else {
        return Ok(Vec::new());
    };
    let arr = v.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(Id::from_slice(item.as_bytes()?)?);
    }
    Ok(out)
}

fn opt_port_mapping_types(
    m: &mut BTreeMap<u64, CborValue>,
    key: u64,
) -> Result<Vec<PortMappingType>, InproxyError> {
    let Some(v) = m.remove(&key) else {
        return Ok(Vec::new());
    };
    let arr = v.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(PortMappingType::from_i32(item.as_i32()?)?);
    }
    Ok(out)
}

fn opt_ice_candidate_types(
    m: &mut BTreeMap<u64, CborValue>,
    key: u64,
) -> Result<Vec<IceCandidateType>, InproxyError> {
    let Some(v) = m.remove(&key) else {
        return Ok(Vec::new());
    };
    let arr = v.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(IceCandidateType::from_i32(item.as_i32()?)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// WebRTC Signaling Encapsulation & SDP Validation/Filtering
// ---------------------------------------------------------------------------

/// Policy governing SDP ICE candidate validation and filtering (`webrtc.go:filterSDPAddresses`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdpValidationPolicy {
    pub expected_type: SdpType,
    pub error_on_no_candidates: bool,
    pub allow_private_ips: bool,
    pub disable_ipv6: bool,
}

impl SdpValidationPolicy {
    /// Policy matching upstream broker validation of client offer SDPs (`api.go:814-836`).
    pub fn for_client_offer(is_personal: bool) -> Self {
        Self {
            expected_type: SdpType::Offer,
            error_on_no_candidates: false,
            allow_private_ips: is_personal,
            disable_ipv6: false,
        }
    }

    /// Policy matching upstream broker validation of proxy answer SDPs (`api.go:956-978`).
    pub fn for_proxy_answer(is_personal: bool) -> Self {
        Self {
            expected_type: SdpType::Answer,
            error_on_no_candidates: true,
            allow_private_ips: is_personal,
            disable_ipv6: false,
        }
    }
}

/// Summary extracted from a validated/filtered WebRTC SDP.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SdpMetrics {
    pub ice_candidate_count: usize,
    pub candidate_types: Vec<IceCandidateType>,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub has_private_ip: bool,
    pub filtered_reasons: Vec<String>,
}

/// Scrub `raddr` / `rport` in an RFC 8839 ICE candidate attribute value to the
/// standard placeholder (`0.0.0.0` or `::` and port `9`, `webrtc.go:2948-2979`).
pub fn scrub_ice_candidate_raddr(candidate_value: &str, is_ipv6: bool) -> Result<String, InproxyError> {
    if !candidate_value.contains(" raddr ") {
        return Ok(candidate_value.to_owned());
    }
    let mut fields: Vec<&str> = candidate_value.split(' ').collect();
    if fields.len() < 8 || fields[6] != "typ" {
        return Err(InproxyError::InvalidSdp(
            "unexpected ICE candidate fields".into(),
        ));
    }
    if fields.len() < 12 || fields[8] != "raddr" || fields[10] != "rport" {
        return Err(InproxyError::InvalidSdp(
            "unexpected ICE candidate related address".into(),
        ));
    }
    fields[9] = if is_ipv6 { "::" } else { "0.0.0.0" };
    fields[11] = "9";
    Ok(fields.join(" "))
}

fn is_bogon_or_private_v4(v4: std::net::Ipv4Addr) -> (bool, bool) {
    let o = v4.octets();
    let is_private = v4.is_private();
    let is_bogon = v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || o[0] >= 240 // 240.0.0.0/4 reserved / limited broadcast
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmark
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24 deprecated 6to4 relay
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113); // TEST-NET-3
    (is_bogon, is_private)
}

fn is_bogon_or_private(ip: IpAddr) -> (bool, bool) {
    match ip {
        IpAddr::V4(v4) => is_bogon_or_private_v4(v4),
        IpAddr::V6(v6) => {
            // Unmap IPv4-mapped IPv6 first (Go net.IP.IsPrivate/To4 semantics).
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_bogon_or_private_v4(v4);
            }
            let seg = v6.segments();
            let seg0 = seg[0];
            let is_private = (seg0 & 0xfe00) == 0xfc00; // RFC 4193 ULA fc00::/7
            let is_doc = seg0 == 0x2001 && seg[1] == 0x0db8; // 2001:db8::/32
            let is_discard = seg0 == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0; // 100::/64
            let is_teredo = seg0 == 0x2001 && seg[1] == 0; // 2001::/32
            let mut is_bogon = v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
                || is_doc
                || is_discard
                || is_teredo;
            let mut is_private2 = is_private;

            if seg0 == 0x2002 {
                // 6to4: classify by embedded IPv4 address.
                let embedded = std::net::Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    (seg[1] & 0xff) as u8,
                    (seg[2] >> 8) as u8,
                    (seg[2] & 0xff) as u8,
                );
                let (b, p) = is_bogon_or_private_v4(embedded);
                is_bogon |= b;
                is_private2 |= p;
            }
            if seg0 == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                // NAT64 64:ff9b::/96: classify by embedded IPv4 address.
                let embedded = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                let (b, p) = is_bogon_or_private_v4(embedded);
                is_bogon |= b;
                is_private2 |= p;
            }
            (is_bogon, is_private2)
        }
    }
}

/// Validate a WebRTC SDP signaling payload, scrub related addresses (`raddr`/`rport`),
/// filter bogon/private/IPv6 candidates per `policy`, and return the sanitized SDP
/// plus extracted metrics.
pub fn validate_and_filter_sdp(
    desc: &WebRtcSessionDescription,
    policy: SdpValidationPolicy,
) -> Result<(WebRtcSessionDescription, SdpMetrics), InproxyError> {
    if desc.sdp_type != policy.expected_type {
        return Err(InproxyError::InvalidSdp(format!(
            "expected SDP type {:?}, got {:?}",
            policy.expected_type, desc.sdp_type
        )));
    }
    if desc.sdp.trim().is_empty() {
        return Err(InproxyError::InvalidSdp("empty SDP body".into()));
    }

    let mut has_v = false;
    let mut has_o = false;
    let mut has_s = false;
    let mut has_t = false;
    let mut has_m = false;
    let mut has_ice_ufrag = false;
    let mut has_ice_pwd = false;
    let mut has_fingerprint = false;

    let mut out_lines = Vec::new();
    let mut metrics = SdpMetrics::default();
    let mut seen_types = HashSet::new();

    for raw_line in desc.sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line == "v=0" {
            has_v = true;
            out_lines.push(line.to_owned());
            continue;
        }
        if line.starts_with("o=") {
            has_o = true;
            out_lines.push(line.to_owned());
            continue;
        }
        if line.starts_with("s=") {
            has_s = true;
            out_lines.push(line.to_owned());
            continue;
        }
        if line.starts_with("t=") {
            has_t = true;
            out_lines.push(line.to_owned());
            continue;
        }
        if line.starts_with("m=") {
            has_m = true;
            out_lines.push(line.to_owned());
            continue;
        }
        if line.starts_with("a=ice-ufrag:") && line.len() > "a=ice-ufrag:".len() {
            has_ice_ufrag = true;
            out_lines.push(line.to_owned());
            continue;
        }
        if line.starts_with("a=ice-pwd:") && line.len() > "a=ice-pwd:".len() {
            has_ice_pwd = true;
            out_lines.push(line.to_owned());
            continue;
        }
        if line.starts_with("a=fingerprint:") && line.len() > "a=fingerprint:".len() {
            has_fingerprint = true;
            out_lines.push(line.to_owned());
            continue;
        }

        if let Some(cand_val) = line.strip_prefix("a=candidate:") {
            let fields: Vec<&str> = cand_val.split(' ').collect();
            if fields.len() < 8 || fields[6] != "typ" {
                metrics
                    .filtered_reasons
                    .push("malformed candidate".to_owned());
                continue;
            }
            let ip: IpAddr = match fields[4].parse() {
                Ok(ip) => ip,
                Err(_) => {
                    metrics
                        .filtered_reasons
                        .push("non-IP candidate address".to_owned());
                    continue;
                }
            };
            if fields[5].parse::<u16>().ok().filter(|&p| p > 0).is_none() {
                metrics
                    .filtered_reasons
                    .push("invalid candidate port".to_owned());
                continue;
            }

            let is_v6 = ip.is_ipv6();
            if is_v6 && policy.disable_ipv6 {
                metrics.filtered_reasons.push("IPv6 disabled".to_owned());
                continue;
            }
            let (is_bogon, is_private) = is_bogon_or_private(ip);
            if is_bogon {
                metrics.filtered_reasons.push("bogon IP".to_owned());
                continue;
            }
            if is_private && !policy.allow_private_ips {
                metrics.filtered_reasons.push("private IP".to_owned());
                continue;
            }

            let scrubbed = scrub_ice_candidate_raddr(cand_val, is_v6)?;
            let cand_type = match fields[7] {
                "host" => IceCandidateType::Host,
                "srflx" => IceCandidateType::ServerReflexive,
                "prflx" => IceCandidateType::PeerReflexive,
                _ => IceCandidateType::Unknown,
            };
            if seen_types.insert(cand_type) {
                metrics.candidate_types.push(cand_type);
            }
            metrics.ice_candidate_count += 1;
            if is_v6 {
                metrics.has_ipv6 = true;
            } else {
                metrics.has_ipv4 = true;
            }
            if is_private {
                metrics.has_private_ip = true;
            }
            out_lines.push(format!("a=candidate:{scrubbed}"));
        } else {
            out_lines.push(line.to_owned());
        }
    }

    if !(has_v && has_o && has_s && has_t && has_m) {
        return Err(InproxyError::InvalidSdp(
            "SDP missing mandatory RFC 4566 fields (v/o/s/t/m)".into(),
        ));
    }
    if !(has_ice_ufrag && has_ice_pwd && has_fingerprint) {
        return Err(InproxyError::InvalidSdp(
            "SDP missing required WebRTC attributes (ice-ufrag/ice-pwd/fingerprint)".into(),
        ));
    }
    if policy.error_on_no_candidates && metrics.ice_candidate_count == 0 {
        return Err(InproxyError::InvalidSdp(
            "SDP contains no usable ICE candidates".into(),
        ));
    }

    let sanitized = WebRtcSessionDescription {
        sdp_type: desc.sdp_type,
        sdp: format!("{}\r\n", out_lines.join("\r\n")),
    };
    Ok((sanitized, metrics))
}

// ---------------------------------------------------------------------------
// Timeouts, Retry/Announce Backoff, and Pairing Matcher
// ---------------------------------------------------------------------------

/// Default timeouts matching `brokerClient.go:30-37`, `proxy.go:33-45`, `webrtc.go:65-72`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InproxyTimeouts {
    pub session_handshake_round_trip: Duration,
    pub proxy_announce_request: Duration,
    pub proxy_answer_request: Duration,
    pub client_offer_request: Duration,
    pub client_offer_personal_request: Duration,
    pub client_relayed_packet_request: Duration,
    pub client_dsl_request: Duration,
    pub webrtc_answer: Duration,
    pub webrtc_await_ready_to_proxy: Duration,
    pub proxy_destination_dial: Duration,
    pub proxy_relay_inactivity: Duration,
}

impl Default for InproxyTimeouts {
    fn default() -> Self {
        Self {
            session_handshake_round_trip: Duration::from_secs(10),
            proxy_announce_request: Duration::from_secs(120),
            proxy_answer_request: Duration::from_secs(10),
            client_offer_request: Duration::from_secs(10),
            client_offer_personal_request: Duration::from_secs(5),
            client_relayed_packet_request: Duration::from_secs(10),
            client_dsl_request: Duration::from_secs(35),
            webrtc_answer: Duration::from_secs(20),
            webrtc_await_ready_to_proxy: Duration::from_secs(20),
            proxy_destination_dial: Duration::from_secs(20),
            proxy_relay_inactivity: Duration::from_secs(300),
        }
    }
}

/// Pairing compartment category (`Common` vs `Personal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PairingKind {
    Common,
    Personal,
}

/// Exponential backoff state per pairing kind (`proxy.go:825-910`).
#[derive(Debug, Clone, PartialEq)]
pub struct AnnounceBackoffPolicy {
    pub base_delay: Duration,
    pub max_backoff_delay: Duration,
    pub jitter_fraction: f64,
}

impl Default for AnnounceBackoffPolicy {
    fn default() -> Self {
        Self {
            base_delay: Duration::from_secs(1),
            max_backoff_delay: Duration::from_secs(60),
            jitter_fraction: 0.5,
        }
    }
}

/// Mutable per-kind backoff tracker (`proxy.go:proxyKindState`).
#[derive(Debug, Clone)]
pub struct AnnounceBackoffState {
    pub failure_delay_factor: u32,
    pub end_backoff_time: Option<SystemTime>,
}

impl Default for AnnounceBackoffState {
    fn default() -> Self {
        Self {
            failure_delay_factor: 1,
            end_backoff_time: None,
        }
    }
}

impl AnnounceBackoffState {
    /// Record a successful worker completion: resets `failure_delay_factor` to 1
    /// without clearing an active backoff window (`proxy.go:831-843`).
    pub fn record_success(&mut self) {
        self.failure_delay_factor = 1;
    }

    /// Record a worker failure (`back_off = true` for rate limits / WebRTC failures,
    /// `back_off = false` for routine `NoMatch` or transient broker transport errors).
    ///
    /// `jitter_unit` is a caller-supplied deterministic draw in `[-1.0, 1.0]`
    /// scaled by `policy.jitter_fraction` (matching `prng.JitterDuration`).
    /// Returns the effective delay until the next announce is allowed.
    pub fn record_failure(
        &mut self,
        policy: &AnnounceBackoffPolicy,
        now: SystemTime,
        back_off: bool,
        jitter_unit: f64,
    ) -> Duration {
        let backoff_active = self
            .end_backoff_time
            .map(|end| now < end)
            .unwrap_or(false);

        if !back_off {
            self.failure_delay_factor = 1;
        }

        let mut delay = policy
            .base_delay
            .saturating_mul(self.failure_delay_factor)
            .min(policy.max_backoff_delay);

        // Escalate at most once per active backoff window (`proxy.go:878-882`).
        if back_off && !backoff_active && self.failure_delay_factor < (1 << 20) {
            self.failure_delay_factor *= 2;
        }

        let clamped_jitter = jitter_unit.clamp(-1.0, 1.0) * policy.jitter_fraction.clamp(0.0, 1.0);
        let factor = (1.0 + clamped_jitter).max(0.0);
        delay = Duration::from_secs_f64(delay.as_secs_f64() * factor);

        if back_off || !backoff_active {
            let candidate_end = now + delay;
            match self.end_backoff_time {
                Some(existing) if existing >= candidate_end => {}
                _ => self.end_backoff_time = Some(candidate_end),
            }
        }

        self.remaining_backoff(now)
    }

    pub fn remaining_backoff(&self, now: SystemTime) -> Duration {
        self.end_backoff_time
            .and_then(|end| end.duration_since(now).ok())
            .unwrap_or(Duration::ZERO)
    }
}

/// Peer matching properties (`matcher.go:154-190`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchProperties {
    pub protocol_version: i32,
    pub common_compartment_ids: Vec<Id>,
    pub personal_compartment_ids: Vec<Id>,
    pub country: String,
    pub asn: String,
    pub network_type: NetworkType,
    pub nat_type: NatType,
    pub port_mapping_types: Vec<PortMappingType>,
    pub use_media_streams: bool,
}

impl MatchProperties {
    /// Effective NAT type incorporating port mappings and assumed mobile CGNAT (`matcher.go:171-186`).
    pub fn effective_nat_type(&self) -> NatType {
        if self
            .port_mapping_types
            .iter()
            .any(|t| *t != PortMappingType::None)
        {
            return NatType::PORT_MAPPING;
        }
        if self.nat_type == NatType::UNKNOWN && self.network_type == NetworkType::Mobile {
            return NatType::MOBILE_NETWORK;
        }
        self.nat_type
    }
}

/// Queued proxy announcement for [`PairingMatcher`].
#[derive(Debug, Clone)]
pub struct QueuedProxy {
    pub proxy_id: Id,
    pub props: MatchProperties,
    pub expires_at: SystemTime,
}

/// Queued client offer for [`PairingMatcher`].
#[derive(Debug, Clone)]
pub struct QueuedClient {
    pub client_id: Id,
    pub props: MatchProperties,
    pub expires_at: SystemTime,
}

/// Outcome of a successful broker pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchOutcome {
    pub proxy_id: Id,
    pub client_id: Id,
    pub selected_protocol_version: i32,
    pub is_personal: bool,
    pub preferred_nat_match: bool,
}

/// Simplified deterministic in-memory pairing matcher implementing upstream
/// compartment, NAT compatibility/preference, same-country+ASN exclusion,
/// deadline expiration, and protocol version negotiation (`matcher.go`).
#[derive(Debug, Default)]
pub struct PairingMatcher {
    proxies: VecDeque<QueuedProxy>,
}

impl PairingMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue_proxy(&mut self, proxy: QueuedProxy) {
        self.proxies.push_back(proxy);
    }

    pub fn len(&self) -> usize {
        self.proxies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.proxies.is_empty()
    }

    /// Prune expired announcements and match `client` against the best available proxy:
    /// prefers NAT-preferred matches first, then FIFO oldest compatible announcement.
    pub fn match_client(&mut self, client: &QueuedClient, now: SystemTime) -> Option<MatchOutcome> {
        // Evict expired announcements first.
        self.proxies.retain(|p| p.expires_at > now);
        if client.expires_at <= now {
            return None;
        }

        let client_nat = client.props.effective_nat_type();
        let client_is_personal = !client.props.personal_compartment_ids.is_empty()
            && client.props.common_compartment_ids.is_empty();

        let mut fallback_idx: Option<(usize, i32)> = None;

        for (idx, proxy) in self.proxies.iter().enumerate() {
            let proxy_is_personal = !proxy.props.personal_compartment_ids.is_empty();
            if client_is_personal != proxy_is_personal {
                continue;
            }
            let compartment_ok = if client_is_personal {
                have_common_ids(
                    &client.props.personal_compartment_ids,
                    &proxy.props.personal_compartment_ids,
                )
            } else {
                have_common_ids(
                    &client.props.common_compartment_ids,
                    &proxy.props.common_compartment_ids,
                )
            };
            if !compartment_ok {
                continue;
            }

            // Upstream rule (`matcher.go:63-67`): do not match client and proxy
            // in the same country AND same ASN (in common pairing).
            if !client_is_personal
                && !client.props.country.is_empty()
                && !client.props.asn.is_empty()
                && client.props.country == proxy.props.country
                && client.props.asn == proxy.props.asn
            {
                continue;
            }

            let Some(selected_ver) = negotiate_protocol_version(
                proxy.props.protocol_version,
                client.props.protocol_version,
                client.props.use_media_streams,
            ) else {
                continue;
            };

            let proxy_nat = proxy.props.effective_nat_type();
            if !client_nat.compatible(proxy_nat) {
                continue;
            }

            if client_nat.is_preferred_match(proxy_nat) {
                let matched = self.proxies.remove(idx).expect("valid index");
                return Some(MatchOutcome {
                    proxy_id: matched.proxy_id,
                    client_id: client.client_id,
                    selected_protocol_version: selected_ver,
                    is_personal: client_is_personal,
                    preferred_nat_match: true,
                });
            }

            if fallback_idx.is_none() {
                fallback_idx = Some((idx, selected_ver));
            }
        }

        let (idx, selected_ver) = fallback_idx?;
        let matched = self.proxies.remove(idx).expect("valid index");
        Some(MatchOutcome {
            proxy_id: matched.proxy_id,
            client_id: client.client_id,
            selected_protocol_version: selected_ver,
            is_personal: client_is_personal,
            preferred_nat_match: false,
        })
    }
}

// ---------------------------------------------------------------------------
// STUB BOUNDARY: WebRTC DataChannel Trait + In-Memory Fake Implementation
// ---------------------------------------------------------------------------

/// **STUB BOUNDARY** for WebRTC PeerConnection + DataChannel transport.
///
/// Real ICE gathering, STUN/UPnP port mapping, DTLS randomization (`covert-dtls`),
/// SCTP data channels, and RTP media streams are **NOT implemented** in this crate.
/// Callers inject a concrete WebRTC backend via this trait; unit tests use
/// [`FakeWebRtcChannel`].
pub trait WebRtcDataChannel: Send {
    /// Generate a local offer SDP (client side).
    fn create_offer(&mut self) -> Result<WebRtcSessionDescription, InproxyError>;

    /// Accept a remote offer SDP and generate a local answer SDP (proxy side).
    fn create_answer(
        &mut self,
        offer: &WebRtcSessionDescription,
    ) -> Result<WebRtcSessionDescription, InproxyError>;

    /// Apply a remote answer SDP (client side).
    fn set_remote_answer(&mut self, answer: &WebRtcSessionDescription) -> Result<(), InproxyError>;

    /// Mark/verify the underlying channel is open and ready to relay for `connection_id`.
    fn await_ready_to_proxy(&mut self, connection_id: Id) -> Result<(), InproxyError>;

    /// Send an opaque message frame over the data channel (max 65536 bytes per SCTP limit).
    fn send(&mut self, data: &[u8]) -> Result<(), InproxyError>;

    /// Receive the next message frame if available.
    fn recv(&mut self) -> Result<Option<Vec<u8>>, InproxyError>;

    /// Close the data channel.
    fn close(&mut self);

    fn is_closed(&self) -> bool;
}

/// Shared in-memory state connecting a fake client and fake proxy WebRTC channel.
#[derive(Debug, Default)]
struct FakeLink {
    c2p: VecDeque<Vec<u8>>,
    p2c: VecDeque<Vec<u8>>,
    client_ready: bool,
    proxy_ready: bool,
    closed: bool,
}

/// **TEST STUB** implementing [`WebRtcDataChannel`] over an in-memory paired queue.
/// Never opens real sockets or speaks ICE/DTLS/SCTP.
#[derive(Debug)]
pub struct FakeWebRtcChannel {
    is_client: bool,
    local_sdp: WebRtcSessionDescription,
    remote_sdp_set: bool,
    link: Arc<Mutex<FakeLink>>,
}

impl FakeWebRtcChannel {
    /// Create a connected `(client_channel, proxy_channel)` fake pair with synthetic SDPs.
    pub fn pair(client_ip: &str, proxy_ip: &str) -> (Self, Self) {
        let link = Arc::new(Mutex::new(FakeLink::default()));
        let client_sdp = WebRtcSessionDescription {
            sdp_type: SdpType::Offer,
            sdp: format!(
                "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:cliu\r\na=ice-pwd:clientpassword1234567890\r\na=fingerprint:sha-256 AA:BB:CC\r\na=candidate:1 1 udp 2122260223 {client_ip} 50001 typ srflx raddr 192.168.1.2 rport 50001\r\n"
            ),
        };
        let proxy_sdp = WebRtcSessionDescription {
            sdp_type: SdpType::Answer,
            sdp: format!(
                "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:prxu\r\na=ice-pwd:proxypassword12345678901\r\na=fingerprint:sha-256 DD:EE:FF\r\na=candidate:2 1 udp 2122260223 {proxy_ip} 50002 typ host\r\n"
            ),
        };
        (
            Self {
                is_client: true,
                local_sdp: client_sdp,
                remote_sdp_set: false,
                link: Arc::clone(&link),
            },
            Self {
                is_client: false,
                local_sdp: proxy_sdp,
                remote_sdp_set: false,
                link,
            },
        )
    }
}

impl WebRtcDataChannel for FakeWebRtcChannel {
    fn create_offer(&mut self) -> Result<WebRtcSessionDescription, InproxyError> {
        if !self.is_client {
            return Err(InproxyError::Channel("proxy cannot create offer".into()));
        }
        Ok(self.local_sdp.clone())
    }

    fn create_answer(
        &mut self,
        offer: &WebRtcSessionDescription,
    ) -> Result<WebRtcSessionDescription, InproxyError> {
        if self.is_client {
            return Err(InproxyError::Channel("client cannot create answer".into()));
        }
        if offer.sdp_type != SdpType::Offer {
            return Err(InproxyError::InvalidSdp("expected offer SDP".into()));
        }
        self.remote_sdp_set = true;
        Ok(self.local_sdp.clone())
    }

    fn set_remote_answer(&mut self, answer: &WebRtcSessionDescription) -> Result<(), InproxyError> {
        if !self.is_client {
            return Err(InproxyError::Channel(
                "proxy does not apply remote answer".into(),
            ));
        }
        if answer.sdp_type != SdpType::Answer {
            return Err(InproxyError::InvalidSdp("expected answer SDP".into()));
        }
        self.remote_sdp_set = true;
        Ok(())
    }

    fn await_ready_to_proxy(&mut self, _connection_id: Id) -> Result<(), InproxyError> {
        if !self.remote_sdp_set {
            return Err(InproxyError::Channel("remote SDP not applied".into()));
        }
        let mut guard = self.link.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(InproxyError::Channel("channel closed".into()));
        }
        if self.is_client {
            guard.client_ready = true;
        } else {
            guard.proxy_ready = true;
        }
        Ok(())
    }

    fn send(&mut self, data: &[u8]) -> Result<(), InproxyError> {
        if data.len() > 65_536 {
            return Err(InproxyError::Channel(
                "message exceeds 65536-byte SCTP limit".into(),
            ));
        }
        let mut guard = self.link.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err(InproxyError::Channel("channel closed".into()));
        }
        if self.is_client {
            guard.c2p.push_back(data.to_vec());
        } else {
            guard.p2c.push_back(data.to_vec());
        }
        Ok(())
    }

    fn recv(&mut self) -> Result<Option<Vec<u8>>, InproxyError> {
        let mut guard = self.link.lock().unwrap_or_else(|e| e.into_inner());
        let item = if self.is_client {
            guard.p2c.pop_front()
        } else {
            guard.c2p.pop_front()
        };
        if item.is_none() && guard.closed {
            return Err(InproxyError::Channel("channel closed".into()));
        }
        Ok(item)
    }

    fn close(&mut self) {
        let mut guard = self.link.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
    }

    fn is_closed(&self) -> bool {
        self.link.lock().unwrap_or_else(|e| e.into_inner()).closed
    }
}

// ---------------------------------------------------------------------------
// Proxy & Client Role Session State Machines
// ---------------------------------------------------------------------------

/// Role of an in-proxy protocol participant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Proxy,
    Client,
}

/// Lifecycle state of a single proxy worker session (`proxy.go:proxyOneClient`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxySessionState {
    Idle,
    PreCheckingTactics,
    Announcing,
    Matched,
    Answering,
    AwaitingReady,
    Relaying,
    Closed,
    MustUpgrade,
    Failed,
}

/// Outcome returned when a proxy processes a [`ProxyAnnounceResponse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyAnnounceOutcome {
    TacticsPrecheckComplete { tactics_payload: Vec<u8> },
    Matched {
        connection_id: Id,
        selected_protocol_version: i32,
        destination_address: String,
    },
}

/// Proxy-side session state machine coordinating announce -> answer -> ready -> relay.
pub struct ProxySession<C: WebRtcDataChannel> {
    pub state: ProxySessionState,
    pub kind: PairingKind,
    pub personal_compartment_id: Option<Id>,
    pub connection_id: Option<Id>,
    pub selected_protocol_version: Option<i32>,
    pub destination_address: Option<String>,
    pub client_offer_sdp: Option<WebRtcSessionDescription>,
    pub channel: C,
}

impl<C: WebRtcDataChannel> ProxySession<C> {
    pub fn new(kind: PairingKind, personal_compartment_id: Option<Id>, channel: C) -> Self {
        Self {
            state: ProxySessionState::Idle,
            kind,
            personal_compartment_id,
            connection_id: None,
            selected_protocol_version: None,
            destination_address: None,
            client_offer_sdp: None,
            channel,
        }
    }

    pub fn role(&self) -> Role {
        Role::Proxy
    }

    /// Build a `ProxyAnnounceRequest` and transition `Idle -> PreCheckingTactics | Announcing`.
    pub fn begin_announce(
        &mut self,
        metrics: ProxyMetrics,
        check_tactics: bool,
        pre_check_tactics: bool,
    ) -> Result<ProxyAnnounceRequest, InproxyError> {
        if self.state != ProxySessionState::Idle {
            return Err(InproxyError::InvalidStateTransition {
                from: format!("{:?}", self.state),
                event: "begin_announce",
            });
        }
        let personal_ids = match (self.kind, self.personal_compartment_id) {
            (PairingKind::Personal, Some(id)) => vec![id],
            _ => Vec::new(),
        };
        let req = ProxyAnnounceRequest {
            personal_compartment_ids: personal_ids,
            metrics: Some(metrics),
            check_tactics,
            pre_check_tactics,
        };
        req.validate()?;
        self.state = if pre_check_tactics {
            ProxySessionState::PreCheckingTactics
        } else {
            ProxySessionState::Announcing
        };
        Ok(req)
    }

    /// Handle a `ProxyAnnounceResponse` following upstream precedence:
    /// `MustUpgrade` > `Limited` > `PreCheckTactics`/`NoMatch` > protocol version check.
    pub fn handle_announce_response(
        &mut self,
        resp: &ProxyAnnounceResponse,
    ) -> Result<ProxyAnnounceOutcome, InproxyError> {
        let is_precheck = match self.state {
            ProxySessionState::PreCheckingTactics => true,
            ProxySessionState::Announcing => false,
            _ => {
                return Err(InproxyError::InvalidStateTransition {
                    from: format!("{:?}", self.state),
                    event: "handle_announce_response",
                });
            }
        };

        if resp.must_upgrade {
            self.state = ProxySessionState::MustUpgrade;
            return Err(InproxyError::MustUpgrade);
        }
        if resp.limited {
            self.state = ProxySessionState::Failed;
            return Err(InproxyError::Limited);
        }
        if is_precheck {
            if !resp.no_match {
                self.state = ProxySessionState::Failed;
                return Err(InproxyError::Validation(
                    "PreCheckTactics response must set NoMatch".into(),
                ));
            }
            self.state = ProxySessionState::Closed;
            return Ok(ProxyAnnounceOutcome::TacticsPrecheckComplete {
                tactics_payload: resp.tactics_payload.clone(),
            });
        }
        if resp.no_match {
            self.state = ProxySessionState::Closed;
            return Err(InproxyError::NoMatch);
        }
        if resp.selected_protocol_version < PROTOCOL_VERSION_1
            || (resp.use_media_streams && resp.selected_protocol_version < PROTOCOL_VERSION_2)
            || resp.selected_protocol_version > LATEST_PROTOCOL_VERSION
        {
            self.state = ProxySessionState::Failed;
            return Err(InproxyError::InvalidProtocolVersion(
                resp.selected_protocol_version,
            ));
        }

        let (sanitized_offer, _) = validate_and_filter_sdp(
            &resp.client_offer_sdp,
            SdpValidationPolicy::for_client_offer(self.kind == PairingKind::Personal),
        )?;

        self.connection_id = Some(resp.connection_id);
        self.selected_protocol_version = Some(resp.selected_protocol_version);
        self.destination_address = Some(resp.destination_address.clone());
        self.client_offer_sdp = Some(sanitized_offer);
        self.state = ProxySessionState::Matched;

        Ok(ProxyAnnounceOutcome::Matched {
            connection_id: resp.connection_id,
            selected_protocol_version: resp.selected_protocol_version,
            destination_address: resp.destination_address.clone(),
        })
    }

    /// Generate answer SDP via the injected [`WebRtcDataChannel`] and build `ProxyAnswerRequest`.
    pub fn build_answer_request(
        &mut self,
        dtls_fingerprint: String,
    ) -> Result<ProxyAnswerRequest, InproxyError> {
        if self.state != ProxySessionState::Matched {
            return Err(InproxyError::InvalidStateTransition {
                from: format!("{:?}", self.state),
                event: "build_answer_request",
            });
        }
        let conn_id = self.connection_id.expect("matched sets connection_id");
        let offer = self
            .client_offer_sdp
            .as_ref()
            .expect("matched sets client_offer_sdp");

        let answer_sdp = self.channel.create_answer(offer)?;
        let (sanitized_answer, metrics) = validate_and_filter_sdp(
            &answer_sdp,
            SdpValidationPolicy::for_proxy_answer(self.kind == PairingKind::Personal),
        )?;

        self.state = ProxySessionState::Answering;
        Ok(ProxyAnswerRequest {
            connection_id: conn_id,
            proxy_answer_sdp: sanitized_answer,
            ice_candidate_types: metrics.candidate_types,
            answer_error: String::new(),
            proxy_dtls_fingerprint: dtls_fingerprint,
        })
    }

    /// Handle `ProxyAnswerResponse`: if `NoAwaitingClient`, cleanly close (`proxy.go:1619-1623`).
    pub fn handle_answer_response(
        &mut self,
        resp: &ProxyAnswerResponse,
    ) -> Result<bool, InproxyError> {
        if self.state != ProxySessionState::Answering {
            return Err(InproxyError::InvalidStateTransition {
                from: format!("{:?}", self.state),
                event: "handle_answer_response",
            });
        }
        if resp.no_awaiting_client {
            self.channel.close();
            self.state = ProxySessionState::Closed;
            return Ok(false);
        }
        self.state = ProxySessionState::AwaitingReady;
        Ok(true)
    }

    /// Wait for the underlying channel to become ready and enter `Relaying`.
    pub fn await_ready(&mut self) -> Result<(), InproxyError> {
        if self.state != ProxySessionState::AwaitingReady {
            return Err(InproxyError::InvalidStateTransition {
                from: format!("{:?}", self.state),
                event: "await_ready",
            });
        }
        let conn_id = self.connection_id.expect("connection_id set");
        self.channel.await_ready_to_proxy(conn_id)?;
        self.state = ProxySessionState::Relaying;
        Ok(())
    }

    pub fn close(&mut self) {
        self.channel.close();
        self.state = ProxySessionState::Closed;
    }
}

/// Lifecycle state of a single client in-proxy dial session (`client.go:dialClientWebRTCConn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientSessionState {
    Idle,
    Offering,
    AwaitingReady,
    Relaying,
    Closed,
    MustUpgrade,
    Failed,
}

/// Client-side session state machine coordinating offer -> answer -> ready -> relay.
pub struct ClientSession<C: WebRtcDataChannel> {
    pub state: ClientSessionState,
    pub kind: PairingKind,
    pub use_media_streams: bool,
    pub connection_id: Option<Id>,
    pub selected_protocol_version: Option<i32>,
    initial_relay_packet: Option<Vec<u8>>,
    pub channel: C,
}

impl<C: WebRtcDataChannel> ClientSession<C> {
    pub fn new(kind: PairingKind, use_media_streams: bool, channel: C) -> Self {
        Self {
            state: ClientSessionState::Idle,
            kind,
            use_media_streams,
            connection_id: None,
            selected_protocol_version: None,
            initial_relay_packet: None,
            channel,
        }
    }

    pub fn role(&self) -> Role {
        Role::Client
    }

    /// Generate offer SDP via [`WebRtcDataChannel`], validate, and build `ClientOfferRequest`.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_offer(
        &mut self,
        metrics: ClientMetrics,
        common_compartment_ids: Vec<Id>,
        personal_compartment_ids: Vec<Id>,
        root_obfuscation_secret: ObfuscationSecret,
        traffic_shaping: Option<TrafficShapingParameters>,
        packed_server_entry: Vec<u8>,
        network_protocol: NetworkProtocol,
        destination_address: String,
    ) -> Result<ClientOfferRequest, InproxyError> {
        if self.state != ClientSessionState::Idle {
            return Err(InproxyError::InvalidStateTransition {
                from: format!("{:?}", self.state),
                event: "begin_offer",
            });
        }
        let offer_sdp = self.channel.create_offer()?;
        let (sanitized_offer, sdp_metrics) = validate_and_filter_sdp(
            &offer_sdp,
            SdpValidationPolicy::for_client_offer(self.kind == PairingKind::Personal),
        )?;
        let req = ClientOfferRequest {
            metrics: Some(metrics),
            common_compartment_ids,
            personal_compartment_ids,
            client_offer_sdp: sanitized_offer,
            ice_candidate_types: sdp_metrics.candidate_types,
            client_root_obfuscation_secret: root_obfuscation_secret,
            do_dtls_randomization: true,
            traffic_shaping_parameters: traffic_shaping,
            packed_destination_server_entry: packed_server_entry,
            network_protocol,
            destination_address,
            use_media_streams: self.use_media_streams,
        };
        req.validate()?;
        self.state = ClientSessionState::Offering;
        Ok(req)
    }

    /// Apply `ClientOfferResponse` following upstream precedence (`MustUpgrade > Limited > NoMatch`),
    /// validate protocol version and answer SDP, and apply remote SDP to channel.
    pub fn handle_offer_response(
        &mut self,
        resp: &ClientOfferResponse,
    ) -> Result<Id, InproxyError> {
        if self.state != ClientSessionState::Offering {
            return Err(InproxyError::InvalidStateTransition {
                from: format!("{:?}", self.state),
                event: "handle_offer_response",
            });
        }
        if resp.must_upgrade {
            self.state = ClientSessionState::MustUpgrade;
            return Err(InproxyError::MustUpgrade);
        }
        if resp.limited {
            self.state = ClientSessionState::Failed;
            return Err(InproxyError::Limited);
        }
        if resp.no_match {
            self.state = ClientSessionState::Failed;
            return Err(InproxyError::NoMatch);
        }
        if resp.selected_protocol_version < PROTOCOL_VERSION_1
            || (self.use_media_streams && resp.selected_protocol_version < PROTOCOL_VERSION_2)
            || resp.selected_protocol_version > LATEST_PROTOCOL_VERSION
        {
            self.state = ClientSessionState::Failed;
            return Err(InproxyError::InvalidProtocolVersion(
                resp.selected_protocol_version,
            ));
        }
        let (sanitized_answer, _) = validate_and_filter_sdp(
            &resp.proxy_answer_sdp,
            SdpValidationPolicy::for_proxy_answer(self.kind == PairingKind::Personal),
        )?;
        self.channel.set_remote_answer(&sanitized_answer)?;
        self.connection_id = Some(resp.connection_id);
        self.selected_protocol_version = Some(resp.selected_protocol_version);
        self.initial_relay_packet = if resp.relay_packet_to_server.is_empty() {
            None
        } else {
            Some(resp.relay_packet_to_server.clone())
        };
        self.state = ClientSessionState::AwaitingReady;
        Ok(resp.connection_id)
    }

    /// Consume the initial broker->server relay packet once (`client.go:220-228`).
    pub fn take_initial_relay_packet(&mut self) -> Option<Vec<u8>> {
        self.initial_relay_packet.take()
    }

    pub fn await_ready(&mut self) -> Result<(), InproxyError> {
        if self.state != ClientSessionState::AwaitingReady {
            return Err(InproxyError::InvalidStateTransition {
                from: format!("{:?}", self.state),
                event: "await_ready",
            });
        }
        let conn_id = self.connection_id.expect("connection_id set");
        self.channel.await_ready_to_proxy(conn_id)?;
        self.state = ClientSessionState::Relaying;
        Ok(())
    }

    pub fn close(&mut self) {
        self.channel.close();
        self.state = ClientSessionState::Closed;
    }
}

/// Helper returning UNIX timestamp in seconds.
pub fn unix_secs(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_id(seed: u8) -> Id {
        let mut b = [0u8; 32];
        for (i, slot) in b.iter_mut().enumerate() {
            *slot = seed.wrapping_add(i as u8);
        }
        Id(b)
    }

    fn sample_secret(seed: u8) -> ObfuscationSecret {
        let mut b = [0u8; 32];
        for (i, slot) in b.iter_mut().enumerate() {
            *slot = seed ^ (i as u8);
        }
        ObfuscationSecret(b)
    }

    #[test]
    fn id_base64_and_constant_time_equality() {
        let id = sample_id(7);
        let b64 = id.to_base64();
        let decoded = Id::from_base64(&b64).unwrap();
        assert_eq!(id, decoded);
        assert!(!id.is_zero());
        assert!(Id::ZERO.is_zero());
        assert!(matches!(
            Id::from_base64("AAAA"),
            Err(InproxyError::InvalidIdLength(3))
        ));
    }

    #[test]
    fn protocol_version_negotiation_matrix() {
        assert_eq!(negotiate_protocol_version(1, 2, false), Some(1));
        assert_eq!(negotiate_protocol_version(2, 1, false), Some(1));
        assert_eq!(negotiate_protocol_version(2, 2, false), Some(2));
        assert_eq!(negotiate_protocol_version(2, 2, true), Some(2));
        assert_eq!(negotiate_protocol_version(1, 2, true), None);
        assert_eq!(negotiate_protocol_version(0, 2, false), None);
        // Highest mutually supported version (clamped to LATEST), not None when
        // the client advertises a newer version than the proxy.
        assert_eq!(negotiate_protocol_version(2, 3, false), Some(2));
        assert_eq!(negotiate_protocol_version(3, 3, false), Some(2));
        assert_eq!(negotiate_protocol_version(2, 3, true), Some(2));
        assert_eq!(negotiate_protocol_version(1, 3, true), None);
    }

    #[test]
    fn proxy_announce_and_response_cbor_record_round_trip() {
        let req = ProxyAnnounceRequest {
            personal_compartment_ids: vec![sample_id(1)],
            metrics: Some(ProxyMetrics {
                base_api_parameters: vec![1, 2, 3],
                protocol_version: LATEST_PROTOCOL_VERSION,
                nat_type: NatType::RESTRICTED_CONE,
                port_mapping_types: vec![PortMappingType::UPnP],
                max_common_clients: 10,
                connecting_clients: 1,
                connected_clients: 2,
                limit_upstream_bytes_per_second: 1_000_000,
                limit_downstream_bytes_per_second: 2_000_000,
                peak_upstream_bytes_per_second: 500_000,
                peak_downstream_bytes_per_second: 750_000,
                max_personal_clients: 4,
            }),
            check_tactics: true,
            pre_check_tactics: false,
        };
        let wire = req.encode().unwrap();
        assert_eq!(peek_record_type(&wire).unwrap(), RecordType::ApiProxyAnnounceRequest);
        let decoded = ProxyAnnounceRequest::decode(&wire).unwrap();
        assert_eq!(decoded, req);

        // Wrong record type rejected cleanly.
        assert!(matches!(
            ClientOfferRequest::decode(&wire),
            Err(InproxyError::UnexpectedRecordType {
                expected: RecordType::ApiClientOfferRequest,
                actual: RecordType::ApiProxyAnnounceRequest
            })
        ));

        let resp = ProxyAnnounceResponse {
            tactics_payload: vec![0xaa, 0xbb],
            limited: false,
            no_match: false,
            connection_id: sample_id(9),
            selected_protocol_version: PROTOCOL_VERSION_2,
            client_offer_sdp: WebRtcSessionDescription {
                sdp_type: SdpType::Offer,
                sdp: "v=0\r\n".into(),
            },
            client_root_obfuscation_secret: sample_secret(0x55),
            do_dtls_randomization: true,
            traffic_shaping_parameters: Some(TrafficShapingParameters {
                min_padded_messages: 1,
                max_padded_messages: 5,
                min_padding_size: 16,
                max_padding_size: 256,
                min_decoy_messages: 0,
                max_decoy_messages: 2,
                min_decoy_size: 1,
                max_decoy_size: 128,
                decoy_message_probability: 0.25,
            }),
            network_protocol: NetworkProtocol::Udp,
            destination_address: "198.51.100.10:443".into(),
            must_upgrade: false,
            use_media_streams: true,
            client_region: "US".into(),
        };
        let wire_resp = resp.encode().unwrap();
        assert_eq!(ProxyAnnounceResponse::decode(&wire_resp).unwrap(), resp);
    }

    #[test]
    fn client_offer_answer_relay_and_session_records_round_trip() {
        let offer = ClientOfferRequest {
            metrics: Some(ClientMetrics {
                base_api_parameters: vec![9, 8, 7],
                protocol_version: PROTOCOL_VERSION_2,
                nat_type: NatType::SYMMETRIC,
                port_mapping_types: vec![PortMappingType::None],
            }),
            common_compartment_ids: vec![sample_id(3), sample_id(4)],
            personal_compartment_ids: vec![],
            client_offer_sdp: WebRtcSessionDescription {
                sdp_type: SdpType::Offer,
                sdp: "v=0\r\n".into(),
            },
            ice_candidate_types: vec![IceCandidateType::ServerReflexive],
            client_root_obfuscation_secret: sample_secret(0x22),
            do_dtls_randomization: true,
            traffic_shaping_parameters: None,
            packed_destination_server_entry: vec![0x01, 0x02],
            network_protocol: NetworkProtocol::Tcp,
            destination_address: "203.0.113.5:8080".into(),
            use_media_streams: false,
        };
        assert_eq!(
            ClientOfferRequest::decode(&offer.encode().unwrap()).unwrap(),
            offer
        );

        let offer_resp = ClientOfferResponse {
            limited: false,
            no_match: false,
            connection_id: sample_id(10),
            selected_protocol_version: PROTOCOL_VERSION_1,
            proxy_answer_sdp: WebRtcSessionDescription {
                sdp_type: SdpType::Answer,
                sdp: "v=0\r\n".into(),
            },
            relay_packet_to_server: vec![0x10, 0x20, 0x30],
            must_upgrade: false,
        };
        assert_eq!(
            ClientOfferResponse::decode(&offer_resp.encode().unwrap()).unwrap(),
            offer_resp
        );

        let ans_req = ProxyAnswerRequest {
            connection_id: sample_id(10),
            proxy_answer_sdp: offer_resp.proxy_answer_sdp.clone(),
            ice_candidate_types: vec![IceCandidateType::Host],
            answer_error: String::new(),
            proxy_dtls_fingerprint: "chrome-120".into(),
        };
        assert_eq!(
            ProxyAnswerRequest::decode(&ans_req.encode().unwrap()).unwrap(),
            ans_req
        );

        let ans_resp = ProxyAnswerResponse {
            no_awaiting_client: true,
        };
        assert_eq!(
            ProxyAnswerResponse::decode(&ans_resp.encode().unwrap()).unwrap(),
            ans_resp
        );

        let relay_req = ClientRelayedPacketRequest {
            connection_id: sample_id(10),
            packet_from_server: vec![0xca, 0xfe],
        };
        assert_eq!(
            ClientRelayedPacketRequest::decode(&relay_req.encode().unwrap()).unwrap(),
            relay_req
        );

        let relay_resp = ClientRelayedPacketResponse {
            packet_to_server: vec![0xba, 0xbe],
        };
        assert_eq!(
            ClientRelayedPacketResponse::decode(&relay_resp.encode().unwrap()).unwrap(),
            relay_resp
        );

        let sess_pkt = SessionPacket {
            session_id: sample_id(11),
            nonce: 42,
            payload: vec![1, 2, 3, 4],
            reset_session_token: vec![5, 6],
        };
        assert_eq!(
            SessionPacket::decode(&sess_pkt.encode().unwrap()).unwrap(),
            sess_pkt
        );

        let rt = SessionRoundTrip {
            round_trip_id: sample_id(12),
            payload: vec![7, 8, 9],
        };
        assert_eq!(
            SessionRoundTrip::decode(&rt.encode().unwrap()).unwrap(),
            rt
        );
    }

    #[test]
    fn record_preamble_rejects_bad_version_and_length_mismatch() {
        let mut wire = ProxyAnswerResponse {
            no_awaiting_client: false,
        }
        .encode()
        .unwrap();
        wire[0] = 99;
        assert_eq!(
            ProxyAnswerResponse::decode(&wire).unwrap_err(),
            InproxyError::InvalidRecordVersion(99)
        );

        let mut wire = ProxyAnswerResponse {
            no_awaiting_client: true,
        }
        .encode()
        .unwrap();
        wire.push(0x00);
        assert!(matches!(
            ProxyAnswerResponse::decode(&wire),
            Err(InproxyError::RecordLengthMismatch { .. })
        ));
    }

    #[test]
    fn session_packet_obfuscation_round_trip_and_anti_replay() {
        let root = sample_secret(0x77);
        let (init_send, init_recv) = derive_session_packet_secrets(&root, true);
        let (resp_send, resp_recv) = derive_session_packet_secrets(&root, false);
        assert_eq!(init_send, resp_recv);
        assert_eq!(resp_send, init_recv);
        assert_ne!(init_send, init_recv);

        let now = 1_700_000_000i64;
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let payload = b"hello broker";
        let obf = obfuscate_session_packet(&init_send, true, nonce, now, 17, payload).unwrap();

        let mut tracker = ReplayTracker::new();
        let plain =
            deobfuscate_session_packet(&resp_recv, false, Some(&mut tracker), now + 5, &obf)
                .unwrap();
        assert_eq!(plain, payload);

        // Replay must be rejected.
        assert!(matches!(
            deobfuscate_session_packet(&resp_recv, false, Some(&mut tracker), now + 5, &obf),
            Err(InproxyError::ReplayAnomaly(_))
        ));

        // Stale timestamp outside +/- 300s window must be rejected.
        let nonce2 = [2; 12];
        let stale =
            obfuscate_session_packet(&init_send, true, nonce2, now - 400, 0, payload).unwrap();
        assert!(matches!(
            deobfuscate_session_packet(&resp_recv, false, Some(&mut tracker), now, &stale),
            Err(InproxyError::ReplayAnomaly(_))
        ));

        // Responder -> initiator packet (no timestamp).
        let reply = obfuscate_session_packet(&resp_send, false, [3; 12], 0, 8, b"ok").unwrap();
        let dec_reply = deobfuscate_session_packet(&init_recv, true, None, 0, &reply).unwrap();
        assert_eq!(dec_reply, b"ok");

        // Extreme authenticated timestamps are rejected by saturating window math
        // instead of panicking on i64 overflow.
        let extreme = obfuscate_session_packet(
            &init_send,
            true,
            [4; 12],
            i64::MAX,
            0,
            payload,
        )
        .unwrap();
        assert!(matches!(
            deobfuscate_session_packet(&resp_recv, false, Some(&mut tracker), now, &extreme),
            Err(InproxyError::ReplayAnomaly(_))
        ));
    }

    #[test]
    fn sdp_filter_rejects_expanded_bogon_and_mapped_probe_table() {
        let probes = [
            ("0.0.0.1", true),
            ("240.0.0.1", true),
            ("198.18.0.1", true),
            ("192.0.0.1", true),
            ("192.0.2.1", true),
            ("198.51.100.1", true),
            ("203.0.113.1", true),
            ("::ffff:10.0.0.1", true),
            ("::ffff:0.0.0.1", true),
            ("2001:db8::1", true),
            ("2002:7f00:1::1", true),
            ("2002:0a00:1::1", true),
            ("64:ff9b::10.0.0.1", true),
            ("1.1.1.1", false),
            ("2001:4860:4860::8888", false),
        ];
        for (addr, expect_rejected) in probes {
            let ip: IpAddr = addr.parse().unwrap();
            let (is_bogon, is_private) = is_bogon_or_private(ip);
            assert_eq!(
                is_bogon || is_private,
                expect_rejected,
                "probe {addr} classification: bogon={is_bogon} private={is_private}"
            );
        }
    }

    #[test]
    fn sdp_validation_scrubs_raddr_and_filters_private_and_bogon() {
        let raw_sdp = WebRtcSessionDescription {
            sdp_type: SdpType::Offer,
            sdp: concat!(
                "v=0\r\n",
                "o=- 1 2 IN IP4 127.0.0.1\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "a=ice-ufrag:abcd\r\n",
                "a=ice-pwd:0123456789abcdef012345\r\n",
                "a=fingerprint:sha-256 11:22:33\r\n",
                "a=candidate:1 1 udp 100 127.0.0.1 1000 typ host\r\n",
                "a=candidate:2 1 udp 100 192.168.1.5 1001 typ host\r\n",
                "a=candidate:3 1 udp 100 1.1.1.1 1002 typ srflx raddr 10.0.0.2 rport 54321\r\n",
                "a=candidate:4 1 udp 100 2001:4860:4860::8888 1003 typ srflx raddr fd00::1 rport 54322\r\n",
            )
            .into(),
        };

        // Common mode drops loopback (bogon) & 192.168.1.5 (private), scrubs raddr for v4 and v6.
        let (filtered, metrics) =
            validate_and_filter_sdp(&raw_sdp, SdpValidationPolicy::for_client_offer(false))
                .unwrap();
        assert_eq!(metrics.ice_candidate_count, 2);
        assert!(metrics.has_ipv4);
        assert!(metrics.has_ipv6);
        assert!(!metrics.has_private_ip);
        assert!(filtered.sdp.contains("raddr 0.0.0.0 rport 9"));
        assert!(filtered.sdp.contains("raddr :: rport 9"));
        assert!(!filtered.sdp.contains("192.168.1.5"));
        assert!(!filtered.sdp.contains("127.0.0.1 1000"));

        // Disable IPv6 drops the IPv6 candidate.
        let mut no_v6_policy = SdpValidationPolicy::for_client_offer(false);
        no_v6_policy.disable_ipv6 = true;
        let (filtered_v4, v4_metrics) = validate_and_filter_sdp(&raw_sdp, no_v6_policy).unwrap();
        assert_eq!(v4_metrics.ice_candidate_count, 1);
        assert!(!v4_metrics.has_ipv6);
        assert!(!filtered_v4.sdp.contains("2001:4860"));

        // Personal mode keeps RFC 1918 private IP but still drops loopback bogon.
        let (personal, pmetrics) =
            validate_and_filter_sdp(&raw_sdp, SdpValidationPolicy::for_client_offer(true)).unwrap();
        assert_eq!(pmetrics.ice_candidate_count, 3);
        assert!(pmetrics.has_private_ip);
        assert!(personal.sdp.contains("192.168.1.5"));

        // Proxy answer requires at least one candidate.
        let empty_cand_answer = WebRtcSessionDescription {
            sdp_type: SdpType::Answer,
            sdp: concat!(
                "v=0\r\n",
                "o=- 1 2 IN IP4 127.0.0.1\r\n",
                "s=-\r\n",
                "t=0 0\r\n",
                "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
                "a=ice-ufrag:abcd\r\n",
                "a=ice-pwd:0123456789abcdef012345\r\n",
                "a=fingerprint:sha-256 11:22:33\r\n",
                "a=candidate:1 1 udp 100 127.0.0.1 1000 typ host\r\n",
            )
            .into(),
        };
        assert!(matches!(
            validate_and_filter_sdp(&empty_cand_answer, SdpValidationPolicy::for_proxy_answer(false)),
            Err(InproxyError::InvalidSdp(_))
        ));
    }

    #[test]
    fn nat_matrix_and_pairing_matcher_preferences() {
        assert!(NatType::FULL_CONE.compatible(NatType::SYMMETRIC));
        assert!(NatType::FULL_CONE.is_preferred_match(NatType::SYMMETRIC));
        assert!(!NatType::SYMMETRIC.compatible(NatType::SYMMETRIC));
        assert!(!NatType::PORT_RESTRICTED_CONE.compatible(NatType::SYMMETRIC));
        assert!(NatType::PORT_RESTRICTED_CONE.compatible(NatType::PORT_RESTRICTED_CONE));

        let now = UNIX_EPOCH + Duration::from_secs(1_000_000);
        let comp = sample_id(99);
        let mut matcher = PairingMatcher::new();

        // Proxy 1: symmetric (cannot match symmetric client).
        matcher.enqueue_proxy(QueuedProxy {
            proxy_id: sample_id(1),
            props: MatchProperties {
                protocol_version: 2,
                common_compartment_ids: vec![comp],
                personal_compartment_ids: vec![],
                country: "DE".into(),
                asn: "1234".into(),
                network_type: NetworkType::WiFi,
                nat_type: NatType::SYMMETRIC,
                port_mapping_types: vec![PortMappingType::None],
                use_media_streams: false,
            },
            expires_at: now + Duration::from_secs(60),
        });
        // Proxy 2: full cone but same country+ASN as client (must be skipped in common mode).
        matcher.enqueue_proxy(QueuedProxy {
            proxy_id: sample_id(2),
            props: MatchProperties {
                protocol_version: 2,
                common_compartment_ids: vec![comp],
                personal_compartment_ids: vec![],
                country: "IR".into(),
                asn: "9999".into(),
                network_type: NetworkType::Wired,
                nat_type: NatType::FULL_CONE,
                port_mapping_types: vec![],
                use_media_streams: false,
            },
            expires_at: now + Duration::from_secs(60),
        });
        // Proxy 3: port-mapping available => effective FULL_CONE, different country.
        matcher.enqueue_proxy(QueuedProxy {
            proxy_id: sample_id(3),
            props: MatchProperties {
                protocol_version: 2,
                common_compartment_ids: vec![comp],
                personal_compartment_ids: vec![],
                country: "US".into(),
                asn: "5555".into(),
                network_type: NetworkType::Wired,
                nat_type: NatType::SYMMETRIC,
                port_mapping_types: vec![PortMappingType::UPnP],
                use_media_streams: false,
            },
            expires_at: now + Duration::from_secs(60),
        });

        let client = QueuedClient {
            client_id: sample_id(50),
            props: MatchProperties {
                protocol_version: 2,
                common_compartment_ids: vec![comp],
                personal_compartment_ids: vec![],
                country: "IR".into(),
                asn: "9999".into(),
                network_type: NetworkType::Mobile,
                nat_type: NatType::UNKNOWN, // effective MOBILE_NETWORK (strictly limited)
                port_mapping_types: vec![],
                use_media_streams: false,
            },
            expires_at: now + Duration::from_secs(10),
        };

        let outcome = matcher.match_client(&client, now).unwrap();
        assert_eq!(outcome.proxy_id, sample_id(3));
        assert_eq!(outcome.selected_protocol_version, 2);
        assert!(outcome.preferred_nat_match);
    }

    #[test]
    fn announce_backoff_policy_escalation_and_reset() {
        let policy = AnnounceBackoffPolicy {
            base_delay: Duration::from_secs(1),
            max_backoff_delay: Duration::from_secs(8),
            jitter_fraction: 0.0,
        };
        let mut st = AnnounceBackoffState::default();
        let t0 = UNIX_EPOCH + Duration::from_secs(100);

        // First backoff failure: delay = 1s, factor escalates 1 -> 2.
        let d1 = st.record_failure(&policy, t0, true, 0.0);
        assert_eq!(d1, Duration::from_secs(1));
        assert_eq!(st.failure_delay_factor, 2);

        // Concurrent failure during active window does NOT escalate factor again.
        let d_mid = st.record_failure(&policy, t0 + Duration::from_millis(200), true, 0.0);
        assert_eq!(st.failure_delay_factor, 2);
        assert_eq!(d_mid, Duration::from_secs(2));

        // After window expires, next failure escalates factor 2 -> 4.
        let t1 = t0 + Duration::from_secs(3);
        let d2 = st.record_failure(&policy, t1, true, 0.0);
        assert_eq!(d2, Duration::from_secs(2));
        assert_eq!(st.failure_delay_factor, 4);

        // Non-backoff error (NoMatch) resets factor to 1 without shortening active window.
        let d_nomatch = st.record_failure(&policy, t1 + Duration::from_millis(500), false, 0.0);
        assert_eq!(st.failure_delay_factor, 1);
        assert_eq!(d_nomatch, Duration::from_millis(1500));

        // Success resets factor to 1.
        st.failure_delay_factor = 8;
        st.record_success();
        assert_eq!(st.failure_delay_factor, 1);
    }

    #[test]
    fn end_to_end_client_and_proxy_state_machines_with_fake_webrtc() {
        // Non-bogon synthetic IPs (never dialed, per upstream sdp_test.go).
        let (client_ch, proxy_ch) = FakeWebRtcChannel::pair("1.1.1.1", "8.8.8.8");
        let mut client = ClientSession::new(PairingKind::Common, false, client_ch);
        let mut proxy = ProxySession::new(PairingKind::Common, None, proxy_ch);
        let comp = sample_id(77);
        let conn_id = sample_id(88);
        let secret = sample_secret(0x42);

        // 1. Proxy announces.
        let announce_req = proxy
            .begin_announce(
                ProxyMetrics {
                    protocol_version: 2,
                    nat_type: NatType::FULL_CONE,
                    max_common_clients: 5,
                    ..Default::default()
                },
                false,
                false,
            )
            .unwrap();
        assert_eq!(proxy.state, ProxySessionState::Announcing);
        let announce_wire = announce_req.encode().unwrap();
        assert_eq!(
            ProxyAnnounceRequest::decode(&announce_wire).unwrap(),
            announce_req
        );

        // 2. Client prepares offer.
        let offer_req = client
            .begin_offer(
                ClientMetrics {
                    protocol_version: 2,
                    nat_type: NatType::SYMMETRIC,
                    ..Default::default()
                },
                vec![comp],
                vec![],
                secret,
                None,
                vec![0xde, 0xad],
                NetworkProtocol::Tcp,
                "198.51.100.20:443".into(),
            )
            .unwrap();
        assert_eq!(client.state, ClientSessionState::Offering);

        // 3. Broker matches and delivers ProxyAnnounceResponse.
        let announce_resp = ProxyAnnounceResponse {
            connection_id: conn_id,
            selected_protocol_version: 2,
            client_offer_sdp: offer_req.client_offer_sdp.clone(),
            client_root_obfuscation_secret: secret,
            do_dtls_randomization: true,
            network_protocol: NetworkProtocol::Tcp,
            destination_address: offer_req.destination_address.clone(),
            ..Default::default()
        };
        let matched = proxy.handle_announce_response(&announce_resp).unwrap();
        assert!(matches!(matched, ProxyAnnounceOutcome::Matched { .. }));
        assert_eq!(proxy.state, ProxySessionState::Matched);

        // 4. Proxy creates answer and sends ProxyAnswerRequest.
        let answer_req = proxy.build_answer_request("firefox-125".into()).unwrap();
        assert_eq!(proxy.state, ProxySessionState::Answering);
        let awaiting = proxy
            .handle_answer_response(&ProxyAnswerResponse {
                no_awaiting_client: false,
            })
            .unwrap();
        assert!(awaiting);
        assert_eq!(proxy.state, ProxySessionState::AwaitingReady);

        // 5. Broker delivers ClientOfferResponse to client.
        let offer_resp = ClientOfferResponse {
            connection_id: conn_id,
            selected_protocol_version: 2,
            proxy_answer_sdp: answer_req.proxy_answer_sdp.clone(),
            relay_packet_to_server: vec![0xaa, 0xbb, 0xcc],
            ..Default::default()
        };
        assert_eq!(client.handle_offer_response(&offer_resp).unwrap(), conn_id);
        assert_eq!(
            client.take_initial_relay_packet().as_deref(),
            Some(&[0xaa, 0xbb, 0xcc][..])
        );
        assert_eq!(client.take_initial_relay_packet(), None);

        // 6. Both become ready and exchange frames over the fake WebRTC data channel.
        client.await_ready().unwrap();
        proxy.await_ready().unwrap();
        assert_eq!(client.state, ClientSessionState::Relaying);
        assert_eq!(proxy.state, ProxySessionState::Relaying);

        client.channel.send(b"client->proxy").unwrap();
        assert_eq!(
            proxy.channel.recv().unwrap().as_deref(),
            Some(&b"client->proxy"[..])
        );
        proxy.channel.send(b"proxy->client").unwrap();
        assert_eq!(
            client.channel.recv().unwrap().as_deref(),
            Some(&b"proxy->client"[..])
        );

        client.close();
        proxy.close();
        assert_eq!(client.state, ClientSessionState::Closed);
        assert_eq!(proxy.state, ProxySessionState::Closed);
    }

    #[test]
    fn state_machines_enforce_must_upgrade_precedence_and_invalid_transitions() {
        // Non-bogon synthetic IPs (never dialed, per upstream sdp_test.go).
        let (client_ch, proxy_ch) = FakeWebRtcChannel::pair("1.1.1.1", "8.8.8.8");
        let mut client = ClientSession::new(PairingKind::Common, false, client_ch);
        let mut proxy = ProxySession::new(PairingKind::Common, None, proxy_ch);

        // Invalid transition before begin_offer.
        assert!(matches!(
            client.await_ready(),
            Err(InproxyError::InvalidStateTransition { .. })
        ));

        // PreCheckTactics must receive NoMatch.
        proxy
            .begin_announce(
                ProxyMetrics {
                    protocol_version: 2,
                    ..Default::default()
                },
                false,
                true,
            )
            .unwrap();
        assert_eq!(proxy.state, ProxySessionState::PreCheckingTactics);
        let pre = proxy
            .handle_announce_response(&ProxyAnnounceResponse {
                no_match: true,
                tactics_payload: vec![1, 2, 3],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            pre,
            ProxyAnnounceOutcome::TacticsPrecheckComplete {
                tactics_payload: vec![1, 2, 3]
            }
        );

        // MustUpgrade beats Limited and NoMatch on client side.
        client
            .begin_offer(
                ClientMetrics {
                    protocol_version: 2,
                    ..Default::default()
                },
                vec![sample_id(1)],
                vec![],
                sample_secret(1),
                None,
                vec![],
                NetworkProtocol::Tcp,
                "198.51.100.1:443".into(),
            )
            .unwrap();
        let err = client
            .handle_offer_response(&ClientOfferResponse {
                must_upgrade: true,
                limited: true,
                no_match: true,
                ..Default::default()
            })
            .unwrap_err();
        assert_eq!(err, InproxyError::MustUpgrade);
        assert_eq!(client.state, ClientSessionState::MustUpgrade);
    }

    #[test]
    fn validation_rejects_bad_compartments_and_traffic_shaping_bounds() {
        // Proxy with >1 personal compartment ID is rejected.
        let bad_proxy_req = ProxyAnnounceRequest {
            personal_compartment_ids: vec![sample_id(1), sample_id(2)],
            metrics: Some(ProxyMetrics {
                protocol_version: 2,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            bad_proxy_req.validate(),
            Err(InproxyError::Validation(_))
        ));

        // Client specifying both common and personal compartment IDs is rejected.
        let bad_client_req = ClientOfferRequest {
            metrics: Some(ClientMetrics {
                protocol_version: 2,
                ..Default::default()
            }),
            common_compartment_ids: vec![sample_id(1)],
            personal_compartment_ids: vec![sample_id(2)],
            destination_address: "1.1.1.1:443".into(),
            ..Default::default()
        };
        assert!(matches!(
            bad_client_req.validate(),
            Err(InproxyError::Validation(_))
        ));

        // Client requesting media streams with protocol version 1 is rejected.
        let bad_media_req = ClientOfferRequest {
            metrics: Some(ClientMetrics {
                protocol_version: 1,
                ..Default::default()
            }),
            common_compartment_ids: vec![sample_id(1)],
            destination_address: "1.1.1.1:443".into(),
            use_media_streams: true,
            ..Default::default()
        };
        assert_eq!(
            bad_media_req.validate().unwrap_err(),
            InproxyError::InvalidProtocolVersion(1)
        );

        // TrafficShapingParameters bounds checks.
        let mut ts = TrafficShapingParameters {
            max_padded_messages: MAX_PADDED_MESSAGES + 1,
            ..Default::default()
        };
        assert!(ts.validate().is_err());
        ts.max_padded_messages = 10;
        ts.decoy_message_probability = f64::NAN;
        assert!(ts.validate().is_err());
        ts.decoy_message_probability = 1.1;
        assert!(ts.validate().is_err());
        ts.decoy_message_probability = 0.5;
        assert!(ts.validate().is_ok());
    }

    #[test]
    fn proxy_closes_cleanly_on_no_awaiting_client() {
        let (client_ch, proxy_ch) = FakeWebRtcChannel::pair("1.1.1.1", "8.8.8.8");
        let mut client = ClientSession::new(PairingKind::Common, false, client_ch);
        let mut proxy = ProxySession::new(PairingKind::Common, None, proxy_ch);
        let offer_req = client
            .begin_offer(
                ClientMetrics {
                    protocol_version: 2,
                    ..Default::default()
                },
                vec![sample_id(1)],
                vec![],
                sample_secret(9),
                None,
                vec![],
                NetworkProtocol::Tcp,
                "1.1.1.1:443".into(),
            )
            .unwrap();
        proxy
            .begin_announce(
                ProxyMetrics {
                    protocol_version: 2,
                    ..Default::default()
                },
                false,
                false,
            )
            .unwrap();
        proxy
            .handle_announce_response(&ProxyAnnounceResponse {
                connection_id: sample_id(2),
                selected_protocol_version: 2,
                client_offer_sdp: offer_req.client_offer_sdp,
                destination_address: "1.1.1.1:443".into(),
                ..Default::default()
            })
            .unwrap();
        let _ = proxy.build_answer_request("chrome".into()).unwrap();
        let should_await = proxy
            .handle_answer_response(&ProxyAnswerResponse {
                no_awaiting_client: true,
            })
            .unwrap();
        assert!(!should_await);
        assert_eq!(proxy.state, ProxySessionState::Closed);
        assert!(proxy.channel.is_closed());
    }
}

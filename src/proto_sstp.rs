//! Pure-Rust MS-SSTP (`[MS-SSTP]`) outbound and inbound implementation over PPP (`crate::ppp`).
//!
//! Security & architectural invariants (batch1 spec §0 & §4):
//! - Mandatory TLS transport (`tls.enabled: false` loud-fails on both outbound and inbound).
//! - Mandatory Crypto Binding (`[MS-SSTP] §3.2.5.2`: HLAK -> CMK -> Compound MAC) with
//!   constant-time verification (`subtle::ConstantTimeEq`) and NO skip/override switch.
//! - Zero external processes (`sstpc`/`pppd`) and zero C crypto bindings.
//! - Outbound reuses `crate::vpn::spawn_stack_udp_timeout` (`smoltcp` `QueueDevice`),
//!   resolves `server` strictly via whitelisted `BootstrapResolver` (or optional `detour`),
//!   and enforces `EgressConstraint::check_tunnel(&self.tag)` with fail-closed semantics.
//! - Inbound enforces per-session isolated `tun_packet_loop_opts`, atomic `SessionAddressPool`
//!   with RAII `IpLeaseGuard`, source-IP anti-spoofing ACL, and strict DNS 3-semantics separation.

use crate::core::{
    b_strict, is_valid_bare_host, parse_go_duration, parse_listen_ip, s_strict, u16_strict,
    u_strict_range, Addr, BoxStream, DialContext, Outbound, OutboundRef, Registry, UdpSession,
};
use crate::ppp::{
    auth::ct_eq_bytes, iid_to_link_local, ipv6_to_iid, CcpPolicy, IpcpServerConfig, LcpAuthPolicy,
    MppeKeys, PppAuthResult, PppConfig, PppCredentials, PppEngine, PppEvent, PppRole,
};
use crate::route::Router;
use crate::vpn::StackHandle;
use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};

// ============================================================================
// MS-SSTP Protocol Constants & Wire Format ([MS-SSTP])
// ============================================================================

pub const SSTP_URI: &str = "/sra_{BA195980-CD49-458b-9451-C8604AD46D71}/";
pub const SSTP_VERSION: u8 = 0x10;
pub const SSTP_FLAG_CONTROL: u8 = 0x01;
pub const SSTP_MAX_PACKET_LEN: usize = 4095;
pub const SSTP_HTTP_HEADER_MAX: usize = 16 * 1024;

pub const SSTP_MSG_CALL_CONNECT_REQUEST: u16 = 0x0001;
pub const SSTP_MSG_CALL_CONNECT_ACK: u16 = 0x0002;
pub const SSTP_MSG_CALL_CONNECT_NAK: u16 = 0x0003;
pub const SSTP_MSG_CALL_CONNECTED: u16 = 0x0004;
pub const SSTP_MSG_CALL_ABORT: u16 = 0x0005;
pub const SSTP_MSG_CALL_DISCONNECT: u16 = 0x0006;
pub const SSTP_MSG_CALL_DISCONNECT_ACK: u16 = 0x0007;
pub const SSTP_MSG_ECHO_REQUEST: u16 = 0x0008;
pub const SSTP_MSG_ECHO_RESPONSE: u16 = 0x0009;

pub const SSTP_ATTRIB_ENCAPSULATED_PROTOCOL_ID: u8 = 0x01;
pub const SSTP_ATTRIB_STATUS_INFO: u8 = 0x02;
pub const SSTP_ATTRIB_CRYPTO_BINDING: u8 = 0x03;
pub const SSTP_ATTRIB_CRYPTO_BINDING_REQ: u8 = 0x04;

pub const SSTP_ENCAPSULATED_PROTOCOL_PPP: u16 = 0x0001;

pub const CERT_HASH_PROTOCOL_SHA1: u8 = 0x01;
pub const CERT_HASH_PROTOCOL_SHA256: u8 = 0x02;
pub const CERT_HASH_PROTOCOL_BOTH: u8 = CERT_HASH_PROTOCOL_SHA1 | CERT_HASH_PROTOCOL_SHA256;

const CMK_SEED: &[u8] = b"SSTP inner method derived CMK";

const DEFAULT_SSTP_PORT: u16 = 443;
const DEFAULT_SSTP_MTU: u16 = 1400;
const MIN_SSTP_MTU: u64 = 576;
const MAX_SSTP_MTU: u64 = 1500;
const DEFAULT_KEEPALIVE_SECS: u64 = 60;
const MIN_KEEPALIVE_SECS: u64 = 10;
const MAX_KEEPALIVE_SECS: u64 = 300;
const DEFAULT_UDP_TIMEOUT_SECS: u64 = 300;
const MIN_UDP_TIMEOUT_SECS: u64 = 5;
const MAX_UDP_TIMEOUT_SECS: u64 = 3600;
const DEFAULT_MAX_SESSIONS: u16 = 256;
const MIN_MAX_SESSIONS: u64 = 1;
const MAX_MAX_SESSIONS: u64 = 4096;

const ALLOWED_OUTBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "server",
    "server_port",
    "username",
    "password",
    "auth",
    "tls",
    "mtu",
    "ipv6",
    "keepalive_interval",
    "udp_timeout",
    "detour",
];

const ALLOWED_INBOUND_KEYS: &[&str] = &[
    "type",
    "tag",
    "listen",
    "listen_port",
    "tls",
    "users",
    "auth",
    "address_pool",
    "dns",
    "dns_hijack",
    "mtu",
    "max_sessions",
    "keepalive_interval",
    "udp_timeout",
];

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

// ============================================================================
// Certificate Hash & Crypto Binding ([MS-SSTP] §3.2.5.2)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SstpHashProto {
    Sha1,
    Sha256,
}

impl SstpHashProto {
    pub fn bit(self) -> u8 {
        match self {
            Self::Sha1 => CERT_HASH_PROTOCOL_SHA1,
            Self::Sha256 => CERT_HASH_PROTOCOL_SHA256,
        }
    }

    /// Select preferred hash protocol from server's `HashProtocolBitmask`.
    /// Prefers SHA-256 (`0x02`); falls back to SHA-1 (`0x01`) only if peer omits SHA-256.
    pub fn select_from_mask(mask: u8) -> Result<Self> {
        if (mask & CERT_HASH_PROTOCOL_SHA256) != 0 {
            Ok(Self::Sha256)
        } else if (mask & CERT_HASH_PROTOCOL_SHA1) != 0 {
            Ok(Self::Sha1)
        } else {
            Err(anyhow!(
                "sstp: peer advertised unsupported crypto binding hash bitmask 0x{mask:02x}"
            ))
        }
    }

    pub fn from_single_bit(bit: u8) -> Result<Self> {
        match bit {
            CERT_HASH_PROTOCOL_SHA256 => Ok(Self::Sha256),
            CERT_HASH_PROTOCOL_SHA1 => Ok(Self::Sha1),
            other => Err(anyhow!(
                "sstp: invalid crypto binding hash protocol 0x{other:02x}"
            )),
        }
    }
}

/// SHA-256 and SHA-1 digests of the TLS server's leaf X.509 certificate (DER).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertHashes {
    pub sha256: [u8; 32],
    pub sha1: [u8; 20],
}

impl CertHashes {
    pub fn from_leaf_der(der: &[u8]) -> Result<Self> {
        if der.is_empty() {
            return Err(anyhow!("sstp: empty TLS leaf certificate DER"));
        }
        let d256 = Sha256::digest(der);
        let d1 = Sha1::digest(der);
        let mut sha256 = [0u8; 32];
        let mut sha1 = [0u8; 20];
        sha256.copy_from_slice(&d256);
        sha1.copy_from_slice(&d1);
        Ok(Self { sha256, sha1 })
    }

    /// 32-byte padded CertHash field for `SSTP_ATTRIB_CRYPTO_BINDING`.
    pub fn padded_32(&self, proto: SstpHashProto) -> [u8; 32] {
        match proto {
            SstpHashProto::Sha256 => self.sha256,
            SstpHashProto::Sha1 => {
                let mut out = [0u8; 32];
                out[..20].copy_from_slice(&self.sha1);
                out
            }
        }
    }
}

/// Derive 32-byte Higher-Layer Authentication Key (HLAK) per `[MS-SSTP] §3.2.5.2`.
///
/// - MS-CHAPv2: `client_send_key[16] || client_recv_key[16]` (identical on client and server).
/// - PAP / CHAP-MD5 (no MPPE keys): 32 zero bytes.
pub fn derive_hlak(mppe_keys: Option<&MppeKeys>) -> [u8; 32] {
    let mut hlak = [0u8; 32];
    if let Some(k) = mppe_keys {
        hlak[..16].copy_from_slice(&k.client_send_key);
        hlak[16..32].copy_from_slice(&k.client_recv_key);
    }
    hlak
}

/// Derive Compound MAC Key (CMK) per `[MS-SSTP] §3.2.5.2`.
///
/// - SHA-256: `HMAC-SHA256(HLAK, SEED || 0x20 || 0x00 || 0x01)` (32 bytes)
/// - SHA-1:   `HMAC-SHA1(HLAK, SEED || 0x14 || 0x00 || 0x01)` (20 bytes)
pub fn derive_cmk(hlak: &[u8; 32], proto: SstpHashProto) -> Vec<u8> {
    let mut input = Vec::with_capacity(CMK_SEED.len() + 3);
    input.extend_from_slice(CMK_SEED);
    match proto {
        SstpHashProto::Sha256 => {
            input.extend_from_slice(&[0x20, 0x00, 0x01]);
            let mut mac = <HmacSha256 as Mac>::new_from_slice(hlak).expect("HMAC key");
            mac.update(&input);
            mac.finalize().into_bytes().to_vec()
        }
        SstpHashProto::Sha1 => {
            input.extend_from_slice(&[0x14, 0x00, 0x01]);
            let mut mac = <HmacSha1 as Mac>::new_from_slice(hlak).expect("HMAC key");
            mac.update(&input);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn compute_compound_mac(cmk: &[u8], proto: SstpHashProto, zeroed_packet: &[u8; 112]) -> [u8; 32] {
    let mut out = [0u8; 32];
    match proto {
        SstpHashProto::Sha256 => {
            let mut mac = <HmacSha256 as Mac>::new_from_slice(cmk).expect("HMAC key");
            mac.update(zeroed_packet);
            out.copy_from_slice(&mac.finalize().into_bytes());
        }
        SstpHashProto::Sha1 => {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(cmk).expect("HMAC key");
            mac.update(zeroed_packet);
            out[..20].copy_from_slice(&mac.finalize().into_bytes());
        }
    }
    out
}

/// Build a complete 112-byte `SSTP_MSG_CALL_CONNECTED` packet with Crypto Binding MAC.
pub fn build_call_connected(
    proto: SstpHashProto,
    nonce: &[u8; 32],
    cert_hashes: &CertHashes,
    hlak: &[u8; 32],
) -> [u8; 112] {
    let mut pkt = [0u8; 112];
    // 4B SSTP common header: version=0x10, C=1, len=112 (0x0070)
    pkt[0] = SSTP_VERSION;
    pkt[1] = SSTP_FLAG_CONTROL;
    pkt[2] = 0x00;
    pkt[3] = 112;
    // 4B control header: msg_type=0x0004 (CALL_CONNECTED), num_attrs=1
    pkt[4..6].copy_from_slice(&SSTP_MSG_CALL_CONNECTED.to_be_bytes());
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
    // 104B SSTP_ATTRIB_CRYPTO_BINDING header: reserved=0, id=0x03, len=104 (0x0068)
    pkt[8] = 0x00;
    pkt[9] = SSTP_ATTRIB_CRYPTO_BINDING;
    pkt[10..12].copy_from_slice(&104u16.to_be_bytes());
    // 3B reserved (pkt[12..15] == 0), 1B HashProtocolBitmask
    pkt[15] = proto.bit();
    // 32B Nonce
    pkt[16..48].copy_from_slice(nonce);
    // 32B CertHash (padded with 12 zero bytes for SHA-1)
    pkt[48..80].copy_from_slice(&cert_hashes.padded_32(proto));
    // 32B CompoundMAC initially zeroed (pkt[80..112])
    let cmk = derive_cmk(hlak, proto);
    let compound_mac = compute_compound_mac(&cmk, proto, &pkt);
    pkt[80..112].copy_from_slice(&compound_mac);
    pkt
}

/// Strictly verify an incoming 112-byte `SSTP_MSG_CALL_CONNECTED` packet in constant time.
///
/// Verifies header structure, hash protocol bitmask, Nonce, CertHash (including zero padding
/// for SHA-1), and Compound MAC over the received packet with `[80..112]` zeroed.
/// There is NO bypass or skip switch.
pub fn verify_call_connected(
    packet: &[u8],
    expected_nonce: &[u8; 32],
    allowed_hash_mask: u8,
    cert_hashes: &CertHashes,
    hlak: &[u8; 32],
) -> Result<SstpHashProto> {
    if packet.len() != 112 {
        return Err(anyhow!(
            "sstp crypto binding: invalid CALL_CONNECTED length {} (expected 112)",
            packet.len()
        ));
    }
    if packet[0] != SSTP_VERSION || (packet[1] & SSTP_FLAG_CONTROL) == 0 {
        return Err(anyhow!("sstp crypto binding: invalid SSTP header"));
    }
    let declared_len = u16::from_be_bytes([packet[2] & 0x0F, packet[3]]) as usize;
    if declared_len != 112 {
        return Err(anyhow!(
            "sstp crypto binding: declared length {declared_len} != 112"
        ));
    }
    let msg_type = u16::from_be_bytes([packet[4], packet[5]]);
    let num_attrs = u16::from_be_bytes([packet[6], packet[7]]);
    if msg_type != SSTP_MSG_CALL_CONNECTED || num_attrs != 1 {
        return Err(anyhow!(
            "sstp crypto binding: unexpected msg_type=0x{msg_type:04x} num_attrs={num_attrs}"
        ));
    }
    let attr_id = packet[9];
    let attr_len = u16::from_be_bytes([packet[10] & 0x0F, packet[11]]) as usize;
    if attr_id != SSTP_ATTRIB_CRYPTO_BINDING || attr_len != 104 {
        return Err(anyhow!(
            "sstp crypto binding: unexpected attr_id=0x{attr_id:02x} attr_len={attr_len}"
        ));
    }
    let proto_byte = packet[15];
    let proto = SstpHashProto::from_single_bit(proto_byte)?;
    if (allowed_hash_mask & proto.bit()) == 0 {
        return Err(anyhow!(
            "sstp crypto binding: hash protocol {:?} not allowed by server mask 0x{allowed_hash_mask:02x}",
            proto
        ));
    }

    let got_nonce = &packet[16..48];
    let got_cert_hash = &packet[48..80];
    let got_mac = &packet[80..112];
    let expected_cert_hash = cert_hashes.padded_32(proto);

    let mut zeroed = [0u8; 112];
    zeroed.copy_from_slice(packet);
    zeroed[80..112].fill(0);
    let cmk = derive_cmk(hlak, proto);
    let expected_mac = compute_compound_mac(&cmk, proto, &zeroed);

    // Evaluate all three constant-time checks before branching to avoid timing oracles.
    let nonce_ok = ct_eq_bytes(got_nonce, expected_nonce);
    let cert_ok = ct_eq_bytes(got_cert_hash, &expected_cert_hash);
    let mac_ok = ct_eq_bytes(got_mac, &expected_mac);
    if !(nonce_ok && cert_ok && mac_ok) {
        return Err(anyhow!(
            "sstp crypto binding verification failed (nonce_ok={nonce_ok}, cert_ok={cert_ok}, mac_ok={mac_ok})"
        ));
    }
    Ok(proto)
}

// ============================================================================
// SSTP Control & Data Frame Codecs
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SstpFrame {
    Data(Vec<u8>),
    Control {
        msg_type: u16,
        raw_packet: Vec<u8>,
        attrs: Vec<(u8, Vec<u8>)>,
    },
}

pub fn encode_sstp_data(ppp_payload: &[u8]) -> Result<Vec<u8>> {
    let total = 4usize.checked_add(ppp_payload.len()).ok_or_else(|| {
        anyhow!("sstp data packet length overflow")
    })?;
    if total > SSTP_MAX_PACKET_LEN {
        return Err(anyhow!(
            "sstp data packet exceeds max length ({total} > {SSTP_MAX_PACKET_LEN})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(SSTP_VERSION);
    out.push(0x00); // C=0 (Data)
    out.push(((total >> 8) & 0x0F) as u8);
    out.push((total & 0xFF) as u8);
    out.extend_from_slice(ppp_payload);
    Ok(out)
}

pub fn encode_sstp_control(msg_type: u16, attrs: &[(u8, &[u8])]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&msg_type.to_be_bytes());
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    for (attr_id, data) in attrs {
        let attr_len = 4usize
            .checked_add(data.len())
            .ok_or_else(|| anyhow!("sstp attr length overflow"))?;
        if attr_len > SSTP_MAX_PACKET_LEN {
            return Err(anyhow!("sstp attr exceeds max length"));
        }
        body.push(0x00); // reserved
        body.push(*attr_id);
        body.push(((attr_len >> 8) & 0x0F) as u8);
        body.push((attr_len & 0xFF) as u8);
        body.extend_from_slice(data);
    }
    let total = 4usize + body.len();
    if total > SSTP_MAX_PACKET_LEN {
        return Err(anyhow!(
            "sstp control packet exceeds max length ({total} > {SSTP_MAX_PACKET_LEN})"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(SSTP_VERSION);
    out.push(SSTP_FLAG_CONTROL);
    out.push(((total >> 8) & 0x0F) as u8);
    out.push((total & 0xFF) as u8);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn build_call_connect_request() -> Vec<u8> {
    let proto_bytes = SSTP_ENCAPSULATED_PROTOCOL_PPP.to_be_bytes();
    encode_sstp_control(
        SSTP_MSG_CALL_CONNECT_REQUEST,
        &[(SSTP_ATTRIB_ENCAPSULATED_PROTOCOL_ID, &proto_bytes)],
    )
    .expect("14-byte CALL_CONNECT_REQUEST")
}

pub fn build_call_connect_ack(hash_mask: u8, nonce: &[u8; 32]) -> Vec<u8> {
    let mut data = [0u8; 36];
    data[3] = hash_mask;
    data[4..36].copy_from_slice(nonce);
    encode_sstp_control(
        SSTP_MSG_CALL_CONNECT_ACK,
        &[(SSTP_ATTRIB_CRYPTO_BINDING_REQ, &data)],
    )
    .expect("48-byte CALL_CONNECT_ACK")
}

pub fn build_call_abort() -> Vec<u8> {
    encode_sstp_control(SSTP_MSG_CALL_ABORT, &[]).expect("8-byte CALL_ABORT")
}

pub fn build_call_disconnect() -> Vec<u8> {
    encode_sstp_control(SSTP_MSG_CALL_DISCONNECT, &[]).expect("8-byte CALL_DISCONNECT")
}

pub fn build_call_disconnect_ack() -> Vec<u8> {
    encode_sstp_control(SSTP_MSG_CALL_DISCONNECT_ACK, &[]).expect("8-byte CALL_DISCONNECT_ACK")
}

pub fn build_echo_request() -> Vec<u8> {
    encode_sstp_control(SSTP_MSG_ECHO_REQUEST, &[]).expect("8-byte ECHO_REQUEST")
}

pub fn build_echo_response() -> Vec<u8> {
    encode_sstp_control(SSTP_MSG_ECHO_RESPONSE, &[]).expect("8-byte ECHO_RESPONSE")
}

pub fn decode_sstp_frame(raw: Vec<u8>) -> Result<SstpFrame> {
    if raw.len() < 4 {
        return Err(anyhow!("sstp: frame shorter than 4 bytes"));
    }
    if raw[0] != SSTP_VERSION {
        return Err(anyhow!(
            "sstp: unsupported version 0x{:02x} (expected 0x10)",
            raw[0]
        ));
    }
    let is_ctrl = (raw[1] & SSTP_FLAG_CONTROL) != 0;
    let len = u16::from_be_bytes([raw[2] & 0x0F, raw[3]]) as usize;
    if len < 4 || len != raw.len() {
        return Err(anyhow!(
            "sstp: invalid packet length {len} (buffer {})",
            raw.len()
        ));
    }
    if !is_ctrl {
        return Ok(SstpFrame::Data(raw[4..].to_vec()));
    }
    if raw.len() < 8 {
        return Err(anyhow!(
            "sstp: control packet shorter than 8 bytes ({})",
            raw.len()
        ));
    }
    let msg_type = u16::from_be_bytes([raw[4], raw[5]]);
    let num_attrs = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    let mut attrs = Vec::with_capacity(num_attrs.min(16));
    let mut off = 8usize;
    for _ in 0..num_attrs {
        if off + 4 > raw.len() {
            return Err(anyhow!("sstp: truncated attribute header"));
        }
        let attr_id = raw[off + 1];
        let attr_len = u16::from_be_bytes([raw[off + 2] & 0x0F, raw[off + 3]]) as usize;
        if attr_len < 4 || off + attr_len > raw.len() {
            return Err(anyhow!(
                "sstp: invalid attribute length {attr_len} at offset {off}"
            ));
        }
        attrs.push((attr_id, raw[off + 4..off + attr_len].to_vec()));
        off += attr_len;
    }
    Ok(SstpFrame::Control {
        msg_type,
        raw_packet: raw,
        attrs,
    })
}

/// Parse `SSTP_ATTRIB_CRYPTO_BINDING_REQ` from `SSTP_MSG_CALL_CONNECT_ACK`.
pub fn parse_crypto_binding_req(attrs: &[(u8, Vec<u8>)]) -> Result<(u8, [u8; 32])> {
    for (id, data) in attrs {
        if *id == SSTP_ATTRIB_CRYPTO_BINDING_REQ {
            if data.len() != 36 {
                return Err(anyhow!(
                    "sstp: CRYPTO_BINDING_REQ invalid data length {} (expected 36)",
                    data.len()
                ));
            }
            let mask = data[3];
            let mut nonce = [0u8; 32];
            nonce.copy_from_slice(&data[4..36]);
            return Ok((mask, nonce));
        }
    }
    Err(anyhow!(
        "sstp: CALL_CONNECT_ACK missing CRYPTO_BINDING_REQ attribute"
    ))
}

// ============================================================================
// Buffered HTTP Duplex + SSTP Frame Reader (anti-coalescing)
// ============================================================================

/// Buffered reader that parses the initial HTTP header up to `\r\n\r\n` (capped at 16 KiB)
/// while preserving any coalesced trailing bytes for subsequent SSTP frame decoding.
pub struct SstpStreamReader<R> {
    reader: R,
    buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> SstpStreamReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096),
        }
    }

    /// Read HTTP header bytes up to and including `\r\n\r\n`, preserving any remaining
    /// bytes in `self.buf` for the SSTP frame decoder.
    pub async fn read_http_header(&mut self) -> Result<String> {
        let mut tmp = [0u8; 2048];
        loop {
            if let Some(pos) = find_crlf_crlf(&self.buf) {
                let header_bytes = self.buf[..pos].to_vec();
                self.buf.drain(..pos + 4);
                let header = String::from_utf8(header_bytes)
                    .map_err(|_| anyhow!("sstp http: non-UTF-8 HTTP header"))?;
                return Ok(header);
            }
            if self.buf.len() >= SSTP_HTTP_HEADER_MAX {
                return Err(anyhow!(
                    "sstp http: header exceeded maximum size ({SSTP_HTTP_HEADER_MAX} bytes)"
                ));
            }
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                return Err(anyhow!("sstp http: EOF before header terminator"));
            }
            let remaining = SSTP_HTTP_HEADER_MAX - self.buf.len();
            let take = n.min(remaining);
            self.buf.extend_from_slice(&tmp[..take]);
            if take < n {
                if let Some(pos) = find_crlf_crlf(&self.buf) {
                    let header_bytes = self.buf[..pos].to_vec();
                    let mut leftover = self.buf[pos + 4..].to_vec();
                    leftover.extend_from_slice(&tmp[take..n]);
                    self.buf = leftover;
                    let header = String::from_utf8(header_bytes)
                        .map_err(|_| anyhow!("sstp http: non-UTF-8 HTTP header"))?;
                    return Ok(header);
                }
                return Err(anyhow!(
                    "sstp http: header exceeded maximum size ({SSTP_HTTP_HEADER_MAX} bytes)"
                ));
            }
        }
    }

    async fn ensure_bytes(&mut self, needed: usize) -> Result<()> {
        let mut tmp = [0u8; 4096];
        while self.buf.len() < needed {
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                return Err(anyhow!("sstp: unexpected EOF on TLS stream"));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    /// Read and decode the next SSTP frame.
    pub async fn read_frame(&mut self) -> Result<SstpFrame> {
        self.ensure_bytes(4).await?;
        if self.buf[0] != SSTP_VERSION {
            return Err(anyhow!(
                "sstp: invalid version byte 0x{:02x}",
                self.buf[0]
            ));
        }
        let len = u16::from_be_bytes([self.buf[2] & 0x0F, self.buf[3]]) as usize;
        if !(4..=SSTP_MAX_PACKET_LEN).contains(&len) {
            return Err(anyhow!("sstp: invalid frame length {len}"));
        }
        self.ensure_bytes(len).await?;
        let raw: Vec<u8> = self.buf.drain(..len).collect();
        decode_sstp_frame(raw)
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Format client `SSTP_DUPLEX_POST` HTTP request.
pub fn format_client_http_request(host: &str) -> String {
    let corr_id = uuid::Uuid::new_v4();
    format!(
        "SSTP_DUPLEX_POST {SSTP_URI} HTTP/1.1\r\n\
         SSTPCORRELATIONID: {{{corr_id}}}\r\n\
         Host: {host}\r\n\
         Content-Length: 18446744073709551615\r\n\
         \r\n"
    )
}

/// Format server `HTTP/1.1 200 OK` duplex response.
pub fn format_server_http_response() -> &'static str {
    "HTTP/1.1 200 OK\r\n\
     Content-Length: 18446744073709551615\r\n\
     Server: Microsoft-HTTPAPI/2.0\r\n\
     \r\n"
}

/// Validate client HTTP response status line (`HTTP/1.x 200 ...`).
pub fn validate_client_http_response(header: &str) -> Result<()> {
    let status_line = header
        .lines()
        .next()
        .ok_or_else(|| anyhow!("sstp http: empty response"))?;
    let mut parts = status_line.split_whitespace();
    let ver = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !(ver == "HTTP/1.1" || ver == "HTTP/1.0") || code != "200" {
        return Err(anyhow!(
            "sstp http: server rejected duplex POST: '{status_line}'"
        ));
    }
    Ok(())
}

/// Validate incoming server HTTP request line (`SSTP_DUPLEX_POST <SSTP_URI> HTTP/1.1`).
/// Returns `Ok(())` on match, or `Err((status_code, reason))` for HTTP error reply.
pub fn validate_server_http_request(header: &str) -> std::result::Result<(), (u16, &'static str)> {
    let req_line = header.lines().next().ok_or((400, "Bad Request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let ver = parts.next().unwrap_or("");
    if parts.next().is_some() || !(ver == "HTTP/1.1" || ver == "HTTP/1.0") {
        return Err((400, "Bad Request"));
    }
    if method != "SSTP_DUPLEX_POST" {
        return Err((400, "Bad Request"));
    }
    if path != SSTP_URI {
        return Err((404, "Not Found"));
    }
    Ok(())
}

// ============================================================================
// Schema & Semantic Validation (check == run parity)
// ============================================================================

#[derive(Clone, Debug)]
pub struct SstpOutboundConfig {
    pub tag: String,
    pub server: Addr,
    pub server_host: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub auth_policy: LcpAuthPolicy,
    pub tls: Value,
    pub mtu: u16,
    pub ipv6: bool,
    pub keepalive_interval: Duration,
    pub udp_timeout: Duration,
    pub detour: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4PoolCidr {
    pub gateway: Ipv4Addr,
    pub network: u32,
    pub prefix: u8,
    pub first_client: u32,
    pub last_client: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6PoolCidr {
    pub gateway: Ipv6Addr,
    pub network: u128,
    pub prefix: u8,
    pub first_client: u128,
    pub last_client: u128,
}

#[derive(Clone, Debug)]
pub struct SstpInboundConfig {
    pub tag: String,
    pub listen: IpAddr,
    pub listen_port: u16,
    pub tls: Value,
    pub users: HashMap<String, String>,
    pub auth_policy: LcpAuthPolicy,
    pub ipv4_pool: Ipv4PoolCidr,
    pub ipv6_pool: Option<Ipv6PoolCidr>,
    pub dns: Vec<Ipv4Addr>,
    pub dns_hijack: bool,
    pub mtu: u16,
    pub max_sessions: usize,
    pub keepalive_interval: Duration,
    pub udp_timeout: Duration,
}

fn parse_duration_bounded(
    v: &Value,
    key: &str,
    ctx: &str,
    default_secs: u64,
    min_secs: u64,
    max_secs: u64,
) -> Result<Duration> {
    match s_strict(v, key, ctx)? {
        None => Ok(Duration::from_secs(default_secs)),
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(anyhow!("{ctx}: {key} must not be empty"));
            }
            let d = parse_go_duration(raw)
                .map_err(|e| anyhow!("{ctx}: invalid {key} '{raw}': {e}"))?;
            let min_d = Duration::from_secs(min_secs);
            let max_d = Duration::from_secs(max_secs);
            if d < min_d || d > max_d {
                return Err(anyhow!(
                    "{ctx}: {key} '{raw}' out of range ({min_secs}s..={max_secs}s)"
                ));
            }
            Ok(d)
        }
    }
}

fn parse_auth_policy(raw: Option<&str>, is_inbound: bool, ctx: &str) -> Result<LcpAuthPolicy> {
    match (is_inbound, raw) {
        (false, None) | (false, Some("auto")) => Ok(LcpAuthPolicy::Auto),
        (true, None) | (_, Some("mschapv2")) => Ok(LcpAuthPolicy::MsChapV2),
        (_, Some("chap")) => Ok(LcpAuthPolicy::ChapMd5),
        (_, Some("pap")) => Ok(LcpAuthPolicy::Pap),
        (true, Some("auto")) => Err(anyhow!(
            "{ctx}: inbound auth does not accept 'auto' (expected: mschapv2, chap, pap)"
        )),
        (_, Some(other)) => Err(anyhow!(
            "{ctx}: invalid auth '{other}' (expected: {})",
            if is_inbound {
                "mschapv2, chap, pap"
            } else {
                "auto, mschapv2, chap, pap"
            }
        )),
    }
}

fn parse_ipv4_pool_cidr(raw: &str, ctx: &str) -> Result<Ipv4PoolCidr> {
    let (ip_str, pfx_str) = raw
        .split_once('/')
        .ok_or_else(|| anyhow!("{ctx}: address_pool entry '{raw}' must be CIDR (addr/prefix)"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| anyhow!("{ctx}: invalid IPv4 in address_pool '{raw}'"))?;
    let prefix: u8 = pfx_str
        .parse()
        .map_err(|_| anyhow!("{ctx}: invalid IPv4 prefix in address_pool '{raw}'"))?;
    if !(8..=30).contains(&prefix) {
        return Err(anyhow!(
            "{ctx}: IPv4 address_pool '{raw}' prefix /{prefix} is out of allowed range /8..=/30"
        ));
    }
    let mask: u32 = u32::MAX << (32 - prefix);
    let ip_u32 = u32::from(ip);
    let network = ip_u32 & mask;
    let broadcast = network | !mask;
    // First usable host address (network + 1) serves as server tunnel gateway IP;
    // remaining usable hosts (network + 2 ..= broadcast - 1) form the client lease pool.
    let first_host = network + 1;
    let last_host = broadcast - 1;
    if last_host < first_host + 1 {
        return Err(anyhow!(
            "{ctx}: IPv4 address_pool '{raw}' has insufficient host addresses"
        ));
    }
    // If user specified an explicit gateway host inside the subnet (like 10.20.0.1/24),
    // verify it is a valid host (not network/broadcast) or use first_host when network addr given.
    let gateway_u32 = if ip_u32 == network {
        first_host
    } else if ip_u32 == broadcast {
        return Err(anyhow!(
            "{ctx}: IPv4 address_pool '{raw}' cannot use broadcast address as gateway"
        ));
    } else {
        ip_u32
    };
    let first_client = if gateway_u32 == first_host {
        first_host + 1
    } else {
        first_host
    };
    Ok(Ipv4PoolCidr {
        gateway: Ipv4Addr::from(gateway_u32),
        network,
        prefix,
        first_client,
        last_client: last_host,
    })
}

fn parse_ipv6_pool_cidr(raw: &str, ctx: &str) -> Result<Ipv6PoolCidr> {
    let (ip_str, pfx_str) = raw
        .split_once('/')
        .ok_or_else(|| anyhow!("{ctx}: address_pool entry '{raw}' must be CIDR (addr/prefix)"))?;
    let ip: Ipv6Addr = ip_str
        .parse()
        .map_err(|_| anyhow!("{ctx}: invalid IPv6 in address_pool '{raw}'"))?;
    let prefix: u8 = pfx_str
        .parse()
        .map_err(|_| anyhow!("{ctx}: invalid IPv6 prefix in address_pool '{raw}'"))?;
    if !(8..=120).contains(&prefix) {
        return Err(anyhow!(
            "{ctx}: IPv6 address_pool '{raw}' prefix /{prefix} is out of allowed range /8..=/120"
        ));
    }
    let mask: u128 = u128::MAX << (128 - prefix);
    let ip_u128 = u128::from(ip);
    let network = ip_u128 & mask;
    let host_max = network | !mask;
    let gateway_u128 = if ip_u128 == network {
        network + 1
    } else {
        ip_u128
    };
    // Cap client range to at most 65535 sequential host addresses after gateway.
    let first_client = if gateway_u128 == network + 1 {
        network + 2
    } else {
        network + 1
    };
    let last_client = host_max.min(first_client.saturating_add(65534));
    Ok(Ipv6PoolCidr {
        gateway: Ipv6Addr::from(gateway_u128),
        network,
        prefix,
        first_client,
        last_client,
    })
}

/// Parse & validate `outbounds[type="sstp"]` strictly (shared by `validate_config`, `check`, and `build_outbound`).
pub fn parse_outbound_config(v: &Value, ctx: &str) -> Result<SstpOutboundConfig> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    for k in obj.keys() {
        if !ALLOWED_OUTBOUND_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
    }
    let kind = s_strict(v, "type", ctx)?.unwrap_or("");
    if kind != "sstp" {
        return Err(anyhow!("{ctx}: expected type 'sstp', got '{kind}'"));
    }
    let tag = s_strict(v, "tag", ctx)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{ctx}: missing tag"))?
        .to_string();
    let server_host = s_strict(v, "server", ctx)?
        .ok_or_else(|| anyhow!("{ctx}: missing required field 'server'"))?;
    if !is_valid_bare_host(server_host) {
        return Err(anyhow!("{ctx}: server '{server_host}' is not a valid host"));
    }
    let server_port = match u16_strict(v, "server_port", ctx)? {
        None => DEFAULT_SSTP_PORT,
        Some(0) => {
            return Err(anyhow!(
                "{ctx}: server_port must be in 1..=65535, got 0"
            ));
        }
        Some(p) => p,
    };
    let server = if let Ok(ip) = server_host.parse::<IpAddr>() {
        Addr::Socket(SocketAddr::new(ip, server_port))
    } else {
        Addr::Domain(server_host.to_string(), server_port)
    };

    let username = s_strict(v, "username", ctx)?
        .ok_or_else(|| anyhow!("{ctx}: missing required field 'username'"))?;
    if username.is_empty() || username.len() > 255 {
        return Err(anyhow!(
            "{ctx}: username must be 1..=255 bytes, got {} bytes",
            username.len()
        ));
    }
    let password = s_strict(v, "password", ctx)?
        .ok_or_else(|| anyhow!("{ctx}: missing required field 'password'"))?;
    if password.len() > 255 {
        return Err(anyhow!(
            "{ctx}: password exceeds maximum 255 bytes ({} bytes)",
            password.len()
        ));
    }

    let auth_policy = parse_auth_policy(s_strict(v, "auth", ctx)?, false, ctx)?;

    let tls = match obj.get("tls") {
        None | Some(Value::Null) => serde_json::json!({"enabled": true}),
        Some(t) => {
            if !t.is_object() {
                return Err(anyhow!("{ctx}: tls must be a JSON object"));
            }
            crate::validate::validate_tls(t, &format!("{ctx}.tls"), false)?;
            crate::tls_util::validate_tls_fields_for_side(t, false)?;
            if crate::reality::reality_enabled_strict(t)? {
                return Err(anyhow!("{ctx}: tls.reality is not supported on sstp outbound"));
            }
            if t.get("enabled") == Some(&Value::Bool(false)) {
                return Err(anyhow!(
                    "{ctx}: tls.enabled cannot be false (MS-SSTP requires TLS transport)"
                ));
            }
            let mut normalized = t.clone();
            if let Some(m) = normalized.as_object_mut() {
                m.entry("enabled".to_string())
                    .or_insert(Value::Bool(true));
            }
            normalized
        }
    };

    let mtu = u_strict_range(v, "mtu", ctx, MIN_SSTP_MTU, MAX_SSTP_MTU)?
        .unwrap_or(DEFAULT_SSTP_MTU as u64) as u16;
    let ipv6 = b_strict(v, "ipv6", ctx)?;
    let keepalive_interval = parse_duration_bounded(
        v,
        "keepalive_interval",
        ctx,
        DEFAULT_KEEPALIVE_SECS,
        MIN_KEEPALIVE_SECS,
        MAX_KEEPALIVE_SECS,
    )?;
    let udp_timeout = parse_duration_bounded(
        v,
        "udp_timeout",
        ctx,
        DEFAULT_UDP_TIMEOUT_SECS,
        MIN_UDP_TIMEOUT_SECS,
        MAX_UDP_TIMEOUT_SECS,
    )?;
    let detour = s_strict(v, "detour", ctx)?
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    Ok(SstpOutboundConfig {
        tag,
        server,
        server_host: server_host.to_string(),
        server_port,
        username: username.to_string(),
        password: password.to_string(),
        auth_policy,
        tls,
        mtu,
        ipv6,
        keepalive_interval,
        udp_timeout,
        detour,
    })
}

/// `validate.rs` entry point for `outbounds[type="sstp"]`.
pub(crate) fn validate_outbound(v: &Value, ctx: &str) -> Result<()> {
    parse_outbound_config(v, ctx).map(|_| ())
}

/// Parse & validate `inbounds[type="sstp"]` strictly (shared by `validate_config`, `check`, and `serve_inbound`).
pub fn parse_inbound_config(v: &Value, ctx: &str) -> Result<SstpInboundConfig> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("{ctx} must be a JSON object"))?;
    for k in obj.keys() {
        if !ALLOWED_INBOUND_KEYS.contains(&k.as_str()) {
            return Err(anyhow!("{ctx}: unknown field '{k}'"));
        }
    }
    let kind = s_strict(v, "type", ctx)?.unwrap_or("");
    if kind != "sstp" {
        return Err(anyhow!("{ctx}: expected type 'sstp', got '{kind}'"));
    }
    let tag = s_strict(v, "tag", ctx)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{ctx}: missing tag"))?
        .to_string();
    let listen = parse_listen_ip(v, ctx, "::")?;
    let listen_port = match u16_strict(v, "listen_port", ctx)? {
        None => DEFAULT_SSTP_PORT,
        Some(0) => {
            return Err(anyhow!(
                "{ctx}: listen_port must be in 1..=65535, got 0"
            ));
        }
        Some(p) => p,
    };

    let tls = match obj.get("tls") {
        Some(t) if !t.is_null() => {
            if !t.is_object() {
                return Err(anyhow!("{ctx}: tls must be a JSON object"));
            }
            crate::validate::validate_tls(t, &format!("{ctx}.tls"), true)?;
            if t.get("enabled") == Some(&Value::Bool(false)) {
                return Err(anyhow!(
                    "{ctx}: tls.enabled cannot be false on sstp inbound"
                ));
            }
            let mut normalized = t.clone();
            if let Some(m) = normalized.as_object_mut() {
                m.entry("enabled".to_string())
                    .or_insert(Value::Bool(true));
            }
            crate::tls_util::validate_sstp_server_tls(&normalized, ctx)?;
            normalized
        }
        _ => {
            return Err(anyhow!(
                "{ctx}: missing required field 'tls' with server certificate/key (or acme)"
            ));
        }
    };

    let users_arr = obj
        .get("users")
        .and_then(|x| x.as_array())
        .ok_or_else(|| anyhow!("{ctx}: missing required non-empty 'users' array"))?;
    if users_arr.is_empty() {
        return Err(anyhow!("{ctx}: users must not be empty"));
    }
    let mut users = HashMap::with_capacity(users_arr.len());
    for (idx, item) in users_arr.iter().enumerate() {
        let uobj = item
            .as_object()
            .ok_or_else(|| anyhow!("{ctx}.users[{idx}] must be a JSON object"))?;
        for uk in uobj.keys() {
            if !matches!(uk.as_str(), "username" | "password") {
                return Err(anyhow!("{ctx}.users[{idx}]: unknown field '{uk}'"));
            }
        }
        let u = s_strict(item, "username", &format!("{ctx}.users[{idx}]"))?
            .ok_or_else(|| anyhow!("{ctx}.users[{idx}]: missing username"))?;
        if u.is_empty() || u.len() > 255 {
            return Err(anyhow!(
                "{ctx}.users[{idx}]: username must be 1..=255 bytes"
            ));
        }
        let p = s_strict(item, "password", &format!("{ctx}.users[{idx}]"))?
            .ok_or_else(|| anyhow!("{ctx}.users[{idx}]: missing password"))?;
        if p.len() > 255 {
            return Err(anyhow!(
                "{ctx}.users[{idx}]: password exceeds 255 bytes"
            ));
        }
        if users.insert(u.to_string(), p.to_string()).is_some() {
            return Err(anyhow!("{ctx}: duplicate username '{u}' in users"));
        }
    }

    let auth_policy = parse_auth_policy(s_strict(v, "auth", ctx)?, true, ctx)?;

    let pool_arr = obj
        .get("address_pool")
        .and_then(|x| x.as_array())
        .ok_or_else(|| anyhow!("{ctx}: missing required non-empty 'address_pool' array"))?;
    if pool_arr.is_empty() {
        return Err(anyhow!("{ctx}: address_pool must not be empty"));
    }
    let mut ipv4_pool: Option<Ipv4PoolCidr> = None;
    let mut ipv6_pool: Option<Ipv6PoolCidr> = None;
    for (idx, item) in pool_arr.iter().enumerate() {
        let raw = item
            .as_str()
            .ok_or_else(|| anyhow!("{ctx}.address_pool[{idx}] must be a CIDR string"))?;
        let ip_part = raw
            .split_once('/')
            .map(|(a, _)| a)
            .ok_or_else(|| anyhow!("{ctx}.address_pool[{idx}] '{raw}' must be CIDR"))?;
        let parsed_ip: IpAddr = ip_part
            .parse()
            .map_err(|_| anyhow!("{ctx}.address_pool[{idx}] '{raw}' has invalid IP"))?;
        match parsed_ip {
            IpAddr::V4(_) => {
                if ipv4_pool.is_some() {
                    return Err(anyhow!(
                        "{ctx}: address_pool may contain at most one IPv4 CIDR"
                    ));
                }
                ipv4_pool = Some(parse_ipv4_pool_cidr(raw, ctx)?);
            }
            IpAddr::V6(_) => {
                if ipv6_pool.is_some() {
                    return Err(anyhow!(
                        "{ctx}: address_pool may contain at most one IPv6 CIDR"
                    ));
                }
                ipv6_pool = Some(parse_ipv6_pool_cidr(raw, ctx)?);
            }
        }
    }
    let ipv4_pool = ipv4_pool
        .ok_or_else(|| anyhow!("{ctx}: address_pool must contain at least one IPv4 CIDR"))?;

    let dns = match obj.get("dns") {
        None | Some(Value::Null) => vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
        Some(Value::Array(arr)) => {
            if arr.len() > 2 {
                return Err(anyhow!(
                    "{ctx}: dns accepts at most 2 IPv4 addresses, got {}",
                    arr.len()
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            let mut seen = HashSet::new();
            for (idx, item) in arr.iter().enumerate() {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow!("{ctx}.dns[{idx}] must be an IPv4 string"))?;
                let ip: Ipv4Addr = s.parse().map_err(|_| {
                    anyhow!("{ctx}.dns[{idx}] '{s}' is not a valid IPv4 address")
                })?;
                if seen.insert(ip) {
                    out.push(ip);
                }
            }
            out
        }
        Some(other) => return Err(anyhow!("{ctx}: dns must be an array, got {other}")),
    };

    let dns_hijack = b_strict(v, "dns_hijack", ctx)?;
    let mtu = u_strict_range(v, "mtu", ctx, MIN_SSTP_MTU, MAX_SSTP_MTU)?
        .unwrap_or(DEFAULT_SSTP_MTU as u64) as u16;
    let max_sessions = u_strict_range(
        v,
        "max_sessions",
        ctx,
        MIN_MAX_SESSIONS,
        MAX_MAX_SESSIONS,
    )?
    .unwrap_or(DEFAULT_MAX_SESSIONS as u64) as usize;
    let keepalive_interval = parse_duration_bounded(
        v,
        "keepalive_interval",
        ctx,
        DEFAULT_KEEPALIVE_SECS,
        MIN_KEEPALIVE_SECS,
        MAX_KEEPALIVE_SECS,
    )?;
    let udp_timeout = parse_duration_bounded(
        v,
        "udp_timeout",
        ctx,
        DEFAULT_UDP_TIMEOUT_SECS,
        MIN_UDP_TIMEOUT_SECS,
        MAX_UDP_TIMEOUT_SECS,
    )?;

    Ok(SstpInboundConfig {
        tag,
        listen,
        listen_port,
        tls,
        users,
        auth_policy,
        ipv4_pool,
        ipv6_pool,
        dns,
        dns_hijack,
        mtu,
        max_sessions,
        keepalive_interval,
        udp_timeout,
    })
}

/// `validate.rs` entry point for `inbounds[type="sstp"]`.
pub(crate) fn validate_inbound(v: &Value, ctx: &str) -> Result<()> {
    parse_inbound_config(v, ctx).map(|_| ())
}

/// `engine.rs` entry point for `inbounds[type="sstp"]`.
pub(crate) fn validate_inbound_value(v: &Value) -> Result<()> {
    let tag = s_strict(v, "tag", "sstp inbound")?.unwrap_or("");
    let ctx = if tag.is_empty() {
        "sstp inbound".to_string()
    } else {
        format!("inbound '{tag}' (sstp)")
    };
    parse_inbound_config(v, &ctx).map(|_| ())
}

// ============================================================================
// MS-SSTP Outbound (Client)
// ============================================================================

struct ActiveSstpSession {
    stack: StackHandle,
    dead: Arc<AtomicBool>,
    local_ips: Vec<IpAddr>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for ActiveSstpSession {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

pub struct SstpOutbound {
    cfg: SstpOutboundConfig,
    detour: Option<OutboundRef>,
    bootstrap_resolver: Arc<crate::dns::BootstrapResolver>,
    dns: std::sync::Mutex<Option<Arc<crate::dns::DnsClient>>>,
    session: Mutex<Option<ActiveSstpSession>>,
}

pub fn build_outbound(v: &Value, reg: &Registry) -> Result<Option<OutboundRef>> {
    if s_strict(v, "type", "outbound")?.unwrap_or("") != "sstp" {
        return Ok(None);
    }
    let tag = s_strict(v, "tag", "outbound")?.unwrap_or("");
    let ctx = format!("outbound '{tag}' (sstp)");
    let cfg = parse_outbound_config(v, &ctx)?;
    let detour = match &cfg.detour {
        Some(dtag) => Some(reg.get(dtag)?),
        None => None,
    };
    let allowed_hosts = match &cfg.server {
        Addr::Domain(h, _) => vec![h.clone()],
        Addr::Socket(_) => Vec::new(),
    };
    let bootstrap_resolver = Arc::new(crate::dns::BootstrapResolver::new(
        cfg.tag.clone(),
        allowed_hosts,
        None,
    ));
    Ok(Some(Arc::new(SstpOutbound {
        cfg,
        detour,
        bootstrap_resolver,
        dns: std::sync::Mutex::new(None),
        session: Mutex::new(None),
    })))
}

async fn write_all_flushed<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

/// Core client handshake over an already-established TLS stream + server leaf cert DER.
/// Extracted as a reusable function so both production dials and in-process unit tests
/// run the exact same state machine.
pub(crate) async fn run_client_handshake(
    tls: BoxStream,
    leaf_cert_der: &[u8],
    cfg: &SstpOutboundConfig,
) -> Result<(StackHandle, Arc<AtomicBool>, Vec<IpAddr>, oneshot::Sender<()>)> {
    let cert_hashes = CertHashes::from_leaf_der(leaf_cert_der)?;
    let (rd, mut wr) = tokio::io::split(tls);
    let mut reader = SstpStreamReader::new(rd);

    // 1. HTTP duplex handshake
    let host_hdr = s_strict(&cfg.tls, "server_name", "sstp.tls")?
        .filter(|s| !s.is_empty())
        .unwrap_or(&cfg.server_host);
    let http_req = format_client_http_request(host_hdr);
    write_all_flushed(&mut wr, http_req.as_bytes()).await?;
    let resp_hdr = tokio::time::timeout(Duration::from_secs(15), reader.read_http_header())
        .await
        .map_err(|_| anyhow!("sstp outbound '{}': HTTP response timeout", cfg.tag))??;
    validate_client_http_response(&resp_hdr)?;

    // 2. SSTP_MSG_CALL_CONNECT_REQUEST -> SSTP_MSG_CALL_CONNECT_ACK
    write_all_flushed(&mut wr, &build_call_connect_request()).await?;
    let (hash_mask, server_nonce) = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match reader.read_frame().await? {
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_CONNECT_ACK,
                    attrs,
                    ..
                } => return parse_crypto_binding_req(&attrs),
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_CONNECT_NAK,
                    ..
                } => bail!("sstp outbound '{}': server sent CALL_CONNECT_NAK", cfg.tag),
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_ABORT,
                    ..
                } => bail!("sstp outbound '{}': server sent CALL_ABORT", cfg.tag),
                SstpFrame::Control {
                    msg_type: SSTP_MSG_ECHO_REQUEST,
                    ..
                } => {
                    write_all_flushed(&mut wr, &build_echo_response()).await?;
                }
                other => {
                    tracing::debug!("sstp client ignoring pre-ack frame: {other:?}");
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("sstp outbound '{}': CALL_CONNECT_ACK timeout", cfg.tag))??;
    let hash_proto = SstpHashProto::select_from_mask(hash_mask)?;

    // 3. PPP LCP -> Auth -> Crypto Binding CALL_CONNECTED -> IPCP (/ IPv6CP)
    let mut ppp = PppEngine::new(PppConfig {
        role: PppRole::Client,
        mru: cfg.mtu,
        auth_policy: cfg.auth_policy,
        credentials: PppCredentials::Client {
            username: cfg.username.clone(),
            password: cfg.password.clone(),
        },
        enable_ipv6: cfg.ipv6,
        ipcp_server: None,
        ipv6cp_server: None,
        ccp_policy: CcpPolicy::ProtocolReject,
    });

    for ev in ppp.start() {
        if let PppEvent::SendFrame(f) = ev {
            write_all_flushed(&mut wr, &encode_sstp_data(&f)?).await?;
        }
    }

    let mut call_connected_sent = false;
    let mut local_v4: Option<Ipv4Addr> = None;
    let mut local_v6: Option<Ipv6Addr> = None;
    let mut ipv6_wait_deadline: Option<tokio::time::Instant> = None;
    let mut buffered_ip_packets: Vec<Vec<u8>> = Vec::new();
    let mut retransmit_tick = tokio::time::interval(Duration::from_secs(1));
    retransmit_tick.tick().await;

    let handshake_res: Result<()> = tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let v6_grace_sleep = async {
                if let Some(dl) = ipv6_wait_deadline {
                    tokio::time::sleep_until(dl).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = v6_grace_sleep => {
                    tracing::warn!(
                        "sstp outbound '{}': IPv6CP did not complete within 3s after IPCP; continuing with IPv4 only",
                        cfg.tag
                    );
                    return Ok(());
                }
                _ = retransmit_tick.tick() => {
                    for ev in ppp.poll_timeout(std::time::Instant::now()) {
                        match ev {
                            PppEvent::SendFrame(f) => {
                                write_all_flushed(&mut wr, &encode_sstp_data(&f)?).await?;
                            }
                            PppEvent::Terminated(reason) => {
                                bail!("sstp ppp handshake terminated: {reason}");
                            }
                            _ => {}
                        }
                    }
                    let ipv6_settled = !cfg.ipv6 || local_v6.is_some() || ppp.ipv6_rejected();
                    if call_connected_sent && local_v4.is_some() && ipv6_settled {
                        return Ok(());
                    }
                }
                frame_res = reader.read_frame() => {
                    match frame_res? {
                        SstpFrame::Data(ppp_bytes) => {
                            for ev in ppp.handle_frame(&ppp_bytes)? {
                                match ev {
                                    PppEvent::SendFrame(f) => {
                                        write_all_flushed(&mut wr, &encode_sstp_data(&f)?).await?;
                                    }
                                    PppEvent::Authenticated(auth_res) => {
                                        if !call_connected_sent {
                                            let hlak = derive_hlak(auth_res.mppe_keys.as_ref());
                                            let cc = build_call_connected(
                                                hash_proto,
                                                &server_nonce,
                                                &cert_hashes,
                                                &hlak,
                                            );
                                            write_all_flushed(&mut wr, &cc).await?;
                                            call_connected_sent = true;
                                            tracing::info!(
                                                "sstp outbound '{}': auth ({:?}) + crypto binding ({:?}) sent",
                                                cfg.tag,
                                                auth_res.method,
                                                hash_proto
                                            );
                                        }
                                    }
                                    PppEvent::IpcpUp(ipcp) => {
                                        local_v4 = Some(ipcp.local_ip);
                                        tracing::info!(
                                            "sstp outbound '{}': IPCP up local={} peer={} dns=({:?}, {:?})",
                                            cfg.tag,
                                            ipcp.local_ip,
                                            ipcp.peer_ip,
                                            ipcp.primary_dns,
                                            ipcp.secondary_dns
                                        );
                                    }
                                    PppEvent::Ipv6cpUp(v6) => {
                                        let ll = crate::ppp::iid_to_link_local(v6.local_iid);
                                        local_v6 = Some(ll);
                                        tracing::info!(
                                            "sstp outbound '{}': IPv6CP up local={ll}",
                                            cfg.tag
                                        );
                                    }
                                    PppEvent::IpPacket { payload, .. } => {
                                        buffered_ip_packets.push(payload);
                                    }
                                    PppEvent::Terminated(reason) => {
                                        bail!("sstp ppp handshake failed: {reason}");
                                    }
                                }
                            }
                            let ipv6_settled =
                                !cfg.ipv6 || local_v6.is_some() || ppp.ipv6_rejected();
                            if call_connected_sent && local_v4.is_some() {
                                if ipv6_settled {
                                    return Ok(());
                                }
                                if ipv6_wait_deadline.is_none() {
                                    ipv6_wait_deadline =
                                        Some(tokio::time::Instant::now() + Duration::from_secs(3));
                                }
                            }
                        }
                        SstpFrame::Control { msg_type: SSTP_MSG_ECHO_REQUEST, .. } => {
                            write_all_flushed(&mut wr, &build_echo_response()).await?;
                        }
                        SstpFrame::Control { msg_type: SSTP_MSG_ECHO_RESPONSE, .. } => {}
                        SstpFrame::Control { msg_type: SSTP_MSG_CALL_ABORT, .. } => {
                            bail!("sstp outbound '{}': server aborted call during handshake", cfg.tag);
                        }
                        SstpFrame::Control { msg_type: SSTP_MSG_CALL_DISCONNECT, .. } => {
                            let _ = write_all_flushed(&mut wr, &build_call_disconnect_ack()).await;
                            bail!("sstp outbound '{}': server disconnected during handshake", cfg.tag);
                        }
                        SstpFrame::Control { msg_type, .. } => {
                            tracing::debug!("sstp client ignoring control msg 0x{msg_type:04x} during handshake");
                        }
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("sstp outbound '{}': PPP/IPCP handshake timeout", cfg.tag))?;
    handshake_res?;

    let mut local_ips: Vec<IpAddr> = Vec::new();
    if let Some(v4) = local_v4 {
        local_ips.push(IpAddr::V4(v4));
    }
    if let Some(v6) = local_v6 {
        local_ips.push(IpAddr::V6(v6));
    }
    if local_ips.is_empty() {
        bail!("sstp outbound '{}': no IP address negotiated via IPCP", cfg.tag);
    }

    // 4. Spawn smoltcp QueueDevice stack and bidirectional SSTP data loop
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    for pkt in buffered_ip_packets {
        let _ = in_tx.try_send(pkt);
    }
    let stack = crate::vpn::spawn_stack_udp_timeout(
        local_ips.clone(),
        cfg.mtu as usize,
        in_rx,
        out_tx,
        cfg.udp_timeout,
    );

    let dead = Arc::new(AtomicBool::new(false));
    let dead_loop = dead.clone();
    let keepalive = cfg.keepalive_interval;
    let tag = cfg.tag.clone();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let mut ka_tick = tokio::time::interval(keepalive);
        ka_tick.tick().await;
        let mut missed_echoes: u8 = 0;

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    let _ = write_all_flushed(&mut wr, &build_call_disconnect()).await;
                    break;
                }
                _ = ka_tick.tick() => {
                    if missed_echoes >= 3 {
                        tracing::warn!("sstp outbound '{tag}': keepalive timeout (3 missed echoes)");
                        break;
                    }
                    missed_echoes = missed_echoes.saturating_add(1);
                    if write_all_flushed(&mut wr, &build_echo_request()).await.is_err() {
                        break;
                    }
                    let lcp_echo = ppp.build_echo_request();
                    if let Ok(frame) = encode_sstp_data(&lcp_echo) {
                        if write_all_flushed(&mut wr, &frame).await.is_err() {
                            break;
                        }
                    }
                }
                maybe_pkt = out_rx.recv() => {
                    let Some(ip_pkt) = maybe_pkt else {
                        let _ = write_all_flushed(&mut wr, &build_call_disconnect()).await;
                        break;
                    };
                    if ip_pkt.is_empty() {
                        continue;
                    }
                    let is_ipv6 = (ip_pkt[0] >> 4) == 6;
                    let ppp_frame = ppp.encapsulate_ip(is_ipv6, &ip_pkt);
                    match encode_sstp_data(&ppp_frame) {
                        Ok(wire) => {
                            if write_all_flushed(&mut wr, &wire).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::debug!("sstp outbound '{tag}': drop oversized IP packet: {e}");
                        }
                    }
                }
                frame_res = reader.read_frame() => {
                    let Ok(frame) = frame_res else {
                        break;
                    };
                    missed_echoes = 0;
                    match frame {
                        SstpFrame::Data(ppp_bytes) => {
                            match ppp.handle_frame(&ppp_bytes) {
                                Ok(events) => {
                                    let mut closed = false;
                                    for ev in events {
                                        match ev {
                                            PppEvent::SendFrame(f) => {
                                                if let Ok(wire) = encode_sstp_data(&f) {
                                                    if write_all_flushed(&mut wr, &wire).await.is_err() {
                                                        closed = true;
                                                        break;
                                                    }
                                                }
                                            }
                                            PppEvent::IpPacket { payload, .. } => {
                                                let _ = in_tx.try_send(payload);
                                            }
                                            PppEvent::Terminated(reason) => {
                                                tracing::info!("sstp outbound '{tag}': PPP terminated ({reason})");
                                                closed = true;
                                                break;
                                            }
                                            _ => {}
                                        }
                                    }
                                    if closed {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!("sstp outbound '{tag}': bad PPP frame: {e}");
                                }
                            }
                        }
                        SstpFrame::Control { msg_type: SSTP_MSG_ECHO_REQUEST, .. } => {
                            if write_all_flushed(&mut wr, &build_echo_response()).await.is_err() {
                                break;
                            }
                        }
                        SstpFrame::Control { msg_type: SSTP_MSG_ECHO_RESPONSE, .. } => {}
                        SstpFrame::Control { msg_type: SSTP_MSG_CALL_DISCONNECT, .. } => {
                            let _ = write_all_flushed(&mut wr, &build_call_disconnect_ack()).await;
                            break;
                        }
                        SstpFrame::Control { msg_type: SSTP_MSG_CALL_ABORT, .. } => {
                            break;
                        }
                        SstpFrame::Control { .. } => {}
                    }
                }
            }
        }
        dead_loop.store(true, Ordering::Release);
        drop(in_tx);
    });

    Ok((stack, dead, local_ips, shutdown_tx))
}

impl SstpOutbound {
    async fn connect_tcp_transport(&self) -> Result<BoxStream> {
        if let Some(detour) = &self.detour {
            return detour.dial_tcp(&self.cfg.server).await;
        }
        let addrs: Vec<SocketAddr> = match &self.cfg.server {
            Addr::Socket(sa) => vec![*sa],
            Addr::Domain(host, port) => {
                let list = self.bootstrap_resolver.resolve(host, *port).await?;
                if list.is_empty() {
                    return Err(anyhow!(
                        "sstp outbound '{}': bootstrap dns returned no addresses for '{host}'",
                        self.cfg.tag
                    ));
                }
                list
            }
        };
        let mut last_err: Option<anyhow::Error> = None;
        for server_sa in addrs {
            match crate::core::connect_tcp(server_sa).await {
                Ok(tcp) => return Ok(Box::pin(tcp)),
                Err(e) => {
                    tracing::debug!(
                        "sstp outbound '{}': tcp connect to {server_sa} failed: {e}",
                        self.cfg.tag
                    );
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow!(
                "sstp outbound '{}': failed to connect to server",
                self.cfg.tag
            )
        }))
    }

    async fn ensure_stack_with_ipv6(&self) -> Result<(StackHandle, bool)> {
        let mut guard = self.session.lock().await;
        if let Some(active) = guard.as_ref() {
            if !active.dead.load(Ordering::Acquire) {
                let ipv6_active = self.cfg.ipv6 && active.local_ips.iter().any(|ip| ip.is_ipv6());
                return Ok((active.stack.clone(), ipv6_active));
            }
            tracing::info!(
                "sstp outbound '{}': previous session dead; reconnecting",
                self.cfg.tag
            );
            *guard = None;
        }

        let tcp = self.connect_tcp_transport().await?;
        let (tls, leaf_cert_der) = crate::tls_util::tls_client_with_peer_cert(
            tcp,
            &self.cfg.tls,
            &self.cfg.server_host,
        )
        .await?;
        let (stack, dead, local_ips, shutdown_tx) =
            run_client_handshake(tls, &leaf_cert_der, &self.cfg).await?;
        let ipv6_active = self.cfg.ipv6 && local_ips.iter().any(|ip| ip.is_ipv6());
        *guard = Some(ActiveSstpSession {
            stack: stack.clone(),
            dead,
            local_ips,
            shutdown_tx: Some(shutdown_tx),
        });
        Ok((stack, ipv6_active))
    }

    /// Return the negotiated tunnel IP addresses for the active session, if any.
    pub async fn active_local_ips(&self) -> Option<Vec<IpAddr>> {
        let guard = self.session.lock().await;
        guard
            .as_ref()
            .filter(|s| !s.dead.load(Ordering::Acquire))
            .map(|s| s.local_ips.clone())
    }

    /// Gracefully close the active SSTP session (sends `CALL_DISCONNECT`).
    pub async fn close_session(&self) {
        let mut guard = self.session.lock().await;
        *guard = None;
    }

    async fn resolve_dest(
        &self,
        dest: &Addr,
        ctx: &DialContext,
        ipv6_active: bool,
    ) -> Result<SocketAddr> {
        resolve_sstp_target(
            &self.cfg.tag,
            ipv6_active,
            self.dns.lock().ok().and_then(|g| g.clone()).as_ref(),
            dest,
            ctx,
        )
        .await
    }
}

async fn resolve_sstp_target(
    tag: &str,
    ipv6_enabled: bool,
    dns: Option<&Arc<crate::dns::DnsClient>>,
    dest: &Addr,
    ctx: &DialContext,
) -> Result<SocketAddr> {
    match dest {
        Addr::Socket(sa) => {
            ctx.constraint.check_ip(sa.ip())?;
            if sa.ip().is_ipv6() && !ipv6_enabled {
                return Err(anyhow!(
                    "sstp outbound '{tag}': IPv6 destination {sa} rejected because ipv6=false"
                ));
            }
            Ok(*sa)
        }
        Addr::Domain(host, port) => {
            let ips = if let Some(dns) = dns {
                let strategy = match ctx.constraint.required_family() {
                    Some(crate::core::IpFamily::V4) => "ipv4_only",
                    Some(crate::core::IpFamily::V6) => "ipv6_only",
                    None if !ipv6_enabled => "ipv4_only",
                    None => "",
                };
                dns.lookup_with_constraint(host, None, strategy, ctx)
                    .await?
            } else if ctx.constraint != crate::core::EgressConstraint::Unconstrained {
                bail!(
                    "sstp outbound '{tag}': cannot resolve domain '{host}' under constrained DialContext without attached DnsClient (fail-closed)"
                );
            } else {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    tokio::net::lookup_host((host.as_str(), *port)),
                )
                .await
                .map_err(|_| anyhow!("sstp dest dns timeout: {host}"))??
                .map(|sa| sa.ip())
                .collect()
            };
            for ip in ips {
                if ctx.constraint.check_ip(ip).is_ok() {
                    if ip.is_ipv6() && !ipv6_enabled {
                        continue;
                    }
                    return Ok(SocketAddr::new(ip, *port));
                }
            }
            Err(anyhow!(
                "sstp outbound '{tag}': no usable address for '{host}' (ipv6={ipv6_enabled})"
            ))
        }
    }
}

struct SstpConstrainedUdpSession {
    inner: crate::vpn::StackUdpSession,
    tag: String,
    ipv6: bool,
    dns: Option<Arc<crate::dns::DnsClient>>,
    ctx: DialContext,
}

#[async_trait]
impl UdpSession for SstpConstrainedUdpSession {
    async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
        self.ctx.constraint.check_tunnel(&self.tag)?;
        let sa =
            resolve_sstp_target(&self.tag, self.ipv6, self.dns.as_ref(), dest, &self.ctx).await?;
        self.inner.send(&Addr::Socket(sa), data).await
    }

    async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
        self.inner.recv().await
    }
}

#[async_trait]
impl Outbound for SstpOutbound {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> &str {
        "sstp"
    }

    fn attach_dns(&self, dns: Arc<crate::dns::DnsClient>) {
        if let Ok(mut g) = self.dns.lock() {
            *g = Some(dns);
        }
    }

    async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
        self.dial_tcp_ctx(dest, &DialContext::default()).await
    }

    async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
        ctx.constraint.check_tunnel(&self.cfg.tag)?;
        let (stack, ipv6_active) = self.ensure_stack_with_ipv6().await?;
        let target = self.resolve_dest(dest, ctx, ipv6_active).await?;
        match stack.dial_tcp(target).await {
            Ok(s) => Ok(s),
            Err(e) => {
                if let Some(active) = self.session.lock().await.as_ref() {
                    if active.dead.load(Ordering::Acquire) {
                        tracing::debug!(
                            "sstp outbound '{}': dial failed on dead tunnel: {e}",
                            self.cfg.tag
                        );
                    }
                }
                Err(e)
            }
        }
    }

    async fn dial_udp(&self, dest: &Addr) -> Result<Box<dyn UdpSession>> {
        self.dial_udp_ctx(dest, &DialContext::default()).await
    }

    async fn dial_udp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<Box<dyn UdpSession>> {
        ctx.constraint.check_tunnel(&self.cfg.tag)?;
        let (stack, ipv6_active) = self.ensure_stack_with_ipv6().await?;
        let _ = self.resolve_dest(dest, ctx, ipv6_active).await?;
        let udp = stack.dial_udp().await?;
        let dns = self.dns.lock().ok().and_then(|g| g.clone());
        Ok(Box::new(SstpConstrainedUdpSession {
            inner: udp,
            tag: self.cfg.tag.clone(),
            ipv6: ipv6_active,
            dns,
            ctx: ctx.clone(),
        }))
    }
}

// ============================================================================
// MS-SSTP Inbound (Server): Atomic Address Pool, RAII Lease, Source-IP ACL,
// Per-Session Isolated tun_packet_loop_opts
// ============================================================================

struct PoolInner {
    v4_pool: Ipv4PoolCidr,
    v4_leased: HashSet<u32>,
    v6_pool: Option<Ipv6PoolCidr>,
    v6_leased: HashSet<u128>,
    max_sessions: usize,
    active_sessions: usize,
}

/// Atomic per-inbound client address lease pool with hard session cap
/// and separate pre-authentication concurrency protection.
pub struct SessionAddressPool {
    inner: std::sync::Mutex<PoolInner>,
    pre_auth_sem: Arc<tokio::sync::Semaphore>,
    spoof_drops: AtomicU64,
}

fn count_pool_hosts_u32(first: u32, last: u32, gw: u32) -> usize {
    if last < first {
        return 0;
    }
    let total = (last as u64) - (first as u64) + 1;
    let gw_inside = u64::from(gw >= first && gw <= last);
    usize::try_from(total - gw_inside).unwrap_or(usize::MAX)
}

fn count_pool_hosts_u128(first: u128, last: u128, gw: u128) -> usize {
    if last < first {
        return 0;
    }
    let total = last - first + 1;
    let gw_inside = u128::from(gw >= first && gw <= last);
    usize::try_from(total - gw_inside).unwrap_or(usize::MAX)
}

/// RAII lease guard returned by [`SessionAddressPool::allocate`].
/// Dropping this guard atomically releases the client's IPv4/IPv6 lease and
/// decrements the active session counter (even on panic or task abort).
pub struct IpLeaseGuard {
    pool: Arc<SessionAddressPool>,
    pub server_v4: Ipv4Addr,
    pub client_v4: Ipv4Addr,
    pub server_v6: Option<Ipv6Addr>,
    pub client_v6: Option<Ipv6Addr>,
}

impl Drop for IpLeaseGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.pool.inner.lock() {
            g.v4_leased.remove(&u32::from(self.client_v4));
            if let Some(v6) = self.client_v6 {
                g.v6_leased.remove(&u128::from(v6));
            }
            g.active_sessions = g.active_sessions.saturating_sub(1);
        }
    }
}

impl SessionAddressPool {
    pub fn new(
        v4_pool: Ipv4PoolCidr,
        v6_pool: Option<Ipv6PoolCidr>,
        max_sessions: usize,
    ) -> Arc<Self> {
        let total_v4_hosts = count_pool_hosts_u32(
            v4_pool.first_client,
            v4_pool.last_client,
            u32::from(v4_pool.gateway),
        );
        let total_v6_hosts = v6_pool.map_or(usize::MAX, |v6p| {
            count_pool_hosts_u128(v6p.first_client, v6p.last_client, u128::from(v6p.gateway))
        });
        let effective_max = max_sessions.min(total_v4_hosts).min(total_v6_hosts);
        let pre_auth_limit = effective_max.saturating_mul(4).clamp(64, 4096);
        Arc::new(Self {
            inner: std::sync::Mutex::new(PoolInner {
                v4_pool,
                v4_leased: HashSet::new(),
                v6_pool,
                v6_leased: HashSet::new(),
                max_sessions: effective_max,
                active_sessions: 0,
            }),
            pre_auth_sem: Arc::new(tokio::sync::Semaphore::new(pre_auth_limit)),
            spoof_drops: AtomicU64::new(0),
        })
    }

    /// Acquire a lightweight pre-authentication connection slot so unauthenticated
    /// connections cannot exhaust the IP address pool before PPP Auth succeeds.
    pub fn try_acquire_pre_auth(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        self.pre_auth_sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow!("sstp pre-auth concurrency limit reached"))
    }

    pub fn max_sessions(&self) -> usize {
        self.inner.lock().map(|g| g.max_sessions).unwrap_or(0)
    }

    pub fn allocate(self: &Arc<Self>) -> Result<IpLeaseGuard> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| anyhow!("sstp address pool mutex poisoned"))?;
        if g.active_sessions >= g.max_sessions {
            return Err(anyhow!(
                "sstp address pool exhausted (active={} max={})",
                g.active_sessions,
                g.max_sessions
            ));
        }
        let gw4 = u32::from(g.v4_pool.gateway);
        let mut chosen_v4: Option<u32> = None;
        for cand in g.v4_pool.first_client..=g.v4_pool.last_client {
            if cand == gw4 || g.v4_leased.contains(&cand) {
                continue;
            }
            chosen_v4 = Some(cand);
            break;
        }
        let client_v4_u32 = chosen_v4
            .ok_or_else(|| anyhow!("sstp IPv4 address pool has no free host addresses"))?;

        let (server_v6, client_v6) = if let Some(v6p) = g.v6_pool {
            let gw6 = u128::from(v6p.gateway);
            let mut chosen_v6: Option<u128> = None;
            for cand in v6p.first_client..=v6p.last_client {
                if cand == gw6 || g.v6_leased.contains(&cand) {
                    continue;
                }
                chosen_v6 = Some(cand);
                break;
            }
            let c6 = chosen_v6
                .ok_or_else(|| anyhow!("sstp IPv6 address pool has no free host addresses"))?;
            g.v6_leased.insert(c6);
            (Some(v6p.gateway), Some(Ipv6Addr::from(c6)))
        } else {
            (None, None)
        };

        g.v4_leased.insert(client_v4_u32);
        g.active_sessions += 1;
        Ok(IpLeaseGuard {
            pool: self.clone(),
            server_v4: g.v4_pool.gateway,
            client_v4: Ipv4Addr::from(client_v4_u32),
            server_v6,
            client_v6,
        })
    }

    pub fn active_sessions(&self) -> usize {
        self.inner.lock().map(|g| g.active_sessions).unwrap_or(0)
    }

    pub fn record_spoof_drop(&self) -> u64 {
        self.spoof_drops.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn spoof_drop_count(&self) -> u64 {
        self.spoof_drops.load(Ordering::Relaxed)
    }
}

/// Source-IP anti-spoofing ACL for incoming client IPv4/IPv6 packets.
/// Returns `true` only if the packet's source IP matches the client's leased address
/// (or link-local `fe80::<client_iid>` for IPv6).
pub fn validate_client_source_ip(lease: &IpLeaseGuard, is_ipv6: bool, packet: &[u8]) -> bool {
    if !is_ipv6 {
        if packet.len() < 20 || (packet[0] >> 4) != 4 {
            return false;
        }
        let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        src == lease.client_v4
    } else {
        if packet.len() < 40 || (packet[0] >> 4) != 6 {
            return false;
        }
        let Some(leased_v6) = lease.client_v6 else {
            return false;
        };
        let mut src_bytes = [0u8; 16];
        src_bytes.copy_from_slice(&packet[8..24]);
        let src = Ipv6Addr::from(src_bytes);
        if src == leased_v6 {
            return true;
        }
        let ll = iid_to_link_local(ipv6_to_iid(leased_v6));
        src == ll
    }
}

fn validate_call_connect_request(attrs: &[(u8, Vec<u8>)]) -> Result<()> {
    for (id, data) in attrs {
        if *id == SSTP_ATTRIB_ENCAPSULATED_PROTOCOL_ID {
            if data.len() == 2
                && u16::from_be_bytes([data[0], data[1]]) == SSTP_ENCAPSULATED_PROTOCOL_PPP
            {
                return Ok(());
            }
            return Err(anyhow!(
                "sstp inbound: unsupported encapsulated protocol in CALL_CONNECT_REQUEST"
            ));
        }
    }
    Err(anyhow!(
        "sstp inbound: CALL_CONNECT_REQUEST missing ENCAPSULATED_PROTOCOL_ID attribute"
    ))
}

/// Handle a single accepted SSTP TLS connection with strict per-session isolation.
pub(crate) async fn handle_sstp_server_session(
    tls: BoxStream,
    leaf_cert_der: Vec<u8>,
    cfg: Arc<SstpInboundConfig>,
    pool: Arc<SessionAddressPool>,
    router: Arc<Router>,
    peer_addr: SocketAddr,
) -> Result<()> {
    let mut pre_auth_permit = Some(pool.try_acquire_pre_auth()?);
    let cert_hashes = CertHashes::from_leaf_der(&leaf_cert_der)?;
    let (rd, mut wr) = tokio::io::split(tls);
    let mut reader = SstpStreamReader::new(rd);

    // 1. HTTP duplex POST handshake
    let req_hdr = tokio::time::timeout(Duration::from_secs(15), reader.read_http_header())
        .await
        .map_err(|_| anyhow!("sstp inbound '{}': HTTP request timeout from {peer_addr}", cfg.tag))??;
    if let Err((code, reason)) = validate_server_http_request(&req_hdr) {
        let resp = format!(
            "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        let _ = write_all_flushed(&mut wr, resp.as_bytes()).await;
        return Err(anyhow!(
            "sstp inbound '{}': invalid HTTP request from {peer_addr} -> {code} {reason}",
            cfg.tag
        ));
    }
    write_all_flushed(&mut wr, format_server_http_response().as_bytes()).await?;

    // 2. Receive SSTP_MSG_CALL_CONNECT_REQUEST and reply CALL_CONNECT_ACK with random 32B nonce
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match reader.read_frame().await? {
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_CONNECT_REQUEST,
                    attrs,
                    ..
                } => {
                    validate_call_connect_request(&attrs)?;
                    return Ok::<(), anyhow::Error>(());
                }
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_ABORT,
                    ..
                } => bail!("sstp inbound '{}': peer sent CALL_ABORT", cfg.tag),
                other => {
                    let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                    bail!(
                        "sstp inbound '{}': unexpected frame before CALL_CONNECT_REQUEST: {other:?}",
                        cfg.tag
                    );
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("sstp inbound '{}': CALL_CONNECT_REQUEST timeout", cfg.tag))??;

    let server_nonce: [u8; 32] = rand::random();
    write_all_flushed(
        &mut wr,
        &build_call_connect_ack(CERT_HASH_PROTOCOL_BOTH, &server_nonce),
    )
    .await?;

    // 3. Drive server-side PPP (LCP -> Auth -> [deferred IP lease] -> IPCP/IPv6CP)
    //    + mandatory Crypto Binding gate. Address pool allocation is strictly deferred
    //    until PPP authentication succeeds so unauthenticated peers cannot exhaust small pools.
    let mut ppp = PppEngine::new(PppConfig {
        role: PppRole::Server,
        mru: cfg.mtu,
        auth_policy: cfg.auth_policy,
        credentials: PppCredentials::Server {
            users: cfg.users.clone(),
            server_name: cfg.tag.clone(),
        },
        enable_ipv6: false,
        ipcp_server: None,
        ipv6cp_server: None,
        ccp_policy: CcpPolicy::ProtocolReject,
    });

    for ev in ppp.start() {
        if let PppEvent::SendFrame(f) = ev {
            write_all_flushed(&mut wr, &encode_sstp_data(&f)?).await?;
        }
    }

    let mut lease: Option<IpLeaseGuard> = None;
    let mut auth_result: Option<PppAuthResult> = None;
    let mut crypto_binding_verified = false;
    let mut ipcp_up = false;
    let mut sess_in_tx: Option<mpsc::Sender<Vec<u8>>> = None;
    let mut sess_out_rx: Option<mpsc::Receiver<Vec<u8>>> = None;
    let mut tun_task: Option<tokio::task::JoinHandle<()>> = None;

    let mut ka_tick = tokio::time::interval(cfg.keepalive_interval);
    ka_tick.tick().await;
    let mut retransmit_tick = tokio::time::interval(Duration::from_secs(1));
    retransmit_tick.tick().await;
    let mut missed_echoes: u8 = 0;
    let handshake_deadline = tokio::time::Instant::now() + Duration::from_secs(30);

    let result: Result<()> = async {
        loop {
            let need_handshake = !(crypto_binding_verified && ipcp_up);
            let recv_out_fut = async {
                match sess_out_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<Vec<u8>>>().await,
                }
            };

            tokio::select! {
                _ = tokio::time::sleep_until(handshake_deadline), if need_handshake => {
                    let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                    bail!("sstp inbound '{}': handshake / crypto binding timeout from {peer_addr}", cfg.tag);
                }
                _ = retransmit_tick.tick(), if need_handshake => {
                    for ev in ppp.poll_timeout(std::time::Instant::now()) {
                        match ev {
                            PppEvent::SendFrame(f) => {
                                write_all_flushed(&mut wr, &encode_sstp_data(&f)?).await?;
                            }
                            PppEvent::Terminated(reason) => {
                                let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                                bail!("sstp inbound '{}': PPP handshake terminated ({reason})", cfg.tag);
                            }
                            _ => {}
                        }
                    }
                }
                _ = ka_tick.tick(), if !need_handshake => {
                    if missed_echoes >= 3 {
                        tracing::warn!(
                            "sstp inbound '{}': keepalive timeout for {:?} ({peer_addr})",
                            cfg.tag,
                            lease.as_ref().map(|l| l.client_v4)
                        );
                        let _ = write_all_flushed(&mut wr, &build_call_disconnect()).await;
                        break;
                    }
                    missed_echoes = missed_echoes.saturating_add(1);
                    write_all_flushed(&mut wr, &build_echo_request()).await?;
                }
                maybe_out = recv_out_fut => {
                    let Some(ip_pkt) = maybe_out else {
                        break;
                    };
                    if ip_pkt.is_empty() {
                        continue;
                    }
                    let is_ipv6 = (ip_pkt[0] >> 4) == 6;
                    let ppp_frame = ppp.encapsulate_ip(is_ipv6, &ip_pkt);
                    if let Ok(wire) = encode_sstp_data(&ppp_frame) {
                        write_all_flushed(&mut wr, &wire).await?;
                    }
                }
                frame_res = reader.read_frame() => {
                    let frame = match frame_res {
                        Ok(f) => f,
                        Err(_) => break,
                    };
                    missed_echoes = 0;
                    match frame {
                        SstpFrame::Data(ppp_bytes) => {
                            let events = match ppp.handle_frame(&ppp_bytes) {
                                Ok(ev) => ev,
                                Err(e) => {
                                    tracing::debug!("sstp inbound '{}': malformed PPP frame from {peer_addr}: {e}", cfg.tag);
                                    continue;
                                }
                            };
                            for ev in events {
                                match ev {
                                    PppEvent::SendFrame(f) => {
                                        write_all_flushed(&mut wr, &encode_sstp_data(&f)?).await?;
                                    }
                                    PppEvent::Authenticated(res) => {
                                        // Allocate atomic per-session IP lease ONLY after PPP authentication succeeds.
                                        let allocated = match pool.allocate() {
                                            Ok(l) => l,
                                            Err(e) => {
                                                let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                                                return Err(e);
                                            }
                                        };
                                        pre_auth_permit = None;
                                        let ipcp_server = IpcpServerConfig {
                                            server_ip: allocated.server_v4,
                                            client_ip: allocated.client_v4,
                                            primary_dns: cfg.dns.first().copied(),
                                            secondary_dns: cfg.dns.get(1).copied(),
                                        };
                                        let ipv6cp_server = match (allocated.server_v6, allocated.client_v6) {
                                            (Some(s6), Some(c6)) => Some((ipv6_to_iid(s6), ipv6_to_iid(c6))),
                                            _ => None,
                                        };
                                        tracing::info!(
                                            "sstp inbound '{}': user '{}' authenticated via {:?} (lease {})",
                                            cfg.tag,
                                            res.username,
                                            res.method,
                                            allocated.client_v4
                                        );
                                        lease = Some(allocated);
                                        auth_result = Some(res);
                                        for net_ev in ppp.configure_server_network(ipcp_server, ipv6cp_server) {
                                            if let PppEvent::SendFrame(f) = net_ev {
                                                write_all_flushed(&mut wr, &encode_sstp_data(&f)?).await?;
                                            }
                                        }
                                    }
                                    PppEvent::IpcpUp(_) => {
                                        ipcp_up = true;
                                    }
                                    PppEvent::Ipv6cpUp(_) => {}
                                    PppEvent::IpPacket { is_ipv6, payload } => {
                                        // HARD SECURITY GATE: never forward IP packets before
                                        // Crypto Binding verification succeeds!
                                        if !crypto_binding_verified {
                                            tracing::warn!(
                                                "sstp inbound '{}': client {peer_addr} sent IP data before CALL_CONNECTED Crypto Binding; aborting",
                                                cfg.tag
                                            );
                                            let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                                            bail!("sstp inbound: IP data before crypto binding verification");
                                        }
                                        let Some(lease_ref) = lease.as_ref() else {
                                            let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                                            bail!("sstp inbound: IP data without active address lease");
                                        };
                                        // Source-IP anti-spoofing ACL
                                        if !validate_client_source_ip(lease_ref, is_ipv6, &payload) {
                                            let drops = pool.record_spoof_drop();
                                            tracing::warn!(
                                                "sstp inbound '{}': dropped spoofed IP packet from lease {} (total drops={drops})",
                                                cfg.tag,
                                                lease_ref.client_v4
                                            );
                                            continue;
                                        }
                                        if let Some(tx) = &sess_in_tx {
                                            let _ = tx.try_send(payload);
                                        }
                                    }
                                    PppEvent::Terminated(reason) => {
                                        tracing::info!(
                                            "sstp inbound '{}': session {:?} PPP terminated ({reason})",
                                            cfg.tag,
                                            lease.as_ref().map(|l| l.client_v4)
                                        );
                                        let _ = write_all_flushed(&mut wr, &build_call_disconnect()).await;
                                        return Ok(());
                                    }
                                }
                            }
                        }
                        SstpFrame::Control {
                            msg_type: SSTP_MSG_CALL_CONNECTED,
                            raw_packet,
                            ..
                        } => {
                            let Some(auth) = auth_result.as_ref() else {
                                let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                                bail!("sstp inbound '{}': CALL_CONNECTED before PPP auth completed", cfg.tag);
                            };
                            if crypto_binding_verified {
                                let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                                bail!("sstp inbound '{}': duplicate CALL_CONNECTED", cfg.tag);
                            }
                            let hlak = derive_hlak(auth.mppe_keys.as_ref());
                            match verify_call_connected(
                                &raw_packet,
                                &server_nonce,
                                CERT_HASH_PROTOCOL_BOTH,
                                &cert_hashes,
                                &hlak,
                            ) {
                                Ok(proto) => {
                                    crypto_binding_verified = true;
                                    tracing::info!(
                                        "sstp inbound '{}': Crypto Binding verified ({:?}) for user '{}' ({:?})",
                                        cfg.tag,
                                        proto,
                                        auth.username,
                                        lease.as_ref().map(|l| l.client_v4)
                                    );
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "sstp inbound '{}': Crypto Binding REJECTED for {peer_addr}: {e}",
                                        cfg.tag
                                    );
                                    let _ = write_all_flushed(&mut wr, &build_call_abort()).await;
                                    return Err(e);
                                }
                            }
                        }
                        SstpFrame::Control {
                            msg_type: SSTP_MSG_ECHO_REQUEST,
                            ..
                        } => {
                            write_all_flushed(&mut wr, &build_echo_response()).await?;
                        }
                        SstpFrame::Control {
                            msg_type: SSTP_MSG_ECHO_RESPONSE,
                            ..
                        } => {}
                        SstpFrame::Control {
                            msg_type: SSTP_MSG_CALL_DISCONNECT,
                            ..
                        } => {
                            let _ = write_all_flushed(&mut wr, &build_call_disconnect_ack()).await;
                            break;
                        }
                        SstpFrame::Control {
                            msg_type: SSTP_MSG_CALL_ABORT,
                            ..
                        } => {
                            break;
                        }
                        SstpFrame::Control { msg_type, .. } => {
                            tracing::debug!(
                                "sstp inbound '{}': ignoring control msg 0x{msg_type:04x}",
                                cfg.tag
                            );
                        }
                    }
                }
            }

            // Spawn this session's isolated logical TUN packet loop once BOTH
            // Crypto Binding and IPCP are complete.
            if crypto_binding_verified && ipcp_up && sess_in_tx.is_none() {
                let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
                let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(256);
                let tun_opts = crate::tun_in::TunOptions {
                    udp_timeout: cfg.udp_timeout,
                    endpoint_independent_nat: false,
                    dns_hijack_addrs: if cfg.dns_hijack {
                        cfg.dns.iter().map(|ip| IpAddr::V4(*ip)).collect()
                    } else {
                        Vec::new()
                    },
                    mtu: Some(cfg.mtu.min(ppp.peer_mru().max(576))),
                };
                let handle = tokio::spawn(crate::tun_in::tun_packet_loop_opts(
                    in_rx,
                    out_tx,
                    router.clone(),
                    cfg.tag.clone(),
                    tun_opts,
                ));
                sess_in_tx = Some(in_tx);
                sess_out_rx = Some(out_rx);
                tun_task = Some(handle);
            }
        }
        Ok(())
    }
    .await;

    // Guaranteed clean teardown: drop in_tx, abort per-session tun task, and
    // drop `lease` (`IpLeaseGuard`) so IP is returned immediately.
    drop(sess_in_tx);
    drop(sess_out_rx);
    if let Some(h) = tun_task {
        h.abort();
        let _ = h.await;
    }
    drop(lease);
    drop(pre_auth_permit);
    result
}

/// Serve MS-SSTP inbound over an already-bound `TcpListener` (shared by production
/// `serve_inbound` and localhost integration tests).
pub(crate) async fn serve_inbound_listener(
    listener: tokio::net::TcpListener,
    cfg: Arc<SstpInboundConfig>,
    tls_server: Arc<crate::tls_util::SstpTlsServer>,
    pool: Arc<SessionAddressPool>,
    router: Arc<Router>,
) -> Result<()> {
    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let cfg = cfg.clone();
        let tls_server = tls_server.clone();
        let pool = pool.clone();
        let router = router.clone();
        tokio::spawn(async move {
            match crate::tls_util::accept_sstp_tls(&tls_server, Box::pin(tcp)).await {
                Ok(Some((tls_stream, leaf_cert_der))) => {
                    if let Err(e) = handle_sstp_server_session(
                        tls_stream,
                        leaf_cert_der,
                        cfg.clone(),
                        pool,
                        router,
                        peer_addr,
                    )
                    .await
                    {
                        tracing::debug!(
                            "sstp inbound '{}' session {peer_addr} ended: {e}",
                            cfg.tag
                        );
                    }
                }
                Ok(None) => {
                    // ACME TLS-ALPN-01 challenge probe completed.
                }
                Err(e) => {
                    tracing::debug!(
                        "sstp inbound '{}' TLS accept failed from {peer_addr}: {e}",
                        cfg.tag
                    );
                }
            }
        });
    }
}

pub async fn serve_inbound(v: Value, router: Arc<Router>) -> Result<()> {
    let tag = s_strict(&v, "tag", "sstp inbound")?.unwrap_or("");
    let ctx = if tag.is_empty() {
        "sstp inbound".to_string()
    } else {
        format!("inbound '{tag}' (sstp)")
    };
    let cfg = Arc::new(parse_inbound_config(&v, &ctx)?);
    let tls_server = Arc::new(crate::tls_util::build_sstp_tls_server(&cfg.tls, &ctx)?);
    let pool = SessionAddressPool::new(cfg.ipv4_pool, cfg.ipv6_pool, cfg.max_sessions);
    let bind_addr = SocketAddr::new(cfg.listen, cfg.listen_port);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    tracing::info!(
        "sstp inbound '{}' listening on {} (auth={:?}, pool_gw={}, max_sessions={})",
        cfg.tag,
        bind_addr,
        cfg.auth_policy,
        cfg.ipv4_pool.gateway,
        pool.max_sessions()
    );
    serve_inbound_listener(listener, cfg, tls_server, pool, router).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::check;
    use serde_json::json;

    fn test_self_signed_pem() -> (String, String, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["sstp.example.test".to_string()])
            .expect("rcgen");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let cert_der = cert.cert.der().to_vec();
        (cert_pem, key_pem, cert_der)
    }

    #[test]
    fn crypto_binding_sha256_sha1_and_tamper_rejection() {
        let (_, _, cert_der) = test_self_signed_pem();
        let hashes = CertHashes::from_leaf_der(&cert_der).unwrap();
        let nonce = [0xA5u8; 32];
        let mppe = MppeKeys {
            client_send_key: [0x11u8; 16],
            client_recv_key: [0x22u8; 16],
        };
        let hlak = derive_hlak(Some(&mppe));
        assert_eq!(&hlak[..16], &[0x11u8; 16]);
        assert_eq!(&hlak[16..32], &[0x22u8; 16]);

        // 1. SHA-256 valid roundtrip + tamper tests
        let pkt256 = build_call_connected(SstpHashProto::Sha256, &nonce, &hashes, &hlak);
        assert_eq!(pkt256.len(), 112);
        assert_eq!(
            verify_call_connected(&pkt256, &nonce, CERT_HASH_PROTOCOL_BOTH, &hashes, &hlak)
                .unwrap(),
            SstpHashProto::Sha256
        );

        // Tamper 1 byte in Nonce (offset 20) -> MUST fail
        let mut bad_nonce = pkt256;
        bad_nonce[20] ^= 0x01;
        assert!(
            verify_call_connected(&bad_nonce, &nonce, CERT_HASH_PROTOCOL_BOTH, &hashes, &hlak)
                .is_err()
        );

        // Tamper 1 byte in CertHash (offset 55) -> MUST fail
        let mut bad_cert = pkt256;
        bad_cert[55] ^= 0x80;
        assert!(
            verify_call_connected(&bad_cert, &nonce, CERT_HASH_PROTOCOL_BOTH, &hashes, &hlak)
                .is_err()
        );

        // Tamper 1 byte in CompoundMAC (offset 99) -> MUST fail
        let mut bad_mac = pkt256;
        bad_mac[99] ^= 0x01;
        assert!(
            verify_call_connected(&bad_mac, &nonce, CERT_HASH_PROTOCOL_BOTH, &hashes, &hlak)
                .is_err()
        );

        // Wrong HLAK (MITM / mismatched password) -> MUST fail
        let mut wrong_hlak = hlak;
        wrong_hlak[0] ^= 0x01;
        assert!(
            verify_call_connected(&pkt256, &nonce, CERT_HASH_PROTOCOL_BOTH, &hashes, &wrong_hlak)
                .is_err()
        );

        // 2. SHA-1 valid roundtrip (zero HLAK for PAP/CHAP-MD5) + non-zero padding tamper rejection
        let zero_hlak = derive_hlak(None);
        assert_eq!(zero_hlak, [0u8; 32]);
        let pkt1 = build_call_connected(SstpHashProto::Sha1, &nonce, &hashes, &zero_hlak);
        assert_eq!(
            verify_call_connected(&pkt1, &nonce, CERT_HASH_PROTOCOL_SHA1, &hashes, &zero_hlak)
                .unwrap(),
            SstpHashProto::Sha1
        );
        // Server only allows SHA-256 -> SHA-1 packet MUST be rejected
        assert!(verify_call_connected(
            &pkt1,
            &nonce,
            CERT_HASH_PROTOCOL_SHA256,
            &hashes,
            &zero_hlak
        )
        .is_err());
        // Tamper SHA-1 CertHash padding byte -> MUST fail
        let mut bad_pad = pkt1;
        bad_pad[75] = 0x01;
        assert!(
            verify_call_connected(&bad_pad, &nonce, CERT_HASH_PROTOCOL_SHA1, &hashes, &zero_hlak)
                .is_err()
        );
    }

    #[tokio::test]
    async fn http_duplex_reader_preserves_coalesced_sstp_frame() {
        let (mut tx, rx) = tokio::io::duplex(4096);
        let mut wire = format_server_http_response().as_bytes().to_vec();
        let ack = build_call_connect_ack(CERT_HASH_PROTOCOL_BOTH, &[0x42u8; 32]);
        wire.extend_from_slice(&ack);
        tx.write_all(&wire).await.unwrap();
        drop(tx);

        let mut reader = SstpStreamReader::new(rx);
        let hdr = reader.read_http_header().await.unwrap();
        validate_client_http_response(&hdr).unwrap();
        let frame = reader.read_frame().await.unwrap();
        match frame {
            SstpFrame::Control {
                msg_type: SSTP_MSG_CALL_CONNECT_ACK,
                attrs,
                ..
            } => {
                let (mask, nonce) = parse_crypto_binding_req(&attrs).unwrap();
                assert_eq!(mask, CERT_HASH_PROTOCOL_BOTH);
                assert_eq!(nonce, [0x42u8; 32]);
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn l0_sstp_outbound_and_inbound_schema_loud_fail() {
        let (cert_pem, key_pem, _) = test_self_signed_pem();

        // Valid outbound + valid inbound passes check()
        let valid_cfg = json!({
            "inbounds": [{
                "type": "sstp",
                "tag": "sstp-in",
                "listen": "127.0.0.1",
                "listen_port": 8443,
                "tls": {
                    "enabled": true,
                    "certificate": cert_pem,
                    "key": key_pem
                },
                "users": [{"username": "alice", "password": "secret"}],
                "auth": "mschapv2",
                "address_pool": ["10.20.0.1/24", "fd20::1/64"],
                "dns": ["1.1.1.1", "8.8.8.8"],
                "dns_hijack": false,
                "mtu": 1400,
                "max_sessions": 64,
                "keepalive_interval": "60s",
                "udp_timeout": "300s"
            }],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {
                    "type": "sstp",
                    "tag": "sstp-out",
                    "server": "vpn.example.com",
                    "server_port": 443,
                    "username": "vpn",
                    "password": "vpn",
                    "auth": "mschapv2",
                    "tls": {"enabled": true, "server_name": "vpn.example.com"},
                    "mtu": 1400,
                    "ipv6": false,
                    "keepalive_interval": "30s",
                    "udp_timeout": "120s",
                    "detour": "direct"
                }
            ]
        });
        assert!(check(&valid_cfg).is_ok(), "valid sstp config failed check: {:?}", check(&valid_cfg));

        // 1. Outbound tls.enabled = false -> loud fail
        let bad_ob_tls = json!({
            "outbounds": [{
                "type": "sstp", "tag": "o", "server": "1.2.3.4",
                "username": "vpn", "password": "vpn",
                "tls": {"enabled": false}
            }]
        });
        assert!(check(&bad_ob_tls).is_err());

        // 2. Unknown bypass switches (skip_crypto_binding / cert_hash_override / mppe) -> loud fail
        for bad_key in [
            "skip_crypto_binding",
            "cert_hash_override",
            "allow_insecure_binding",
            "mppe",
        ] {
            let mut ob = json!({
                "type": "sstp", "tag": "o", "server": "1.2.3.4",
                "username": "vpn", "password": "vpn"
            });
            ob[bad_key] = json!(true);
            assert!(
                check(&json!({"outbounds": [ob]})).is_err(),
                "outbound should reject unknown field '{bad_key}'"
            );
        }

        // 3. Outbound invalid auth / mtu / port 0 / keepalive out of range -> loud fail
        for bad_ob in [
            json!({"type":"sstp","tag":"o","server":"1.2.3.4","username":"u","password":"p","auth":"eap"}),
            json!({"type":"sstp","tag":"o","server":"1.2.3.4","username":"u","password":"p","mtu":500}),
            json!({"type":"sstp","tag":"o","server":"1.2.3.4","server_port":0,"username":"u","password":"p"}),
            json!({"type":"sstp","tag":"o","server":"1.2.3.4","username":"u","password":"p","keepalive_interval":"5s"}),
        ] {
            assert!(check(&json!({"outbounds": [bad_ob]})).is_err());
        }

        // 4. Inbound missing cert/key -> loud fail
        let bad_in_nocert = json!({
            "inbounds": [{
                "type": "sstp", "tag": "i", "listen": "127.0.0.1", "listen_port": 443,
                "tls": {"enabled": true},
                "users": [{"username": "a", "password": "b"}],
                "address_pool": ["10.20.0.1/24"]
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        assert!(check(&bad_in_nocert).is_err());

        // 5. Inbound tls.enabled = false -> loud fail
        let bad_in_tls_off = json!({
            "inbounds": [{
                "type": "sstp", "tag": "i", "listen": "127.0.0.1", "listen_port": 443,
                "tls": {"enabled": false, "certificate": cert_pem, "key": key_pem},
                "users": [{"username": "a", "password": "b"}],
                "address_pool": ["10.20.0.1/24"]
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        assert!(check(&bad_in_tls_off).is_err());

        // 6. Inbound empty users / duplicate user / /32 pool / /31 pool / invalid auth "auto" / >2 dns -> loud fail
        for bad_in in [
            json!({"type":"sstp","tag":"i","tls":{"enabled":true,"certificate":cert_pem,"key":key_pem},"users":[],"address_pool":["10.20.0.1/24"]}),
            json!({"type":"sstp","tag":"i","tls":{"enabled":true,"certificate":cert_pem,"key":key_pem},"users":[{"username":"a","password":"1"},{"username":"a","password":"2"}],"address_pool":["10.20.0.1/24"]}),
            json!({"type":"sstp","tag":"i","tls":{"enabled":true,"certificate":cert_pem,"key":key_pem},"users":[{"username":"a","password":"1"}],"address_pool":["10.20.0.1/32"]}),
            json!({"type":"sstp","tag":"i","tls":{"enabled":true,"certificate":cert_pem,"key":key_pem},"users":[{"username":"a","password":"1"}],"address_pool":["10.20.0.1/31"]}),
            json!({"type":"sstp","tag":"i","tls":{"enabled":true,"certificate":cert_pem,"key":key_pem},"users":[{"username":"a","password":"1"}],"address_pool":["10.20.0.1/24"],"auth":"auto"}),
            json!({"type":"sstp","tag":"i","tls":{"enabled":true,"certificate":cert_pem,"key":key_pem},"users":[{"username":"a","password":"1"}],"address_pool":["10.20.0.1/24"],"dns":["1.1.1.1","8.8.8.8","9.9.9.9"]}),
            json!({"type":"sstp","tag":"i","tls":{"enabled":true,"certificate":cert_pem,"key":key_pem},"users":[{"username":"a","password":"1"}],"address_pool":["10.20.0.1/24"],"skip_crypto_binding":true}),
        ] {
            assert!(
                check(&json!({"inbounds": [bad_in], "outbounds": [{"type":"direct","tag":"direct"}]})).is_err(),
                "inbound should fail check: {bad_in}"
            );
        }
    }

    #[test]
    fn session_address_pool_atomic_lease_raii_release_and_exhaustion() {
        let v4 = parse_ipv4_pool_cidr("10.20.0.1/30", "test").unwrap();
        // /30 has network .0, gateway .1, only 1 usable client .2, broadcast .3
        let pool = SessionAddressPool::new(v4, None, 10);
        assert_eq!(pool.active_sessions(), 0);
        let l1 = pool.allocate().unwrap();
        assert_eq!(l1.server_v4, Ipv4Addr::new(10, 20, 0, 1));
        assert_eq!(l1.client_v4, Ipv4Addr::new(10, 20, 0, 2));
        assert_eq!(pool.active_sessions(), 1);
        // Pool exhausted
        assert!(pool.allocate().is_err());
        // Dropping guard atomically releases IP for immediate reuse
        drop(l1);
        assert_eq!(pool.active_sessions(), 0);
        let l2 = pool.allocate().unwrap();
        assert_eq!(l2.client_v4, Ipv4Addr::new(10, 20, 0, 2));
    }

    #[test]
    fn source_ip_acl_drops_spoofed_v4_and_v6_packets() {
        let v4 = parse_ipv4_pool_cidr("10.20.0.1/24", "test").unwrap();
        let v6 = parse_ipv6_pool_cidr("fd20::1/64", "test").unwrap();
        let pool = SessionAddressPool::new(v4, Some(v6), 10);
        let lease_a = pool.allocate().unwrap();
        let lease_b = pool.allocate().unwrap();
        assert_eq!(lease_a.client_v4, Ipv4Addr::new(10, 20, 0, 2));
        assert_eq!(lease_b.client_v4, Ipv4Addr::new(10, 20, 0, 3));

        // Valid IPv4 packet from lease_a
        let valid_v4 = crate::tun_in::build_ip(
            IpAddr::V4(lease_a.client_v4),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            17,
            &[0u8; 8],
        );
        assert!(validate_client_source_ip(&lease_a, false, &valid_v4));
        // Spoofed IPv4 packet claiming lease_b's IP on lease_a's tunnel -> MUST be rejected
        let spoof_v4 = crate::tun_in::build_ip(
            IpAddr::V4(lease_b.client_v4),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            17,
            &[0u8; 8],
        );
        assert!(!validate_client_source_ip(&lease_a, false, &spoof_v4));

        // Valid IPv6 global & link-local vs spoofed IPv6
        let valid_v6 = crate::tun_in::build_ip(
            IpAddr::V6(lease_a.client_v6.unwrap()),
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            17,
            &[0u8; 8],
        );
        assert!(validate_client_source_ip(&lease_a, true, &valid_v6));
        let valid_ll = crate::tun_in::build_ip(
            IpAddr::V6(iid_to_link_local(ipv6_to_iid(lease_a.client_v6.unwrap()))),
            IpAddr::V6("fe80::1".parse().unwrap()),
            58,
            &[0u8; 8],
        );
        assert!(validate_client_source_ip(&lease_a, true, &valid_ll));
        let spoof_v6 = crate::tun_in::build_ip(
            IpAddr::V6(lease_b.client_v6.unwrap()),
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            17,
            &[0u8; 8],
        );
        assert!(!validate_client_source_ip(&lease_a, true, &spoof_v6));
    }

    #[tokio::test]
    async fn sstp_server_rejects_bad_http_and_aborts_tampered_crypto_binding() {
        let (cert_pem, key_pem, cert_der) = test_self_signed_pem();
        let inbound_json = json!({
            "type": "sstp",
            "tag": "sstp-in",
            "listen": "127.0.0.1",
            "listen_port": 8443,
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem},
            "users": [{"username": "alice", "password": "secret"}],
            "auth": "mschapv2",
            "address_pool": ["10.20.0.1/24"]
        });
        let cfg = Arc::new(parse_inbound_config(&inbound_json, "test").unwrap());
        let pool = SessionAddressPool::new(cfg.ipv4_pool, cfg.ipv6_pool, cfg.max_sessions);
        let router = Arc::new(
            Router::new(
                &json!({"outbounds": [{"type": "direct", "tag": "direct"}]}),
                {
                    let mut r = Registry::default();
                    let d = crate::outbound_basic::build(
                        &json!({"type": "direct", "tag": "direct"}),
                        &r,
                    )
                    .unwrap()
                    .unwrap();
                    r.order.push("direct".into());
                    r.outbounds.insert("direct".into(), d);
                    r
                },
            )
            .unwrap(),
        );

        // 1. Bad HTTP method -> 400 Bad Request
        let (mut cli, srv) = tokio::io::duplex(4096);
        let srv_task = tokio::spawn(handle_sstp_server_session(
            Box::pin(srv),
            cert_der.clone(),
            cfg.clone(),
            pool.clone(),
            router.clone(),
            "127.0.0.1:10000".parse().unwrap(),
        ));
        cli.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = cli.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.starts_with("HTTP/1.1 400"), "got {resp}");
        assert!(srv_task.await.unwrap().is_err());

        // 2. Tampered Crypto Binding -> server MUST send CALL_ABORT and release IP lease
        let (cli2, srv2) = tokio::io::duplex(16384);
        let srv_task2 = tokio::spawn(handle_sstp_server_session(
            Box::pin(srv2),
            cert_der.clone(),
            cfg.clone(),
            pool.clone(),
            router.clone(),
            "127.0.0.1:10001".parse().unwrap(),
        ));
        let (rd, mut wr) = tokio::io::split(cli2);
        let mut reader = SstpStreamReader::new(rd);
        write_all_flushed(&mut wr, format_client_http_request("sstp.example.test").as_bytes())
            .await
            .unwrap();
        let hdr = reader.read_http_header().await.unwrap();
        validate_client_http_response(&hdr).unwrap();
        write_all_flushed(&mut wr, &build_call_connect_request())
            .await
            .unwrap();
        let ack = reader.read_frame().await.unwrap();
        let (_, nonce) = match ack {
            SstpFrame::Control {
                msg_type: SSTP_MSG_CALL_CONNECT_ACK,
                attrs,
                ..
            } => parse_crypto_binding_req(&attrs).unwrap(),
            other => panic!("expected CALL_CONNECT_ACK, got {other:?}"),
        };

        let mut ppp = PppEngine::new(PppConfig {
            role: PppRole::Client,
            mru: 1400,
            auth_policy: LcpAuthPolicy::MsChapV2,
            credentials: PppCredentials::Client {
                username: "alice".to_string(),
                password: "secret".to_string(),
            },
            enable_ipv6: false,
            ipcp_server: None,
            ipv6cp_server: None,
            ccp_policy: CcpPolicy::ProtocolReject,
        });
        for ev in ppp.start() {
            if let PppEvent::SendFrame(f) = ev {
                write_all_flushed(&mut wr, &encode_sstp_data(&f).unwrap())
                    .await
                    .unwrap();
            }
        }
        let hashes = CertHashes::from_leaf_der(&cert_der).unwrap();
        let mut sent_tampered = false;
        let mut got_abort = false;
        for _ in 0..30 {
            let Ok(frame) = reader.read_frame().await else {
                break;
            };
            match frame {
                SstpFrame::Data(ppp_bytes) => {
                    for ev in ppp.handle_frame(&ppp_bytes).unwrap() {
                        match ev {
                            PppEvent::SendFrame(f) => {
                                let _ = write_all_flushed(&mut wr, &encode_sstp_data(&f).unwrap())
                                    .await;
                            }
                            PppEvent::Authenticated(res) => {
                                let hlak = derive_hlak(res.mppe_keys.as_ref());
                                let mut cc = build_call_connected(
                                    SstpHashProto::Sha256,
                                    &nonce,
                                    &hashes,
                                    &hlak,
                                );
                                // Flip 1 bit in CompoundMAC
                                cc[111] ^= 0x01;
                                write_all_flushed(&mut wr, &cc).await.unwrap();
                                sent_tampered = true;
                            }
                            _ => {}
                        }
                    }
                }
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_ABORT,
                    ..
                } => {
                    got_abort = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(sent_tampered, "should have reached MS-CHAPv2 auth and sent tampered binding");
        assert!(got_abort, "server MUST reply CALL_ABORT on tampered Crypto Binding");
        assert!(srv_task2.await.unwrap().is_err());
        // Lease MUST be released back to pool!
        assert_eq!(pool.active_sessions(), 0);
    }

    /// Test outbound that forwards TCP to localhost and echoes UDP datagrams in-memory
    /// (bypassing container seccomp/netfilter `EPERM` on OS UDP `sendto` while exercising
    /// the full SSTP -> PPP -> ACL -> `tun_packet_loop_opts` -> `Router` -> `UdpSession` path).
    struct TestEchoOutbound;

    struct InMemoryEchoUdp {
        tx: mpsc::Sender<(Addr, Vec<u8>)>,
        rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
    }

    #[async_trait]
    impl UdpSession for InMemoryEchoUdp {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            self.tx
                .send((dest.clone(), data.to_vec()))
                .await
                .map_err(|_| anyhow!("echo udp closed"))
        }

        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow!("echo udp closed"))
        }
    }

    #[async_trait]
    impl Outbound for TestEchoOutbound {
        fn tag(&self) -> &str {
            "direct"
        }

        fn kind(&self) -> &str {
            "direct"
        }

        async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
            let sa = dest.resolve().await?;
            let s = tokio::net::TcpStream::connect(sa).await?;
            Ok(Box::pin(s))
        }

        async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_tcp(dest).await
        }

        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            let (tx, rx) = mpsc::channel(32);
            Ok(Box::new(InMemoryEchoUdp {
                tx,
                rx: Mutex::new(rx),
            }))
        }

        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_udp(dest).await
        }
    }

    async fn spawn_local_sstp_test_server(
        users: Value,
    ) -> (
        SocketAddr,
        Arc<SessionAddressPool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (cert_pem, key_pem, _) = test_self_signed_pem();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let inbound_json = json!({
            "type": "sstp",
            "tag": "sstp-in",
            "listen": "127.0.0.1",
            "listen_port": addr.port(),
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem},
            "users": users,
            "auth": "mschapv2",
            "address_pool": ["10.20.0.1/24"],
            "dns": ["1.1.1.1", "8.8.8.8"],
            "dns_hijack": false,
            "mtu": 1400,
            "max_sessions": 16
        });
        let cfg = Arc::new(parse_inbound_config(&inbound_json, "test-in").unwrap());
        let tls_server = Arc::new(
            crate::tls_util::build_sstp_tls_server(&cfg.tls, "test-in").unwrap(),
        );
        let pool = SessionAddressPool::new(cfg.ipv4_pool, cfg.ipv6_pool, cfg.max_sessions);
        let mut reg = Registry::default();
        let direct: OutboundRef = Arc::new(TestEchoOutbound);
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), direct);
        let router = Arc::new(
            Router::new(
                &json!({"outbounds": [{"type": "direct", "tag": "direct"}]}),
                reg,
            )
            .unwrap(),
        );
        let pool_ret = pool.clone();
        let task = tokio::spawn(async move {
            let _ = serve_inbound_listener(listener, cfg, tls_server, pool, router).await;
        });
        (addr, pool_ret, task)
    }

    fn build_test_sstp_client(server: SocketAddr, tag: &str, user: &str, pass: &str) -> Arc<SstpOutbound> {
        let cfg_json = json!({
            "type": "sstp",
            "tag": tag,
            "server": server.ip().to_string(),
            "server_port": server.port(),
            "username": user,
            "password": pass,
            "auth": "mschapv2",
            "tls": {"enabled": true, "server_name": "sstp.example.test", "insecure": true},
            "mtu": 1400,
            "keepalive_interval": "60s",
            "udp_timeout": "60s"
        });
        let cfg = parse_outbound_config(&cfg_json, tag).unwrap();
        Arc::new(SstpOutbound {
            cfg,
            detour: None,
            bootstrap_resolver: Arc::new(crate::dns::BootstrapResolver::new(
                tag.to_string(),
                std::iter::empty(),
                None,
            )),
            dns: std::sync::Mutex::new(None),
            session: Mutex::new(None),
        })
    }

    #[tokio::test]
    async fn sstp_end_to_end_tcp_udp_and_concurrent_two_client_isolation() {
        // 1. Spawn local TCP echo server and local UDP echo server
        let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_addr = tcp_echo.local_addr().unwrap();
        let tcp_echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let udp_echo_addr: SocketAddr = "198.51.100.10:5353".parse().unwrap();

        // 2. Spawn real SSTP inbound server over localhost TLS
        let (sstp_addr, pool, sstp_srv_task) = spawn_local_sstp_test_server(json!([
            {"username": "alice", "password": "pw1"},
            {"username": "bob", "password": "pw2"},
            {"username": "charlie", "password": "pw3"}
        ]))
        .await;

        // 3. Connect client A (alice) and client B (bob) concurrently
        let client_a = build_test_sstp_client(sstp_addr, "sstp-a", "alice", "pw1");
        let client_b = build_test_sstp_client(sstp_addr, "sstp-b", "bob", "pw2");

        let mut sa = client_a
            .dial_tcp(&Addr::Socket(tcp_echo_addr))
            .await
            .expect("client A TCP dial through SSTP");
        let mut sb = client_b
            .dial_tcp(&Addr::Socket(tcp_echo_addr))
            .await
            .expect("client B TCP dial through SSTP");

        // Verify distinct IP leases from pool
        let ip_a = client_a.active_local_ips().await.unwrap()[0];
        let ip_b = client_b.active_local_ips().await.unwrap()[0];
        assert_ne!(ip_a, ip_b, "concurrent clients MUST get distinct leased IPs");
        assert_eq!(pool.active_sessions(), 2);

        // Bidirectional TCP echo on both clients simultaneously
        sa.write_all(b"hello-from-alice").await.unwrap();
        sb.write_all(b"hello-from-bob").await.unwrap();
        let mut ra = [0u8; 16];
        let mut rb = [0u8; 14];
        sa.read_exact(&mut ra).await.unwrap();
        sb.read_exact(&mut rb).await.unwrap();
        assert_eq!(&ra, b"hello-from-alice");
        assert_eq!(&rb, b"hello-from-bob");

        // Bidirectional UDP echo through SSTP tunnel on client B
        let udp_b = client_b
            .dial_udp(&Addr::Socket(udp_echo_addr))
            .await
            .expect("client B UDP dial through SSTP");
        udp_b
            .send(&Addr::Socket(udp_echo_addr), b"sstp-udp-ping")
            .await
            .unwrap();
        let (from, payload) = tokio::time::timeout(Duration::from_secs(5), udp_b.recv())
            .await
            .expect("UDP echo recv timeout")
            .unwrap();
        assert_eq!(from, Addr::Socket(udp_echo_addr));
        assert_eq!(payload, b"sstp-udp-ping");

        // 4. Disconnect client A -> lease released immediately while client B stays alive!
        drop(sa);
        client_a.close_session().await;
        // Give server loop a brief moment to observe CALL_DISCONNECT and drop IpLeaseGuard
        for _ in 0..30 {
            if pool.active_sessions() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            pool.active_sessions(),
            1,
            "client A lease MUST be released promptly upon disconnect"
        );

        // Client B existing TCP stream MUST continue uninterrupted!
        sb.write_all(b"still-alive-bob!").await.unwrap();
        let mut rb2 = [0u8; 16];
        sb.read_exact(&mut rb2).await.unwrap();
        assert_eq!(&rb2, b"still-alive-bob!");

        // Client C connects and reuses client A's released IP!
        let client_c = build_test_sstp_client(sstp_addr, "sstp-c", "charlie", "pw3");
        let mut sc = client_c
            .dial_tcp(&Addr::Socket(tcp_echo_addr))
            .await
            .expect("client C TCP dial");
        let ip_c = client_c.active_local_ips().await.unwrap()[0];
        assert_eq!(ip_c, ip_a, "released lease IP should be reusable by client C");
        sc.write_all(b"charlie-ok").await.unwrap();
        let mut rc = [0u8; 10];
        sc.read_exact(&mut rc).await.unwrap();
        assert_eq!(&rc, b"charlie-ok");

        // Cleanup
        drop(sb);
        drop(sc);
        client_b.close_session().await;
        client_c.close_session().await;
        sstp_srv_task.abort();
        tcp_echo_task.abort();
    }

    // =========================================================================
    // Regression Tests for M3 Verification Findings (P1-1..3, P2-1..4, P3-2)
    // =========================================================================

    struct TrackingOutbound {
        active_tcp: Arc<std::sync::atomic::AtomicUsize>,
        active_udp: Arc<std::sync::atomic::AtomicUsize>,
        udp_dials: Arc<std::sync::atomic::AtomicUsize>,
    }

    struct TrackingTcpStream {
        inner: tokio::net::TcpStream,
        active_tcp: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for TrackingTcpStream {
        fn drop(&mut self) {
            self.active_tcp.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl tokio::io::AsyncRead for TrackingTcpStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for TrackingTcpStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct TrackingEchoUdp {
        tx: mpsc::Sender<(Addr, Vec<u8>)>,
        rx: Mutex<mpsc::Receiver<(Addr, Vec<u8>)>>,
        active_udp: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for TrackingEchoUdp {
        fn drop(&mut self) {
            self.active_udp.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl UdpSession for TrackingEchoUdp {
        async fn send(&self, dest: &Addr, data: &[u8]) -> Result<()> {
            self.tx
                .send((dest.clone(), data.to_vec()))
                .await
                .map_err(|_| anyhow!("tracking echo udp closed"))
        }

        async fn recv(&self) -> Result<(Addr, Vec<u8>)> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow!("tracking echo udp closed"))
        }
    }

    #[async_trait]
    impl Outbound for TrackingOutbound {
        fn tag(&self) -> &str {
            "direct"
        }

        fn kind(&self) -> &str {
            "direct"
        }

        async fn dial_tcp(&self, dest: &Addr) -> Result<BoxStream> {
            let sa = dest.resolve().await?;
            let s = tokio::net::TcpStream::connect(sa).await?;
            self.active_tcp.fetch_add(1, Ordering::SeqCst);
            Ok(Box::pin(TrackingTcpStream {
                inner: s,
                active_tcp: self.active_tcp.clone(),
            }))
        }

        async fn dial_tcp_ctx(&self, dest: &Addr, ctx: &DialContext) -> Result<BoxStream> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_tcp(dest).await
        }

        async fn dial_udp(&self, _dest: &Addr) -> Result<Box<dyn UdpSession>> {
            self.udp_dials.fetch_add(1, Ordering::SeqCst);
            self.active_udp.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = mpsc::channel(32);
            Ok(Box::new(TrackingEchoUdp {
                tx,
                rx: Mutex::new(rx),
                active_udp: self.active_udp.clone(),
            }))
        }

        async fn dial_udp_ctx(
            &self,
            dest: &Addr,
            ctx: &DialContext,
        ) -> Result<Box<dyn UdpSession>> {
            crate::core::check_test_direct_ctx(self.tag(), dest, ctx)?;
            self.dial_udp(dest).await
        }
    }

    /// P1-1 + P3-2b regression: disconnecting an SSTP client with active TCP and UDP
    /// flows MUST abort `tun_packet_loop_opts` child tasks and drop upstream sockets/UdpSessions
    /// deterministically (zero task/socket leak), and small MTU (700B) transfers cleanly.
    #[tokio::test]
    async fn p1_1_disconnect_drops_tun_tcp_and_udp_subtasks_and_respects_mtu() {
        let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_echo_addr = tcp_echo.local_addr().unwrap();
        let tcp_echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let active_tcp = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let active_udp = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let udp_dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let (cert_pem, key_pem, _) = test_self_signed_pem();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sstp_addr = listener.local_addr().unwrap();
        let inbound_json = json!({
            "type": "sstp",
            "tag": "sstp-leak-test",
            "listen": "127.0.0.1",
            "listen_port": sstp_addr.port(),
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem},
            "users": [{"username": "alice", "password": "pw"}],
            "auth": "mschapv2",
            "address_pool": ["10.21.0.1/24"],
            "mtu": 700,
            "max_sessions": 8
        });
        let cfg = Arc::new(parse_inbound_config(&inbound_json, "test-leak").unwrap());
        let tls_server = Arc::new(
            crate::tls_util::build_sstp_tls_server(&cfg.tls, "test-leak").unwrap(),
        );
        let pool = SessionAddressPool::new(cfg.ipv4_pool, cfg.ipv6_pool, cfg.max_sessions);
        let mut reg = Registry::default();
        reg.order.push("direct".into());
        reg.outbounds.insert(
            "direct".into(),
            Arc::new(TrackingOutbound {
                active_tcp: active_tcp.clone(),
                active_udp: active_udp.clone(),
                udp_dials: udp_dials.clone(),
            }),
        );
        let router = Arc::new(
            Router::new(
                &json!({"outbounds": [{"type": "direct", "tag": "direct"}]}),
                reg,
            )
            .unwrap(),
        );
        let srv_pool = pool.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_inbound_listener(listener, cfg, tls_server, srv_pool, router).await;
        });

        let client = build_test_sstp_client(sstp_addr, "sstp-leak-cli", "alice", "pw");
        let mut tcp_s = client
            .dial_tcp(&Addr::Socket(tcp_echo_addr))
            .await
            .expect("dial tcp");
        // Exercise multi-segment TCP transfer under small 700B server MTU (P3-2b)
        let payload = vec![0x5Au8; 2500];
        tcp_s.write_all(&payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        tcp_s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);

        let udp_target: SocketAddr = "198.51.100.77:5555".parse().unwrap();
        let udp_s = client
            .dial_udp(&Addr::Socket(udp_target))
            .await
            .expect("dial udp");
        udp_s.send(&Addr::Socket(udp_target), b"ping-leak").await.unwrap();
        let (_, resp) = tokio::time::timeout(Duration::from_secs(5), udp_s.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp, b"ping-leak");

        assert_eq!(active_tcp.load(Ordering::SeqCst), 1);
        assert_eq!(active_udp.load(Ordering::SeqCst), 1);
        assert_eq!(pool.active_sessions(), 1);

        // Abruptly disconnect client while both TCP and UDP flows are still open!
        client.close_session().await;
        drop(tcp_s);
        drop(udp_s);

        for _ in 0..80 {
            if active_tcp.load(Ordering::SeqCst) == 0
                && active_udp.load(Ordering::SeqCst) == 0
                && pool.active_sessions() == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            active_tcp.load(Ordering::SeqCst),
            0,
            "TCP upstream flow task MUST be aborted and dropped on SSTP disconnect"
        );
        assert_eq!(
            active_udp.load(Ordering::SeqCst),
            0,
            "UDP upstream recv/send tasks MUST be aborted and dropped on SSTP disconnect"
        );
        assert_eq!(pool.active_sessions(), 0);

        srv_task.abort();
        tcp_echo_task.abort();
    }

    /// P1-2 regression: both `run_client_handshake` and `handle_sstp_server_session` MUST
    /// tolerate RFC 1570 LCP Identification (Code 12) and reply RFC 1661 Code-Reject(7)
    /// for unknown LCP control codes without aborting handshake.
    #[tokio::test]
    async fn p1_2_sstp_handshake_handles_lcp_code12_and_unknown_code_reject() {
        use crate::ppp::frame::{
            decode_ctrl, decode_frame, encode_ctrl, encode_frame, CODE_CODE_REJ,
            CODE_IDENTIFICATION, PROTO_LCP,
        };

        let (_, _, cert_der) = test_self_signed_pem();
        let hashes = CertHashes::from_leaf_der(&cert_der).unwrap();
        let (cli_stream, srv_stream) = tokio::io::duplex(32768);

        let ob_json = json!({
            "type": "sstp",
            "tag": "sstp-lcp12-cli",
            "server": "127.0.0.1",
            "server_port": 443,
            "username": "alice",
            "password": "secret",
            "auth": "mschapv2"
        });
        let ob_cfg = parse_outbound_config(&ob_json, "sstp-lcp12-cli").unwrap();
        let cert_der_c = cert_der.clone();

        // Mock server that injects LCP Code 12 (Identification) and unknown LCP Code 99
        // during handshake, asserts client replies Code-Reject(7) for Code 99, then completes handshake.
        let srv_task = tokio::spawn(async move {
            let (rd, mut wr) = tokio::io::split(srv_stream);
            let mut reader = SstpStreamReader::new(rd);
            let hdr = reader.read_http_header().await.unwrap();
            validate_server_http_request(&hdr).unwrap();
            write_all_flushed(&mut wr, format_server_http_response().as_bytes())
                .await
                .unwrap();

            let req = reader.read_frame().await.unwrap();
            assert!(matches!(
                req,
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_CONNECT_REQUEST,
                    ..
                }
            ));
            let nonce = [0x33u8; 32];
            write_all_flushed(&mut wr, &build_call_connect_ack(CERT_HASH_PROTOCOL_BOTH, &nonce))
                .await
                .unwrap();

            let mut users = HashMap::new();
            users.insert("alice".to_string(), "secret".to_string());
            let mut ppp = PppEngine::new(PppConfig {
                role: PppRole::Server,
                mru: 1400,
                auth_policy: LcpAuthPolicy::MsChapV2,
                credentials: PppCredentials::Server {
                    users,
                    server_name: "rras-mock".to_string(),
                },
                enable_ipv6: false,
                ipcp_server: Some(IpcpServerConfig {
                    server_ip: Ipv4Addr::new(10, 30, 0, 1),
                    client_ip: Ipv4Addr::new(10, 30, 0, 2),
                    primary_dns: None,
                    secondary_dns: None,
                }),
                ipv6cp_server: None,
                ccp_policy: CcpPolicy::ProtocolReject,
            });
            for ev in ppp.start() {
                if let PppEvent::SendFrame(f) = ev {
                    write_all_flushed(&mut wr, &encode_sstp_data(&f).unwrap())
                        .await
                        .unwrap();
                }
            }

            // Inject RFC 1570 Code 12 (Identification "MSRASV5.20") + unknown Code 99
            let mut id_payload = vec![0x01, 0x02, 0x03, 0x04];
            id_payload.extend_from_slice(b"MSRASV5.20");
            let code12_frame =
                encode_frame(PROTO_LCP, &encode_ctrl(CODE_IDENTIFICATION, 1, &id_payload), false, false);
            write_all_flushed(&mut wr, &encode_sstp_data(&code12_frame).unwrap())
                .await
                .unwrap();

            let unk_ctrl = encode_ctrl(99, 77, &[0xAA, 0xBB]);
            let unk_frame = encode_frame(PROTO_LCP, &unk_ctrl, false, false);
            write_all_flushed(&mut wr, &encode_sstp_data(&unk_frame).unwrap())
                .await
                .unwrap();

            let mut saw_code_reject = false;
            let mut verified_cb = false;
            let mut auth_res: Option<PppAuthResult> = None;
            let mut ipcp_up = false;

            for _ in 0..40 {
                let frame = reader.read_frame().await.unwrap();
                match frame {
                    SstpFrame::Data(raw) => {
                        if let Ok(dec) = decode_frame(&raw) {
                            if dec.protocol == PROTO_LCP {
                                if let Ok(c) = decode_ctrl(&dec.payload) {
                                    if c.code == CODE_CODE_REJ && c.data == unk_ctrl {
                                        saw_code_reject = true;
                                    }
                                }
                            }
                        }
                        for ev in ppp.handle_frame(&raw).unwrap() {
                            match ev {
                                PppEvent::SendFrame(f) => {
                                    write_all_flushed(&mut wr, &encode_sstp_data(&f).unwrap())
                                        .await
                                        .unwrap();
                                }
                                PppEvent::Authenticated(r) => auth_res = Some(r),
                                PppEvent::IpcpUp(_) => ipcp_up = true,
                                _ => {}
                            }
                        }
                    }
                    SstpFrame::Control {
                        msg_type: SSTP_MSG_CALL_CONNECTED,
                        raw_packet,
                        ..
                    } => {
                        let hlak = derive_hlak(auth_res.as_ref().and_then(|r| r.mppe_keys.as_ref()));
                        verify_call_connected(
                            &raw_packet,
                            &nonce,
                            CERT_HASH_PROTOCOL_BOTH,
                            &hashes,
                            &hlak,
                        )
                        .unwrap();
                        verified_cb = true;
                    }
                    _ => {}
                }
                if saw_code_reject && verified_cb && ipcp_up {
                    break;
                }
            }
            assert!(saw_code_reject, "client MUST send LCP Code-Reject(7) for unknown code 99");
            assert!(verified_cb && ipcp_up);
            // Keep stream alive briefly until client finishes handshake
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let (_stack, _dead, local_ips, shutdown_tx) =
            run_client_handshake(Box::pin(cli_stream), &cert_der_c, &ob_cfg)
                .await
                .expect("client handshake MUST succeed despite LCP Code 12 & unknown Code 99");
        assert_eq!(local_ips, vec![IpAddr::V4(Ipv4Addr::new(10, 30, 0, 2))]);
        let _ = shutdown_tx.send(());
        srv_task.await.unwrap();
    }

    /// P1-3 regression: `SstpOutbound` with `ipv6: true` MUST wait for IPv6CP, populate
    /// `active_local_ips()` with both IPv4 & IPv6, and forward IPv6 traffic end-to-end;
    /// against an IPv4-only server it MUST settle cleanly on `Protocol-Reject(0x8057)`.
    #[tokio::test]
    async fn p1_3_sstp_outbound_ipv6_true_e2e_and_v4_only_fallback() {
        let (cert_pem, key_pem, _) = test_self_signed_pem();

        // 1. Dual-stack SSTP inbound (IPv4 + IPv6 pool)
        let listener_ds = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ds = listener_ds.local_addr().unwrap();
        let ds_json = json!({
            "type": "sstp",
            "tag": "sstp-ds-in",
            "listen": "127.0.0.1",
            "listen_port": addr_ds.port(),
            "tls": {"enabled": true, "certificate": cert_pem.clone(), "key": key_pem.clone()},
            "users": [{"username": "alice", "password": "pw"}],
            "auth": "mschapv2",
            "address_pool": ["10.22.0.1/24", "fd22::1/64"],
            "mtu": 1400,
            "max_sessions": 8
        });
        let cfg_ds = Arc::new(parse_inbound_config(&ds_json, "ds-in").unwrap());
        let tls_ds = Arc::new(crate::tls_util::build_sstp_tls_server(&cfg_ds.tls, "ds-in").unwrap());
        let pool_ds = SessionAddressPool::new(cfg_ds.ipv4_pool, cfg_ds.ipv6_pool, cfg_ds.max_sessions);
        let mut reg = Registry::default();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), Arc::new(TestEchoOutbound));
        let router_ds = Arc::new(
            Router::new(&json!({"outbounds": [{"type": "direct", "tag": "direct"}]}), reg).unwrap(),
        );
        let srv_ds = tokio::spawn(async move {
            let _ = serve_inbound_listener(listener_ds, cfg_ds, tls_ds, pool_ds, router_ds).await;
        });

        let ob_ds_json = json!({
            "type": "sstp",
            "tag": "sstp-v6-cli",
            "server": addr_ds.ip().to_string(),
            "server_port": addr_ds.port(),
            "username": "alice",
            "password": "pw",
            "auth": "mschapv2",
            "tls": {"enabled": true, "server_name": "sstp.example.test", "insecure": true},
            "ipv6": true
        });
        let cli_ds = Arc::new(SstpOutbound {
            cfg: parse_outbound_config(&ob_ds_json, "sstp-v6-cli").unwrap(),
            detour: None,
            bootstrap_resolver: Arc::new(crate::dns::BootstrapResolver::new(
                "sstp-v6-cli",
                std::iter::empty(),
                None,
            )),
            dns: std::sync::Mutex::new(None),
            session: Mutex::new(None),
        });

        // Send IPv6 UDP datagram through SSTP tunnel and verify round-trip echo!
        let v6_dest: SocketAddr = "[2001:db8::53]:5353".parse().unwrap();
        let udp_v6 = cli_ds
            .dial_udp(&Addr::Socket(v6_dest))
            .await
            .expect("dial IPv6 UDP through dual-stack SSTP");
        let ips = cli_ds.active_local_ips().await.unwrap();
        assert!(
            ips.iter().any(|ip| ip.is_ipv4()) && ips.iter().any(|ip| ip.is_ipv6()),
            "ipv6:true outbound MUST negotiate both IPv4 and IPv6 addresses, got {ips:?}"
        );
        udp_v6
            .send(&Addr::Socket(v6_dest), b"ipv6-sstp-works")
            .await
            .unwrap();
        let (from, data) = tokio::time::timeout(Duration::from_secs(5), udp_v6.recv())
            .await
            .expect("IPv6 UDP recv timeout")
            .unwrap();
        assert_eq!(from, Addr::Socket(v6_dest));
        assert_eq!(data, b"ipv6-sstp-works");
        cli_ds.close_session().await;
        srv_ds.abort();

        // 2. IPv4-only SSTP inbound + client `ipv6: true`: server sends Protocol-Reject(0x8057),
        // client settles immediately without hanging, IPv4 works, and IPv6 target fails loudly.
        let (addr_v4, _pool_v4, srv_v4) =
            spawn_local_sstp_test_server(json!([{"username": "alice", "password": "pw"}])).await;
        let ob_v4_json = json!({
            "type": "sstp",
            "tag": "sstp-v6-to-v4",
            "server": addr_v4.ip().to_string(),
            "server_port": addr_v4.port(),
            "username": "alice",
            "password": "pw",
            "auth": "mschapv2",
            "tls": {"enabled": true, "server_name": "sstp.example.test", "insecure": true},
            "ipv6": true
        });
        let cli_v4 = Arc::new(SstpOutbound {
            cfg: parse_outbound_config(&ob_v4_json, "sstp-v6-to-v4").unwrap(),
            detour: None,
            bootstrap_resolver: Arc::new(crate::dns::BootstrapResolver::new(
                "sstp-v6-to-v4",
                std::iter::empty(),
                None,
            )),
            dns: std::sync::Mutex::new(None),
            session: Mutex::new(None),
        });
        let t0 = std::time::Instant::now();
        let udp_v4 = cli_v4
            .dial_udp(&Addr::Socket("198.51.100.10:5353".parse().unwrap()))
            .await
            .expect("IPv4 dial should succeed even when server rejects IPv6CP");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "should settle immediately on Protocol-Reject(0x8057), took {:?}",
            t0.elapsed()
        );
        let ips_v4 = cli_v4.active_local_ips().await.unwrap();
        assert_eq!(ips_v4.len(), 1);
        assert!(ips_v4[0].is_ipv4());
        // IPv6 target on IPv4-only negotiated session MUST fail loudly
        assert!(cli_v4.dial_udp(&Addr::Socket(v6_dest)).await.is_err());
        drop(udp_v4);
        cli_v4.close_session().await;
        srv_v4.abort();
    }

    /// P2-1 regression: O(1) pool sizing for large `/8` prefix, clamping by IPv6 pool host
    /// count, and loud-fail rejection of `/0` and `< /8` prefixes.
    #[test]
    fn p2_1_address_pool_o1_large_prefix_v6_clamp_and_ban_slash_zero() {
        let (cert_pem, key_pem, _) = test_self_signed_pem();
        for bad_pool in [
            json!(["0.0.0.0/0"]),
            json!(["10.0.0.1/7"]),
            json!(["10.0.0.1/31"]),
            json!(["10.0.0.1/32"]),
            json!(["10.20.0.1/24", "::/0"]),
            json!(["10.20.0.1/24", "fd00::1/7"]),
            json!(["10.20.0.1/24", "fd00::1/121"]),
        ] {
            let cfg = json!({
                "inbounds": [{
                    "type": "sstp",
                    "tag": "sstp-bad-pool",
                    "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem},
                    "users": [{"username": "a", "password": "b"}],
                    "address_pool": bad_pool
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}]
            });
            assert!(check(&cfg).is_err(), "pool {bad_pool} MUST fail schema check");
        }

        // /8 initialization MUST be O(1) (microseconds, not 16.7M loop)
        let t0 = std::time::Instant::now();
        let v4_slash8 = parse_ipv4_pool_cidr("10.0.0.1/8", "test").unwrap();
        let pool8 = SessionAddressPool::new(v4_slash8, None, 1024);
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "/8 pool init took {:?} (expected O(1))",
            t0.elapsed()
        );
        assert_eq!(pool8.max_sessions(), 1024);
        let l = pool8.allocate().unwrap();
        assert_eq!(l.client_v4, Ipv4Addr::new(10, 0, 0, 2));

        // Dual-stack: IPv4 /16 (65533 hosts) + IPv6 /120 (254 hosts), max_sessions=500 -> clamped to 254
        let v4_16 = parse_ipv4_pool_cidr("10.20.0.1/16", "test").unwrap();
        let v6_120 = parse_ipv6_pool_cidr("fd20::1/120", "test").unwrap();
        let pool_clamped = SessionAddressPool::new(v4_16, Some(v6_120), 500);
        assert_eq!(pool_clamped.max_sessions(), 254);
    }

    /// P2-2 regression: `check()` on an SSTP inbound configured with `tls.acme` MUST pass
    /// validation inside a Tokio runtime WITHOUT calling `acme::manager_for` or starting
    /// any background ACME manager.
    #[tokio::test]
    async fn p2_2_sstp_inbound_acme_check_has_no_side_effect() {
        let domain = "sstp-check-no-side-effect.example.test";
        let cfg = json!({
            "inbounds": [{
                "type": "sstp",
                "tag": "sstp-acme-in",
                "listen": "0.0.0.0",
                "listen_port": 443,
                "tls": {
                    "enabled": true,
                    "acme": {
                        "domain": [domain]
                    }
                },
                "users": [{"username": "alice", "password": "secret"}],
                "address_pool": ["10.20.0.1/24"]
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        assert!(check(&cfg).is_ok(), "acme sstp check failed: {:?}", check(&cfg));
        assert!(
            !crate::acme::has_registered_manager_for_domain(domain),
            "check() MUST NOT register/start an ACME manager in ACME_REGISTRY"
        );
    }

    /// P2-3 regression: unauthenticated peers hanging after `CALL_CONNECT_REQUEST` MUST NOT
    /// hold any IP address lease, so a legitimate user can still connect to a `/30` (1-IP) pool.
    #[tokio::test]
    async fn p2_3_unauthenticated_peers_cannot_exhaust_small_address_pool() {
        let (cert_pem, key_pem, cert_der) = test_self_signed_pem();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sstp_addr = listener.local_addr().unwrap();
        let inbound_json = json!({
            "type": "sstp",
            "tag": "sstp-tiny-pool",
            "listen": "127.0.0.1",
            "listen_port": sstp_addr.port(),
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem},
            "users": [{"username": "alice", "password": "pw"}],
            "auth": "mschapv2",
            "address_pool": ["10.25.0.1/30"],
            "max_sessions": 4
        });
        let cfg = Arc::new(parse_inbound_config(&inbound_json, "tiny").unwrap());
        let tls_server = Arc::new(
            crate::tls_util::build_sstp_tls_server(&cfg.tls, "tiny").unwrap(),
        );
        let pool = SessionAddressPool::new(cfg.ipv4_pool, cfg.ipv6_pool, cfg.max_sessions);
        assert_eq!(pool.max_sessions(), 1);
        let mut reg = Registry::default();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), Arc::new(TestEchoOutbound));
        let router = Arc::new(
            Router::new(&json!({"outbounds": [{"type": "direct", "tag": "direct"}]}), reg).unwrap(),
        );

        // Open 3 unauthenticated connections directly into handle_sstp_server_session and hang after CALL_CONNECT_ACK!
        let mut hung_clients = Vec::new();
        let mut hung_tasks = Vec::new();
        for i in 0..3u16 {
            let (cli, srv) = tokio::io::duplex(8192);
            let t = tokio::spawn(handle_sstp_server_session(
                Box::pin(srv),
                cert_der.clone(),
                cfg.clone(),
                pool.clone(),
                router.clone(),
                SocketAddr::from(([127, 0, 0, 1], 20000 + i)),
            ));
            let (rd, mut wr) = tokio::io::split(cli);
            let mut reader = SstpStreamReader::new(rd);
            write_all_flushed(
                &mut wr,
                format_client_http_request("sstp.example.test").as_bytes(),
            )
            .await
            .unwrap();
            let hdr = reader.read_http_header().await.unwrap();
            validate_client_http_response(&hdr).unwrap();
            write_all_flushed(&mut wr, &build_call_connect_request())
                .await
                .unwrap();
            let ack = reader.read_frame().await.unwrap();
            assert!(matches!(
                ack,
                SstpFrame::Control {
                    msg_type: SSTP_MSG_CALL_CONNECT_ACK,
                    ..
                }
            ));
            hung_clients.push((reader, wr));
            hung_tasks.push(t);
        }

        // Unauthenticated connections MUST occupy 0 pool leases!
        assert_eq!(
            pool.active_sessions(),
            0,
            "unauthenticated hanging clients MUST NOT allocate IP pool leases"
        );

        // Now start real TLS listener on same pool and verify legitimate user gets the sole /30 IP!
        let srv_pool = pool.clone();
        let srv_task = tokio::spawn(async move {
            let _ = serve_inbound_listener(listener, cfg, tls_server, srv_pool, router).await;
        });
        let legit = build_test_sstp_client(sstp_addr, "sstp-legit", "alice", "pw");
        let udp = legit
            .dial_udp(&Addr::Socket("198.51.100.10:5353".parse().unwrap()))
            .await
            .expect("legitimate user MUST succeed despite 3 unauthenticated hanging connections");
        assert_eq!(pool.active_sessions(), 1);
        assert_eq!(
            legit.active_local_ips().await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 25, 0, 2))]
        );

        drop(udp);
        legit.close_session().await;
        drop(hung_clients);
        for t in hung_tasks {
            t.abort();
        }
        srv_task.abort();
    }

    fn build_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&txid.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in domain.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        q
    }

    /// P2-4 + P3-2a regression:
    /// 1. `dns_hijack: true` vs `false` semantics end-to-end;
    /// 2. `SstpOutbound` automatic reconnect after server-side disconnect;
    /// 3. `EgressConstraint` negative tests (wrong tunnel tag, DirectOnly, fail-closed domain without DNS);
    /// 4. `connect_tcp_transport` multi-IP retry (unreachable first IP -> succeeds on second IP).
    #[tokio::test]
    async fn p2_4_dns_hijack_reconnect_egress_constraints_and_multi_ip_retry() {
        let (cert_pem, key_pem, _) = test_self_signed_pem();

        // --- 1. dns_hijack: true vs false ---
        for hijack in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let udp_dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let in_json = json!({
                "type": "sstp",
                "tag": "sstp-dns-in",
                "listen": "127.0.0.1",
                "listen_port": addr.port(),
                "tls": {"enabled": true, "certificate": cert_pem.clone(), "key": key_pem.clone()},
                "users": [{"username": "alice", "password": "pw"}],
                "auth": "mschapv2",
                "address_pool": ["10.26.0.1/24"],
                "dns": ["198.51.100.53"],
                "dns_hijack": hijack
            });
            let cfg = Arc::new(parse_inbound_config(&in_json, "dns-in").unwrap());
            let tls_srv =
                Arc::new(crate::tls_util::build_sstp_tls_server(&cfg.tls, "dns-in").unwrap());
            let pool = SessionAddressPool::new(cfg.ipv4_pool, cfg.ipv6_pool, cfg.max_sessions);
            let mut reg = Registry::default();
            reg.order.push("direct".into());
            reg.outbounds.insert(
                "direct".into(),
                Arc::new(TrackingOutbound {
                    active_tcp: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    active_udp: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    udp_dials: udp_dials.clone(),
                }),
            );
            let router = Arc::new(
                Router::new(
                    &json!({
                        "dns": {
                            "servers": [{
                                "type": "hosts",
                                "tag": "hosts-local",
                                "predefined": {
                                    "sstp-hijack.test": ["203.0.113.77"]
                                }
                            }]
                        },
                        "outbounds": [{"type": "direct", "tag": "direct"}]
                    }),
                    reg,
                )
                .unwrap(),
            );
            let srv = tokio::spawn(async move {
                let _ = serve_inbound_listener(listener, cfg, tls_srv, pool, router).await;
            });

            let cli = build_test_sstp_client(addr, "sstp-dns-cli", "alice", "pw");
            let dns_dest: SocketAddr = "198.51.100.53:53".parse().unwrap();
            let query = build_dns_a_query(0x1234, "sstp-hijack.test");
            let udp = cli.dial_udp(&Addr::Socket(dns_dest)).await.unwrap();
            udp.send(&Addr::Socket(dns_dest), &query).await.unwrap();
            let (_, reply) = tokio::time::timeout(Duration::from_secs(5), udp.recv())
                .await
                .unwrap()
                .unwrap();

            if hijack {
                assert!(
                    reply.len() >= 12 && (reply[2] & 0x80) != 0,
                    "dns_hijack:true MUST return a DNS response (QR=1)"
                );
                assert!(
                    reply.windows(4).any(|w| w == [203, 0, 113, 77]),
                    "dns_hijack:true reply MUST contain predefined A record 203.0.113.77"
                );
                assert_eq!(
                    udp_dials.load(Ordering::SeqCst),
                    0,
                    "dns_hijack:true MUST NOT dial upstream outbound"
                );
            } else {
                assert_eq!(
                    reply, query,
                    "dns_hijack:false MUST forward port-53 datagram to upstream outbound"
                );
                assert_eq!(udp_dials.load(Ordering::SeqCst), 1);
            }
            drop(udp);
            cli.close_session().await;
            srv.abort();
        }

        // --- 2. Outbound automatic reconnect + 4. Multi-IP retry (P3-2a) ---
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let in_json = json!({
            "type": "sstp",
            "tag": "sstp-reconn-in",
            "listen": "127.0.0.1",
            "listen_port": addr.port(),
            "tls": {"enabled": true, "certificate": cert_pem, "key": key_pem},
            "users": [{"username": "alice", "password": "pw"}],
            "auth": "mschapv2",
            "address_pool": ["10.27.0.1/24"]
        });
        let cfg = Arc::new(parse_inbound_config(&in_json, "reconn").unwrap());
        let tls_srv =
            Arc::new(crate::tls_util::build_sstp_tls_server(&cfg.tls, "reconn").unwrap());
        let pool = SessionAddressPool::new(cfg.ipv4_pool, cfg.ipv6_pool, cfg.max_sessions);
        let mut reg = Registry::default();
        reg.order.push("direct".into());
        reg.outbounds.insert("direct".into(), Arc::new(TestEchoOutbound));
        let router = Arc::new(
            Router::new(&json!({"outbounds": [{"type": "direct", "tag": "direct"}]}), reg).unwrap(),
        );
        // Controllable accept loop that exposes a kill channel for connection #1.
        let (drop_first_tx, drop_first_rx) = oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            // Connection #1
            let (tcp1, peer1) = listener.accept().await.unwrap();
            let (tls1, der1) = crate::tls_util::accept_sstp_tls(&tls_srv, Box::pin(tcp1))
                .await
                .unwrap()
                .unwrap();
            let sess1 = tokio::spawn(handle_sstp_server_session(
                tls1,
                der1,
                cfg.clone(),
                pool.clone(),
                router.clone(),
                peer1,
            ));
            let _ = drop_first_rx.await;
            sess1.abort();
            let _ = sess1.await;

            // Connection #2 (automatic reconnect)
            let (tcp2, peer2) = listener.accept().await.unwrap();
            let (tls2, der2) = crate::tls_util::accept_sstp_tls(&tls_srv, Box::pin(tcp2))
                .await
                .unwrap()
                .unwrap();
            let _ = handle_sstp_server_session(tls2, der2, cfg, pool, router, peer2).await;
        });

        // Build client pointing at domain "sstp.multi.test" whose bootstrap DNS returns
        // an unreachable IP (127.0.0.2) FIRST and the real listener IP (127.0.0.1) SECOND!
        let bootstrap_dns = Arc::new(
            crate::dns::DnsClient::new(&json!({
                "dns": {
                    "servers": [{
                        "type": "hosts",
                        "tag": "boot-hosts",
                        "predefined": {
                            "sstp.multi.test": ["127.0.0.2", "127.0.0.1"]
                        }
                    }]
                }
            }))
            .unwrap(),
        );
        let br = Arc::new(crate::dns::BootstrapResolver::with_dns_tag(
            "sstp-multi",
            ["sstp.multi.test".to_string()],
            None,
            Some("boot-hosts".to_string()),
        ));
        br.attach_dns(bootstrap_dns);
        let ob_multi_json = json!({
            "type": "sstp",
            "tag": "sstp-multi",
            "server": "sstp.multi.test",
            "server_port": addr.port(),
            "username": "alice",
            "password": "pw",
            "auth": "mschapv2",
            "tls": {"enabled": true, "server_name": "sstp.example.test", "insecure": true}
        });
        let cli = Arc::new(SstpOutbound {
            cfg: parse_outbound_config(&ob_multi_json, "sstp-multi").unwrap(),
            detour: None,
            bootstrap_resolver: br,
            dns: std::sync::Mutex::new(None),
            session: Mutex::new(None),
        });

        let udp1 = cli
            .dial_udp(&Addr::Socket("198.51.100.10:5353".parse().unwrap()))
            .await
            .expect("multi-IP retry MUST fall through 127.0.0.2 to 127.0.0.1");
        udp1.send(&Addr::Socket("198.51.100.10:5353".parse().unwrap()), b"before-drop")
            .await
            .unwrap();
        let (_, r1) = tokio::time::timeout(Duration::from_secs(5), udp1.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r1, b"before-drop");
        drop(udp1);

        // Force server-side drop on connection #1 and wait for client loop to mark session dead
        let _ = drop_first_tx.send(());
        for _ in 0..80 {
            if cli.active_local_ips().await.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            cli.active_local_ips().await.is_none(),
            "client MUST detect server disconnect and mark session dead"
        );

        // Next dial MUST automatically reconnect to connection #2!
        let udp2 = cli
            .dial_udp(&Addr::Socket("198.51.100.10:5353".parse().unwrap()))
            .await
            .expect("SstpOutbound MUST automatically reconnect after disconnect");
        udp2.send(&Addr::Socket("198.51.100.10:5353".parse().unwrap()), b"after-reconnect")
            .await
            .unwrap();
        let (_, r2) = tokio::time::timeout(Duration::from_secs(5), udp2.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r2, b"after-reconnect");

        // --- 3. EgressConstraint negative tests ---
        let wrong_tunnel_ctx = DialContext {
            constraint: crate::core::EgressConstraint::TunnelOnly {
                tag: "other-tunnel".to_string(),
            },
            ..Default::default()
        };
        assert!(
            cli.dial_tcp_ctx(
                &Addr::Socket("198.51.100.10:80".parse().unwrap()),
                &wrong_tunnel_ctx
            )
            .await
            .is_err(),
            "TunnelOnly with mismatched tag MUST be rejected"
        );
        assert!(
            cli.dial_udp_ctx(
                &Addr::Socket("198.51.100.10:53".parse().unwrap()),
                &wrong_tunnel_ctx
            )
            .await
            .is_err()
        );

        let direct_only_ctx = DialContext {
            constraint: crate::core::EgressConstraint::DirectOnly {
                tag: "direct".to_string(),
            },
            ..Default::default()
        };
        assert!(
            cli.dial_tcp_ctx(
                &Addr::Socket("198.51.100.10:80".parse().unwrap()),
                &direct_only_ctx
            )
            .await
            .is_err(),
            "DirectOnly constraint on SSTP outbound MUST be rejected"
        );

        let matching_tunnel_ctx = DialContext {
            constraint: crate::core::EgressConstraint::TunnelOnly {
                tag: "sstp-multi".to_string(),
            },
            ..Default::default()
        };
        // Domain resolution under TunnelOnly without attached DnsClient MUST fail closed!
        assert!(
            cli.dial_tcp_ctx(
                &Addr::Domain("example.com".to_string(), 443),
                &matching_tunnel_ctx
            )
            .await
            .is_err(),
            "Domain dial under constrained DialContext without attached DnsClient MUST fail closed"
        );

        // IPv6 literal on ipv6:false outbound MUST fail loudly
        assert!(
            cli.dial_tcp_ctx(
                &Addr::Socket("[2001:db8::1]:443".parse().unwrap()),
                &matching_tunnel_ctx
            )
            .await
            .is_err(),
            "IPv6 target on ipv6=false outbound MUST fail loudly"
        );

        drop(udp2);
        cli.close_session().await;
        srv_task.abort();
    }
}

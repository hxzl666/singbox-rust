//! PPP frame encoding/decoding (RFC 1661) and Control/Option TLV codecs.
//!
//! Supports standard HDLC-like framing (`0xFF 0x03`), Address-and-Control-Field-Compression
//! (ACFC), and Protocol-Field-Compression (PFC) with strict bounds checks (never panics on
//! truncated or malformed peer frames).

use anyhow::{anyhow, Result};

/// PPP Protocol numbers (RFC 1661 / IANA).
pub const PROTO_IPV4: u16 = 0x0021;
pub const PROTO_IPV6: u16 = 0x0057;
pub const PROTO_IPCP: u16 = 0x8021;
pub const PROTO_IPV6CP: u16 = 0x8057;
pub const PROTO_CCP: u16 = 0x80FD;
pub const PROTO_LCP: u16 = 0xC021;
pub const PROTO_PAP: u16 = 0xC023;
pub const PROTO_CHAP: u16 = 0xC223;

/// Standard PPP Control Packet codes (RFC 1661 §5).
pub const CODE_CONF_REQ: u8 = 1;
pub const CODE_CONF_ACK: u8 = 2;
pub const CODE_CONF_NAK: u8 = 3;
pub const CODE_CONF_REJ: u8 = 4;
pub const CODE_TERM_REQ: u8 = 5;
pub const CODE_TERM_ACK: u8 = 6;
pub const CODE_CODE_REJ: u8 = 7;
pub const CODE_PROTO_REJ: u8 = 8;
pub const CODE_ECHO_REQ: u8 = 9;
pub const CODE_ECHO_REP: u8 = 10;
pub const CODE_DISCARD_REQ: u8 = 11;
/// RFC 1570 LCP Extensions.
pub const CODE_IDENTIFICATION: u8 = 12;
pub const CODE_TIME_REMAINING: u8 = 13;

/// Decoded PPP frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PppFrame {
    pub protocol: u16,
    pub payload: Vec<u8>,
}

/// Decode a PPP frame from raw bytes.
///
/// Accepts both standard (`0xFF 0x03`) and ACFC-compressed headers, as well as
/// 1-byte PFC-compressed (odd) and 2-byte protocol fields.
pub fn decode_frame(buf: &[u8]) -> Result<PppFrame> {
    if buf.is_empty() {
        return Err(anyhow!("ppp: empty frame"));
    }
    let mut off = 0usize;
    if buf.len() >= 2 && buf[0] == 0xFF && buf[1] == 0x03 {
        off = 2;
    }
    if off >= buf.len() {
        return Err(anyhow!("ppp: truncated frame after address/control header"));
    }
    let protocol = if (buf[off] & 0x01) != 0 {
        // PFC 1-byte compressed protocol (LSB == 1).
        let p = buf[off] as u16;
        off += 1;
        p
    } else {
        if off + 2 > buf.len() {
            return Err(anyhow!("ppp: truncated 2-byte protocol field"));
        }
        let p = u16::from_be_bytes([buf[off], buf[off + 1]]);
        if (buf[off + 1] & 0x01) == 0 {
            return Err(anyhow!(
                "ppp: invalid 2-byte protocol 0x{p:04x} (LSB must be 1)"
            ));
        }
        off += 2;
        p
    };
    Ok(PppFrame {
        protocol,
        payload: buf[off..].to_vec(),
    })
}

/// Encode a PPP frame.
///
/// Per RFC 1661, LCP frames (`0xC021`) are never compressed (always carry `0xFF 0x03`
/// and a 2-byte protocol field).
pub fn encode_frame(protocol: u16, payload: &[u8], acfc: bool, pfc: bool) -> Vec<u8> {
    let compress_ac = acfc && protocol != PROTO_LCP;
    let compress_p = pfc && protocol != PROTO_LCP && protocol < 0x0100 && (protocol & 0x01) == 1;
    let hdr_len = (if compress_ac { 0 } else { 2 }) + (if compress_p { 1 } else { 2 });
    let mut out = Vec::with_capacity(hdr_len + payload.len());
    if !compress_ac {
        out.push(0xFF);
        out.push(0x03);
    }
    if compress_p {
        out.push(protocol as u8);
    } else {
        out.extend_from_slice(&protocol.to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Decoded PPP control packet (`Code | Identifier | Length | Data`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtrlPacket {
    pub code: u8,
    pub id: u8,
    pub data: Vec<u8>,
}

/// Decode a PPP control packet (LCP / IPCP / IPv6CP / PAP / CHAP / CCP).
pub fn decode_ctrl(buf: &[u8]) -> Result<CtrlPacket> {
    if buf.len() < 4 {
        return Err(anyhow!(
            "ppp ctrl: packet too short ({} bytes < 4)",
            buf.len()
        ));
    }
    let code = buf[0];
    let id = buf[1];
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len < 4 {
        return Err(anyhow!("ppp ctrl: invalid length {len} < 4"));
    }
    if len > buf.len() {
        return Err(anyhow!(
            "ppp ctrl: truncated packet (declared {len}, actual {})",
            buf.len()
        ));
    }
    Ok(CtrlPacket {
        code,
        id,
        data: buf[4..len].to_vec(),
    })
}

/// Encode a PPP control packet (`Code | Identifier | Length | Data`).
pub fn encode_ctrl(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let total = 4usize.saturating_add(data.len());
    let total_u16 = u16::try_from(total).unwrap_or(u16::MAX);
    let data_len = (total_u16 as usize).saturating_sub(4);
    let mut out = Vec::with_capacity(4 + data_len);
    out.push(code);
    out.push(id);
    out.extend_from_slice(&total_u16.to_be_bytes());
    out.extend_from_slice(&data[..data_len]);
    out
}

/// PPP Configuration Option TLV (`Type | Length | Data`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PppOption {
    pub opt_type: u8,
    pub data: Vec<u8>,
}

impl PppOption {
    pub fn new(opt_type: u8, data: Vec<u8>) -> Self {
        Self { opt_type, data }
    }
}

/// Parse a sequence of PPP Configuration Options with strict bounds checks.
pub fn parse_options(buf: &[u8]) -> Result<Vec<PppOption>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < buf.len() {
        if off + 2 > buf.len() {
            return Err(anyhow!(
                "ppp option: truncated header at offset {off} of {}",
                buf.len()
            ));
        }
        let opt_type = buf[off];
        let opt_len = buf[off + 1] as usize;
        if opt_len < 2 {
            return Err(anyhow!(
                "ppp option: invalid length {opt_len} < 2 for type {opt_type}"
            ));
        }
        if off + opt_len > buf.len() {
            return Err(anyhow!(
                "ppp option: truncated option type {opt_type} (need {opt_len}, have {})",
                buf.len() - off
            ));
        }
        out.push(PppOption {
            opt_type,
            data: buf[off + 2..off + opt_len].to_vec(),
        });
        off += opt_len;
    }
    Ok(out)
}

/// Encode a slice of PPP Configuration Options into TLV bytes.
pub fn encode_options(opts: &[PppOption]) -> Vec<u8> {
    let mut out = Vec::new();
    for opt in opts {
        let len = 2usize.saturating_add(opt.data.len());
        if len > u8::MAX as usize {
            continue;
        }
        out.push(opt.opt_type);
        out.push(len as u8);
        out.extend_from_slice(&opt.data);
    }
    out
}

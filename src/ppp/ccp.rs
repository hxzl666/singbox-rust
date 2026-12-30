//! PPP Compression Control Protocol (CCP, RFC 1962).
//!
//! Under MS-SSTP, transport security is already provided by TLS, so CCP/MPPE is
//! explicitly rejected via LCP `Protocol-Reject(0x80FD)` (RFC 1661 §5.7) to prevent
//! redundant double encryption while keeping an extension hook for future L2TP/MPPE.

use super::frame::{decode_ctrl, encode_ctrl, encode_frame, CODE_CONF_REJ, CODE_CONF_REQ, PROTO_CCP};
use super::lcp::LcpState;
use anyhow::Result;

/// RFC 3078 MPPE option type within CCP.
pub const CCP_OPT_MPPE: u8 = 18;

/// Policy governing incoming CCP (`0x80FD`) frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcpPolicy {
    /// SSTP default: reply with LCP `Protocol-Reject(0x80FD)` so peer disables CCP/MPPE.
    ProtocolReject,
    /// Alternative compatibility mode: reply with CCP `Configure-Reject` rejecting all options.
    ConfigureReject,
}

/// Handle an incoming CCP (`0x80FD`) payload according to `policy`.
/// Returns zero or more PPP frames to transmit back to the peer.
pub fn handle_ccp_payload(
    policy: CcpPolicy,
    lcp: &mut LcpState,
    payload: &[u8],
    acfc: bool,
    pfc: bool,
) -> Result<Vec<Vec<u8>>> {
    match policy {
        CcpPolicy::ProtocolReject => Ok(vec![lcp.build_protocol_reject(
            PROTO_CCP, payload,
        )]),
        CcpPolicy::ConfigureReject => {
            let pkt = decode_ctrl(payload)?;
            if pkt.code == CODE_CONF_REQ {
                let ctrl = encode_ctrl(CODE_CONF_REJ, pkt.id, &pkt.data);
                Ok(vec![encode_frame(PROTO_CCP, &ctrl, acfc, pfc)])
            } else {
                Ok(Vec::new())
            }
        }
    }
}

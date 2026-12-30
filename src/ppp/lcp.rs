//! PPP Link Control Protocol (LCP, RFC 1661).
//!
//! Handles MRU (1), ACCM (2), Authentication-Protocol (3: PAP / CHAP-MD5 / MS-CHAPv2),
//! Magic-Number (5), PFC (7), ACFC (8), Echo-Request/Reply (9/10), and Protocol-Reject (8).

use super::auth::PppAuthMethod;
use super::frame::{
    decode_ctrl, encode_ctrl, encode_frame, encode_options, parse_options, PppOption,
    CODE_CODE_REJ, CODE_CONF_ACK, CODE_CONF_NAK, CODE_CONF_REJ, CODE_CONF_REQ, CODE_DISCARD_REQ,
    CODE_ECHO_REP, CODE_ECHO_REQ, CODE_IDENTIFICATION, CODE_PROTO_REJ, CODE_TERM_ACK,
    CODE_TERM_REQ, CODE_TIME_REMAINING, PROTO_CHAP, PROTO_LCP, PROTO_PAP,
};
use super::fsm::{Fsm, FsmConfig, FsmTransition};
use super::PppRole;
use anyhow::Result;
use std::time::Instant;

pub const OPT_MRU: u8 = 1;
pub const OPT_ACCM: u8 = 2;
pub const OPT_AUTH_PROTO: u8 = 3;
pub const OPT_MAGIC: u8 = 5;
pub const OPT_PFC: u8 = 7;
pub const OPT_ACFC: u8 = 8;

/// Client or server LCP authentication negotiation policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LcpAuthPolicy {
    /// Client accepts MS-CHAPv2, CHAP-MD5, or PAP offered by server (prefers MS-CHAPv2 on Nak).
    Auto,
    /// Require MS-CHAPv2 (refuse downgrade to PAP/CHAP-MD5).
    MsChapV2,
    /// Require CHAP-MD5.
    ChapMd5,
    /// Require PAP.
    Pap,
}

impl LcpAuthPolicy {
    pub fn accepts_method(self, method: PppAuthMethod) -> bool {
        match self {
            Self::Auto => true,
            Self::MsChapV2 => method == PppAuthMethod::MsChapV2,
            Self::ChapMd5 => method == PppAuthMethod::ChapMd5,
            Self::Pap => method == PppAuthMethod::Pap,
        }
    }

    pub fn preferred_method(self) -> PppAuthMethod {
        match self {
            Self::Auto | Self::MsChapV2 => PppAuthMethod::MsChapV2,
            Self::ChapMd5 => PppAuthMethod::ChapMd5,
            Self::Pap => PppAuthMethod::Pap,
        }
    }
}

pub fn encode_auth_option(method: PppAuthMethod) -> PppOption {
    match method {
        PppAuthMethod::Pap => PppOption::new(OPT_AUTH_PROTO, PROTO_PAP.to_be_bytes().to_vec()),
        PppAuthMethod::ChapMd5 => {
            let mut d = PROTO_CHAP.to_be_bytes().to_vec();
            d.push(0x05);
            PppOption::new(OPT_AUTH_PROTO, d)
        }
        PppAuthMethod::MsChapV2 => {
            let mut d = PROTO_CHAP.to_be_bytes().to_vec();
            d.push(0x81);
            PppOption::new(OPT_AUTH_PROTO, d)
        }
    }
}

pub fn decode_auth_option(data: &[u8]) -> Option<PppAuthMethod> {
    if data.len() < 2 {
        return None;
    }
    let proto = u16::from_be_bytes([data[0], data[1]]);
    match proto {
        PROTO_PAP if data.len() == 2 => Some(PppAuthMethod::Pap),
        PROTO_CHAP if data.len() == 3 && data[2] == 0x05 => Some(PppAuthMethod::ChapMd5),
        PROTO_CHAP if data.len() == 3 && data[2] == 0x81 => Some(PppAuthMethod::MsChapV2),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub struct LcpOutcome {
    pub outgoing_frames: Vec<Vec<u8>>,
    pub opened: bool,
    pub terminated: Option<String>,
    pub rejected_protocol: Option<u16>,
}

impl LcpOutcome {
    fn empty() -> Self {
        Self {
            outgoing_frames: Vec::new(),
            opened: false,
            terminated: None,
            rejected_protocol: None,
        }
    }
}

pub struct LcpState {
    pub role: PppRole,
    pub fsm: Fsm,
    pub auth_policy: LcpAuthPolicy,
    /// Our proposed MRU (we accept frames up to this size).
    pub local_mru: u16,
    /// Peer's advertised MRU.
    pub peer_mru: u16,
    pub local_magic: u32,
    pub peer_magic: u32,
    pub propose_mru: bool,
    pub propose_magic: bool,
    pub propose_pfc: bool,
    pub propose_acfc: bool,
    /// Whether peer agreed to send compressed PFC/ACFC to us (our receive direction).
    pub rx_pfc: bool,
    pub rx_acfc: bool,
    /// Whether peer requested PFC/ACFC (our transmit direction).
    pub tx_pfc: bool,
    pub tx_acfc: bool,
    /// Negotiated authentication method (None if server did not request auth on client side).
    pub negotiated_auth: Option<PppAuthMethod>,
    echo_id: u8,
}

impl LcpState {
    pub fn new(role: PppRole, mru: u16, auth_policy: LcpAuthPolicy) -> Self {
        let mut magic: u32 = rand::random();
        if magic == 0 {
            magic = 0x5A3C_91E7;
        }
        Self {
            role,
            fsm: Fsm::new(FsmConfig::default()),
            auth_policy,
            local_mru: mru,
            peer_mru: mru,
            local_magic: magic,
            peer_magic: 0,
            propose_mru: true,
            propose_magic: true,
            propose_pfc: true,
            propose_acfc: true,
            rx_pfc: false,
            rx_acfc: false,
            tx_pfc: false,
            tx_acfc: false,
            negotiated_auth: match role {
                PppRole::Server => Some(auth_policy.preferred_method()),
                PppRole::Client => None,
            },
            echo_id: 1,
        }
    }

    fn build_conf_req_options(&self) -> Vec<PppOption> {
        let mut opts = Vec::new();
        if self.propose_mru {
            opts.push(PppOption::new(
                OPT_MRU,
                self.local_mru.to_be_bytes().to_vec(),
            ));
        }
        if self.role == PppRole::Server {
            opts.push(encode_auth_option(self.auth_policy.preferred_method()));
        }
        if self.propose_magic {
            opts.push(PppOption::new(
                OPT_MAGIC,
                self.local_magic.to_be_bytes().to_vec(),
            ));
        }
        if self.propose_pfc {
            opts.push(PppOption::new(OPT_PFC, Vec::new()));
        }
        if self.propose_acfc {
            opts.push(PppOption::new(OPT_ACFC, Vec::new()));
        }
        opts
    }

    fn encode_conf_req(&self, id: u8) -> Vec<u8> {
        let opts = self.build_conf_req_options();
        let data = encode_options(&opts);
        let ctrl = encode_ctrl(CODE_CONF_REQ, id, &data);
        encode_frame(PROTO_LCP, &ctrl, false, false)
    }

    pub fn open(&mut self) -> Vec<u8> {
        let id = self.fsm.open();
        self.encode_conf_req(id)
    }

    pub fn terminate(&mut self, reason: &str) -> Vec<u8> {
        let id = self.fsm.close();
        let ctrl = encode_ctrl(CODE_TERM_REQ, id, reason.as_bytes());
        encode_frame(PROTO_LCP, &ctrl, false, false)
    }

    pub fn build_echo_request(&mut self) -> Vec<u8> {
        let id = self.echo_id;
        self.echo_id = self.echo_id.wrapping_add(1);
        if self.echo_id == 0 {
            self.echo_id = 1;
        }
        let ctrl = encode_ctrl(CODE_ECHO_REQ, id, &self.local_magic.to_be_bytes());
        encode_frame(PROTO_LCP, &ctrl, false, false)
    }

    pub fn build_protocol_reject(&mut self, rejected_proto: u16, rejected_payload: &[u8]) -> Vec<u8> {
        let id = self.fsm.next_id();
        let max_info = (self.peer_mru as usize).saturating_sub(6).min(rejected_payload.len());
        let mut data = Vec::with_capacity(2 + max_info);
        data.extend_from_slice(&rejected_proto.to_be_bytes());
        data.extend_from_slice(&rejected_payload[..max_info]);
        let ctrl = encode_ctrl(CODE_PROTO_REJ, id, &data);
        encode_frame(PROTO_LCP, &ctrl, false, false)
    }

    /// Build an RFC 1661 §5.6 LCP Code-Reject (Code 7) carrying the rejected
    /// LCP packet truncated to fit within peer MRU.
    pub fn build_code_reject(&mut self, rejected_packet: &[u8]) -> Vec<u8> {
        let id = self.fsm.next_id();
        let max_info = (self.peer_mru as usize)
            .saturating_sub(4)
            .min(rejected_packet.len());
        let ctrl = encode_ctrl(CODE_CODE_REJ, id, &rejected_packet[..max_info]);
        encode_frame(PROTO_LCP, &ctrl, false, false)
    }

    pub fn handle_payload(&mut self, payload: &[u8]) -> Result<LcpOutcome> {
        let pkt = decode_ctrl(payload)?;
        let mut out = LcpOutcome::empty();

        match pkt.code {
            CODE_CONF_REQ => {
                let opts = parse_options(&pkt.data)?;
                let mut nak_opts = Vec::new();
                let mut rej_opts = Vec::new();
                let mut peer_mru = self.peer_mru;
                let mut peer_magic = self.peer_magic;
                let mut peer_pfc = false;
                let mut peer_acfc = false;
                let mut peer_auth: Option<PppAuthMethod> = None;

                for opt in &opts {
                    match opt.opt_type {
                        OPT_MRU => {
                            if opt.data.len() != 2 {
                                rej_opts.push(opt.clone());
                            } else {
                                let mru = u16::from_be_bytes([opt.data[0], opt.data[1]]);
                                if mru < 576 {
                                    nak_opts.push(PppOption::new(
                                        OPT_MRU,
                                        576u16.to_be_bytes().to_vec(),
                                    ));
                                } else {
                                    peer_mru = mru;
                                }
                            }
                        }
                        OPT_ACCM => {
                            // Synchronous/SSTP link: accept peer's ACCM or Nak to 0.
                            if opt.data.len() != 4 {
                                rej_opts.push(opt.clone());
                            }
                        }
                        OPT_AUTH_PROTO => {
                            if self.role == PppRole::Server {
                                // Clients do not authenticate the server via LCP Auth-Proto.
                                rej_opts.push(opt.clone());
                            } else {
                                match decode_auth_option(&opt.data) {
                                    Some(method) if self.auth_policy.accepts_method(method) => {
                                        peer_auth = Some(method);
                                    }
                                    _ => {
                                        // Refuse unsupported or downgraded auth: Nak with our preferred method.
                                        nak_opts.push(encode_auth_option(
                                            self.auth_policy.preferred_method(),
                                        ));
                                    }
                                }
                            }
                        }
                        OPT_MAGIC => {
                            if opt.data.len() != 4 {
                                rej_opts.push(opt.clone());
                            } else {
                                let m = u32::from_be_bytes([
                                    opt.data[0],
                                    opt.data[1],
                                    opt.data[2],
                                    opt.data[3],
                                ]);
                                if m == self.local_magic && m != 0 {
                                    let mut alt: u32 = rand::random();
                                    if alt == 0 || alt == self.local_magic {
                                        alt = self.local_magic.wrapping_add(1);
                                    }
                                    nak_opts.push(PppOption::new(
                                        OPT_MAGIC,
                                        alt.to_be_bytes().to_vec(),
                                    ));
                                } else {
                                    peer_magic = m;
                                }
                            }
                        }
                        OPT_PFC => {
                            if opt.data.is_empty() {
                                peer_pfc = true;
                            } else {
                                rej_opts.push(opt.clone());
                            }
                        }
                        OPT_ACFC => {
                            if opt.data.is_empty() {
                                peer_acfc = true;
                            } else {
                                rej_opts.push(opt.clone());
                            }
                        }
                        _ => {
                            // Reject unknown options (e.g. Callback, Quality-Protocol, Link-Discriminator).
                            rej_opts.push(opt.clone());
                        }
                    }
                }

                // RFC 1661: Reject takes precedence over Nak.
                let accepted = if !rej_opts.is_empty() {
                    let data = encode_options(&rej_opts);
                    let ctrl = encode_ctrl(CODE_CONF_REJ, pkt.id, &data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_LCP, &ctrl, false, false));
                    false
                } else if !nak_opts.is_empty() {
                    if self.fsm.record_tx_nak() {
                        out.outgoing_frames
                            .push(self.terminate("LCP auth/option negotiation failed"));
                        out.terminated = Some("LCP max-failure exceeded".to_string());
                        return Ok(out);
                    }
                    let data = encode_options(&nak_opts);
                    let ctrl = encode_ctrl(CODE_CONF_NAK, pkt.id, &data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_LCP, &ctrl, false, false));
                    false
                } else {
                    self.peer_mru = peer_mru;
                    self.peer_magic = peer_magic;
                    self.tx_pfc = peer_pfc;
                    self.tx_acfc = peer_acfc;
                    if self.role == PppRole::Client {
                        self.negotiated_auth = peer_auth;
                    }
                    let ctrl = encode_ctrl(CODE_CONF_ACK, pkt.id, &pkt.data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_LCP, &ctrl, false, false));
                    true
                };

                let (trans, need_req) = self.fsm.on_rx_conf_req(accepted);
                if need_req {
                    let id = self.fsm.send_new_conf_req();
                    out.outgoing_frames.push(self.encode_conf_req(id));
                }
                if trans == FsmTransition::LayerUp {
                    out.opened = true;
                }
            }
            CODE_CONF_ACK => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                // Record accepted receive-side compressions only after id matches.
                self.rx_pfc = self.propose_pfc;
                self.rx_acfc = self.propose_acfc;
                let trans = self.fsm.on_rx_conf_ack(pkt.id);
                if trans == FsmTransition::LayerUp {
                    out.opened = true;
                }
            }
            CODE_CONF_NAK => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                let opts = parse_options(&pkt.data)?;
                for opt in opts {
                    match opt.opt_type {
                        OPT_MRU if opt.data.len() == 2 => {
                            let suggested = u16::from_be_bytes([opt.data[0], opt.data[1]]);
                            self.local_mru = suggested.clamp(576, 1500);
                        }
                        OPT_MAGIC if opt.data.len() == 4 => {
                            let m = u32::from_be_bytes([
                                opt.data[0],
                                opt.data[1],
                                opt.data[2],
                                opt.data[3],
                            ]);
                            if m != 0 {
                                self.local_magic = m;
                            }
                        }
                        OPT_AUTH_PROTO if self.role == PppRole::Server => {
                            // Server enforces configured auth policy: refuse downgrade!
                            let suggested = decode_auth_option(&opt.data);
                            if suggested != Some(self.auth_policy.preferred_method()) {
                                out.outgoing_frames
                                    .push(self.terminate("required auth method rejected by peer"));
                                out.terminated = Some(format!(
                                    "peer attempted to downgrade server auth from {:?}",
                                    self.auth_policy.preferred_method()
                                ));
                                return Ok(out);
                            }
                        }
                        _ => {}
                    }
                }
                let (resend, trans) = self.fsm.on_rx_conf_nak_rej(pkt.id);
                if trans == FsmTransition::LayerFinished {
                    out.terminated = Some("LCP Conf-Nak retry limit exceeded".to_string());
                } else if resend {
                    let id = self.fsm.send_new_conf_req();
                    out.outgoing_frames.push(self.encode_conf_req(id));
                }
            }
            CODE_CONF_REJ => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                let opts = parse_options(&pkt.data)?;
                for opt in opts {
                    match opt.opt_type {
                        OPT_MRU => self.propose_mru = false,
                        OPT_MAGIC => self.propose_magic = false,
                        OPT_PFC => self.propose_pfc = false,
                        OPT_ACFC => self.propose_acfc = false,
                        OPT_AUTH_PROTO if self.role == PppRole::Server => {
                            // Server MUST NOT drop authentication.
                            out.outgoing_frames
                                .push(self.terminate("authentication required"));
                            out.terminated =
                                Some("peer rejected required LCP Authentication-Protocol".into());
                            return Ok(out);
                        }
                        _ => {}
                    }
                }
                let (resend, trans) = self.fsm.on_rx_conf_nak_rej(pkt.id);
                if trans == FsmTransition::LayerFinished {
                    out.terminated = Some("LCP Conf-Rej retry limit exceeded".to_string());
                } else if resend {
                    let id = self.fsm.send_new_conf_req();
                    out.outgoing_frames.push(self.encode_conf_req(id));
                }
            }
            CODE_TERM_REQ => {
                let ctrl = encode_ctrl(CODE_TERM_ACK, pkt.id, &[]);
                out.outgoing_frames
                    .push(encode_frame(PROTO_LCP, &ctrl, false, false));
                let _ = self.fsm.on_rx_term_req();
                out.terminated = Some("peer sent LCP Terminate-Request".to_string());
            }
            CODE_TERM_ACK => {
                let trans = self.fsm.on_rx_term_ack(pkt.id);
                if trans == FsmTransition::LayerFinished {
                    out.terminated = Some("LCP terminated".to_string());
                }
            }
            CODE_ECHO_REQ => {
                // RFC 1661 §5.8: replace peer's magic with our magic and echo remaining data.
                let mut reply_data = Vec::with_capacity(pkt.data.len().max(4));
                reply_data.extend_from_slice(&self.local_magic.to_be_bytes());
                if pkt.data.len() > 4 {
                    reply_data.extend_from_slice(&pkt.data[4..]);
                }
                let ctrl = encode_ctrl(CODE_ECHO_REP, pkt.id, &reply_data);
                out.outgoing_frames
                    .push(encode_frame(PROTO_LCP, &ctrl, false, false));
            }
            CODE_ECHO_REP | CODE_DISCARD_REQ | CODE_CODE_REJ => {}
            CODE_IDENTIFICATION | CODE_TIME_REMAINING => {
                // RFC 1570 §2.2 / §2.3: informational packets commonly sent by Windows RRAS,
                // SoftEther, and pppd (e.g. MSRASV5.20). Safely ignored without terminating link.
                tracing::debug!(
                    "ppp lcp: ignoring RFC 1570 informational code {} ({}B)",
                    pkt.code,
                    pkt.data.len()
                );
            }
            CODE_PROTO_REJ => {
                if pkt.data.len() >= 2 {
                    let rej_proto = u16::from_be_bytes([pkt.data[0], pkt.data[1]]);
                    out.rejected_protocol = Some(rej_proto);
                }
            }
            other => {
                // RFC 1661 §5.6: reply with Code-Reject(7) for any unrecognized LCP code
                // instead of terminating the link.
                tracing::debug!("ppp lcp: sending Code-Reject for unknown control code {other}");
                out.outgoing_frames.push(self.build_code_reject(payload));
            }
        }
        Ok(out)
    }

    pub fn poll_timeout(&mut self, now: Instant) -> LcpOutcome {
        let mut out = LcpOutcome::empty();
        match self.fsm.poll_timeout(now) {
            Ok(Some(true)) => {
                let id = self.fsm.last_req_id.unwrap_or_else(|| self.fsm.next_id());
                out.outgoing_frames.push(self.encode_conf_req(id));
            }
            Ok(Some(false)) => {
                let id = self.fsm.last_term_id.unwrap_or_else(|| self.fsm.next_id());
                let ctrl = encode_ctrl(CODE_TERM_REQ, id, b"timeout");
                out.outgoing_frames
                    .push(encode_frame(PROTO_LCP, &ctrl, false, false));
            }
            Ok(None) => {}
            Err(()) => {
                out.terminated = Some("LCP negotiation timed out".to_string());
            }
        }
        out
    }
}

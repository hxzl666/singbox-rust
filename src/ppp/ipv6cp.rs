//! PPP IPv6 Control Protocol (IPv6CP, RFC 5072).
//!
//! Negotiates the 8-byte EUI-64 Interface-Identifier (Option 1).

use super::frame::{
    decode_ctrl, encode_ctrl, encode_frame, encode_options, parse_options, PppOption,
    CODE_CODE_REJ, CODE_CONF_ACK, CODE_CONF_NAK, CODE_CONF_REJ, CODE_CONF_REQ, CODE_TERM_ACK,
    CODE_TERM_REQ, PROTO_IPV6CP,
};
use super::fsm::{Fsm, FsmConfig, FsmTransition};
use super::PppRole;
use anyhow::Result;
use std::net::Ipv6Addr;
use std::time::Instant;

pub const OPT_IFACE_ID: u8 = 1;

/// Extract the lower 64-bit interface identifier from an IPv6 address.
pub fn ipv6_to_iid(ip: Ipv6Addr) -> [u8; 8] {
    let octets = ip.octets();
    let mut iid = [0u8; 8];
    iid.copy_from_slice(&octets[8..16]);
    iid
}

/// Construct a link-local IPv6 address `fe80::<iid>` from an 8-byte IID.
pub fn iid_to_link_local(iid: [u8; 8]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[0] = 0xFE;
    octets[1] = 0x80;
    octets[8..16].copy_from_slice(&iid);
    Ipv6Addr::from(octets)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6cpResult {
    pub local_iid: [u8; 8],
    pub peer_iid: [u8; 8],
}

#[derive(Clone, Debug)]
pub struct Ipv6cpOutcome {
    pub outgoing_frames: Vec<Vec<u8>>,
    pub opened: Option<Ipv6cpResult>,
    pub failed: Option<String>,
}

impl Ipv6cpOutcome {
    fn empty() -> Self {
        Self {
            outgoing_frames: Vec::new(),
            opened: None,
            failed: None,
        }
    }
}

pub struct Ipv6cpState {
    role: PppRole,
    pub fsm: Fsm,
    acfc: bool,
    pfc: bool,
    pub local_iid: [u8; 8],
    pub peer_iid: [u8; 8],
    /// In server mode, optional fixed IID assigned to the client from the IPv6 address pool.
    assigned_client_iid: Option<[u8; 8]>,
}

impl Ipv6cpState {
    pub fn new_client(acfc: bool, pfc: bool) -> Self {
        let mut iid: [u8; 8] = rand::random();
        // Clear universal/local & multicast bits so it is a valid local unicast IID, non-zero.
        iid[0] &= 0xFC;
        if iid == [0u8; 8] {
            iid[7] = 1;
        }
        Self {
            role: PppRole::Client,
            fsm: Fsm::new(FsmConfig::default()),
            acfc,
            pfc,
            local_iid: iid,
            peer_iid: [0u8; 8],
            assigned_client_iid: None,
        }
    }

    pub fn new_server(
        server_iid: [u8; 8],
        client_iid: [u8; 8],
        acfc: bool,
        pfc: bool,
    ) -> Self {
        Self {
            role: PppRole::Server,
            fsm: Fsm::new(FsmConfig::default()),
            acfc,
            pfc,
            local_iid: server_iid,
            peer_iid: client_iid,
            assigned_client_iid: Some(client_iid),
        }
    }

    fn encode_conf_req(&self, id: u8) -> Vec<u8> {
        let opts = vec![PppOption::new(OPT_IFACE_ID, self.local_iid.to_vec())];
        let data = encode_options(&opts);
        let ctrl = encode_ctrl(CODE_CONF_REQ, id, &data);
        encode_frame(PROTO_IPV6CP, &ctrl, self.acfc, self.pfc)
    }

    pub fn open(&mut self) -> Vec<u8> {
        let id = self.fsm.open();
        self.encode_conf_req(id)
    }

    pub fn handle_payload(&mut self, payload: &[u8]) -> Result<Ipv6cpOutcome> {
        let pkt = decode_ctrl(payload)?;
        let mut out = Ipv6cpOutcome::empty();

        match pkt.code {
            CODE_CONF_REQ => {
                let opts = parse_options(&pkt.data)?;
                let mut nak_opts = Vec::new();
                let mut rej_opts = Vec::new();
                let mut peer_iid = self.peer_iid;

                for opt in &opts {
                    match opt.opt_type {
                        OPT_IFACE_ID if opt.data.len() == 8 => {
                            let mut proposed = [0u8; 8];
                            proposed.copy_from_slice(&opt.data);
                            if self.role == PppRole::Server {
                                if let Some(expected) = self.assigned_client_iid {
                                    if proposed != expected {
                                        nak_opts.push(PppOption::new(
                                            OPT_IFACE_ID,
                                            expected.to_vec(),
                                        ));
                                    } else {
                                        peer_iid = proposed;
                                    }
                                } else if proposed == [0u8; 8] || proposed == self.local_iid {
                                    let mut alt: [u8; 8] = rand::random();
                                    alt[0] &= 0xFC;
                                    if alt == [0u8; 8] || alt == self.local_iid {
                                        alt[7] = alt[7].wrapping_add(1).max(1);
                                    }
                                    nak_opts.push(PppOption::new(OPT_IFACE_ID, alt.to_vec()));
                                } else {
                                    peer_iid = proposed;
                                }
                            } else if proposed == [0u8; 8] {
                                let mut alt: [u8; 8] = rand::random();
                                alt[0] &= 0xFC;
                                if alt == [0u8; 8] {
                                    alt[7] = 2;
                                }
                                nak_opts.push(PppOption::new(OPT_IFACE_ID, alt.to_vec()));
                            } else {
                                peer_iid = proposed;
                            }
                        }
                        _ => rej_opts.push(opt.clone()),
                    }
                }

                let accepted = if !rej_opts.is_empty() {
                    let data = encode_options(&rej_opts);
                    let ctrl = encode_ctrl(CODE_CONF_REJ, pkt.id, &data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_IPV6CP, &ctrl, self.acfc, self.pfc));
                    false
                } else if !nak_opts.is_empty() {
                    let data = encode_options(&nak_opts);
                    let ctrl = encode_ctrl(CODE_CONF_NAK, pkt.id, &data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_IPV6CP, &ctrl, self.acfc, self.pfc));
                    false
                } else {
                    self.peer_iid = peer_iid;
                    let ctrl = encode_ctrl(CODE_CONF_ACK, pkt.id, &pkt.data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_IPV6CP, &ctrl, self.acfc, self.pfc));
                    true
                };

                let (trans, need_req) = self.fsm.on_rx_conf_req(accepted);
                if need_req {
                    let id = self.fsm.send_new_conf_req();
                    out.outgoing_frames.push(self.encode_conf_req(id));
                }
                if trans == FsmTransition::LayerUp {
                    out.opened = Some(Ipv6cpResult {
                        local_iid: self.local_iid,
                        peer_iid: self.peer_iid,
                    });
                }
            }
            CODE_CONF_ACK => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                let trans = self.fsm.on_rx_conf_ack(pkt.id);
                if trans == FsmTransition::LayerUp {
                    out.opened = Some(Ipv6cpResult {
                        local_iid: self.local_iid,
                        peer_iid: self.peer_iid,
                    });
                }
            }
            CODE_CONF_NAK => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                let opts = parse_options(&pkt.data)?;
                for opt in opts {
                    if opt.opt_type == OPT_IFACE_ID && opt.data.len() == 8 {
                        let mut suggested = [0u8; 8];
                        suggested.copy_from_slice(&opt.data);
                        if suggested != [0u8; 8] {
                            self.local_iid = suggested;
                        }
                    }
                }
                let (resend, trans) = self.fsm.on_rx_conf_nak_rej(pkt.id);
                if trans == FsmTransition::LayerFinished {
                    out.failed = Some("IPv6CP Conf-Nak retry limit exceeded".to_string());
                } else if resend {
                    let id = self.fsm.send_new_conf_req();
                    out.outgoing_frames.push(self.encode_conf_req(id));
                }
            }
            CODE_CONF_REJ => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                let (_, trans) = self.fsm.on_rx_conf_nak_rej(pkt.id);
                if trans == FsmTransition::LayerFinished {
                    out.failed = Some("IPv6CP rejected by peer".to_string());
                }
            }
            CODE_TERM_REQ => {
                let ctrl = encode_ctrl(CODE_TERM_ACK, pkt.id, &[]);
                out.outgoing_frames
                    .push(encode_frame(PROTO_IPV6CP, &ctrl, self.acfc, self.pfc));
                let _ = self.fsm.on_rx_term_req();
                out.failed = Some("peer terminated IPv6CP".to_string());
            }
            CODE_TERM_ACK | CODE_CODE_REJ => {}
            _ => {}
        }
        Ok(out)
    }

    pub fn poll_timeout(&mut self, now: Instant) -> Ipv6cpOutcome {
        let mut out = Ipv6cpOutcome::empty();
        match self.fsm.poll_timeout(now) {
            Ok(Some(true)) => {
                let id = self.fsm.last_req_id.unwrap_or_else(|| self.fsm.next_id());
                out.outgoing_frames.push(self.encode_conf_req(id));
            }
            Ok(Some(false)) | Ok(None) => {}
            Err(()) => {
                out.failed = Some("IPv6CP negotiation timed out".to_string());
            }
        }
        out
    }
}

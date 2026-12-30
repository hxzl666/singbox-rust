//! PPP Internet Protocol Control Protocol (IPCP, RFC 1332 / RFC 1877).
//!
//! Negotiates IP-Address (3), Primary-DNS (129), Secondary-DNS (131), and rejects
//! VJ IP-Compression (2) and unsupported options.

use super::frame::{
    decode_ctrl, encode_ctrl, encode_frame, encode_options, parse_options, PppOption,
    CODE_CODE_REJ, CODE_CONF_ACK, CODE_CONF_NAK, CODE_CONF_REJ, CODE_CONF_REQ, CODE_TERM_ACK,
    CODE_TERM_REQ, PROTO_IPCP,
};
use super::fsm::{Fsm, FsmConfig, FsmTransition};
use super::PppRole;
use anyhow::Result;
use std::net::Ipv4Addr;
use std::time::Instant;

pub const OPT_IP_COMP: u8 = 2;
pub const OPT_IP_ADDR: u8 = 3;
pub const OPT_PRIMARY_DNS: u8 = 129;
pub const OPT_SECONDARY_DNS: u8 = 131;

#[derive(Clone, Debug)]
pub struct IpcpServerConfig {
    pub server_ip: Ipv4Addr,
    pub client_ip: Ipv4Addr,
    pub primary_dns: Option<Ipv4Addr>,
    pub secondary_dns: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcpResult {
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub primary_dns: Option<Ipv4Addr>,
    pub secondary_dns: Option<Ipv4Addr>,
}

#[derive(Clone, Debug)]
pub struct IpcpOutcome {
    pub outgoing_frames: Vec<Vec<u8>>,
    pub opened: Option<IpcpResult>,
    pub failed: Option<String>,
}

impl IpcpOutcome {
    fn empty() -> Self {
        Self {
            outgoing_frames: Vec::new(),
            opened: None,
            failed: None,
        }
    }
}

pub struct IpcpState {
    role: PppRole,
    pub fsm: Fsm,
    acfc: bool,
    pfc: bool,
    server_cfg: Option<IpcpServerConfig>,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub primary_dns: Option<Ipv4Addr>,
    pub secondary_dns: Option<Ipv4Addr>,
    request_primary_dns: bool,
    request_secondary_dns: bool,
}

impl IpcpState {
    pub fn new_client(acfc: bool, pfc: bool) -> Self {
        Self {
            role: PppRole::Client,
            fsm: Fsm::new(FsmConfig::default()),
            acfc,
            pfc,
            server_cfg: None,
            local_ip: Ipv4Addr::UNSPECIFIED,
            peer_ip: Ipv4Addr::UNSPECIFIED,
            primary_dns: None,
            secondary_dns: None,
            request_primary_dns: true,
            request_secondary_dns: true,
        }
    }

    pub fn new_server(cfg: IpcpServerConfig, acfc: bool, pfc: bool) -> Self {
        let local_ip = cfg.server_ip;
        let peer_ip = cfg.client_ip;
        let primary_dns = cfg.primary_dns;
        let secondary_dns = cfg.secondary_dns;
        Self {
            role: PppRole::Server,
            fsm: Fsm::new(FsmConfig::default()),
            acfc,
            pfc,
            server_cfg: Some(cfg),
            local_ip,
            peer_ip,
            primary_dns,
            secondary_dns,
            request_primary_dns: false,
            request_secondary_dns: false,
        }
    }

    fn build_conf_req_options(&self) -> Vec<PppOption> {
        let mut opts = vec![PppOption::new(OPT_IP_ADDR, self.local_ip.octets().to_vec())];
        if self.role == PppRole::Client {
            if self.request_primary_dns {
                let dns = self.primary_dns.unwrap_or(Ipv4Addr::UNSPECIFIED);
                opts.push(PppOption::new(OPT_PRIMARY_DNS, dns.octets().to_vec()));
            }
            if self.request_secondary_dns {
                let dns = self.secondary_dns.unwrap_or(Ipv4Addr::UNSPECIFIED);
                opts.push(PppOption::new(OPT_SECONDARY_DNS, dns.octets().to_vec()));
            }
        }
        opts
    }

    fn encode_conf_req(&self, id: u8) -> Vec<u8> {
        let data = encode_options(&self.build_conf_req_options());
        let ctrl = encode_ctrl(CODE_CONF_REQ, id, &data);
        encode_frame(PROTO_IPCP, &ctrl, self.acfc, self.pfc)
    }

    pub fn open(&mut self) -> Vec<u8> {
        let id = self.fsm.open();
        self.encode_conf_req(id)
    }

    fn current_result(&self) -> IpcpResult {
        IpcpResult {
            local_ip: self.local_ip,
            peer_ip: self.peer_ip,
            primary_dns: self.primary_dns.filter(|ip| !ip.is_unspecified()),
            secondary_dns: self.secondary_dns.filter(|ip| !ip.is_unspecified()),
        }
    }

    pub fn handle_payload(&mut self, payload: &[u8]) -> Result<IpcpOutcome> {
        let pkt = decode_ctrl(payload)?;
        let mut out = IpcpOutcome::empty();

        match pkt.code {
            CODE_CONF_REQ => {
                let opts = parse_options(&pkt.data)?;
                let mut nak_opts = Vec::new();
                let mut rej_opts = Vec::new();
                let mut peer_ip = self.peer_ip;

                for opt in &opts {
                    match opt.opt_type {
                        OPT_IP_ADDR if opt.data.len() == 4 => {
                            let req_ip =
                                Ipv4Addr::new(opt.data[0], opt.data[1], opt.data[2], opt.data[3]);
                            match (&self.role, &self.server_cfg) {
                                (PppRole::Server, Some(scfg)) => {
                                    if req_ip != scfg.client_ip {
                                        nak_opts.push(PppOption::new(
                                            OPT_IP_ADDR,
                                            scfg.client_ip.octets().to_vec(),
                                        ));
                                    } else {
                                        peer_ip = req_ip;
                                    }
                                }
                                (PppRole::Client, _) => {
                                    peer_ip = req_ip;
                                }
                                _ => {}
                            }
                        }
                        OPT_PRIMARY_DNS if opt.data.len() == 4 && self.role == PppRole::Server => {
                            let req_dns =
                                Ipv4Addr::new(opt.data[0], opt.data[1], opt.data[2], opt.data[3]);
                            if let Some(expected) = self.server_cfg.as_ref().and_then(|c| c.primary_dns) {
                                if req_dns != expected {
                                    nak_opts.push(PppOption::new(
                                        OPT_PRIMARY_DNS,
                                        expected.octets().to_vec(),
                                    ));
                                }
                            } else {
                                rej_opts.push(opt.clone());
                            }
                        }
                        OPT_SECONDARY_DNS if opt.data.len() == 4 && self.role == PppRole::Server => {
                            let req_dns =
                                Ipv4Addr::new(opt.data[0], opt.data[1], opt.data[2], opt.data[3]);
                            if let Some(expected) = self.server_cfg.as_ref().and_then(|c| c.secondary_dns) {
                                if req_dns != expected {
                                    nak_opts.push(PppOption::new(
                                        OPT_SECONDARY_DNS,
                                        expected.octets().to_vec(),
                                    ));
                                }
                            } else {
                                rej_opts.push(opt.clone());
                            }
                        }
                        OPT_IP_COMP => {
                            // Explicitly reject VJ header compression.
                            rej_opts.push(opt.clone());
                        }
                        _ => {
                            rej_opts.push(opt.clone());
                        }
                    }
                }

                let accepted = if !rej_opts.is_empty() {
                    let data = encode_options(&rej_opts);
                    let ctrl = encode_ctrl(CODE_CONF_REJ, pkt.id, &data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_IPCP, &ctrl, self.acfc, self.pfc));
                    false
                } else if !nak_opts.is_empty() {
                    let data = encode_options(&nak_opts);
                    let ctrl = encode_ctrl(CODE_CONF_NAK, pkt.id, &data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_IPCP, &ctrl, self.acfc, self.pfc));
                    false
                } else {
                    self.peer_ip = peer_ip;
                    let ctrl = encode_ctrl(CODE_CONF_ACK, pkt.id, &pkt.data);
                    out.outgoing_frames
                        .push(encode_frame(PROTO_IPCP, &ctrl, self.acfc, self.pfc));
                    true
                };

                let (trans, need_req) = self.fsm.on_rx_conf_req(accepted);
                if need_req {
                    let id = self.fsm.send_new_conf_req();
                    out.outgoing_frames.push(self.encode_conf_req(id));
                }
                if trans == FsmTransition::LayerUp {
                    out.opened = Some(self.current_result());
                }
            }
            CODE_CONF_ACK => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                let trans = self.fsm.on_rx_conf_ack(pkt.id);
                if trans == FsmTransition::LayerUp {
                    out.opened = Some(self.current_result());
                }
            }
            CODE_CONF_NAK => {
                if self.fsm.last_req_id != Some(pkt.id) {
                    return Ok(out);
                }
                let opts = parse_options(&pkt.data)?;
                for opt in opts {
                    if opt.data.len() != 4 {
                        continue;
                    }
                    let ip = Ipv4Addr::new(opt.data[0], opt.data[1], opt.data[2], opt.data[3]);
                    match opt.opt_type {
                        OPT_IP_ADDR if self.role == PppRole::Client => {
                            if !ip.is_unspecified() {
                                self.local_ip = ip;
                            }
                        }
                        OPT_PRIMARY_DNS if self.role == PppRole::Client => {
                            self.primary_dns = Some(ip);
                        }
                        OPT_SECONDARY_DNS if self.role == PppRole::Client => {
                            self.secondary_dns = Some(ip);
                        }
                        _ => {}
                    }
                }
                let (resend, trans) = self.fsm.on_rx_conf_nak_rej(pkt.id);
                if trans == FsmTransition::LayerFinished {
                    out.failed = Some("IPCP Conf-Nak retry limit exceeded".to_string());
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
                        OPT_PRIMARY_DNS => {
                            self.request_primary_dns = false;
                            self.primary_dns = None;
                        }
                        OPT_SECONDARY_DNS => {
                            self.request_secondary_dns = false;
                            self.secondary_dns = None;
                        }
                        _ => {}
                    }
                }
                let (resend, trans) = self.fsm.on_rx_conf_nak_rej(pkt.id);
                if trans == FsmTransition::LayerFinished {
                    out.failed = Some("IPCP Conf-Rej retry limit exceeded".to_string());
                } else if resend {
                    let id = self.fsm.send_new_conf_req();
                    out.outgoing_frames.push(self.encode_conf_req(id));
                }
            }
            CODE_TERM_REQ => {
                let ctrl = encode_ctrl(CODE_TERM_ACK, pkt.id, &[]);
                out.outgoing_frames
                    .push(encode_frame(PROTO_IPCP, &ctrl, self.acfc, self.pfc));
                let _ = self.fsm.on_rx_term_req();
                out.failed = Some("peer terminated IPCP".to_string());
            }
            CODE_TERM_ACK | CODE_CODE_REJ => {}
            _ => {}
        }
        Ok(out)
    }

    pub fn poll_timeout(&mut self, now: Instant) -> IpcpOutcome {
        let mut out = IpcpOutcome::empty();
        match self.fsm.poll_timeout(now) {
            Ok(Some(true)) => {
                let id = self.fsm.last_req_id.unwrap_or_else(|| self.fsm.next_id());
                out.outgoing_frames.push(self.encode_conf_req(id));
            }
            Ok(Some(false)) | Ok(None) => {}
            Err(()) => {
                out.failed = Some("IPCP negotiation timed out".to_string());
            }
        }
        out
    }
}

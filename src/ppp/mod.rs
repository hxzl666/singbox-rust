//! Transport-agnostic PPP protocol engine (LCP -> Auth -> IPCP / IPv6CP).
//!
//! Designed for reuse by MS-SSTP (M3) and future L2TP/PPP transports.
//! Completely decoupled from sockets/TLS: callers feed raw PPP frames via
//! [`PppEngine::handle_frame`] and transmit returned [`PppEvent::SendFrame`] bytes.

pub mod auth;
pub mod ccp;
pub mod frame;
pub mod fsm;
pub mod ipcp;
pub mod ipv6cp;
pub mod lcp;

pub use auth::{MppeKeys, PppAuthMethod, PppAuthResult, PppCredentials};
pub use ccp::CcpPolicy;
pub use frame::{
    decode_frame, encode_frame, PppFrame, PROTO_CCP, PROTO_CHAP, PROTO_IPCP, PROTO_IPV4,
    PROTO_IPV6, PROTO_IPV6CP, PROTO_LCP, PROTO_PAP,
};
pub use ipcp::{IpcpResult, IpcpServerConfig};
pub use ipv6cp::{iid_to_link_local, ipv6_to_iid, Ipv6cpResult};
pub use lcp::LcpAuthPolicy;

use anyhow::Result;
use std::time::Instant;

/// Role of the local PPP endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PppRole {
    Client,
    Server,
}

/// High-level PPP phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PppPhase {
    Dead,
    Establish,
    Authenticate,
    Network,
    Terminated,
}

/// Configuration for [`PppEngine`].
#[derive(Clone, Debug)]
pub struct PppConfig {
    pub role: PppRole,
    pub mru: u16,
    pub auth_policy: LcpAuthPolicy,
    pub credentials: PppCredentials,
    pub enable_ipv6: bool,
    pub ipcp_server: Option<IpcpServerConfig>,
    pub ipv6cp_server: Option<([u8; 8], [u8; 8])>,
    pub ccp_policy: CcpPolicy,
}

/// Events produced by [`PppEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PppEvent {
    /// Raw PPP frame to send over the underlying transport.
    SendFrame(Vec<u8>),
    /// Authentication succeeded (includes `MppeKeys` when MS-CHAPv2 was negotiated).
    Authenticated(PppAuthResult),
    /// IPCP reached `Opened`.
    IpcpUp(IpcpResult),
    /// IPv6CP reached `Opened`.
    Ipv6cpUp(Ipv6cpResult),
    /// Decapsulated IPv4 (`is_ipv6 == false`) or IPv6 (`is_ipv6 == true`) packet.
    IpPacket { is_ipv6: bool, payload: Vec<u8> },
    /// PPP session terminated or failed.
    Terminated(String),
}

pub struct PppEngine {
    cfg: PppConfig,
    phase: PppPhase,
    lcp: lcp::LcpState,
    auth: Option<auth::PppAuthState>,
    ipcp: Option<ipcp::IpcpState>,
    ipv6cp: Option<ipv6cp::Ipv6cpState>,
    auth_result: Option<PppAuthResult>,
    ipcp_result: Option<IpcpResult>,
    ipv6cp_result: Option<Ipv6cpResult>,
    ipv6_rejected: bool,
}

impl PppEngine {
    pub fn new(cfg: PppConfig) -> Self {
        let lcp = lcp::LcpState::new(cfg.role, cfg.mru, cfg.auth_policy);
        Self {
            cfg,
            phase: PppPhase::Dead,
            lcp,
            auth: None,
            ipcp: None,
            ipv6cp: None,
            auth_result: None,
            ipcp_result: None,
            ipv6cp_result: None,
            ipv6_rejected: false,
        }
    }

    pub fn phase(&self) -> PppPhase {
        self.phase
    }

    pub fn auth_result(&self) -> Option<&PppAuthResult> {
        self.auth_result.as_ref()
    }

    pub fn ipcp_result(&self) -> Option<&IpcpResult> {
        self.ipcp_result.as_ref()
    }

    pub fn ipv6cp_result(&self) -> Option<&Ipv6cpResult> {
        self.ipv6cp_result.as_ref()
    }

    pub fn ipv6_rejected(&self) -> bool {
        self.ipv6_rejected
    }

    pub fn peer_mru(&self) -> u16 {
        self.lcp.peer_mru
    }

    /// Configure server-side IPCP/IPv6CP parameters after deferred post-auth
    /// address pool allocation, and immediately enter Network phase if authentication
    /// has already succeeded.
    pub fn configure_server_network(
        &mut self,
        ipcp_server: IpcpServerConfig,
        ipv6cp_server: Option<([u8; 8], [u8; 8])>,
    ) -> Vec<PppEvent> {
        self.cfg.ipcp_server = Some(ipcp_server);
        self.cfg.ipv6cp_server = ipv6cp_server;
        self.cfg.enable_ipv6 = ipv6cp_server.is_some();
        let mut events = Vec::new();
        if self.phase == PppPhase::Authenticate && self.auth_result.is_some() {
            self.enter_network_phase(&mut events);
        }
        events
    }

    /// Initiate LCP negotiation.
    pub fn start(&mut self) -> Vec<PppEvent> {
        self.phase = PppPhase::Establish;
        vec![PppEvent::SendFrame(self.lcp.open())]
    }

    /// Send an LCP Echo-Request frame.
    pub fn build_echo_request(&mut self) -> Vec<u8> {
        self.lcp.build_echo_request()
    }

    /// Encapsulate an outbound IPv4 or IPv6 packet into a PPP frame.
    pub fn encapsulate_ip(&self, is_ipv6: bool, ip_packet: &[u8]) -> Vec<u8> {
        let proto = if is_ipv6 { PROTO_IPV6 } else { PROTO_IPV4 };
        encode_frame(proto, ip_packet, self.lcp.tx_acfc, self.lcp.tx_pfc)
    }

    /// Initiate graceful LCP termination.
    pub fn terminate(&mut self, reason: &str) -> Vec<PppEvent> {
        self.phase = PppPhase::Terminated;
        vec![PppEvent::SendFrame(self.lcp.terminate(reason))]
    }

    fn enter_network_phase(&mut self, events: &mut Vec<PppEvent>) {
        self.phase = PppPhase::Network;
        let acfc = self.lcp.tx_acfc;
        let pfc = self.lcp.tx_pfc;
        let mut ipcp = match (self.cfg.role, self.cfg.ipcp_server.clone()) {
            (PppRole::Server, Some(scfg)) => ipcp::IpcpState::new_server(scfg, acfc, pfc),
            _ => ipcp::IpcpState::new_client(acfc, pfc),
        };
        events.push(PppEvent::SendFrame(ipcp.open()));
        self.ipcp = Some(ipcp);

        if self.cfg.enable_ipv6 && !self.ipv6_rejected {
            let mut ipv6cp = match (self.cfg.role, self.cfg.ipv6cp_server) {
                (PppRole::Server, Some((s_iid, c_iid))) => {
                    ipv6cp::Ipv6cpState::new_server(s_iid, c_iid, acfc, pfc)
                }
                _ => ipv6cp::Ipv6cpState::new_client(acfc, pfc),
            };
            events.push(PppEvent::SendFrame(ipv6cp.open()));
            self.ipv6cp = Some(ipv6cp);
        }
    }

    fn on_lcp_opened(&mut self, events: &mut Vec<PppEvent>) -> Result<()> {
        match self.lcp.negotiated_auth {
            Some(method) => {
                self.phase = PppPhase::Authenticate;
                let mut auth_state = auth::PppAuthState::new(
                    self.cfg.role,
                    method,
                    self.cfg.credentials.clone(),
                    self.lcp.tx_acfc,
                    self.lcp.tx_pfc,
                );
                for f in auth_state.start()? {
                    events.push(PppEvent::SendFrame(f));
                }
                self.auth = Some(auth_state);
            }
            None => {
                if self.cfg.role == PppRole::Server {
                    // Server always requires authentication.
                    events.push(PppEvent::SendFrame(
                        self.lcp.terminate("server requires authentication"),
                    ));
                    self.phase = PppPhase::Terminated;
                    events.push(PppEvent::Terminated(
                        "server LCP opened without authentication".to_string(),
                    ));
                    return Ok(());
                }
                // If client required an explicit auth method (e.g. MsChapV2), refuse unauthenticated link.
                if self.cfg.auth_policy != LcpAuthPolicy::Auto {
                    events.push(PppEvent::SendFrame(
                        self.lcp.terminate("server did not negotiate required auth"),
                    ));
                    self.phase = PppPhase::Terminated;
                    events.push(PppEvent::Terminated(format!(
                        "server did not negotiate required auth {:?}",
                        self.cfg.auth_policy
                    )));
                    return Ok(());
                }
                // Peer requested no auth under Auto policy.
                let res = PppAuthResult {
                    username: match &self.cfg.credentials {
                        PppCredentials::Client { username, .. } => username.clone(),
                        PppCredentials::Server { .. } => String::new(),
                    },
                    method: PppAuthMethod::Pap,
                    mppe_keys: None,
                };
                self.auth_result = Some(res.clone());
                events.push(PppEvent::Authenticated(res));
                self.enter_network_phase(events);
            }
        }
        Ok(())
    }

    /// Process one incoming raw PPP frame.
    pub fn handle_frame(&mut self, raw: &[u8]) -> Result<Vec<PppEvent>> {
        if self.phase == PppPhase::Terminated {
            return Ok(Vec::new());
        }
        let frame = decode_frame(raw)?;
        let mut events = Vec::new();

        match frame.protocol {
            PROTO_LCP => {
                let outcome = self.lcp.handle_payload(&frame.payload)?;
                for f in outcome.outgoing_frames {
                    events.push(PppEvent::SendFrame(f));
                }
                if let Some(rej_proto) = outcome.rejected_protocol {
                    if rej_proto == PROTO_IPV6CP {
                        self.ipv6_rejected = true;
                        self.ipv6cp = None;
                    }
                }
                if let Some(reason) = outcome.terminated {
                    self.phase = PppPhase::Terminated;
                    events.push(PppEvent::Terminated(reason));
                    return Ok(events);
                }
                if outcome.opened && self.phase == PppPhase::Establish {
                    self.on_lcp_opened(&mut events)?;
                }
            }
            PROTO_PAP | PROTO_CHAP => {
                if self.phase != PppPhase::Authenticate {
                    // Ignore stray auth packets outside Authenticate phase.
                    return Ok(events);
                }
                if let Some(auth_state) = self.auth.as_mut() {
                    let outcome = auth_state.handle_frame(frame.protocol, &frame.payload)?;
                    for f in outcome.outgoing_frames {
                        events.push(PppEvent::SendFrame(f));
                    }
                    if let Some(reason) = outcome.failed {
                        events.push(PppEvent::SendFrame(self.lcp.terminate(&reason)));
                        self.phase = PppPhase::Terminated;
                        events.push(PppEvent::Terminated(reason));
                        return Ok(events);
                    }
                    if let Some(res) = outcome.succeeded {
                        self.auth_result = Some(res.clone());
                        events.push(PppEvent::Authenticated(res));
                        // When server IP lease allocation is deferred until after authentication
                        // (`ipcp_server == None`), stay in Authenticate until caller invokes
                        // `configure_server_network(...)`.
                        if self.cfg.role == PppRole::Client || self.cfg.ipcp_server.is_some() {
                            self.enter_network_phase(&mut events);
                        }
                    }
                }
            }
            PROTO_CCP => {
                if self.phase == PppPhase::Network || self.phase == PppPhase::Authenticate {
                    let acfc = self.lcp.tx_acfc;
                    let pfc = self.lcp.tx_pfc;
                    let reply = ccp::handle_ccp_payload(
                        self.cfg.ccp_policy,
                        &mut self.lcp,
                        &frame.payload,
                        acfc,
                        pfc,
                    )?;
                    for f in reply {
                        events.push(PppEvent::SendFrame(f));
                    }
                }
            }
            PROTO_IPCP => {
                if self.phase != PppPhase::Network {
                    return Ok(events);
                }
                if let Some(ipcp) = self.ipcp.as_mut() {
                    let outcome = ipcp.handle_payload(&frame.payload)?;
                    for f in outcome.outgoing_frames {
                        events.push(PppEvent::SendFrame(f));
                    }
                    if let Some(reason) = outcome.failed {
                        events.push(PppEvent::SendFrame(self.lcp.terminate(&reason)));
                        self.phase = PppPhase::Terminated;
                        events.push(PppEvent::Terminated(reason));
                        return Ok(events);
                    }
                    if let Some(res) = outcome.opened {
                        self.ipcp_result = Some(res.clone());
                        events.push(PppEvent::IpcpUp(res));
                    }
                }
            }
            PROTO_IPV6CP => {
                if self.phase != PppPhase::Network {
                    return Ok(events);
                }
                if let Some(ipv6cp) = self.ipv6cp.as_mut() {
                    let outcome = ipv6cp.handle_payload(&frame.payload)?;
                    for f in outcome.outgoing_frames {
                        events.push(PppEvent::SendFrame(f));
                    }
                    if let Some(reason) = outcome.failed {
                        // IPv6CP failure is non-fatal when IPv4 IPCP is running; disable IPv6CP.
                        tracing::debug!("ppp ipv6cp failed ({reason}); continuing IPv4");
                        self.ipv6cp = None;
                        self.ipv6_rejected = true;
                    } else if let Some(res) = outcome.opened {
                        self.ipv6cp_result = Some(res.clone());
                        events.push(PppEvent::Ipv6cpUp(res));
                    }
                } else {
                    // IPv6 disabled on this side: politely Protocol-Reject IPv6CP.
                    events.push(PppEvent::SendFrame(
                        self.lcp.build_protocol_reject(PROTO_IPV6CP, &frame.payload),
                    ));
                }
            }
            PROTO_IPV4 => {
                if self.phase == PppPhase::Network && self.ipcp_result.is_some() {
                    events.push(PppEvent::IpPacket {
                        is_ipv6: false,
                        payload: frame.payload,
                    });
                }
            }
            PROTO_IPV6 => {
                if self.phase == PppPhase::Network && self.ipv6cp_result.is_some() {
                    events.push(PppEvent::IpPacket {
                        is_ipv6: true,
                        payload: frame.payload,
                    });
                }
            }
            other => {
                if self.lcp.fsm.is_opened() {
                    events.push(PppEvent::SendFrame(
                        self.lcp.build_protocol_reject(other, &frame.payload),
                    ));
                }
            }
        }
        Ok(events)
    }

    /// Drive FSM retransmission timers.
    pub fn poll_timeout(&mut self, now: Instant) -> Vec<PppEvent> {
        let mut events = Vec::new();
        if self.phase == PppPhase::Establish {
            let outcome = self.lcp.poll_timeout(now);
            for f in outcome.outgoing_frames {
                events.push(PppEvent::SendFrame(f));
            }
            if let Some(reason) = outcome.terminated {
                self.phase = PppPhase::Terminated;
                events.push(PppEvent::Terminated(reason));
            }
        } else if self.phase == PppPhase::Network {
            if let Some(ipcp) = self.ipcp.as_mut() {
                let outcome = ipcp.poll_timeout(now);
                for f in outcome.outgoing_frames {
                    events.push(PppEvent::SendFrame(f));
                }
                if let Some(reason) = outcome.failed {
                    self.phase = PppPhase::Terminated;
                    events.push(PppEvent::Terminated(reason));
                }
            }
            if let Some(ipv6cp) = self.ipv6cp.as_mut() {
                let outcome = ipv6cp.poll_timeout(now);
                for f in outcome.outgoing_frames {
                    events.push(PppEvent::SendFrame(f));
                }
                if outcome.failed.is_some() {
                    self.ipv6cp = None;
                    self.ipv6_rejected = true;
                }
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::auth::*;
    use super::frame::*;
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use std::net::Ipv4Addr;

    /// RFC 2759 §9.2 Official MS-CHAPv2 test vector + RFC 3079 MPPE key derivation verification.
    #[test]
    fn rfc2759_section_9_2_official_mschapv2_and_rfc3079_mppe_vectors() {
        let username = "User";
        let password = "clientPass";
        let auth_challenge: [u8; 16] = hex::decode("5B5D7C7D7B3F2F3E3C2C602132262628")
            .unwrap()
            .try_into()
            .unwrap();
        let peer_challenge: [u8; 16] = hex::decode("21402324255E262A28295F2B3A337C7E")
            .unwrap()
            .try_into()
            .unwrap();

        // Expected values from RFC 2759 Section 9.2:
        let expected_challenge_hash: [u8; 8] =
            hex::decode("D02E4386BCE91226").unwrap().try_into().unwrap();
        let expected_pw_hash: [u8; 16] = hex::decode("44EBBA8D5312B8D611474411F56989AE")
            .unwrap()
            .try_into()
            .unwrap();
        let expected_nt_response: [u8; 24] =
            hex::decode("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")
                .unwrap()
                .try_into()
                .unwrap();
        let expected_pw_hash_hash: [u8; 16] = hex::decode("41C00C584BD2D91C4017A2A12FA59F3F")
            .unwrap()
            .try_into()
            .unwrap();
        let expected_auth_resp_str = "S=407A5589115FD0D6209F510FE9C04566932CDA56";

        let ch = challenge_hash(&peer_challenge, &auth_challenge, username);
        assert_eq!(ch, expected_challenge_hash, "ChallengeHash mismatch");

        // Domain prefix stripping per RFC 2759 §8.2:
        let ch_domain = challenge_hash(&peer_challenge, &auth_challenge, "CORP\\User");
        assert_eq!(ch_domain, expected_challenge_hash);

        let pw_hash = nt_password_hash(password);
        assert_eq!(pw_hash, expected_pw_hash, "NtPasswordHash mismatch");

        let nt_resp = generate_nt_response(&auth_challenge, &peer_challenge, username, password);
        assert_eq!(nt_resp, expected_nt_response, "NT-Response mismatch");

        let pw_hash_hash = hash_nt_password_hash(&pw_hash);
        assert_eq!(
            pw_hash_hash, expected_pw_hash_hash,
            "PasswordHashHash mismatch"
        );

        let auth_resp = generate_authenticator_response(
            &pw_hash_hash,
            &nt_resp,
            &peer_challenge,
            &auth_challenge,
            username,
        );
        assert_eq!(
            format_authenticator_response(&auth_resp),
            expected_auth_resp_str,
            "AuthenticatorResponse mismatch"
        );
        assert_eq!(
            parse_authenticator_response("S=407A5589115FD0D6209F510FE9C04566932CDA56 M=Welcome")
                .unwrap(),
            auth_resp
        );

        // RFC 3079 §3.3-3.4 MPPE keys for the RFC 2759 §9.2 vector:
        let master = mppe_master_key(&pw_hash_hash, &nt_resp);
        let expected_master: [u8; 16] = hex::decode("FDECE3717A8C838CB388E527AE3CDD31")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(master, expected_master, "MPPE MasterKey mismatch");

        let keys = derive_mppe_keys(&pw_hash_hash, &nt_resp);
        let expected_send: [u8; 16] = hex::decode("D5F0E9521E3EA9589645E86051C82226")
            .unwrap()
            .try_into()
            .unwrap();
        let expected_recv: [u8; 16] = hex::decode("8B7CDC149B993A1BA118CB153F56DCCB")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            keys.client_send_key, expected_send,
            "MPPE client_send_key mismatch"
        );
        assert_eq!(
            keys.client_recv_key, expected_recv,
            "MPPE client_recv_key mismatch"
        );
    }

    #[test]
    fn frame_codec_standard_acfc_pfc_and_bounds() {
        // Standard LCP frame (never compressed even with acfc/pfc true)
        let lcp = encode_frame(PROTO_LCP, &[1, 2, 3], true, true);
        assert_eq!(&lcp[..4], &[0xFF, 0x03, 0xC0, 0x21]);
        let dec = decode_frame(&lcp).unwrap();
        assert_eq!(dec.protocol, PROTO_LCP);
        assert_eq!(dec.payload, vec![1, 2, 3]);

        // Compressed IPv4 frame (ACFC + PFC)
        let ip4 = encode_frame(PROTO_IPV4, &[0x45, 0x00], true, true);
        assert_eq!(ip4, vec![0x21, 0x45, 0x00]);
        let dec4 = decode_frame(&ip4).unwrap();
        assert_eq!(dec4.protocol, PROTO_IPV4);
        assert_eq!(dec4.payload, vec![0x45, 0x00]);

        // Truncated / malformed frames return Err (no panic)
        assert!(decode_frame(&[]).is_err());
        assert!(decode_frame(&[0xFF, 0x03]).is_err());
        assert!(decode_frame(&[0xFF, 0x03, 0xC0]).is_err());
        assert!(decode_frame(&[0x00, 0x20]).is_err()); // even LSB invalid
        assert!(decode_ctrl(&[1, 2, 0]).is_err());
        assert!(decode_ctrl(&[1, 2, 0, 2]).is_err()); // len < 4
        assert!(decode_ctrl(&[1, 2, 0, 20, 0, 0]).is_err()); // truncated
        assert!(parse_options(&[1, 1]).is_err()); // opt_len < 2
        assert!(parse_options(&[1, 10, 0]).is_err()); // opt truncated
    }

    fn run_ppp_loopback(
        client_policy: LcpAuthPolicy,
        server_policy: LcpAuthPolicy,
        client_pass: &str,
        enable_ipv6: bool,
    ) -> (
        PppEngine,
        PppEngine,
        Option<PppAuthResult>,
        Option<PppAuthResult>,
        Option<String>,
        Option<String>,
    ) {
        let mut users = HashMap::new();
        users.insert("alice".to_string(), "s3cr3t!".to_string());

        let mut client = PppEngine::new(PppConfig {
            role: PppRole::Client,
            mru: 1400,
            auth_policy: client_policy,
            credentials: PppCredentials::Client {
                username: "alice".to_string(),
                password: client_pass.to_string(),
            },
            enable_ipv6,
            ipcp_server: None,
            ipv6cp_server: None,
            ccp_policy: CcpPolicy::ProtocolReject,
        });
        let mut server = PppEngine::new(PppConfig {
            role: PppRole::Server,
            mru: 1400,
            auth_policy: server_policy,
            credentials: PppCredentials::Server {
                users,
                server_name: "sstp-srv".to_string(),
            },
            enable_ipv6,
            ipcp_server: Some(IpcpServerConfig {
                server_ip: Ipv4Addr::new(10, 20, 0, 1),
                client_ip: Ipv4Addr::new(10, 20, 0, 2),
                primary_dns: Some(Ipv4Addr::new(1, 1, 1, 1)),
                secondary_dns: Some(Ipv4Addr::new(8, 8, 8, 8)),
            }),
            ipv6cp_server: if enable_ipv6 {
                Some(([0, 0, 0, 0, 0, 0, 0, 1], [0, 0, 0, 0, 0, 0, 0, 2]))
            } else {
                None
            },
            ccp_policy: CcpPolicy::ProtocolReject,
        });

        let mut c2s = VecDeque::new();
        let mut s2c = VecDeque::new();
        let mut c_auth = None;
        let mut s_auth = None;
        let mut c_term = None;
        let mut s_term = None;

        for ev in client.start() {
            if let PppEvent::SendFrame(f) = ev {
                c2s.push_back(f);
            }
        }
        for ev in server.start() {
            if let PppEvent::SendFrame(f) = ev {
                s2c.push_back(f);
            }
        }

        for _ in 0..100 {
            if c2s.is_empty() && s2c.is_empty() {
                break;
            }
            while let Some(f) = c2s.pop_front() {
                for ev in server.handle_frame(&f).unwrap() {
                    match ev {
                        PppEvent::SendFrame(out) => s2c.push_back(out),
                        PppEvent::Authenticated(r) => s_auth = Some(r),
                        PppEvent::Terminated(r) => s_term = Some(r),
                        _ => {}
                    }
                }
            }
            while let Some(f) = s2c.pop_front() {
                for ev in client.handle_frame(&f).unwrap() {
                    match ev {
                        PppEvent::SendFrame(out) => c2s.push_back(out),
                        PppEvent::Authenticated(r) => c_auth = Some(r),
                        PppEvent::Terminated(r) => c_term = Some(r),
                        _ => {}
                    }
                }
            }
        }
        (client, server, c_auth, s_auth, c_term, s_term)
    }

    #[test]
    fn ppp_full_loopback_mschapv2_ipcp_ipv6cp_and_mppe_key_agreement() {
        let (client, _server, c_auth, s_auth, c_term, s_term) =
            run_ppp_loopback(LcpAuthPolicy::MsChapV2, LcpAuthPolicy::MsChapV2, "s3cr3t!", true);
        assert!(c_term.is_none(), "client terminated: {c_term:?}");
        assert!(s_term.is_none(), "server terminated: {s_term:?}");
        let ca = c_auth.expect("client auth result");
        let sa = s_auth.expect("server auth result");
        assert_eq!(ca.method, PppAuthMethod::MsChapV2);
        assert_eq!(sa.method, PppAuthMethod::MsChapV2);
        // Both sides MUST derive byte-identical MPPE keys (required for SSTP HLAK).
        assert!(ca.mppe_keys.is_some());
        assert_eq!(ca.mppe_keys, sa.mppe_keys);

        let cip = client.ipcp_result().expect("client IPCP up");
        assert_eq!(cip.local_ip, Ipv4Addr::new(10, 20, 0, 2));
        assert_eq!(cip.peer_ip, Ipv4Addr::new(10, 20, 0, 1));
        assert_eq!(cip.primary_dns, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(cip.secondary_dns, Some(Ipv4Addr::new(8, 8, 8, 8)));

        let cv6 = client.ipv6cp_result().expect("client IPv6CP up");
        assert_eq!(cv6.local_iid, [0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(cv6.peer_iid, [0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn ppp_full_loopback_pap_chap_and_downgrade_rejection() {
        // PAP under Auto policy
        let (c_pap, _, ca, sa, ct, st) =
            run_ppp_loopback(LcpAuthPolicy::Auto, LcpAuthPolicy::Pap, "s3cr3t!", false);
        assert!(ct.is_none() && st.is_none());
        assert_eq!(ca.unwrap().method, PppAuthMethod::Pap);
        assert_eq!(sa.unwrap().mppe_keys, None);
        assert_eq!(
            c_pap.ipcp_result().unwrap().local_ip,
            Ipv4Addr::new(10, 20, 0, 2)
        );

        // CHAP-MD5 under Auto policy
        let (c_chap, _, ca, sa, ct, st) =
            run_ppp_loopback(LcpAuthPolicy::Auto, LcpAuthPolicy::ChapMd5, "s3cr3t!", false);
        assert!(ct.is_none() && st.is_none());
        assert_eq!(ca.unwrap().method, PppAuthMethod::ChapMd5);
        assert_eq!(sa.unwrap().mppe_keys, None);
        assert_eq!(
            c_chap.ipcp_result().unwrap().local_ip,
            Ipv4Addr::new(10, 20, 0, 2)
        );

        // Client enforces MS-CHAPv2 while server offers PAP -> MUST refuse downgrade!
        let (_, _, ca, sa, ct, st) =
            run_ppp_loopback(LcpAuthPolicy::MsChapV2, LcpAuthPolicy::Pap, "s3cr3t!", false);
        assert!(ca.is_none() && sa.is_none());
        assert!(ct.is_some() || st.is_some());

        // Wrong password -> MUST fail auth!
        let (_, _, ca, sa, ct, st) = run_ppp_loopback(
            LcpAuthPolicy::MsChapV2,
            LcpAuthPolicy::MsChapV2,
            "wrongpass",
            false,
        );
        assert!(ca.is_none() && sa.is_none());
        assert!(ct.is_some() && st.is_some());
    }

    #[test]
    fn ppp_ccp_rejected_via_lcp_protocol_reject_in_sstp_mode() {
        let (mut client, _, _, _, _, _) = run_ppp_loopback(
            LcpAuthPolicy::MsChapV2,
            LcpAuthPolicy::MsChapV2,
            "s3cr3t!",
            false,
        );
        // Simulate peer sending CCP Configure-Request proposing MPPE (option 18).
        let ccp_req = encode_ctrl(CODE_CONF_REQ, 1, &[ccp::CCP_OPT_MPPE, 6, 0, 0, 0, 0x40]);
        let frame = encode_frame(PROTO_CCP, &ccp_req, false, false);
        let events = client.handle_frame(&frame).unwrap();
        assert_eq!(events.len(), 1);
        let PppEvent::SendFrame(reply) = &events[0] else {
            panic!("expected SendFrame");
        };
        let dec = decode_frame(reply).unwrap();
        assert_eq!(dec.protocol, PROTO_LCP);
        let ctrl = decode_ctrl(&dec.payload).unwrap();
        assert_eq!(ctrl.code, CODE_PROTO_REJ);
        assert_eq!(u16::from_be_bytes([ctrl.data[0], ctrl.data[1]]), PROTO_CCP);
    }

    #[test]
    fn ppp_lcp_rfc1570_identification_ignored_and_unknown_code_returns_code_reject() {
        let mut client = PppEngine::new(PppConfig {
            role: PppRole::Client,
            mru: 1400,
            auth_policy: LcpAuthPolicy::Auto,
            credentials: PppCredentials::Client {
                username: "u".to_string(),
                password: "p".to_string(),
            },
            enable_ipv6: false,
            ipcp_server: None,
            ipv6cp_server: None,
            ccp_policy: CcpPolicy::ProtocolReject,
        });
        let _ = client.start();

        // 1. RFC 1570 Code 12 (Identification, e.g. Windows RRAS "MSRASV5.20") -> no Err, no termination
        let mut id_data = vec![0x11, 0x22, 0x33, 0x44];
        id_data.extend_from_slice(b"MSRASV5.20");
        let id_pkt = encode_ctrl(CODE_IDENTIFICATION, 7, &id_data);
        let id_frame = encode_frame(PROTO_LCP, &id_pkt, false, false);
        let evs = client.handle_frame(&id_frame).unwrap();
        assert!(evs.is_empty(), "RFC 1570 Identification should be silently ignored");
        assert_eq!(client.phase(), PppPhase::Establish);

        // 2. RFC 1570 Code 13 (Time-Remaining) -> no Err, no termination
        let tr_pkt = encode_ctrl(CODE_TIME_REMAINING, 8, &[0, 0, 0, 0, 0, 0, 0, 60]);
        let tr_frame = encode_frame(PROTO_LCP, &tr_pkt, false, false);
        let evs = client.handle_frame(&tr_frame).unwrap();
        assert!(evs.is_empty());
        assert_eq!(client.phase(), PppPhase::Establish);

        // 3. Unknown LCP code 99 -> MUST reply RFC 1661 §5.6 Code-Reject(7) without Err
        let unk_pkt = encode_ctrl(99, 42, &[0xDE, 0xAD, 0xBE, 0xEF]);
        let unk_frame = encode_frame(PROTO_LCP, &unk_pkt, false, false);
        let evs = client.handle_frame(&unk_frame).unwrap();
        assert_eq!(evs.len(), 1);
        let PppEvent::SendFrame(reply) = &evs[0] else {
            panic!("expected SendFrame with Code-Reject");
        };
        let dec = decode_frame(reply).unwrap();
        assert_eq!(dec.protocol, PROTO_LCP);
        let ctrl = decode_ctrl(&dec.payload).unwrap();
        assert_eq!(ctrl.code, CODE_CODE_REJ);
        assert_eq!(ctrl.data, unk_pkt);
        assert_eq!(client.phase(), PppPhase::Establish);
    }

    #[test]
    fn ppp_stale_id_conf_nak_rej_ack_does_not_mutate_options_and_chap_checks_pending_id() {
        // 1. LCP: stale Conf-Nak / Conf-Rej / Conf-Ack must NOT mutate local_mru / propose_* / rx_*
        let mut lcp = lcp::LcpState::new(PppRole::Client, 1400, LcpAuthPolicy::Auto);
        let _ = lcp.open();
        let req_id = lcp.fsm.last_req_id.unwrap();
        let wrong_id = req_id.wrapping_add(10);

        let nak_mru = encode_ctrl(
            CODE_CONF_NAK,
            wrong_id,
            &encode_options(&[PppOption::new(lcp::OPT_MRU, 900u16.to_be_bytes().to_vec())]),
        );
        let out = lcp.handle_payload(&nak_mru).unwrap();
        assert!(out.outgoing_frames.is_empty());
        assert_eq!(lcp.local_mru, 1400, "stale LCP Conf-Nak must not mutate local_mru");

        let rej_pfc = encode_ctrl(
            CODE_CONF_REJ,
            wrong_id,
            &encode_options(&[PppOption::new(lcp::OPT_PFC, Vec::new())]),
        );
        let out = lcp.handle_payload(&rej_pfc).unwrap();
        assert!(out.outgoing_frames.is_empty());
        assert!(lcp.propose_pfc, "stale LCP Conf-Rej must not mutate propose_pfc");

        let ack_wrong = encode_ctrl(CODE_CONF_ACK, wrong_id, &[]);
        let _ = lcp.handle_payload(&ack_wrong).unwrap();
        assert!(!lcp.rx_pfc && !lcp.rx_acfc, "stale LCP Conf-Ack must not enable rx_pfc/rx_acfc");

        // 2. IPCP: stale Conf-Nak / Conf-Rej must NOT mutate local_ip / DNS flags
        let mut ipcp = ipcp::IpcpState::new_client(false, false);
        let _ = ipcp.open();
        let wrong_ipcp_id = ipcp.fsm.last_req_id.unwrap().wrapping_add(5);
        let nak_ip = encode_ctrl(
            CODE_CONF_NAK,
            wrong_ipcp_id,
            &encode_options(&[PppOption::new(
                ipcp::OPT_IP_ADDR,
                Ipv4Addr::new(10, 99, 0, 2).octets().to_vec(),
            )]),
        );
        let _ = ipcp.handle_payload(&nak_ip).unwrap();
        assert_eq!(ipcp.local_ip, Ipv4Addr::UNSPECIFIED);

        // 3. IPv6CP: stale Conf-Nak must NOT mutate local_iid
        let mut v6cp = ipv6cp::Ipv6cpState::new_client(false, false);
        let orig_iid = v6cp.local_iid;
        let _ = v6cp.open();
        let wrong_v6_id = v6cp.fsm.last_req_id.unwrap().wrapping_add(5);
        let nak_v6 = encode_ctrl(
            CODE_CONF_NAK,
            wrong_v6_id,
            &encode_options(&[PppOption::new(
                ipv6cp::OPT_IFACE_ID,
                vec![0, 0, 0, 0, 0, 0, 0xAA, 0xBB],
            )]),
        );
        let _ = v6cp.handle_payload(&nak_v6).unwrap();
        assert_eq!(v6cp.local_iid, orig_iid);

        // 4. CHAP-MD5 client: unsolicited CHAP_SUCCESS without prior Challenge (or mismatched id) MUST fail
        let mut auth = auth::PppAuthState::new(
            PppRole::Client,
            PppAuthMethod::ChapMd5,
            PppCredentials::Client {
                username: "alice".to_string(),
                password: "pw".to_string(),
            },
            false,
            false,
        );
        let unsolicited_ok = encode_ctrl(CHAP_SUCCESS, 1, b"OK");
        assert!(
            auth.handle_frame(PROTO_CHAP, &unsolicited_ok).is_err(),
            "CHAP-MD5 client must reject unsolicited CHAP_SUCCESS without challenge"
        );
        // After a real challenge with id=7, mismatched Success id=8 MUST fail, id=7 MUST succeed
        let mut ch = vec![16u8];
        ch.extend_from_slice(&[0x55u8; 16]);
        let ch_pkt = encode_ctrl(CHAP_CHALLENGE, 7, &ch);
        let _ = auth.handle_frame(PROTO_CHAP, &ch_pkt).unwrap();
        assert!(
            auth.handle_frame(PROTO_CHAP, &encode_ctrl(CHAP_SUCCESS, 8, b"OK"))
                .is_err()
        );
        let ok_out = auth
            .handle_frame(PROTO_CHAP, &encode_ctrl(CHAP_SUCCESS, 7, b"OK"))
            .unwrap();
        assert!(ok_out.succeeded.is_some());
    }
}

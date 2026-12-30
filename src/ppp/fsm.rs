//! Generic RFC 1661 PPP option negotiation Finite State Machine (FSM).
//!
//! Shared across LCP, IPCP, and IPv6CP to manage Configure-Request/Ack/Nak/Rej,
//! Terminate-Request/Ack, and Restart Timer / Max-Configure / Max-Failure /
//! Max-Terminate bounds.

use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsmState {
    Initial,
    Starting,
    Closed,
    Stopped,
    Closing,
    Stopping,
    ReqSent,
    AckRcvd,
    AckSent,
    Opened,
}

#[derive(Clone, Debug)]
pub struct FsmConfig {
    pub restart_timer: Duration,
    pub max_configure: u8,
    pub max_failure: u8,
    pub max_terminate: u8,
}

impl Default for FsmConfig {
    fn default() -> Self {
        Self {
            restart_timer: Duration::from_secs(3),
            max_configure: 10,
            max_failure: 5,
            max_terminate: 2,
        }
    }
}

/// Outcome of driving an incoming control event into [`Fsm`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsmTransition {
    None,
    /// FSM just entered `Opened` (This-Layer-Up).
    LayerUp,
    /// FSM left `Opened` (This-Layer-Down) and needs renegotiation.
    LayerDown,
    /// FSM terminated or exceeded retry limits (This-Layer-Finished).
    LayerFinished,
}

#[derive(Clone, Debug)]
pub struct Fsm {
    pub state: FsmState,
    pub cfg: FsmConfig,
    next_id: u8,
    /// Identifier of our most recently sent Configure-Request.
    pub last_req_id: Option<u8>,
    /// Identifier of our most recently sent Terminate-Request.
    pub last_term_id: Option<u8>,
    restart_count: u8,
    failure_count: u8,
    last_tx: Option<Instant>,
}

impl Fsm {
    pub fn new(cfg: FsmConfig) -> Self {
        Self {
            state: FsmState::Initial,
            cfg,
            next_id: 1,
            last_req_id: None,
            last_term_id: None,
            restart_count: 0,
            failure_count: 0,
            last_tx: None,
        }
    }

    pub fn is_opened(&self) -> bool {
        self.state == FsmState::Opened
    }

    pub fn next_id(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        id
    }

    /// Bring FSM up and return the initial Configure-Request identifier to send.
    pub fn open(&mut self) -> u8 {
        let id = self.next_id();
        self.last_req_id = Some(id);
        self.restart_count = self.cfg.max_configure;
        self.failure_count = 0;
        self.last_tx = Some(Instant::now());
        self.state = FsmState::ReqSent;
        id
    }

    /// Record a fresh Configure-Request transmission (e.g. after receiving Nak/Rej).
    pub fn send_new_conf_req(&mut self) -> u8 {
        let id = self.next_id();
        self.last_req_id = Some(id);
        self.last_tx = Some(Instant::now());
        id
    }

    /// Initiate graceful termination; returns Terminate-Request id to transmit.
    pub fn close(&mut self) -> u8 {
        let id = self.next_id();
        self.last_term_id = Some(id);
        self.restart_count = self.cfg.max_terminate;
        self.last_tx = Some(Instant::now());
        self.state = FsmState::Closing;
        id
    }

    /// Process peer's `Configure-Request` after option evaluation.
    ///
    /// `accepted == true` means we replied `Configure-Ack`; `false` means we replied
    /// `Configure-Nak` or `Configure-Reject`.
    pub fn on_rx_conf_req(&mut self, accepted: bool) -> (FsmTransition, bool) {
        let mut need_send_conf_req = false;
        let trans = match self.state {
            FsmState::Initial | FsmState::Starting | FsmState::Closed | FsmState::Stopped => {
                // Start negotiating automatically if peer starts first.
                need_send_conf_req = true;
                self.restart_count = self.cfg.max_configure;
                self.state = if accepted {
                    FsmState::AckSent
                } else {
                    FsmState::ReqSent
                };
                FsmTransition::None
            }
            FsmState::ReqSent => {
                if accepted {
                    self.state = FsmState::AckSent;
                }
                FsmTransition::None
            }
            FsmState::AckRcvd => {
                if accepted {
                    self.state = FsmState::Opened;
                    FsmTransition::LayerUp
                } else {
                    FsmTransition::None
                }
            }
            FsmState::AckSent => {
                if !accepted {
                    self.state = FsmState::ReqSent;
                }
                FsmTransition::None
            }
            FsmState::Opened => {
                // Peer renegotiated while Opened.
                need_send_conf_req = true;
                self.restart_count = self.cfg.max_configure;
                self.state = if accepted {
                    FsmState::AckSent
                } else {
                    FsmState::ReqSent
                };
                FsmTransition::LayerDown
            }
            FsmState::Closing | FsmState::Stopping => FsmTransition::None,
        };
        (trans, need_send_conf_req)
    }

    /// Track outgoing `Configure-Nak` count (RFC 1661 Max-Failure). Returns `true`
    /// when `max_failure` has been exceeded and the layer should switch to Reject/abort.
    pub fn record_tx_nak(&mut self) -> bool {
        self.failure_count = self.failure_count.saturating_add(1);
        self.failure_count >= self.cfg.max_failure
    }

    /// Process peer's `Configure-Ack` with `id`.
    pub fn on_rx_conf_ack(&mut self, id: u8) -> FsmTransition {
        if self.last_req_id != Some(id) {
            return FsmTransition::None;
        }
        self.restart_count = self.cfg.max_configure;
        match self.state {
            FsmState::ReqSent => {
                self.state = FsmState::AckRcvd;
                FsmTransition::None
            }
            FsmState::AckSent => {
                self.state = FsmState::Opened;
                FsmTransition::LayerUp
            }
            FsmState::Opened => {
                self.state = FsmState::ReqSent;
                FsmTransition::LayerDown
            }
            _ => FsmTransition::None,
        }
    }

    /// Process peer's `Configure-Nak` or `Configure-Reject` with `id`.
    /// Returns `(should_resend_conf_req, transition)`.
    pub fn on_rx_conf_nak_rej(&mut self, id: u8) -> (bool, FsmTransition) {
        if self.last_req_id != Some(id) {
            return (false, FsmTransition::None);
        }
        match self.state {
            FsmState::ReqSent | FsmState::AckSent => {
                self.failure_count = self.failure_count.saturating_add(1);
                if self.failure_count > self.cfg.max_configure {
                    self.state = FsmState::Stopped;
                    return (false, FsmTransition::LayerFinished);
                }
                self.restart_count = self.cfg.max_configure;
                (true, FsmTransition::None)
            }
            FsmState::AckRcvd => {
                self.state = FsmState::ReqSent;
                (true, FsmTransition::None)
            }
            FsmState::Opened => {
                self.state = FsmState::ReqSent;
                (true, FsmTransition::LayerDown)
            }
            _ => (false, FsmTransition::None),
        }
    }

    /// Process peer's `Terminate-Request`.
    pub fn on_rx_term_req(&mut self) -> FsmTransition {
        let was_open = self.state == FsmState::Opened;
        self.state = FsmState::Stopped;
        if was_open {
            FsmTransition::LayerDown
        } else {
            FsmTransition::LayerFinished
        }
    }

    /// Process peer's `Terminate-Ack`.
    pub fn on_rx_term_ack(&mut self, _id: u8) -> FsmTransition {
        match self.state {
            FsmState::Closing => {
                self.state = FsmState::Closed;
                FsmTransition::LayerFinished
            }
            FsmState::Stopping => {
                self.state = FsmState::Stopped;
                FsmTransition::LayerFinished
            }
            FsmState::AckRcvd => {
                self.state = FsmState::ReqSent;
                FsmTransition::None
            }
            FsmState::Opened => {
                self.state = FsmState::ReqSent;
                FsmTransition::LayerDown
            }
            _ => FsmTransition::None,
        }
    }

    /// Poll restart timer. Returns:
    /// - `Ok(Some(true))`: retransmit Configure-Request (same/new id)
    /// - `Ok(Some(false))`: retransmit Terminate-Request
    /// - `Ok(None)`: no timer action needed
    /// - `Err(())`: retry budget exhausted -> LayerFinished
    pub fn poll_timeout(&mut self, now: Instant) -> Result<Option<bool>, ()> {
        let Some(last) = self.last_tx else {
            return Ok(None);
        };
        if now.duration_since(last) < self.cfg.restart_timer {
            return Ok(None);
        }
        match self.state {
            FsmState::ReqSent | FsmState::AckRcvd | FsmState::AckSent => {
                if self.restart_count == 0 {
                    self.state = FsmState::Stopped;
                    return Err(());
                }
                self.restart_count -= 1;
                if self.state == FsmState::AckRcvd {
                    self.state = FsmState::ReqSent;
                }
                self.last_tx = Some(now);
                Ok(Some(true))
            }
            FsmState::Closing | FsmState::Stopping => {
                if self.restart_count == 0 {
                    self.state = if self.state == FsmState::Closing {
                        FsmState::Closed
                    } else {
                        FsmState::Stopped
                    };
                    return Err(());
                }
                self.restart_count -= 1;
                self.last_tx = Some(now);
                Ok(Some(false))
            }
            _ => Ok(None),
        }
    }
}

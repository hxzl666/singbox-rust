//! Pacing of packet transmissions.

use crate::{Duration, Instant};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived on a fraction of the congestion window
/// which can be sent in regular intervals
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://tools.ietf.org/html/draft-ietf-quic-recovery-34#section-7.7>
pub struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    last_pacing_rate: Option<u64>,
    tokens: u64,
    prev: Instant,
    /// EDT credit origin for explicit `pacing_rate` mode: virtual timestamp when the
    /// leaky bucket was last empty. Available credit at `now` is `(now - next_send) * rate`,
    /// clamped only when idle longer than `max_burst_time` (never reset on late wakeups).
    /// Always `None` when using stock window/RTT pacing so BBR/Cubic behavior is untouched.
    next_send: Option<Instant>,
    /// Exact sub-nanosecond numerator remainder (`0 <= pacing_rem_num < rate`) representing
    /// the fractional nanosecond part of the exact virtual credit origin:
    ///   `exact_origin_ns = origin_ns + pacing_rem_num / rate`.
    /// Because `on_transmit` floors `origin` to integer ns, `origin` trails `exact_origin`
    /// by `pacing_rem_num / rate` ns; therefore `delay(B)` requires
    ///   `now >= exact_origin + B * 1e9 / rate = origin + (B * 1e9 + pacing_rem_num) / rate`,
    /// i.e., `ready_at = origin + ceil((B * 1e9 + pacing_rem_num) / rate)`.
    pacing_rem_num: u128,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            last_pacing_rate: None,
            tokens: capacity,
            prev: now,
            next_send: None,
            pacing_rem_num: 0,
        }
    }

    /// Current burst capacity in bytes.
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Current available pacing tokens in bytes.
    pub fn tokens(&self) -> u64 {
        self.tokens
    }

    /// Record that a packet has been transmitted.
    pub fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into());
        if let (Some(rate), Some(origin)) = (self.last_pacing_rate, self.next_send.as_mut()) {
            let rate_u128 = u128::from(rate);
            let num = u128::from(packet_length) * 1_000_000_000 + self.pacing_rem_num;
            let advance_ns = num / rate_u128;
            self.pacing_rem_num = num % rate_u128;
            *origin += nanos_to_duration(advance_ns);
        }
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    ///
    /// The 5/4 ratio used here comes from the suggestion that N = 1.25 in the draft IETF RFC for
    /// QUIC.
    pub fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        pacing_rate: Option<u64>,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        let pacing_rate = pacing_rate.filter(|&r| r > 0);

        if let Some(rate) = pacing_rate {
            if self.last_pacing_rate != Some(rate) || mtu != self.last_mtu {
                let new_cap = optimal_capacity_for_rate(rate, mtu);
                match (self.last_pacing_rate, self.next_send) {
                    (Some(old_rate), Some(mut old_origin)) => {
                        let old_max_burst = bytes_to_duration_floor(self.capacity, old_rate);
                        if let Some(old_floor) = now.checked_sub(old_max_burst) {
                            if old_origin < old_floor {
                                old_origin = old_floor;
                            }
                        }
                        if let Some(avail) = now.checked_duration_since(old_origin) {
                            let cur_tokens =
                                duration_to_bytes_capped(avail, old_rate, self.capacity);
                            let preserved = cur_tokens.min(new_cap);
                            let credit_time = bytes_to_duration_floor(preserved, rate);
                            self.next_send = Some(now.checked_sub(credit_time).unwrap_or(now));
                            self.tokens = preserved;
                        } else {
                            let deficit = old_origin.duration_since(now);
                            let deficit_bytes =
                                duration_to_bytes_capped(deficit, old_rate, new_cap);
                            let deficit_time = bytes_to_duration_floor(deficit_bytes, rate);
                            self.next_send = Some(now + deficit_time);
                            self.tokens = 0;
                        }
                    }
                    _ => {
                        let init_tokens = self.tokens.min(new_cap);
                        let credit_time = bytes_to_duration_floor(init_tokens, rate);
                        self.next_send = Some(now.checked_sub(credit_time).unwrap_or(now));
                        self.tokens = init_tokens;
                    }
                }
                self.capacity = new_cap;
                self.last_pacing_rate = Some(rate);
                self.last_mtu = mtu;
                self.pacing_rem_num = 0;
                self.prev = now;
            }

            let max_burst_time = bytes_to_duration_floor(self.capacity, rate);
            let origin = self
                .next_send
                .get_or_insert_with(|| now.checked_sub(max_burst_time).unwrap_or(now));
            // Only clamp credit when idle longer than `max_burst_time`; normal late timer
            // wakeups (e.g. Tokio's 1ms timer wheel + jitter) preserve all accumulated credit.
            if let Some(floor) = now.checked_sub(max_burst_time) {
                if *origin < floor {
                    *origin = floor;
                    self.pacing_rem_num = 0;
                }
            }

            self.tokens = match now.checked_duration_since(*origin) {
                Some(avail) => duration_to_bytes_capped(avail, rate, self.capacity),
                None => 0,
            };

            if bytes_to_send == 0 {
                return None;
            }

            // Cap single-request demand at `capacity` to prevent livelock on synthetic inputs;
            // in production `bytes_to_send = segment_size + untracked_bytes <= 2*mtu <= capacity`.
            let effective_needed = bytes_to_send.min(self.capacity);
            let needed_dur = bytes_to_duration_ceil(effective_needed, self.pacing_rem_num, rate);
            let ready_at = *origin + needed_dur;
            if ready_at <= now {
                return None;
            }
            return Some(ready_at);
        }

        if let Some(old_rate) = self.last_pacing_rate.take() {
            if let Some(mut old_origin) = self.next_send.take() {
                let old_max_burst = bytes_to_duration_floor(self.capacity, old_rate);
                if let Some(old_floor) = now.checked_sub(old_max_burst) {
                    if old_origin < old_floor {
                        old_origin = old_floor;
                    }
                }
                self.tokens = match now.checked_duration_since(old_origin) {
                    Some(avail) => duration_to_bytes_capped(avail, old_rate, self.capacity),
                    None => 0,
                };
            }
            self.pacing_rem_num = 0;
            self.prev = now;
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        } else if window != self.last_window || mtu != self.last_mtu {
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);

            // Clamp the tokens
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        // we disable pacing for extremely large windows
        if window > u64::from(u32::MAX) {
            return None;
        }

        let window = window as u32;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = window as f64 * 1.25 * elapsed_rtts;
        self.tokens = self
            .tokens
            .saturating_add(new_tokens as _)
            .min(self.capacity);

        self.prev = now;

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        let unscaled_delay = smoothed_rtt
            .checked_mul((bytes_to_send.max(self.capacity) - self.tokens) as _)
            .unwrap_or(Duration::MAX)
            / window;

        // divisions come before multiplications to prevent overflow
        // this is the time at which the pacing window becomes empty
        Some(self.prev + (unscaled_delay / 5) * 4)
    }
}

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. If we miss the interval by more
/// than 25%, we will lose that part of the congestion window since no additional
/// tokens for the extra-elapsed time can be stored.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);

    let capacity = ((window as u128 * BURST_INTERVAL_NANOS) / rtt) as u64;

    // Small bursts are less efficient (no GSO), could increase latency and don't effectively
    // use the channel's buffer capacity. Large bursts might block the connection on sending.
    capacity.clamp(MIN_BURST_SIZE * mtu as u64, MAX_BURST_SIZE * mtu as u64)
}

fn optimal_capacity_for_rate(pacing_rate: u64, mtu: u16) -> u64 {
    let capacity =
        ((pacing_rate as u128 * EXPLICIT_BURST_INTERVAL_NANOS) / 1_000_000_000) as u64;
    let mtu = u64::from(mtu.max(1));
    // Lower bound 2*mtu guarantees `bytes_to_send` (segment_size + untracked_bytes <= 2*mtu)
    // never exceeds capacity while avoiding 10*mtu bursts at low rates.
    capacity.clamp(MIN_PACING_RATE_BURST_SIZE * mtu, MAX_BURST_SIZE * mtu)
}

fn nanos_to_duration(ns: u128) -> Duration {
    let secs = (ns / 1_000_000_000).min(u128::from(u64::MAX)) as u64;
    let subsec = (ns % 1_000_000_000) as u32;
    Duration::new(secs, subsec)
}

fn bytes_to_duration_floor(bytes: u64, rate: u64) -> Duration {
    let ns = (u128::from(bytes) * 1_000_000_000) / u128::from(rate);
    nanos_to_duration(ns)
}

/// Computes `ceil((bytes * 1e9 + rem_num) / rate)` where `rem_num` is the fractional
/// nanosecond numerator (`< rate`) already owed on `exact_origin = origin + rem_num / rate`.
fn bytes_to_duration_ceil(bytes: u64, rem_num: u128, rate: u64) -> Duration {
    let rate_u128 = u128::from(rate);
    let num = u128::from(bytes) * 1_000_000_000 + rem_num;
    let ns = num.div_ceil(rate_u128);
    nanos_to_duration(ns)
}

fn duration_to_bytes_capped(dur: Duration, rate: u64, cap: u64) -> u64 {
    let bytes = dur.as_nanos().saturating_mul(u128::from(rate)) / 1_000_000_000;
    bytes.min(u128::from(cap)) as u64
}

/// The burst interval for stock window/RTT pacing
///
/// The capacity will we refilled in 4/5 of that time.
/// 2ms is chosen here since framework timers might have 1ms precision.
/// If kernel-level pacing is supported later a higher time here might be
/// more applicable.
const BURST_INTERVAL_NANOS: u128 = 2_000_000; // 2ms

/// Burst credit ceiling for explicit `pacing_rate` EDT leaky bucket.
/// 3ms accommodates Tokio's 1ms timer wheel + scheduling jitter without
/// clipping credit while staying strictly below the 10ms burst gate limit
/// (`3ms + 10ms < 2ms + 12.5ms + 2*mtu/rate`).
const EXPLICIT_BURST_INTERVAL_NANOS: u128 = 3_000_000; // 3ms

/// Allows some usage of GSO, and doesn't slow down the handshake.
const MIN_BURST_SIZE: u64 = 10;

/// Minimum burst size (in MTUs) when an explicit `pacing_rate` is active.
const MIN_PACING_RATE_BURST_SIZE: u64 = 2;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 0, 1500, 1, None, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1600, 1500, 1, None, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1500, 1500, 3000, None, old_instant)
                .is_none()
        );
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, now);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(rtt, mtu as u64, mtu, window * 2, None, now);
        assert_eq!(
            pacer.capacity,
            (2 * window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, mtu as u64, mtu, window / 2, None, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 / 2 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens / 2);

        pacer.delay(rtt, mtu as u64, mtu * 2, window, None, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );

        pacer.delay(rtt, mtu as u64, 20_000, window, None, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
        let packet_capacity = pacer.capacity / mtu as u64;

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, None, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        let pace_duration = Duration::from_nanos((BURST_INTERVAL_NANOS * 4 / 5) as u64);

        assert_eq!(
            pacer
                .delay(rtt, mtu as u64, mtu, window, None, old_instant)
                .expect("Send must be delayed")
                .duration_since(old_instant),
            pace_duration
        );

        // Refill half of the tokens
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                None,
                old_instant + pace_duration / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity / 2);

        for _ in 0..packet_capacity / 2 {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, None, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Refill all capacity by waiting more than the expected duration
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                None,
                old_instant + pace_duration * 3 / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn explicit_pacing_rate_ignores_window_and_zero_rtt() {
        let mtu = 1200u16;
        let rate = 1_200_000u64; // 1.2 MB/s (9.6 Mbps), capacity = max(3600, 2*1200) = 3600 (3 pkts)
        let huge_window = u64::from(u32::MAX) + 1000;
        let now = Instant::now();

        let mut pacer = Pacer::new(Duration::from_millis(50), 100_000, mtu, now);
        // Drain full explicit capacity (3 packets) even with zero RTT and huge window
        for i in 0..3 {
            assert_eq!(
                pacer.delay(Duration::ZERO, mtu.into(), mtu, huge_window, Some(rate), now),
                None,
                "packet {i} within initial burst capacity must send immediately"
            );
            assert_eq!(pacer.capacity, 3 * u64::from(mtu));
            pacer.on_transmit(mtu);
        }

        // Bucket empty: EDT wakes as soon as the next packet (1200 B at 1.2 MB/s = 1ms) is due,
        // NOT after sleeping for the entire burst capacity (3ms).
        let delay = pacer
            .delay(Duration::ZERO, mtu.into(), mtu, huge_window, Some(rate), now)
            .expect("explicit pacing_rate must pace even at zero RTT / huge window");
        assert_eq!(delay.duration_since(now), Duration::from_millis(1));

        // After 1ms, 1200 B credit accumulated -> one packet allowed immediately
        assert_eq!(
            pacer.delay(
                Duration::ZERO,
                mtu.into(),
                mtu,
                huge_window,
                Some(rate),
                now + Duration::from_millis(1)
            ),
            None
        );
        assert_eq!(pacer.tokens, u64::from(mtu));
    }

    #[test]
    fn explicit_pacing_rate_edt_1ms_timer_wheel_with_jitter() {
        // Mirrors `hy2_brutal_netem.py::compute_max_10ms_burst_limit_bytes` exactly.
        fn max_10ms_burst_limit_bytes(mbps: f64, loss_pct: f64, mtu: u16) -> u64 {
            let ack_rate = (1.0 - loss_pct / 100.0).max(0.8);
            let rate_bps_eff = (mbps * 1e6 / 8.0) / ack_rate;
            let mtu_u64 = u64::from(mtu);
            let pacer_cap = ((rate_bps_eff * 0.002) as u64).clamp(2 * mtu_u64, 256 * mtu_u64);
            (pacer_cap as f64 + rate_bps_eff * 0.010 * 1.25 + (2 * mtu_u64) as f64) as u64
        }

        // Deterministic PRNG for jitter in [0, 250us] + Tokio 1ms timer wheel quantization.
        fn simulate_rate(mbps: f64, loss_pct: f64, mtu: u16, use_gso: bool) {
            let ack_rate = (1.0 - loss_pct / 100.0).max(0.8);
            let rate = ((mbps * 1e6 / 8.0) / ack_rate).round() as u64;
            let t0 = Instant::now();
            let mut now = t0;
            let mut pacer = Pacer::new(Duration::from_millis(50), 250_000, mtu, now);
            let sim_dur = Duration::from_secs(2);
            let warmup = Duration::from_millis(200);
            let mut rng: u64 = 0x9e37_79b9_7f4a_7c15
                ^ (rate.wrapping_mul(31))
                ^ (if use_gso { 0x55aa } else { 0xaa55 });

            // Record (timestamp, bytes) of transmitted packets after warmup for 10ms window check.
            let mut tx_events: Vec<(Duration, u64)> = Vec::new();
            let mut steady_bytes: u64 = 0;

            while now.duration_since(t0) < sim_dur {
                let mut untracked: u64 = 0;

                // Simulate quinn-proto's GSO batch loop (`connection/mod.rs:616-637`).
                let target_wake = loop {
                    let bytes_to_send = u64::from(mtu) + untracked;
                    match pacer.delay(Duration::ZERO, bytes_to_send, mtu, 500_000, Some(rate), now)
                    {
                        None => {
                            if untracked > 0 {
                                pacer.on_transmit(mtu);
                                let rel = now.duration_since(t0);
                                if rel >= warmup {
                                    steady_bytes += u64::from(mtu);
                                    tx_events.push((rel, u64::from(mtu)));
                                }
                            }
                            if use_gso {
                                untracked = u64::from(mtu);
                            } else {
                                pacer.on_transmit(mtu);
                                let rel = now.duration_since(t0);
                                if rel >= warmup {
                                    steady_bytes += u64::from(mtu);
                                    tx_events.push((rel, u64::from(mtu)));
                                }
                                untracked = 0;
                            }
                        }
                        Some(target_wake) => {
                            if untracked > 0 {
                                pacer.on_transmit(mtu);
                                let rel = now.duration_since(t0);
                                if rel >= warmup {
                                    steady_bytes += u64::from(mtu);
                                    tx_events.push((rel, u64::from(mtu)));
                                }
                            }
                            break target_wake;
                        }
                    }
                };
                // Tokio 1ms timer wheel rounds wakeups up to next 1ms tick relative to t0,
                // plus deterministic scheduling jitter in [0, 250us].
                let target_rel_us = target_wake.duration_since(t0).as_micros() as u64;
                let wheel_tick_us = target_rel_us.div_ceil(1000) * 1000;
                rng = rng
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let jitter_us = (rng >> 33) % 251; // 0..=250us
                let next_now = t0 + Duration::from_micros(wheel_tick_us + jitter_us);
                now = next_now.max(now + Duration::from_micros(1));
            }

            let steady_dur_s = (now.duration_since(t0) - warmup).as_secs_f64();
            let achieved_bps = steady_bytes as f64 / steady_dur_s;
            let ratio = achieved_bps / rate as f64;
            assert!(
                (0.98..=1.02).contains(&ratio),
                "EDT rate drift for {mbps}Mbps loss={loss_pct}% gso={use_gso}: achieved={achieved_bps:.0}B/s vs target={rate}B/s (ratio={ratio:.4})"
            );

            // Sliding 10ms burst check across every transmitted packet in steady state.
            let burst_limit = max_10ms_burst_limit_bytes(mbps, loss_pct, mtu);
            let mut max_10ms: u64 = 0;
            let mut left = 0usize;
            let mut win_bytes: u64 = 0;
            for right in 0..tx_events.len() {
                win_bytes += tx_events[right].1;
                while tx_events[right].0.saturating_sub(tx_events[left].0)
                    > Duration::from_millis(10)
                {
                    win_bytes -= tx_events[left].1;
                    left += 1;
                }
                if win_bytes > max_10ms {
                    max_10ms = win_bytes;
                }
            }
            assert!(
                max_10ms <= burst_limit,
                "10ms burst exceeded for {mbps}Mbps loss={loss_pct}% gso={use_gso}: max_10ms={max_10ms}B > limit={burst_limit}B"
            );
        }

        let mtu = 1452u16;
        for mbps in [1.0, 5.0, 10.0, 20.0, 50.0] {
            for loss_pct in [0.0, 5.0] {
                for use_gso in [false, true] {
                    simulate_rate(mbps, loss_pct, mtu, use_gso);
                }
            }
        }
    }

    #[test]
    fn explicit_pacing_rate_exact_subnanosecond_remainder() {
        // Verify `exact_origin = origin + pacing_rem_num / rate` matches exact rational
        // arithmetic `ceil(total_bytes * 1e9 / rate)` on every packet, including:
        // 1) `rate = 3 B/s` (1e9 / 3 = 333_333_333 + 1/3 ns/byte, non-zero remainder every step)
        // 2) `rate = 7_000_003 B/s` (prime rate with long-term drift check over 10_000 packets)
        // 3) `rate = 10_000_000_000 B/s` (10 B/ns: after 9x1B, rem_num = 9e9 > 1*1e9, proving
        //    addition is required and subtraction would underflow).
        for (rate, pkt_len, count) in [
            (3u64, 1u16, 12u64),
            (7_000_003u64, 1200u16, 10_000u64),
            (10_000_000_000u64, 1u16, 25u64),
        ] {
            let t0 = Instant::now();
            let mut now = t0;
            let mut pacer = Pacer::new(Duration::from_millis(50), 100_000, pkt_len, now);
            // Force zero initial tokens so bucket starts empty at `origin = t0`.
            pacer.tokens = 0;
            assert!(pacer
                .delay(Duration::ZERO, 0, pkt_len, 100_000, Some(rate), now)
                .is_none());
            assert_eq!(pacer.next_send, Some(t0));
            assert_eq!(pacer.pacing_rem_num, 0);

            for i in 1..=count {
                let exact_ready_ns =
                    (u128::from(i) * u128::from(pkt_len) * 1_000_000_000).div_ceil(u128::from(rate));
                let exact_ready = t0 + nanos_to_duration(exact_ready_ns);
                let got = pacer.delay(
                    Duration::ZERO,
                    u64::from(pkt_len),
                    pkt_len,
                    100_000,
                    Some(rate),
                    now,
                );
                if exact_ready > now {
                    assert_eq!(
                        got,
                        Some(exact_ready),
                        "rate={rate} pkt={i}: EDT wakeup diverged from exact rational ceil"
                    );
                    now = exact_ready;
                    assert_eq!(
                        pacer.delay(
                            Duration::ZERO,
                            u64::from(pkt_len),
                            pkt_len,
                            100_000,
                            Some(rate),
                            now,
                        ),
                        None
                    );
                } else {
                    assert_eq!(got, None);
                }
                pacer.on_transmit(pkt_len);
            }
        }
    }
}

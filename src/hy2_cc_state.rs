/// Per-connection hy2/hy1 congestion-control state shared between the
/// transport config (`BrutalConfig`) and the auth handler.
/// `rate_bps == 0` means BBR ("auto"); `> 0` means Brutal at that many
/// bits/s. Server connections start at 0 (BBR) and only switch after
/// successful auth negotiation, so an unauthenticated peer never gets
/// an unnegotiated fixed rate. Client connections start at the
/// configured `up_mbps` and are adjusted by the server's
/// `Hysteria-CC-RX` reply. See `docs/hysteria2-brutal.md`.
///
/// Lock-free atomic snapshot via Boehm seqlock (`seq` + `rate_bps`):
/// `seq` is even when stable (`generation = seq >> 1`) and odd while a
/// writer updates `rate_bps`, guaranteeing hot-path `window()` /
/// `pacing_rate()` / `metrics()` readers always observe a consistent
/// `(rate_bps, generation)` pair with zero mutexes and zero clock calls
/// (concurrent `set()` can never pair a new `rate_bps` with a stale
/// `ack_rate`). `Brutal` owns its `AckRateEstimator` and cached
/// `ack_rate` locally.
///
/// Included by `src/quic_proto.rs` (bound to `std::sync::atomic`) and by
/// `tests/loom_hy2_cc_seqlock.rs` (bound to `loom::sync::atomic`) so the
/// loom model tests verify the exact production code (unbounded for
/// single-writer/causality and negative-control cases; `preemption_bound = Some(2)`
/// for multi-op and two-writer cases).
pub(crate) struct Hy2CcState {
    /// Seqlock sequence counter: even = stable (`generation = seq >> 1`),
    /// odd = writer in progress.
    seq: cc_atomic::AtomicU64,
    rate_bps: cc_atomic::AtomicU64,
}
impl Hy2CcState {
    pub(crate) fn new(rate_bps: u64) -> Arc<Self> {
        Arc::new(Self {
            seq: cc_atomic::AtomicU64::new(0),
            rate_bps: cc_atomic::AtomicU64::new(rate_bps),
        })
    }
    /// Atomically reads a consistent `(rate_bps, generation)` snapshot.
    fn snapshot(&self) -> (u64, u64) {
        loop {
            let s1 = self.seq.load(cc_atomic::Ordering::Acquire);
            if s1 & 1 != 0 {
                cc_atomic::spin_loop();
                continue;
            }
            let rate = self.rate_bps.load(cc_atomic::Ordering::Relaxed);
            cc_atomic::fence(cc_atomic::Ordering::Acquire);
            let s2 = self.seq.load(cc_atomic::Ordering::Relaxed);
            if s1 == s2 {
                return (rate, s1 >> 1);
            }
        }
    }
    pub(crate) fn rate(&self) -> u64 {
        self.snapshot().0
    }
    pub(crate) fn set(&self, rate_bps: u64) {
        loop {
            let s = self.seq.load(cc_atomic::Ordering::Acquire);
            if s & 1 != 0 {
                cc_atomic::spin_loop();
                continue;
            }
            if self
                .seq
                .compare_exchange_weak(
                    s,
                    s + 1,
                    cc_atomic::Ordering::Acquire,
                    cc_atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                let prev = self.rate_bps.load(cc_atomic::Ordering::Relaxed);
                if prev == rate_bps {
                    // Unchanged rate: preserve generation and estimator window.
                    self.seq.store(s, cc_atomic::Ordering::Release);
                } else {
                    // Pairs with reader Acquire fence: any reader observing
                    // the new `rate_bps` is guaranteed to see `s2 != s1` and
                    // retry until the new generation (`s + 2`) is published.
                    cc_atomic::fence(cc_atomic::Ordering::Release);
                    self.rate_bps.store(rate_bps, cc_atomic::Ordering::Relaxed);
                    self.seq.store(s + 2, cc_atomic::Ordering::Release);
                }
                return;
            }
        }
    }
    pub(crate) fn reset_estimator(&self) {
        loop {
            let s = self.seq.load(cc_atomic::Ordering::Acquire);
            if s & 1 != 0 {
                cc_atomic::spin_loop();
                continue;
            }
            if self
                .seq
                .compare_exchange_weak(
                    s,
                    s + 2,
                    cc_atomic::Ordering::AcqRel,
                    cc_atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                return;
            }
        }
    }
}

impl std::fmt::Debug for Hy2CcState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2CcState")
            .field("rate_bps", &self.rate())
            .finish()
    }
}

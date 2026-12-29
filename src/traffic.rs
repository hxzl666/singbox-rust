//! Global and per-connection traffic accounting for metered TCP relays.
//!
//! ## Direction convention
//! Across all metered relay call sites in this kernel, side `a` is the
//! client / inbound side and side `b` is the upstream / outbound side:
//! - `a -> b` (`ab`) = **upload**
//! - `b -> a` (`ba`) = **download**
//!
//! ## What is counted (and explicit approximations)
//! - **Counted**: bytes transferred through metered TCP relays
//!   (`relay_bidirectional_with_permit`, `relay_split_with_permit`, and
//!   `relay_split_counted` used by QUIC/Hysteria2/TUIC TCP streams whose
//!   established permit rides inside `PermitStream`).
//! - **NOT counted**:
//!   - UDP datagram relay paths
//!   - Protocol-internal unmetered pumps (`relay_split_unmetered`), by design
//!     to avoid double-counting inside an already-metered connection
//!   - Handshake / leftover bytes written before a relay starts (e.g.
//!     `inbound_local` leftover `write_all`)
//!   - DNS hijack exchanges
//! - **Approximation**: ShadowTLS unauthenticated fallback/probe splice is
//!   metered, so its bytes are included in global traffic counters.
//! - **Metadata**: the relay layer has no inbound/outbound/destination
//!   metadata; Clash API `/connections` reports `network: "tcp"` with empty
//!   metadata strings rather than fabricating values.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::Waker;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static GLOBAL_UPLOAD: AtomicU64 = AtomicU64::new(0);
static GLOBAL_DOWNLOAD: AtomicU64 = AtomicU64::new(0);

fn registry() -> &'static Mutex<HashMap<String, Arc<ConnEntry>>> {
    static REG: OnceLock<Mutex<HashMap<String, Arc<ConnEntry>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Live metered relay entry tracked for `/connections` and active termination.
pub struct ConnEntry {
    pub id: String,
    pub start: SystemTime,
    pub upload: AtomicU64,
    pub download: AtomicU64,
    pub close_requested: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl ConnEntry {
    fn new() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            start: SystemTime::now(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            close_requested: AtomicBool::new(false),
            waker: Mutex::new(None),
        }
    }

    /// Store the current task waker so `close()` can wake an idle relay promptly.
    /// Avoids cloning when the stored waker already wakes the same task.
    pub fn set_waker(&self, waker: &Waker) {
        let mut g = self.waker.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.as_mut() {
            if !existing.will_wake(waker) {
                existing.clone_from(waker);
            }
        } else {
            *g = Some(waker.clone());
        }
    }

    #[inline]
    pub fn is_close_requested(&self) -> bool {
        self.close_requested.load(Ordering::Acquire)
    }

    /// Mark this connection for termination and wake its relay task if parked.
    /// Ordering: store `close_requested` before taking `waker` under the mutex
    /// so that a concurrent `set_waker` + `is_close_requested` in `relay::run`
    /// cannot miss both the flag and the wake.
    pub fn request_close(&self) {
        self.close_requested.store(true, Ordering::SeqCst);
        let w = self.waker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(w) = w {
            w.wake();
        }
    }

    pub fn snapshot(&self) -> ConnSnapshot {
        ConnSnapshot {
            id: self.id.clone(),
            start: self.start,
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
        }
    }
}

/// Point-in-time view of a live tracked connection.
#[derive(Clone, Debug)]
pub struct ConnSnapshot {
    pub id: String,
    pub start: SystemTime,
    pub upload: u64,
    pub download: u64,
}

/// RAII registration guard held inside `relay::run()`. Ensures deregistration
/// on normal completion, error, AND future cancellation / drop.
pub struct ConnGuard {
    entry: Arc<ConnEntry>,
}

impl ConnGuard {
    #[inline]
    pub fn entry(&self) -> &Arc<ConnEntry> {
        &self.entry
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        deregister(&self.entry.id);
    }
}

/// Register a new live connection and return its entry handle.
pub fn register() -> Arc<ConnEntry> {
    let entry = Arc::new(ConnEntry::new());
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.insert(entry.id.clone(), entry.clone());
    entry
}

/// Register a new live connection wrapped in an RAII deregistration guard.
pub fn register_guard() -> ConnGuard {
    ConnGuard { entry: register() }
}

/// Remove a connection from the live registry by id.
pub fn deregister(id: &str) {
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.remove(id);
}

/// Record transferred bytes on a tracked connection and update global totals.
#[inline]
pub fn add(entry: &ConnEntry, up_delta: u64, down_delta: u64) {
    if up_delta > 0 {
        entry.upload.fetch_add(up_delta, Ordering::Relaxed);
        GLOBAL_UPLOAD.fetch_add(up_delta, Ordering::Relaxed);
    }
    if down_delta > 0 {
        entry.download.fetch_add(down_delta, Ordering::Relaxed);
        GLOBAL_DOWNLOAD.fetch_add(down_delta, Ordering::Relaxed);
    }
}

/// Process-wide cumulative `(upload, download)` bytes across all counted relays.
#[inline]
pub fn totals() -> (u64, u64) {
    (
        GLOBAL_UPLOAD.load(Ordering::Relaxed),
        GLOBAL_DOWNLOAD.load(Ordering::Relaxed),
    )
}

/// Snapshot all currently live tracked connections (ordered by start time, then id).
pub fn snapshot() -> Vec<ConnSnapshot> {
    let mut out: Vec<ConnSnapshot> = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.values().map(|e| e.snapshot()).collect()
    };
    out.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.cmp(&b.id)));
    out
}

/// Snapshot a single live connection by id.
pub fn get(id: &str) -> Option<ConnSnapshot> {
    let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    reg.get(id).map(|e| e.snapshot())
}

/// Request termination of a single live connection by id.
/// Returns `true` if the connection existed in the live registry.
pub fn close(id: &str) -> bool {
    let entry = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.get(id).cloned()
    };
    if let Some(entry) = entry {
        entry.request_close();
        true
    } else {
        false
    }
}

/// Request termination of all currently live connections.
/// Returns the number of live connections signalled.
pub fn close_all() -> usize {
    let entries: Vec<Arc<ConnEntry>> = {
        let reg = registry().lock().unwrap_or_else(|e| e.into_inner());
        reg.values().cloned().collect()
    };
    let count = entries.len();
    for entry in entries {
        entry.request_close();
    }
    count
}

/// Stateful rate sampler computing `(up_bytes_per_sec, down_bytes_per_sec)` from
/// deltas in global traffic totals between consecutive samples.
///
/// First call initializes the baseline and returns `(0, 0)`.
pub struct RateSampler {
    last: Mutex<Option<(Instant, u64, u64)>>,
}

impl RateSampler {
    pub const fn new() -> Self {
        Self {
            last: Mutex::new(None),
        }
    }

    /// Sample current global totals and return `(up, down)` rate in bytes/sec
    /// since the previous call. First call returns `(0, 0)`.
    pub fn sample(&self) -> (u64, u64) {
        let (up, down) = totals();
        self.sample_at(Instant::now(), up, down)
    }

    pub(crate) fn sample_at(&self, now: Instant, up: u64, down: u64) -> (u64, u64) {
        let mut g = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let prev = *g;
        *g = Some((now, up, down));
        match prev {
            None => (0, 0),
            Some((prev_t, prev_up, prev_down)) => {
                let elapsed = now.saturating_duration_since(prev_t).as_secs_f64();
                if elapsed <= 0.0 {
                    return (0, 0);
                }
                let up_delta = up.saturating_sub(prev_up);
                let down_delta = down.saturating_sub(prev_down);
                (
                    (up_delta as f64 / elapsed) as u64,
                    (down_delta as f64 / elapsed) as u64,
                )
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn set_last_for_test(&self, at: Instant, up: u64, down: u64) {
        let mut g = self.last.lock().unwrap_or_else(|e| e.into_inner());
        *g = Some((at, up, down));
    }
}

impl Default for RateSampler {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_RATE_SAMPLER: RateSampler = RateSampler::new();

/// Process-wide rate sampler helper. First call returns `(0, 0)`.
pub fn sample_rate() -> (u64, u64) {
    GLOBAL_RATE_SAMPLER.sample()
}

/// Format a `SystemTime` as an RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_rfc3339_utc(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();

    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days (days since 1970-01-01).
    let z = (total_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn register_add_snapshot_close_and_deregister() {
        let (up0, down0) = totals();
        let guard = register_guard();
        let id = guard.entry().id.clone();

        add(guard.entry(), 1234, 5678);

        let (up1, down1) = totals();
        assert!(up1 - up0 >= 1234);
        assert!(down1 - down0 >= 5678);

        let single = get(&id).expect("entry must exist");
        assert_eq!(single.upload, 1234);
        assert_eq!(single.download, 5678);

        let snap = snapshot();
        assert!(snap.iter().any(|c| c.id == id && c.upload == 1234 && c.download == 5678));

        assert!(!guard.entry().is_close_requested());
        assert!(close(&id));
        assert!(guard.entry().is_close_requested());
        assert!(!close("non-existent-id"));

        drop(guard);
        assert!(get(&id).is_none(), "RAII guard must deregister on drop");
    }

    #[test]
    fn rate_sampler_first_zero_then_accurate_rate() {
        let sampler = RateSampler::new();
        let t0 = Instant::now();
        assert_eq!(sampler.sample_at(t0, 1000, 2000), (0, 0));
        // Same timestamp -> 0/0 (no divide by zero).
        assert_eq!(sampler.sample_at(t0, 5000, 9000), (0, 0));
        // +2s with +4000 up, +10000 down -> 2000 B/s up, 5000 B/s down.
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(sampler.sample_at(t1, 9000, 19000), (2000, 5000));
        // +500ms with +500 up, +0 down -> 1000 B/s up, 0 B/s down.
        let t2 = t1 + Duration::from_millis(500);
        assert_eq!(sampler.sample_at(t2, 9500, 19000), (1000, 0));
    }

    #[test]
    fn rfc3339_utc_formatting_known_dates() {
        assert_eq!(
            format_rfc3339_utc(UNIX_EPOCH),
            "1970-01-01T00:00:00.000Z"
        );
        // 2000-02-29T12:34:56.789Z = 951827696.789s
        let leap = UNIX_EPOCH + Duration::new(951_827_696, 789_000_000);
        assert_eq!(format_rfc3339_utc(leap), "2000-02-29T12:34:56.789Z");
        // 2024-02-29T23:59:59.001Z = 1709251199.001s
        let leap24 = UNIX_EPOCH + Duration::new(1_709_251_199, 1_000_000);
        assert_eq!(format_rfc3339_utc(leap24), "2024-02-29T23:59:59.001Z");
        // 2026-12-29T00:00:00.000Z = 1798502400s
        let d2026 = UNIX_EPOCH + Duration::from_secs(1_798_502_400);
        assert_eq!(format_rfc3339_utc(d2026), "2026-12-29T00:00:00.000Z");
    }
}

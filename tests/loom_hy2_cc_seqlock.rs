//! C++11/Rust memory-model verification of `Hy2CcState` seqlock using `loom`
//! (dev-dependency only, zero production dependency impact).
//!
//! Includes the exact production `src/hy2_cc_state.rs` bound to
//! `loom::sync::atomic` and verifies:
//! 1. Production `Hy2CcState::snapshot()` (`s1(Acquire) -> rate(Relaxed) ->
//!    fence(Acquire) -> s2(Relaxed)`) paired with `set()` (`CAS(s->s+1) ->
//!    fence(Release) -> rate(Relaxed) -> seq(s+2, Release)`) and
//!    `reset_estimator()` NEVER produces a torn `(rate_bps, generation)` pair
//!    and preserves causal visibility of prior writer stores:
//!    - Case 1 (`loom_hy2_cc_state_single_writer_and_causality_never_tears`):
//!      unbounded `loom::model` (exhaustive over all C++11/Rust interleavings).
//!    - Case 2 (`loom_hy2_cc_state_noop_set_and_reset_estimator_never_tears`)
//!      and Case 3 (`loom_hy2_cc_state_two_writers_set_and_reset_mutual_exclusion`):
//!      preemption-bounded exploration (`preemption_bound = Some(2)`).
//! 2. Negative control (`loom_hy2_cc_state_fence_after_s2_is_unsound_and_tears`,
//!    unbounded `loom::model`, reproducing chat2api review #1's proposed change):
//!    moving the reader `Acquire` fence *after* `s2` — even while upgrading
//!    `s2` from `Relaxed` to `Acquire` — breaks Boehm seqlock release-fence /
//!    acquire-fence synchronization on `rate_bps` and IS caught by `loom`
//!    returning the torn snapshot `(50_000_000, 0)`.

use loom::sync::Arc;
use loom::thread;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as StdOrdering};

mod cc_atomic {
    pub(super) use loom::hint::spin_loop;
    pub(super) use loom::sync::atomic::{fence, AtomicU64, Ordering};
}

include!("../src/hy2_cc_state.rs");

#[test]
fn loom_hy2_cc_state_single_writer_and_causality_never_tears() {
    let iters = std::sync::Arc::new(AtomicUsize::new(0));
    let iters_c = iters.clone();
    loom::model(move || {
        iters_c.fetch_add(1, StdOrdering::Relaxed);
        let cc = Hy2CcState::new(100_000_000);
        let aux = Arc::new(cc_atomic::AtomicU64::new(0));
        let cc_r = cc.clone();
        let aux_r = aux.clone();
        // Spawn reader and run writer on main so DPOR sees writer's stores/RMWs
        // as dependent accesses for every reader load (avoids loom 0.7's single
        // `last_access` overwrite when a spawned writer loads before CAS).
        let reader = thread::spawn(move || {
            let snap = cc_r.snapshot();
            let aux_seen = aux_r.load(cc_atomic::Ordering::Relaxed);
            (snap, aux_seen)
        });
        aux.store(1, cc_atomic::Ordering::Relaxed);
        cc.set(50_000_000);
        let ((rate, gen), aux_seen) = reader.join().unwrap();
        assert!(
            (rate == 100_000_000 && gen == 0) || (rate == 50_000_000 && gen == 1),
            "torn snapshot observed: rate={rate}, gen={gen}"
        );
        if gen == 1 {
            // `seq.store(s + 2, Release)` synchronizes-with `s1 = seq.load(Acquire)`.
            assert_eq!(aux_seen, 1, "new generation must observe prior writer stores");
        }
        // Derived Brutal decision: comp=1.25 on gen 0, 1.0 on gen 1.
        let comp = if gen == 0 { 1.25 } else { 1.0 };
        let pacing_bps = (rate as f64 * comp).round() as u64;
        assert!(
            pacing_bps == 125_000_000 || pacing_bps == 50_000_000,
            "torn Brutal pacing derived from snapshot: {pacing_bps}"
        );
        assert_eq!(cc.snapshot(), (50_000_000, 1));
    });
    let n = iters.load(StdOrdering::Relaxed);
    eprintln!("single_writer_and_causality explored {n} executions");
    assert!(n >= 50, "loom must explore nontrivial interleavings, got {n}");
}

#[test]
fn loom_hy2_cc_state_noop_set_and_reset_estimator_never_tears() {
    let iters = std::sync::Arc::new(AtomicUsize::new(0));
    let iters_c = iters.clone();
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(move || {
        iters_c.fetch_add(1, StdOrdering::Relaxed);
        let cc = Hy2CcState::new(100_000_000);
        let cc_r = cc.clone();
        let reader = thread::spawn(move || cc_r.snapshot());
        // Same-rate no-op restores `seq = s` (gen 0), then `set` bumps to gen 1,
        // then `reset_estimator` bumps to gen 2 while preserving 50 Mbps.
        cc.set(100_000_000);
        cc.set(50_000_000);
        cc.reset_estimator();
        let (rate, gen) = reader.join().unwrap();
        assert!(
            matches!(
                (rate, gen),
                (100_000_000, 0) | (50_000_000, 1) | (50_000_000, 2)
            ),
            "torn snapshot observed: rate={rate}, gen={gen}"
        );
        assert_eq!(cc.snapshot(), (50_000_000, 2));
    });
    let n = iters.load(StdOrdering::Relaxed);
    eprintln!("noop_set_and_reset_estimator explored {n} executions");
    assert!(n >= 50, "loom must explore nontrivial interleavings, got {n}");
}

#[test]
fn loom_hy2_cc_state_two_writers_set_and_reset_mutual_exclusion() {
    let iters = std::sync::Arc::new(AtomicUsize::new(0));
    let iters_c = iters.clone();
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(move || {
        iters_c.fetch_add(1, StdOrdering::Relaxed);
        let cc = Hy2CcState::new(100_000_000);
        let cc_w = cc.clone();
        let t = thread::spawn(move || {
            cc_w.reset_estimator();
        });
        cc.set(50_000_000);
        t.join().unwrap();
        assert_eq!(cc.snapshot(), (50_000_000, 2));
    });
    let n = iters.load(StdOrdering::Relaxed);
    eprintln!("two_writers_set_and_reset explored {n} executions");
    assert!(n >= 10, "loom must explore nontrivial interleavings, got {n}");
}

/// Negative control: proves via loom that moving the Acquire fence *after* `s2`
/// (even when upgrading `s2` from `Relaxed` to `Acquire`, as claimed in chat2api
/// review #1) is UNSOUND under the C++11/Rust memory model and yields the torn
/// pair `(50_000_000, 0)`.
///
/// Why: in C++11 `[atomics.fences]`, release-fence (writer before `rate_bps.store`)
/// synchronizes with acquire-fence (reader) ONLY when the reader's `rate_bps.load`
/// is sequenced *before* the acquire fence and `s2 = seq.load` is sequenced *after*
/// it. Moving the fence after `s2` (or relying on `s2 = seq.load(Acquire)` alone)
/// establishes no happens-before edge from `W1 (seq = s + 1)` to `s2`, permitting
/// `rate = 50_000_000` with `s1 == s2 == 0`.
#[test]
fn loom_hy2_cc_state_fence_after_s2_is_unsound_and_tears() {
    fn snapshot_fence_after_s2(cc: &Hy2CcState) -> (u64, u64) {
        loop {
            let s1 = cc.seq.load(cc_atomic::Ordering::Acquire);
            if s1 & 1 != 0 {
                cc_atomic::spin_loop();
                continue;
            }
            let rate = cc.rate_bps.load(cc_atomic::Ordering::Relaxed);
            let s2 = cc.seq.load(cc_atomic::Ordering::Acquire);
            cc_atomic::fence(cc_atomic::Ordering::Acquire);
            if s1 == s2 {
                return (rate, s1 >> 1);
            }
        }
    }

    let observed_torn = std::sync::Arc::new(AtomicBool::new(false));
    let observed_torn_inner = observed_torn.clone();
    let iters = std::sync::Arc::new(AtomicUsize::new(0));
    let iters_inner = iters.clone();
    loom::model(move || {
        iters_inner.fetch_add(1, StdOrdering::Relaxed);
        let cc = Hy2CcState::new(100_000_000);
        let cc_r = cc.clone();
        let reader = thread::spawn(move || snapshot_fence_after_s2(&cc_r));
        cc.set(50_000_000);
        let (rate, gen) = reader.join().unwrap();
        if rate == 50_000_000 && gen == 0 {
            observed_torn_inner.store(true, StdOrdering::Relaxed);
        }
    });
    let n = iters.load(StdOrdering::Relaxed);
    eprintln!(
        "fence_after_s2 explored {n} executions, torn={}",
        observed_torn.load(StdOrdering::Relaxed)
    );
    assert!(
        observed_torn.load(StdOrdering::Relaxed),
        "expected fence-after-s2 variant to observe torn (50_000_000, 0)"
    );
}

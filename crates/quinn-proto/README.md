# Vendored `quinn-proto` 0.11.19 (Minimal Patch for Hysteria2 Brutal)

Vendored verbatim from crates.io `quinn-proto 0.11.19` and wired via root
`Cargo.toml` `[patch.crates-io]`. Upstream `quinn 0.11.12` and all built-in
controllers (`Bbr`, `Cubic`, `NewReno`) remain 100% source- and
behavior-compatible.

Total diff vs upstream `quinn-proto 0.11.19`: **`+175/-19` lines across
5 files** (`+118/-7` non-test, `+57/-12` `#[cfg(test)]`).

## Patch List (vs upstream `quinn-proto 0.11.19`)

1. **`src/congestion.rs` (`+26/-0`, non-test)** — Add two defaulted methods to `Controller`:
   - `fn pacing_rate(&self) -> Option<u64> { None }`: optional independent
     pacing rate in **bytes/second**. `None` (or `Some(0)`) falls back to
     upstream `1.25 * window / smoothed_rtt`.
   - `fn on_lost_packets(&mut self, now: Instant, lost_packets: u64, lost_bytes: u64, is_persistent_congestion: bool) {}`:
     receives exact count and byte total of newly lost `ack_eliciting` packets
     on the current validated path from `detect_lost_packets` (strictly
     symmetric with `on_ack` filtering on `info.ack_eliciting &&
     self.path.challenge.is_none() && info.path_generation == self.path.generation()`).
2. **`src/connection/pacing.rs` (`+119/-15`: `+65/-5` non-test, `+54/-10` `#[cfg(test)]`)** — Decouple `Pacer` from `window` when
   `pacing_rate: Option<u64>` is `Some(rate)` (`rate > 0`):
   - Tracks `last_pacing_rate: Option<u64>` alongside `last_window`/`last_mtu`.
   - Computes capacity `((rate * 2ms) / 1s).clamp(2 * mtu, 256 * mtu)`
     (lower bound `2 * mtu` guarantees `bytes_to_send <= capacity` without
     introducing a `10 * mtu` burst at low rates).
   - Refills at exact `rate * elapsed_secs` (no `1.25x` factor, no `4/5`
     delay scaling, and does **not** bypass pacing when `smoothed_rtt == 0`
     or `window > u32::MAX`).
   - Preserves upstream `1.25 * window / smoothed_rtt` path verbatim when
     `pacing_rate` is `None` or `Some(0)`.
   - Exposes `Pacer` + `capacity()`/`tokens()` read-only accessors (re-exported
     as `#[doc(hidden)]` from `src/lib.rs`) so root-crate offline tests
     directly exercise the vendored `Pacer` without requiring upstream
     optional/dev dependencies (`arbitrary`, etc.).
3. **`src/connection/mod.rs` (`+25/-2`, non-test)** — Wire the two hooks + symmetry guard:
   - `poll_transmit`: passes `self.path.congestion.pacing_rate()` into
     `self.path.pacing.delay(...)`.
   - `on_packet_acked`: adds `info.path_generation == self.path.generation()`
     alongside `info.ack_eliciting && self.path.challenge.is_none()`.
   - `detect_lost_packets`: counts lost packets matching the identical guard
     (`info.ack_eliciting && self.path.challenge.is_none() &&
     info.path_generation == current_path_gen`), and calls
     `self.path.congestion.on_lost_packets(now, lost_ack_eliciting_packets, lost_ack_eliciting_bytes, in_persistent_congestion)`
     when `lost_ack_eliciting_packets > 0` (leaving `on_congestion_event`
     unchanged).
   - Re-exports `pacing::Pacer` within `connection` for `src/lib.rs`.
4. **`src/lib.rs` (`+2/-0`, non-test)**:
   - Re-exports `#[doc(hidden)] pub use crate::connection::Pacer;` for
     root-crate offline unit tests.
5. **`src/connection/paths.rs` (`+3/-2`, `#[cfg(test)]` only)**:
   - Updates `reset_refreshes_pacer_budget` calls to `Pacer::delay` with `None`.

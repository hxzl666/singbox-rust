# Vendored `quinn-proto` 0.11.19 (Minimal Patch for Hysteria2 Brutal)

Vendored verbatim from crates.io `quinn-proto 0.11.19` and wired via root
`Cargo.toml` `[patch.crates-io]`. Upstream `quinn 0.11.12` and all built-in
controllers (`Bbr`, `Cubic`, `NewReno`) remain 100% source- and
behavior-compatible.

## Minimal Patch List (vs upstream `quinn-proto 0.11.19`)

1. **`src/congestion.rs`** — Add two defaulted methods to `Controller`:
   - `fn pacing_rate(&self) -> Option<u64> { None }`: optional independent
     pacing rate in **bytes/second**. `None` (or `Some(0)`) falls back to
     upstream `1.25 * window / smoothed_rtt`.
   - `fn on_lost_packets(&mut self, now: Instant, lost_packets: u64, lost_bytes: u64, is_persistent_congestion: bool) {}`:
     receives exact count and byte total of newly lost `ack_eliciting` packets
     from `detect_lost_packets` (symmetric with `on_ack` filtering on
     `info.ack_eliciting`).
2. **`src/connection/pacing.rs`** — Decouple `Pacer` from `window` when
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
3. **`src/connection/mod.rs`** — Wire the two hooks:
   - `poll_transmit`: passes `self.path.congestion.pacing_rate()` into
     `self.path.pacing.delay(...)`.
   - `detect_lost_packets`: counts `info.ack_eliciting` lost packets and bytes,
     and calls `self.path.congestion.on_lost_packets(now, lost_ack_eliciting_packets, lost_ack_eliciting_bytes, in_persistent_congestion)`
     when `lost_ack_eliciting_packets > 0` (leaving `on_congestion_event`
     unchanged).
4. **`src/connection/paths.rs`** (`#[cfg(test)]` only):
   - Updates `reset_refreshes_pacer_budget` calls to `Pacer::delay` with `None`.

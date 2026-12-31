# Hysteria2 Brutal congestion control in this kernel

This kernel ports upstream Hysteria Brutal (`apernet/hysteria`
`brutal.go` / `sing-quic`) state-for-state onto a minimally patched
vendored `quinn-proto 0.11.19` (`crates/quinn-proto`, wired via
`[patch.crates-io]`). The transport layer exposes an independent
`Controller::pacing_rate()` and exact ack-eliciting loss counting via
`Controller::on_lost_packets()`, removing both the old single-knob
`0.8 * BDP` compromise and the application-layer `Hy2RateLimiter`. This
document records the semantics, state-by-state alignment with upstream
Brutal, and remaining boundaries.

## Bandwidth semantics (official sing-box field meanings)

Each side's fields are from its own point of view:

- `up_mbps` — this side's send rate (for an inbound: server send =
  client download; for an outbound: client upload).
- `down_mbps` — this side's receive rate, advertised to the peer as
  `Hysteria-CC-RX` (bytes/s) during auth. `0`/absent = unknown.

Negotiation (per connection, at auth):

| Case | Server send CC | Auth reply CC-RX | Client send CC |
|---|---|---|---|
| Client CC-RX > 0 | Brutal at min(client CC-RX, server `up_mbps` if set) | server `down_mbps` in bytes/s (`0` = unlimited) | min(client `up_mbps`, reply) if reply > 0, else client `up_mbps`; BBR if client `up_mbps` unset |
| Client CC-RX = 0/absent | BBR | `auto` | BBR (even if `up_mbps` set) |
| `ignore_client_bandwidth`, `down_mbps` unset | BBR (client rate ignored, `up_mbps` no effect) | `auto` | BBR |
| `ignore_client_bandwidth`, `down_mbps` set, client CC-RX = 0 | — | — | auth rejected (non-233): BBR clients denied |
| `ignore_client_bandwidth`, `down_mbps` set, client CC-RX > 0 | as row 1 | as row 1 | as row 1 |

Server connections run BBR until auth succeeds and negotiation sets the
rate, so an unauthenticated peer never gets a fixed rate. Each incoming
connection gets its own transport config/CC state (`Incoming::accept_with`),
so negotiation is truly per-connection. The client resets its CC state to
the configured `up_mbps` on every new connection attempt before applying
the server reply, so a previous connection's cap/`auto` cannot leak.

Note: before this fix the inbound direction was swapped (server send used
`down_mbps`, the advertised CC-RX used `up_mbps`) and
`ignore_client_bandwidth` was parsed but had no behavior.

## Rate control and transport pacing

Negotiated rate = target goodput (`bps = rate_bps / 8` bytes/s). Loss
compensation is `comp = 1 / ack_rate`, with `ack_rate` floored at `0.8`,
so `comp <= 1.25`.

The vendored `crates/quinn-proto` (`0.11.19`, patched with `+175/-19`
lines across 5 files — `+118/-7` non-test and `+57/-12` `#[cfg(test)]`,
100% compatible with stock `quinn 0.11.12`) decouples transport pacing
from `window()`:

- **`pacing_rate()`** (bytes/s): returns `Some(round(bps / ack_rate))`
  in Brutal mode (`None` in BBR mode). `quinn-proto`'s `Pacer::delay`
  refills tokens directly at `rate * elapsed` with **no** `1.25×`
  multiplier, **no** `4/5` delay scaling, and **no** `smoothed_rtt == 0`
  exemption. Burst capacity is `clamp(rate * 2ms, 2 * mtu, 256 * mtu)`
  (the `2 * mtu` lower bound guarantees `bytes_to_send <= capacity`
  without livelock while preventing `10 * mtu` bursts at low rates).
  Because pacing lives inside `quinn-proto`, it meters all QUIC packets
  uniformly — streams, datagrams, headers, AEAD overhead, and
  retransmissions — with no application-layer rate limiter (`Hy2RateLimiter`
  has been removed).
- **`cwnd()`**: `max(4 * mtu, floor(bps * smoothed_rtt * 2 / ack_rate))`
  (i.e. `2 * BDP * comp`). Because pacing no longer derives from `cwnd`,
  even when a low `rate * RTT` path hits the `4 * mtu` floor, the
  transport pacer still holds the negotiated `bps / ack_rate` rate, and
  `metrics().pacing_rate` (`rate_bps * comp` bits/s) matches actual
  pacer refill across all rate/RTT regimes.
- **No slow start**: `initial_window()` returns `cwnd()` directly in
  Brutal mode (delegating to BBR when `rate == 0`), with no artificial
  `256 KiB` cap.
- **RTT**: uses quinn's smoothed RTT (`rtt.get()`) directly per ACK with
  no artificial `1ms` lower clamp (pre-sample fallback `100ms`, upper
  safety cap `10s`).
- **Hot-path locking**: `Hy2CcState` uses a lock-free seqlock (`seq` +
  `rate_bps`) so `Brutal` reads `(rate_bps, generation)` as an atomic
  snapshot on `window()`, `pacing_rate()`, `metrics()`, and
  `initial_window()` (preventing concurrent `set()` from ever pairing a
  new rate with a stale `ack_rate`); `Brutal` owns `AckRateEstimator`
  and cached `ack_rate` locally, performing zero mutex acquisitions and
  zero clock syscalls on hot-path queries.

## ACK-rate estimator

5 slots × 1s circular sliding window (`sec % 5`), **exact ack-eliciting
packet counting**:

- `on_ack` increments `acked` by `1` per acknowledged ack-eliciting
  packet on the current validated path (`info.ack_eliciting &&
  self.path.challenge.is_none() && info.path_generation ==
  self.path.generation()`, matching `quinn-proto`'s `on_packet_acked`).
- `on_lost_packets` (added in vendored `quinn-proto`) increments `lost`
  by the exact count of lost ack-eliciting packets in the batch under
  the identical guard (`info.ack_eliciting &&
  self.path.challenge.is_none() && info.path_generation ==
  current_path_gen`), excluding ACK-only packets and
  validating/previous-path packets so ACK and LOSS denominators are
  strictly symmetric and small packets are never undercounted.
- Samples older than 5s expire naturally; below **50 packets**
  (`ACK_RATE_MIN_SAMPLE_PACKETS`) compensation stays `1.0`.
- `ack_rate` is floored at `0.8` (`comp <= 1.25`).
- Changing the negotiated rate via `Hy2CcState::set` (or explicit
  reconnect `reset_estimator()`) bumps `generation`, immediately
  resetting `ack_rate = 1.0` and clearing the 5s slots (same-rate `set`
  preserves the window).
- **RTO / persistent congestion is a no-op** on Brutal (matching
  upstream `OnRetransmissionTimeout`): `on_congestion_event` only
  delegates to BBR, while `on_lost_packets` still accounts the lost
  packets without resetting the estimator.

## Parameter comparison vs upstream Brutal (`apernet/hysteria`)

| 参数 | 上游 Brutal（`apernet/hysteria` / `sing-quic`） | 本实现（`src/quic_proto.rs` + `crates/quinn-proto`） | 状态 |
|---|---|---|---|
| 滑动窗结构 | 5 槽 × 1s 环形时间窗（`sec % 5`） | 5 槽 × 1s 环形时间窗（`BRUTAL_PKT_INFO_SLOT_COUNT = 5`） | 对齐 |
| 包计数精度 | ACK/LOSS 均精确 +1/包 | `on_ack` 与 `on_lost_packets` 共用严格对称守卫（`info.ack_eliciting && path.challenge.is_none() && info.path_generation == path.generation()`），逐包精确计数（排除 ACK-only 与迁移/旧路径包） | 对齐 |
| 最小样本 | 50 精确包（不足时 `ackRate = 1.0`） | `ACK_RATE_MIN_SAMPLE_PACKETS = 50` 精确包 | 对齐 |
| `ackRate` 下限 / `comp` | `0.8`（最大补偿 `1.25x`） | `ACK_RATE_FLOOR = 0.8`（最大补偿 `1.25x`） | 对齐 |
| `cwnd` 公式 | `bps * smoothed_rtt * 2 / ackRate`（`2 * BDP * comp`，底线防零 RTT 饿死） | `max(4 * mtu, 2 * bps * smoothed_rtt / ack_rate)`（无 1ms 下限钳制；首采样前 100ms 兜底） | 对齐 |
| Pacer 速率 | 独立 token-bucket pacer，`bps / ackRate`（无 `1.25x` 耦合） | vendored `quinn-proto` 独立 `Pacer`，`pacing_rate = round(bps / ack_rate)` 字节/秒（覆盖重传与 0-RTT 路径；已移除应用层 `Hy2RateLimiter`） | 对齐 |
| Pacer burst | `max(10 * mtu, pacing_rate * 1ms)` | `clamp(pacing_rate * 2ms, 2 * mtu, 256 * mtu)`（低速避免 10*MTU 大突发且满足 `bytes_to_send <= capacity`） | 标注微调 |
| 初始无慢启动 | `InSlowStart() = false`，首包按 `cwnd` + pacer 发送 | `initial_window() = cwnd()`（无 256KiB 限帽、无慢启动） | 对齐 |
| RTO / 持久拥塞 | `OnRetransmissionTimeout` 为 no-op（不缩窗、不重置、不丢 lost） | `on_congestion_event` 对 Brutal 为 no-op；`on_lost_packets` 照常记账不重置 estimator | 对齐 |
| 速率变更重置 | 协商后安装新实例或重置 `ackRate = 1.0` | `Hy2CcState::set` 变更速率或客户端重连时 bump `generation`，重置 `ack_rate = 1.0` 与 5s 槽（同值不重置） | 对齐 |
| BBR 回退（`rate = 0`） | `quic-go` / `sing-quic` BBR | 委托 `quinn::congestion::BbrConfig`（`pacing_rate() = None` 走默认耦合 pacer） | 标注差异 |

## Boundaries / remaining differences

- Retained differences vs upstream `apernet/hysteria` / `sing-quic`:
  - Transport pacer burst window is `clamp(rate * 2ms, 2 * mtu, 256 * mtu)`
    (vs upstream `max(10 * mtu, rate * 1ms)`).
  - `brutal_debug` is unsupported and fails loudly if configured.
    For read-only controller telemetry without altering production configs,
    setting `SINGBOX_HY2_CC_STATS_PATH` appends 100ms JSONL snapshots of
    live `quinn::Connection::stats()` (`path.cwnd` = real `Brutal::window()`,
    `path.rtt`, `path.current_mtu`, packet/loss counters) and negotiated
    `rate_bps` (zero overhead when unset).
  - BBR fallback (`rate == 0` / `"auto"`) delegates to quinn's
    experimental BBR rather than `quic-go` BBR.
  - Real `tc netem` WAN/loss benchmark against official sing-box is
    tracked separately (the historical 2026-12-29 table below predates
    this port and used the old userspace impairment proxy).
- Outbound port hopping (`server_ports` / `hop_interval` /
  `hop_interval_max`) is wired in `src/quic_proto.rs` (`HopSocket`,
  outbound-only; inbound non-zero values loud-fail while explicit zero
  values `""`/`[]` are accepted). Interval semantics match upstream
  `sing-box v1.14.11` (`sing-quic/hysteria.NewHopConn`): when
  `server_ports` is non-empty, zero values follow upstream Go order
  (`0s`/`0s` -> default `30s`, `hop_interval_max: "0s"` -> fixed
  `hop_interval`, `hop_interval: "0s"` with non-zero `hop_interval_max`
  -> error), non-zero values below `5s` (including negative durations)
  are rejected (not clamped), and `hop_interval <= hop_interval_max`;
  when `server_ports` is absent/empty, only JSON type and signed Go
  duration format (`time.ParseDuration` / `badoption.Duration`,
  accepting zero and negative durations) are validated (matching upstream
  `hysteria2/client.go`, which only calls `NewHopConn` when
  `len(serverPorts) > 0`). Approximations
  vs upstream sing-box: incoming packet source ports from the peer IP
  are rewritten back to the initial peer port so quinn does not treat
  hops as path migration (matching upstream udphop `ReadFrom`), and the
  EPERM connected-peer fallback socket cache is capped at 16 peers on
  hopping clients to bound fd usage.
- Inbound `masquerade` (`file`, `proxy`, `string`, and string URL
  shorthands) is implemented for HTTP/3 responses on unauthenticated/failed-auth
  requests (approximations: `file` mode is Unix-only at serve startup /
  runtime prepare using a startup-pinned directory fd + `openat`/`O_NOFOLLOW`
  to prevent symlink TOCTOU — non-Unix rejects `file` masquerade with a loud
  error at serve startup while offline `check`/`validate` remains
  cross-platform shape-only — does not generate directory listings, and caps
  files at 64 MiB; `proxy` mode uses HTTP/1.1 upstream with a 64 MiB streamed
  response cap and 2 MiB request body cap).
- Impairment results (see `scripts/hy2-impairment-matrix.py`) are
  loopback with userspace simulated UDP loss/delay injection, not
  netem and not a real WAN path, unless a result row says otherwise.

## Impairment / interop results (2026-12-29, this branch, debug build)

Loopback, userspace simulated UDP impairment proxy
(`scripts/hy2-impairment-matrix.py`, seeded loss, 25ms one-way delay,
salamander obfs on — required in this sandbox, whose UDP policy returns
EPERM for unconnected sendmsg; not netem, not WAN). Download direction,
2MiB (10Mbps) / 4MiB (50/100Mbps) per cell. Absolute goodput is capped
well below the negotiated rate by the sandbox CPU share (1.5 vCPU shared
with parallel workers), the debug build, and this kernel's client-side
relay path (BBR mode measured the same ~3Mbps; an official sing-box
1.14.11 client against our server reached ~11Mbps under identical
conditions). So this matrix validates loss behavior and wire overhead,
**not** pacing at the negotiated rate; pacing correctness rests on the
derivation and unit tests above. Loaded RTT at 50/100Mbps shows large
queueing under these conditions and needs re-measurement on an
uncontended host / release build before any rate claim.

| target | loss 0% | 1% | 3% | 5% | 10% | wire overhead @10% |
|---|---|---|---|---|---|---|
| 10Mbps goodput | 4.08 | 3.97 | 3.97 | 4.00 | 3.41 | 1.138 |
| 50Mbps goodput | 6.35 | 2.60 | 3.42 | 3.19 | 2.93 | 1.141 |
| 100Mbps goodput | 6.71 | 3.60 | 3.73 | 3.38 | 2.96 | 1.141 |

Wire overhead ratio grows with loss as expected (1.03 @0% → 1.14 @10%:
retransmissions + QUIC/obfs framing). Idle RTT 95–231ms (25ms×2 proxy
delay + sandbox scheduling), loaded RTT 164–1634ms.

Interop vs official sing-box 1.14.11 (same harness):
- Our server + official client, 50Mbps: 10.93Mbps @0% loss,
  10.17Mbps @3% loss — works, including CC-RX negotiation and
  salamander obfs.
- Official server + our client: handshake timeout in this sandbox;
  official server + official client fails the same way here (Go UDP
  sendmsg hits the sandbox EPERM policy), so this direction is
  **unverified in this environment**, not shown broken.
- `ignore_client_bandwidth` runtime checks (our server+client):
  ignore=true with no server bandwidth → connection works on BBR
  (8.83Mbps, 5ms delay cell); ignore=true with `down_mbps` set and
  client CC-RX=0 → auth rejected as specified.

## Connection bounds (2026-12-29 matrix fixes)

- Client TCP streams per QUIC connection are capped at 511
  (512 advertised bidi streams minus the auth stream) with a
  semaphore: the next dial fast-fails with an explicit
  "hy2 stream limit reached" error instead of queueing in
  `open_bi` for the 10s stream-credit timeout.
- A cached client connection with no active TCP stream or UDP
  session for 60s is closed and evicted (next dial reconnects);
  with keep-alive on it otherwise lived forever and pinned peak
  RSS. Internal env override `SINGBOX_HY2_CLIENT_IDLE_SECS`.
  After connection close, glibc builds call `malloc_trim` and the
  binary caps malloc arenas / trim / mmap thresholds at startup
  (no-op on musl). Measured (debug build, loopback, 8x2MiB):
  peak RSS 33/34MB (server/client) vs 41/44MB before, falling to
  29/32MB after idle close vs a 24/23MB baseline — partial, not
  full, return; remaining retention is allocator fragmentation.

## Long-connection timeout

### Timescale audit

| Layer / clock | Value | Trigger & scope |
|---|---|---|
| Server conn idle watchdog (`QUIC_CONN_IDLE`) | 900s (tick 30s) | Reaps only authenticated / masquerade connections with `active_streams == 0` and no datagram/stream-start activity for 900s. Cannot kill a connection holding an open stream. |
| Relay bidirectional idle (`RelayLimits::idle`) | 900s | Closes a relayed stream only after 900s of total silence in both directions. |
| Relay half-close no-progress (`half_close_no_progress`) | 30s (hard cap 600s, rate-aware) | Closes a half-closed stream after FIN + 30s with zero forward progress (independent of the 900s full-open idle timeout). |
| Client cached-conn idle close (`HY2_CLIENT_IDLE_CLOSE`) | 60s (env `SINGBOX_HY2_CLIENT_IDLE_SECS`) | Closes & evicts a cached hy2 client connection only when `Hy2IdleGate::active() == 0`; any open TCP stream or UDP session holds `Hy2ActivityGuard` and prevents reaping. |
| QUIC `max_idle_timeout` (`QUIC_MAX_IDLE`) | **30s** local / `min(local, peer)` effective | Aligned with upstream `sing-box v1.14.11` (`quic-go.populateConfig`, `sing-quic/hysteria2`, `hysteria`, `tuic` all set `MaxIdleTimeout = 30s`). RFC 9000 negotiates `min(local, peer)` so dead peers are reaped within `<= 30s`. |
| QUIC `keep_alive_interval` (`QUIC_KEEP_ALIVE`) | **10s** (was 15s) | Shared across all QUIC kinds using `transport_config_for` (hysteria2, hysteria, tuic, masque). At 15s (`30s / 2`), a single lost or delayed PING raced a 30s negotiated idle expiry; 10s (`<= 30s / 3`) gives 3 PINGs per 30s window. |
| Carrier / campus NAT UDP mapping | ~30s (typical short NAT) | At 15s keep-alive, one lost PING can let a ~30s UDP mapping expire; 10s gives 3 chances to keep the NAT binding live. |

### Concord / upstream comparison

| Parameter | Concord / official Hysteria2 | This kernel | Notes / rationale |
|---|---|---|---|
| Stream / conn flow-control window | 8 MiB / 20 MiB | **8 MiB / 20 MiB** default (aligned with Concord / official; env `SINGBOX_HY2_STREAM_WINDOW` / `SINGBOX_HY2_CONN_WINDOW` tunable down to 64 KiB, upper clamp 8 / 20 MiB) | Keeps 2:5 ratio and aligns defaults with Concord / official Hysteria2 for full high-BDP headroom without single-stream stalls. **RSS risk:** on small-memory hosts (~488 MB RAM, e.g. HK2), larger windows increase materialized receive-buffer risk under multiple concurrent slow-reading connections; monitor RSS after deployment and tune down via env vars if needed. |
| QUIC `max_idle_timeout` | 30s | **30s** local (`min(local, peer)` effective) | Aligned with upstream `sing-box v1.14.11` (`sing-quic/hysteria2`, `hysteria`, `tuic`, `quic-go.populateConfig`); 10s keep-alive satisfies `<= 30s / 3`. |
| QUIC `keep_alive_interval` | 10s | **10s** (was 15s) | Matches Concord's 1/3 ratio against 30s peer idle and refreshes ~30s NAT mappings; applies to all QUIC kinds sharing `transport_config_for` (hy2/hysteria/tuic/masque). |
| Brutal `ack_rate` floor / min sample | 0.8 / 50 packets | **0.8 / 50 exact ack-eliciting packets** | Aligned with upstream (`comp <= 1.25`, `on_ack` + `on_lost_packets`). |
| Brutal `cwnd` coefficient | `2.0 * BDP * comp` | **`2.0 * BDP * comp`** (independent transport pacer) | Aligned with upstream via vendored `quinn-proto` `Controller::pacing_rate()`; `Hy2RateLimiter` removed. |
| Outbound port hopping | Supported | **Wired** (`HopSocket`, 5s floor) | Already present in baseline; unchanged. |

### RSS assessment

QUIC receive windows are flow-control caps, **not** preallocated buffers: quinn materializes bytes only for in-flight, out-of-order, or slow-reader data. Worst-case materialized receive memory per connection is bounded by the connection window: **20 MiB** (aligned with Concord / official Hysteria2, with an 8 MiB stream window). **RSS risk:** on small-memory hosts (~488 MB RAM, e.g. HK2), larger default windows increase worst-case materialized memory when multiple connections read slowly or stall; monitor RSS after deployment and lower via `SINGBOX_HY2_STREAM_WINDOW` / `SINGBOX_HY2_CONN_WINDOW` (64 KiB floor, 8 / 20 MiB cap) if needed. Existing inbound connection quotas, client 60s idle-close (when `active == 0`), and post-close `malloc_trim` remain unchanged.

### What is NOT proven yet

No production capture of the disconnect timestamp, QUIC `close_reason`, or traffic state (idle vs active high-BDP stream) has been collected yet. Consequently, while both mechanisms above — (1) 15s keep-alive racing a 30s peer-negotiated QUIC idle timeout / ~30s NAT UDP mapping and (2) 1 MiB stream window stalling high-BDP flows into silence — explain why timeouts persisted with longer intervals after the prior 128 KiB → 1 MiB window increase, the exact production trigger is **not yet proven**.

Minimal per-connection disconnect diagnostics are now logged (one line per connection, no per-packet logging) so the next field occurrence can attribute the exact cause:
- `hy2_serve_conn` (accept-loop exit): logs `close_reason`, `authed`, `active_streams`, `idle_secs`, `negotiated_idle_timeout_ms`, `last_rx_ms`, and `timer_lateness_ms` (`info` for authenticated connections, `debug` for unauthenticated).
- `spawn_conn_watchdog`: logs `warn` on idle reap with `idle_secs`, `active_streams`, `negotiated_idle_timeout_ms`, `last_rx_ms`, and `timer_lateness_ms`.
- `spawn_hy2_idle_reaper`: logs `debug` on client idle close with `idle_secs`, `negotiated_idle_timeout_ms`, `last_rx_ms`, and `timer_lateness_ms`.

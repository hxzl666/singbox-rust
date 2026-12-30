# Hysteria2 congestion control in this kernel (self-developed, not official Brutal)

This is a Brutal-*like* fixed-rate controller written for this kernel on
quinn's `congestion::Controller` interface. It is **not** equivalent to
upstream Hysteria Brutal and no such claim is made. This document states
the semantics, the derivation, and the known boundaries.

## Bandwidth semantics (official sing-box field meanings)

Each side's fields are from its own point of view:

- `up_mbps` — this side's send rate (for an inbound: server send =
  client download; for an outbound: client upload).
- `down_mbps` — this side's receive rate, advertised to the peer as
  `Hysteria-CC-RX` (bytes/s) during auth. `0`/absent = unknown.

Negotiation (per connection, at auth):

| Case | Server send CC | Auth reply CC-RX | Client send CC |
|---|---|---|---|
| Client CC-RX > 0 | Brutal-like at min(client CC-RX, server `up_mbps` if set) | server `down_mbps` in bytes/s (`0` = unlimited) | min(client `up_mbps`, reply) if reply > 0, else client `up_mbps`; BBR if client `up_mbps` unset |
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

## Rate control derivation

Negotiated rate = target goodput. Loss compensation
`comp = 1 / ack_rate`, with `ack_rate` floored at 0.8, so `comp <= 1.25`.

quinn couples pacing and window into the single `window()` knob: its
pacer refills tokens at `1.25 * window / smoothed_rtt` bytes/s, and
`ControllerMetrics::pacing_rate` is qlog-only (not used for pacing).
Upstream Brutal has an independent token-bucket pacer; quinn does not
expose one. Therefore:

```
pacing refill = 1.25 * cwnd / RTT  must equal  rate * comp / 8
=> cwnd = rate / 8 * RTT * comp / 1.25
```

The previous formula omitted `/1.25`, so pacing refill ran at
`1.25 * rate * comp` — a systematic ~25% overshoot above the negotiated
rate (before compensation). `metrics().pacing_rate` now reports
`rate * comp`, matching the actual refill.

Trade-off of the single knob: the in-flight cap is `0.8 * BDP * comp`, so
under ideal ACK clocking throughput can undershoot the target by up to
~20%. That is the price of never pacing above `rate * comp` with quinn
(switching to upstream's `2 * BDP` cwnd would drive quinn's pacer at
`2.5x` the negotiated rate).
A floor of `4 * mtu` prevents starvation at very low rate×RTT; there
the floor, not the formula, bounds the burst. On near-zero-RTT paths
(loopback) that floor plus quinn's 10*MTU minimum pacer burst made
every low-rate config run at tens of Mbps (measured ~33Mbps for
cfg 1/5/10Mbps), because expressing 1Mbps at 0.15ms RTT would need a
window of a few dozen bytes. Writes into QUIC streams/datagrams are
therefore also metered by a per-connection application-layer token
bucket at `rate * comp` (shared across streams/sessions, same loss
compensation as the controller; burst `10ms` of rate clamped to
`[8KiB, 256KiB]`; disabled at rate 0/BBR). At higher
RTT the in-flight cap binds first and the bucket stays full, so the
50ms-RTT behaviour is unchanged (cfg 10Mbps @25ms one-way delay:
7.29Mbps goodput, inside the previous 65-75% band; cfg 1/5Mbps at
zero delay: 1.01/5.03Mbps).

Initial window (pre-RTT-sample, using a 100ms initial RTT assumption):
`cwnd().clamp(4 * mtu, 256KiB)` (previously capped at `64KiB`, which was
only ~5% of BDP at 100Mbps/100ms and under-utilised the first RTT;
`256KiB` remains well below BDP and `Hy2RateLimiter`'s burst still gates
application writes).

RTT for the window is quinn's smoothed estimate taken directly per ACK
(no slow EWMA from a 100ms initial guess inflating low-RTT paths),
clamped to [1ms, 2s].

## ACK-rate estimator

5 slots × 1s sliding window, **packet-count approximation**: quinn's
`Controller` interface only reports acked/lost bytes (not packet counts),
so `on_ack` and `on_congestion_event` convert each byte count into
`ceil(bytes / mtu)` packets (at least 1 packet for non-zero bytes, using
the controller's current `mtu`). Because multiple small packets coalesced
into one byte count produce fewer estimated packets than actual packets,
small packets can be under-weighted compared to upstream Brutal's pure
packet counting.

Samples older than 5s expire; an idle gap > 5s resets the estimate
naturally. Below the minimum sample (**50 packets**) compensation is 1.0.
`ack_rate` is floored at `0.8` (`comp <= 1.25`). Changing the negotiated
rate via `Hy2CcState::set` resets the estimator (same-rate `set` keeps
it), and client reconnects reset the estimator before handshake so prior
connections cannot leak loss history. Persistent congestion also resets
the estimator (intentional divergence from upstream Brutal, where RTO is
a no-op, to avoid compensating into a stalled/dead path).

## Parameter comparison vs upstream Brutal (`apernet/hysteria`)

| 参数 | 上游 Brutal | 本实现（自研近似） | 差异原因 |
|---|---|---|---|
| 初始速率 / 初始窗口 | 无慢启动，首包满速（独立 pacer 直接按目标速率发包） | `initial_window = cwnd().clamp(4*mtu, 256KiB)`（预采样 RTT 按 100ms 估算）；应用层 limiter 桶初值为 0 按目标速率填充 | quinn 需通过 `initial_window` 放行首 RTT；64KiB 在 100Mbps 下仅约 5% BDP，提高到 256KiB 仍远低于 BDP 且受 limiter burst 约束 |
| ACK 采样 | 5 槽 × 1s 滑动窗，按精确包计数 | 5 槽 × 1s 滑动窗，按包数近似：`ceil(bytes / mtu)`（非零至少 1 包） | quinn `Controller` 回调仅提供字节数而非包数；近似导致小包权重偏低 |
| `cwnd` 系数 | `bps * RTT * 2 / ackRate`（即 `2 * BDP * comp`） | `0.8 * BDP * comp`（底线 `4 * mtu`） | quinn pacer 固定以 `1.25 * cwnd / RTT` 补桶，与 `cwnd` 耦合；若照搬 `2 * BDP` 会导致 pacing 超速 2.5 倍 |
| pacing burst | 独立 token-bucket pacer，burst 约 10 包或 delay-based burst | quinn 内置 pacer + 连接级应用层 token bucket，burst = `10ms * rate` 钳制在 `[8KiB, 256KiB]` | 弥补低 RTT 下 quinn `4*MTU` 窗口下限与 `10*MTU` pacer 最小 burst 造成的低速配置超速 |
| 最小样本 | 50 包（不足时不补偿，ackRate=1） | 50 近似包（不足时不补偿，ackRate=1） | 与上游阈值对齐，单位随采样改为近似包数 |
| `ackRate` 下限 (`floor`) | `0.8`（最大补偿 `1.25x`） | `0.8`（最大补偿 `1.25x`） | 与上游一致 |
| 速率变更重置 | 协商后安装新 Brutal 实例（`ackRate = 1`） | `Hy2CcState::set` 在速率实际变化时重置 estimator（同值不重置）；客户端新建连接前重置 | 避免握手/旧连接丢包历史污染新协商速率 |
| 持久拥塞 / RTO 重置 | RTO 为 no-op（不重置 estimator） | `is_persistent_congestion` 重置 estimator（**有意偏离**） | 避免在断流/死路径上继续维持高补偿，恢复后由滑动窗重新采样 |

## Boundaries / not claimed

- Not official Brutal equivalence: different pacer structure (quinn
  coupling above), byte-to-packet approximation (`ceil(bytes / mtu)`)
  rather than exact packet counting, intentional persistent-congestion
  reset, no `brutal_debug` (configuring it is a loud error), BBR
  fallback is quinn's experimental BBR, not upstream BBR.
- Outbound port hopping (`server_ports` / `hop_interval` /
  `hop_interval_max`) is wired in `src/quic_proto.rs` (`HopSocket`,
  outbound-only; inbound non-zero values loud-fail while explicit zero
  values `""`/`[]` are accepted). Approximations vs upstream sing-box:
  `hop_interval` below 5s is clamped to 5s (matching mihomo's 5s floor),
  incoming packet source ports from the peer IP are rewritten back to
  the initial peer port so quinn does not treat hops as path migration
  (matching upstream udphop `ReadFrom`), and the EPERM connected-peer
  fallback socket cache is capped at 8 peers on hopping clients to bound
  fd usage.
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
| Relay half-close no-progress (`half_close_no_progress`) | 120s | Closes a half-closed stream only after FIN + 120s with zero forward progress. |
| Client cached-conn idle close (`HY2_CLIENT_IDLE_CLOSE`) | 60s (env `SINGBOX_HY2_CLIENT_IDLE_SECS`) | Closes & evicts a cached hy2 client connection only when `Hy2IdleGate::active() == 0`; any open TCP stream or UDP session holds `Hy2ActivityGuard` and prevents reaping. |
| QUIC `max_idle_timeout` (`QUIC_MAX_IDLE`) | 60s local / `min(local, peer)` effective | RFC 9000 negotiates the minimum of both peers. Official Hysteria2 / Concord peers advertise ~30s, so effective QUIC idle can be 30s even though local stays 60s (more tolerant for slower-pinging peers). |
| QUIC `keep_alive_interval` (`QUIC_KEEP_ALIVE`) | **10s** (was 15s) | Shared across all QUIC kinds using `transport_config_for` (hysteria2, hysteria, tuic, masque). At 15s (`30s / 2`), a single lost or delayed PING raced a 30s negotiated idle expiry; 10s (`<= 30s / 3`) gives 3 PINGs per 30s window. |
| Carrier / campus NAT UDP mapping | ~30s (typical short NAT) | At 15s keep-alive, one lost PING can let a ~30s UDP mapping expire; 10s gives 3 chances to keep the NAT binding live. |

### Concord / upstream comparison

| Parameter | Concord / official Hysteria2 | This kernel | Notes / rationale |
|---|---|---|---|
| Stream / conn flow-control window | 8 MiB / 20 MiB | **8 MiB / 20 MiB** default (aligned with Concord / official; env `SINGBOX_HY2_STREAM_WINDOW` / `SINGBOX_HY2_CONN_WINDOW` tunable down to 64 KiB, upper clamp 8 / 20 MiB) | Keeps 2:5 ratio and aligns defaults with Concord / official Hysteria2 for full high-BDP headroom without single-stream stalls. **RSS risk:** on small-memory hosts (~488 MB RAM, e.g. HK2), larger windows increase materialized receive-buffer risk under multiple concurrent slow-reading connections; monitor RSS after deployment and tune down via env vars if needed. |
| QUIC `max_idle_timeout` | 30s | **60s** local (`min(local, peer)` effective) | More tolerant for peers pinging slower; against a 30s peer effective idle is 30s anyway while 10s keep-alive still satisfies `<= peer_idle / 3`. |
| QUIC `keep_alive_interval` | 10s | **10s** (was 15s) | Matches Concord's 1/3 ratio against 30s peer idle and refreshes ~30s NAT mappings; applies to all QUIC kinds sharing `transport_config_for` (hy2/hysteria/tuic/masque). |
| Brutal `ack_rate` floor / min sample | 0.8 / 50 packets | **0.8 / 50 approx packets** | Same thresholds (`comp <= 1.25`). |
| Brutal `cwnd` coefficient | `2.0 * BDP * comp` | **`0.8 * BDP * comp`** (kept intentionally) | quinn's pacer refills at `1.25 * cwnd / RTT`; adopting `2.0` would pace at `2.5x` the target rate (burst/queueing risk even though the app limiter caps sustained writes). |
| Outbound port hopping | Supported | **Wired** (`HopSocket`, 5s floor) | Already present in baseline; unchanged. |

### RSS assessment

QUIC receive windows are flow-control caps, **not** preallocated buffers: quinn materializes bytes only for in-flight, out-of-order, or slow-reader data. Worst-case materialized receive memory per connection is bounded by the connection window: **20 MiB** (aligned with Concord / official Hysteria2, with an 8 MiB stream window). **RSS risk:** on small-memory hosts (~488 MB RAM, e.g. HK2), larger default windows increase worst-case materialized memory when multiple connections read slowly or stall; monitor RSS after deployment and lower via `SINGBOX_HY2_STREAM_WINDOW` / `SINGBOX_HY2_CONN_WINDOW` (64 KiB floor, 8 / 20 MiB cap) if needed. Existing inbound connection quotas, client 60s idle-close (when `active == 0`), and post-close `malloc_trim` remain unchanged.

### What is NOT proven yet

No production capture of the disconnect timestamp, QUIC `close_reason`, or traffic state (idle vs active high-BDP stream) has been collected yet. Consequently, while both mechanisms above — (1) 15s keep-alive racing a 30s peer-negotiated QUIC idle timeout / ~30s NAT UDP mapping and (2) 1 MiB stream window stalling high-BDP flows into silence — explain why timeouts persisted with longer intervals after the prior 128 KiB → 1 MiB window increase, the exact production trigger is **not yet proven**.

Minimal per-connection disconnect diagnostics are now logged (one line per connection, no per-packet logging) so the next field occurrence can attribute the exact cause:
- `hy2_serve_conn` (accept-loop exit): logs `close_reason`, `authed`, `active_streams`, and `idle_secs` (`info` for authenticated connections, `debug` for unauthenticated).
- `spawn_conn_watchdog`: logs `warn` on idle reap with `idle_secs` and `active_streams`.
- `spawn_hy2_idle_reaper`: logs `debug` on client idle close with `idle_secs`.

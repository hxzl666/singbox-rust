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
~20%. That is the price of never pacing above `rate * comp` with quinn.
A floor of `4 * mtu` prevents starvation at very low rate×RTT; there
the floor, not the formula, bounds the burst. On near-zero-RTT paths
(loopback) that floor plus quinn's 10*MTU minimum pacer burst made
every low-rate config run at tens of Mbps (measured ~33Mbps for
cfg 1/5/10Mbps), because expressing 1Mbps at 0.15ms RTT would need a
window of a few dozen bytes. Writes into QUIC streams/datagrams are
therefore also metered by a per-connection application-layer token
bucket at `rate * comp` (shared across streams/sessions, same loss
compensation as the controller; disabled at rate 0/BBR). At higher
RTT the in-flight cap binds first and the bucket stays full, so the
50ms-RTT behaviour is unchanged (cfg 10Mbps @25ms one-way delay:
7.29Mbps goodput, inside the previous 65-75% band; cfg 1/5Mbps at
zero delay: 1.01/5.03Mbps).

RTT for the window is quinn's smoothed estimate taken directly per ACK
(no slow EWMA from a 100ms initial guess inflating low-RTT paths),
clamped to [1ms, 2s].

## ACK-rate estimator

5 slots × 1s sliding window, byte-counted (quinn reports acked/lost
bytes, not packet counts — upstream counts packets). Samples older than
5s expire; an idle gap > 5s resets the estimate naturally. Below a
minimum sample (50×1200 bytes) compensation is 1.0. Persistent
congestion resets the estimator. This replaces lifetime-cumulative
acked/lost counters, under which early loss inflated compensation
forever.

## Boundaries / not claimed

- Not official Brutal equivalence: different pacer structure (quinn
  coupling above), byte- vs packet-counted estimator, no
  `brutal_debug` (configuring it is a loud error), BBR fallback is
  quinn's experimental BBR, not upstream BBR.
- Port hopping (`server_ports` / `hop_interval`) remains an unimplemented
  loud error. Inbound `masquerade` (`file`, `proxy`, `string`, and string URL
  shorthands) is implemented for HTTP/3 responses on unauthenticated/failed-auth
  requests (approximations: `file` mode does not generate directory listings and
  buffers files up to 64 MiB; `proxy` mode uses HTTP/1.1 upstream with a 64 MiB
  buffered response cap and 16 MiB request body cap).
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

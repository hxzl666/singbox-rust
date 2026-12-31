#!/usr/bin/env python3
"""Hysteria2 Brutal tc netem benchmark & interop harness (Rust --release vs sing-box 1.14.11).

Runs inside isolated Linux network namespaces (ns-cli <-> veth pair <-> ns-srv) with
symmetric kernel `tc qdisc netem` delay and packet loss:
  - Matrix (spec §3.2):
      loss:  0%, 1%, 3%, 5%
      RTT:   20ms, 50ms, 100ms, 200ms  (half-RTT applied on each veth end)
      rates: 20 Mbps, 50 Mbps (configurable via --rates)
  - Control grid (0ms / 0%):
      rates: 1, 5, 10 Mbps (verifies transport pacer prevents low-RTT overshoot)
  - Bidirectional real-UDP hy2 interop (no-obfs native QUIC + salamander obfs):
      Rust Client <-> Upstream 1.14.11 Server
      Upstream 1.14.11 Client <-> Rust Server

Metrics collected per cell (apples-to-apples Rust vs upstream sing-box 1.14.11):
  - download & upload goodput (Mbps), goodput / target ratio
  - wire overhead ratio (captured UDP wire bytes / application payload bytes)
  - steady-state 100ms-window wire pacing rate (mean, p95, max vs rate * comp) & 10ms max burst
  - real controller `cwnd` (`quinn::Connection::stats().path.cwnd` via `SINGBOX_HY2_CC_STATS_PATH`)
    vs theoretical `cwnd = max(4*mtu, 2*(rate/8)*rtt/ack_rate)`, plus pcap RTT flight telemetry
  - idle RTT vs loaded RTT (ms)

Sandbox / non-root note (spec §2.5):
  `ip netns` + `tc netem` require root / CAP_NET_ADMIN and unconstrained UDP sockets.
  In restricted local sandboxes, this script explicitly reports SKIP (never fake PASS),
  and fails loudly under `--strict` (used in CI).
"""

from __future__ import annotations

import argparse
import atexit
import csv
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Optional

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DEFAULT_WORKDIR = os.environ.get("INTEROP_WORKDIR", "/tmp/singbox-hy2-brutal-netem")

CLI_IP = "10.200.1.2"
SRV_IP = "10.200.1.1"
MTU = 1200


def default_rust_bin() -> str:
    env = os.environ.get("RUST_BIN")
    if env:
        return env
    return os.path.join(REPO, "target/release/sing-box")


def default_upstream_bin() -> str:
    env = os.environ.get("UPSTREAM_BIN")
    if env:
        return env
    for cand in (
        "/tmp/sing-box-1.14.11-linux-amd64/sing-box",
        os.path.expanduser("~/workspace/singbox-interop/sing-box-1.14.11-linux-amd64/sing-box"),
    ):
        if os.path.isfile(cand):
            return cand
    return "/tmp/sing-box-1.14.11-linux-amd64/sing-box"


def probe_unconnected_udp() -> tuple[bool, str]:
    """Detect seccomp UDP sendto EPERM restriction."""
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        a.bind(("127.0.0.1", 0))
        a.settimeout(0.5)
        b.sendto(b"udp-probe", a.getsockname())
        data, _ = a.recvfrom(64)
        return (data == b"udp-probe", "ok")
    except OSError as e:
        return (False, f"{type(e).__name__}: {e}")
    finally:
        a.close()
        b.close()


def has_cap_net_admin() -> bool:
    """Check Linux effective capability bit 12 (CAP_NET_ADMIN) via /proc/self/status."""
    try:
        with open("/proc/self/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    val = int(line.split(":", 1)[1].strip(), 16)
                    return bool(val & (1 << 12))
    except (OSError, ValueError):
        pass
    return os.geteuid() == 0


def check_environment(rust_bin: str, upstream_bin: str) -> dict[str, Any]:
    udp_ok, udp_msg = probe_unconnected_udp()
    is_root = os.geteuid() == 0
    cap_net_admin = has_cap_net_admin()
    ip_bin = shutil.which("ip")
    tc_bin = shutil.which("tc")
    tcpdump_bin = shutil.which("tcpdump")
    reasons: list[str] = []
    if not is_root or not cap_net_admin:
        reasons.append(f"requires root + CAP_NET_ADMIN for ip netns + tc qdisc netem (is_root={is_root}, cap_net_admin={cap_net_admin})")
    if not ip_bin:
        reasons.append("missing `ip` (iproute2)")
    if not tc_bin:
        reasons.append("missing `tc` (iproute2)")
    if not tcpdump_bin:
        reasons.append("missing `tcpdump` (required for pcap pacing/burst verification)")
    if not udp_ok:
        reasons.append(f"unconnected UDP sendto blocked ({udp_msg})")
    if not os.path.isfile(rust_bin):
        reasons.append(f"missing RUST_BIN ({rust_bin})")
    if not os.path.isfile(upstream_bin):
        reasons.append(f"missing UPSTREAM_BIN ({upstream_bin})")
    return {
        "ready": len(reasons) == 0,
        "reasons": reasons,
        "is_root": is_root,
        "cap_net_admin": cap_net_admin,
        "ip": ip_bin,
        "tc": tc_bin,
        "tcpdump": tcpdump_bin,
        "udp_unconnected_ok": udp_ok,
        "udp_probe_detail": udp_msg,
        "rust_bin": {"path": rust_bin, "exists": os.path.isfile(rust_bin)},
        "upstream_bin": {"path": upstream_bin, "exists": os.path.isfile(upstream_bin)},
    }


def ensure_cert(workdir: str) -> tuple[str, str]:
    cert = os.path.join(workdir, "hy2-cert.pem")
    key = os.path.join(workdir, "hy2-key.pem")
    if not (os.path.exists(cert) and os.path.exists(key)):
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "7", "-subj", "/CN=localhost",
                "-keyout", key, "-out", cert,
            ],
            check=True,
            capture_output=True,
        )
    return cert, key


# ---------------------------------------------------------------------------
# Pure-Python libpcap parser (100ms pacing window + 10ms burst + cwnd est)
# ---------------------------------------------------------------------------


def compute_max_10ms_burst_limit_bytes(mbps: float, loss_pct: float, mtu: int = MTU) -> int:
    """Upper bound on bytes emitted in any 10ms steady-state window by a compliant Brutal pacer.

    Matches vendored `quinn-proto` Pacer capacity `clamp(rate * 2ms, 2*mtu, 256*mtu)` plus
    10ms steady refill (`rate * 10ms`) with a small scheduling-jitter quantum (`0.25 * 10ms + 2*mtu`).
    """
    ack_rate = max(0.8, 1.0 - (loss_pct / 100.0))
    rate_bps_eff = (mbps * 1e6 / 8.0) / ack_rate
    pacer_cap = max(2 * mtu, min(256 * mtu, int(rate_bps_eff * 0.002)))
    return int(pacer_cap + rate_bps_eff * 0.010 * 1.25 + 2 * mtu)


def parse_pcap_udp_stats(
    pcap_path: str,
    src_ip_filter: str,
    rtt_ms: float,
    warmup_sec: float = 1.0,
    trim_tail_sec: float = 0.4,
    phase_start: Optional[float] = None,
    phase_end: Optional[float] = None,
) -> dict[str, Any]:
    """Parse libpcap file captured on veth-srv and compute phase-isolated pacing & burst metrics.

    When `phase_start` / `phase_end` (Unix epoch seconds) are given, packets outside
    `[phase_start, phase_end]` are excluded so upload ACK windows and idle probes cannot
    dilute download steady-state pacing or pollute wire overhead / RTT flight estimates.
    Measures QUIC UDP payload bytes (matching what `quinn-proto`'s `Pacer` meters) and
    aggregates only complete 100ms / 10ms / RTT bins.
    """
    if not os.path.isfile(pcap_path) or os.path.getsize(pcap_path) < 24:
        return {"packets": 0, "wire_bytes": 0, "l2_wire_bytes": 0}
    target_ip_bytes = socket.inet_aton(src_ip_filter)
    pkts: list[tuple[float, int]] = []
    total_quic_bytes = 0
    total_l2_bytes = 0

    with open(pcap_path, "rb") as f:
        ghdr = f.read(24)
        magic = struct.unpack("<I", ghdr[:4])[0]
        if magic == 0xA1B2C3D4:
            endian, ts_div = "<", 1e6
        elif magic == 0xA1B23C4D:
            endian, ts_div = "<", 1e9
        elif magic == 0xD4C3B2A1:
            endian, ts_div = ">", 1e6
        elif magic == 0x4D3CB2A1:
            endian, ts_div = ">", 1e9
        else:
            return {"packets": 0, "wire_bytes": 0, "l2_wire_bytes": 0, "error": f"unknown pcap magic {hex(magic)}"}
        linktype = struct.unpack(endian + "I", ghdr[20:24])[0]
        ip_off = 14 if linktype == 1 else (16 if linktype == 113 else 0)

        truncated_tail = False
        while True:
            phdr = f.read(16)
            if not phdr:
                break
            if len(phdr) < 16:
                truncated_tail = True
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", phdr)
            data = f.read(incl_len)
            if len(data) < incl_len:
                truncated_tail = True
                break
            if len(data) < ip_off + 20:
                continue
            ver = data[ip_off] >> 4
            if ver != 4:
                continue
            proto = data[ip_off + 9]
            if proto != 17:  # UDP only
                continue
            src_ip = data[ip_off + 12 : ip_off + 16]
            if src_ip != target_ip_bytes:
                continue
            ts = ts_sec + ts_sub / ts_div
            if phase_start is not None and ts < phase_start:
                continue
            if phase_end is not None and ts > phase_end:
                continue
            ihl = (data[ip_off] & 0x0F) * 4
            if len(data) >= ip_off + ihl + 8:
                udp_len = struct.unpack_from(">H", data, ip_off + ihl + 4)[0]
                quic_len = max(0, udp_len - 8)
            else:
                quic_len = max(0, orig_len - ip_off - ihl - 8)
            pkts.append((ts, quic_len))
            total_quic_bytes += quic_len
            total_l2_bytes += orig_len

    if len(pkts) < 2:
        return {
            "packets": len(pkts),
            "wire_bytes": total_quic_bytes,
            "l2_wire_bytes": total_l2_bytes,
            "truncated_tail": truncated_tail,
        }

    t_start = pkts[0][0]
    t_end = pkts[-1][0]
    dur = max(t_end - t_start, 0.0)
    if dur <= warmup_sec + trim_tail_sec + 0.5:
        steady_lo = t_start + dur * 0.20
        steady_hi = t_end - dur * 0.15
    else:
        steady_lo = t_start + warmup_sec
        steady_hi = t_end - trim_tail_sec

    steady = [(t, b) for t, b in pkts if steady_lo <= t <= steady_hi]
    if not steady:
        steady = pkts
        steady_lo, steady_hi = t_start, t_end
    steady_dur = max(steady_hi - steady_lo, 0.0)

    # Complete 100ms windows (include zero-byte bins within [0, n_100) so idle pauses are honest,
    # exclude partial trailing bin so edge truncation cannot skew mean/p95).
    n_100 = int(steady_dur / 0.1)
    bins_100ms: dict[int, int] = {k: 0 for k in range(n_100)}
    n_10 = int(steady_dur / 0.01)
    bins_10ms: dict[int, int] = {k: 0 for k in range(n_10)}
    for t, b in steady:
        k100 = int((t - steady_lo) / 0.1)
        if 0 <= k100 < n_100:
            bins_100ms[k100] += b
        k10 = int((t - steady_lo) / 0.01)
        if 0 <= k10 < n_10:
            bins_10ms[k10] += b

    if n_100 == 0 and steady_dur > 0:
        total_b = sum(b for _, b in steady)
        rates_100ms = [total_b * 8.0 / steady_dur / 1e6]
    else:
        rates_100ms = sorted((b * 8.0 / 0.1 / 1e6) for b in bins_100ms.values())
    mean_100ms = sum(rates_100ms) / len(rates_100ms) if rates_100ms else 0.0
    p95_100ms = rates_100ms[min(len(rates_100ms) - 1, int(len(rates_100ms) * 0.95))] if rates_100ms else 0.0
    max_100ms = rates_100ms[-1] if rates_100ms else 0.0
    max_10ms_burst_bytes = max(bins_10ms.values()) if bins_10ms else sum(b for _, b in steady)

    # Complete RTT windows in steady state -> median bytes transmitted per RTT (steady flight = BDP * comp).
    rtt_win = max(0.01, rtt_ms / 1000.0)
    n_rtt = int(steady_dur / rtt_win)
    bins_rtt: dict[int, int] = {k: 0 for k in range(n_rtt)}
    for t, b in steady:
        kr = int((t - steady_lo) / rtt_win)
        if 0 <= kr < n_rtt:
            bins_rtt[kr] += b
    rtt_bytes_sorted = sorted(bins_rtt.values())
    median_rtt_flight = rtt_bytes_sorted[len(rtt_bytes_sorted) // 2] if rtt_bytes_sorted else 0

    return {
        "packets": len(pkts),
        "wire_bytes": total_quic_bytes,
        "l2_wire_bytes": total_l2_bytes,
        "steady_windows_100ms": len(rates_100ms),
        "mean_100ms_wire_mbps": round(mean_100ms, 3),
        "p95_100ms_wire_mbps": round(p95_100ms, 3),
        "max_100ms_wire_mbps": round(max_100ms, 3),
        "max_10ms_burst_bytes": max_10ms_burst_bytes,
        "median_rtt_flight_bytes": median_rtt_flight,
        "truncated_tail": truncated_tail,
    }


def parse_cc_stats_jsonl(
    stats_path: str,
    role: str,
    phase_start: Optional[float] = None,
    phase_end: Optional[float] = None,
) -> dict[str, Any]:
    """Parse real Brutal controller JSONL telemetry exported via `SINGBOX_HY2_CC_STATS_PATH`.

    Each line comes directly from `quinn::Connection::stats()` (`path.cwnd` = live
    `Brutal::window()`, `path.rtt` = smoothed RTT) + `Hy2CcState::rate()`.
    Filters to active Brutal mode (`rate_bps > 0`), matching `role` (`server` for download,
    `client` for upload), and `[phase_start, phase_end]`, then trims ramp-up/drain tails
    (first 20% / last 10% when >=5 samples) to extract steady-state median controller `cwnd`.
    """
    if not stats_path or not os.path.isfile(stats_path):
        return {"samples": 0}
    filtered: list[dict[str, Any]] = []
    with open(stats_path, encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("role") != role:
                continue
            if int(row.get("rate_bps", 0) or 0) <= 0:
                continue
            ts = row.get("ts")
            if ts is None:
                continue
            ts_f = float(ts)
            if phase_start is not None and ts_f < phase_start:
                continue
            if phase_end is not None and ts_f > phase_end:
                continue
            cwnd = int(row.get("cwnd_bytes", 0) or 0)
            if cwnd <= 0:
                continue
            filtered.append(row)

    if not filtered:
        return {"samples": 0}

    filtered.sort(key=lambda r: float(r["ts"]))
    if len(filtered) >= 5:
        lo = int(len(filtered) * 0.20)
        hi = max(lo + 1, len(filtered) - max(1, int(len(filtered) * 0.10)))
        steady = filtered[lo:hi]
    else:
        steady = filtered

    cwnds = sorted(int(r["cwnd_bytes"]) for r in steady)
    rtts = sorted(float(r.get("rtt_ms", 0.0)) for r in steady)
    rates = sorted(int(r["rate_bps"]) for r in steady)
    mtus = sorted(int(r.get("mtu", MTU)) for r in steady)
    return {
        "samples": len(steady),
        "total_phase_samples": len(filtered),
        "median_cwnd_bytes": cwnds[len(cwnds) // 2],
        "p95_cwnd_bytes": cwnds[min(len(cwnds) - 1, int(len(cwnds) * 0.95))],
        "median_rtt_ms": round(rtts[len(rtts) // 2], 3),
        "rate_bps": rates[len(rates) // 2],
        "mtu": mtus[len(mtus) // 2],
    }


# ---------------------------------------------------------------------------
# Linux Netns + Veth + tc netem Manager
# ---------------------------------------------------------------------------


class NetnsPair:
    def __init__(self) -> None:
        pid = os.getpid()
        self.ns_cli = f"hy2cli-{pid}"
        self.ns_srv = f"hy2srv-{pid}"
        self.veth_cli = f"vc{pid % 100000}"
        self.veth_srv = f"vs{pid % 100000}"
        self._active = False

    def _run(self, *cmd: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(cmd, check=check, capture_output=True, text=True)

    def setup(self) -> None:
        self.teardown()
        self._run("ip", "netns", "add", self.ns_cli)
        self._run("ip", "netns", "add", self.ns_srv)
        self._active = True
        atexit.register(self.teardown)

        self._run("ip", "link", "add", self.veth_cli, "type", "veth", "peer", "name", self.veth_srv)
        self._run("ip", "link", "set", self.veth_cli, "netns", self.ns_cli)
        self._run("ip", "link", "set", self.veth_srv, "netns", self.ns_srv)

        for ns, dev, ip_cidr in (
            (self.ns_cli, self.veth_cli, f"{CLI_IP}/24"),
            (self.ns_srv, self.veth_srv, f"{SRV_IP}/24"),
        ):
            self._run("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
            self._run("ip", "netns", "exec", ns, "ip", "addr", "add", ip_cidr, "dev", dev)
            self._run("ip", "netns", "exec", ns, "ip", "link", "set", dev, "mtu", "1500", "up")
            # Best-effort disable GSO/GRO so UDP pacing reflects real MTU-sized datagrams.
            if shutil.which("ethtool"):
                self._run(
                    "ip", "netns", "exec", ns, "ethtool", "-K", dev, "gso", "off", "gro", "off", "tso", "off",
                    check=False,
                )

    def apply_netem(self, rtt_ms: float, loss_pct: float) -> None:
        half_delay = rtt_ms / 2.0
        for ns, dev in ((self.ns_cli, self.veth_cli), (self.ns_srv, self.veth_srv)):
            if rtt_ms <= 0 and loss_pct <= 0:
                self._run("ip", "netns", "exec", ns, "tc", "qdisc", "del", "dev", dev, "root", check=False)
            else:
                args = ["ip", "netns", "exec", ns, "tc", "qdisc", "replace", "dev", dev, "root", "netem"]
                if half_delay > 0:
                    args += ["delay", f"{half_delay:.2f}ms"]
                if loss_pct > 0:
                    args += ["loss", f"{loss_pct:.2f}%"]
                # Generous packet limit to avoid artificial netem tail-drop separate from configured loss.
                args += ["limit", "10000"]
                self._run(*args)

    def exec_popen(self, ns: str, cmd: list[str], **kwargs: Any) -> subprocess.Popen[Any]:
        return subprocess.Popen(["ip", "netns", "exec", ns] + cmd, **kwargs)

    def exec_run(self, ns: str, cmd: list[str], timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["ip", "netns", "exec", ns] + cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def teardown(self) -> None:
        if not self._active:
            return
        self._active = False
        for ns in (self.ns_cli, self.ns_srv):
            subprocess.run(["ip", "netns", "del", ns], capture_output=True)


# ---------------------------------------------------------------------------
# Helper Subprocess Scripts Run Inside Namespaces
# ---------------------------------------------------------------------------

BULK_SERVER_CODE = r"""
import hashlib, socket, struct, sys, threading

port = int(sys.argv[1])
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(64)
CHUNK = bytes((i * 29 + 13) % 256 for i in range(65536))

def handle(c):
    try:
        c.settimeout(60)
        cmd = c.recv(1)
        if cmd == b"P":
            c.sendall(b"P")
            while True:
                d = c.recv(1)
                if not d: break
                c.sendall(d)
        elif cmd == b"D":
            raw = b""
            while len(raw) < 8:
                r = c.recv(8 - len(raw))
                if not r: return
                raw += r
            total = struct.unpack(">Q", raw)[0]
            sent = 0
            while sent < total:
                n = min(len(CHUNK), total - sent)
                c.sendall(CHUNK[:n])
                sent += n
        elif cmd == b"U":
            raw = b""
            while len(raw) < 8:
                r = c.recv(8 - len(raw))
                if not r: return
                raw += r
            total = struct.unpack(">Q", raw)[0]
            h = hashlib.sha256()
            got = 0
            while got < total:
                d = c.recv(min(262144, total - got))
                if not d: break
                h.update(d)
                got += len(d)
            c.sendall(struct.pack(">Q", got) + h.digest())
    except OSError:
        pass
    finally:
        c.close()

while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"""

CLIENT_DRIVER_CODE = r"""
import hashlib, json, socket, struct, sys, threading, time

socks_port = int(sys.argv[1])
bulk_port = int(sys.argv[2])
dl_bytes = int(sys.argv[3])
ul_bytes = int(sys.argv[4])

def socks_connect():
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=20)
    s.settimeout(60)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", bulk_port))
    resp = s.recv(10)
    assert len(resp) >= 2 and resp[1] == 0, f"socks resp {resp.hex()}"
    return s

def ping_rtt(count=5):
    try:
        s = socks_connect()
        s.sendall(b"P")
        assert s.recv(1) == b"P"
        vals = []
        for _ in range(count):
            t0 = time.monotonic()
            s.sendall(b"p")
            assert s.recv(1) == b"p"
            vals.append((time.monotonic() - t0) * 1000.0)
        s.close()
        vals.sort()
        return vals[len(vals) // 2]
    except Exception:
        return None

# Wait for SOCKS5 listener
for _ in range(150):
    try:
        p = socket.create_connection(("127.0.0.1", socks_port), timeout=0.2)
        p.close()
        break
    except OSError:
        time.sleep(0.1)
time.sleep(0.3)

idle_rtt = ping_rtt(5)
time.sleep(0.15)

loaded = {}
def loaded_probe():
    time.sleep(0.8)
    loaded["rtt"] = ping_rtt(5)

dl_mbps = 0.0
dl_got = 0
dl_dt = 0.0
dl_sha_ok = True
dl_t0 = None
dl_t1 = None
if dl_bytes > 0:
    loaded_thread = threading.Thread(target=loaded_probe, daemon=True)
    loaded_thread.start()
    s = socks_connect()
    dl_t0 = time.time()
    t0 = time.monotonic()
    s.sendall(b"D" + struct.pack(">Q", dl_bytes))
    h_got = hashlib.sha256()
    while dl_got < dl_bytes:
        d = s.recv(262144)
        if not d: break
        h_got.update(d)
        dl_got += len(d)
    dl_dt = max(time.monotonic() - t0, 1e-6)
    dl_t1 = time.time()
    s.close()
    loaded_thread.join(timeout=8.0)
    dl_mbps = dl_got * 8.0 / dl_dt / 1e6
    # Expected hash of repeating 65536B pattern
    chunk = bytes((i * 29 + 13) % 256 for i in range(65536))
    h_exp = hashlib.sha256()
    rem = dl_bytes
    while rem > 0:
        n = min(len(chunk), rem)
        h_exp.update(chunk[:n])
        rem -= n
    dl_sha_ok = (dl_got == dl_bytes and h_got.digest() == h_exp.digest())

time.sleep(0.2)

ul_mbps = 0.0
ul_got = 0
ul_dt = 0.0
ul_sha_ok = True
ul_t0 = None
ul_t1 = None
if ul_bytes > 0:
    chunk = bytes((i * 17 + 3) % 256 for i in range(65536))
    h_exp = hashlib.sha256()
    s = socks_connect()
    ul_t0 = time.time()
    t0 = time.monotonic()
    s.sendall(b"U" + struct.pack(">Q", ul_bytes))
    sent = 0
    while sent < ul_bytes:
        n = min(len(chunk), ul_bytes - sent)
        s.sendall(chunk[:n])
        h_exp.update(chunk[:n])
        sent += n
    resp = b""
    while len(resp) < 40:
        r = s.recv(40 - len(resp))
        if not r: break
        resp += r
    ul_dt = max(time.monotonic() - t0, 1e-6)
    ul_t1 = time.time()
    s.close()
    if len(resp) == 40:
        ul_got = struct.unpack(">Q", resp[:8])[0]
        ul_sha_ok = (ul_got == ul_bytes and resp[8:] == h_exp.digest())
    else:
        ul_sha_ok = False
    ul_mbps = ul_got * 8.0 / ul_dt / 1e6

print(json.dumps({
    "dl_bytes": dl_got,
    "dl_sec": round(dl_dt, 3),
    "dl_mbps": round(dl_mbps, 3),
    "dl_sha_ok": dl_sha_ok,
    "dl_t0": dl_t0,
    "dl_t1": dl_t1,
    "ul_bytes": ul_got,
    "ul_sec": round(ul_dt, 3),
    "ul_mbps": round(ul_mbps, 3),
    "ul_sha_ok": ul_sha_ok,
    "ul_t0": ul_t0,
    "ul_t1": ul_t1,
    "idle_rtt_ms": None if idle_rtt is None else round(idle_rtt, 2),
    "loaded_rtt_ms": None if loaded.get("rtt") is None else round(loaded["rtt"], 2),
}))
"""


# ---------------------------------------------------------------------------
# Single Benchmark / Interop Cell Execution
# ---------------------------------------------------------------------------


def build_hy2_configs(
    srv_port: int,
    socks_port: int,
    mbps: int,
    cert: str,
    key: str,
    use_obfs: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    srv_in: dict[str, Any] = {
        "type": "hysteria2",
        "tag": "hy2-in",
        "listen": SRV_IP,
        "listen_port": srv_port,
        "up_mbps": mbps,
        "down_mbps": mbps,
        "users": [{"password": "p0-brutal-password"}],
        "tls": {
            "enabled": True,
            "server_name": "localhost",
            "certificate_path": cert,
            "key_path": key,
        },
    }
    cli_out: dict[str, Any] = {
        "type": "hysteria2",
        "tag": "hy2-out",
        "server": SRV_IP,
        "server_port": srv_port,
        "up_mbps": mbps,
        "down_mbps": mbps,
        "password": "p0-brutal-password",
        "tls": {
            "enabled": True,
            "server_name": "localhost",
            "insecure": True,
        },
    }
    if use_obfs:
        obfs = {"type": "salamander", "password": "p0-obfs-password"}
        srv_in["obfs"] = obfs
        cli_out["obfs"] = obfs

    srv_cfg = {
        "log": {"level": "warn"},
        "inbounds": [srv_in],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }
    cli_cfg = {
        "log": {"level": "warn"},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }
        ],
        "outbounds": [cli_out, {"type": "direct", "tag": "direct"}],
        "route": {"final": "hy2-out"},
    }
    return srv_cfg, cli_cfg


def run_netem_cell(
    netns: NetnsPair,
    workdir: str,
    cert: str,
    key: str,
    label: str,
    server_bin: str,
    client_bin: str,
    mbps: int,
    loss_pct: float,
    rtt_ms: float,
    dl_bytes: int,
    ul_bytes: int,
    use_obfs: bool = False,
) -> dict[str, Any]:
    srv_port = 18443
    socks_port = 11080
    bulk_port = 19090

    netns.apply_netem(rtt_ms, loss_pct)
    srv_cfg, cli_cfg = build_hy2_configs(srv_port, socks_port, mbps, cert, key, use_obfs=use_obfs)
    safe = label.replace("/", "_").replace(" ", "_")
    sp = os.path.join(workdir, f"{safe}_srv.json")
    cp = os.path.join(workdir, f"{safe}_cli.json")
    pcap_path = os.path.join(workdir, f"{safe}.pcap")
    with open(sp, "w", encoding="utf-8") as f:
        json.dump(srv_cfg, f)
    with open(cp, "w", encoding="utf-8") as f:
        json.dump(cli_cfg, f)

    srv_log = open(os.path.join(workdir, f"{safe}_srv.log"), "w", encoding="utf-8")
    cli_log = open(os.path.join(workdir, f"{safe}_cli.log"), "w", encoding="utf-8")
    srv_cc_stats_path = os.path.join(workdir, f"{safe}_srv_cc_stats.jsonl")
    cli_cc_stats_path = os.path.join(workdir, f"{safe}_cli_cc_stats.jsonl")
    for p in (srv_cc_stats_path, cli_cc_stats_path):
        try:
            os.remove(p)
        except OSError:
            pass
    srv_env = os.environ.copy()
    srv_env["SINGBOX_HY2_CC_STATS_PATH"] = srv_cc_stats_path
    cli_env = os.environ.copy()
    cli_env["SINGBOX_HY2_CC_STATS_PATH"] = cli_cc_stats_path

    bulk_proc = netns.exec_popen(
        netns.ns_srv, [sys.executable, "-c", BULK_SERVER_CODE, str(bulk_port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    tcpdump_bin = shutil.which("tcpdump")
    if not tcpdump_bin:
        raise RuntimeError("tcpdump is required for phase-isolated pcap pacing/burst verification")
    tcpdump_proc = netns.exec_popen(
        netns.ns_srv,
        [tcpdump_bin, "-U", "-i", netns.veth_srv, "-n", "-s", "96", "-w", pcap_path, "udp", "port", str(srv_port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    srv_proc = netns.exec_popen(
        netns.ns_srv, [server_bin, "run", "-c", sp],
        stdout=srv_log, stderr=subprocess.STDOUT, env=srv_env,
    )
    time.sleep(0.4)
    cli_proc = netns.exec_popen(
        netns.ns_cli, [client_bin, "run", "-c", cp],
        stdout=cli_log, stderr=subprocess.STDOUT, env=cli_env,
    )

    try:
        driver = netns.exec_run(
            netns.ns_cli,
            [sys.executable, "-c", CLIENT_DRIVER_CODE, str(socks_port), str(bulk_port), str(dl_bytes), str(ul_bytes)],
            timeout=120.0,
        )
        if driver.returncode != 0:
            raise RuntimeError(f"driver rc={driver.returncode} stderr={driver.stderr.strip()}")
        m = json.loads(driver.stdout.strip())
    finally:
        for p in (cli_proc, srv_proc, bulk_proc):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        if tcpdump_proc is not None and tcpdump_proc.poll() is None:
            # Wait for tcpdump -U pcap file size to stabilize after traffic generators exit
            # (up to 300ms) instead of a blind fixed sleep, then stop cleanly via SIGINT.
            prev_sz = -1
            stable_ticks = 0
            for _ in range(12):
                cur_sz = os.path.getsize(pcap_path) if os.path.exists(pcap_path) else -1
                if cur_sz > 0 and cur_sz == prev_sz:
                    stable_ticks += 1
                    if stable_ticks >= 2:
                        break
                else:
                    stable_ticks = 0
                prev_sz = cur_sz
                time.sleep(0.025)
            tcpdump_proc.send_signal(signal.SIGINT)
            try:
                tcpdump_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                tcpdump_proc.kill()
                tcpdump_proc.wait(timeout=2)
        srv_log.close()
        cli_log.close()

    pcap_dl = (
        parse_pcap_udp_stats(
            pcap_path,
            SRV_IP,
            rtt_ms=max(rtt_ms, 5.0),
            phase_start=m.get("dl_t0"),
            phase_end=m.get("dl_t1"),
        )
        if dl_bytes > 0
        else {}
    )
    pcap_ul = (
        parse_pcap_udp_stats(
            pcap_path,
            CLI_IP,
            rtt_ms=max(rtt_ms, 5.0),
            phase_start=m.get("ul_t0"),
            phase_end=m.get("ul_t1"),
        )
        if ul_bytes > 0
        else {}
    )
    cc_dl = (
        parse_cc_stats_jsonl(
            srv_cc_stats_path,
            role="server",
            phase_start=m.get("dl_t0"),
            phase_end=m.get("dl_t1"),
        )
        if dl_bytes > 0
        else {}
    )
    cc_ul = (
        parse_cc_stats_jsonl(
            cli_cc_stats_path,
            role="client",
            phase_start=m.get("ul_t0"),
            phase_end=m.get("ul_t1"),
        )
        if ul_bytes > 0
        else {}
    )
    ack_rate = max(0.8, 1.0 - (loss_pct / 100.0))
    comp = 1.0 / ack_rate
    rtt_eff = max(rtt_ms / 1000.0, 0.001)
    cwnd_theory = max(4 * MTU, int(2.0 * (mbps * 1e6 / 8.0) * rtt_eff * comp))
    max_burst_limit = compute_max_10ms_burst_limit_bytes(mbps, loss_pct)
    wire_overhead = round(pcap_dl.get("wire_bytes", 0) / max(m["dl_bytes"], 1), 3) if dl_bytes > 0 else None
    ul_wire_overhead = round(pcap_ul.get("wire_bytes", 0) / max(m["ul_bytes"], 1), 3) if ul_bytes > 0 else None

    result = {
        "label": label,
        "target_mbps": mbps,
        "loss_pct": loss_pct,
        "rtt_ms": rtt_ms,
        "obfs": "salamander" if use_obfs else "none",
        "dl_bytes": m["dl_bytes"],
        "dl_mbps": m["dl_mbps"],
        "dl_ratio": round(m["dl_mbps"] / max(mbps, 1e-6), 3),
        "dl_sha_ok": m["dl_sha_ok"],
        "ul_bytes": m["ul_bytes"],
        "ul_mbps": m["ul_mbps"],
        "ul_ratio": round(m["ul_mbps"] / max(mbps, 1e-6), 3) if ul_bytes > 0 else None,
        "ul_sha_ok": m["ul_sha_ok"],
        "wire_overhead_ratio": wire_overhead,
        "ul_wire_overhead_ratio": ul_wire_overhead,
        "expected_wire_mbps": round(mbps * comp, 3),
        "pacing_mean_100ms_mbps": pcap_dl.get("mean_100ms_wire_mbps"),
        "pacing_p95_100ms_mbps": pcap_dl.get("p95_100ms_wire_mbps"),
        "pacing_max_100ms_mbps": pcap_dl.get("max_100ms_wire_mbps"),
        "ul_pacing_mean_100ms_mbps": pcap_ul.get("mean_100ms_wire_mbps"),
        "max_10ms_burst_bytes": pcap_dl.get("max_10ms_burst_bytes"),
        "max_10ms_burst_limit_bytes": max_burst_limit,
        "cwnd_theory_bytes": cwnd_theory,
        "cwnd_source": "controller_stats" if cc_dl.get("median_cwnd_bytes") else "unavailable",
        "cwnd_controller_bytes": cc_dl.get("median_cwnd_bytes"),
        "cwnd_controller_rtt_ms": cc_dl.get("median_rtt_ms"),
        "cwnd_controller_samples": cc_dl.get("samples", 0),
        "ul_cwnd_controller_bytes": cc_ul.get("median_cwnd_bytes"),
        "ul_cwnd_controller_rtt_ms": cc_ul.get("median_rtt_ms"),
        "ul_cwnd_controller_samples": cc_ul.get("samples", 0),
        "est_rtt_flight_bytes": pcap_dl.get("median_rtt_flight_bytes"),
        "idle_rtt_ms": m["idle_rtt_ms"],
        "loaded_rtt_ms": m["loaded_rtt_ms"],
    }
    try:
        os.remove(pcap_path)
    except OSError:
        pass
    return result


# ---------------------------------------------------------------------------
# Quantitative Acceptance Gate Evaluator (spec §3.2)
# ---------------------------------------------------------------------------


def evaluate_gates(
    matrix_results: list[dict[str, Any]],
    control_results: list[dict[str, Any]],
    interop_results: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Enforce all spec §3.2 quantitative acceptance gates (AND, zero silent skips).

    - Validates upstream baseline rows (`dl_sha_ok` / `ul_sha_ok` / non-zero bytes & throughput)
      and rejects missing or broken upstream baselines loudly (never silent-skipping relative gates).
    - Enforces `cwnd_alignment` strictly against real controller `cwnd` (`cwnd_controller_bytes` /
      `ul_cwnd_controller_bytes` from `SINGBOX_HY2_CC_STATS_PATH`), with NO silent fallback to pcap flight.
    """
    failures: list[dict[str, Any]] = []

    by_key: dict[tuple[str, int, float, float], dict[str, Any]] = {}
    for r in matrix_results:
        engine = r["engine"]
        by_key[(engine, r["target_mbps"], r["loss_pct"], r["rtt_ms"])] = r

    # 0) Validate every upstream matrix row directly (integrity + non-zero payload)
    for r in matrix_results:
        if r["engine"] != "upstream":
            continue
        if not r.get("dl_sha_ok") or r.get("dl_bytes", 1) <= 0 or r.get("dl_mbps", 0) <= 0:
            failures.append({
                "gate": "upstream_integrity",
                "cell": r["label"],
                "reason": (
                    f"upstream dl invalid (dl_bytes={r.get('dl_bytes')}, "
                    f"dl_mbps={r.get('dl_mbps')}, dl_sha_ok={r.get('dl_sha_ok')})"
                ),
            })
        if r.get("ul_sha_ok") is False:
            failures.append({
                "gate": "upstream_integrity",
                "cell": r["label"],
                "reason": (
                    f"upstream ul SHA-256 mismatch (ul_bytes={r.get('ul_bytes')}, "
                    f"ul_mbps={r.get('ul_mbps')}, ul_sha_ok=False)"
                ),
            })

    # 1) Matrix gates per (rate, loss, rtt)
    for r in matrix_results:
        if r["engine"] != "rust":
            continue
        rate = r["target_mbps"]
        loss = r["loss_pct"]
        rtt = r["rtt_ms"]
        up = by_key.get(("upstream", rate, loss, rtt))
        has_ul = bool(
            r.get("ul_bytes", 1 if r.get("ul_mbps", 0) > 0 or r.get("ul_ratio") is not None else 0)
        ) or (r.get("ul_sha_ok") is False)

        if (
            not r.get("dl_sha_ok")
            or r.get("dl_bytes", 1) <= 0
            or r.get("dl_mbps", 0) <= 0
            or not r.get("ul_sha_ok")
        ):
            failures.append({
                "gate": "integrity",
                "cell": r["label"],
                "reason": (
                    f"rust integrity/zero-byte failure (dl_bytes={r.get('dl_bytes')}, "
                    f"dl_sha_ok={r.get('dl_sha_ok')}, ul_sha_ok={r.get('ul_sha_ok')})"
                ),
            })

        # Upstream baseline must exist and be valid; relative gates must NEVER silent-skip.
        up_dl_valid = False
        up_ul_valid = False
        if up is None:
            failures.append({
                "gate": "upstream_baseline_missing",
                "cell": r["label"],
                "reason": f"missing upstream baseline row for ({rate}M, loss={loss:g}%, rtt={rtt:g}ms)",
            })
        else:
            if up.get("dl_sha_ok") and up.get("dl_bytes", 1) > 0 and up.get("dl_mbps", 0) > 0:
                up_dl_valid = True
            else:
                failures.append({
                    "gate": "upstream_baseline_invalid",
                    "cell": r["label"],
                    "reason": (
                        f"upstream dl baseline invalid for relative gate "
                        f"(dl_bytes={up.get('dl_bytes')}, dl_mbps={up.get('dl_mbps')}, dl_sha_ok={up.get('dl_sha_ok')})"
                    ),
                })
            if has_ul:
                if up.get("ul_sha_ok") and up.get("ul_bytes", 1) > 0 and up.get("ul_mbps", 0) > 0:
                    up_ul_valid = True
                else:
                    failures.append({
                        "gate": "upstream_baseline_invalid",
                        "cell": r["label"],
                        "reason": (
                            f"upstream ul baseline invalid for relative gate "
                            f"(ul_bytes={up.get('ul_bytes')}, ul_mbps={up.get('ul_mbps')}, ul_sha_ok={up.get('ul_sha_ok')})"
                        ),
                    })

        # 1a) Download goodput gates
        if loss == 0.0:
            if r["dl_mbps"] < 0.90 * rate:
                failures.append({
                    "gate": "goodput_0pct_floor",
                    "cell": r["label"],
                    "reason": f"rust dl {r['dl_mbps']} < 0.90 * {rate}",
                })
            if up_dl_valid:
                delta = (r["dl_mbps"] - up["dl_mbps"]) / up["dl_mbps"]
                if abs(delta) > 0.10:
                    failures.append({
                        "gate": "goodput_0pct_vs_upstream",
                        "cell": r["label"],
                        "reason": f"rust dl {r['dl_mbps']} vs upstream {up['dl_mbps']} (delta {delta:+.1%}, limit ±10%)",
                    })
        else:
            if up_dl_valid and r["dl_mbps"] < 0.85 * up["dl_mbps"]:
                failures.append({
                    "gate": "goodput_loss_vs_upstream",
                    "cell": r["label"],
                    "reason": f"rust dl {r['dl_mbps']} < 0.85 * upstream {up['dl_mbps']}",
                })
            if loss == 5.0:
                r0 = by_key.get(("rust", rate, 0.0, rtt))
                if r0 and r0["dl_mbps"] > 0 and r["dl_mbps"] < 0.85 * r0["dl_mbps"]:
                    failures.append({
                        "gate": "goodput_5pct_retention",
                        "cell": r["label"],
                        "reason": f"5% loss dl {r['dl_mbps']} < 0.85 * 0% loss {r0['dl_mbps']}",
                    })

        # 1b) Upload goodput gates (spec §3.2)
        if has_ul:
            if loss == 0.0:
                if r["ul_mbps"] < 0.90 * rate:
                    failures.append({
                        "gate": "ul_goodput_0pct_floor",
                        "cell": r["label"],
                        "reason": f"rust ul {r['ul_mbps']} < 0.90 * {rate}",
                    })
                if up_ul_valid:
                    ul_delta = (r["ul_mbps"] - up["ul_mbps"]) / up["ul_mbps"]
                    if abs(ul_delta) > 0.10:
                        failures.append({
                            "gate": "ul_goodput_0pct_vs_upstream",
                            "cell": r["label"],
                            "reason": f"rust ul {r['ul_mbps']} vs upstream {up['ul_mbps']} (delta {ul_delta:+.1%}, limit ±10%)",
                        })
            else:
                if up_ul_valid and r["ul_mbps"] < 0.85 * up["ul_mbps"]:
                    failures.append({
                        "gate": "ul_goodput_loss_vs_upstream",
                        "cell": r["label"],
                        "reason": f"rust ul {r['ul_mbps']} < 0.85 * upstream {up['ul_mbps']}",
                    })
                if loss == 5.0:
                    r0 = by_key.get(("rust", rate, 0.0, rtt))
                    if r0 and r0.get("ul_mbps", 0) > 0 and r["ul_mbps"] < 0.85 * r0["ul_mbps"]:
                        failures.append({
                            "gate": "ul_goodput_5pct_retention",
                            "cell": r["label"],
                            "reason": f"5% loss ul {r['ul_mbps']} < 0.85 * 0% loss {r0['ul_mbps']}",
                        })

        # 1c) Pacing smoothness: spec §3.2 strict <= 1.05 * (rate * comp); never silent-skip missing pcap
        pacing_mean = r.get("pacing_mean_100ms_mbps")
        exp_wire = r.get("expected_wire_mbps", rate)
        if pacing_mean is None:
            failures.append({
                "gate": "pcap_missing",
                "cell": r["label"],
                "reason": "missing pcap pacing_mean_100ms_mbps (tcpdump capture required; silent skip disallowed)",
            })
        elif pacing_mean > 1.05 * exp_wire:
            failures.append({
                "gate": "pacing_overshoot",
                "cell": r["label"],
                "reason": f"mean 100ms wire rate {pacing_mean} Mbps > 1.05 * expected {exp_wire} Mbps",
            })

        ul_pacing_mean = r.get("ul_pacing_mean_100ms_mbps")
        if has_ul and ul_pacing_mean is not None and ul_pacing_mean > 1.05 * exp_wire:
            failures.append({
                "gate": "ul_pacing_overshoot",
                "cell": r["label"],
                "reason": f"upload mean 100ms wire rate {ul_pacing_mean} Mbps > 1.05 * expected {exp_wire} Mbps",
            })

        # 1d) Instantaneous burst ceiling: max_10ms_burst_bytes <= max_burst
        max_burst = r.get("max_10ms_burst_bytes")
        burst_limit = r.get("max_10ms_burst_limit_bytes") or compute_max_10ms_burst_limit_bytes(rate, loss)
        if max_burst is None:
            failures.append({
                "gate": "max_burst_missing",
                "cell": r["label"],
                "reason": "missing pcap max_10ms_burst_bytes (silent skip disallowed)",
            })
        elif max_burst > burst_limit:
            failures.append({
                "gate": "max_burst",
                "cell": r["label"],
                "reason": f"max 10ms burst {max_burst}B > limit {burst_limit}B",
            })

        # 1e) Real controller cwnd alignment: spec §3.2 steady-state `conn.stats().path.cwnd`
        #     (exported via `SINGBOX_HY2_CC_STATS_PATH`) within ±15% of 2*(rate/8)*rtt/ack_rate.
        #     NO silent fallback to pcap flight proxy (an oversized window() must be caught).
        cwnd_theory = r.get("cwnd_theory_bytes")
        cwnd_obs = r.get("cwnd_controller_bytes")
        if rtt > 0:
            if not cwnd_theory or cwnd_obs is None or cwnd_obs <= 0:
                failures.append({
                    "gate": "cwnd_stats_missing",
                    "cell": r["label"],
                    "reason": (
                        f"missing real controller cwnd stats "
                        f"(cwnd_controller_bytes={cwnd_obs}, theory={cwnd_theory})"
                    ),
                })
            else:
                cwnd_err = abs(cwnd_obs - cwnd_theory) / cwnd_theory
                if cwnd_err > 0.15:
                    failures.append({
                        "gate": "cwnd_alignment",
                        "cell": r["label"],
                        "reason": f"controller cwnd {cwnd_obs}B vs theory {cwnd_theory}B (err {cwnd_err:.1%}, limit ±15%)",
                    })
            if has_ul:
                ul_cwnd_obs = r.get("ul_cwnd_controller_bytes")
                if not cwnd_theory or ul_cwnd_obs is None or ul_cwnd_obs <= 0:
                    failures.append({
                        "gate": "ul_cwnd_stats_missing",
                        "cell": r["label"],
                        "reason": (
                            f"missing real upload controller cwnd stats "
                            f"(ul_cwnd_controller_bytes={ul_cwnd_obs}, theory={cwnd_theory})"
                        ),
                    })
                else:
                    ul_cwnd_err = abs(ul_cwnd_obs - cwnd_theory) / cwnd_theory
                    if ul_cwnd_err > 0.15:
                        failures.append({
                            "gate": "ul_cwnd_alignment",
                            "cell": r["label"],
                            "reason": (
                                f"upload controller cwnd {ul_cwnd_obs}B vs theory {cwnd_theory}B "
                                f"(err {ul_cwnd_err:.1%}, limit ±15%)"
                            ),
                        })

        # 1f) Bufferbloat RTT gate: loaded_rtt_ms must not spike abnormally above idle/netem RTT
        idle_rtt = r.get("idle_rtt_ms")
        loaded_rtt = r.get("loaded_rtt_ms")
        if idle_rtt is None or loaded_rtt is None:
            failures.append({
                "gate": "bufferbloat_rtt_missing",
                "cell": r["label"],
                "reason": f"missing RTT telemetry (idle_rtt_ms={idle_rtt}, loaded_rtt_ms={loaded_rtt})",
            })
        else:
            rtt_ceiling = max(idle_rtt, rtt) * 1.5 + 25.0
            if loaded_rtt > rtt_ceiling:
                failures.append({
                    "gate": "bufferbloat_rtt",
                    "cell": r["label"],
                    "reason": f"loaded_rtt_ms {loaded_rtt:.2f}ms > ceiling {rtt_ceiling:.2f}ms (idle={idle_rtt:.2f}ms, netem={rtt}ms)",
                })

    # 2) Control grid (0ms / 0% low rates: 1, 5, 10 Mbps -> [0.90, 1.10] * target + integrity + pacing/burst)
    for r in control_results:
        if r["engine"] == "upstream":
            if not r.get("dl_sha_ok") or r.get("dl_bytes", 1) <= 0 or r.get("dl_mbps", 0) <= 0:
                failures.append({
                    "gate": "upstream_integrity",
                    "cell": r["label"],
                    "reason": (
                        f"upstream 0ms control cell invalid (dl_bytes={r.get('dl_bytes')}, "
                        f"dl_mbps={r.get('dl_mbps')}, dl_sha_ok={r.get('dl_sha_ok')})"
                    ),
                })
            continue
        if r["engine"] != "rust":
            continue
        rate = r["target_mbps"]
        if not r.get("dl_sha_ok") or r.get("dl_bytes", 1) <= 0 or r.get("dl_mbps", 0) <= 0:
            failures.append({
                "gate": "integrity",
                "cell": r["label"],
                "reason": (
                    f"rust 0ms control cell integrity/zero-byte failure "
                    f"(dl_bytes={r.get('dl_bytes')}, dl_mbps={r.get('dl_mbps')}, dl_sha_ok={r.get('dl_sha_ok')})"
                ),
            })
        if not (0.90 * rate <= r["dl_mbps"] <= 1.10 * rate):
            failures.append({
                "gate": "control_0ms_pacing",
                "cell": r["label"],
                "reason": f"0ms/0% goodput {r['dl_mbps']} outside [{0.90*rate:.2f}, {1.10*rate:.2f}] Mbps",
            })
        pacing_mean = r.get("pacing_mean_100ms_mbps")
        exp_wire = r.get("expected_wire_mbps", rate)
        if pacing_mean is None:
            failures.append({
                "gate": "pcap_missing",
                "cell": r["label"],
                "reason": "missing pcap pacing_mean_100ms_mbps on 0ms control cell",
            })
        elif pacing_mean > 1.05 * exp_wire:
            failures.append({
                "gate": "control_0ms_pacing_overshoot",
                "cell": r["label"],
                "reason": f"0ms/0% mean 100ms wire rate {pacing_mean} Mbps > 1.05 * expected {exp_wire} Mbps",
            })
        max_burst = r.get("max_10ms_burst_bytes")
        burst_limit = r.get("max_10ms_burst_limit_bytes") or compute_max_10ms_burst_limit_bytes(rate, 0.0)
        if max_burst is None:
            failures.append({
                "gate": "max_burst_missing",
                "cell": r["label"],
                "reason": "missing pcap max_10ms_burst_bytes on 0ms control cell",
            })
        elif max_burst > burst_limit:
            failures.append({
                "gate": "control_0ms_max_burst",
                "cell": r["label"],
                "reason": f"0ms/0% max 10ms burst {max_burst}B > limit {burst_limit}B",
            })

    # 3) Bidirectional real-UDP hy2 interop
    for r in interop_results:
        if not r["dl_sha_ok"] or not r["ul_sha_ok"] or r["dl_mbps"] <= 0 or r["ul_mbps"] <= 0:
            failures.append({
                "gate": "hy2_bidirectional_interop",
                "cell": r["label"],
                "reason": f"interop failed: dl={r['dl_mbps']}Mbps (ok={r['dl_sha_ok']}), ul={r['ul_mbps']}Mbps (ok={r['ul_sha_ok']})",
            })

    return failures


# ---------------------------------------------------------------------------
# Offline Self-Test (--selftest): Synthetic Pcap + All §3.2 Gate Oracles
# ---------------------------------------------------------------------------


def _build_eth_ipv4_udp_frame(src_ip: str, dst_ip: str, udp_payload_len: int) -> bytes:
    eth = b"\x00" * 12 + b"\x08\x00"
    udp_len = 8 + udp_payload_len
    ip_total_len = 20 + udp_len
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_total_len, 0, 0, 64, 17, 0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    udp = struct.pack("!HHHH", 18443, 50000, udp_len, 0)
    return eth + ip + udp


def _write_synthetic_pcap(path: str, packets: list[tuple[float, str, str, int]]) -> None:
    with open(path, "wb") as f:
        # Little-endian microsecond pcap header, LINKTYPE_ETHERNET (1)
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 96, 1))
        for ts, src_ip, dst_ip, quic_len in packets:
            hdr_bytes = _build_eth_ipv4_udp_frame(src_ip, dst_ip, quic_len)
            orig_len = len(hdr_bytes) + quic_len
            incl = hdr_bytes[:96]
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(incl), orig_len))
            f.write(incl)


def run_selftest() -> int:
    """Run local offline self-tests for phase-isolated pcap parsing and every §3.2 gate."""
    checks: list[str] = []

    # 1) Synthetic pcap test: verify upload ACK window does NOT dilute download pacing/flight/overhead
    base_t = 1700000000.0
    rate_mbps = 20.0
    rtt_ms = 50.0
    pkt_size = 1200
    # 20 Mbps = 2,500,000 B/s -> 1 packet every 0.00048s for 3.6s download
    pkt_interval = pkt_size / (rate_mbps * 1e6 / 8.0)
    pkts: list[tuple[float, str, str, int]] = []
    # Idle ping phase before dl_t0
    for i in range(6):
        pkts.append((base_t + i * 0.05, SRV_IP, CLI_IP, 48))
    dl_t0 = base_t + 0.5
    t = dl_t0
    dl_end = dl_t0 + 3.6
    while t < dl_end:
        pkts.append((t, SRV_IP, CLI_IP, pkt_size))
        t += pkt_interval
    dl_t1 = dl_end
    # Upload phase: 2.0s where SRV_IP only sends tiny 40B ACKs every 20ms (would dilute un-isolated stats!)
    ul_t0 = dl_t1 + 0.2
    t = ul_t0
    ul_end = ul_t0 + 2.0
    while t < ul_end:
        pkts.append((t, CLI_IP, SRV_IP, pkt_size))
        if int((t - ul_t0) / pkt_interval) % 40 == 0:
            pkts.append((t + 0.001, SRV_IP, CLI_IP, 40))
        t += pkt_interval
    ul_t1 = ul_end

    with tempfile.TemporaryDirectory(prefix="hy2-selftest-") as td:
        pcap_p = os.path.join(td, "synth.pcap")
        _write_synthetic_pcap(pcap_p, pkts)
        # Un-isolated (legacy bug) vs phase-isolated
        legacy_mixed = parse_pcap_udp_stats(pcap_p, SRV_IP, rtt_ms=rtt_ms)
        isolated_dl = parse_pcap_udp_stats(pcap_p, SRV_IP, rtt_ms=rtt_ms, phase_start=dl_t0, phase_end=dl_t1)
        isolated_ul = parse_pcap_udp_stats(pcap_p, CLI_IP, rtt_ms=rtt_ms, phase_start=ul_t0, phase_end=ul_t1)

        assert legacy_mixed["mean_100ms_wire_mbps"] < 16.0, (
            f"expected legacy un-isolated window to be diluted by upload ACKs, got {legacy_mixed}"
        )
        assert 19.5 <= isolated_dl["mean_100ms_wire_mbps"] <= 20.5, f"isolated dl pacing wrong: {isolated_dl}"
        assert 19.5 <= isolated_ul["mean_100ms_wire_mbps"] <= 20.5, f"isolated ul pacing wrong: {isolated_ul}"
        expected_flight = int((rate_mbps * 1e6 / 8.0) * (rtt_ms / 1000.0))  # 125,000 B
        assert abs(isolated_dl["median_rtt_flight_bytes"] - expected_flight) / expected_flight <= 0.03, (
            f"isolated RTT flight wrong: {isolated_dl['median_rtt_flight_bytes']} vs {expected_flight}"
        )
        assert isolated_dl["max_10ms_burst_bytes"] <= compute_max_10ms_burst_limit_bytes(rate_mbps, 0.0), (
            f"steady burst exceeded limit: {isolated_dl}"
        )
    checks.append(
        f"pcap_phase_isolation: PASS (mixed={legacy_mixed['mean_100ms_wire_mbps']}M diluted vs "
        f"dl={isolated_dl['mean_100ms_wire_mbps']}M ul={isolated_ul['mean_100ms_wire_mbps']}M flight={isolated_dl['median_rtt_flight_bytes']}B)"
    )

    # 2) Controller stats JSONL parser test (P4-1: real Brutal::window() extraction, BBR pre-auth & phase isolation)
    with tempfile.TemporaryDirectory(prefix="hy2-ccstats-selftest-") as td:
        stats_p = os.path.join(td, "cc_stats.jsonl")
        rows = [
            # Pre-auth BBR sample (rate_bps=0) must be ignored
            {"ts": dl_t0 + 0.05, "role": "server", "tag": "hy2-in", "rate_bps": 0, "cwnd_bytes": 12000, "rtt_ms": 50.0, "mtu": 1200},
            # Wrong role sample during dl window must be ignored
            {"ts": dl_t0 + 1.00, "role": "client", "tag": "hy2-out", "rate_bps": 20_000_000, "cwnd_bytes": 999999, "rtt_ms": 50.0, "mtu": 1200},
        ]
        # 20 steady-state server samples during [dl_t0, dl_t1] with real cwnd=252000B
        for i in range(20):
            ts_i = dl_t0 + 0.1 + i * 0.15
            cwnd_i = 120000 if i < 2 else (252000 + (i % 3) * 100)  # early ramp-up trimmed
            rows.append({
                "ts": ts_i, "role": "server", "tag": "hy2-in",
                "rate_bps": 20_000_000, "cwnd_bytes": cwnd_i, "rtt_ms": 50.4, "mtu": 1200,
            })
        # Out-of-phase server sample during upload window must be ignored for download
        rows.append({"ts": ul_t0 + 0.5, "role": "server", "tag": "hy2-in", "rate_bps": 20_000_000, "cwnd_bytes": 900000, "rtt_ms": 50.0, "mtu": 1200})
        # 12 client upload samples during [ul_t0, ul_t1]
        for i in range(12):
            rows.append({
                "ts": ul_t0 + 0.1 + i * 0.15, "role": "client", "tag": "hy2-out",
                "rate_bps": 20_000_000, "cwnd_bytes": 251000, "rtt_ms": 50.2, "mtu": 1200,
            })
        with open(stats_p, "w", encoding="utf-8") as f:
            for row in rows:
                f.write(json.dumps(row) + "\n")
        dl_cc = parse_cc_stats_jsonl(stats_p, role="server", phase_start=dl_t0, phase_end=dl_t1)
        ul_cc = parse_cc_stats_jsonl(stats_p, role="client", phase_start=ul_t0, phase_end=ul_t1)
        assert dl_cc["samples"] >= 10 and 251500 <= dl_cc["median_cwnd_bytes"] <= 252500, f"dl cc stats wrong: {dl_cc}"
        assert ul_cc["samples"] >= 6 and ul_cc["median_cwnd_bytes"] == 251000, f"ul cc stats wrong: {ul_cc}"
    checks.append(
        f"cc_stats_jsonl_parser: PASS (dl_cwnd={dl_cc['median_cwnd_bytes']}B n={dl_cc['samples']}, "
        f"ul_cwnd={ul_cc['median_cwnd_bytes']}B n={ul_cc['samples']})"
    )

    # 3) evaluate_gates positive & negative oracle coverage for EVERY §3.2 gate (incl. P3-1 upstream & P4-1 real cwnd)
    def make_cell(engine: str, rate: int = 20, loss: float = 0.0, rtt: float = 50.0, **overrides: Any) -> dict[str, Any]:
        ack_rate = max(0.8, 1.0 - loss / 100.0)
        comp = 1.0 / ack_rate
        cwnd_theory = max(4 * MTU, int(2.0 * (rate * 1e6 / 8.0) * (rtt / 1000.0) * comp))
        burst_lim = compute_max_10ms_burst_limit_bytes(rate, loss)
        is_rust = engine == "rust"
        base = {
            "engine": engine,
            "label": f"netem-{engine}-{rate}M-l{loss:g}-r{rtt:g}",
            "target_mbps": rate,
            "loss_pct": loss,
            "rtt_ms": rtt,
            "dl_bytes": 10 << 20,
            "dl_mbps": round(rate * 0.96, 3),
            "dl_sha_ok": True,
            "ul_bytes": 8 << 20,
            "ul_mbps": round(rate * 0.95, 3),
            "ul_sha_ok": True,
            "expected_wire_mbps": round(rate * comp, 3),
            "pacing_mean_100ms_mbps": round(rate * comp * 1.01, 3),
            "ul_pacing_mean_100ms_mbps": round(rate * comp * 1.01, 3),
            "max_10ms_burst_bytes": int(burst_lim * 0.8),
            "max_10ms_burst_limit_bytes": burst_lim,
            "cwnd_theory_bytes": cwnd_theory,
            "cwnd_source": "controller_stats" if is_rust else "unavailable",
            "cwnd_controller_bytes": int(cwnd_theory * 1.03) if is_rust else None,
            "ul_cwnd_controller_bytes": int(cwnd_theory * 1.02) if is_rust else None,
            "est_rtt_flight_bytes": int(cwnd_theory / 2),
            "idle_rtt_ms": rtt + 1.0,
            "loaded_rtt_ms": rtt + 6.0,
        }
        base.update(overrides)
        return base

    good_matrix = [
        make_cell("rust", 20, 0.0, 50.0),
        make_cell("upstream", 20, 0.0, 50.0),
        make_cell("rust", 20, 5.0, 50.0, dl_mbps=18.2, ul_mbps=18.0),
        make_cell("upstream", 20, 5.0, 50.0, dl_mbps=18.6, ul_mbps=18.4),
    ]
    good_ctrl = [
        make_cell("rust", 5, 0.0, 0.0, label="ctrl0ms-rust-5M", ul_bytes=0, ul_mbps=0.0, cwnd_controller_bytes=4800, ul_cwnd_controller_bytes=None),
        make_cell("upstream", 5, 0.0, 0.0, label="ctrl0ms-upstream-5M", ul_bytes=0, ul_mbps=0.0),
    ]
    good_interop = [
        {"label": "interop-1", "dl_sha_ok": True, "ul_sha_ok": True, "dl_mbps": 19.0, "ul_mbps": 18.5},
    ]
    assert evaluate_gates(good_matrix, good_ctrl, good_interop) == [], "expected good baseline to pass all gates"
    checks.append("evaluate_gates_positive: PASS (0 failures)")

    # Negative tests: each must fail on the exact expected gate name
    neg_cases = [
        # P4-1 real controller cwnd: catches BOTH undersized (0.8*BDP) AND oversized (2x theory, which pcap proxy missed!) + missing stats (no proxy fallback)
        ("cwnd_alignment", [make_cell("rust", 20, 0.0, 50.0, cwnd_controller_bytes=160000), make_cell("upstream", 20, 0.0, 50.0)]),
        ("cwnd_alignment", [make_cell("rust", 20, 0.0, 50.0, cwnd_controller_bytes=500000), make_cell("upstream", 20, 0.0, 50.0)]),
        ("cwnd_stats_missing", [make_cell("rust", 20, 0.0, 50.0, cwnd_controller_bytes=None, est_rtt_flight_bytes=125000), make_cell("upstream", 20, 0.0, 50.0)]),
        ("ul_cwnd_alignment", [make_cell("rust", 20, 0.0, 50.0, ul_cwnd_controller_bytes=480000), make_cell("upstream", 20, 0.0, 50.0)]),
        ("ul_cwnd_stats_missing", [make_cell("rust", 20, 0.0, 50.0, ul_cwnd_controller_bytes=None), make_cell("upstream", 20, 0.0, 50.0)]),
        # P3-1 upstream integrity & missing/0-byte baseline (must NEVER silent-skip and return [])
        ("upstream_integrity", [make_cell("rust", 20, 0.0, 50.0), make_cell("upstream", 20, 0.0, 50.0, dl_bytes=0, dl_mbps=0.0, dl_sha_ok=False, ul_bytes=0, ul_mbps=0.0, ul_sha_ok=False)]),
        ("upstream_baseline_invalid", [make_cell("rust", 20, 3.0, 50.0), make_cell("upstream", 20, 3.0, 50.0, dl_bytes=0, dl_mbps=0.0, dl_sha_ok=False, ul_bytes=0, ul_mbps=0.0, ul_sha_ok=False)]),
        ("upstream_baseline_missing", [make_cell("rust", 20, 0.0, 50.0)]),
        ("upstream_integrity", [make_cell("rust", 20, 0.0, 50.0), make_cell("upstream", 20, 0.0, 50.0, dl_sha_ok=False)]),
        ("upstream_baseline_invalid", [make_cell("rust", 20, 0.0, 50.0), make_cell("upstream", 20, 0.0, 50.0, ul_bytes=0, ul_mbps=0.0, ul_sha_ok=False)]),
        # Existing pacing / burst / bufferbloat / upload gates
        ("pacing_overshoot", [make_cell("rust", 20, 0.0, 50.0, pacing_mean_100ms_mbps=21.6), make_cell("upstream", 20, 0.0, 50.0)]),
        ("pcap_missing", [make_cell("rust", 20, 0.0, 50.0, pacing_mean_100ms_mbps=None), make_cell("upstream", 20, 0.0, 50.0)]),
        ("max_burst", [make_cell("rust", 20, 0.0, 50.0, max_10ms_burst_bytes=90000), make_cell("upstream", 20, 0.0, 50.0)]),
        ("bufferbloat_rtt", [make_cell("rust", 20, 0.0, 50.0, loaded_rtt_ms=145.0), make_cell("upstream", 20, 0.0, 50.0)]),
        ("ul_goodput_0pct_floor", [make_cell("rust", 20, 0.0, 50.0, ul_mbps=16.0), make_cell("upstream", 20, 0.0, 50.0)]),
        ("ul_goodput_loss_vs_upstream", [make_cell("rust", 20, 3.0, 50.0, ul_mbps=14.0), make_cell("upstream", 20, 3.0, 50.0, ul_mbps=19.0)]),
        ("ul_pacing_overshoot", [make_cell("rust", 20, 0.0, 50.0, ul_pacing_mean_100ms_mbps=21.5), make_cell("upstream", 20, 0.0, 50.0)]),
    ]
    for expected_gate, mat in neg_cases:
        fails = evaluate_gates(mat, good_ctrl, good_interop)
        got_gates = [f["gate"] for f in fails]
        assert fails and expected_gate in got_gates, f"expected gate {expected_gate} to fail, got {got_gates}"
    checks.append(f"evaluate_gates_negative: PASS ({len(neg_cases)}/{len(neg_cases)} gates triggered incl. P3-1 upstream + P4-1 real cwnd)")

    # Control grid missing pcap, burst & upstream/rust integrity checks
    ctrl_fails = evaluate_gates(
        [],
        [
            make_cell("rust", 5, 0.0, 0.0, label="c-rust", pacing_mean_100ms_mbps=None, max_10ms_burst_bytes=None, dl_sha_ok=False),
            make_cell("upstream", 5, 0.0, 0.0, label="c-up", dl_bytes=0, dl_mbps=0.0, dl_sha_ok=False),
        ],
        [],
    )
    ctrl_gates = {f["gate"] for f in ctrl_fails}
    assert {"pcap_missing", "max_burst_missing", "integrity", "upstream_integrity"} <= ctrl_gates, (
        f"control checks failed: {ctrl_gates}"
    )
    checks.append("control_pcap_and_integrity_required: PASS")

    for line in checks:
        print(f"SELFTEST {line}", flush=True)
    print(f"SELFTEST SUMMARY: PASS ({len(checks)}/{len(checks)})", flush=True)
    return 0


def write_csv(path: str, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    cols = [
        "section", "engine", "label", "target_mbps", "loss_pct", "rtt_ms", "obfs",
        "dl_mbps", "dl_ratio", "dl_sha_ok", "ul_mbps", "ul_ratio", "ul_sha_ok",
        "wire_overhead_ratio", "ul_wire_overhead_ratio", "expected_wire_mbps",
        "pacing_mean_100ms_mbps", "pacing_p95_100ms_mbps", "pacing_max_100ms_mbps",
        "ul_pacing_mean_100ms_mbps",
        "max_10ms_burst_bytes", "max_10ms_burst_limit_bytes",
        "cwnd_source", "cwnd_theory_bytes",
        "cwnd_controller_bytes", "cwnd_controller_rtt_ms", "cwnd_controller_samples",
        "ul_cwnd_controller_bytes", "ul_cwnd_controller_rtt_ms", "ul_cwnd_controller_samples",
        "est_rtt_flight_bytes", "idle_rtt_ms", "loaded_rtt_ms",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Hysteria2 Brutal tc netem benchmark & interop harness (Rust --release vs sing-box 1.14.11)."
    )
    ap.add_argument("--strict", action="store_true", help="Fail if CAP_NET_ADMIN / netem / UDP / binaries / tcpdump are unavailable (CI mode).")
    ap.add_argument("--dry-run", action="store_true", help="Check prerequisites and print planned netem matrix without executing.")
    ap.add_argument("--selftest", action="store_true", help="Run local offline self-tests for pcap phase isolation and §3.2 gate evaluator.")
    ap.add_argument("--rates", default="20,50", help="Comma-separated target rates in Mbps (default: 20,50).")
    ap.add_argument("--losses", default="0,1,3,5", help="Comma-separated loss percentages (default: 0,1,3,5).")
    ap.add_argument("--rtts", default="20,50,100,200", help="Comma-separated bidirectional RTTs in ms (default: 20,50,100,200).")
    ap.add_argument("--control-rates", default="1,5,10", help="Comma-separated 0ms/0%% control rates in Mbps (default: 1,5,10).")
    ap.add_argument("--skip-interop", action="store_true", help="Skip bidirectional hy2 interop checks.")
    ap.add_argument("--no-enforce-gates", action="store_true", help="Record metrics without failing on §3.2 threshold gates.")
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR, help="Working directory for logs and reports.")
    ap.add_argument("--report-json", default="", help="JSON report output path.")
    ap.add_argument("--report-csv", default="", help="CSV report output path.")
    args = ap.parse_args()

    if args.selftest:
        return run_selftest()

    rates = [int(x.strip()) for x in args.rates.split(",") if x.strip()]
    losses = [float(x.strip()) for x in args.losses.split(",") if x.strip()]
    rtts = [float(x.strip()) for x in args.rtts.split(",") if x.strip()]
    control_rates = [int(x.strip()) for x in args.control_rates.split(",") if x.strip()]

    os.makedirs(args.workdir, exist_ok=True)
    rust_bin = default_rust_bin()
    upstream_bin = default_upstream_bin()
    report_json = args.report_json or os.path.join(args.workdir, "report.json")
    report_csv = args.report_csv or os.path.join(args.workdir, "report.csv")

    env_info = check_environment(rust_bin, upstream_bin)
    planned_cells = len(rates) * len(losses) * len(rtts) * 2 + len(control_rates) * 2 + (0 if args.skip_interop else 4)

    if args.dry_run:
        plan = {
            "mode": "dry-run",
            "environment": env_info,
            "matrix": {
                "rates_mbps": rates,
                "losses_pct": losses,
                "rtts_ms": rtts,
                "control_rates_mbps": control_rates,
                "interop_enabled": not args.skip_interop,
                "total_planned_runs": planned_cells,
            },
        }
        with open(report_json, "w", encoding="utf-8") as f:
            json.dump(plan, f, indent=2)
        print(json.dumps(plan, indent=2))
        return 0

    if not env_info["ready"]:
        msg = "; ".join(env_info["reasons"])
        report = {
            "status": "FAIL" if args.strict else "SKIP",
            "reason": msg,
            "environment": env_info,
            "planned_runs": planned_cells,
            "executed_runs": 0,
        }
        with open(report_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        if args.strict:
            print(f"FAIL (--strict): cannot run hy2 Brutal tc netem benchmark: {msg}", flush=True)
            return 1
        print(f"SKIP (sandbox/non-root; run in CI with CAP_NET_ADMIN & unconstrained UDP): {msg}", flush=True)
        return 0

    cert, key = ensure_cert(args.workdir)
    netns = NetnsPair()
    netns.setup()

    matrix_results: list[dict[str, Any]] = []
    control_results: list[dict[str, Any]] = []
    interop_results: list[dict[str, Any]] = []
    all_rows: list[dict[str, Any]] = []

    try:
        # 1) 0/1/3/5% x 20/50/100/200ms x rates (Rust --release vs upstream 1.14.11)
        print("=== Section 1: tc netem Brutal matrix (Rust vs upstream 1.14.11) ===", flush=True)
        for mbps in rates:
            # Target ~4.0s download & ~3.5s upload so 5x1s ACK estimator stabilizes and 1-RTT tail stays <5% even at 200ms RTT.
            dl_bytes = max(2 << 20, min(25 << 20, int(mbps * 1e6 / 8.0 * 4.0)))
            ul_bytes = max(2 << 20, min(22 << 20, int(mbps * 1e6 / 8.0 * 3.5)))
            for loss in losses:
                for rtt in rtts:
                    for engine, bin_path in (("rust", rust_bin), ("upstream", upstream_bin)):
                        label = f"netem-{engine}-{mbps}M-l{loss:g}-r{rtt:g}"
                        r = run_netem_cell(
                            netns, args.workdir, cert, key, label,
                            bin_path, bin_path, mbps, loss, rtt, dl_bytes, ul_bytes, use_obfs=False,
                        )
                        r["section"] = "netem_matrix"
                        r["engine"] = engine
                        matrix_results.append(r)
                        all_rows.append(r)
                        print(
                            f"  {label:<32} dl={r['dl_mbps']:6.2f}M ({r['dl_ratio']:.2f}x) "
                            f"ul={r['ul_mbps']:6.2f}M wire_ovh={r['wire_overhead_ratio']} "
                            f"pace100={r['pacing_mean_100ms_mbps']}M rtt={r['idle_rtt_ms']}/{r['loaded_rtt_ms']}ms",
                            flush=True,
                        )

        # 2) 0ms / 0% low-rate control grid (1, 5, 10 Mbps)
        print("\n=== Section 2: 0ms/0% low-rate pacing control grid ===", flush=True)
        for mbps in control_rates:
            dl_bytes = max(512 << 10, int(mbps * 1e6 / 8.0 * 3.0))
            for engine, bin_path in (("rust", rust_bin), ("upstream", upstream_bin)):
                label = f"ctrl0ms-{engine}-{mbps}M"
                r = run_netem_cell(
                    netns, args.workdir, cert, key, label,
                    bin_path, bin_path, mbps, 0.0, 0.0, dl_bytes, 0, use_obfs=False,
                )
                r["section"] = "control_0ms"
                r["engine"] = engine
                control_results.append(r)
                all_rows.append(r)
                print(
                    f"  {label:<32} dl={r['dl_mbps']:6.2f}M ({r['dl_ratio']:.2f}x) "
                    f"pace100={r['pacing_mean_100ms_mbps']}M",
                    flush=True,
                )

        # 3) Bidirectional real-UDP hy2 interop (no-obfs native QUIC + salamander obfs)
        if not args.skip_interop:
            print("\n=== Section 3: Bidirectional hy2 real-UDP interop ===", flush=True)
            combos = [
                ("interop-rust-cli_up-srv-raw", upstream_bin, rust_bin, False),
                ("interop-up-cli_rust-srv-raw", rust_bin, upstream_bin, False),
                ("interop-rust-cli_up-srv-obfs", upstream_bin, rust_bin, True),
                ("interop-up-cli_rust-srv-obfs", rust_bin, upstream_bin, True),
            ]
            for label, sbin, cbin, obfs in combos:
                r = run_netem_cell(
                    netns, args.workdir, cert, key, label,
                    sbin, cbin, 20, 1.0, 40.0, 4 << 20, 2 << 20, use_obfs=obfs,
                )
                r["section"] = "interop"
                r["engine"] = "mixed"
                interop_results.append(r)
                all_rows.append(r)
                print(
                    f"  {label:<32} dl={r['dl_mbps']:6.2f}M (sha={r['dl_sha_ok']}) "
                    f"ul={r['ul_mbps']:6.2f}M (sha={r['ul_sha_ok']})",
                    flush=True,
                )
    finally:
        netns.teardown()

    gate_failures = evaluate_gates(matrix_results, control_results, interop_results)
    write_csv(report_csv, all_rows)
    summary = {
        "status": "FAIL" if (gate_failures and not args.no_enforce_gates) else "PASS",
        "enforced_gates": not args.no_enforce_gates,
        "gate_failures": gate_failures,
        "counts": {
            "matrix": len(matrix_results),
            "control": len(control_results),
            "interop": len(interop_results),
            "gate_failures": len(gate_failures),
        },
        "matrix": matrix_results,
        "control": control_results,
        "interop": interop_results,
    }
    with open(report_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"\nSUMMARY: runs={len(all_rows)} gate_failures={len(gate_failures)} (json={report_json}, csv={report_csv})", flush=True)
    for gf in gate_failures:
        print(f"  GATE FAIL [{gf['gate']}] {gf['cell']}: {gf['reason']}", flush=True)

    if gate_failures and not args.no_enforce_gates:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

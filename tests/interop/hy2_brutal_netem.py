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
  - steady-state effective in-flight bytes / theoretical cwnd = max(4*mtu, 2*(rate/8)*rtt/ack_rate)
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


def parse_pcap_udp_stats(
    pcap_path: str,
    src_ip_filter: str,
    rtt_ms: float,
    warmup_sec: float = 1.0,
    trim_tail_sec: float = 0.4,
) -> dict[str, Any]:
    """Parse libpcap file captured on veth-srv and compute pacing & burst metrics."""
    if not os.path.isfile(pcap_path) or os.path.getsize(pcap_path) < 24:
        return {"packets": 0, "wire_bytes": 0}
    target_ip_bytes = socket.inet_aton(src_ip_filter)
    pkts: list[tuple[float, int]] = []
    total_wire_bytes = 0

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
            return {"packets": 0, "wire_bytes": 0, "error": f"unknown pcap magic {hex(magic)}"}
        linktype = struct.unpack(endian + "I", ghdr[20:24])[0]
        ip_off = 14 if linktype == 1 else (16 if linktype == 113 else 0)

        while True:
            phdr = f.read(16)
            if len(phdr) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", phdr)
            data = f.read(incl_len)
            if len(data) < incl_len:
                break
            if len(data) < ip_off + 20:
                continue
            ver = data[ip_off] >> 4
            if ver != 4:
                continue
            src_ip = data[ip_off + 12 : ip_off + 16]
            if src_ip != target_ip_bytes:
                continue
            ts = ts_sec + ts_sub / ts_div
            pkts.append((ts, orig_len))
            total_wire_bytes += orig_len

    if len(pkts) < 2:
        return {"packets": len(pkts), "wire_bytes": total_wire_bytes}

    t_start = pkts[0][0]
    t_end = pkts[-1][0]
    steady_lo = t_start + warmup_sec
    steady_hi = t_end - trim_tail_sec
    if steady_hi <= steady_lo + 0.3:
        steady_lo = t_start + (t_end - t_start) * 0.25
        steady_hi = t_end - (t_end - t_start) * 0.15

    steady = [(t, b) for t, b in pkts if steady_lo <= t <= steady_hi]
    if not steady:
        steady = pkts

    # 100ms window wire send rate (Mbps)
    bins_100ms: dict[int, int] = {}
    bins_10ms: dict[int, int] = {}
    for t, b in steady:
        k100 = int((t - steady_lo) / 0.1)
        bins_100ms[k100] = bins_100ms.get(k100, 0) + b
        k10 = int((t - steady_lo) / 0.01)
        bins_10ms[k10] = bins_10ms.get(k10, 0) + b

    rates_100ms = sorted((b * 8.0 / 0.1 / 1e6) for b in bins_100ms.values())
    mean_100ms = sum(rates_100ms) / len(rates_100ms) if rates_100ms else 0.0
    p95_100ms = rates_100ms[min(len(rates_100ms) - 1, int(len(rates_100ms) * 0.95))] if rates_100ms else 0.0
    max_100ms = rates_100ms[-1] if rates_100ms else 0.0
    max_10ms_burst_bytes = max(bins_10ms.values()) if bins_10ms else 0

    # Estimate effective bytes sent per RTT window in steady state (upper bound on active flight).
    rtt_win = max(0.01, rtt_ms / 1000.0)
    bins_rtt: dict[int, int] = {}
    for t, b in steady:
        kr = int((t - steady_lo) / rtt_win)
        bins_rtt[kr] = bins_rtt.get(kr, 0) + b
    rtt_bytes_sorted = sorted(bins_rtt.values())
    median_rtt_flight = rtt_bytes_sorted[len(rtt_bytes_sorted) // 2] if rtt_bytes_sorted else 0

    return {
        "packets": len(pkts),
        "wire_bytes": total_wire_bytes,
        "steady_windows_100ms": len(rates_100ms),
        "mean_100ms_wire_mbps": round(mean_100ms, 3),
        "p95_100ms_wire_mbps": round(p95_100ms, 3),
        "max_100ms_wire_mbps": round(max_100ms, 3),
        "max_10ms_burst_bytes": max_10ms_burst_bytes,
        "median_rtt_flight_bytes": median_rtt_flight,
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
        return sum(vals) / len(vals)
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

idle_rtt = ping_rtt(4)

loaded = {}
def loaded_probe():
    time.sleep(0.8)
    loaded["rtt"] = ping_rtt(3)

dl_mbps = 0.0
dl_got = 0
dl_dt = 0.0
dl_sha_ok = True
if dl_bytes > 0:
    threading.Thread(target=loaded_probe, daemon=True).start()
    s = socks_connect()
    t0 = time.monotonic()
    s.sendall(b"D" + struct.pack(">Q", dl_bytes))
    h_got = hashlib.sha256()
    while dl_got < dl_bytes:
        d = s.recv(262144)
        if not d: break
        h_got.update(d)
        dl_got += len(d)
    dl_dt = max(time.monotonic() - t0, 1e-6)
    s.close()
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

ul_mbps = 0.0
ul_got = 0
ul_dt = 0.0
ul_sha_ok = True
if ul_bytes > 0:
    chunk = bytes((i * 17 + 3) % 256 for i in range(65536))
    h_exp = hashlib.sha256()
    s = socks_connect()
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
    "ul_bytes": ul_got,
    "ul_sec": round(ul_dt, 3),
    "ul_mbps": round(ul_mbps, 3),
    "ul_sha_ok": ul_sha_ok,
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

    bulk_proc = netns.exec_popen(
        netns.ns_srv, [sys.executable, "-c", BULK_SERVER_CODE, str(bulk_port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    tcpdump_proc: Optional[subprocess.Popen[Any]] = None
    if shutil.which("tcpdump"):
        tcpdump_proc = netns.exec_popen(
            netns.ns_srv,
            ["tcpdump", "-i", netns.veth_srv, "-n", "-s", "96", "-w", pcap_path, "udp", "port", str(srv_port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    srv_proc = netns.exec_popen(netns.ns_srv, [server_bin, "run", "-c", sp], stdout=srv_log, stderr=subprocess.STDOUT)
    time.sleep(0.4)
    cli_proc = netns.exec_popen(netns.ns_cli, [client_bin, "run", "-c", cp], stdout=cli_log, stderr=subprocess.STDOUT)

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
            tcpdump_proc.send_signal(signal.SIGINT)
            try:
                tcpdump_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                tcpdump_proc.kill()
        srv_log.close()
        cli_log.close()

    pcap_dl = parse_pcap_udp_stats(pcap_path, SRV_IP, rtt_ms=max(rtt_ms, 5.0))
    ack_rate = max(0.8, 1.0 - (loss_pct / 100.0))
    comp = 1.0 / ack_rate
    rtt_eff = max(rtt_ms / 1000.0, 0.001)
    cwnd_theory = max(4 * MTU, int(2.0 * (mbps * 1e6 / 8.0) * rtt_eff * comp))
    wire_overhead = round(pcap_dl.get("wire_bytes", 0) / max(m["dl_bytes"], 1), 3) if dl_bytes > 0 else None

    result = {
        "label": label,
        "target_mbps": mbps,
        "loss_pct": loss_pct,
        "rtt_ms": rtt_ms,
        "obfs": "salamander" if use_obfs else "none",
        "dl_mbps": m["dl_mbps"],
        "dl_ratio": round(m["dl_mbps"] / max(mbps, 1e-6), 3),
        "dl_sha_ok": m["dl_sha_ok"],
        "ul_mbps": m["ul_mbps"],
        "ul_ratio": round(m["ul_mbps"] / max(mbps, 1e-6), 3) if ul_bytes > 0 else None,
        "ul_sha_ok": m["ul_sha_ok"],
        "wire_overhead_ratio": wire_overhead,
        "expected_wire_mbps": round(mbps * comp, 3),
        "pacing_mean_100ms_mbps": pcap_dl.get("mean_100ms_wire_mbps"),
        "pacing_p95_100ms_mbps": pcap_dl.get("p95_100ms_wire_mbps"),
        "pacing_max_100ms_mbps": pcap_dl.get("max_100ms_wire_mbps"),
        "max_10ms_burst_bytes": pcap_dl.get("max_10ms_burst_bytes"),
        "cwnd_theory_bytes": cwnd_theory,
        "est_rtt_flight_bytes": pcap_dl.get("median_rtt_flight_bytes"),
        "cwnd_implied_2x_flight_bytes": (
            2 * pcap_dl["median_rtt_flight_bytes"]
            if pcap_dl.get("median_rtt_flight_bytes")
            else None
        ),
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
    failures: list[dict[str, Any]] = []

    by_key: dict[tuple[str, int, float, float], dict[str, Any]] = {}
    for r in matrix_results:
        engine = r["engine"]
        by_key[(engine, r["target_mbps"], r["loss_pct"], r["rtt_ms"])] = r

    # 1) Matrix gates per (rate, loss, rtt)
    for r in matrix_results:
        if r["engine"] != "rust":
            continue
        rate = r["target_mbps"]
        loss = r["loss_pct"]
        rtt = r["rtt_ms"]
        up = by_key.get(("upstream", rate, loss, rtt))

        if not r["dl_sha_ok"] or not r["ul_sha_ok"]:
            failures.append({"gate": "integrity", "cell": r["label"], "reason": "SHA-256 mismatch"})

        if loss == 0.0:
            if r["dl_mbps"] < 0.90 * rate:
                failures.append({
                    "gate": "goodput_0pct_floor",
                    "cell": r["label"],
                    "reason": f"rust dl {r['dl_mbps']} < 0.90 * {rate}",
                })
            if up and up["dl_mbps"] > 0:
                delta = (r["dl_mbps"] - up["dl_mbps"]) / up["dl_mbps"]
                if abs(delta) > 0.10:
                    failures.append({
                        "gate": "goodput_0pct_vs_upstream",
                        "cell": r["label"],
                        "reason": f"rust {r['dl_mbps']} vs upstream {up['dl_mbps']} (delta {delta:+.1%}, limit ±10%)",
                    })
        else:
            if up and up["dl_mbps"] > 0 and r["dl_mbps"] < 0.85 * up["dl_mbps"]:
                failures.append({
                    "gate": "goodput_loss_vs_upstream",
                    "cell": r["label"],
                    "reason": f"rust {r['dl_mbps']} < 0.85 * upstream {up['dl_mbps']}",
                })
            if loss == 5.0:
                r0 = by_key.get(("rust", rate, 0.0, rtt))
                if r0 and r0["dl_mbps"] > 0 and r["dl_mbps"] < 0.85 * r0["dl_mbps"]:
                    failures.append({
                        "gate": "goodput_5pct_retention",
                        "cell": r["label"],
                        "reason": f"5% loss {r['dl_mbps']} < 0.85 * 0% loss {r0['dl_mbps']}",
                    })

        # Pacing smoothness: steady-state 100ms mean wire rate <= 1.05 * target * comp (plus ~6% QUIC/UDP/IP framing margin)
        pacing_mean = r.get("pacing_mean_100ms_mbps")
        exp_wire = r.get("expected_wire_mbps", rate)
        if pacing_mean is not None and pacing_mean > 1.12 * exp_wire:
            failures.append({
                "gate": "pacing_overshoot",
                "cell": r["label"],
                "reason": f"mean 100ms wire rate {pacing_mean} Mbps > 1.12 * expected {exp_wire} Mbps",
            })

    # 2) Control grid (0ms / 0% low rates: 1, 5, 10 Mbps -> [0.90, 1.10] * target)
    for r in control_results:
        if r["engine"] != "rust":
            continue
        rate = r["target_mbps"]
        if not (0.90 * rate <= r["dl_mbps"] <= 1.10 * rate):
            failures.append({
                "gate": "control_0ms_pacing",
                "cell": r["label"],
                "reason": f"0ms/0% goodput {r['dl_mbps']} outside [{0.90*rate:.2f}, {1.10*rate:.2f}] Mbps",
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


def write_csv(path: str, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    cols = [
        "section", "engine", "label", "target_mbps", "loss_pct", "rtt_ms", "obfs",
        "dl_mbps", "dl_ratio", "dl_sha_ok", "ul_mbps", "ul_ratio", "ul_sha_ok",
        "wire_overhead_ratio", "expected_wire_mbps",
        "pacing_mean_100ms_mbps", "pacing_p95_100ms_mbps", "pacing_max_100ms_mbps",
        "max_10ms_burst_bytes", "cwnd_theory_bytes", "est_rtt_flight_bytes",
        "cwnd_implied_2x_flight_bytes", "idle_rtt_ms", "loaded_rtt_ms",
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
    ap.add_argument("--strict", action="store_true", help="Fail if CAP_NET_ADMIN / netem / UDP / binaries are unavailable (CI mode).")
    ap.add_argument("--dry-run", action="store_true", help="Check prerequisites and print planned netem matrix without executing.")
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
            # Target ~3.5s download so 5x1s ACK estimator stabilizes without blowing CI timeout.
            dl_bytes = max(2 << 20, min(20 << 20, int(mbps * 1e6 / 8.0 * 3.5)))
            ul_bytes = max(1 << 20, min(8 << 20, int(mbps * 1e6 / 8.0 * 1.5)))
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

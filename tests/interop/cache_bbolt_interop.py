#!/usr/bin/env python3
"""
Bidirectional cache_file bbolt v2 interop harness:
singbox-native (Rust) <-> locked upstream sing-box v1.14.11 (sagernet/bbolt).

Pure TCP loopback only (zero UDP dependency) so it runs identically in
seccomp-restricted sandboxes and CI runners.

Matrix (prep-cache-snell-acct1.md / spec-cache-bbolt-acct1.md):
  C-A1 : Upstream writes -> Rust reads (cache_id="", mode/selected/FakeIP v4+v6/dns_cache/rdrc2/remote rule_set)
  C-A2 : Upstream writes ns-a & ns-b -> Rust reads/updates ns-a -> Upstream verifies ns-b untouched
  C-A3 : Large multi-level B+Tree + >16 KiB overflow dataset (2048 FakeIP + 520 DNS + 20 KiB rule_set)
  C-B1 : Rust writes -> Upstream reads (cache_id="", mode/selected/FakeIP v4+v6 cursor continuation/dns_cache/rdrc2/rule_set)
  C-B2 : A->B->A CoW roundtrip with cache_id="ns-rust" + >16 KiB overflow rule_set
  C-N1 : Legacy JSON auto-migration (+ upstream read), corrupt recovery, FakeIP CIDR change reset, expired filtering
"""

from __future__ import annotations

import argparse
import http.client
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
from pathlib import Path
from typing import Any, Optional

DEFAULT_UPSTREAM = "/home/hatch/workspace/singbox-rust-align/upstream/sing-box-1.14.11-linux-amd64/sing-box"
DEFAULT_RUST = "./target/debug/sing-box"


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def parse_dns_question(pkt: bytes) -> tuple[str, int, int]:
    pos = 12
    labels = []
    while pos < len(pkt):
        ln = pkt[pos]
        pos += 1
        if ln == 0:
            break
        labels.append(pkt[pos : pos + ln].decode("ascii", errors="replace"))
        pos += ln
    qtype, _qclass = struct.unpack_from(">HH", pkt, pos)
    return ".".join(labels).lower(), qtype, pos + 4


def build_dns_response(query: bytes, q_end: int, qtype: int, ips: list[str], ttl: int = 600) -> bytes:
    txid = query[:2]
    rd = query[2] & 0x01
    hdr = txid + bytes([0x80 | rd, 0x80]) + struct.pack(">HHHH", 1, len(ips), 0, 0)
    ans = bytearray()
    for ip_s in ips:
        ans.extend(b"\xc0\x0c")
        if ":" in ip_s:
            raw_ip = socket.inet_pton(socket.AF_INET6, ip_s)
            ans.extend(struct.pack(">HHIH", 28, 1, ttl, 16))
            ans.extend(raw_ip)
        else:
            raw_ip = socket.inet_pton(socket.AF_INET, ip_s)
            ans.extend(struct.pack(">HHIH", 1, 1, ttl, 4))
            ans.extend(raw_ip)
    return hdr + query[12:q_end] + bytes(ans)


class MockTcpDnsServer:
    """Loopback RFC 1035 TCP DNS responder with per-domain hit counters."""

    def __init__(self, answers: dict[tuple[str, int], list[str]], ttl: int = 600) -> None:
        self.answers = answers
        self.ttl = ttl
        self.lock = threading.Lock()
        self.hits: dict[str, int] = {}
        self.total_hits = 0
        self._stop = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.srv.settimeout(0.1)
        self.port = self.srv.getsockname()[1]
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def reset_hits(self) -> None:
        with self.lock:
            self.hits.clear()
            self.total_hits = 0

    def get_hits(self, domain: Optional[str] = None) -> int:
        with self.lock:
            if domain is None:
                return self.total_hits
            return self.hits.get(domain.rstrip(".").lower(), 0)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            while True:
                hdr = self._recv_exact(conn, 2)
                if not hdr:
                    break
                qlen = struct.unpack(">H", hdr)[0]
                q = self._recv_exact(conn, qlen)
                if not q:
                    break
                name, qtype, q_end = parse_dns_question(q)
                with self.lock:
                    self.total_hits += 1
                    self.hits[name] = self.hits.get(name, 0) + 1
                ips = self.answers.get((name, qtype), [])
                resp = build_dns_response(q, q_end, qtype, ips, self.ttl)
                conn.sendall(struct.pack(">H", len(resp)) + resp)
        except OSError:
            pass
        finally:
            conn.close()

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return b""
            buf.extend(chunk)
        return bytes(buf)

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass


class MockRuleSetHttpServer:
    """Loopback HTTP server serving JSON rule-sets with ETag + 304 Not Modified."""

    def __init__(self, body: bytes, etag: str = '"rs-v1"') -> None:
        self.body = body
        self.etag = etag
        self.requests = 0
        self.not_modified_count = 0
        self._stop = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(32)
        self.srv.settimeout(0.1)
        self.port = self.srv.getsockname()[1]
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            req = conn.recv(8192).decode("iso-8859-1", errors="replace")
            self.requests += 1
            if f"if-none-match: {self.etag}".lower() in req.lower():
                self.not_modified_count += 1
                resp = (
                    f"HTTP/1.1 304 Not Modified\r\n"
                    f"ETag: {self.etag}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                conn.sendall(resp)
            else:
                hdr = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Type: application/json\r\n"
                    f"ETag: {self.etag}\r\n"
                    f"Content-Length: {len(self.body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                conn.sendall(hdr + self.body)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass


class ManagedSingBox:
    def __init__(self, binary: str, cfg: dict[str, Any], workdir: Path, name: str, api_port: int) -> None:
        self.name = name
        self.api_port = api_port
        self.cfg_path = workdir / f"{name}.json"
        self.log_path = workdir / f"{name}.log"
        self.cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        self._log_file = open(self.log_path, "wb")
        env = os.environ.copy()
        env["ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER"] = "true"
        self.proc = subprocess.Popen(
            [binary, "run", "-c", str(self.cfg_path)],
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            env=env,
        )
        deadline = time.monotonic() + 10.0
        ready = False
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                s = socket.create_connection(("127.0.0.1", api_port), timeout=0.2)
                s.close()
                ready = True
                break
            except OSError:
                time.sleep(0.05)
        if not ready:
            self.stop()
            raise RuntimeError(f"{name} failed to start on Clash API port {api_port}:\n{self.log_text()}")

    def api(self, method: str, path: str, body: Optional[dict[str, Any]] = None) -> tuple[int, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=5.0)
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        parsed = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = raw.decode("utf-8", errors="replace")
        return resp.status, parsed

    def stop(self) -> str:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3.0)
        try:
            self._log_file.close()
        except Exception:
            pass
        return self.log_text()

    def log_text(self) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""


def make_full_cfg(
    api_port: int,
    cache_path: Path,
    cache_id: str,
    p1_port: int,
    ok_port: int,
    fb_port: int,
    rs_url: Optional[str] = None,
    inet4_range: str = "198.18.0.0/15",
    inet6_range: str = "fc00::/18",
    store_fakeip: bool = True,
    store_dns: bool = True,
    store_rdrc: bool = True,
) -> dict[str, Any]:
    dns_servers: list[dict[str, Any]] = [
        {"tag": "p1", "type": "tcp", "server": "127.0.0.1", "server_port": p1_port},
        {"tag": "okdns", "type": "tcp", "server": "127.0.0.1", "server_port": ok_port},
        {"tag": "fb", "type": "tcp", "server": "127.0.0.1", "server_port": fb_port},
        {
            "tag": "fake",
            "type": "fakeip",
            "inet4_range": inet4_range,
            "inet6_range": inet6_range,
        },
    ]
    dns_rules: list[dict[str, Any]] = [
        {"domain_suffix": ["fip.test"], "server": "fake"},
        {"domain_suffix": ["ok.test"], "server": "okdns"},
        {"domain_suffix": ["ecs.test"], "server": "okdns", "client_subnet": "2001:db8::/32"},
        {"ip_cidr": ["1.2.3.4/32"], "server": "p1"},
    ]
    route_obj: dict[str, Any] = {
        "rules": [
            {"clash_mode": "global", "outbound": "a"},
            {"clash_mode": "rule", "outbound": "b"},
        ],
        "final": "a",
    }
    if rs_url is not None:
        route_obj["rule_set"] = [
            {
                "type": "remote",
                "tag": "rs-net",
                "format": "source",
                "url": rs_url,
                "update_interval": "24h",
            }
        ]
        route_obj["rules"].append({"rule_set": ["rs-net"], "outbound": "b"})

    return {
        "log": {"level": "debug"},
        "dns": {
            "servers": dns_servers,
            "rules": dns_rules,
            "final": "fb",
        },
        "outbounds": [
            {"type": "direct", "tag": "a"},
            {"type": "direct", "tag": "b"},
            {"type": "selector", "tag": "sel", "outbounds": ["a", "b"], "default": "a"},
        ],
        "route": route_obj,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{api_port}",
                "default_mode": "rule",
            },
            "cache_file": {
                "enabled": True,
                "path": str(cache_path),
                "cache_id": cache_id,
                "store_fakeip": store_fakeip,
                "store_dns": store_dns,
                "store_rdrc": store_rdrc,
                "rdrc_timeout": "2h",
            },
        },
    }


def extract_dns_answers(resp_json: Any) -> list[str]:
    if not isinstance(resp_json, dict):
        return []
    ans = resp_json.get("Answer") or []
    return [a.get("data", "") for a in ans if isinstance(a, dict) and a.get("data")]


def assert_clean_upstream_logs(logs: str, label: str) -> None:
    low = logs.lower()
    if "resetdb" in low or "invalid page" in low or "corrupt" in low:
        raise AssertionError(f"{label}: upstream sing-box reported DB reset/corruption:\n{logs}")


def run_c_a1(rust_bin: str, upstream_bin: str, workdir: Path) -> None:
    """C-A1: Upstream sing-box 1.14.11 writes -> Rust reads (cache_id="")."""
    db = workdir / "ca1.db"
    p1 = MockTcpDnsServer({("rej.test", 1): ["5.6.7.8"]})
    okdns = MockTcpDnsServer({
        ("a.ok.test", 1): ["93.184.216.34"],
        ("v6.ecs.test", 28): ["2001:db8::42"],
    })
    fb = MockTcpDnsServer({("rej.test", 1): ["8.8.8.8"]})
    rs_body = json.dumps({"version": 2, "rules": [{"domain": ["cached-rs.test"]}]}).encode("utf-8")
    rs_http = MockRuleSetHttpServer(rs_body, etag='"ca1-v1"')
    rs_url = f"http://127.0.0.1:{rs_http.port}/rs.json"

    try:
        # 1. Run upstream sing-box 1.14.11 to populate every bucket.
        up_port = free_port()
        cfg = make_full_cfg(up_port, db, "", p1.port, okdns.port, fb.port, rs_url=rs_url)
        up = ManagedSingBox(upstream_bin, cfg, workdir, "ca1_upstream", up_port)
        try:
            assert up.api("PATCH", "/configs", {"mode": "global"})[0] == 204
            assert up.api("PUT", "/proxies/sel", {"name": "b"})[0] == 204
            st, r_f4 = up.api("GET", "/dns/query?name=one.fip.test&type=A")
            assert st == 200 and extract_dns_answers(r_f4) == ["198.18.0.2"], r_f4
            st, r_f6 = up.api("GET", "/dns/query?name=one.fip.test&type=AAAA")
            assert st == 200 and extract_dns_answers(r_f6) == ["fc00::2"], r_f6
            st, r_ok = up.api("GET", "/dns/query?name=a.ok.test&type=A")
            assert st == 200 and extract_dns_answers(r_ok) == ["93.184.216.34"], r_ok
            st, r_ecs = up.api("GET", "/dns/query?name=v6.ecs.test&type=AAAA")
            assert st == 200 and extract_dns_answers(r_ecs) == ["2001:db8::42"], r_ecs
            st, r_rej = up.api("GET", "/dns/query?name=rej.test&type=A")
            assert st == 200 and extract_dns_answers(r_rej) == ["8.8.8.8"], r_rej
            assert p1.get_hits("rej.test") >= 1, f"C-A1 upstream did not query p1: {p1.hits}"
            time.sleep(0.8)  # allow async DNS/RDRC flush before SIGTERM
        finally:
            up_logs = up.stop()
            assert_clean_upstream_logs(up_logs, "C-A1 upstream")

        # 2. Stop okdns AND remote rule_set HTTP server; reset p1 hit count.
        okdns.close()
        rs_http.close()
        p1.reset_hits()

        # 3. Start Rust on upstream's cache.db (offline for okdns & rs_http!).
        ru_port = free_port()
        cfg2 = make_full_cfg(ru_port, db, "", p1.port, okdns.port, fb.port, rs_url=rs_url)
        ru = ManagedSingBox(rust_bin, cfg2, workdir, "ca1_rust", ru_port)
        try:
            _, c = ru.api("GET", "/configs")
            assert c["mode"].lower() == "global", f"C-A1 mode mismatch: {c}"
            _, s = ru.api("GET", "/proxies/sel")
            assert s["now"] == "b", f"C-A1 selected mismatch: {s}"
            _, rf4 = ru.api("GET", "/dns/query?name=one.fip.test&type=A")
            assert extract_dns_answers(rf4) == ["198.18.0.2"], f"C-A1 fakeip v4 mismatch: {rf4}"
            _, rf6 = ru.api("GET", "/dns/query?name=one.fip.test&type=AAAA")
            assert extract_dns_answers(rf6) == ["fc00::2"], f"C-A1 fakeip v6 mismatch: {rf6}"
            # Next FakeIP allocation continues cursor (.3 / ::3) without collision!
            _, rf4_2 = ru.api("GET", "/dns/query?name=two.fip.test&type=A")
            assert extract_dns_answers(rf4_2) == ["198.18.0.3"], f"C-A1 fakeip v4 cursor: {rf4_2}"
            _, rf6_2 = ru.api("GET", "/dns/query?name=two.fip.test&type=AAAA")
            assert extract_dns_answers(rf6_2) == ["fc00::3"], f"C-A1 fakeip v6 cursor: {rf6_2}"
            # DNS cache hits (regular + IPv6 ECS) with okdns STOPPED!
            _, rok = ru.api("GET", "/dns/query?name=a.ok.test&type=A")
            assert extract_dns_answers(rok) == ["93.184.216.34"], f"C-A1 dns_cache hit failed: {rok}"
            _, recs = ru.api("GET", "/dns/query?name=v6.ecs.test&type=AAAA")
            assert extract_dns_answers(recs) == ["2001:db8::42"], f"C-A1 IPv6 ECS dns_cache hit failed: {recs}"
            # RDRC hit skips p1 (p1 hits MUST stay 0!).
            _, rrej = ru.api("GET", "/dns/query?name=rej.test&type=A")
            assert extract_dns_answers(rrej) == ["8.8.8.8"], f"C-A1 rdrc2 fallback failed: {rrej}"
            assert p1.get_hits("rej.test") == 0, f"C-A1 rdrc2 did NOT skip p1: hits={p1.get_hits('rej.test')}"
        finally:
            ru.stop()
    finally:
        p1.close()
        okdns.close()
        fb.close()
        rs_http.close()


def run_c_a2(rust_bin: str, upstream_bin: str, workdir: Path) -> None:
    """C-A2: Multi-cache_id isolation + passthrough preservation."""
    db = workdir / "ca2.db"
    p1 = MockTcpDnsServer({})
    okdns = MockTcpDnsServer({})
    fb = MockTcpDnsServer({})
    try:
        # Upstream writes ns-a (global / sel=b) and ns-b (rule / sel=a) + FakeIP.
        p_a = free_port()
        up_a = ManagedSingBox(
            upstream_bin,
            make_full_cfg(p_a, db, "ns-a", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "ca2_up_a", p_a,
        )
        try:
            assert up_a.api("PATCH", "/configs", {"mode": "global"})[0] == 204
            assert up_a.api("PUT", "/proxies/sel", {"name": "b"})[0] == 204
            up_a.api("GET", "/dns/query?name=shared.fip.test&type=A")
            time.sleep(0.3)
        finally:
            assert_clean_upstream_logs(up_a.stop(), "C-A2 up_a")

        p_b = free_port()
        up_b = ManagedSingBox(
            upstream_bin,
            make_full_cfg(p_b, db, "ns-b", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "ca2_up_b", p_b,
        )
        try:
            assert up_b.api("PATCH", "/configs", {"mode": "rule"})[0] == 204
            assert up_b.api("PUT", "/proxies/sel", {"name": "a"})[0] == 204
            time.sleep(0.3)
        finally:
            assert_clean_upstream_logs(up_b.stop(), "C-A2 up_b")

        # Rust opens ns-a, verifies isolation + shared FakeIP, mutates ns-a sel -> a.
        p_ra = free_port()
        ru_a = ManagedSingBox(
            rust_bin,
            make_full_cfg(p_ra, db, "ns-a", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "ca2_ru_a", p_ra,
        )
        try:
            assert ru_a.api("GET", "/configs")[1]["mode"].lower() == "global"
            assert ru_a.api("GET", "/proxies/sel")[1]["now"] == "b"
            assert extract_dns_answers(ru_a.api("GET", "/dns/query?name=shared.fip.test&type=A")[1]) == ["198.18.0.2"]
            assert ru_a.api("PUT", "/proxies/sel", {"name": "a"})[0] == 204
        finally:
            ru_a.stop()

        # Upstream re-opens ns-b: ns-b must be intact and zero corruption!
        p_b2 = free_port()
        up_b2 = ManagedSingBox(
            upstream_bin,
            make_full_cfg(p_b2, db, "ns-b", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "ca2_up_b2", p_b2,
        )
        try:
            assert up_b2.api("GET", "/configs")[1]["mode"].lower() == "rule"
            assert up_b2.api("GET", "/proxies/sel")[1]["now"] == "a"
            assert extract_dns_answers(up_b2.api("GET", "/dns/query?name=shared.fip.test&type=A")[1]) == ["198.18.0.2"]
        finally:
            assert_clean_upstream_logs(up_b2.stop(), "C-A2 up_b2")
    finally:
        p1.close()
        okdns.close()
        fb.close()


def run_c_b1(rust_bin: str, upstream_bin: str, workdir: Path) -> None:
    """C-B1: Rust writes -> Upstream sing-box 1.14.11 reads (cache_id="")."""
    db = workdir / "cb1.db"
    p1 = MockTcpDnsServer({("rej.test", 1): ["5.6.7.8"]})
    okdns = MockTcpDnsServer({
        ("a.ok.test", 1): ["93.184.216.34"],
        ("v6.ecs.test", 28): ["2001:db8::42"],
    })
    fb = MockTcpDnsServer({("rej.test", 1): ["8.8.8.8"]})
    rs_body = json.dumps({"version": 2, "rules": [{"domain": ["rust-rs.test"]}]}).encode("utf-8")
    rs_http = MockRuleSetHttpServer(rs_body, etag='"cb1-v1"')
    rs_url = f"http://127.0.0.1:{rs_http.port}/rs.json"

    try:
        # 1. Rust populates every bucket and exits cleanly via SIGTERM.
        ru_port = free_port()
        cfg = make_full_cfg(ru_port, db, "", p1.port, okdns.port, fb.port, rs_url=rs_url)
        ru = ManagedSingBox(rust_bin, cfg, workdir, "cb1_rust", ru_port)
        try:
            assert ru.api("PATCH", "/configs", {"mode": "global"})[0] == 204
            assert ru.api("PUT", "/proxies/sel", {"name": "b"})[0] == 204
            st, r_f4 = ru.api("GET", "/dns/query?name=one.fip.test&type=A")
            assert st == 200 and extract_dns_answers(r_f4) == ["198.18.0.2"], r_f4
            st, r_f6 = ru.api("GET", "/dns/query?name=one.fip.test&type=AAAA")
            assert st == 200 and extract_dns_answers(r_f6) == ["fc00::2"], r_f6
            st, r_ok = ru.api("GET", "/dns/query?name=a.ok.test&type=A")
            assert st == 200 and extract_dns_answers(r_ok) == ["93.184.216.34"], r_ok
            st, r_ecs = ru.api("GET", "/dns/query?name=v6.ecs.test&type=AAAA")
            assert st == 200 and extract_dns_answers(r_ecs) == ["2001:db8::42"], r_ecs
            st, r_rej = ru.api("GET", "/dns/query?name=rej.test&type=A")
            assert st == 200 and extract_dns_answers(r_rej) == ["8.8.8.8"], r_rej
            assert p1.get_hits("rej.test") == 1
            time.sleep(0.8)  # allow debounced saver flush + SIGTERM final flush
        finally:
            ru.stop()

        # 2. Stop okdns AND rs_http; reset p1 hit count.
        okdns.close()
        rs_http.close()
        p1.reset_hits()

        # 3a. Verify upstream reads Rust's `rdrc2` bucket from a byte-for-byte copy
        #     of the exact Rust-generated cb1.db with store_dns=False.
        #     (Note: locked upstream sing-box v1.14.11 itself deletes the `rdrc2`
        #     bucket on startup whenever `store_dns: true` is enabled—even on its
        #     own cache.db—so upstream's `rdrc2` reload path must be exercised with
        #     `store_dns: false, store_rdrc: true`.)
        db_rdrc = workdir / "cb1_rdrc_copy.db"
        shutil.copy2(db, db_rdrc)
        up_rdrc_port = free_port()
        cfg_rdrc = make_full_cfg(
            up_rdrc_port, db_rdrc, "", p1.port, okdns.port, fb.port,
            rs_url=rs_url, store_fakeip=False, store_dns=False, store_rdrc=True,
        )
        up_rdrc = ManagedSingBox(upstream_bin, cfg_rdrc, workdir, "cb1_upstream_rdrc", up_rdrc_port)
        try:
            _, rrej = up_rdrc.api("GET", "/dns/query?name=rej.test&type=A")
            assert extract_dns_answers(rrej) == ["8.8.8.8"], f"C-B1 rdrc2 fallback failed: {rrej}"
            assert p1.get_hits("rej.test") == 0, (
                f"C-B1 upstream did NOT hit Rust rdrc2: hits={p1.get_hits('rej.test')}"
            )
        finally:
            up_rdrc_logs = up_rdrc.stop()
        assert_clean_upstream_logs(up_rdrc_logs, "C-B1 upstream rdrc")
        assert "response rejected: cached" in up_rdrc_logs.lower(), (
            f"C-B1 expected upstream 'response rejected: cached' log:\n{up_rdrc_logs}"
        )

        # 3b. Upstream opens Rust's original cb1.db with store_fakeip + store_dns + offline rule_set.
        up_port = free_port()
        cfg2 = make_full_cfg(
            up_port, db, "", p1.port, okdns.port, fb.port,
            rs_url=rs_url, store_fakeip=True, store_dns=True, store_rdrc=False,
        )
        up = ManagedSingBox(upstream_bin, cfg2, workdir, "cb1_upstream", up_port)
        try:
            _, c = up.api("GET", "/configs")
            assert c["mode"].lower() == "global", f"C-B1 upstream mode mismatch: {c}"
            _, s = up.api("GET", "/proxies/sel")
            assert s["now"] == "b", f"C-B1 upstream selected mismatch: {s}"
            # FakeIP v4 + v6 reuse + cursor continuation!
            _, rf4 = up.api("GET", "/dns/query?name=one.fip.test&type=A")
            assert extract_dns_answers(rf4) == ["198.18.0.2"], f"C-B1 fakeip v4 mismatch: {rf4}"
            _, rf6 = up.api("GET", "/dns/query?name=one.fip.test&type=AAAA")
            assert extract_dns_answers(rf6) == ["fc00::2"], f"C-B1 fakeip v6 mismatch: {rf6}"
            _, rf4_2 = up.api("GET", "/dns/query?name=two.fip.test&type=A")
            assert extract_dns_answers(rf4_2) == ["198.18.0.3"], f"C-B1 fakeip v4 cursor: {rf4_2}"
            _, rf6_2 = up.api("GET", "/dns/query?name=two.fip.test&type=AAAA")
            assert extract_dns_answers(rf6_2) == ["fc00::3"], f"C-B1 fakeip v6 cursor: {rf6_2}"
            # DNS cache hits (regular + IPv6 ECS) with okdns STOPPED!
            _, rok = up.api("GET", "/dns/query?name=a.ok.test&type=A")
            assert extract_dns_answers(rok) == ["93.184.216.34"], f"C-B1 dns_cache hit failed: {rok}"
            _, recs = up.api("GET", "/dns/query?name=v6.ecs.test&type=AAAA")
            assert extract_dns_answers(recs) == ["2001:db8::42"], f"C-B1 IPv6 ECS dns_cache hit failed: {recs}"
        finally:
            up_logs = up.stop()
        assert_clean_upstream_logs(up_logs, "C-B1 upstream")
    finally:
        p1.close()
        okdns.close()
        fb.close()
        rs_http.close()


def run_c_b2_and_a3(rust_bin: str, upstream_bin: str, workdir: Path) -> None:
    """C-B2 + C-A3: Rust->Upstream CoW->Rust (A->B->A) with cache_id='ns-rust', >16 KiB overflow rule_set, and multi-page FakeIP+DNS."""
    db = workdir / "cb2_a3.db"
    # Build >20 KiB remote rule_set (triggers multi-page bbolt overflow).
    big_domains = [f"big-rule-{i:04d}.example.test" for i in range(900)]
    rs_body = json.dumps({"version": 2, "rules": [{"domain": big_domains}]}).encode("utf-8")
    assert len(rs_body) > 20000
    rs_http = MockRuleSetHttpServer(rs_body, etag='"big-v1"')
    rs_url = f"http://127.0.0.1:{rs_http.port}/big.json"

    dns_answers = {(f"d{i:03d}.ok.test", 1): [f"192.0.2.{(i % 250) + 1}"] for i in range(520)}
    okdns = MockTcpDnsServer(dns_answers)
    p1 = MockTcpDnsServer({})
    fb = MockTcpDnsServer({})

    try:
        # 1. Rust writes cache_id="ns-rust" with >20 KiB overflow rule_set,
        #    >2000 FakeIP entries (multi-level B+Tree), and >500 DNS entries.
        ru_port = free_port()
        cfg = make_full_cfg(ru_port, db, "ns-rust", p1.port, okdns.port, fb.port, rs_url=rs_url, store_rdrc=False)
        ru = ManagedSingBox(rust_bin, cfg, workdir, "cb2_rust_1", ru_port)
        try:
            assert ru.api("PATCH", "/configs", {"mode": "global"})[0] == 204
            assert ru.api("PUT", "/proxies/sel", {"name": "b"})[0] == 204
            # Populate 2050 FakeIP entries + 520 DNS entries using persistent HTTP keep-alive connection.
            conn = http.client.HTTPConnection("127.0.0.1", ru_port, timeout=10.0)
            fip_samples: dict[str, str] = {}
            for i in range(2050):
                host = f"f{i:04d}.fip.test"
                conn.request("GET", f"/dns/query?name={host}&type=A")
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                if i in (0, 100, 1000, 2049):
                    fip_samples[host] = extract_dns_answers(data)[0]
            for i in range(520):
                host = f"d{i:03d}.ok.test"
                conn.request("GET", f"/dns/query?name={host}&type=A")
                resp = conn.getresponse()
                _ = resp.read()
            conn.close()
            time.sleep(0.8)
        finally:
            ru.stop()

        assert db.stat().st_size > 65536, f"Expected multi-page bbolt db, got {db.stat().st_size} bytes"
        rs_http.close()
        okdns.close()

        # 2. Upstream opens Rust's multi-level + overflow DB, verifies reads, and commits live CoW writes!
        up_port = free_port()
        cfg2 = make_full_cfg(up_port, db, "ns-rust", p1.port, okdns.port, fb.port, rs_url=rs_url, store_rdrc=False)
        up = ManagedSingBox(upstream_bin, cfg2, workdir, "cb2_up", up_port)
        try:
            assert up.api("GET", "/configs")[1]["mode"].lower() == "global"
            assert up.api("GET", "/proxies/sel")[1]["now"] == "b"
            for host, expected_ip in fip_samples.items():
                got = extract_dns_answers(up.api("GET", f"/dns/query?name={host}&type=A")[1])
                assert got == [expected_ip], f"C-B2/A3 upstream FakeIP {host}: got {got}, want {expected_ip}"
            for i in (0, 250, 519):
                host = f"d{i:03d}.ok.test"
                want = f"192.0.2.{(i % 250) + 1}"
                got = extract_dns_answers(up.api("GET", f"/dns/query?name={host}&type=A")[1])
                assert got == [want], f"C-B2/A3 upstream DNS {host}: got {got}, want {want}"
            # Upstream live CoW writes on top of Rust's bbolt tree!
            # (Note: avoid PATCH /configs mode change here because upstream
            # sing-box intentionally clears dns_cache on Clash mode switch;
            # PUT /proxies/sel + a new FakeIP allocation exercise live CoW on
            # both the \x00ns-rust container and the multi-level FakeIP B+Trees.)
            assert up.api("PUT", "/proxies/sel", {"name": "a"})[0] == 204
            up_cow_ip = extract_dns_answers(up.api("GET", "/dns/query?name=up-cow.fip.test&type=A")[1])
            assert len(up_cow_ip) == 1 and up_cow_ip[0].startswith("198.18."), (
                f"C-B2 upstream FakeIP CoW alloc failed: {up_cow_ip}"
            )
            time.sleep(0.3)
        finally:
            up_logs = up.stop()
            assert_clean_upstream_logs(up_logs, "C-B2 upstream CoW")

        # 3. Rust re-opens upstream-mutated cache.db (A->B->A闭环)!
        ru_port2 = free_port()
        cfg3 = make_full_cfg(ru_port2, db, "ns-rust", p1.port, okdns.port, fb.port, rs_url=rs_url, store_rdrc=False)
        ru2 = ManagedSingBox(rust_bin, cfg3, workdir, "cb2_rust_2", ru_port2)
        try:
            assert ru2.api("GET", "/configs")[1]["mode"].lower() == "global"
            assert ru2.api("GET", "/proxies/sel")[1]["now"] == "a"
            for host, expected_ip in fip_samples.items():
                got = extract_dns_answers(ru2.api("GET", f"/dns/query?name={host}&type=A")[1])
                assert got == [expected_ip], f"C-B2 A->B->A FakeIP {host}: got {got}, want {expected_ip}"
            got_cow = extract_dns_answers(ru2.api("GET", "/dns/query?name=up-cow.fip.test&type=A")[1])
            assert got_cow == up_cow_ip, f"C-B2 A->B->A upstream FakeIP CoW mismatch: got {got_cow}, want {up_cow_ip}"
            for i in (0, 250, 519):
                host = f"d{i:03d}.ok.test"
                want = f"192.0.2.{(i % 250) + 1}"
                got = extract_dns_answers(ru2.api("GET", f"/dns/query?name={host}&type=A")[1])
                assert got == [want], f"C-B2 A->B->A DNS {host}: got {got}, want {want}"
        finally:
            ru2.stop()
    finally:
        p1.close()
        okdns.close()
        fb.close()
        rs_http.close()


def run_c_n1(rust_bin: str, upstream_bin: str, workdir: Path) -> None:
    """C-N1: Legacy JSON migration -> upstream read, corrupt recovery, CIDR reset."""
    p1 = MockTcpDnsServer({})
    okdns = MockTcpDnsServer({})
    fb = MockTcpDnsServer({})
    try:
        # 1. Legacy JSON cache.db -> Rust auto-migrates + creates .json.bak -> upstream reads migrated bbolt!
        db_mig = workdir / "cn1_mig.db"
        legacy = {
            "version": 1,
            "namespaces": {
                "": {
                    "mode": "global",
                    "selected": {"sel": "b"},
                    "fakeip": {"mig.fip.test": "198.18.0.9"},
                    "dns": None,
                }
            },
        }
        db_mig.write_text(json.dumps(legacy), encoding="utf-8")
        p_ru = free_port()
        ru = ManagedSingBox(
            rust_bin,
            make_full_cfg(p_ru, db_mig, "", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "cn1_ru_mig", p_ru,
        )
        try:
            assert ru.api("GET", "/configs")[1]["mode"].lower() == "global"
            assert ru.api("GET", "/proxies/sel")[1]["now"] == "b"
            assert extract_dns_answers(ru.api("GET", "/dns/query?name=mig.fip.test&type=A")[1]) == ["198.18.0.9"]
        finally:
            ru.stop()
        assert any(p.name.startswith("cn1_mig.db.json.bak-") for p in workdir.iterdir()), "missing .json.bak"

        # Upstream opens the migrated bbolt DB cleanly!
        p_up = free_port()
        up = ManagedSingBox(
            upstream_bin,
            make_full_cfg(p_up, db_mig, "", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "cn1_up_mig", p_up,
        )
        try:
            assert up.api("GET", "/configs")[1]["mode"].lower() == "global"
            assert up.api("GET", "/proxies/sel")[1]["now"] == "b"
        finally:
            assert_clean_upstream_logs(up.stop(), "C-N1 upstream migrated DB")

        # 2. Corrupt cache.db -> moved to .corrupt-* and starts cleanly.
        db_bad = workdir / "cn1_bad.db"
        db_bad.write_bytes(b"\xde\xad\xbe\xef" * 100)
        p_ru2 = free_port()
        ru2 = ManagedSingBox(
            rust_bin,
            make_full_cfg(p_ru2, db_bad, "", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "cn1_ru_bad", p_ru2,
        )
        try:
            assert ru2.api("GET", "/configs")[1]["mode"].lower() == "rule"
        finally:
            ru2.stop()
        assert any(p.name.startswith("cn1_bad.db.corrupt-") for p in workdir.iterdir()), "missing .corrupt"

        # 3. FakeIP CIDR change resets both v4 & v6!
        db_cidr = workdir / "cn1_cidr.db"
        p_ru3 = free_port()
        ru3 = ManagedSingBox(
            rust_bin,
            make_full_cfg(p_ru3, db_cidr, "", p1.port, okdns.port, fb.port, store_dns=False, store_rdrc=False),
            workdir, "cn1_cidr_1", p_ru3,
        )
        try:
            assert extract_dns_answers(ru3.api("GET", "/dns/query?name=a.fip.test&type=A")[1]) == ["198.18.0.2"]
            assert extract_dns_answers(ru3.api("GET", "/dns/query?name=a.fip.test&type=AAAA")[1]) == ["fc00::2"]
            assert extract_dns_answers(ru3.api("GET", "/dns/query?name=b.fip.test&type=AAAA")[1]) == ["fc00::3"]
        finally:
            ru3.stop()

        # Change inet4_range only -> BOTH v4 and v6 reset, so new query allocates fc00::2 again!
        p_ru4 = free_port()
        ru4 = ManagedSingBox(
            rust_bin,
            make_full_cfg(
                p_ru4, db_cidr, "", p1.port, okdns.port, fb.port,
                inet4_range="198.19.0.0/16", store_dns=False, store_rdrc=False,
            ),
            workdir, "cn1_cidr_2", p_ru4,
        )
        try:
            assert extract_dns_answers(ru4.api("GET", "/dns/query?name=fresh.fip.test&type=A")[1]) == ["198.19.0.2"]
            assert extract_dns_answers(ru4.api("GET", "/dns/query?name=fresh.fip.test&type=AAAA")[1]) == ["fc00::2"]
        finally:
            ru4.stop()

        # 4. Expired DNS cache entry filtered on reload (TTL=1s expires -> re-queried from upstream).
        db_exp = workdir / "cn1_exp.db"
        exp_dns = MockTcpDnsServer({("short.ok.test", 1): ["198.51.100.1"]}, ttl=1)
        try:
            p_ru5 = free_port()
            ru5 = ManagedSingBox(
                rust_bin,
                make_full_cfg(
                    p_ru5, db_exp, "", p1.port, exp_dns.port, fb.port,
                    store_fakeip=False, store_dns=True, store_rdrc=False,
                ),
                workdir, "cn1_exp_1", p_ru5,
            )
            try:
                assert extract_dns_answers(ru5.api("GET", "/dns/query?name=short.ok.test&type=A")[1]) == ["198.51.100.1"]
                assert exp_dns.get_hits("short.ok.test") == 1
                time.sleep(0.7)  # flush debounced store_dns while still valid or on SIGTERM
            finally:
                ru5.stop()

            # Wait past 1s TTL, update upstream answer, and restart Rust on the same cache.db.
            time.sleep(1.5)
            exp_dns.answers[("short.ok.test", 1)] = ["198.51.100.2"]
            exp_dns.reset_hits()

            p_ru6 = free_port()
            ru6 = ManagedSingBox(
                rust_bin,
                make_full_cfg(
                    p_ru6, db_exp, "", p1.port, exp_dns.port, fb.port,
                    store_fakeip=False, store_dns=True, store_rdrc=False,
                ),
                workdir, "cn1_exp_2", p_ru6,
            )
            try:
                got = extract_dns_answers(ru6.api("GET", "/dns/query?name=short.ok.test&type=A")[1])
                assert got == ["198.51.100.2"], f"C-N1 expired DNS entry was served stale: {got}"
                assert exp_dns.get_hits("short.ok.test") == 1, (
                    f"C-N1 expected fresh upstream query after expiry, hits={exp_dns.get_hits('short.ok.test')}"
                )
            finally:
                ru6.stop()
        finally:
            exp_dns.close()
    finally:
        p1.close()
        okdns.close()
        fb.close()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--strict", action="store_true", help="Fail if upstream binary is missing")
    parser.add_argument("--keep-workdir", action="store_true", help="Keep temporary workdir even on pass")
    parser.add_argument("--rust-bin", default=os.environ.get("RUST_BIN", DEFAULT_RUST))
    parser.add_argument("--upstream-bin", default=os.environ.get("UPSTREAM_BIN", DEFAULT_UPSTREAM))
    args = parser.parse_args()

    if not Path(args.rust_bin).exists():
        print(f"ERROR: Rust binary not found: {args.rust_bin}", file=sys.stderr)
        return 1
    if not Path(args.upstream_bin).exists():
        msg = f"Upstream sing-box binary not found: {args.upstream_bin}"
        if args.strict:
            print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        print(f"SKIP: {msg}")
        return 0

    workdir = Path(tempfile.mkdtemp(prefix="singbox-cache-bbolt-interop-"))
    cases = [
        ("C-A1", lambda: run_c_a1(args.rust_bin, args.upstream_bin, workdir)),
        ("C-A2", lambda: run_c_a2(args.rust_bin, args.upstream_bin, workdir)),
        ("C-B1", lambda: run_c_b1(args.rust_bin, args.upstream_bin, workdir)),
        ("C-B2+C-A3", lambda: run_c_b2_and_a3(args.rust_bin, args.upstream_bin, workdir)),
        ("C-N1", lambda: run_c_n1(args.rust_bin, args.upstream_bin, workdir)),
    ]
    failed = 0
    for name, fn in cases:
        t0 = time.monotonic()
        try:
            fn()
            dt = time.monotonic() - t0
            print(f"[PASS] {name} ({dt:.2f}s)")
        except Exception as exc:
            dt = time.monotonic() - t0
            print(f"[FAIL] {name} ({dt:.2f}s): {exc}", file=sys.stderr)
            failed += 1

    if failed == 0 and not args.keep_workdir:
        shutil.rmtree(workdir, ignore_errors=True)
        print(f"Summary: {len(cases) - failed}/{len(cases)} passed")
    else:
        print(f"Summary: {len(cases) - failed}/{len(cases)} passed (workdir={workdir})")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

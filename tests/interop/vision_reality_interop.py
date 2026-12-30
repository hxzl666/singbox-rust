#!/usr/bin/env python3
"""Vision 0x02 + REALITY interoperability harness (M1-M4 x T1-T9).

Peer matrix (self-to-self never counts):
  M1: Rust (singbox-native) client -> Xray-core server       (Plain TLS 1.3 + REALITY, T1-T8)
  M2: Xray-core client             -> Rust (singbox-native)  (Plain TLS 1.3 + REALITY, T1-T9)
  M3: Rust (singbox-native) client -> sing-box 1.14.11 srv   (Plain TLS 1.3 + REALITY, T1-T8)
  M4: sing-box 1.14.11 client      -> Rust (singbox-native)  (Plain TLS 1.3 + REALITY, T1-T9)

Cases:
  T1: Vision 0x02 with payload (small <900B + >8192B cross-fragment 16384B, >=4 MiB SHA-256)
  T2: Empty 0x02 (server-first appdata) + half-close (SHUT_WR / TCP FIN, no close_notify leak)
  T3: Non-TLS 1.3 downgrade 0x01 negative control (plaintext 10+ pkts & inner TLS 1.2)
  T4: Outer/inner record split (1B/3B/7B) & 0x02+raw-inner coalescing fuzzing
  T5: 8 concurrent inner TLS 1.3 streams x 1 MiB (8191/8192/8193/16384/16385B boundaries)
  T6: REALITY auth failure -> dest transparent splice (6 triggers + 100% raw byte SHA-256)
  T7: REALITY limit_fallback_upload/download (snake_case, camelCase, bytes_per_sec=0)
  T8: REALITY spider_x auth-failure crawler (default http/1.1 GET + forced h2 skip; must error)
  T9: REALITY multi/empty short_id, valid max_time_difference, loud-fail unsupported fields

Machine-assertable wire oracles (spec §2.3):
  1) True 0x02 direct splice byte oracle (R1 encrypted; R2..Rn verbatim; exact record boundary)
  2) REALITY fallback byte equality (sha256(c2s) == sha256(s2d), sha256(d2s) == sha256(s2c))
  3) REALITY handshake features (32B non-zero session_id, TLS 1.3, [0x11ec,0x001d] on Rust, no HRR)
  4) End-to-end payload SHA-256 equality

Environment variables:
  RUST_BIN        Path to singbox-native binary (default: target/release or target/debug)
  UPSTREAM_BIN    Path to upstream sing-box 1.14.11 binary
  XRAY_BIN        Path to Xray-core binary (e.g. v26.12.22)
  INTEROP_WORKDIR Working directory for certs, configs, logs, pcaps, report.json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DEFAULT_WORKDIR = os.environ.get("INTEROP_WORKDIR", "/tmp/singbox-vision-reality-interop")
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

ALL_GROUPS = ("M1", "M2", "M3", "M4")
ALL_CASES = ("T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9")

GROUP_META = {
    "M1": {"client": "rust", "server": "xray", "cases": ("T1", "T2", "T3", "T4", "T5", "T8")},
    "M2": {"client": "xray", "server": "rust", "cases": ("T1", "T2", "T3", "T4", "T5", "T6", "T7", "T9")},
    "M3": {"client": "rust", "server": "upstream", "cases": ("T1", "T2", "T3", "T4", "T5", "T8")},
    "M4": {"client": "upstream", "server": "rust", "cases": ("T1", "T2", "T3", "T4", "T5", "T6", "T7", "T9")},
}


def default_rust_bin() -> str:
    env = os.environ.get("RUST_BIN")
    if env:
        return env
    rel = os.path.join(REPO, "target/release/sing-box")
    if os.path.isfile(rel):
        return rel
    return os.path.join(REPO, "target/debug/sing-box")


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


def default_xray_bin() -> str:
    env = os.environ.get("XRAY_BIN")
    if env:
        return env
    for cand in ("/tmp/xray/xray", shutil.which("xray") or ""):
        if cand and os.path.isfile(cand):
            return cand
    return "/tmp/xray/xray"


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port 127.0.0.1:{port} did not become ready within {timeout}s")


def deterministic_bytes(size: int, seed: int = 1) -> bytes:
    # Fast deterministic pseudo-random stream (not easily compressible, unique per offset).
    out = bytearray()
    ctr = 0
    while len(out) < size:
        block = hashlib.sha256(struct.pack(">II", seed, ctr)).digest()
        out.extend(block)
        ctr += 1
    return bytes(out[:size])


def ensure_certs(workdir: str) -> dict[str, str]:
    """Generate throwaway CA + leaf cert (SAN localhost, 127.0.0.1) under workdir."""
    ca = os.path.join(workdir, "ca.pem")
    ca_key = os.path.join(workdir, "ca-key.pem")
    cert = os.path.join(workdir, "cert.pem")
    key = os.path.join(workdir, "key.pem")
    if not all(os.path.exists(p) for p in (ca, cert, key)):
        def sh(*args: str) -> None:
            subprocess.run(args, check=True, capture_output=True, text=True)

        sh(
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
            "-subj", "/CN=vision-reality-test-ca",
            "-keyout", ca_key, "-out", ca,
        )
        csr = os.path.join(workdir, "leaf.csr")
        ext = os.path.join(workdir, "leaf.ext")
        sh(
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=localhost", "-keyout", key, "-out", csr,
        )
        with open(ext, "w", encoding="utf-8") as f:
            f.write("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
        sh(
            "openssl", "x509", "-req", "-days", "30", "-in", csr,
            "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
            "-extfile", ext, "-out", cert,
        )
    der = subprocess.run(
        ["openssl", "x509", "-in", cert, "-outform", "DER"],
        check=True, capture_output=True,
    ).stdout
    pin_sha256 = hashlib.sha256(der).hexdigest()
    return {
        "ca": ca,
        "cert": cert,
        "key": key,
        "ca_pem": open(ca, encoding="utf-8").read(),
        "cert_pem": open(cert, encoding="utf-8").read(),
        "key_pem": open(key, encoding="utf-8").read(),
        "pin_sha256": pin_sha256,
    }


def generate_reality_keypair(rust_bin: Optional[str] = None) -> tuple[str, str]:
    """Generate X25519 REALITY keypair (base64url without padding)."""
    if rust_bin and os.path.isfile(rust_bin):
        p = subprocess.run(
            [rust_bin, "generate", "reality-keypair"],
            capture_output=True, text=True,
        )
        if p.returncode == 0:
            priv = pub = None
            for line in p.stdout.splitlines():
                if line.startswith("PrivateKey:"):
                    priv = line.split(":", 1)[1].strip()
                elif line.startswith("PublicKey:"):
                    pub = line.split(":", 1)[1].strip()
            if priv and pub:
                return priv, pub
    pem = subprocess.check_output(["openssl", "genpkey", "-algorithm", "x25519"])
    priv_der = subprocess.check_output(["openssl", "pkey", "-outform", "DER"], input=pem)
    pub_der = subprocess.check_output(["openssl", "pkey", "-pubout", "-outform", "DER"], input=pem)
    priv = base64.urlsafe_b64encode(priv_der[-32:]).decode("ascii").rstrip("=")
    pub = base64.urlsafe_b64encode(pub_der[-32:]).decode("ascii").rstrip("=")
    return priv, pub


# ---------------------------------------------------------------------------
# TLS Wire Parsers & Spec §2.3 Byte-Level Oracles
# ---------------------------------------------------------------------------


def parse_tls_records(buf: bytes) -> tuple[list[tuple[int, int, bytes, int, int]], int]:
    """Parse consecutive TLS records from offset 0.

    Returns ([(content_type, version_u16, raw_record, start, end), ...], end_cursor).
    """
    records: list[tuple[int, int, bytes, int, int]] = []
    off = 0
    n = len(buf)
    while off + 5 <= n:
        ctype = buf[off]
        ver_hi = buf[off + 1]
        ver_lo = buf[off + 2]
        if ctype not in (20, 21, 22, 23) or ver_hi != 0x03 or ver_lo > 0x04:
            break
        rlen = (buf[off + 3] << 8) | buf[off + 4]
        if off + 5 + rlen > n:
            break
        raw = buf[off : off + 5 + rlen]
        records.append((ctype, (ver_hi << 8) | ver_lo, raw, off, off + 5 + rlen))
        off += 5 + rlen
    return records, off


def _reassemble_handshake(buf: bytes) -> bytes:
    records, _ = parse_tls_records(buf)
    out = bytearray()
    for ctype, _ver, raw, _s, _e in records:
        if ctype == 22:
            out.extend(raw[5:])
        elif out:
            break
    return bytes(out)


def parse_client_hello(buf: bytes) -> dict[str, Any]:
    hs = _reassemble_handshake(buf)
    if len(hs) < 4 or hs[0] != 0x01:
        raise ValueError(f"not a ClientHello handshake (len={len(hs)}, type={hs[0] if hs else None})")
    hlen = (hs[1] << 16) | (hs[2] << 8) | hs[3]
    if len(hs) < 4 + hlen:
        raise ValueError(f"truncated ClientHello: have {len(hs) - 4}, need {hlen}")
    body = hs[4 : 4 + hlen]
    pos = 0
    legacy_version = struct.unpack_from(">H", body, pos)[0]
    pos += 2
    random_bytes = body[pos : pos + 32]
    pos += 32
    sid_len = body[pos]
    pos += 1
    session_id = body[pos : pos + sid_len]
    pos += sid_len
    cs_len = struct.unpack_from(">H", body, pos)[0]
    pos += 2 + cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    extensions: dict[int, bytes] = {}
    if pos + 2 <= len(body):
        ext_total = struct.unpack_from(">H", body, pos)[0]
        pos += 2
        end = min(len(body), pos + ext_total)
        while pos + 4 <= end:
            et, el = struct.unpack_from(">HH", body, pos)
            pos += 4
            extensions[et] = body[pos : pos + el]
            pos += el

    supported_versions: list[int] = []
    if 0x002B in extensions and len(extensions[0x002B]) >= 1:
        sv = extensions[0x002B]
        sv_len = sv[0]
        for i in range(1, min(len(sv), 1 + sv_len), 2):
            supported_versions.append(struct.unpack_from(">H", sv, i)[0])

    key_share_groups: list[int] = []
    if 0x0033 in extensions and len(extensions[0x0033]) >= 2:
        ks = extensions[0x0033]
        ks_len = struct.unpack_from(">H", ks, 0)[0]
        kpos = 2
        kend = min(len(ks), 2 + ks_len)
        while kpos + 4 <= kend:
            grp, glen = struct.unpack_from(">HH", ks, kpos)
            key_share_groups.append(grp)
            kpos += 4 + glen

    sni: Optional[str] = None
    if 0x0000 in extensions and len(extensions[0x0000]) >= 5:
        sn = extensions[0x0000]
        if sn[2] == 0:
            slen = struct.unpack_from(">H", sn, 3)[0]
            sni = sn[5 : 5 + slen].decode("ascii", errors="replace")

    return {
        "legacy_version": legacy_version,
        "random": random_bytes,
        "session_id": session_id,
        "session_id_len": sid_len,
        "supported_versions": supported_versions,
        "key_share_groups": key_share_groups,
        "sni": sni,
    }


def parse_server_hello(buf: bytes) -> dict[str, Any]:
    hs = _reassemble_handshake(buf)
    if len(hs) < 4 or hs[0] != 0x02:
        raise ValueError(f"not a ServerHello handshake (len={len(hs)}, type={hs[0] if hs else None})")
    hlen = (hs[1] << 16) | (hs[2] << 8) | hs[3]
    if len(hs) < 4 + hlen:
        raise ValueError(f"truncated ServerHello: have {len(hs) - 4}, need {hlen}")
    body = hs[4 : 4 + hlen]
    random_bytes = body[2:34]
    return {
        "random": random_bytes,
        "is_hrr": random_bytes == HRR_RANDOM,
    }


def assert_reality_handshake_oracle(
    outer_c2s: bytes,
    outer_s2c: bytes,
    is_rust_client: bool,
) -> dict[str, Any]:
    """Spec §2.3(3): REALITY handshake features & zero HelloRetryRequest."""
    ch = parse_client_hello(outer_c2s)
    sh = parse_server_hello(outer_s2c)
    if ch["session_id_len"] != 32 or ch["session_id"] == b"\x00" * 32:
        raise AssertionError(
            f"REALITY ClientHello legacy_session_id invalid: len={ch['session_id_len']} all_zero={ch['session_id'] == b'\\x00'*32}"
        )
    if 0x0304 not in ch["supported_versions"]:
        raise AssertionError(
            f"REALITY ClientHello missing TLS 1.3 (0x0304): {ch['supported_versions']}"
        )
    if is_rust_client and ch["key_share_groups"] != [0x11EC, 0x001D]:
        raise AssertionError(
            f"Rust REALITY ClientHello key_share_groups={[hex(g) for g in ch['key_share_groups']]}, expected [0x11ec, 0x001d]"
        )
    if sh["is_hrr"]:
        raise AssertionError("REALITY ServerHello triggered unexpected HelloRetryRequest")
    return {
        "session_id_len": ch["session_id_len"],
        "key_share_groups": [hex(g) for g in ch["key_share_groups"]],
        "is_hrr": sh["is_hrr"],
        "sni": ch["sni"],
    }


def assert_vision_direct_splice(
    inner_wire: bytes,
    outer_wire: bytes,
    direction: str,
    min_direct_large_records: int = 4,
) -> dict[str, Any]:
    """Spec §2.3(1): Machine-assertable True 0x02 Direct Splice byte oracle.

    Verifies:
      1) Initial inner TLS 1.3 ApplicationData record(s) (before switch) do NOT appear
         verbatim in outer_wire (proving outer TLS + Vision 0x02 wrapped R1).
      2) Subsequent inner TLS 1.3 ApplicationData records (at least `min_direct_large_records`
         records >= 1024 bytes) appear verbatim byte-for-byte in exact order in outer_wire
         (fails loudly if degraded to 0x01 / double-TLS).
      3) The first verbatim direct inner record starts at an EXACT outer TLS record boundary
         (walking outer TLS records from offset 0 lands at `pos` with offset diff == 0,
         zero dirty bytes, zero padding residue, zero close_notify alert before `pos`).
    """
    inner_recs, _ = parse_tls_records(inner_wire)
    inner_appdata = [raw for ctype, ver, raw, _s, _e in inner_recs if ctype == 23 and ver == 0x0303]
    if len(inner_appdata) < min_direct_large_records + 1:
        raise AssertionError(
            f"[{direction}] insufficient inner TLS 1.3 appdata records: got {len(inner_appdata)}, need >= {min_direct_large_records + 1}"
        )

    # Locate the first inner appdata record that appears verbatim in outer_wire.
    first_direct_idx: Optional[int] = None
    first_direct_pos: Optional[int] = None
    for idx, rec in enumerate(inner_appdata):
        pos = outer_wire.find(rec)
        if pos != -1:
            first_direct_idx = idx
            first_direct_pos = pos
            break

    if first_direct_idx is None or first_direct_pos is None:
        raise AssertionError(
            f"[{direction}] FAIL: degraded to 0x01 / double-TLS — 0/{len(inner_appdata)} inner TLS 1.3 appdata records found verbatim on outer wire"
        )

    # Assertion 1: outer TLS encryption MUST cover at least R1 (the first 17 03 03 record).
    if first_direct_idx == 0:
        raise AssertionError(
            f"[{direction}] Assertion 1 failed: R1 appeared verbatim on outer wire without outer Vision 0x02 wrapping"
        )
    r1_ciphertext = inner_appdata[0][5:]
    if len(r1_ciphertext) >= 32 and outer_wire.find(r1_ciphertext) != -1:
        raise AssertionError(
            f"[{direction}] Assertion 1 failed: R1 ciphertext body leaked verbatim into outer wire"
        )

    # Assertion 2: all subsequent records from first_direct_idx onward must appear verbatim in order.
    cursor = first_direct_pos
    large_direct_count = 0
    matched_direct_count = 0
    for rec in inner_appdata[first_direct_idx:]:
        pos = outer_wire.find(rec, cursor)
        if pos == -1:
            raise AssertionError(
                f"[{direction}] Assertion 2 failed (degraded to 0x01 / double-TLS or truncated): "
                f"direct record #{matched_direct_count} (len={len(rec)}) missing after outer offset {cursor}"
            )
        if matched_direct_count > 0 and pos != cursor:
            raise AssertionError(
                f"[{direction}] Assertion 2 failed: non-contiguous gap of {pos - cursor} bytes between raw inner records at outer offset {cursor}"
            )
        cursor = pos + len(rec)
        matched_direct_count += 1
        if len(rec) >= 1024:
            large_direct_count += 1

    if large_direct_count < min_direct_large_records:
        raise AssertionError(
            f"[{direction}] Assertion 2 failed: only {large_direct_count} direct records >=1KiB verified, need >= {min_direct_large_records}"
        )

    # Assertion 3: exact outer TLS record boundary at first_direct_pos, zero dirty bytes / close_notify.
    outer_recs, _outer_end = parse_tls_records(outer_wire)
    boundary_matched = False
    outer_recs_before_splice = 0
    for ctype, _ver, _raw, start, end in outer_recs:
        if start == first_direct_pos:
            boundary_matched = True
            break
        if end > first_direct_pos:
            raise AssertionError(
                f"[{direction}] Assertion 3 failed: first direct record at offset {first_direct_pos} "
                f"falls inside outer TLS record [{start}, {end}) (offset diff = {first_direct_pos - start})"
            )
        if ctype == 21:
            raise AssertionError(
                f"[{direction}] Assertion 3 failed: unexpected TLS alert (0x15) at outer offset {start} before direct splice"
            )
        outer_recs_before_splice += 1

    if not boundary_matched:
        raise AssertionError(
            f"[{direction}] Assertion 3 failed: outer TLS record chain did not land cleanly on direct splice offset {first_direct_pos}"
        )

    return {
        "direction": direction,
        "inner_appdata_total": len(inner_appdata),
        "first_direct_idx": first_direct_idx,
        "first_direct_outer_offset": first_direct_pos,
        "outer_records_before_splice": outer_recs_before_splice,
        "matched_direct_records": matched_direct_count,
        "large_direct_records_ge_1k": large_direct_count,
    }


# ---------------------------------------------------------------------------
# Transparent TCP Wire-Tap & Split/Coalesce Fuzzer
# ---------------------------------------------------------------------------


@dataclass
class TapConnRecord:
    c2s: bytearray = field(default_factory=bytearray)
    s2c: bytearray = field(default_factory=bytearray)


class TcpWireTap:
    """In-process transparent TCP tap with optional split / coalesce / delay fuzzing."""

    def __init__(
        self,
        target_port: int,
        split_pattern: Optional[list[int]] = None,
        split_limit_bytes: int = 8192,
        coalesce_after_appdata: bool = False,
        initial_c2s_delay_sec: float = 0.0,
    ) -> None:
        self.target_port = target_port
        self.split_pattern = split_pattern
        self.split_limit_bytes = split_limit_bytes
        self.coalesce_after_appdata = coalesce_after_appdata
        self.initial_c2s_delay_sec = initial_c2s_delay_sec
        self.lock = threading.Lock()
        self.conns: list[TapConnRecord] = []
        self._stop = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def reset_captures(self) -> None:
        with self.lock:
            self.conns.clear()

    def latest_capture(self) -> TapConnRecord:
        with self.lock:
            if not self.conns:
                raise RuntimeError("TcpWireTap recorded zero connections")
            return self.conns[-1]

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            rec = TapConnRecord()
            with self.lock:
                self.conns.append(rec)
            threading.Thread(target=self._handle_conn, args=(client, rec), daemon=True).start()

    def _send_fuzzed(
        self,
        dst: socket.socket,
        data: bytes,
        sent_so_far: int,
        is_c2s: bool,
        coalesce_buf: Optional[bytearray],
    ) -> int:
        if is_c2s and sent_so_far == 0 and self.initial_c2s_delay_sec > 0:
            time.sleep(self.initial_c2s_delay_sec)

        if coalesce_buf is not None:
            # Coalesce multiple outer 17 03 03 records (including 0x02 + first raw inner record)
            # into a single sendall() once we have accumulated >= 2 appdata records or >= 16 KiB.
            coalesce_buf.extend(data)
            recs, _ = parse_tls_records(bytes(coalesce_buf))
            appdata_count = sum(1 for ct, _, _, _, _ in recs if ct == 23)
            if appdata_count >= 2 or len(coalesce_buf) >= 24576:
                dst.sendall(bytes(coalesce_buf))
                n = len(coalesce_buf)
                coalesce_buf.clear()
                return sent_so_far + n
            return sent_so_far

        if self.split_pattern and sent_so_far < self.split_limit_bytes:
            idx = 0
            off = 0
            pat = self.split_pattern
            while off < len(data):
                step = pat[idx % len(pat)] if (sent_so_far + off) < self.split_limit_bytes else len(data) - off
                chunk = data[off : off + step]
                dst.sendall(chunk)
                off += len(chunk)
                idx += 1
                if (sent_so_far + off) < self.split_limit_bytes:
                    time.sleep(0.0002)
            return sent_so_far + len(data)

        dst.sendall(data)
        return sent_so_far + len(data)

    def _handle_conn(self, client: socket.socket, rec: TapConnRecord) -> None:
        try:
            upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
        except OSError:
            client.close()
            return
        try:
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        def pump(src: socket.socket, dst: socket.socket, buf: bytearray, is_c2s: bool) -> None:
            sent = 0
            c_buf: Optional[bytearray] = bytearray() if self.coalesce_after_appdata else None
            # When coalescing, only begin buffering once outer TLS handshake finishes (first 0x17 seen).
            coalescing_active = False
            try:
                while True:
                    if c_buf is not None and coalescing_active and len(c_buf) > 0:
                        rlist, _, _ = select.select([src], [], [], 0.08)
                        if not rlist:
                            dst.sendall(bytes(c_buf))
                            sent += len(c_buf)
                            c_buf.clear()
                            coalescing_active = False
                            continue
                    data = src.recv(65536)
                    if not data:
                        if c_buf:
                            dst.sendall(bytes(c_buf))
                            c_buf.clear()
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        break
                    with self.lock:
                        buf.extend(data)
                    if self.coalesce_after_appdata and not coalescing_active and 0x17 in data:
                        # Activate coalescing for the window covering Vision 0x02 + first raw record.
                        coalescing_active = True
                    active_buf = c_buf if coalescing_active else None
                    sent = self._send_fuzzed(dst, data, sent, is_c2s, active_buf)
                    if coalescing_active and c_buf is not None and len(c_buf) == 0 and sent > 0:
                        # Flushed the coalesced 0x02 + raw inner burst; resume normal pass-through.
                        coalescing_active = False
            except OSError:
                pass

        t1 = threading.Thread(target=pump, args=(client, upstream, rec.c2s, True), daemon=True)
        t2 = threading.Thread(target=pump, args=(upstream, client, rec.s2c, False), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client.close()
        upstream.close()

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Local Inner Target Servers & Camouflage HTTPS Dest Server
# ---------------------------------------------------------------------------


class InnerEchoServer:
    """Inner target server: TLS 1.3 echo / server-first TLS 1.3 / TLS 1.2 / plaintext."""

    def __init__(
        self,
        mode: str,
        cert_file: Optional[str] = None,
        key_file: Optional[str] = None,
        num_tickets: int = 0,
        server_first_payload: bytes = b"",
    ) -> None:
        self.mode = mode  # "tls13", "tls12", "plain", "tls13_server_first"
        self.server_first_payload = server_first_payload
        self._stop = threading.Event()
        self.ctx: Optional[ssl.SSLContext] = None
        if mode in ("tls13", "tls13_server_first", "tls12"):
            assert cert_file and key_file
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert_file, key_file)
            if mode in ("tls13", "tls13_server_first"):
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                ctx.num_tickets = num_tickets
            else:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            self.ctx = ctx

        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, raw_sock: socket.socket) -> None:
        s: socket.socket = raw_sock
        try:
            s.settimeout(30)
            if self.ctx is not None:
                s = self.ctx.wrap_socket(raw_sock, server_side=True)
            if self.mode == "tls13_server_first" and self.server_first_payload:
                # Send >=4 records >=1KiB before client writes any appdata to force server-side 0x02 first.
                chunk_size = 2048
                for off in range(0, len(self.server_first_payload), chunk_size):
                    s.sendall(self.server_first_payload[off : off + chunk_size])
            while True:
                data = s.recv(65536)
                if not data:
                    break
                s.sendall(data)
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass


class DestHttpsServer:
    """Local camouflage HTTPS dest server for REALITY fallback / limit_fallback / spider_x.

    Handles both TLS HTTPS requests and raw non-TLS fallback bytes (T6 item 6).
    """

    def __init__(self, cert_file: str, key_file: str, alpn: Optional[list[str]] = None) -> None:
        self.cert_file = cert_file
        self.key_file = key_file
        self.alpn = alpn if alpn is not None else ["http/1.1"]
        self.lock = threading.Lock()
        self.handshakes: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []
        self.raw_non_tls: list[bytes] = []
        self._stop = threading.Event()

        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert_file, key_file)
        if self.alpn:
            self.ctx.set_alpn_protocols(self.alpn)

        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def reset_records(self) -> None:
        with self.lock:
            self.handshakes.clear()
            self.requests.clear()
            self.raw_non_tls.clear()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, raw_sock: socket.socket) -> None:
        try:
            raw_sock.settimeout(10)
            peek = raw_sock.recv(1, socket.MSG_PEEK)
            if not peek:
                raw_sock.close()
                return
            if peek[0] != 0x16:
                # Non-TLS garbage fallback (T6 item 6): drain and send marker response.
                buf = raw_sock.recv(65536)
                with self.lock:
                    self.raw_non_tls.append(buf)
                digest = hashlib.sha256(buf).hexdigest()[:16].encode("ascii")
                raw_sock.sendall(b"RAW-NON-TLS-DEST:" + digest + b"\n")
                raw_sock.close()
                return

            tls = self.ctx.wrap_socket(raw_sock, server_side=True)
            alpn_neg = tls.selected_alpn_protocol()
            with self.lock:
                self.handshakes.append({"alpn": alpn_neg, "version": tls.version()})

            # Read HTTP/1.1 request headers (if negotiated http/1.1 or no ALPN).
            req_buf = bytearray()
            tls.settimeout(15)
            while b"\r\n\r\n" not in req_buf and len(req_buf) < 65536:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                req_buf.extend(chunk)
            if b"\r\n\r\n" not in req_buf:
                tls.close()
                return
            hdr_end = req_buf.index(b"\r\n\r\n") + 4
            hdr_text = bytes(req_buf[:hdr_end]).decode("iso-8859-1", errors="replace")
            lines = hdr_text.split("\r\n")
            req_line = lines[0]
            parts = req_line.split(" ")
            method = parts[0] if len(parts) >= 1 else ""
            path = parts[1] if len(parts) >= 2 else "/"
            headers: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            with self.lock:
                self.requests.append({
                    "method": method,
                    "path": path,
                    "req_line": req_line,
                    "host": headers.get("host", ""),
                    "alpn": alpn_neg,
                })

            if method == "POST" and path == "/upload":
                clen = int(headers.get("content-length", "0"))
                body = bytearray(req_buf[hdr_end:])
                while len(body) < clen:
                    chunk = tls.recv(min(65536, clen - len(body)))
                    if not chunk:
                        break
                    body.extend(chunk)
                digest = hashlib.sha256(bytes(body[:clen])).hexdigest().encode("ascii")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    + f"Content-Length: {len(digest)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + digest
                )
                tls.sendall(resp)
            elif method == "GET" and path.startswith("/bulk/"):
                size = int(path.split("/bulk/", 1)[1])
                payload = deterministic_bytes(size, seed=77)
                hdr = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/octet-stream\r\n"
                    + f"Content-Length: {size}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                )
                tls.sendall(hdr)
                for off in range(0, size, 16384):
                    tls.sendall(payload[off : off + 16384])
            else:
                body = f"REALITY-DEST-OK-{path}".encode("utf-8")
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + body
                )
                tls.sendall(resp)
            tls.close()
        except OSError:
            try:
                raw_sock.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Config Builders (singbox-native, upstream sing-box 1.14.11, Xray-core)
# ---------------------------------------------------------------------------


def build_singbox_server_cfg(
    listen_port: int,
    transport: str,
    certs: dict[str, str],
    reality_priv: str = "",
    short_ids: Optional[list[str]] = None,
    dest_port: int = 0,
    max_time_difference: Optional[str] = None,
    limit_fallback_upload: Optional[dict[str, int]] = None,
    limit_fallback_download: Optional[dict[str, int]] = None,
    camel_case_limit: bool = False,
) -> dict[str, Any]:
    if transport == "tls":
        tls: dict[str, Any] = {
            "enabled": True,
            "server_name": "localhost",
            "certificate_path": certs["cert"],
            "key_path": certs["key"],
        }
    else:
        r_obj: dict[str, Any] = {
            "enabled": True,
            "handshake": {"server": "127.0.0.1", "server_port": dest_port},
            "private_key": reality_priv,
            "short_id": short_ids if short_ids is not None else ["abcd"],
        }
        if max_time_difference is not None:
            r_obj["max_time_difference"] = max_time_difference
        if limit_fallback_upload is not None:
            k = "limitFallbackUpload" if camel_case_limit else "limit_fallback_upload"
            r_obj[k] = limit_fallback_upload
        if limit_fallback_download is not None:
            k = "limitFallbackDownload" if camel_case_limit else "limit_fallback_download"
            r_obj[k] = limit_fallback_download
        tls = {"enabled": True, "server_name": "localhost", "reality": r_obj}

    return {
        "log": {"level": "debug"},
        "inbounds": [
            {
                "type": "vless",
                "tag": "vless-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
                "users": [{"uuid": UUID, "flow": "xtls-rprx-vision"}],
                "tls": tls,
            }
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"final": "direct"},
    }


def build_singbox_client_cfg(
    socks_port: int,
    server_port: int,
    transport: str,
    certs: dict[str, str],
    is_upstream: bool = False,
    reality_pub: str = "",
    short_id: str = "abcd",
    server_name: str = "localhost",
    spider_x: Optional[str] = None,
    alpn: Optional[list[str]] = None,
) -> dict[str, Any]:
    if transport == "tls":
        tls: dict[str, Any] = {
            "enabled": True,
            "server_name": server_name,
            "certificate": certs["ca_pem"],
        }
    else:
        r_obj: dict[str, Any] = {
            "enabled": True,
            "public_key": reality_pub,
            "short_id": short_id,
        }
        if spider_x is not None:
            r_obj["spider_x"] = spider_x
        tls = {
            "enabled": True,
            "server_name": server_name,
            "reality": r_obj,
        }
        if spider_x is not None:
            tls["certificate"] = certs["ca_pem"]
        if is_upstream:
            # Upstream sing-box 1.14.11 requires uTLS when REALITY client is enabled.
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
    if alpn is not None:
        tls["alpn"] = alpn

    return {
        "log": {"level": "debug"},
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }
        ],
        "outbounds": [
            {
                "type": "vless",
                "tag": "vless-out",
                "server": "127.0.0.1",
                "server_port": server_port,
                "uuid": UUID,
                "flow": "xtls-rprx-vision",
                "tls": tls,
            },
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "vless-out"},
    }


def build_xray_server_cfg(
    listen_port: int,
    transport: str,
    certs: dict[str, str],
    reality_priv: str = "",
    short_ids: Optional[list[str]] = None,
    dest_port: int = 0,
) -> dict[str, Any]:
    if transport == "tls":
        stream: dict[str, Any] = {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "certificates": [
                    {"certificateFile": certs["cert"], "keyFile": certs["key"]}
                ]
            },
        }
    else:
        stream = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "dest": f"127.0.0.1:{dest_port}",
                "serverNames": ["localhost"],
                "privateKey": reality_priv,
                "shortIds": short_ids if short_ids is not None else ["abcd"],
            },
        }
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": listen_port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID, "flow": "xtls-rprx-vision"}],
                    "decryption": "none",
                },
                "streamSettings": stream,
            }
        ],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }


def build_xray_client_cfg(
    socks_port: int,
    server_port: int,
    transport: str,
    certs: dict[str, str],
    reality_pub: str = "",
    short_id: str = "abcd",
    server_name: str = "localhost",
) -> dict[str, Any]:
    if transport == "tls":
        stream: dict[str, Any] = {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "serverName": server_name,
                "pinnedPeerCertSha256": certs["pin_sha256"],
            },
        }
    else:
        stream = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": server_name,
                "publicKey": reality_pub,
                "shortId": short_id,
                "fingerprint": "chrome",
            },
        }
    return {
        "log": {"loglevel": "debug"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "vless-out",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": server_port,
                            "users": [
                                {
                                    "id": UUID,
                                    "encryption": "none",
                                    "flow": "xtls-rprx-vision",
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": stream,
            }
        ],
    }


# ---------------------------------------------------------------------------
# Process & SOCKS5 / Inner TLS Helpers
# ---------------------------------------------------------------------------


class ManagedProcess:
    def __init__(self, binary: str, cfg: dict[str, Any], workdir: str, name: str, wait_listen: int) -> None:
        self.name = name
        self.cfg_path = os.path.join(workdir, f"{name}.json")
        self.log_path = os.path.join(workdir, f"{name}.log")
        with open(self.cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        self._log_file = open(self.log_path, "w", encoding="utf-8")
        env = {**os.environ, "RUST_LOG": "debug"}
        self.proc = subprocess.Popen(
            [binary, "run", "-c", self.cfg_path],
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            env=env,
        )
        try:
            wait_port(wait_listen, timeout=12.0)
        except Exception:
            rc = self.proc.poll()
            self.stop()
            tail = self.log_tail()
            raise RuntimeError(
                f"{name} failed to listen on {wait_listen} (rc={rc}):\n{tail}"
            )

    def alive(self) -> bool:
        return self.proc.poll() is None

    def log_text(self) -> str:
        try:
            self._log_file.flush()
        except Exception:
            pass
        try:
            with open(self.log_path, encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def log_tail(self, chars: int = 1600) -> str:
        return self.log_text()[-chars:]

    def stop(self) -> None:
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        try:
            self._log_file.close()
        except Exception:
            pass


def socks5_connect(socks_port: int, dest_host: str, dest_port: int, timeout: float = 20.0) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    greet = _recv_exact(s, 2)
    if greet != b"\x05\x00":
        s.close()
        raise RuntimeError(f"SOCKS5 greeting failed: {greet.hex()}")
    ip = socket.inet_aton(dest_host)
    s.sendall(b"\x05\x01\x00\x01" + ip + struct.pack(">H", dest_port))
    hdr = _recv_exact(s, 4)
    if len(hdr) < 4 or hdr[1] != 0:
        s.close()
        raise RuntimeError(f"SOCKS5 CONNECT failed: {hdr.hex()}")
    atyp = hdr[3]
    if atyp == 1:
        _recv_exact(s, 6)
    elif atyp == 3:
        dlen = _recv_exact(s, 1)[0]
        _recv_exact(s, dlen + 2)
    elif atyp == 4:
        _recv_exact(s, 18)
    return s


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def make_inner_client_ctx(ca_file: str, version: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=ca_file)
    if version == "tls13":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    elif version == "tls12":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def run_inner_tls13_echo(
    socks_port: int,
    target_port: int,
    ca_file: str,
    first_chunk_size: int,
    total_bytes: int,
    chunk_sizes: Optional[list[int]] = None,
    half_close_after_send: bool = False,
) -> dict[str, Any]:
    """Open inner TLS 1.3 through SOCKS5, send structured chunks, verify SHA-256."""
    raw = socks5_connect(socks_port, "127.0.0.1", target_port, timeout=30.0)
    ctx = make_inner_client_ctx(ca_file, "tls13")
    tls = ctx.wrap_socket(raw, server_hostname="localhost")
    tls.settimeout(45.0)
    payload = deterministic_bytes(total_bytes, seed=first_chunk_size + total_bytes)
    expected_sha = hashlib.sha256(payload).hexdigest()

    send_err: list[Exception] = []

    def sender() -> None:
        try:
            off = 0
            # First write specifically sized (e.g. 64B or 16384B) to exercise Vision 0x02 framing.
            n0 = min(first_chunk_size, total_bytes)
            tls.sendall(payload[:n0])
            off += n0
            time.sleep(0.03)
            # Ensure >= 6 distinct records of >= 4 KiB follow so direct splice oracle has clear R2..Rn.
            seq = chunk_sizes or [8192, 8192, 8192, 8192, 16384]
            idx = 0
            while off < total_bytes:
                sz = seq[idx % len(seq)]
                end = min(total_bytes, off + sz)
                tls.sendall(payload[off:end])
                off = end
                idx += 1
            if half_close_after_send:
                # Half-close underlying TCP socket (SHUT_WR -> TCP FIN, no TLS close_notify)
                # to verify Vision write-side poll_shutdown_raw cleanly propagates FIN.
                # Note: wrap_socket detaches `raw`, so invoke base socket.shutdown on `tls`.
                socket.socket.shutdown(tls, socket.SHUT_WR)
        except Exception as e:
            send_err.append(e)

    t = threading.Thread(target=sender, daemon=True)
    t.start()
    got = bytearray()
    while len(got) < total_bytes:
        chunk = tls.recv(min(65536, total_bytes - len(got)))
        if not chunk:
            break
        got.extend(chunk)
    t.join(timeout=30.0)
    try:
        tls.close()
    except OSError:
        pass
    if send_err:
        raise send_err[0]
    got_sha = hashlib.sha256(bytes(got)).hexdigest()
    if len(got) != total_bytes or got_sha != expected_sha:
        raise AssertionError(
            f"inner TLS 1.3 echo mismatch: got {len(got)}/{total_bytes} bytes, sha {got_sha} != {expected_sha}"
        )
    return {"bytes": len(got), "sha256": got_sha, "first_chunk": first_chunk_size}


# ---------------------------------------------------------------------------
# Group Runner (M1-M4 x T1-T9)
# ---------------------------------------------------------------------------


class HarnessRunner:
    def __init__(
        self,
        workdir: str,
        rust_bin: str,
        upstream_bin: str,
        xray_bin: str,
        certs: dict[str, str],
        pcap_enabled: bool = False,
    ) -> None:
        self.workdir = workdir
        self.rust_bin = rust_bin
        self.upstream_bin = upstream_bin
        self.xray_bin = xray_bin
        self.certs = certs
        self.pcap_enabled = pcap_enabled
        self.results: list[dict[str, Any]] = []

    def _peer_bin(self, role: str) -> str:
        if role == "rust":
            return self.rust_bin
        if role == "upstream":
            return self.upstream_bin
        if role == "xray":
            return self.xray_bin
        raise ValueError(f"unknown peer role {role}")

    def _start_pair(
        self,
        group: str,
        case_tag: str,
        transport: str,
        dest_port: int,
        reality_priv: str,
        reality_pub: str,
        tap_kwargs: Optional[dict[str, Any]] = None,
        server_extra: Optional[dict[str, Any]] = None,
        client_extra: Optional[dict[str, Any]] = None,
    ) -> tuple[ManagedProcess, ManagedProcess, TcpWireTap, int]:
        meta = GROUP_META[group]
        srv_role = meta["server"]
        cli_role = meta["client"]
        srv_port = free_port()
        socks_port = free_port()
        s_extra = server_extra or {}
        c_extra = client_extra or {}

        if srv_role in ("rust", "upstream"):
            srv_cfg = build_singbox_server_cfg(
                srv_port,
                transport,
                self.certs,
                reality_priv=reality_priv,
                dest_port=dest_port,
                **s_extra,
            )
        else:
            srv_cfg = build_xray_server_cfg(
                srv_port,
                transport,
                self.certs,
                reality_priv=reality_priv,
                dest_port=dest_port,
                short_ids=s_extra.get("short_ids"),
            )

        outer_tap = TcpWireTap(srv_port, **(tap_kwargs or {}))
        try:
            srv_proc = ManagedProcess(
                self._peer_bin(srv_role),
                srv_cfg,
                self.workdir,
                f"{group}_{case_tag}_{transport}_srv_{srv_role}",
                srv_port,
            )
        except Exception:
            outer_tap.close()
            raise

        if cli_role in ("rust", "upstream"):
            cli_cfg = build_singbox_client_cfg(
                socks_port,
                outer_tap.port,
                transport,
                self.certs,
                is_upstream=(cli_role == "upstream"),
                reality_pub=reality_pub,
                **c_extra,
            )
        else:
            cli_cfg = build_xray_client_cfg(
                socks_port,
                outer_tap.port,
                transport,
                self.certs,
                reality_pub=reality_pub,
                short_id=c_extra.get("short_id", "abcd"),
                server_name=c_extra.get("server_name", "localhost"),
            )

        try:
            cli_proc = ManagedProcess(
                self._peer_bin(cli_role),
                cli_cfg,
                self.workdir,
                f"{group}_{case_tag}_{transport}_cli_{cli_role}",
                socks_port,
            )
        except Exception:
            srv_proc.stop()
            outer_tap.close()
            raise

        return srv_proc, cli_proc, outer_tap, socks_port

    def _record(self, group: str, case: str, transport: str, status: str, detail: Any) -> None:
        entry = {
            "group": group,
            "case": case,
            "transport": transport,
            "status": status,
            "detail": detail,
        }
        self.results.append(entry)
        tag = f"[{status}]"
        summary = detail if isinstance(detail, str) else json.dumps(detail, sort_keys=True)
        if len(summary) > 180:
            summary = summary[:177] + "..."
        print(f"  {tag:<6} {group}/{case}/{transport}: {summary}", flush=True)

    # --- Case implementations ---

    def run_t1(self, group: str, transport: str, dest_port: int, priv: str, pub: str) -> None:
        """T1: Vision 0x02 with payload (<900B + >8192B cross-frag), >=4 MiB SHA-256 + Direct Splice Oracle."""
        inner_srv = InnerEchoServer("tls13", self.certs["cert"], self.certs["key"], num_tickets=0)
        inner_tap = TcpWireTap(inner_srv.port)
        srv_p, cli_p, outer_tap, socks = self._start_pair(group, "T1", transport, dest_port, priv, pub)
        try:
            evidence: dict[str, Any] = {}
            for label, first_sz in (("small_64B", 64), ("frag_16384B", 16384)):
                inner_tap.reset_captures()
                outer_tap.reset_captures()
                echo_res = run_inner_tls13_echo(
                    socks, inner_tap.port, self.certs["ca"], first_sz, 4 * 1024 * 1024
                )
                time.sleep(0.1)
                in_cap = inner_tap.latest_capture()
                out_cap = outer_tap.latest_capture()
                c2s_oracle = assert_vision_direct_splice(bytes(in_cap.c2s), bytes(out_cap.c2s), f"{label}-c2s")
                s2c_oracle = assert_vision_direct_splice(bytes(in_cap.s2c), bytes(out_cap.s2c), f"{label}-s2c")
                hs_oracle = None
                if transport == "reality":
                    hs_oracle = assert_reality_handshake_oracle(
                        bytes(out_cap.c2s),
                        bytes(out_cap.s2c),
                        is_rust_client=(GROUP_META[group]["client"] == "rust"),
                    )
                evidence[label] = {
                    "echo": echo_res,
                    "c2s_splice": c2s_oracle,
                    "s2c_splice": s2c_oracle,
                    "reality_hs": hs_oracle,
                }
            self._record(group, "T1", transport, "PASS", evidence)
        finally:
            cli_p.stop()
            srv_p.stop()
            outer_tap.close()
            inner_tap.close()
            inner_srv.close()

    def run_t2(self, group: str, transport: str, dest_port: int, priv: str, pub: str) -> None:
        """T2: Empty 0x02 (server-first appdata) + half-close (SHUT_WR / TCP FIN)."""
        srv_first_data = deterministic_bytes(16384, seed=202)
        sf_srv = InnerEchoServer(
            "tls13_server_first",
            self.certs["cert"],
            self.certs["key"],
            num_tickets=0,
            server_first_payload=srv_first_data,
        )
        sf_tap = TcpWireTap(sf_srv.port)
        echo_srv = InnerEchoServer("tls13", self.certs["cert"], self.certs["key"], num_tickets=0)
        echo_tap = TcpWireTap(echo_srv.port)
        srv_p, cli_p, outer_tap, socks = self._start_pair(group, "T2", transport, dest_port, priv, pub)
        try:
            # Scene A: server sends 16 KiB appdata first -> peer emits 0x02 first -> client emits empty 0x02.
            sf_tap.reset_captures()
            outer_tap.reset_captures()
            raw = socks5_connect(socks, "127.0.0.1", sf_tap.port, timeout=20.0)
            ctx = make_inner_client_ctx(self.certs["ca"], "tls13")
            tls = ctx.wrap_socket(raw, server_hostname="localhost")
            tls.settimeout(20.0)
            got_first = _recv_exact(tls, len(srv_first_data))
            if got_first != srv_first_data:
                raise AssertionError(
                    f"T2 Scene A server-first mismatch: got {len(got_first)}/{len(srv_first_data)}"
                )
            # Now client sends >=6 records >=2 KiB and verifies echo.
            cli_payload = deterministic_bytes(24576, seed=203)
            for off in range(0, len(cli_payload), 4096):
                tls.sendall(cli_payload[off : off + 4096])
            got_echo = _recv_exact(tls, len(cli_payload))
            tls.close()
            if got_echo != cli_payload:
                raise AssertionError(f"T2 Scene A echo mismatch: {len(got_echo)}/{len(cli_payload)}")
            time.sleep(0.1)
            in_cap = sf_tap.latest_capture()
            out_cap = outer_tap.latest_capture()
            s2c_a = assert_vision_direct_splice(bytes(in_cap.s2c), bytes(out_cap.s2c), "T2A-s2c", min_direct_large_records=4)
            c2s_a = assert_vision_direct_splice(bytes(in_cap.c2s), bytes(out_cap.c2s), "T2A-c2s", min_direct_large_records=4)

            # Scene B: client writes payload + SHUT_WR (TCP FIN) and reads complete echoed response cleanly.
            echo_tap.reset_captures()
            outer_tap.reset_captures()
            hc_res = run_inner_tls13_echo(
                socks,
                echo_tap.port,
                self.certs["ca"],
                first_chunk_size=256,
                total_bytes=65536,
                chunk_sizes=[4096, 8192],
                half_close_after_send=True,
            )
            self._record(
                group,
                "T2",
                transport,
                "PASS",
                {"scene_a_s2c": s2c_a, "scene_a_c2s": c2s_a, "scene_b_half_close": hc_res},
            )
        finally:
            cli_p.stop()
            srv_p.stop()
            outer_tap.close()
            sf_tap.close()
            sf_srv.close()
            echo_tap.close()
            echo_srv.close()

    def run_t3(self, group: str, transport: str, dest_port: int, priv: str, pub: str) -> None:
        """T3: Non-TLS 1.3 downgrade 0x01 negative control (plaintext 12 pkts & inner TLS 1.2)."""
        plain_srv = InnerEchoServer("plain")
        tls12_srv = InnerEchoServer("tls12", self.certs["cert"], self.certs["key"])
        tls12_tap = TcpWireTap(tls12_srv.port)
        srv_p, cli_p, outer_tap, socks = self._start_pair(group, "T3", transport, dest_port, priv, pub)
        try:
            # 1) Plaintext TCP echo (>=10 packets to exhaust 8-packet budget -> 0x01)
            outer_tap.reset_captures()
            s = socks5_connect(socks, "127.0.0.1", plain_srv.port, timeout=20.0)
            s.settimeout(20.0)
            marker = b"VISION-PLAINTEXT-MUST-STAY-ENCRYPTED-0123456789ABCDEF"
            sent_all = bytearray()
            got_all = bytearray()
            for i in range(12):
                pkt = f"PKT-{i:02d}-".encode("ascii") + marker + deterministic_bytes(440, seed=300 + i)
                s.sendall(pkt)
                sent_all.extend(pkt)
                got_all.extend(_recv_exact(s, len(pkt)))
                time.sleep(0.01)
            s.close()
            if bytes(got_all) != bytes(sent_all):
                raise AssertionError(f"T3 plaintext echo mismatch: {len(got_all)}/{len(sent_all)}")
            time.sleep(0.1)
            out_cap = outer_tap.latest_capture()
            if marker in bytes(out_cap.c2s) or marker in bytes(out_cap.s2c):
                raise AssertionError("T3 FAIL: inner plaintext leaked into outer wire (false 0x02 direct splice!)")

            # 2) Inner TLS 1.2 echo (must downgrade to 0x01, never verbatim on outer wire)
            tls12_tap.reset_captures()
            outer_tap.reset_captures()
            raw = socks5_connect(socks, "127.0.0.1", tls12_tap.port, timeout=20.0)
            ctx12 = make_inner_client_ctx(self.certs["ca"], "tls12")
            tls = ctx12.wrap_socket(raw, server_hostname="localhost")
            tls.settimeout(20.0)
            payload12 = deterministic_bytes(32768, seed=312)
            for off in range(0, len(payload12), 4096):
                tls.sendall(payload12[off : off + 4096])
            got12 = _recv_exact(tls, len(payload12))
            tls.close()
            if got12 != payload12:
                raise AssertionError(f"T3 TLS 1.2 echo mismatch: {len(got12)}/{len(payload12)}")
            time.sleep(0.1)
            in12 = tls12_tap.latest_capture()
            out12 = outer_tap.latest_capture()
            recs12, _ = parse_tls_records(bytes(in12.c2s))
            app12 = [raw_r for ct, _v, raw_r, _s, _e in recs12 if ct == 23 and len(raw_r) >= 1024]
            if not app12:
                raise AssertionError("T3 TLS 1.2 produced no >=1KiB inner appdata records")
            leaked = sum(1 for r in app12 if bytes(out12.c2s).find(r) != -1)
            if leaked > 0:
                raise AssertionError(
                    f"T3 FAIL: {leaked}/{len(app12)} inner TLS 1.2 records appeared verbatim on outer wire (false 0x02!)"
                )

            self._record(
                group,
                "T3",
                transport,
                "PASS",
                {"plaintext_pkts": 12, "plaintext_leaked": False, "tls12_records": len(app12), "tls12_leaked": 0},
            )
        finally:
            cli_p.stop()
            srv_p.stop()
            outer_tap.close()
            tls12_tap.close()
            tls12_srv.close()
            plain_srv.close()

    def run_t4(self, group: str, transport: str, dest_port: int, priv: str, pub: str) -> None:
        """T4: Outer 1B/3B/7B split, 0x02+raw coalescing, and inner ClientHello/ServerHello split."""
        inner_srv = InnerEchoServer("tls13", self.certs["cert"], self.certs["key"], num_tickets=0)
        evidence: dict[str, Any] = {}
        try:
            # 1) Outer 1B/3B/7B split through outer TLS & Vision frame headers
            inner_tap = TcpWireTap(inner_srv.port)
            srv_p, cli_p, outer_tap, socks = self._start_pair(
                group,
                "T4_split",
                transport,
                dest_port,
                priv,
                pub,
                tap_kwargs={"split_pattern": [1, 3, 7], "split_limit_bytes": 6144},
            )
            try:
                res = run_inner_tls13_echo(socks, inner_tap.port, self.certs["ca"], 512, 131072)
                time.sleep(0.1)
                c2s = assert_vision_direct_splice(
                    bytes(inner_tap.latest_capture().c2s),
                    bytes(outer_tap.latest_capture().c2s),
                    "T4-split-c2s",
                )
                evidence["outer_split_1_3_7"] = {"bytes": res["bytes"], "c2s_offset": c2s["first_direct_outer_offset"]}
            finally:
                cli_p.stop()
                srv_p.stop()
                outer_tap.close()
                inner_tap.close()

            # 2) Outer 0x02 + first raw inner TLS record coalesced in single send()
            inner_tap = TcpWireTap(inner_srv.port)
            srv_p, cli_p, outer_tap, socks = self._start_pair(
                group,
                "T4_coalesce",
                transport,
                dest_port,
                priv,
                pub,
                tap_kwargs={"coalesce_after_appdata": True},
            )
            try:
                res = run_inner_tls13_echo(socks, inner_tap.port, self.certs["ca"], 256, 131072)
                time.sleep(0.1)
                c2s = assert_vision_direct_splice(
                    bytes(inner_tap.latest_capture().c2s),
                    bytes(outer_tap.latest_capture().c2s),
                    "T4-coalesce-c2s",
                )
                s2c = assert_vision_direct_splice(
                    bytes(inner_tap.latest_capture().s2c),
                    bytes(outer_tap.latest_capture().s2c),
                    "T4-coalesce-s2c",
                )
                evidence["outer_coalesce_0x02"] = {
                    "bytes": res["bytes"],
                    "c2s_offset": c2s["first_direct_outer_offset"],
                    "s2c_offset": s2c["first_direct_outer_offset"],
                }
            finally:
                cli_p.stop()
                srv_p.stop()
                outer_tap.close()
                inner_tap.close()

            # 3) Inner ClientHello/ServerHello fragmented (5B chunks)
            inner_tap = TcpWireTap(inner_srv.port, split_pattern=[5, 7], split_limit_bytes=2048)
            srv_p, cli_p, outer_tap, socks = self._start_pair(
                group, "T4_inner_frag", transport, dest_port, priv, pub
            )
            try:
                res = run_inner_tls13_echo(socks, inner_tap.port, self.certs["ca"], 128, 65536)
                evidence["inner_hs_split"] = {"bytes": res["bytes"], "sha256": res["sha256"][:16]}
            finally:
                cli_p.stop()
                srv_p.stop()
                outer_tap.close()
                inner_tap.close()

            self._record(group, "T4", transport, "PASS", evidence)
        finally:
            inner_srv.close()

    def run_t5(self, group: str, transport: str, dest_port: int, priv: str, pub: str) -> None:
        """T5: 8 concurrent inner TLS 1.3 streams x 1 MiB with 8191/8192/8193/16384/16385B chunks."""
        inner_srv = InnerEchoServer("tls13", self.certs["cert"], self.certs["key"], num_tickets=0)
        srv_p, cli_p, outer_tap, socks = self._start_pair(group, "T5", transport, dest_port, priv, pub)
        boundary_chunks = [8191, 8192, 8193, 16384, 16385, 4096]
        errors: list[str] = []
        ok_count = 0
        lock = threading.Lock()
        try:
            def worker(idx: int) -> None:
                nonlocal ok_count
                try:
                    run_inner_tls13_echo(
                        socks,
                        inner_srv.port,
                        self.certs["ca"],
                        first_chunk_size=boundary_chunks[idx % len(boundary_chunks)],
                        total_bytes=1024 * 1024,
                        chunk_sizes=boundary_chunks,
                    )
                    with lock:
                        ok_count += 1
                except Exception as e:
                    with lock:
                        errors.append(f"stream-{idx}: {e}")

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=90.0)
            if ok_count != 8 or errors:
                raise AssertionError(f"T5 concurrent streams {ok_count}/8 passed; errors={errors}")
            if not srv_p.alive() or not cli_p.alive():
                raise AssertionError("T5 process crashed/exited unexpectedly")
            self._record(group, "T5", transport, "PASS", {"streams": "8/8", "bytes_each": 1048576})
        finally:
            cli_p.stop()
            srv_p.stop()
            outer_tap.close()
            inner_srv.close()

    def run_t6(self, group: str, dest_srv: DestHttpsServer, priv: str, pub: str) -> None:
        """T6: REALITY auth failure -> dest transparent splice (6 triggers + raw byte SHA-256 oracle)."""
        dest_tap = TcpWireTap(dest_srv.port)
        srv_port = free_port()
        srv_cfg = build_singbox_server_cfg(
            srv_port,
            "reality",
            self.certs,
            reality_priv=priv,
            short_ids=["abcd"],
            dest_port=dest_tap.port,
            max_time_difference="1s",
        )
        srv_p = ManagedProcess(self.rust_bin, srv_cfg, self.workdir, f"{group}_T6_rust_srv", srv_port)
        _, wrong_pub = generate_reality_keypair(self.rust_bin)
        evidence: dict[str, Any] = {}
        try:
            def check_fallback_bytes(name: str, out_cap: TapConnRecord, dst_cap: TapConnRecord) -> None:
                c2s_a = hashlib.sha256(bytes(out_cap.c2s)).hexdigest()
                c2s_b = hashlib.sha256(bytes(dst_cap.c2s)).hexdigest()
                s2c_a = hashlib.sha256(bytes(out_cap.s2c)).hexdigest()
                s2c_b = hashlib.sha256(bytes(dst_cap.s2c)).hexdigest()
                if not out_cap.c2s or c2s_a != c2s_b or s2c_a != s2c_b:
                    raise AssertionError(
                        f"T6[{name}] fallback byte mismatch: c2s {len(out_cap.c2s)}/{len(dst_cap.c2s)} "
                        f"({c2s_a[:12]} vs {c2s_b[:12]}), s2c {len(out_cap.s2c)}/{len(dst_cap.s2c)} "
                        f"({s2c_a[:12]} vs {s2c_b[:12]})"
                    )
                evidence[name] = {"c2s_bytes": len(out_cap.c2s), "s2c_bytes": len(out_cap.s2c), "sha_match": True}

            # Triggers 1-4: real peer client (M2=Xray, M4=sing-box 1.14.11) with auth failure
            peer_cases = [
                ("wrong_short_id", {"short_id": "deadbeef"}, 0.0),
                ("wrong_public_key", {"reality_pub_override": wrong_pub}, 0.0),
                ("wrong_sni", {"server_name": "wrong.example.com"}, 0.0),
                ("expired_max_time_diff", {}, 2.2),
            ]
            cli_role = GROUP_META[group]["client"]
            for cname, overrides, delay_s in peer_cases:
                dest_tap.reset_captures()
                outer_tap = TcpWireTap(srv_port, initial_c2s_delay_sec=delay_s)
                socks = free_port()
                use_pub = overrides.get("reality_pub_override", pub)
                use_sid = overrides.get("short_id", "abcd")
                use_sni = overrides.get("server_name", "localhost")
                if cli_role == "xray":
                    ccfg = build_xray_client_cfg(
                        socks, outer_tap.port, "reality", self.certs,
                        reality_pub=use_pub, short_id=use_sid, server_name=use_sni,
                    )
                else:
                    ccfg = build_singbox_client_cfg(
                        socks, outer_tap.port, "reality", self.certs,
                        is_upstream=True, reality_pub=use_pub, short_id=use_sid, server_name=use_sni,
                    )
                cli_p = ManagedProcess(self._peer_bin(cli_role), ccfg, self.workdir, f"{group}_T6_{cname}", socks)
                try:
                    # Trigger outbound dial through SOCKS; auth fails and server splices to dest.
                    try:
                        s = socks5_connect(socks, "127.0.0.1", 9, timeout=8.0)
                        s.sendall(b"probe")
                        s.settimeout(3.0)
                        _ = s.recv(1024)
                        s.close()
                    except OSError:
                        pass
                    time.sleep(0.4)
                    check_fallback_bytes(cname, outer_tap.latest_capture(), dest_tap.latest_capture())
                finally:
                    cli_p.stop()
                    outer_tap.close()

            # Trigger 5: plain TLS client directly to REALITY server -> HTTP 200 from dest
            dest_tap.reset_captures()
            outer_tap = TcpWireTap(srv_port)
            try:
                raw = socket.create_connection(("127.0.0.1", outer_tap.port), timeout=10.0)
                ctx = make_inner_client_ctx(self.certs["ca"], "tls13")
                tls = ctx.wrap_socket(raw, server_hostname="localhost")
                tls.sendall(b"GET /fallback-probe HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                resp = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                tls.close()
                if b"200 OK" not in resp or b"REALITY-DEST-OK-/fallback-probe" not in resp:
                    raise AssertionError(f"T6 plain TLS fallback unexpected response: {resp[:200]!r}")
                time.sleep(0.2)
                check_fallback_bytes("plain_tls_https", outer_tap.latest_capture(), dest_tap.latest_capture())
            finally:
                outer_tap.close()

            # Trigger 6: non-TLS garbage payload -> verbatim raw splice to dest
            dest_tap.reset_captures()
            outer_tap = TcpWireTap(srv_port)
            try:
                raw = socket.create_connection(("127.0.0.1", outer_tap.port), timeout=10.0)
                raw.settimeout(10.0)
                garbage = b"GARBAGE-NON-TLS-PAYLOAD-0123456789\r\n"
                raw.sendall(garbage)
                reply = raw.recv(4096)
                raw.close()
                if not reply.startswith(b"RAW-NON-TLS-DEST:"):
                    raise AssertionError(f"T6 non-TLS garbage fallback unexpected reply: {reply!r}")
                time.sleep(0.2)
                check_fallback_bytes("non_tls_garbage", outer_tap.latest_capture(), dest_tap.latest_capture())
            finally:
                outer_tap.close()

            # Verify zero VLESS parse errors in Rust server log.
            srv_log = srv_p.log_text().lower()
            if "vless" in srv_log and "error" in srv_log:
                raise AssertionError(f"T6 Rust server logged VLESS error during fallback:\n{srv_p.log_tail()}")

            self._record(group, "T6", "reality", "PASS", evidence)
        finally:
            srv_p.stop()
            dest_tap.close()

    def run_t7(self, group: str, dest_srv: DestHttpsServer, priv: str) -> None:
        """T7: REALITY limit_fallback_upload/download (snake_case, camelCase, bytes_per_sec=0)."""
        evidence: dict[str, Any] = {}
        size = 512 * 1024
        after_bytes = 65536
        rate = 131072
        burst = 131072
        # Token bucket starts full at burst=128KiB; first 64KiB free -> 320KiB at 128KiB/s = 2.5s.
        expected_sec = (size - after_bytes - burst) / rate  # 2.5s

        variants = [
            ("snake_case", False, {"after_bytes": after_bytes, "bytes_per_sec": rate, "burst_bytes_per_sec": burst}, True),
            ("camelCase", True, {"afterBytes": after_bytes, "bytesPerSec": rate, "burstBytesPerSec": burst}, True),
            ("disabled_zero", False, {"after_bytes": after_bytes, "bytes_per_sec": 0, "burst_bytes_per_sec": burst}, False),
        ]

        for vname, is_camel, lim_cfg, throttled in variants:
            srv_port = free_port()
            srv_cfg = build_singbox_server_cfg(
                srv_port,
                "reality",
                self.certs,
                reality_priv=priv,
                short_ids=["abcd"],
                dest_port=dest_srv.port,
                limit_fallback_upload=lim_cfg,
                limit_fallback_download=lim_cfg,
                camel_case_limit=is_camel,
            )
            srv_p = ManagedProcess(self.rust_bin, srv_cfg, self.workdir, f"{group}_T7_{vname}", srv_port)
            try:
                ctx = make_inner_client_ctx(self.certs["ca"], "tls13")

                # 1) Download 512 KiB
                raw = socket.create_connection(("127.0.0.1", srv_port), timeout=20.0)
                tls = ctx.wrap_socket(raw, server_hostname="localhost")
                tls.settimeout(30.0)
                t0 = time.monotonic()
                tls.sendall(f"GET /bulk/{size} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii"))
                got = bytearray()
                t_64k: Optional[float] = None
                while True:
                    chunk = tls.recv(16384)
                    if not chunk:
                        break
                    got.extend(chunk)
                    if t_64k is None and len(got) >= after_bytes:
                        t_64k = time.monotonic() - t0
                dl_dt = time.monotonic() - t0
                tls.close()
                hdr_end = got.index(b"\r\n\r\n") + 4
                body = bytes(got[hdr_end:])
                if body != deterministic_bytes(size, seed=77):
                    raise AssertionError(f"T7[{vname}] download payload corrupted ({len(body)}/{size})")

                # 2) Upload 512 KiB
                up_payload = deterministic_bytes(size, seed=78)
                up_sha = hashlib.sha256(up_payload).hexdigest()
                raw = socket.create_connection(("127.0.0.1", srv_port), timeout=20.0)
                tls = ctx.wrap_socket(raw, server_hostname="localhost")
                tls.settimeout(30.0)
                t0 = time.monotonic()
                hdr = (
                    b"POST /upload HTTP/1.1\r\nHost: localhost\r\n"
                    + f"Content-Length: {size}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                )
                tls.sendall(hdr)
                for off in range(0, size, 16384):
                    tls.sendall(up_payload[off : off + 16384])
                resp = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                ul_dt = time.monotonic() - t0
                tls.close()
                if up_sha.encode("ascii") not in resp:
                    raise AssertionError(f"T7[{vname}] upload sha mismatch: resp={resp[:200]!r}")

                if throttled:
                    lo, hi = expected_sec * 0.80, expected_sec * 1.25
                    if not (lo <= dl_dt <= hi):
                        raise AssertionError(
                            f"T7[{vname}] download duration {dl_dt:.2f}s outside [{lo:.2f}, {hi:.2f}]s"
                        )
                    if not (lo <= ul_dt <= hi):
                        raise AssertionError(
                            f"T7[{vname}] upload duration {ul_dt:.2f}s outside [{lo:.2f}, {hi:.2f}]s"
                        )
                    if t_64k is not None and t_64k > 1.0:
                        raise AssertionError(f"T7[{vname}] initial 64KiB delayed ({t_64k:.2f}s)")
                else:
                    if dl_dt > 1.5 or ul_dt > 1.5:
                        raise AssertionError(
                            f"T7[{vname}] bytes_per_sec=0 unexpectedly throttled: dl={dl_dt:.2f}s ul={ul_dt:.2f}s"
                        )

                evidence[vname] = {
                    "dl_sec": round(dl_dt, 3),
                    "ul_sec": round(ul_dt, 3),
                    "first_64k_sec": round(t_64k, 3) if t_64k is not None else None,
                }
            finally:
                srv_p.stop()

        self._record(group, "T7", "reality", "PASS", evidence)

    def run_t8(self, group: str, priv: str) -> None:
        """T8: REALITY spider_x auth failure crawler (M1/M3: Rust client -> peer server -> local dest)."""
        _, wrong_pub = generate_reality_keypair(self.rust_bin)
        evidence: dict[str, Any] = {}

        # Sub-case 1: default ALPN (http/1.1) -> dest receives GET /probe/test + Host: localhost; client errors.
        dest_h1 = DestHttpsServer(self.certs["cert"], self.certs["key"], alpn=["http/1.1"])
        srv_p, cli_p, outer_tap, socks = self._start_pair(
            group,
            "T8_h1",
            "reality",
            dest_h1.port,
            priv,
            wrong_pub,
            client_extra={"spider_x": "/probe/test"},
        )
        try:
            proxy_failed = False
            try:
                s = socks5_connect(socks, "127.0.0.1", 9, timeout=10.0)
                s.settimeout(8.0)
                s.sendall(b"MUST-NOT-TUNNEL")
                got = s.recv(1024)
                s.close()
                if not got:
                    proxy_failed = True
            except OSError:
                proxy_failed = True
            time.sleep(0.5)
            with dest_h1.lock:
                reqs = list(dest_h1.requests)
                hs = list(dest_h1.handshakes)
            matched = [r for r in reqs if r["method"] == "GET" and r["path"] == "/probe/test" and r["host"] == "localhost"]
            if not matched:
                raise AssertionError(
                    f"T8(h1) dest did not receive GET /probe/test Host:localhost; saw reqs={reqs} hs={hs}"
                )
            if not proxy_failed:
                raise AssertionError("T8(h1) Rust client must error after spider_x crawl, never allow proxy stream")
            evidence["default_h1"] = {"dest_requests": len(matched), "proxy_errored": True}
        finally:
            cli_p.stop()
            srv_p.stop()
            outer_tap.close()
            dest_h1.close()

        # Sub-case 2: forced ALPN ["h2"] -> dest negotiates h2, receives ZERO HTTP/1.1 GET; client still errors.
        dest_h2 = DestHttpsServer(self.certs["cert"], self.certs["key"], alpn=["h2"])
        srv_p, cli_p, outer_tap, socks = self._start_pair(
            group,
            "T8_h2",
            "reality",
            dest_h2.port,
            priv,
            wrong_pub,
            client_extra={"spider_x": "/probe/test", "alpn": ["h2"]},
        )
        try:
            proxy_failed = False
            try:
                s = socks5_connect(socks, "127.0.0.1", 9, timeout=10.0)
                s.settimeout(8.0)
                s.sendall(b"MUST-NOT-TUNNEL")
                got = s.recv(1024)
                s.close()
                if not got:
                    proxy_failed = True
            except OSError:
                proxy_failed = True
            time.sleep(0.5)
            with dest_h2.lock:
                reqs = list(dest_h2.requests)
                hs = list(dest_h2.handshakes)
            if not any(h.get("alpn") == "h2" for h in hs):
                raise AssertionError(f"T8(h2) dest did not negotiate h2 ALPN; hs={hs}")
            if reqs:
                raise AssertionError(f"T8(h2) spider_x unexpectedly sent HTTP/1.1 GET over h2: {reqs}")
            if not proxy_failed:
                raise AssertionError("T8(h2) Rust client must error when spider_x skips h2")
            evidence["forced_h2"] = {"negotiated_h2": True, "http1_gets": 0, "proxy_errored": True}
        finally:
            cli_p.stop()
            srv_p.stop()
            outer_tap.close()
            dest_h2.close()

        self._record(group, "T8", "reality", "PASS", evidence)

    def run_t9(self, group: str, dest_port: int, priv: str, pub: str) -> None:
        """T9: Multi/empty short_id, valid max_time_difference, and loud-fail unsupported ML-DSA-65."""
        inner_srv = InnerEchoServer("tls13", self.certs["cert"], self.certs["key"], num_tickets=0)
        evidence: dict[str, Any] = {}
        try:
            # 1) Multi-value short_id list + valid max_time_difference
            for sid in ("12345678", ""):
                srv_p, cli_p, outer_tap, socks = self._start_pair(
                    group,
                    f"T9_sid_{sid or 'empty'}",
                    "reality",
                    dest_port,
                    priv,
                    pub,
                    server_extra={"short_ids": ["abcd", "12345678", ""], "max_time_difference": "1m"},
                    client_extra={"short_id": sid},
                )
                try:
                    res = run_inner_tls13_echo(socks, inner_srv.port, self.certs["ca"], 256, 32768)
                    evidence[f"short_id_{sid or 'empty'}"] = {"bytes": res["bytes"], "ok": True}
                finally:
                    cli_p.stop()
                    srv_p.stop()
                    outer_tap.close()

            # 2) Loud-fail checks via `sing-box check -c` on unsupported ML-DSA-65 & mis-scoped fields
            mldsa_seed = base64.urlsafe_b64encode(b"\x11" * 32).decode("ascii").rstrip("=")
            mldsa_verify = base64.urlsafe_b64encode(b"\x22" * 1952).decode("ascii").rstrip("=")
            bad_configs = {
                "mldsa65_seed_server": build_singbox_server_cfg(
                    free_port(), "reality", self.certs, reality_priv=priv, dest_port=dest_port
                ),
                "mldsa65_verify_client": build_singbox_client_cfg(
                    free_port(), free_port(), "reality", self.certs, reality_pub=pub
                ),
                "spider_x_on_server": build_singbox_server_cfg(
                    free_port(), "reality", self.certs, reality_priv=priv, dest_port=dest_port
                ),
                "limit_fallback_on_client": build_singbox_client_cfg(
                    free_port(), free_port(), "reality", self.certs, reality_pub=pub
                ),
            }
            bad_configs["mldsa65_seed_server"]["inbounds"][0]["tls"]["reality"]["mldsa65_seed"] = mldsa_seed
            bad_configs["mldsa65_verify_client"]["outbounds"][0]["tls"]["reality"]["mldsa65_verify"] = mldsa_verify
            bad_configs["spider_x_on_server"]["inbounds"][0]["tls"]["reality"]["spider_x"] = "/bad"
            bad_configs["limit_fallback_on_client"]["outbounds"][0]["tls"]["reality"]["limit_fallback_upload"] = {
                "bytes_per_sec": 1024
            }

            for bname, bcfg in bad_configs.items():
                bpath = os.path.join(self.workdir, f"{group}_T9_bad_{bname}.json")
                with open(bpath, "w", encoding="utf-8") as f:
                    json.dump(bcfg, f)
                cp = subprocess.run([self.rust_bin, "check", "-c", bpath], capture_output=True, text=True)
                if cp.returncode == 0:
                    raise AssertionError(f"T9 loud-fail check {bname} unexpectedly succeeded (rc=0)")
                evidence[f"loud_fail_{bname}"] = {"rc": cp.returncode}

            self._record(group, "T9", "reality", "PASS", evidence)
        finally:
            inner_srv.close()

    def run_group(self, group: str, selected_cases: set[str], strict: bool) -> None:
        meta = GROUP_META[group]
        print(f"\n=== Group {group}: {meta['client']} client -> {meta['server']} server ===", flush=True)
        missing = []
        for role in (meta["client"], meta["server"]):
            path = self._peer_bin(role)
            if not path or not os.path.isfile(path):
                missing.append(f"{role} ({path})")
        if missing:
            reason = f"missing peer binary: {', '.join(missing)}"
            status = "FAIL" if strict else "SKIP"
            for c in meta["cases"]:
                if c in selected_cases:
                    self._record(group, c, "all", status, reason)
            return

        priv, pub = generate_reality_keypair(self.rust_bin)
        dest_srv = DestHttpsServer(self.certs["cert"], self.certs["key"], alpn=["http/1.1"])
        try:
            for c in meta["cases"]:
                if c not in selected_cases:
                    continue
                if c in ("T1", "T2", "T3", "T4", "T5"):
                    for tr in ("tls", "reality"):
                        try:
                            getattr(self, f"run_{c.lower()}")(group, tr, dest_srv.port, priv, pub)
                        except Exception as e:
                            self._record(group, c, tr, "FAIL", str(e))
                elif c == "T6":
                    try:
                        self.run_t6(group, dest_srv, priv, pub)
                    except Exception as e:
                        self._record(group, c, "reality", "FAIL", str(e))
                elif c == "T7":
                    try:
                        self.run_t7(group, dest_srv, priv)
                    except Exception as e:
                        self._record(group, c, "reality", "FAIL", str(e))
                elif c == "T8":
                    try:
                        self.run_t8(group, priv)
                    except Exception as e:
                        self._record(group, c, "reality", "FAIL", str(e))
                elif c == "T9":
                    try:
                        self.run_t9(group, dest_srv.port, priv, pub)
                    except Exception as e:
                        self._record(group, c, "reality", "FAIL", str(e))
        finally:
            dest_srv.close()


def start_pcap(workdir: str) -> Optional[subprocess.Popen[bytes]]:
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        print("INFO: --pcap requested but tcpdump not found; relying on in-process TcpWireTap", flush=True)
        return None
    pcap_path = os.path.join(workdir, "vision-reality-lo.pcap")
    cmd = [tcpdump, "-i", "lo", "-s", "0", "-w", pcap_path, "tcp"]
    if os.geteuid() != 0 and shutil.which("sudo"):
        cmd = ["sudo", "-n"] + cmd
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    if proc.poll() is not None:
        print("INFO: tcpdump capture unavailable without privileges; relying on in-process TcpWireTap", flush=True)
        return None
    print(f"INFO: tcpdump loopback capture active -> {pcap_path}", flush=True)
    return proc


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Vision 0x02 + REALITY interoperability harness (M1-M4 x T1-T9) with byte-level wire oracles."
    )
    ap.add_argument("--strict", action="store_true", help="Fail on any SKIP (required in CI).")
    ap.add_argument("--dry-run", action="store_true", help="Check prerequisites, config builders, and print planned matrix without running live peers.")
    ap.add_argument("--groups", default=",".join(ALL_GROUPS), help="Comma-separated groups (M1,M2,M3,M4).")
    ap.add_argument("--cases", default=",".join(ALL_CASES), help="Comma-separated cases (T1..T9).")
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR, help="Working directory for certs, logs, report.")
    ap.add_argument("--report", default="", help="Output JSON report path (default: <workdir>/report.json).")
    ap.add_argument("--pcap", action="store_true", help="Also run loopback tcpdump pcap capture if permitted.")
    args = ap.parse_args()

    groups = [g.strip().upper() for g in args.groups.split(",") if g.strip()]
    cases = {c.strip().upper() for c in args.cases.split(",") if c.strip()}
    for g in groups:
        if g not in GROUP_META:
            ap.error(f"unknown group: {g}")
    for c in cases:
        if c not in ALL_CASES:
            ap.error(f"unknown case: {c}")

    os.makedirs(args.workdir, exist_ok=True)
    rust_bin = default_rust_bin()
    upstream_bin = default_upstream_bin()
    xray_bin = default_xray_bin()
    report_path = args.report or os.path.join(args.workdir, "report.json")

    certs = ensure_certs(args.workdir)

    if args.dry_run:
        priv, pub = generate_reality_keypair(rust_bin if os.path.isfile(rust_bin) else None)
        # Smoke-test all config builders & TLS parser logic.
        _ = build_singbox_server_cfg(10443, "reality", certs, reality_priv=priv, dest_port=18443)
        _ = build_singbox_client_cfg(11080, 10443, "reality", certs, is_upstream=True, reality_pub=pub)
        _ = build_xray_server_cfg(10444, "reality", certs, reality_priv=priv, dest_port=18443)
        _ = build_xray_client_cfg(11081, 10444, "reality", certs, reality_pub=pub)
        plan = {
            "mode": "dry-run",
            "binaries": {
                "rust_bin": {"path": rust_bin, "exists": os.path.isfile(rust_bin)},
                "upstream_bin": {"path": upstream_bin, "exists": os.path.isfile(upstream_bin)},
                "xray_bin": {"path": xray_bin, "exists": os.path.isfile(xray_bin)},
            },
            "groups": {g: [c for c in GROUP_META[g]["cases"] if c in cases] for g in groups},
            "keypair_gen": "ok",
            "certs": {"ca": certs["ca"], "cert": certs["cert"], "pin_sha256": certs["pin_sha256"][:16] + "..."},
        }
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(plan, f, indent=2)
        print(json.dumps(plan, indent=2))
        return 0

    pcap_proc = start_pcap(args.workdir) if args.pcap else None
    runner = HarnessRunner(args.workdir, rust_bin, upstream_bin, xray_bin, certs, pcap_enabled=args.pcap)
    try:
        for g in groups:
            runner.run_group(g, cases, strict=args.strict)
    finally:
        if pcap_proc is not None and pcap_proc.poll() is None:
            pcap_proc.send_signal(signal.SIGINT)
            try:
                pcap_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pcap_proc.kill()

    passed = sum(1 for r in runner.results if r["status"] == "PASS")
    failed = sum(1 for r in runner.results if r["status"] == "FAIL")
    skipped = sum(1 for r in runner.results if r["status"] == "SKIP")
    summary = {
        "strict": args.strict,
        "binaries": {"rust": rust_bin, "upstream": upstream_bin, "xray": xray_bin},
        "counts": {"pass": passed, "fail": failed, "skip": skipped, "total": len(runner.results)},
        "results": runner.results,
    }
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\nSUMMARY: PASS={passed} FAIL={failed} SKIP={skipped} (report: {report_path})", flush=True)
    if failed > 0:
        return 1
    if args.strict and (skipped > 0 or passed == 0):
        print("FAIL: --strict disallows SKIP or 0 executed tests", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

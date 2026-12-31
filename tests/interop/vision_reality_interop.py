#!/usr/bin/env python3
"""Vision 0x02 + REALITY interoperability harness (M1-M4 x T1-T9).

Peer matrix (self-to-self never counts):
  M1: Rust (singbox-native) client -> Xray-core server       (Plain TLS 1.3 + REALITY, T1-T8)
  M2: Xray-core client             -> Rust (singbox-native)  (Plain TLS 1.3 + REALITY, T1-T9)
  M3: Rust (singbox-native) client -> sing-box 1.14.11 srv   (Plain TLS 1.3 + REALITY, T1-T8)
  M4: sing-box 1.14.11 client      -> Rust (singbox-native)  (Plain TLS 1.3 + REALITY, T1-T9)

Cases:
  T1: Vision 0x02 with payload (small <900B + deterministic s2c >8192B 0x00+0x02 frag + c2s empty/Finished 0x02 direct splice w/ 16384B raw appdata, >=4 MiB SHA-256)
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
import errno
import hashlib
import json
import os
import re
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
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
    """Generate throwaway CA + standard leaf cert + ~11KiB padded leaf cert (SAN localhost, 127.0.0.1)."""
    ca = os.path.join(workdir, "ca.pem")
    ca_key = os.path.join(workdir, "ca-key.pem")
    cert = os.path.join(workdir, "cert.pem")
    key = os.path.join(workdir, "key.pem")
    large_cert = os.path.join(workdir, "large-cert.pem")
    large_key = os.path.join(workdir, "large-key.pem")
    if not all(os.path.exists(p) for p in (ca, cert, key, large_cert, large_key)):
        def sh(*args: str) -> None:
            subprocess.run(args, check=True, capture_output=True, text=True)

        if not (os.path.exists(ca) and os.path.exists(ca_key)):
            sh(
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                "-subj", "/CN=vision-reality-test-ca",
                "-keyout", ca_key, "-out", ca,
            )
        if not (os.path.exists(cert) and os.path.exists(key)):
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
        if not (os.path.exists(large_cert) and os.path.exists(large_key)):
            lcsr = os.path.join(workdir, "large-leaf.csr")
            lext = os.path.join(workdir, "large-leaf.ext")
            sh(
                "openssl", "req", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=localhost", "-keyout", large_key, "-out", lcsr,
            )
            # 10.5 KiB extension yields a ~11.7 KiB TLS 1.3 encrypted handshake flight (>8192B, <16384B)
            # to deterministically exercise Vision 0x00 + 0x02 >8192B fragmentation BEFORE direct splice.
            with open(lext, "w", encoding="utf-8") as f:
                f.write(
                    "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
                    "1.2.3.4.5.6.7.8=ASN1:UTF8String:" + ("A" * 10500) + "\n"
                )
            sh(
                "openssl", "x509", "-req", "-days", "30", "-in", lcsr,
                "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
                "-extfile", lext, "-out", large_cert,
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
        "large_cert": large_cert,
        "large_key": large_key,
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


def build_padded_client_hello(target_record_len: int = 16200, sni: str = "localhost") -> bytes:
    """Build a syntactically valid TLS 1.3 ClientHello padded via RFC 7685 (0x0015) to `target_record_len` bytes."""
    sni_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack(">H", len(sni_bytes)) + sni_bytes
    sni_list = struct.pack(">H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
    # supported_versions (0x002b): TLS 1.3 (0x0304)
    ext_sv = struct.pack(">HHBH", 0x002B, 3, 2, 0x0304)
    # key_share (0x0033): dummy X25519 (0x001d) 32B share
    ks_entry = struct.pack(">HH", 0x001D, 32) + bytes((i * 7 + 1) % 256 for i in range(32))
    ks_list = struct.pack(">H", len(ks_entry)) + ks_entry
    ext_ks = struct.pack(">HH", 0x0033, len(ks_list)) + ks_list

    fixed_exts = ext_sni + ext_sv + ext_ks
    # Body before extensions: legacy_version(2) + random(32) + sid_len(1)+sid(32) + cs(4) + comp(2) + ext_len(2)
    body_prefix = (
        b"\x03\x03"
        + bytes((i * 11 + 5) % 256 for i in range(32))
        + b"\x20"
        + bytes((i * 13 + 3) % 256 for i in range(32))
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
    )
    # Total TLS record = 5 (rec hdr) + 4 (hs hdr) + len(body_prefix) + 2 (ext_total) + len(fixed_exts) + 4 (pad hdr) + pad_len
    overhead = 5 + 4 + len(body_prefix) + 2 + len(fixed_exts) + 4
    pad_len = max(0, target_record_len - overhead)
    ext_pad = struct.pack(">HH", 0x0015, pad_len) + (b"\x00" * pad_len)
    exts = fixed_exts + ext_pad
    body = body_prefix + struct.pack(">H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


VLESS_PARSE_ERR_RE = re.compile(
    r"(?:"
    r"\bvless\s+(?:bad\s+version|uuid\s+not\s+authorized|cmd\s+\S+\s+unsupported|addons|header|parse|decode)\b"
    r"|\bvless\s+inbound\s*:\s*"
    r"|\bvless\s+inbound\s+conn\s+ended:\s*(?!reality\b)"
    r"|\bvision\s+(?:unpad|direct\s+unwrap|bridge)\b.*(?:failed|error)"
    r"|\berror\b.*\bvless\b(?!-in\b)"
    r"|\bvless\b(?!-in\b).*\berror\b"
    r")",
    re.IGNORECASE,
)


def find_vless_parse_error_lines(log_text: str) -> list[str]:
    """Return exact log lines indicating VLESS protocol parsing or Vision errors.

    Matches line-by-line (never across the whole file) and ignores benign inbound tag
    references (`vless-in`) or normal `reality splice ended` debug lines.
    """
    hits: list[str] = []
    for lineno, line in enumerate(log_text.splitlines(), 1):
        if VLESS_PARSE_ERR_RE.search(line):
            hits.append(f"L{lineno}: {line}")
    return hits


def assert_vision_direct_splice(
    inner_wire: bytes,
    outer_wire: bytes,
    direction: str,
    min_direct_large_records: int = 4,
    allow_empty_direct: bool = False,
    min_pre_splice_appdata_bytes: int = 0,
) -> dict[str, Any]:
    """Spec §2.3(1): Machine-assertable True 0x02 Direct Splice byte oracle.

    Verifies:
      1) Outer TLS Vision framing precedes raw splice:
         - When `allow_empty_direct=False`: at least part of R1 (`inner_appdata[0]`) is
           wrapped in outer TLS + Vision `0x02` (`first_direct_idx >= 1`) and its wrapped
           prefix does NOT leak verbatim on `outer_wire`.
         - When `allow_empty_direct=True`: `first_direct_idx == 0` is permitted ONLY if
           outer TLS already carried >= 1 `17 03 03` Vision frame (e.g. empty `0x02`
           emitted after peer switched first, `src/proto_vless_trojan.rs:3013-3016`)
           strictly before `first_direct_pos`.
         - When `min_pre_splice_appdata_bytes > 0`: verifies at least that many bytes of
           inner `17 03 03` records were actually wrapped by outer TLS before direct
           splice (excluding any raw split suffix of `inner_appdata[first_direct_idx - 1]`).
      2) Subsequent inner TLS 1.3 ApplicationData records (at least `min_direct_large_records`
         records >= 1024 bytes) appear verbatim byte-for-byte contiguously in order on
         `outer_wire` (fails loudly if degraded to `0x01` / double-TLS). Only a single final
         closing TLS 1.3 `close_notify` record (`len <= 32`) after all required large direct
         records have been verified may be absent if outer teardown closed first.
      3) The outer TLS record chain before `first_direct_pos` contains zero `0x15` alert
         records and ends cleanly at `boundary <= first_direct_pos`:
         - If `boundary == first_direct_pos`: exact 0-byte record boundary match.
         - If `boundary < first_direct_pos`: permitted ONLY when `first_direct_idx > 0`,
           at least one outer `17 03 03` frame preceded `boundary`, and
           `gap = outer_wire[boundary:first_direct_pos]` is a strict, exact byte-for-byte
           suffix of `inner_appdata[first_direct_idx - 1]` (`prev_rec.endswith(gap)` and
           `0 < len(gap) < len(prev_rec)`), which occurs legitimately when a Vision peer
           wraps the first TCP read chunk of a large inner record in `0x02` and immediately
           switches to direct splice for the remaining tail bytes of that same record.
    """
    inner_recs, _ = parse_tls_records(inner_wire)
    inner_appdata = [raw for ctype, ver, raw, _s, _e in inner_recs if ctype == 23 and ver == 0x0303]
    min_needed = min_direct_large_records if allow_empty_direct else (min_direct_large_records + 1)
    if len(inner_appdata) < min_needed:
        raise AssertionError(
            f"[{direction}] insufficient inner TLS 1.3 appdata records: got {len(inner_appdata)}, need >= {min_needed}"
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

    # Assertion 3 (evaluated before Assertion 1 so exact split-tail accounting feeds pre_splice_appdata_bytes):
    # Walk outer TLS records from offset 0 up to first_direct_pos; zero 0x15 alerts, zero dirty bytes.
    outer_recs, _outer_end = parse_tls_records(outer_wire)
    outer_recs_before_splice = 0
    outer_appdata_before_splice = 0
    boundary = 0
    for ctype, _ver, _raw, start, end in outer_recs:
        if start >= first_direct_pos:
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
        if ctype == 23:
            outer_appdata_before_splice += 1
        boundary = end

    split_tail_bytes = 0
    if boundary != first_direct_pos:
        gap = outer_wire[boundary:first_direct_pos]
        if first_direct_idx > 0 and outer_appdata_before_splice >= 1:
            prev_rec = inner_appdata[first_direct_idx - 1]
            if 0 < len(gap) < len(prev_rec) and prev_rec.endswith(gap):
                split_tail_bytes = len(gap)
            else:
                raise AssertionError(
                    f"[{direction}] Assertion 3 failed: outer TLS chain ended at {boundary} before "
                    f"first direct offset {first_direct_pos} (gap={len(gap)}B does not match exact "
                    f"proper suffix of inner record #{first_direct_idx - 1} len={len(prev_rec)}B)"
                )
        else:
            raise AssertionError(
                f"[{direction}] Assertion 3 failed: outer TLS record chain did not land cleanly on "
                f"direct splice offset {first_direct_pos} (chain ended at {boundary}, gap={len(gap)}B)"
            )

    if first_direct_idx == 0 and outer_appdata_before_splice < 1:
        raise AssertionError(
            f"[{direction}] Assertion 1/3 failed: first_direct_idx==0 without any preceding outer TLS 17 03 03 Vision frame"
        )

    # Assertion 1: outer TLS Vision wrapping before direct splice (counting only bytes actually wrapped).
    pre_splice_appdata_bytes = sum(len(r) for r in inner_appdata[:first_direct_idx]) - split_tail_bytes
    if first_direct_idx == 0:
        if not allow_empty_direct:
            raise AssertionError(
                f"[{direction}] Assertion 1 failed: R1 appeared verbatim on outer wire without outer Vision 0x02 wrapping"
            )
    else:
        full_wrapped_count = first_direct_idx - (1 if split_tail_bytes > 0 else 0)
        for pre_idx, pre_rec in enumerate(inner_appdata[:full_wrapped_count]):
            ctext = pre_rec[5:]
            if len(ctext) >= 32 and outer_wire.find(ctext) != -1:
                raise AssertionError(
                    f"[{direction}] Assertion 1 failed: pre-splice inner record #{pre_idx} ciphertext leaked verbatim into outer wire"
                )
        if split_tail_bytes > 0:
            split_rec = inner_appdata[first_direct_idx - 1]
            wrapped_prefix = split_rec[: len(split_rec) - split_tail_bytes]
            wrapped_ctext = wrapped_prefix[5:] if len(wrapped_prefix) > 5 else b""
            if len(wrapped_ctext) >= 32 and outer_wire.find(wrapped_ctext) != -1:
                raise AssertionError(
                    f"[{direction}] Assertion 1 failed: wrapped prefix of split inner record #{first_direct_idx - 1} leaked verbatim into outer wire"
                )
    if pre_splice_appdata_bytes < min_pre_splice_appdata_bytes:
        raise AssertionError(
            f"[{direction}] Assertion 1 failed: only {pre_splice_appdata_bytes}B of inner 17 03 03 records wrapped "
            f"before direct splice, need >= {min_pre_splice_appdata_bytes}B (expected >8192B 0x00+0x02 fragmentation)"
        )

    # Assertion 2: all subsequent records from first_direct_idx onward must appear verbatim contiguously in order.
    # Only a single final closing TLS 1.3 close_notify record (len <= 32) after >= min_direct_large_records
    # large records may be absent if outer teardown closed before inner server flushed close_notify.
    direct_slice = inner_appdata[first_direct_idx:]
    cursor = first_direct_pos
    large_direct_count = 0
    matched_direct_count = 0
    skipped_trailing_close_notify = False
    for rel_idx, rec in enumerate(direct_slice):
        pos = outer_wire.find(rec, cursor)
        if pos == -1:
            is_last = rel_idx == len(direct_slice) - 1
            if is_last and len(rec) <= 32 and large_direct_count >= min_direct_large_records:
                skipped_trailing_close_notify = True
                break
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

    return {
        "direction": direction,
        "inner_appdata_total": len(inner_appdata),
        "first_direct_idx": first_direct_idx,
        "switched_via_empty_0x02": first_direct_idx == 0,
        "pre_splice_appdata_bytes": pre_splice_appdata_bytes,
        "split_tail_bytes": split_tail_bytes,
        "first_direct_outer_offset": first_direct_pos,
        "last_direct_outer_end": cursor,
        "outer_records_before_splice": outer_recs_before_splice,
        "outer_appdata_before_splice": outer_appdata_before_splice,
        "matched_direct_records": matched_direct_count,
        "large_direct_records_ge_1k": large_direct_count,
        "skipped_trailing_close_notify": skipped_trailing_close_notify,
    }


def assert_no_outer_close_notify(
    outer_wire: bytes,
    direction: str,
    expected_end_offset: Optional[int] = None,
) -> dict[str, Any]:
    """Assert outer wire contains zero TLS 0x15 alert records and (if expected_end_offset given) zero trailing close_notify bytes."""
    outer_recs, parsed_end = parse_tls_records(outer_wire)
    alert_offsets = [start for ctype, _ver, _raw, start, _end in outer_recs if ctype == 21]
    if alert_offsets:
        raise AssertionError(
            f"[{direction}] unexpected TLS alert (0x15) on outer wire at offsets {alert_offsets}"
        )
    tail = outer_wire[parsed_end:]
    if len(tail) >= 3 and tail[0] == 21 and tail[1] == 0x03 and tail[2] <= 0x04:
        raise AssertionError(
            f"[{direction}] unexpected trailing TLS alert header (0x15) at outer offset {parsed_end}"
        )
    if expected_end_offset is not None and len(outer_wire) != expected_end_offset:
        extra = outer_wire[expected_end_offset:]
        raise AssertionError(
            f"[{direction}] unexpected {len(extra)} trailing bytes after last raw inner record "
            f"(possible outer TLS close_notify leak on SHUT_WR; head={extra[:8].hex()})"
        )
    return {
        "direction": direction,
        "outer_records_checked": len(outer_recs),
        "alert_0x15_count": 0,
        "trailing_bytes_after_splice": 0 if expected_end_offset is not None else len(tail),
    }


# ---------------------------------------------------------------------------
# Transparent TCP Wire-Tap & Split/Coalesce Fuzzer
# ---------------------------------------------------------------------------


class TlsRecordBoundaryCoalescer:
    """Incremental TLS record-boundary tracker that coalesces adjacent 17 03 03 records.

    Parses strictly along 5-byte TLS record headers from byte offset 0, so random `0x17`
    bytes inside ClientHello/ServerHello or record payloads NEVER trigger false coalescing.
    Non-appdata records (0x16/0x14/0x15) pass through immediately.
    """

    def __init__(self, max_coalesce_bursts: int = 6, max_bytes: int = 24576) -> None:
        self.max_coalesce_bursts = max_coalesce_bursts
        self.max_bytes = max_bytes
        self.in_buf = bytearray()
        self.pending_appdata = bytearray()
        self.pending_appdata_recs = 0
        self.coalesced_bursts = 0
        self.passthrough = False

    def has_pending(self) -> bool:
        return len(self.pending_appdata) > 0

    def flush_pending(self) -> bytes:
        if not self.pending_appdata:
            return b""
        out = bytes(self.pending_appdata)
        if self.pending_appdata_recs >= 2:
            self.coalesced_bursts += 1
        self.pending_appdata.clear()
        self.pending_appdata_recs = 0
        if self.coalesced_bursts >= self.max_coalesce_bursts:
            self.passthrough = True
        return out

    def feed(self, data: bytes) -> list[bytes]:
        """Feed raw wire bytes and return zero or more chunks ready to `sendall()`."""
        if self.passthrough:
            return [data] if data else []

        self.in_buf.extend(data)
        to_send: list[bytes] = []

        while len(self.in_buf) >= 5:
            ctype = self.in_buf[0]
            ver_hi = self.in_buf[1]
            ver_lo = self.in_buf[2]
            rlen = (self.in_buf[3] << 8) | self.in_buf[4]
            if ctype not in (20, 21, 22, 23) or ver_hi != 0x03 or ver_lo > 0x04 or rlen > 18432:
                # Non-TLS stream or framing desync: fail-open into immediate passthrough.
                flushed = self.flush_pending()
                if flushed:
                    to_send.append(flushed)
                to_send.append(bytes(self.in_buf))
                self.in_buf.clear()
                self.passthrough = True
                break
            rec_total = 5 + rlen
            if len(self.in_buf) < rec_total:
                break
            rec = bytes(self.in_buf[:rec_total])
            del self.in_buf[:rec_total]

            if ctype == 23 and ver_lo == 0x03:
                self.pending_appdata.extend(rec)
                self.pending_appdata_recs += 1
                if self.pending_appdata_recs >= 2 or len(self.pending_appdata) >= self.max_bytes:
                    to_send.append(self.flush_pending())
                    if self.passthrough:
                        if self.in_buf:
                            to_send.append(bytes(self.in_buf))
                            self.in_buf.clear()
                        break
            else:
                # Handshake / CCS / Alert: never delay; flush any pending appdata first.
                flushed = self.flush_pending()
                if flushed:
                    to_send.append(flushed)
                to_send.append(rec)

        return to_send

    def finish(self) -> list[bytes]:
        out: list[bytes] = []
        flushed = self.flush_pending()
        if flushed:
            out.append(flushed)
        if self.in_buf:
            out.append(bytes(self.in_buf))
            self.in_buf.clear()
        return out


@dataclass
class TapConnRecord:
    c2s: bytearray = field(default_factory=bytearray)
    s2c: bytearray = field(default_factory=bytearray)
    coalesced_sends: int = 0


class TcpWireTap:
    """In-process transparent TCP tap with optional split / coalesce / delay / TLS-flight shaping."""

    def __init__(
        self,
        target_port: int,
        split_pattern: Optional[list[int]] = None,
        split_limit_bytes: int = 8192,
        coalesce_after_appdata: bool = False,
        initial_c2s_delay_sec: float = 0.0,
        split_s2c_before_first_appdata: bool = False,
    ) -> None:
        self.target_port = target_port
        self.split_pattern = split_pattern
        self.split_limit_bytes = split_limit_bytes
        self.coalesce_after_appdata = coalesce_after_appdata
        self.initial_c2s_delay_sec = initial_c2s_delay_sec
        self.split_s2c_before_first_appdata = split_s2c_before_first_appdata
        self.lock = threading.Lock()
        self._idle_cond = threading.Condition(self.lock)
        self._active_conns = 0
        self.conns: list[TapConnRecord] = []
        self._stop = threading.Event()
        self._accept_pause = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.srv.setblocking(False)
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self.port = self.srv.getsockname()[1]
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def reset_captures(self) -> None:
        with self.lock:
            self.conns.clear()

    def all_captures(self) -> list[TapConnRecord]:
        with self.lock:
            return list(self.conns)

    def _has_pending_accept_locked(self) -> bool:
        if self._stop.is_set():
            return False
        while not self._stop.is_set():
            try:
                rlist, _, _ = select.select([self.srv], [], [], 0.0)
                return bool(rlist)
            except InterruptedError:
                continue
            except (OSError, ValueError):
                return False
        return False

    def _drain_pending_accepts_locked(self) -> int:
        """Accept all queued connections atomically under self.lock.

        Holding self.lock across non-blocking accept() and _active_conns += 1 eliminates
        both the listen-queue race and the accept-to-counter handoff race.
        """
        if self._stop.is_set():
            return 0
        accepted = 0
        while not self._stop.is_set():
            try:
                client, _ = self.srv.accept()
            except BlockingIOError:
                break
            except InterruptedError:
                continue
            except OSError:
                break
            try:
                client.setblocking(True)
            except OSError:
                pass
            rec = TapConnRecord()
            self.conns.append(rec)
            self._active_conns += 1
            accepted += 1
            try:
                threading.Thread(target=self._handle_conn, args=(client, rec), daemon=True).start()
            except Exception:
                self._active_conns -= 1
                self.conns.pop()
                try:
                    client.close()
                except OSError:
                    pass
                raise
        return accepted

    def is_idle(self) -> bool:
        with self.lock:
            return self._active_conns == 0 and not self._has_pending_accept_locked()

    def capture_count_if_idle(self) -> Optional[int]:
        with self.lock:
            if self._active_conns == 0 and not self._has_pending_accept_locked():
                return len(self.conns)
            return None

    def wait_idle(
        self,
        timeout: float = 10.0,
        min_conns: int = 0,
        quiet_sec: float = 0.0,
    ) -> bool:
        deadline = time.monotonic() + timeout
        idle_since: Optional[float] = None
        with self._idle_cond:
            while True:
                if self._drain_pending_accepts_locked() > 0:
                    idle_since = None
                    self._idle_cond.notify_all()

                if self._active_conns > 0:
                    idle_since = None
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    self._idle_cond.wait(timeout=rem)
                    continue

                if len(self.conns) < min_conns:
                    if self._stop.is_set():
                        return False
                    idle_since = None
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    self._idle_cond.wait(timeout=min(rem, 0.02))
                    continue

                if quiet_sec > 0.0 and not self._stop.is_set():
                    now = time.monotonic()
                    if idle_since is None:
                        idle_since = now
                    quiet_rem = quiet_sec - (now - idle_since)
                    if quiet_rem > 0.0:
                        rem = deadline - now
                        if rem <= 0:
                            return False
                        self._idle_cond.wait(timeout=min(rem, quiet_rem, 0.02))
                        continue

                if self._drain_pending_accepts_locked() > 0:
                    idle_since = None
                    self._idle_cond.notify_all()
                    continue
                return True

    def latest_capture(self) -> TapConnRecord:
        with self.lock:
            if not self.conns:
                raise RuntimeError("TcpWireTap recorded zero connections")
            return self.conns[-1]

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            if self._accept_pause.is_set():
                time.sleep(0.01)
                continue
            try:
                rlist, _, _ = select.select([self.srv, self._wake_r], [], [], 0.1)
            except InterruptedError:
                continue
            except (OSError, ValueError):
                break
            if self._stop.is_set():
                break
            if self.srv in rlist:
                if self._accept_pause.is_set():
                    continue
                with self._idle_cond:
                    if self._accept_pause.is_set():
                        continue
                    if self._drain_pending_accepts_locked() > 0:
                        self._idle_cond.notify_all()

    def _send_fuzzed(
        self,
        dst: socket.socket,
        data: bytes,
        sent_so_far: int,
        is_c2s: bool,
    ) -> int:
        if is_c2s and sent_so_far == 0 and self.initial_c2s_delay_sec > 0:
            time.sleep(self.initial_c2s_delay_sec)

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
        upstream: Optional[socket.socket] = None
        try:
            try:
                upstream = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
            except OSError:
                return
            try:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

            def pump(src: socket.socket, dst: socket.socket, buf: bytearray, is_c2s: bool) -> None:
                sent = 0
                coalescer = TlsRecordBoundaryCoalescer() if self.coalesce_after_appdata else None
                # Optional s2c TLS 1.3 handshake flight shaping for T1 >8192B pre-splice fragmentation.
                s2c_flight_mode = (
                    "split_before_appdata"
                    if (not is_c2s and self.split_s2c_before_first_appdata)
                    else None
                )
                flight_buf = bytearray()
                try:
                    while True:
                        if s2c_flight_mode is not None and len(flight_buf) > 0:
                            rlist, _, _ = select.select([src], [], [], 0.04)
                            if not rlist:
                                # Complete TLS 1.3 server handshake flight accumulated.
                                recs, end_off = parse_tls_records(bytes(flight_buf))
                                if s2c_flight_mode == "split_before_appdata" and recs:
                                    pre = bytearray()
                                    app = bytearray()
                                    hit_app = False
                                    for ct, ver, raw_r, _s, _e in recs:
                                        if ct == 23 and ver == 0x0303:
                                            hit_app = True
                                        if hit_app:
                                            app.extend(raw_r)
                                        else:
                                            pre.extend(raw_r)
                                    if pre:
                                        dst.sendall(bytes(pre))
                                        sent += len(pre)
                                        time.sleep(0.04)
                                    if app:
                                        dst.sendall(bytes(app))
                                        sent += len(app)
                                    if end_off < len(flight_buf):
                                        tail = bytes(flight_buf[end_off:])
                                        dst.sendall(tail)
                                        sent += len(tail)
                                else:
                                    dst.sendall(bytes(flight_buf))
                                    sent += len(flight_buf)
                                flight_buf.clear()
                                s2c_flight_mode = None
                                continue

                        if coalescer is not None and coalescer.has_pending():
                            rlist, _, _ = select.select([src], [], [], 0.04)
                            if not rlist:
                                flushed = coalescer.flush_pending()
                                if flushed:
                                    dst.sendall(flushed)
                                    sent += len(flushed)
                                continue

                        data = src.recv(65536)
                        if not data:
                            if flight_buf:
                                dst.sendall(bytes(flight_buf))
                                flight_buf.clear()
                            if coalescer is not None:
                                for piece in coalescer.finish():
                                    dst.sendall(piece)
                                with self.lock:
                                    rec.coalesced_sends += coalescer.coalesced_bursts
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            break
                        with self.lock:
                            buf.extend(data)

                        if s2c_flight_mode is not None:
                            flight_buf.extend(data)
                            continue

                        if coalescer is not None:
                            prev_bursts = coalescer.coalesced_bursts
                            for piece in coalescer.feed(data):
                                dst.sendall(piece)
                                sent += len(piece)
                            if coalescer.coalesced_bursts > prev_bursts:
                                with self.lock:
                                    rec.coalesced_sends += (coalescer.coalesced_bursts - prev_bursts)
                            continue

                        sent = self._send_fuzzed(dst, data, sent, is_c2s)
                except OSError:
                    pass

            t1 = threading.Thread(target=pump, args=(client, upstream, rec.c2s, True), daemon=True)
            t2 = threading.Thread(target=pump, args=(upstream, client, rec.s2c, False), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            with self._idle_cond:
                self._active_conns -= 1
                if self._active_conns <= 0:
                    self._idle_cond.notify_all()

    def close(self) -> None:
        self._stop.set()
        self._accept_pause.clear()
        try:
            self._wake_w.send(b"\x01")
        except OSError:
            pass
        if self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=2.0)
        for sock in (self.srv, self._wake_r, self._wake_w):
            try:
                sock.close()
            except OSError:
                pass
        with self._idle_cond:
            self._idle_cond.notify_all()


def wait_fallback_taps_idle(
    name: str,
    out_tap: TcpWireTap,
    dst_tap: TcpWireTap,
    idle_timeout: float,
    quiet_sec: float = 0.05,
) -> tuple[list[TapConnRecord], list[TapConnRecord]]:
    """Wait for outer and dest WireTaps to settle within a single shared deadline budget."""
    deadline = time.monotonic() + idle_timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0 or not out_tap.wait_idle(timeout=rem, min_conns=1, quiet_sec=quiet_sec):
            raise AssertionError(
                f"T6[{name}] outer_tap did not settle (active/pending or zero captures) "
                f"within {idle_timeout:.1f}s"
            )
        out_count = len(out_tap.all_captures())
        rem = deadline - time.monotonic()
        if rem <= 0 or not dst_tap.wait_idle(timeout=rem, min_conns=out_count, quiet_sec=quiet_sec):
            raise AssertionError(
                f"T6[{name}] dest_tap did not settle to >= {out_count} connections "
                f"(recorded={len(dst_tap.all_captures())}) within {idle_timeout:.1f}s"
            )
        if out_tap.capture_count_if_idle() == out_count and dst_tap.is_idle():
            return out_tap.all_captures(), dst_tap.all_captures()


def match_fallback_captures(
    name: str,
    out_caps: list[TapConnRecord],
    dst_caps: list[TapConnRecord],
) -> dict[str, Any]:
    """Verify 1-to-1 bidirectional byte equality across outer/dest WireTaps without assuming accept order.

    Pairs captures as a multiset keyed by (c2s_len, c2s_sha256, s2c_len, s2c_sha256), enforces
    non-empty c2s and s2c on every capture from both taps, verifies literal byte equality on each
    matched pair, and requires every outer capture to consume a unique dest capture with equal counts.
    """
    if not out_caps or len(out_caps) != len(dst_caps):
        raise AssertionError(
            f"T6[{name}] fallback connection count mismatch: outer={len(out_caps)} dest={len(dst_caps)}"
        )

    def _sig(cap: TapConnRecord) -> tuple[int, str, int, str]:
        c2s_b = bytes(cap.c2s)
        s2c_b = bytes(cap.s2c)
        return (
            len(c2s_b),
            hashlib.sha256(c2s_b).hexdigest(),
            len(s2c_b),
            hashlib.sha256(s2c_b).hexdigest(),
        )

    def _fmt_sig(idx: int, sig: tuple[int, str, int, str]) -> str:
        c2s_len, c2s_sha, s2c_len, s2c_sha = sig
        return f"#{idx}(c2s={c2s_len}:{c2s_sha[:12]}, s2c={s2c_len}:{s2c_sha[:12]})"

    out_sigs = [_sig(oc) for oc in out_caps]
    dst_sigs = [_sig(dc) for dc in dst_caps]

    for idx, sig in enumerate(out_sigs):
        if sig[0] == 0 or sig[2] == 0:
            raise AssertionError(
                f"T6[{name}] outer capture #{idx} has empty direction: {_fmt_sig(idx, sig)}"
            )
    for idx, sig in enumerate(dst_sigs):
        if sig[0] == 0 or sig[2] == 0:
            raise AssertionError(
                f"T6[{name}] dest capture #{idx} has empty direction: {_fmt_sig(idx, sig)}"
            )

    dst_pool: dict[tuple[int, str, int, str], list[int]] = {}
    for dst_idx, sig in enumerate(dst_sigs):
        dst_pool.setdefault(sig, []).append(dst_idx)

    pairs: list[tuple[int, int]] = []
    unmatched_out: list[int] = []
    for out_idx, sig in enumerate(out_sigs):
        bucket = dst_pool.get(sig)
        if bucket:
            dst_idx = bucket.pop(0)
            oc = out_caps[out_idx]
            dc = dst_caps[dst_idx]
            if bytes(oc.c2s) != bytes(dc.c2s) or bytes(oc.s2c) != bytes(dc.s2c):
                raise AssertionError(
                    f"T6[{name}] raw byte mismatch on matched pair out#{out_idx}/dst#{dst_idx}"
                )
            pairs.append((out_idx, dst_idx))
        else:
            unmatched_out.append(out_idx)

    unmatched_dst = [idx for bucket in dst_pool.values() for idx in bucket]
    if unmatched_out or unmatched_dst or len(pairs) != len(out_caps):
        if len(out_caps) == 1:
            o0 = out_sigs[0]
            d0 = dst_sigs[0]
            raise AssertionError(
                f"T6[{name}] fallback byte mismatch: c2s {o0[0]}/{d0[0]} "
                f"({o0[1][:12]} vs {d0[1][:12]}), s2c {o0[2]}/{d0[2]} "
                f"({o0[3][:12]} vs {d0[3][:12]})"
            )
        out_desc = ", ".join(_fmt_sig(i, out_sigs[i]) for i in unmatched_out)
        dst_desc = ", ".join(_fmt_sig(i, dst_sigs[i]) for i in unmatched_dst)
        raise AssertionError(
            f"T6[{name}] fallback content-multiset mismatch ({len(pairs)}/{len(out_caps)} matched): "
            f"unmatched outer=[{out_desc}] unmatched dest=[{dst_desc}]"
        )

    last_out = out_caps[-1]
    return {
        "attempts": len(out_caps),
        "c2s_bytes": len(last_out.c2s),
        "s2c_bytes": len(last_out.s2c),
        "sha_match": True,
        "out_of_order_pairs": sum(1 for o_i, d_i in pairs if o_i != d_i),
    }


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
        shutdown_wr_after_bytes: Optional[int] = None,
    ) -> None:
        self.mode = mode  # "tls13", "tls12", "plain", "tls13_server_first"
        self.server_first_payload = server_first_payload
        self.shutdown_wr_after_bytes = shutdown_wr_after_bytes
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
            echoed = 0
            while True:
                data = s.recv(65536)
                if not data:
                    break
                s.sendall(data)
                echoed += len(data)
                if (
                    self.shutdown_wr_after_bytes is not None
                    and echoed >= self.shutdown_wr_after_bytes
                ):
                    # Server-initiated TCP half-close (SHUT_WR -> FIN, no TLS close_notify)
                    # to exercise server-side Vision poll_shutdown_raw cleanly.
                    socket.socket.shutdown(s, socket.SHUT_WR)
                    try:
                        while s.recv(4096):
                            pass
                    except OSError:
                        pass
                    break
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


class RawByteCountServer:
    """Raw TCP dest server that counts all received bytes until client EOF and replies with (len, sha256)."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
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

    def _handle(self, c: socket.socket) -> None:
        try:
            c.settimeout(30.0)
            h = hashlib.sha256()
            total = 0
            while True:
                d = c.recv(65536)
                if not d:
                    break
                h.update(d)
                total += len(d)
            c.sendall(struct.pack(">Q", total) + h.digest())
        except OSError:
            pass
        finally:
            try:
                c.close()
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
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "direct",
                "settings": {
                    "firewall": [
                        {"action": "allow", "network": "tcp,udp", "ip": ["127.0.0.1/32"]}
                    ]
                },
            }
        ],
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
                    "address": "127.0.0.1",
                    "port": server_port,
                    "id": UUID,
                    "encryption": "none",
                    "flow": "xtls-rprx-vision",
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


class SocksConnectError(OSError):
    """Raised when SOCKS5 greeting or CONNECT reply returns a non-zero rejection code."""


def socks5_connect(socks_port: int, dest_host: str, dest_port: int, timeout: float = 20.0) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    greet = _recv_exact(s, 2)
    if greet != b"\x05\x00":
        s.close()
        raise SocksConnectError(f"SOCKS5 greeting failed: {greet.hex()}")
    ip = socket.inet_aton(dest_host)
    s.sendall(b"\x05\x01\x00\x01" + ip + struct.pack(">H", dest_port))
    hdr = _recv_exact(s, 4)
    if len(hdr) < 4 or hdr[1] != 0:
        s.close()
        raise SocksConnectError(f"SOCKS5 CONNECT failed: {hdr.hex()}")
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
    wait_server_eof: bool = False,
) -> dict[str, Any]:
    """Open inner TLS 1.3 through SOCKS5, send structured chunks via single-threaded select, verify SHA-256."""
    raw = socks5_connect(socks_port, "127.0.0.1", target_port, timeout=30.0)
    ctx = make_inner_client_ctx(ca_file, "tls13")
    tls = ctx.wrap_socket(raw, server_hostname="localhost")
    tls.settimeout(30.0)
    payload = deterministic_bytes(total_bytes, seed=first_chunk_size + total_bytes)
    expected_sha = hashlib.sha256(payload).hexdigest()

    # Build deterministic write chunks so Chunk 0 has exact `first_chunk_size` and
    # subsequent chunks produce >=6 distinct records >=4 KiB for the direct splice oracle.
    chunks: list[bytes] = []
    off = 0
    n0 = min(first_chunk_size, total_bytes)
    if n0 > 0:
        chunks.append(payload[:n0])
        off += n0
    seq = chunk_sizes or [8192, 8192, 8192, 8192, 16384]
    seq_idx = 0
    while off < total_bytes:
        sz = seq[seq_idx % len(seq)]
        end = min(total_bytes, off + sz)
        chunks.append(payload[off:end])
        off = end
        seq_idx += 1

    # Single-threaded non-blocking select loop (never touch ssl.SSLSocket from 2 threads).
    tls.setblocking(False)
    chunk_idx = 0
    chunk_off = 0
    send_done = len(chunks) == 0
    shut_wr_done = False
    next_send_time: Optional[float] = None
    want_read_for_write = False
    want_write_for_read = False
    got = bytearray()
    recv_eof = False
    deadline = time.monotonic() + 45.0

    try:
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                raise TimeoutError(
                    f"inner TLS 1.3 echo timed out: sent chunk {chunk_idx}/{len(chunks)}, "
                    f"got {len(got)}/{total_bytes} bytes, recv_eof={recv_eof}"
                )

            if not send_done and (next_send_time is None or now >= next_send_time):
                try:
                    while not send_done and (next_send_time is None or time.monotonic() >= next_send_time):
                        view = memoryview(chunks[chunk_idx])[chunk_off:]
                        n = tls.send(view)
                        if n == 0:
                            break
                        chunk_off += n
                        want_read_for_write = False
                        if chunk_off >= len(chunks[chunk_idx]):
                            chunk_idx += 1
                            chunk_off = 0
                            if chunk_idx == 1 and chunk_idx < len(chunks):
                                next_send_time = time.monotonic() + 0.03
                            if chunk_idx >= len(chunks):
                                send_done = True
                                if half_close_after_send and not shut_wr_done:
                                    # Half-close underlying TCP socket (SHUT_WR -> TCP FIN, no TLS close_notify)
                                    # to verify Vision write-side poll_shutdown_raw cleanly propagates FIN.
                                    socket.socket.shutdown(tls, socket.SHUT_WR)
                                    shut_wr_done = True
                except ssl.SSLWantWriteError:
                    want_read_for_write = False
                except ssl.SSLWantReadError:
                    want_read_for_write = True

            if not recv_eof and (len(got) < total_bytes or wait_server_eof):
                try:
                    while not recv_eof and (len(got) < total_bytes or wait_server_eof):
                        want_n = min(65536, total_bytes - len(got)) if len(got) < total_bytes else 4096
                        chunk = tls.recv(want_n)
                        if not chunk:
                            recv_eof = True
                            break
                        got.extend(chunk)
                        want_write_for_read = False
                except ssl.SSLWantReadError:
                    want_write_for_read = False
                except ssl.SSLWantWriteError:
                    want_write_for_read = True

            read_done = (len(got) >= total_bytes and (not wait_server_eof or recv_eof)) or recv_eof
            if send_done and read_done:
                break
            if not send_done and recv_eof and len(got) < total_bytes:
                break

            if tls.pending() > 0 and not recv_eof and (len(got) < total_bytes or wait_server_eof):
                continue

            now = time.monotonic()
            need_read = (not recv_eof and (len(got) < total_bytes or wait_server_eof)) or want_read_for_write
            write_ready_now = not send_done and (next_send_time is None or now >= next_send_time)
            need_write = (write_ready_now and not want_read_for_write) or want_write_for_read
            rlist = [tls] if need_read else []
            wlist = [tls] if need_write else []
            sel_timeout = min(max(0.001, deadline - now), 0.2)
            if not send_done and next_send_time is not None and next_send_time > now:
                sel_timeout = min(sel_timeout, max(0.001, next_send_time - now))
            if rlist or wlist:
                select.select(rlist, wlist, [], sel_timeout)
            else:
                time.sleep(min(sel_timeout, 0.01))
    finally:
        try:
            tls.close()
        except OSError:
            pass

    got_sha = hashlib.sha256(bytes(got)).hexdigest()
    if len(got) != total_bytes or got_sha != expected_sha:
        raise AssertionError(
            f"inner TLS 1.3 echo mismatch: got {len(got)}/{total_bytes} bytes, sha {got_sha} != {expected_sha}"
        )
    return {
        "bytes": len(got),
        "sha256": got_sha,
        "first_chunk": first_chunk_size,
        "server_eof": recv_eof,
    }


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
        """T1: Vision 0x02 with payload (<900B + deterministic s2c >8192B 0x00+0x02 frag), >=4 MiB SHA-256 + Direct Splice Oracle.

        Spec §2.2 T1 / §2.3 correspondence & protocol rationale (no racy assertions):
        - `small_64B`: standard <900B first inner appdata (64B) + >=4 MiB SHA-256, verifying
          bidirectional direct splice with at least one side emitting payload-bearing 0x02.
        - `frag_s2c_gt8192B`: deterministically exercises >8192B `0x00+0x02` fragmentation on `s2c`
          via a ~11.7 KiB server certificate TLS 1.3 handshake flight (`split_s2c_before_first_appdata=True`
          separates ServerHello+CCS from the single >8192B `17 03 03` encrypted handshake flight so
          `VisionPadder::pad` splits it into `0x00` + `0x02`; strictly asserted with
          `s2c_allow_empty=False, s2c_min_pre=8193`), paired with a 16384B client first appdata write.
        - Why there is NO `frag_c2s_gt8192B` subcase: in standard TLS 1.3 (RFC 8446, no mTLS client
          certificate), the client's first `17 03 03` record is the ~50-69B Client Finished. Once
          `EnableXtls` is set by ServerHello, Vision switches `c2s` to direct immediately upon either
          peer's `0x02` (empty `0x02`, `first_direct_idx==0`) or that ~50B Client Finished (payload
          `0x02`, `first_direct_idx==1`), so subsequent 12288B/16384B appdata writes go raw direct.
          Requiring `c2s` >8192B pre-splice fragmentation is protocol-unreachable without mTLS and
          would only pass by OS `poll_read` coalescing race; therefore `c2s` is asserted deterministically
          with `allow_empty_direct=True, min_pre_splice_appdata_bytes=0`.
        """
        inner_srv = InnerEchoServer("tls13", self.certs["cert"], self.certs["key"], num_tickets=0)
        large_cert_srv = InnerEchoServer("tls13", self.certs["large_cert"], self.certs["large_key"], num_tickets=0)
        inner_tap = TcpWireTap(inner_srv.port)
        # Forces s2c ServerHello+CCS first, then [EE + ~11.3KiB Cert + CV + Fin] (>8192B, <16384B)
        # as the very first 17 03 03 chunk BEFORE direct splice -> deterministically exercises 0x00+0x02 frag.
        frag_s2c_tap = TcpWireTap(large_cert_srv.port, split_s2c_before_first_appdata=True)
        srv_p, cli_p, outer_tap, socks = self._start_pair(group, "T1", transport, dest_port, priv, pub)
        try:
            evidence: dict[str, Any] = {}
            s2c_frag_min_pre = 8193 if GROUP_META[group]["server"] == "rust" else 1
            subcases = [
                ("small_64B", inner_tap, 64, True, True, 0, 0),
                ("frag_s2c_gt8192B", frag_s2c_tap, 16384, True, False, 0, s2c_frag_min_pre),
            ]
            for label, tap_obj, first_sz, c2s_allow_empty, s2c_allow_empty, c2s_min_pre, s2c_min_pre in subcases:
                tap_obj.reset_captures()
                outer_tap.reset_captures()
                echo_res = run_inner_tls13_echo(
                    socks,
                    tap_obj.port,
                    self.certs["ca"],
                    first_sz,
                    4 * 1024 * 1024,
                    chunk_sizes=[8192, 16384, 8192, 16384],
                )
                time.sleep(0.1)
                in_cap = tap_obj.latest_capture()
                out_cap = outer_tap.latest_capture()
                c2s_oracle = assert_vision_direct_splice(
                    bytes(in_cap.c2s),
                    bytes(out_cap.c2s),
                    f"{label}-c2s",
                    allow_empty_direct=c2s_allow_empty,
                    min_pre_splice_appdata_bytes=c2s_min_pre,
                )
                s2c_oracle = assert_vision_direct_splice(
                    bytes(in_cap.s2c),
                    bytes(out_cap.s2c),
                    f"{label}-s2c",
                    allow_empty_direct=s2c_allow_empty,
                    min_pre_splice_appdata_bytes=s2c_min_pre,
                )
                if c2s_oracle["first_direct_idx"] == 0 and s2c_oracle["first_direct_idx"] == 0:
                    raise AssertionError(
                        f"[{label}] both c2s and s2c had first_direct_idx==0; at least one side must emit payload-bearing 0x02"
                    )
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
            frag_s2c_tap.close()
            inner_tap.close()
            large_cert_srv.close()
            inner_srv.close()

    def run_t2(self, group: str, transport: str, dest_port: int, priv: str, pub: str) -> None:
        """T2: Empty 0x02 (server-first appdata) + half-close (SHUT_WR / TCP FIN, zero outer 0x15 alert)."""
        srv_first_data = deterministic_bytes(16384, seed=202)
        sf_srv = InnerEchoServer(
            "tls13_server_first",
            self.certs["cert"],
            self.certs["key"],
            num_tickets=0,
            server_first_payload=srv_first_data,
        )
        sf_tap = TcpWireTap(sf_srv.port)
        # Upstream sing-box 1.14.11 Vision outbound does not support half-close on upload
        # (closes both directions + RST ~30us after upload FIN). For M4 (upstream client ->
        # Rust server), have InnerEchoServer initiate SHUT_WR after echoing 64 KiB so we
        # strictly exercise Rust server's `poll_shutdown_raw` FIN propagation + zero 0x15 leak.
        is_m4_server_half_close = GROUP_META[group]["client"] == "upstream"
        echo_srv = InnerEchoServer(
            "tls13",
            self.certs["cert"],
            self.certs["key"],
            num_tickets=0,
            shutdown_wr_after_bytes=65536 if is_m4_server_half_close else None,
        )
        echo_tap = TcpWireTap(echo_srv.port)
        srv_p, cli_p, outer_tap, socks = self._start_pair(group, "T2", transport, dest_port, priv, pub)
        try:
            # Scene A: server sends 16 KiB appdata first -> peer emits payload 0x02 first -> client emits empty 0x02.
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
            # Server emitted payload-bearing 0x02 first (first_direct_idx >= 1); client may switch via empty 0x02 (first_direct_idx == 0).
            s2c_a = assert_vision_direct_splice(
                bytes(in_cap.s2c),
                bytes(out_cap.s2c),
                "T2A-s2c",
                min_direct_large_records=4,
                allow_empty_direct=False,
            )
            c2s_a = assert_vision_direct_splice(
                bytes(in_cap.c2s),
                bytes(out_cap.c2s),
                "T2A-c2s",
                min_direct_large_records=4,
                allow_empty_direct=True,
            )

            # Scene B: half-close (TCP FIN) and verify outer wire carries ZERO 0x15 (close_notify)
            # alerts and zero trailing close_notify bytes on the half-closed direction.
            # M1/M2/M3: client SHUT_WR -> reads complete 64 KiB echo.
            # M4 (upstream sing-box client lacks CloseWrite): InnerEchoServer SHUT_WR after echoing
            # 64 KiB -> Rust server propagates FIN via poll_shutdown_raw -> client reads EOF.
            echo_tap.reset_captures()
            outer_tap.reset_captures()
            hc_res = run_inner_tls13_echo(
                socks,
                echo_tap.port,
                self.certs["ca"],
                first_chunk_size=256,
                total_bytes=65536,
                chunk_sizes=[4096, 8192],
                half_close_after_send=not is_m4_server_half_close,
                wait_server_eof=is_m4_server_half_close,
            )
            if is_m4_server_half_close and not hc_res.get("server_eof"):
                raise AssertionError("T2B(M4): client did not observe propagated server SHUT_WR EOF")
            time.sleep(0.1)
            in_b = echo_tap.latest_capture()
            out_b = outer_tap.latest_capture()
            c2s_b = assert_vision_direct_splice(
                bytes(in_b.c2s),
                bytes(out_b.c2s),
                "T2B-c2s",
                min_direct_large_records=4,
                allow_empty_direct=True,
            )
            if is_m4_server_half_close:
                s2c_b = assert_vision_direct_splice(
                    bytes(in_b.s2c),
                    bytes(out_b.s2c),
                    "T2B-s2c",
                    min_direct_large_records=4,
                    allow_empty_direct=True,
                )
                no_alert_s2c = assert_no_outer_close_notify(
                    bytes(out_b.s2c),
                    "T2B-s2c",
                    expected_end_offset=s2c_b["last_direct_outer_end"],
                )
                no_alert_c2s = assert_no_outer_close_notify(bytes(out_b.c2s), "T2B-c2s")
            else:
                no_alert_c2s = assert_no_outer_close_notify(
                    bytes(out_b.c2s),
                    "T2B-c2s",
                    expected_end_offset=c2s_b["last_direct_outer_end"],
                )
                no_alert_s2c = assert_no_outer_close_notify(bytes(out_b.s2c), "T2B-s2c")
            self._record(
                group,
                "T2",
                transport,
                "PASS",
                {
                    "scene_a_s2c": s2c_a,
                    "scene_a_c2s": c2s_a,
                    "scene_b_half_close": hc_res,
                    "scene_b_no_close_notify_c2s": no_alert_c2s,
                    "scene_b_no_close_notify_s2c": no_alert_s2c,
                },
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
                    allow_empty_direct=True,
                )
                s2c = assert_vision_direct_splice(
                    bytes(inner_tap.latest_capture().s2c),
                    bytes(outer_tap.latest_capture().s2c),
                    "T4-split-s2c",
                    allow_empty_direct=True,
                )
                evidence["outer_split_1_3_7"] = {
                    "bytes": res["bytes"],
                    "c2s_offset": c2s["first_direct_outer_offset"],
                    "s2c_offset": s2c["first_direct_outer_offset"],
                }
            finally:
                cli_p.stop()
                srv_p.stop()
                outer_tap.close()
                inner_tap.close()

            # 2) Outer 0x02 + first raw inner TLS record coalesced at exact TLS record boundaries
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
                out_cap = outer_tap.latest_capture()
                c2s = assert_vision_direct_splice(
                    bytes(inner_tap.latest_capture().c2s),
                    bytes(out_cap.c2s),
                    "T4-coalesce-c2s",
                    allow_empty_direct=True,
                )
                s2c = assert_vision_direct_splice(
                    bytes(inner_tap.latest_capture().s2c),
                    bytes(out_cap.s2c),
                    "T4-coalesce-s2c",
                    allow_empty_direct=True,
                )
                if out_cap.coalesced_sends < 1:
                    raise AssertionError("T4-coalesce: record-boundary coalescer emitted 0 coalesced multi-record bursts")
                evidence["outer_coalesce_0x02"] = {
                    "bytes": res["bytes"],
                    "c2s_offset": c2s["first_direct_outer_offset"],
                    "s2c_offset": s2c["first_direct_outer_offset"],
                    "coalesced_sends": out_cap.coalesced_sends,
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
            def check_all_fallback_conns(
                name: str, out_tap: TcpWireTap, dst_tap: TcpWireTap, idle_timeout: float
            ) -> None:
                out_caps, dst_caps = wait_fallback_taps_idle(name, out_tap, dst_tap, idle_timeout)
                evidence[name] = match_fallback_captures(name, out_caps, dst_caps)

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
                    # Xray's VLESS outbound wraps dialer.Dial in retry.ExponentialBackoff(5, 200),
                    # which with delay_s=2.2s takes ~5*2.2 + 2.0 = 13s; wait for all retries to
                    # finish cleanly instead of timing out mid-delay and racing latest_capture().
                    attempt_budget = max(8.0, delay_s * 6.0 + 10.0)
                    s: Optional[socket.socket] = None
                    try:
                        s = socks5_connect(socks, "127.0.0.1", 9, timeout=attempt_budget)
                        s.sendall(b"probe")
                        s.settimeout(attempt_budget)
                        while s.recv(1024):
                            pass
                    except TimeoutError:
                        raise AssertionError(
                            f"T6[{cname}] peer client did not finish fallback rejection within {attempt_budget:.1f}s"
                        )
                    except (SocksConnectError, OSError):
                        pass
                    finally:
                        if s is not None:
                            try:
                                s.close()
                            except OSError:
                                pass
                    # Stop the peer client before waiting for tap idle: Xray's REALITY
                    # UClient may keep fallback TCP sockets open (background spider /
                    # unclosed rawConn on cert rejection) even after vless/outbound has
                    # closed the SOCKS5 stream. Stopping cli_p triggers clean FIN drain
                    # through outer_tap -> Rust server -> dest_tap -> dest_srv.
                    cli_p.stop()
                    check_all_fallback_conns(cname, outer_tap, dest_tap, idle_timeout=max(5.0, delay_s + 5.0))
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
                check_all_fallback_conns("plain_tls_https", outer_tap, dest_tap, idle_timeout=5.0)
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
                check_all_fallback_conns("non_tls_garbage", outer_tap, dest_tap, idle_timeout=5.0)
            finally:
                outer_tap.close()

            # Verify zero VLESS protocol parse / Vision errors in Rust server log (exact line-by-line match).
            vless_err_lines = find_vless_parse_error_lines(srv_p.log_text())
            if vless_err_lines:
                raise AssertionError(
                    f"T6 Rust server logged VLESS/Vision error during fallback ({len(vless_err_lines)} lines):\n"
                    + "\n".join(vless_err_lines[:10])
                )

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

        # Dedicated check: verify raw ClientHello bytes are seeded into upload `after_bytes`
        # (`src/reality.rs:2261` upload.seed_transmitted(raw.len())).
        # Send a 16,200B valid TLS 1.3 ClientHello with after_bytes=16000, rate=8192, burst=8192:
        #   - If raw CH IS counted: after_bytes(16000) + 200B of burst already consumed -> remaining
        #     7992B burst + 8392B throttled at 8192B/s => post-CH 16384B upload takes ~1.024s.
        #   - If raw CH were NOT counted: after_bytes(16000) + burst(8192) = 24192B > 16384B => <0.05s!
        raw_sink = RawByteCountServer()
        ch_srv_port = free_port()
        ch_lim_cfg = {"after_bytes": 16000, "bytes_per_sec": 8192, "burst_bytes_per_sec": 8192}
        ch_srv_cfg = build_singbox_server_cfg(
            ch_srv_port,
            "reality",
            self.certs,
            reality_priv=priv,
            short_ids=["abcd"],
            dest_port=raw_sink.port,
            limit_fallback_upload=ch_lim_cfg,
        )
        ch_srv_p = ManagedProcess(
            self.rust_bin, ch_srv_cfg, self.workdir, f"{group}_T7_raw_ch_after_bytes", ch_srv_port
        )
        try:
            raw_ch = build_padded_client_hello(target_record_len=16200, sni="localhost")
            followup = deterministic_bytes(16384, seed=79)
            expected_total = len(raw_ch) + len(followup)
            expected_sha = hashlib.sha256(raw_ch + followup).digest()

            s = socket.create_connection(("127.0.0.1", ch_srv_port), timeout=15.0)
            s.settimeout(20.0)
            s.sendall(raw_ch)
            # Let server assemble ClientHello, fail REALITY auth, replay raw_ch, and seed_transmitted(len(raw_ch)).
            time.sleep(0.08)
            t0 = time.monotonic()
            s.sendall(followup)
            s.shutdown(socket.SHUT_WR)
            receipt = _recv_exact(s, 40)
            post_ch_dt = time.monotonic() - t0
            s.close()

            if len(receipt) != 40:
                raise AssertionError(f"T7[raw_ch_after_bytes] incomplete dest receipt: {len(receipt)}/40 bytes")
            got_total = struct.unpack(">Q", receipt[:8])[0]
            got_sha = receipt[8:]
            if got_total != expected_total or got_sha != expected_sha:
                raise AssertionError(
                    f"T7[raw_ch_after_bytes] byte/sha mismatch: got {got_total}/{expected_total}"
                )
            # Expected ~1.024s (allow 0.70..2.20s scheduling window; uncounted CH would complete in <0.05s).
            if not (0.70 <= post_ch_dt <= 2.20):
                raise AssertionError(
                    f"T7[raw_ch_after_bytes] post-CH 16KiB upload took {post_ch_dt:.3f}s "
                    f"(expected ~1.02s if 16200B raw ClientHello counted into after_bytes=16000; uncounted would be <0.05s)"
                )
            evidence["raw_ch_upload_after_bytes"] = {
                "raw_ch_len": len(raw_ch),
                "followup_len": len(followup),
                "post_ch_sec": round(post_ch_dt, 3),
                "sha_match": True,
            }
        finally:
            ch_srv_p.stop()
            raw_sink.close()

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
            except (SocksConnectError, OSError):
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
            except (SocksConnectError, OSError):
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


def _mk_tls_rec(ctype: int, ver: int, body: bytes) -> bytes:
    return bytes([ctype, (ver >> 8) & 0xFF, ver & 0xFF]) + struct.pack(">H", len(body)) + body


def run_selftest() -> int:
    """Offline self-test of all wire oracles, log matchers, record-boundary coalescer, and padded-cert TLS flight."""
    checks: list[str] = []

    # 1) assert_vision_direct_splice: payload 0x02, 0x01 degrade, dirty boundary, empty 0x02, raw-passthrough, >8192B pre-splice
    r_pre = _mk_tls_rec(23, 0x0303, deterministic_bytes(120, seed=10))
    r_big_pre = _mk_tls_rec(23, 0x0303, deterministic_bytes(11500, seed=11))
    direct_recs = [_mk_tls_rec(23, 0x0303, deterministic_bytes(2048, seed=20 + i)) for i in range(5)]
    outer_hs = _mk_tls_rec(22, 0x0303, b"\x01" + b"\xaa" * 60)
    outer_v02 = _mk_tls_rec(23, 0x0303, deterministic_bytes(220, seed=99))

    inner_std = _mk_tls_rec(22, 0x0301, b"\x01" * 40) + r_pre + b"".join(direct_recs)
    outer_good = outer_hs + outer_v02 + b"".join(direct_recs)
    res_good = assert_vision_direct_splice(inner_std, outer_good, "selftest-good", allow_empty_direct=False)
    assert res_good["first_direct_idx"] == 1 and not res_good["switched_via_empty_0x02"]

    # 1b) 0x01 degradation must FAIL
    outer_degraded = outer_hs + outer_v02 + _mk_tls_rec(23, 0x0303, deterministic_bytes(12000, seed=88))
    try:
        assert_vision_direct_splice(inner_std, outer_degraded, "selftest-degraded", allow_empty_direct=True)
        raise AssertionError("degraded 0x01 stream unexpectedly passed")
    except AssertionError as e:
        assert "degraded to 0x01" in str(e)

    # 1c) Dirty boundary (+1 byte before first direct record) must FAIL
    outer_dirty = outer_hs + outer_v02 + b"\xff" + b"".join(direct_recs)
    try:
        assert_vision_direct_splice(inner_std, outer_dirty, "selftest-dirty", allow_empty_direct=True)
        raise AssertionError("dirty boundary unexpectedly passed")
    except AssertionError as e:
        assert "Assertion 3" in str(e)

    # 1d) Empty 0x02 (first_direct_idx == 0 AFTER outer TLS 17 03 03 Vision frame)
    inner_empty02 = _mk_tls_rec(22, 0x0301, b"\x01" * 40) + b"".join(direct_recs)
    outer_empty02 = outer_hs + outer_v02 + b"".join(direct_recs)
    res_empty = assert_vision_direct_splice(inner_empty02, outer_empty02, "selftest-empty02", allow_empty_direct=True)
    assert res_empty["first_direct_idx"] == 0 and res_empty["switched_via_empty_0x02"]
    assert res_empty["outer_appdata_before_splice"] == 1
    try:
        assert_vision_direct_splice(inner_empty02, outer_empty02, "selftest-empty02-strict", allow_empty_direct=False)
        raise AssertionError("first_direct_idx==0 unexpectedly passed with allow_empty_direct=False")
    except AssertionError as e:
        assert "Assertion 1" in str(e)

    # 1e) first_direct_idx == 0 WITHOUT any preceding outer 17 03 03 frame must FAIL even with allow_empty_direct=True
    outer_no_v02 = outer_hs + b"".join(direct_recs)
    try:
        assert_vision_direct_splice(inner_empty02, outer_no_v02, "selftest-no-outer-0x02", allow_empty_direct=True)
        raise AssertionError("raw passthrough without outer 17 03 03 unexpectedly passed")
    except AssertionError as e:
        assert "without any preceding outer TLS 17 03 03" in str(e)

    # 1f) >8192B pre-splice fragmentation assertion (positive & negative)
    inner_frag = _mk_tls_rec(22, 0x0303, b"\x02" * 40) + r_big_pre + b"".join(direct_recs)
    outer_frag = outer_hs + _mk_tls_rec(23, 0x0303, deterministic_bytes(8300, seed=71)) + _mk_tls_rec(23, 0x0303, deterministic_bytes(3500, seed=72)) + b"".join(direct_recs)
    res_frag = assert_vision_direct_splice(
        inner_frag, outer_frag, "selftest-frag-gt8192", allow_empty_direct=False, min_pre_splice_appdata_bytes=8193
    )
    assert res_frag["pre_splice_appdata_bytes"] > 8192
    try:
        assert_vision_direct_splice(
            inner_std, outer_good, "selftest-frag-too-small", allow_empty_direct=False, min_pre_splice_appdata_bytes=8193
        )
        raise AssertionError("small pre-splice unexpectedly passed min_pre_splice_appdata_bytes=8193")
    except AssertionError as e:
        assert "need >= 8193B" in str(e)

    # 1g) V4: legitimate cross-0x02+raw split of large pre-splice inner record (exact suffix passes; 1-bit dirty suffix FAILS)
    split_cut = 4068
    split_tail = r_big_pre[split_cut:]
    outer_split_ok = outer_hs + _mk_tls_rec(23, 0x0303, deterministic_bytes(split_cut + 96, seed=73)) + split_tail + b"".join(direct_recs)
    res_split = assert_vision_direct_splice(
        inner_frag, outer_split_ok, "selftest-v4-split-ok", allow_empty_direct=False, min_pre_splice_appdata_bytes=1
    )
    assert res_split["split_tail_bytes"] == len(split_tail) and res_split["pre_splice_appdata_bytes"] == split_cut
    # Also verify pre_splice_appdata_bytes excludes split_tail (requiring >4068B fails):
    try:
        assert_vision_direct_splice(
            inner_frag, outer_split_ok, "selftest-v4-split-pre-count", allow_empty_direct=False, min_pre_splice_appdata_bytes=8193
        )
        raise AssertionError("split pre-splice unexpectedly counted raw tail toward wrapped bytes")
    except AssertionError as e:
        assert "need >= 8193B" in str(e)
    # 1-byte corrupted tail MUST FAIL Assertion 3:
    bad_tail = bytes([split_tail[0] ^ 0x01]) + split_tail[1:]
    outer_split_bad = outer_hs + _mk_tls_rec(23, 0x0303, deterministic_bytes(split_cut + 96, seed=73)) + bad_tail + b"".join(direct_recs)
    try:
        assert_vision_direct_splice(
            inner_frag, outer_split_bad, "selftest-v4-split-bad-1byte", allow_empty_direct=False
        )
        raise AssertionError("1-byte corrupted cross-splice tail unexpectedly passed Assertion 3")
    except AssertionError as e:
        assert "Assertion 3" in str(e)

    # 1h) V5: trailing single close_notify (len<=32) allowed only at very end after >=min_direct_large_records;
    #     middle missing <=32B record and trailing >32B record MUST FAIL Assertion 2.
    cn_rec = _mk_tls_rec(23, 0x0303, deterministic_bytes(19, seed=74))  # 24B total (TLS 1.3 close_notify)
    assert len(cn_rec) == 24
    inner_with_cn = inner_std + cn_rec
    res_cn = assert_vision_direct_splice(inner_with_cn, outer_good, "selftest-v5-trailing-cn", allow_empty_direct=False)
    assert res_cn["skipped_trailing_close_notify"] is True and res_cn["matched_direct_records"] == len(direct_recs)
    # Missing middle 24B record MUST FAIL:
    inner_mid_cn = _mk_tls_rec(22, 0x0301, b"\x01" * 40) + r_pre + b"".join(direct_recs[:2]) + cn_rec + b"".join(direct_recs[2:])
    try:
        assert_vision_direct_splice(inner_mid_cn, outer_good, "selftest-v5-mid-cn", allow_empty_direct=False)
        raise AssertionError("missing middle 24B record unexpectedly passed Assertion 2")
    except AssertionError as e:
        assert "Assertion 2" in str(e)
    # Missing trailing >32B record MUST FAIL:
    big_tail_rec = _mk_tls_rec(23, 0x0303, deterministic_bytes(40, seed=75))  # 45B > 32B
    try:
        assert_vision_direct_splice(inner_std + big_tail_rec, outer_good, "selftest-v5-trailing-gt32", allow_empty_direct=False)
        raise AssertionError("missing trailing 45B record unexpectedly passed Assertion 2")
    except AssertionError as e:
        assert "Assertion 2" in str(e)

    # 1i) V1/V2/V3 Xray v26.12.22 schema + SocksConnectError checks
    x_srv = build_xray_server_cfg(10443, "tls", {"cert": "/c", "key": "/k"})
    assert x_srv["outbounds"][0]["settings"]["firewall"][0]["ip"] == ["127.0.0.1/32"]
    x_cli = build_xray_client_cfg(1080, 10443, "tls", {"pin_sha256": "00" * 32})
    assert "vnext" not in x_cli["outbounds"][0]["settings"] and x_cli["outbounds"][0]["settings"]["address"] == "127.0.0.1"
    assert issubclass(SocksConnectError, OSError)

    checks.append("vision_direct_splice_oracle: PASS (12 subchecks incl. empty-0x02, >8192B, V4 split pos/neg, V5 close_notify pos/neg, V1-V3 schema)")

    # 2) assert_no_outer_close_notify (T2 Scene B)
    ok_nc = assert_no_outer_close_notify(outer_good, "selftest-t2b-clean", expected_end_offset=res_good["last_direct_outer_end"])
    assert ok_nc["alert_0x15_count"] == 0 and ok_nc["trailing_bytes_after_splice"] == 0
    # Plain 0x15 alert must FAIL
    try:
        assert_no_outer_close_notify(outer_good + _mk_tls_rec(21, 0x0303, b"\x01\x00"), "selftest-t2b-alert15")
        raise AssertionError("outer 0x15 alert unexpectedly passed")
    except AssertionError as e:
        assert "0x15" in str(e)
    # Trailing encrypted TLS 1.3 close_notify after splice end must FAIL
    try:
        assert_no_outer_close_notify(
            outer_good + _mk_tls_rec(23, 0x0303, b"\xaa" * 19),
            "selftest-t2b-enc-cn",
            expected_end_offset=res_good["last_direct_outer_end"],
        )
        raise AssertionError("trailing encrypted close_notify unexpectedly passed")
    except AssertionError as e:
        assert "trailing bytes" in str(e)
    checks.append("no_outer_close_notify_oracle: PASS (clean + 0x15 alert + trailing close_notify)")

    # 3) find_vless_parse_error_lines (P2-2 exact line matching)
    benign_log = (
        "2026-12-30T16:00:00Z INFO inbound started tag=\"vless-in\" listen=127.0.0.1:10443\n"
        "2026-12-30T16:00:01Z DEBUG reality splice ended: connection reset error\n"
        "2026-12-30T16:00:02Z DEBUG tag=vless-in fallback proxied to dest\n"
    )
    assert find_vless_parse_error_lines(benign_log) == [], f"false positive on benign log: {find_vless_parse_error_lines(benign_log)}"
    bad_log = (
        benign_log
        + "2026-12-30T16:00:03Z DEBUG vless inbound conn ended: vless bad version 22\n"
        + "2026-12-30T16:00:04Z DEBUG vision unpad failed: unexpected command 9\n"
        + "2026-12-30T16:00:05Z ERROR vless header decode failed\n"
    )
    hits = find_vless_parse_error_lines(bad_log)
    assert len(hits) == 3, f"expected 3 VLESS error hits, got {hits}"
    checks.append("t6_log_line_matcher: PASS (0 false positives on vless-in + 3/3 real errors caught)")

    # 4) TlsRecordBoundaryCoalescer (P2-3: 0x17 inside ClientHello must NOT trigger; split 17 03 03 MUST coalesce)
    co = TlsRecordBoundaryCoalescer()
    ch_with_0x17 = _mk_tls_rec(22, 0x0301, b"\x01" + (b"\x17" * 80))
    # Feed ClientHello in awkward fragments containing 0x17 bytes
    out1 = co.feed(ch_with_0x17[:10])
    assert out1 == [] and not co.has_pending(), "incomplete ClientHello should buffer in in_buf without pending appdata"
    out2 = co.feed(ch_with_0x17[10:])
    assert out2 == [ch_with_0x17] and not co.has_pending() and co.coalesced_bursts == 0, (
        "ClientHello containing 0x17 must flush immediately without triggering appdata coalescing"
    )
    app1 = _mk_tls_rec(23, 0x0303, b"\x11" * 60)
    app2 = _mk_tls_rec(23, 0x0303, b"\x22" * 80)
    combined = app1 + app2
    # Feed across mid-record boundaries
    emitted: list[bytes] = []
    emitted.extend(co.feed(combined[:20]))
    emitted.extend(co.feed(combined[20:70]))
    emitted.extend(co.feed(combined[70:]))
    assert emitted == [app1 + app2] and co.coalesced_bursts == 1, f"expected single coalesced burst, got {emitted}"
    checks.append("t4_record_boundary_coalescer: PASS (0x17 in CH ignored; split appdata coalesced cleanly)")

    # 5) Padded ClientHello builder + REALITY handshake parser + live loopback large-cert TLS 1.3 flight check
    #    + deterministic T1 c2s Client Finished (~50B) -> empty-0x02 / payload-0x02 path verification (P2-1).
    padded_ch = build_padded_client_hello(target_record_len=16200, sni="localhost")
    assert len(padded_ch) == 16200, f"expected 16200B padded CH, got {len(padded_ch)}"
    ch_parsed = parse_client_hello(padded_ch)
    assert ch_parsed["sni"] == "localhost" and 0x0304 in ch_parsed["supported_versions"] and ch_parsed["session_id_len"] == 32
    with tempfile.TemporaryDirectory(prefix="vr-selftest-") as td:
        certs = ensure_certs(td)
        large_srv = InnerEchoServer("tls13", certs["large_cert"], certs["large_key"], num_tickets=0)
        split_tap = TcpWireTap(large_srv.port, split_s2c_before_first_appdata=True)
        try:
            ctx = make_inner_client_ctx(certs["ca"], "tls13")
            s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", split_tap.port), timeout=5.0), server_hostname="localhost")
            time.sleep(0.05)
            hs_s2c_len = len(split_tap.latest_capture().s2c)
            # Send 16384B first chunk + 4x 4096B chunks (matching T1 frag_s2c_gt8192B c2s traffic)
            first_chunk = deterministic_bytes(16384, seed=501)
            extra_chunks = [deterministic_bytes(4096, seed=502 + i) for i in range(4)]
            s.sendall(first_chunk)
            assert _recv_exact(s, len(first_chunk)) == first_chunk
            for ch_buf in extra_chunks:
                s.sendall(ch_buf)
                assert _recv_exact(s, len(ch_buf)) == ch_buf
            time.sleep(0.05)
            cap = split_tap.latest_capture()
            c2s_wire = bytes(cap.c2s)
            s2c_wire = bytes(cap.s2c)
            s.close()

            s2c_hs_parsed, _ = parse_tls_records(s2c_wire[:hs_s2c_len])
            s2c_hs_recs = [raw_r for ct, ver, raw_r, _, _ in s2c_hs_parsed if ct == 23 and ver == 0x0303]
            s2c_echo_parsed, _ = parse_tls_records(s2c_wire[hs_s2c_len:])
            s2c_echo_recs = [raw_r for ct, ver, raw_r, _, _ in s2c_echo_parsed if ct == 23 and ver == 0x0303]
            s2c_hs_app_bytes = sum(len(r) for r in s2c_hs_recs)
            assert len(s2c_hs_recs) >= 1 and 8192 < s2c_hs_app_bytes < 16384, (
                f"expected large-cert TLS 1.3 s2c handshake flight in (8192,16384), got {s2c_hs_app_bytes} ({len(s2c_hs_recs)} recs)"
            )
            # Client's first 17 03 03 record is the small Client Finished (~50-80B), NEVER >8192B.
            c2s_recs, _ = parse_tls_records(c2s_wire)
            c2s_appdata = [raw_r for ct, ver, raw_r, _, _ in c2s_recs if ct == 23 and ver == 0x0303]
            assert len(c2s_appdata) >= 6, f"expected >=6 c2s 17 03 03 records, got {len(c2s_appdata)}"
            c2s_finished_len = len(c2s_appdata[0])
            assert 32 <= c2s_finished_len < 256, (
                f"expected real TLS 1.3 c2s Client Finished 17 03 03 in [32,256), got {c2s_finished_len}"
            )
            assert len(c2s_appdata[1]) > 16384, f"expected second c2s 17 03 03 to carry 16384B appdata, got {len(c2s_appdata[1])}"

            # Model both deterministic Vision c2s splice outcomes on this real TLS 1.3 capture:
            # (a) Empty 0x02 direct splice (s2c emitted 0x02 first -> client emits empty 0x02 -> Finished + 16384B go raw)
            outer_c2s_empty02 = outer_hs + outer_v02 + b"".join(c2s_appdata)
            res_c2s_empty = assert_vision_direct_splice(
                c2s_wire, outer_c2s_empty02, "selftest-real-c2s-empty02",
                allow_empty_direct=True, min_pre_splice_appdata_bytes=0,
            )
            assert res_c2s_empty["first_direct_idx"] == 0 and res_c2s_empty["switched_via_empty_0x02"]

            # (b) Payload 0x02 carrying ~50B Client Finished -> subsequent 16384B appdata goes raw
            outer_c2s_fin02 = outer_hs + _mk_tls_rec(23, 0x0303, deterministic_bytes(c2s_finished_len + 96, seed=91)) + b"".join(c2s_appdata[1:])
            res_c2s_fin = assert_vision_direct_splice(
                c2s_wire, outer_c2s_fin02, "selftest-real-c2s-fin02",
                allow_empty_direct=True, min_pre_splice_appdata_bytes=0,
            )
            assert res_c2s_fin["first_direct_idx"] == 1 and res_c2s_fin["pre_splice_appdata_bytes"] == c2s_finished_len
            # Confirm the old racy min_pre_splice_appdata_bytes=8193 fails on the real Client Finished path:
            try:
                assert_vision_direct_splice(
                    c2s_wire, outer_c2s_fin02, "selftest-real-c2s-racy-gt8192",
                    allow_empty_direct=False, min_pre_splice_appdata_bytes=8193,
                )
                raise AssertionError("racy c2s >8192B assertion unexpectedly passed on real TLS 1.3 Client Finished")
            except AssertionError as e:
                assert "need >= 8193B" in str(e)

            # (c) s2c large-cert handshake flight (>8192B) wrapped in 0x00+0x02 passes strict min_pre_splice_appdata_bytes=8193:
            outer_s2c_frag = (
                outer_hs
                + _mk_tls_rec(23, 0x0303, deterministic_bytes(8300, seed=92))
                + _mk_tls_rec(23, 0x0303, deterministic_bytes(s2c_hs_app_bytes - 8192 + 128, seed=93))
                + b"".join(s2c_echo_recs)
            )
            res_s2c_frag = assert_vision_direct_splice(
                s2c_wire, outer_s2c_frag, "selftest-real-s2c-frag",
                allow_empty_direct=False, min_pre_splice_appdata_bytes=8193,
            )
            assert res_s2c_frag["first_direct_idx"] == len(s2c_hs_recs) and res_s2c_frag["pre_splice_appdata_bytes"] == s2c_hs_app_bytes
        finally:
            split_tap.close()
            large_srv.close()
    checks.append(
        f"padded_ch_and_real_tls13_t1_paths: PASS (ch=16200B, s2c_hs_frag={s2c_hs_app_bytes}B > 8192B, "
        f"c2s_finished={c2s_finished_len}B -> empty-0x02/fin-0x02 deterministic)"
    )

    # 6) V6/V7 live loopback verification of single-threaded select `run_inner_tls13_echo`
    #    (both 512 KiB full-duplex + client SHUT_WR + server SHUT_WR with wait_server_eof).
    with tempfile.TemporaryDirectory(prefix="vr-selftest-v6v7-") as td:
        certs = ensure_certs(td)
        # Minimal loopback SOCKS5 forwarder for testing run_inner_tls13_echo directly
        socks_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socks_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        socks_srv.bind(("127.0.0.1", 0))
        socks_srv.listen(8)
        socks_srv.settimeout(0.2)
        socks_port = socks_srv.getsockname()[1]
        socks_stop = threading.Event()

        def _socks_handle(c: socket.socket) -> None:
            u = None
            try:
                c.settimeout(10)
                _ = _recv_exact(c, 3)
                c.sendall(b"\x05\x00")
                req = _recv_exact(c, 10)
                port = struct.unpack(">H", req[8:10])[0]
                u = socket.create_connection(("127.0.0.1", port), timeout=5)
                c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", port))

                def _pipe(a: socket.socket, b: socket.socket) -> None:
                    try:
                        while True:
                            d = a.recv(65536)
                            if not d:
                                try:
                                    b.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass
                                break
                            b.sendall(d)
                    except OSError:
                        pass

                ta = threading.Thread(target=_pipe, args=(c, u), daemon=True)
                tb = threading.Thread(target=_pipe, args=(u, c), daemon=True)
                ta.start()
                tb.start()
                ta.join()
                tb.join()
            except OSError:
                pass
            finally:
                c.close()
                if u is not None:
                    u.close()

        def _socks_loop() -> None:
            while not socks_stop.is_set():
                try:
                    c, _ = socks_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_socks_handle, args=(c,), daemon=True).start()

        st = threading.Thread(target=_socks_loop, daemon=True)
        st.start()
        echo_std = InnerEchoServer("tls13", certs["cert"], certs["key"], num_tickets=0)
        echo_srv_hc = InnerEchoServer("tls13", certs["cert"], certs["key"], num_tickets=0, shutdown_wr_after_bytes=65536)
        try:
            r_duplex = run_inner_tls13_echo(socks_port, echo_std.port, certs["ca"], 64, 512 * 1024, chunk_sizes=[8192, 16384])
            assert r_duplex["bytes"] == 512 * 1024
            r_cli_hc = run_inner_tls13_echo(socks_port, echo_std.port, certs["ca"], 256, 65536, chunk_sizes=[4096, 8192], half_close_after_send=True)
            assert r_cli_hc["bytes"] == 65536
            r_srv_hc = run_inner_tls13_echo(socks_port, echo_srv_hc.port, certs["ca"], 256, 65536, chunk_sizes=[4096, 8192], half_close_after_send=False, wait_server_eof=True)
            assert r_srv_hc["bytes"] == 65536 and r_srv_hc["server_eof"] is True
        finally:
            socks_stop.set()
            socks_srv.close()
            echo_std.close()
            echo_srv_hc.close()
    checks.append("single_thread_select_echo_and_half_close: PASS (512KiB duplex + cli SHUT_WR + srv SHUT_WR EOF)")

    # 7) TcpWireTap.wait_idle() + multi-attempt delayed capture pairing (T6 expired_max_time_diff race guard)
    echo_raw_stop = threading.Event()
    echo_raw_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    echo_raw_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    echo_raw_srv.bind(("127.0.0.1", 0))
    echo_raw_srv.listen(16)
    echo_raw_srv.settimeout(0.2)
    echo_raw_port = echo_raw_srv.getsockname()[1]

    def _raw_echo_loop() -> None:
        while not echo_raw_stop.is_set():
            try:
                c, _ = echo_raw_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                data = c.recv(4096)
                if data:
                    c.sendall(b"ACK:" + data)
            except OSError:
                pass
            finally:
                c.close()

    threading.Thread(target=_raw_echo_loop, daemon=True).start()
    tap_dst = TcpWireTap(echo_raw_port)
    tap_out = TcpWireTap(tap_dst.port, initial_c2s_delay_sec=0.15)
    try:
        for i in range(3):
            payload = f"attempt-{i}".encode("ascii")
            c = socket.create_connection(("127.0.0.1", tap_out.port), timeout=5.0)
            c.settimeout(5.0)
            c.sendall(payload)
            got = c.recv(4096)
            c.close()
            assert got == b"ACK:" + payload, f"unexpected delayed echo: {got!r}"
        assert tap_out.wait_idle(timeout=3.0, min_conns=3, quiet_sec=0.05), "tap_out.wait_idle timed out"
        assert tap_dst.wait_idle(timeout=3.0, min_conns=3, quiet_sec=0.05), "tap_dst.wait_idle timed out"
        oc = tap_out.all_captures()
        dc = tap_dst.all_captures()
        ev_delayed = match_fallback_captures("selftest-delayed-3", oc, dc)
        assert ev_delayed["attempts"] == 3 and ev_delayed["sha_match"] is True

        # 8) Pending-accept race guard: connection sits in kernel listen backlog while accept thread
        # is paused (_active_conns == 0). wait_idle() must NOT return early; it must atomically
        # drain the backlog, wait for full bidirectional completion, and enforce min_conns.
        tap_out.reset_captures()
        tap_dst.reset_captures()
        tap_out._accept_pause.set()
        q_reply: list[bytes] = []
        q_sock = socket.create_connection(("127.0.0.1", tap_out.port), timeout=5.0)
        q_sock.settimeout(5.0)
        q_sock.sendall(b"queued-out-race")
        assert tap_out._active_conns == 0 and len(tap_out.all_captures()) == 0, "expected unaccepted conn in backlog"
        assert not tap_out.is_idle(), "is_idle() falsely returned True with pending listen-queue conn"

        def _finish_client(sock: socket.socket, out_list: list[bytes]) -> None:
            try:
                out_list.append(sock.recv(4096))
            finally:
                sock.close()

        rt = threading.Thread(target=_finish_client, args=(q_sock, q_reply), daemon=True)
        rt.start()
        assert tap_out.wait_idle(timeout=3.0), "tap_out.wait_idle failed to drain pending listen-queue conn"
        assert tap_dst.wait_idle(timeout=3.0, min_conns=1, quiet_sec=0.05), "tap_dst.wait_idle timed out"
        rt.join(timeout=3.0)
        assert q_reply == [b"ACK:queued-out-race"], f"queued-out echo mismatch: {q_reply!r}"
        oc_q = tap_out.all_captures()
        dc_q = tap_dst.all_captures()
        assert len(oc_q) == 1 and len(dc_q) == 1, f"expected 1 queued pair, got {len(oc_q)}/{len(dc_q)}"
        assert bytes(oc_q[0].c2s) == bytes(dc_q[0].c2s) == b"queued-out-race"
        assert bytes(oc_q[0].s2c) == bytes(dc_q[0].s2c) == b"ACK:queued-out-race"

        # 8b) Same pending-accept race on tap_dst directly
        tap_out._accept_pause.clear()
        tap_dst.reset_captures()
        tap_dst._accept_pause.set()
        qd_reply: list[bytes] = []
        qd_sock = socket.create_connection(("127.0.0.1", tap_dst.port), timeout=5.0)
        qd_sock.settimeout(5.0)
        qd_sock.sendall(b"queued-dst-race")
        assert tap_dst._active_conns == 0 and len(tap_dst.all_captures()) == 0
        assert not tap_dst.is_idle(), "tap_dst.is_idle() falsely returned True with pending accept"
        rtd = threading.Thread(target=_finish_client, args=(qd_sock, qd_reply), daemon=True)
        rtd.start()
        assert tap_dst.wait_idle(timeout=3.0), "tap_dst.wait_idle failed to drain pending listen-queue conn"
        rtd.join(timeout=3.0)
        assert qd_reply == [b"ACK:queued-dst-race"], f"queued-dst echo mismatch: {qd_reply!r}"
        dc_qd = tap_dst.all_captures()
        assert len(dc_qd) == 1 and bytes(dc_qd[0].c2s) == b"queued-dst-race" and bytes(dc_qd[0].s2c) == b"ACK:queued-dst-race"

        # 8c) Cross-hop delayed arrival (min_conns + quiet_sec) and negative timeout check
        tap_dst._accept_pause.clear()
        tap_dst.reset_captures()
        late_reply: list[bytes] = []

        def _late_dial() -> None:
            time.sleep(0.12)
            ls = socket.create_connection(("127.0.0.1", tap_dst.port), timeout=5.0)
            ls.settimeout(5.0)
            ls.sendall(b"late-hop")
            late_reply.append(ls.recv(4096))
            ls.close()

        lt = threading.Thread(target=_late_dial, daemon=True)
        lt.start()
        assert tap_dst.wait_idle(timeout=3.0, min_conns=1, quiet_sec=0.05), "min_conns wait failed for delayed hop"
        lt.join(timeout=3.0)
        assert late_reply == [b"ACK:late-hop"]
        assert len(tap_dst.all_captures()) == 1
        assert not tap_dst.wait_idle(timeout=0.12, min_conns=2), "wait_idle falsely succeeded with unmet min_conns"

        # 8d) EINTR during accept drain must retry rather than falsely declaring idle (even with min_conns=0, quiet_sec=0)
        class _EintrAcceptProxy:
            def __init__(self, inner: socket.socket, failures: int) -> None:
                self._inner = inner
                self._remaining = failures
                self.eintr_count = 0

            def accept(self) -> tuple[socket.socket, Any]:
                if self._remaining > 0:
                    self._remaining -= 1
                    self.eintr_count += 1
                    raise InterruptedError(errno.EINTR, "simulated EINTR on accept")
                return self._inner.accept()

            def fileno(self) -> int:
                return self._inner.fileno()

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

        tap_dst.reset_captures()
        tap_dst._accept_pause.set()
        eintr_reply: list[bytes] = []
        eintr_sock = socket.create_connection(("127.0.0.1", tap_dst.port), timeout=5.0)
        eintr_sock.settimeout(5.0)
        eintr_sock.sendall(b"eintr-retry-race")
        assert tap_dst._active_conns == 0 and len(tap_dst.all_captures()) == 0
        real_srv = tap_dst.srv
        eintr_proxy = _EintrAcceptProxy(real_srv, failures=2)
        tap_dst.srv = eintr_proxy  # type: ignore[assignment]
        rte = threading.Thread(target=_finish_client, args=(eintr_sock, eintr_reply), daemon=True)
        try:
            rte.start()
            assert tap_dst.wait_idle(timeout=3.0, min_conns=0, quiet_sec=0.0), "wait_idle failed under EINTR"
            rte.join(timeout=3.0)
        finally:
            tap_dst.srv = real_srv
            tap_dst._accept_pause.clear()
        assert eintr_proxy.eintr_count == 2, f"expected 2 EINTR retries, saw {eintr_proxy.eintr_count}"
        assert eintr_reply == [b"ACK:eintr-retry-race"], f"EINTR echo mismatch: {eintr_reply!r}"
        dc_eintr = tap_dst.all_captures()
        assert len(dc_eintr) == 1 and bytes(dc_eintr[0].c2s) == b"eintr-retry-race" and bytes(dc_eintr[0].s2c) == b"ACK:eintr-retry-race"

        # 8e) Shared deadline budget in wait_fallback_taps_idle: dest wait must NOT exceed idle_timeout
        tap_dst.reset_captures()
        tap_solo_out = TcpWireTap(echo_raw_port)
        try:
            solo_c = socket.create_connection(("127.0.0.1", tap_solo_out.port), timeout=5.0)
            solo_c.settimeout(5.0)
            solo_c.sendall(b"solo-out-only")
            assert solo_c.recv(4096) == b"ACK:solo-out-only"
            solo_c.close()
            t_budget_start = time.monotonic()
            budget_err: Optional[AssertionError] = None
            try:
                wait_fallback_taps_idle("selftest-shared-deadline", tap_solo_out, tap_dst, idle_timeout=0.35, quiet_sec=0.05)
            except AssertionError as e:
                budget_err = e
            elapsed_budget = time.monotonic() - t_budget_start
            assert budget_err is not None and "dest_tap did not settle" in str(budget_err), (
                f"expected dest_tap timeout AssertionError, got: {budget_err!r}"
            )
            assert elapsed_budget < 1.5, f"wait_fallback_taps_idle exceeded shared deadline budget: {elapsed_budget:.3f}s"
        finally:
            tap_solo_out.close()

        # 9) Content-based multiset fallback pairing (order-independent, unique 1-to-1, non-empty duplex)
        def _mk_cap(c2s: bytes, s2c: bytes) -> TapConnRecord:
            return TapConnRecord(c2s=bytearray(c2s), s2c=bytearray(s2c))

        cap_a = _mk_cap(b"req-A", b"resp-A")
        cap_b = _mk_cap(b"req-B-longer", b"resp-B")
        cap_c = _mk_cap(b"req-C", b"resp-C-longer")
        cap_b_bad = _mk_cap(b"req-B-longer", b"resp-X")

        # 9a) Shuffled distinct captures & shuffled duplicate multiset must PASS
        ev_ooo = match_fallback_captures("selftest-ooo-distinct", [cap_a, cap_b, cap_c], [cap_c, cap_a, cap_b])
        assert ev_ooo["attempts"] == 3 and ev_ooo["sha_match"] is True and ev_ooo["out_of_order_pairs"] == 3
        ev_dup = match_fallback_captures("selftest-ooo-multiset", [cap_a, cap_b, cap_a], [cap_b, cap_a, cap_a])
        assert ev_dup["attempts"] == 3 and ev_dup["sha_match"] is True

        # 9b) Negative cases: uniqueness violation, count mismatch, empty direction, 1-byte tamper
        for neg_label, neg_out, neg_dst in [
            ("dup-outer-vs-distinct-dst", [cap_a, cap_a], [cap_a, cap_b]),
            ("distinct-outer-vs-dup-dst", [cap_a, cap_b], [cap_a, cap_a]),
            ("count-mismatch", [cap_a, cap_b], [cap_a]),
            ("empty-both", [], []),
            ("empty-s2c-both", [_mk_cap(b"req", b"")], [_mk_cap(b"req", b"")]),
            ("empty-c2s-both", [_mk_cap(b"", b"resp")], [_mk_cap(b"", b"resp")]),
            ("shuffled-1byte-tamper", [cap_a, cap_b, cap_c], [cap_c, cap_a, cap_b_bad]),
        ]:
            try:
                match_fallback_captures(f"selftest-neg-{neg_label}", neg_out, neg_dst)
                raise AssertionError(f"negative case {neg_label} unexpectedly passed match_fallback_captures")
            except AssertionError as e:
                if "unexpectedly passed" in str(e):
                    raise

        # 9c) Live two-WireTap out-of-order accept test: conn0 accepted first by tap_out, conn1 accepted first by tap_dst
        tap_dst.reset_captures()
        ooo_stop = threading.Event()
        slow_arrived = threading.Event()
        fast_accepted_by_dst = threading.Event()
        ooo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ooo_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ooo_srv.bind(("127.0.0.1", 0))
        ooo_srv.listen(16)
        ooo_srv.settimeout(0.2)
        ooo_port = ooo_srv.getsockname()[1]

        def _ooo_handle(c: socket.socket) -> None:
            u: Optional[socket.socket] = None
            try:
                c.settimeout(5.0)
                data = c.recv(4096)
                if not data:
                    return
                is_slow = data.startswith(b"ooo-slow-")
                if is_slow:
                    slow_arrived.set()
                    fast_accepted_by_dst.wait(timeout=3.0)
                u = socket.create_connection(("127.0.0.1", tap_dst.port), timeout=5.0)
                u.settimeout(5.0)
                u.sendall(data)
                resp = u.recv(4096)
                if not is_slow:
                    deadline_dst = time.monotonic() + 3.0
                    while len(tap_dst.all_captures()) < 1 and time.monotonic() < deadline_dst:
                        time.sleep(0.005)
                    fast_accepted_by_dst.set()
                c.sendall(resp)
            except OSError:
                pass
            finally:
                c.close()
                if u is not None:
                    u.close()

        def _ooo_loop() -> None:
            while not ooo_stop.is_set():
                try:
                    c, _ = ooo_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_ooo_handle, args=(c,), daemon=True).start()

        threading.Thread(target=_ooo_loop, daemon=True).start()
        tap_out_ooo = TcpWireTap(ooo_port)
        try:
            ooo_replies: dict[str, bytes] = {}

            def _ooo_client(tag: str, payload: bytes) -> None:
                cs = socket.create_connection(("127.0.0.1", tap_out_ooo.port), timeout=5.0)
                cs.settimeout(5.0)
                cs.sendall(payload)
                ooo_replies[tag] = cs.recv(4096)
                cs.close()

            t_slow = threading.Thread(target=_ooo_client, args=("slow", b"ooo-slow-0"), daemon=True)
            t_slow.start()
            assert slow_arrived.wait(timeout=3.0), "slow conn did not reach out-of-order relay"
            t_fast = threading.Thread(target=_ooo_client, args=("fast", b"ooo-fast-1"), daemon=True)
            t_fast.start()
            t_slow.join(timeout=5.0)
            t_fast.join(timeout=5.0)
            assert ooo_replies == {"slow": b"ACK:ooo-slow-0", "fast": b"ACK:ooo-fast-1"}, f"ooo replies: {ooo_replies!r}"
            assert tap_out_ooo.wait_idle(timeout=3.0, min_conns=2, quiet_sec=0.05)
            assert tap_dst.wait_idle(timeout=3.0, min_conns=2, quiet_sec=0.05)
            oc_ooo = tap_out_ooo.all_captures()
            dc_ooo = tap_dst.all_captures()
            assert [bytes(x.c2s) for x in oc_ooo] == [b"ooo-slow-0", b"ooo-fast-1"], f"unexpected outer order: {[bytes(x.c2s) for x in oc_ooo]!r}"
            assert [bytes(x.c2s) for x in dc_ooo] == [b"ooo-fast-1", b"ooo-slow-0"], f"unexpected dest order: {[bytes(x.c2s) for x in dc_ooo]!r}"
            ev_live_ooo = match_fallback_captures("selftest-live-ooo", oc_ooo, dc_ooo)
            assert ev_live_ooo["attempts"] == 2 and ev_live_ooo["sha_match"] is True and ev_live_ooo["out_of_order_pairs"] == 2
        finally:
            tap_out_ooo.close()
            ooo_stop.set()
            ooo_srv.close()
    finally:
        tap_out.close()
        tap_dst.close()
        echo_raw_stop.set()
        echo_raw_srv.close()
    checks.append("t6_delayed_multi_attempt_wait_idle: PASS (3/3 delayed pairs matched)")
    checks.append("t6_wait_idle_pending_accept_race: PASS (queued-out + queued-dst + delayed min_conns + neg timeout + EINTR retry + shared deadline)")
    checks.append("t6_fallback_content_multiset_out_of_order: PASS (shuffled + multiset + 7 neg + live 2-tap reversed accept)")

    for line in checks:
        print(f"SELFTEST {line}", flush=True)
    print(f"SELFTEST SUMMARY: PASS ({len(checks)}/{len(checks)})", flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Vision 0x02 + REALITY interoperability harness (M1-M4 x T1-T9) with byte-level wire oracles."
    )
    ap.add_argument("--strict", action="store_true", help="Fail on any SKIP (required in CI).")
    ap.add_argument("--dry-run", action="store_true", help="Check prerequisites, config builders, and print planned matrix without running live peers.")
    ap.add_argument("--selftest", action="store_true", help="Run local offline self-tests for wire oracles, log matcher, coalescer, and large-cert TLS flight.")
    ap.add_argument("--groups", default=",".join(ALL_GROUPS), help="Comma-separated groups (M1,M2,M3,M4).")
    ap.add_argument("--cases", default=",".join(ALL_CASES), help="Comma-separated cases (T1..T9).")
    ap.add_argument("--workdir", default=DEFAULT_WORKDIR, help="Working directory for certs, logs, report.")
    ap.add_argument("--report", default="", help="Output JSON report path (default: <workdir>/report.json).")
    ap.add_argument("--pcap", action="store_true", help="Also run loopback tcpdump pcap capture if permitted.")
    args = ap.parse_args()

    if args.selftest:
        return run_selftest()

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

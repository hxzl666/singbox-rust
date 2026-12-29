#!/usr/bin/env python3
"""Shadowsocks 2022 UDP multi-user (SIP022 + SIP023) interop harness.

Tests real interoperability between rust sing-box (RUST_BIN) and upstream
sing-box 1.14.11 (UPSTREAM_BIN). Self-to-self never counts.

Methods covered:
  - 2022-blake3-aes-128-gcm (16-byte PSKs)
  - 2022-blake3-aes-256-gcm (32-byte PSKs)
  (Note: 2022-blake3-chacha20-poly1305 multi-user is NOT tested because SIP023
   and upstream sing-box do not support multi-user on chacha20-poly1305; AES-ECB
   separate/identity headers only exist for AES-GCM methods.)

Combos per method:
  A1  rust client (user1, iPSK:uPSK1) <-> upstream server (iPSK + users[]) -> UDP echo
  A2  rust client (user2, iPSK:uPSK2) <-> upstream server (iPSK + users[]) -> UDP echo
  B1  upstream client (user1, iPSK:uPSK1) <-> rust server (iPSK + users[]) -> UDP echo
  B2  upstream client (user2, iPSK:uPSK2) <-> rust server (iPSK + users[]) -> UDP echo
  C1  negative: rust client (wrong uPSK) -> upstream server (must fail)
  C2  negative: upstream client (wrong uPSK) -> rust server (must fail)
  C3  negative: rust client (wrong iPSK) -> upstream server (must fail)
  C4  negative: upstream client (wrong iPSK) -> rust server (must fail)

Environment variables:
  UPSTREAM_BIN     Path to upstream sing-box 1.14.11 binary
                   (default: /tmp/sing-box-1.14.11-linux-amd64/sing-box)
  RUST_BIN         Path to this repo's sing-box binary
                   (default: <repo>/target/debug/sing-box)
  INTEROP_WORKDIR  Working directory for generated configs & logs
                   (default: /tmp/singbox-ss2022-udp-interop)

Sandbox seccomp note (control-gated SKIP, matching cb00a4d):
  On normal Linux / GitHub Actions CI, unconnected UDP sendto() is permitted and
  all 16 combos run full bidirectional round-trip via SOCKS5 UDP Associate
  (no SKIPs permitted when sendto() is available).
  In restricted seccomp sandboxes where unconnected UDP sendto() returns EPERM:
    - An explicit control test (upstream client -> upstream server) runs first to
      verify whether upstream->upstream itself fails with sendto EPERM.
    - One-way wire decode + multi-user identity/auth + negative rejection are
      verified as explicit PASS/FAIL checks for both directions:
        * A (rust-cli -> upstream-srv): upstream log must identify exact user
          (`[user1]` / `[user2]`, never the other user) and target address before
          hitting direct-outbound sendto EPERM; negatives C1/C3 must show no user
          connection and explicit `invalid request` rejection.
        * B (upstream-cli -> rust-srv): rust log must have zero invalid-packet /
          unknown-identity drops and must reach `ss2022 udp inbound upstream send
          failed: Operation not permitted` (proving identity header + AEAD body
          decoded and authenticated before the forwarding leg hit seccomp EPERM);
          negatives C2/C4 must log `unknown user identity` drop and zero upstream
          send attempts.
    - The forwarding/reply round-trip legs of A1/A2/B1/B2 are control-gated SKIP
      ONLY when control (upstream->upstream) confirms EPERM; otherwise they FAIL.
"""
import base64
import ctypes
import ctypes.util
import json
import os
import socket
import subprocess
import sys
import threading
import time

BASE = os.environ.get("INTEROP_WORKDIR", "/tmp/singbox-ss2022-udp-interop")
os.makedirs(BASE, exist_ok=True)
REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))

DEFAULT_UPSTREAM_CANDIDATES = [
    "/tmp/sing-box-1.14.11-linux-amd64/sing-box",
    os.path.expanduser("~/workspace/.tmp-interop2/sing-box-1.14.11-linux-amd64/sing-box"),
    os.path.expanduser("~/workspace/singbox-interop/sing-box-1.14.11-linux-amd64/sing-box"),
]


def resolve_upstream():
    env = os.environ.get("UPSTREAM_BIN")
    if env:
        return env
    for p in DEFAULT_UPSTREAM_CANDIDATES:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return DEFAULT_UPSTREAM_CANDIDATES[0]


UPSTREAM = resolve_upstream()
RUST = os.environ.get("RUST_BIN", os.path.join(REPO, "target/debug/sing-box"))

ECHO_UDP = 28081
SS_PORT = 28388
SOCKS_PORT = 28080

METHODS = [
    ("2022-blake3-aes-128-gcm", 16),
    ("2022-blake3-aes-256-gcm", 32),
]

TEST_PAYLOADS = [
    b"ss2022-udp-small-pkt",
    bytes((i * 17 + 3) % 256 for i in range(256)),
    bytes((i * 31 + 11) % 256 for i in range(899)),
    bytes((i * 47 + 29) % 256 for i in range(1200)),
    bytes((i * 53 + 7) % 256 for i in range(1350)),
]

RECEIVED_LOCK = threading.Lock()
RECEIVED_PAYLOADS = []


def clear_received():
    with RECEIVED_LOCK:
        RECEIVED_PAYLOADS.clear()


def snapshot_received():
    with RECEIVED_LOCK:
        return list(RECEIVED_PAYLOADS)


def probe_unconnected_sendto():
    """Return (ok, err_str) for unconnected UDP sendto() on 127.0.0.1."""
    s1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s1.bind(("127.0.0.1", 0))
        port = s1.getsockname()[1]
        s2.sendto(b"probe", ("127.0.0.1", port))
        s1.settimeout(1.0)
        data, _ = s1.recvfrom(64)
        return (data == b"probe", "")
    except OSError as e:
        return (False, str(e))
    finally:
        s1.close()
        s2.close()


def echo_udp_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ECHO_UDP))
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)

    class Sockaddr(ctypes.Structure):
        _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_char * 14)]

    while True:
        data, addr = srv.recvfrom(65536)
        with RECEIVED_LOCK:
            RECEIVED_PAYLOADS.append(data)
        try:
            srv.connect(addr)
            srv.send(data)
        except OSError:
            pass
        finally:
            unspec = Sockaddr(socket.AF_UNSPEC, b"\x00" * 14)
            libc.connect(srv.fileno(), ctypes.byref(unspec), ctypes.sizeof(unspec))


def gen_keys(key_len):
    def mk(seed):
        raw = bytes(((seed * 37 + i * 13 + 7) % 256) for i in range(key_len))
        return base64.b64encode(raw).decode("ascii")

    return {
        "ipsk": mk(1),
        "upsk1": mk(2),
        "upsk2": mk(3),
        "bad_upsk": mk(4),
        "bad_ipsk": mk(5),
    }


def wait_tcp_ready(port, proc, log_path, name, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = read_log(log_path)[-600:]
            raise RuntimeError(f"{name} exited early rc={proc.returncode}:\n{tail}")
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            s.close()
            return
        except OSError:
            time.sleep(0.1)
    tail = read_log(log_path)[-600:]
    raise RuntimeError(f"{name} did not bind TCP port {port} within {timeout}s:\n{tail}")


def wait_udp_ready(port, proc, log_path, name, wait_log_sub=None, timeout=15.0):
    hex_port = f":{port:04X}"
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = read_log(log_path)[-600:]
            raise RuntimeError(f"{name} exited early rc={proc.returncode}:\n{tail}")
        if wait_log_sub and wait_log_sub in read_log(log_path):
            return
        try:
            with open("/proc/net/udp") as f:
                if hex_port in f.read():
                    if not wait_log_sub:
                        time.sleep(0.15)
                        return
        except OSError:
            time.sleep(0.8)
            return
        time.sleep(0.1)
    tail = read_log(log_path)[-600:]
    raise RuntimeError(f"{name} did not bind UDP port {port} within {timeout}s:\n{tail}")


def start(binary, cfg, name, wait_tcp_port=None, wait_udp_port=None, wait_log_sub=None):
    path = os.path.join(BASE, f"{name}.json")
    log_path = os.path.join(BASE, f"{name}.log")
    with open(path, "w") as f:
        json.dump(cfg, f, indent=2)
    log = open(log_path, "w")
    proc = subprocess.Popen(
        [binary, "run", "-c", path],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "RUST_LOG": "debug"},
    )
    try:
        if wait_tcp_port is not None:
            wait_tcp_ready(wait_tcp_port, proc, log_path, name)
        elif wait_udp_port is not None:
            wait_udp_ready(wait_udp_port, proc, log_path, name, wait_log_sub=wait_log_sub)
        else:
            time.sleep(0.8)
            if proc.poll() is not None:
                tail = read_log(log_path)[-600:]
                raise RuntimeError(f"{name} exited early rc={proc.returncode}:\n{tail}")
    except Exception:
        stop((proc, log, log_path))
        raise
    return proc, log, log_path


def stop(entry):
    if not entry:
        return
    proc, log, _ = entry
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    if log:
        log.close()


def read_log(log_path):
    if not log_path or not os.path.exists(log_path):
        return ""
    with open(log_path, errors="replace") as f:
        return f.read()


def socks5_udp_associate(socks_port, timeout=10.0):
    ctl = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    ctl.settimeout(timeout)
    ctl.sendall(b"\x05\x01\x00")
    if ctl.recv(2) != b"\x05\x00":
        ctl.close()
        raise RuntimeError("socks5 greeting failed")
    ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    resp = ctl.recv(10)
    if len(resp) != 10 or resp[1] != 0:
        ctl.close()
        raise RuntimeError(f"socks5 UDP associate failed: {resp.hex()}")
    relay_ip = socket.inet_ntoa(resp[4:8])
    if relay_ip == "0.0.0.0":
        relay_ip = "127.0.0.1"
    relay_port = int.from_bytes(resp[8:10], "big")
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(timeout)
    udp.connect((relay_ip, relay_port))
    return ctl, udp


def socks5_udp_wrap(dest_ip, dest_port, payload):
    return (
        b"\x00\x00\x00\x01"
        + socket.inet_aton(dest_ip)
        + dest_port.to_bytes(2, "big")
        + payload
    )


def socks5_udp_unwrap(pkt):
    if len(pkt) < 10 or pkt[3] != 1:
        raise RuntimeError(f"unexpected socks5 udp reply header: {pkt[:16].hex()}")
    return pkt[10:]


def ss2022_server_cfg(method, keys, outbound=None):
    if outbound is None:
        outbound = {"type": "direct", "tag": "direct"}
    return {
        "log": {"level": "debug"},
        "inbounds": [
            {
                "type": "shadowsocks",
                "tag": "ss-in",
                "listen": "127.0.0.1",
                "listen_port": SS_PORT,
                "network": "udp",
                "method": method,
                "password": keys["ipsk"],
                "users": [
                    {"name": "user1", "password": keys["upsk1"]},
                    {"name": "user2", "password": keys["upsk2"]},
                ],
            }
        ],
        "outbounds": [outbound],
        "route": {"final": outbound["tag"]},
    }


def ss2022_client_cfg(method, password, inbound=None):
    if inbound is None:
        inbound = {
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": SOCKS_PORT,
        }
    return {
        "log": {"level": "debug"},
        "inbounds": [inbound],
        "outbounds": [
            {
                "type": "shadowsocks",
                "tag": "ss-out",
                "server": "127.0.0.1",
                "server_port": SS_PORT,
                "network": "udp",
                "method": method,
                "password": password,
            }
        ],
        "route": {"final": "ss-out"},
    }


def send_socks5_udp_burst(payloads, timeout=4.0, gap=0.08):
    ctl, udp = socks5_udp_associate(SOCKS_PORT, timeout=timeout)
    try:
        for p in payloads:
            udp.send(socks5_udp_wrap("127.0.0.1", ECHO_UDP, p))
            time.sleep(gap)
    finally:
        udp.close()
        ctl.close()


def run_roundtrip_packets(payloads, timeout=5.0):
    ctl, udp = socks5_udp_associate(SOCKS_PORT, timeout=timeout)
    try:
        for idx, payload in enumerate(payloads):
            udp.send(socks5_udp_wrap("127.0.0.1", ECHO_UDP, payload))
            raw = udp.recv(65536)
            got = socks5_udp_unwrap(raw)
            if got != payload:
                return False, f"pkt#{idx} mismatch (sent {len(payload)}B, got {len(got)}B)"
        return True, f"{len(payloads)}/{len(payloads)} packets ({sum(len(p) for p in payloads)}B) round-trip OK"
    except Exception as e:
        return False, f"round-trip error: {e}"
    finally:
        udp.close()
        ctl.close()


def run_negative_roundtrip(timeout=2.0):
    clear_received()
    ctl, udp = socks5_udp_associate(SOCKS_PORT, timeout=timeout)
    try:
        for i in range(3):
            udp.send(socks5_udp_wrap("127.0.0.1", ECHO_UDP, f"bad-user-{i}".encode()))
            time.sleep(0.1)
        try:
            raw = udp.recv(65536)
            return False, f"UNEXPECTED reply received: {raw[:32].hex()}"
        except socket.timeout:
            pass
        time.sleep(0.3)
        rec = snapshot_received()
        if rec:
            return False, f"UNEXPECTED: echo server received {len(rec)} packet(s) from rejected user!"
        return True, "0 replies, 0 packets reached echo server"
    finally:
        udp.close()
        ctl.close()


def wait_log_predicate(log_path, predicate, timeout=3.0):
    deadline = time.time() + timeout
    txt = ""
    while time.time() < deadline:
        txt = read_log(log_path)
        if predicate(txt):
            return True, txt
        time.sleep(0.1)
    return predicate(txt), txt


def verify_sandbox_a(srv_log_path, expected_user, expect_fail):
    """Verify A direction (rust-cli -> upstream-srv) one-way decode in sandbox mode."""
    clear_received()
    payloads = [b"bad-user-0", b"bad-user-1", b"bad-user-2"] if expect_fail else TEST_PAYLOADS
    send_socks5_udp_burst(payloads)

    if expect_fail:
        ok_seen, log_txt = wait_log_predicate(
            srv_log_path, lambda t: "invalid request" in t, timeout=2.0
        )
        time.sleep(0.2)
        log_txt = read_log(srv_log_path)
        rec = snapshot_received()
        if rec:
            return False, f"UNEXPECTED: echo received {len(rec)} packet(s) from rejected user!"
        if "[user1] inbound packet connection" in log_txt or "[user2] inbound packet connection" in log_txt:
            return False, "UNEXPECTED: upstream server accepted rejected credentials as valid user!"
        if not ok_seen:
            return False, "upstream server log missing 'invalid request' rejection evidence"
        return True, "upstream rejected with 'invalid request', no [user1]/[user2] connection, 0 echo packets"

    other_user = "user2" if expected_user == "user1" else "user1"
    want_conn = f"[{expected_user}] inbound packet connection"
    want_dest = f"[{expected_user}] inbound packet connection to 127.0.0.1:{ECHO_UDP}"
    ok_seen, log_txt = wait_log_predicate(
        srv_log_path,
        lambda t: want_dest in t and "operation not permitted" in t,
        timeout=3.0,
    )
    if want_conn not in log_txt or want_dest not in log_txt:
        return False, f"upstream server log missing '{want_dest}' (log tail: {log_txt[-300:]!r})"
    if f"[{other_user}] inbound packet connection" in log_txt:
        return False, f"upstream server log unexpectedly matched wrong user [{other_user}]"
    if "invalid request" in log_txt:
        return False, "upstream server logged 'invalid request' on valid user"
    eperm_note = "; direct sendto EPERM confirmed" if "operation not permitted" in log_txt else ""
    return True, f"upstream decoded & identified [{expected_user}] -> 127.0.0.1:{ECHO_UDP}{eperm_note}"


def verify_sandbox_b(rsrv_log_path, ucli_log_path, expect_fail):
    """Verify B direction (upstream-cli -> rust-srv) one-way decode in sandbox mode."""
    clear_received()
    payloads = [b"bad-user-0", b"bad-user-1", b"bad-user-2"] if expect_fail else TEST_PAYLOADS
    send_socks5_udp_burst(payloads)

    if expect_fail:
        ok_seen, log_txt = wait_log_predicate(
            rsrv_log_path,
            lambda t: "ss2022 udp inbound drop invalid packet" in t and "unknown user identity" in t,
            timeout=2.5,
        )
        time.sleep(0.2)
        log_txt = read_log(rsrv_log_path)
        rec = snapshot_received()
        if rec:
            return False, f"UNEXPECTED: echo received {len(rec)} packet(s) from rejected user!"
        if "ss2022 udp inbound upstream send failed" in log_txt:
            return False, "UNEXPECTED: rust server reached upstream send on rejected credentials!"
        if not ok_seen:
            return False, f"rust server log missing 'unknown user identity' drop evidence (tail: {log_txt[-300:]!r})"
        return True, "rust dropped with 'unknown user identity', 0 upstream send attempts, 0 echo packets"

    ok_seen, log_txt = wait_log_predicate(
        rsrv_log_path,
        lambda t: "ss2022 udp inbound upstream send failed" in t
        and ("Operation not permitted" in t or "os error 1" in t),
        timeout=3.0,
    )
    ucli_txt = read_log(ucli_log_path)
    if "ss2022 udp inbound drop invalid packet" in log_txt or "unknown user identity" in log_txt:
        return False, f"rust server dropped valid packet (tail: {log_txt[-300:]!r})"
    if not ok_seen:
        return False, (
            f"rust server log missing post-decode upstream send EPERM "
            f"(rsrv tail: {log_txt[-300:]!r}; ucli tail: {ucli_txt[-300:]!r})"
        )
    return True, "rust decoded & authenticated user (0 invalid-packet/unknown-identity drops; hit upstream-send EPERM on forwarding leg)"


def run_upstream_control():
    """Control test: upstream client -> upstream server (SOCKS5 -> SS2022 UDP -> direct -> echo).
    Used when unconnected sendto() is blocked to prove upstream->upstream itself fails with EPERM.
    """
    keys = gen_keys(16)
    srv = cli = None
    try:
        srv = start(
            UPSTREAM,
            ss2022_server_cfg("2022-blake3-aes-128-gcm", keys),
            "ctrl-up-srv",
            wait_udp_port=SS_PORT,
            wait_log_sub="sing-box started",
        )
        cli = start(
            UPSTREAM,
            ss2022_client_cfg("2022-blake3-aes-128-gcm", f"{keys['ipsk']}:{keys['upsk1']}"),
            "ctrl-up-cli",
            wait_tcp_port=SOCKS_PORT,
        )
        ok, detail = run_roundtrip_packets([b"ctrl-ping"], timeout=2.5)
        log_txt = read_log(srv[2])
        has_eperm = "operation not permitted" in log_txt
        return ok, detail, has_eperm
    except Exception as e:
        return False, str(e), False
    finally:
        stop(cli)
        stop(srv)
        time.sleep(0.3)


def print_versions():
    for label, path in [("UPSTREAM_BIN", UPSTREAM), ("RUST_BIN", RUST)]:
        try:
            out = subprocess.check_output([path, "version"], text=True, stderr=subprocess.STDOUT, timeout=5)
            first = out.strip().splitlines()[0] if out.strip() else "(empty)"
            print(f"{label}={path} ({first})")
        except Exception as e:
            print(f"{label}={path} (version check error: {e})")


def main():
    if not os.path.isfile(UPSTREAM) or not os.access(UPSTREAM, os.X_OK):
        print(f"SKIP all combos: UPSTREAM_BIN not found or not executable: {UPSTREAM}")
        print(
            "  Hint: download https://github.com/SagerNet/sing-box/releases/download/"
            "v1.14.11/sing-box-1.14.11-linux-amd64.tar.gz and extract."
        )
        sys.exit(0)
    if not os.path.isfile(RUST) or not os.access(RUST, os.X_OK):
        print(f"FAIL: RUST_BIN not found or not executable: {RUST} (run cargo build -j1 first)")
        sys.exit(1)

    print_versions()
    sendto_ok, sendto_err = probe_unconnected_sendto()
    print(f"unconnected UDP sendto(): {'OK' if sendto_ok else f'BLOCKED ({sendto_err})'}")
    print(
        "NOTE: 2022-blake3-chacha20-poly1305 multi-user is NOT tested "
        "(unsupported by SIP023 / upstream sing-box; AES-ECB separate/identity headers require AES methods)."
    )

    threading.Thread(target=echo_udp_server, daemon=True).start()
    time.sleep(0.2)

    results = []  # list of (status, label, detail)
    ctrl_eperm = False

    if not sendto_ok:
        ctrl_ok, ctrl_detail, ctrl_eperm = run_upstream_control()
        print(
            f"[CONTROL] upstream->upstream SS2022 UDP round-trip: "
            f"{'PASS' if ctrl_ok else 'FAIL'} ({ctrl_detail}; upstream EPERM={ctrl_eperm})"
        )

    for method, key_len in METHODS:
        short = "aes128" if key_len == 16 else "aes256"
        keys = gen_keys(key_len)

        # ---- Combo B: upstream client (SS2022 UDP multi-user) <-> rust server ----
        b_cases = [
            (f"B1-{short} upstream-cli(user1) -> rust-srv", f"{keys['ipsk']}:{keys['upsk1']}", False),
            (f"B2-{short} upstream-cli(user2) -> rust-srv", f"{keys['ipsk']}:{keys['upsk2']}", False),
            (f"C2-{short} upstream-cli(wrong-uPSK) -> rust-srv (must fail)", f"{keys['ipsk']}:{keys['bad_upsk']}", True),
            (f"C4-{short} upstream-cli(wrong-iPSK) -> rust-srv (must fail)", f"{keys['bad_ipsk']}:{keys['upsk1']}", True),
        ]
        for idx, (label, pw, expect_fail) in enumerate(b_cases):
            srv = cli = None
            tag = f"b-{short}-{idx}"
            try:
                srv = start(
                    RUST,
                    ss2022_server_cfg(method, keys),
                    f"{tag}-rsrv",
                    wait_udp_port=SS_PORT,
                )
                cli = start(
                    UPSTREAM,
                    ss2022_client_cfg(method, pw),
                    f"{tag}-ucli",
                    wait_tcp_port=SOCKS_PORT,
                )
                if sendto_ok:
                    full_label = label if expect_fail else label.replace("->", "<->") + " (round-trip)"
                    if expect_fail:
                        ok, detail = run_negative_roundtrip()
                        rsrv_txt = read_log(srv[2])
                        if ok and "unknown user identity" not in rsrv_txt:
                            ok = False
                            detail += " (rust server log missing 'unknown user identity' drop)"
                        elif ok:
                            detail += "; rust dropped with 'unknown user identity'"
                    else:
                        ok, detail = run_roundtrip_packets(TEST_PAYLOADS)
                    results.append(("PASS" if ok else "FAIL", full_label, detail))
                    print(f"{'PASS' if ok else 'FAIL'}  {full_label}: {detail}")
                else:
                    ow_label = label if expect_fail else label + " (sandbox one-way decode+auth)"
                    ok, detail = verify_sandbox_b(srv[2], cli[2], expect_fail=expect_fail)
                    results.append(("PASS" if ok else "FAIL", ow_label, detail))
                    print(f"{'PASS' if ok else 'FAIL'}  {ow_label}: {detail}")
                    if not expect_fail:
                        rt_label = label.replace("->", "<->") + " (forward/reply round-trip)"
                        if ctrl_eperm:
                            reason = (
                                "sandbox seccomp blocks unconnected UDP sendto() on forwarding leg "
                                "(control upstream->upstream confirmed EPERM; rust-srv hit upstream-send EPERM after decode); "
                                "full round-trip verified in CI"
                            )
                            results.append(("SKIP", rt_label, reason))
                            print(f"SKIP  {rt_label}: {reason}")
                        else:
                            reason = "sendto blocked without upstream->upstream control EPERM evidence"
                            results.append(("FAIL", rt_label, reason))
                            print(f"FAIL  {rt_label}: {reason}")
            except Exception as e:
                results.append(("FAIL", label, str(e)))
                print(f"FAIL  {label}: {e}")
            finally:
                stop(cli)
                stop(srv)
                time.sleep(0.25)

        # ---- Combo A: rust client (SS2022 UDP multi-user) <-> upstream server ----
        a_cases = [
            (f"A1-{short} rust-cli(user1) -> upstream-srv", f"{keys['ipsk']}:{keys['upsk1']}", "user1", False),
            (f"A2-{short} rust-cli(user2) -> upstream-srv", f"{keys['ipsk']}:{keys['upsk2']}", "user2", False),
            (f"C1-{short} rust-cli(wrong-uPSK) -> upstream-srv (must fail)", f"{keys['ipsk']}:{keys['bad_upsk']}", None, True),
            (f"C3-{short} rust-cli(wrong-iPSK) -> upstream-srv (must fail)", f"{keys['bad_ipsk']}:{keys['upsk1']}", None, True),
        ]
        for idx, (label, pw, uname, expect_fail) in enumerate(a_cases):
            srv = cli = None
            tag = f"a-{short}-{idx}"
            try:
                srv = start(
                    UPSTREAM,
                    ss2022_server_cfg(method, keys),
                    f"{tag}-usrv",
                    wait_udp_port=SS_PORT,
                    wait_log_sub="sing-box started",
                )
                cli = start(
                    RUST,
                    ss2022_client_cfg(method, pw),
                    f"{tag}-rcli",
                    wait_tcp_port=SOCKS_PORT,
                )
                if sendto_ok:
                    full_label = label if expect_fail else label.replace("->", "<->") + " (round-trip)"
                    if expect_fail:
                        ok, detail = run_negative_roundtrip()
                        usrv_txt = read_log(srv[2])
                        if ok and (
                            "[user1] inbound packet connection" in usrv_txt
                            or "[user2] inbound packet connection" in usrv_txt
                        ):
                            ok = False
                            detail += " (UNEXPECTED user connection in upstream log)"
                        elif ok and "invalid request" not in usrv_txt:
                            ok = False
                            detail += " (upstream log missing 'invalid request')"
                        elif ok:
                            detail += "; upstream rejected with 'invalid request'"
                    else:
                        ok, detail = run_roundtrip_packets(TEST_PAYLOADS)
                        if ok:
                            other_user = "user2" if uname == "user1" else "user1"
                            usrv_txt = read_log(srv[2])
                            if f"[{uname}]" not in usrv_txt:
                                ok = False
                                detail += f" (missing [{uname}] in upstream log)"
                            elif f"[{other_user}]" in usrv_txt:
                                ok = False
                                detail += f" (unexpected [{other_user}] in upstream log)"
                            else:
                                detail += f" [{uname}]"
                    results.append(("PASS" if ok else "FAIL", full_label, detail))
                    print(f"{'PASS' if ok else 'FAIL'}  {full_label}: {detail}")
                else:
                    ow_label = label if expect_fail else label + " (sandbox one-way decode+user-id)"
                    ok, detail = verify_sandbox_a(srv[2], uname, expect_fail=expect_fail)
                    results.append(("PASS" if ok else "FAIL", ow_label, detail))
                    print(f"{'PASS' if ok else 'FAIL'}  {ow_label}: {detail}")
                    if not expect_fail:
                        rt_label = label.replace("->", "<->") + " (forward/reply round-trip)"
                        if ctrl_eperm:
                            reason = (
                                f"sandbox seccomp blocks unconnected UDP sendto() on forwarding/reply leg "
                                f"(control upstream->upstream confirmed EPERM; upstream-srv decoded [{uname}] then hit sendto EPERM); "
                                f"full round-trip verified in CI"
                            )
                            results.append(("SKIP", rt_label, reason))
                            print(f"SKIP  {rt_label}: {reason}")
                        else:
                            reason = "sendto blocked without upstream->upstream control EPERM evidence"
                            results.append(("FAIL", rt_label, reason))
                            print(f"FAIL  {rt_label}: {reason}")
            except Exception as e:
                results.append(("FAIL", label, str(e)))
                print(f"FAIL  {label}: {e}")
            finally:
                stop(cli)
                stop(srv)
                time.sleep(0.25)

    print("\n=== SS2022 UDP MULTI-USER INTEROP SUMMARY ===")
    n_pass = sum(1 for s, _, _ in results if s == "PASS")
    n_fail = sum(1 for s, _, _ in results if s == "FAIL")
    n_skip = sum(1 for s, _, _ in results if s == "SKIP")
    for s, lbl, detail in results:
        print(f"{s:4s}  {lbl} -- {detail}")
    print(f"Totals: PASS={n_pass} FAIL={n_fail} SKIP={n_skip}")
    sys.exit(0 if n_fail == 0 and n_pass > 0 else 1)


if __name__ == "__main__":
    main()
